"""Functional, abuse and fuzz checks for Zamantp.

usage: python3 tests/smoke.py /path/to/zamantp
Starts its own instances on loopback ports 1123-1126.
"""
import socket, struct, subprocess, sys, time, os, random
BIN=sys.argv[1]; EPOCH=2208988800; fails=0; procs=[]
def start(port, *args):
    p=subprocess.Popen([BIN,'-listen','127.0.0.1:%d'%port,*args],stderr=subprocess.PIPE,text=True); procs.append(p); return p
def ok(label, cond):
    global fails
    print(('PASS ' if cond else 'FAIL ')+label)
    if not cond: fails+=1
def ts(): 
    t=time.time(); return (int(t)+EPOCH)<<32 | int((t%1)*2**32)
def ask(port, vn=4, mode=3, size=48, src=None, timeout=1.0, xmit=None, raw=None):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout)
    if src: s.bind((src,0))
    xmit=xmit if xmit is not None else ts()
    pkt=raw if raw is not None else (bytes([vn<<3|mode,0,6,0])+bytes(36)+struct.pack('!Q',xmit)+bytes(size-48))
    t1=time.time(); s.sendto(pkt,('127.0.0.1',port))
    try: data,_=s.recvfrom(2048)
    except socket.timeout: return None
    finally: s.close()
    f=struct.unpack('!BBbbII4sQQQQ',data[:48])
    return dict(raw=data,li=f[0]>>6,vn=f[0]>>3&7,mode=f[0]&7,stratum=f[1],poll=f[2],prec=f[3],rdelay=f[4],rdisp=f[5],
                refid=f[6],ref=f[7],org=f[8],rx=f[9],tx=f[10],sent=xmit,t1=t1,t4=time.time())
unix=lambda v:(v>>32)-EPOCH+(v&0xffffffff)/2**32

# --- a stratum 1 server (clock trusted: this test machine has no time daemon)
start(1123,'-trust-clock','-stratum','1','-refid','GPS','-rate','0'); time.sleep(0.4)
r=ask(1123)
ok('answers a client request', r is not None and r['mode']==4 and r['vn']==4 and len(r['raw'])==48)
ok('echoes the client timestamp as origin', r['org']==r['sent'])
ok('stratum, reference ID and leap as configured', r['stratum']==1 and r['refid']==b'GPS\0' and r['li']==0)
ok('receive and transmit times are now (%.0f us turnaround)'%((unix(r['tx'])-unix(r['rx']))*1e6), r['t1']-0.01<=unix(r['rx'])<=unix(r['tx'])<=r['t4']+0.01)
ok('precision is sane (2^%d s)'%r['prec'], -31<=r['prec']<=-10)
ok('reference time is set', abs(unix(r['ref'])-time.time())<5)
for v in (1,2,3):
    r=ask(1123,vn=v); ok('NTP version %d echoed'%v, r is not None and r['vn']==v and r['mode']==4)
r=ask(1123,vn=1,mode=0); ok('NTPv1 mode 0 answered as a client', r is not None and r['mode']==4)
r=ask(1123,size=468); ok('reply never larger than 48 bytes (468-byte request)', r is not None and len(r['raw'])==48)

# --- things that must get no reply at all
ok('mode 7 monlist request ignored', ask(1123,raw=bytes([0x17,0x00,0x03,0x2a])+bytes(4),timeout=0.4) is None)
ok('mode 6 control request ignored', ask(1123,raw=bytes([0x16,0x02,0,1])+bytes(8),timeout=0.4) is None)
ok('padded mode 7 request ignored', ask(1123,vn=2,mode=7,timeout=0.4) is None)
ok('server-mode packet ignored (no ping-pong)', ask(1123,mode=4,timeout=0.4) is None)
ok('symmetric-mode packet ignored', ask(1123,mode=1,timeout=0.4) is None)
ok('short packet ignored', ask(1123,raw=bytes([0x23])+bytes(20),timeout=0.4) is None)
ok('version 0 ignored', ask(1123,vn=0,timeout=0.4) is None)

# --- kernel says the clock is not synchronised -> refuses to vouch for it
start(1124,'-rate','0'); time.sleep(0.4)
r=ask(1124); ok('unsynchronised clock announced (leap 3, stratum 0)', r is not None and r['li']==3 and r['stratum']==0)

# --- rate limiting
start(1125,'-trust-clock','-rate','1','-burst','10'); time.sleep(0.4)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); s.settimeout(0.5)
for i in range(200): s.sendto(bytes([0x23])+bytes(47),('127.0.0.1',1125))
good=kod=0
try:
    while True:
        d,_=s.recvfrom(100)
        if d[1]==0 and d[12:16]==b'RATE': kod+=1
        else: good+=1
except socket.timeout: pass
ok('flood of 200: the burst and about a quarter of the rest answered (%d), %d RATE notices'%(good,kod), 35<=good<=85 and 10<=kod<=42)
ok('another client is unaffected', ask(1125,src='127.0.0.60') is not None)
time.sleep(2.2); ok('budget refills over time', ask(1125) is not None)

# --- chained: a second server checks itself against the first
p=start(1126,'-trust-clock','-upstream','127.0.0.1:1123','-poll','1s','-rate','0'); time.sleep(1.5)
r=ask(1126)
ok('stratum and reference ID follow upstream', r['stratum']==2 and r['refid']==bytes([127,0,0,1]) and r['li']==0)
ok('root dispersion reported', r['rdisp']>0)
procs[0].terminate(); procs[0].wait(); time.sleep(10.5)
r=ask(1126); ok('goes unsynchronised when upstream disappears', r['li']==3 and r['stratum']==0)

# --- leap-second smear: a stepping and a smearing upstream disagree by 0.6s
import threading
def fake_ntp(addr, offset, stratum=2):
    sk=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); sk.bind(addr)
    def run():
        while True:
            b,a=sk.recvfrom(100)
            t=time.time()+offset; v=(int(t)+EPOCH)<<32 | int((t%1)*2**32)
            sk.sendto(bytes([0x24,stratum,6,0xec])+bytes(8)+b'FAKE'+struct.pack('!Q',v)+b[40:48]+struct.pack('!QQ',v,v),a)
    threading.Thread(target=run,daemon=True).start()
fake_ntp(('127.0.0.31',1131),0.0)
fake_ntp(('127.0.0.32',1132),0.6)
p=start(1128,'-trust-clock','-upstream','127.0.0.31:1131','-upstream-smear','127.0.0.32:1132','-poll','1s','-rate','0'); time.sleep(2.5)
r=ask(1128); ok('mixed upstreams 0.6s apart: still serving, judged by the one that agrees', r and r['li']!=3 and r['stratum']==3)
p.terminate(); err=p.stderr.read()
ok('the disagreement and the mix are logged', 'disagree by 600ms' in err and 'mix leap-smearing' in err)
p=start(1129,'-trust-clock','-upstream-smear','127.0.0.32:1132','-poll','1s','-rate','0'); time.sleep(2.5)
r=ask(1129); ok('only a far-off upstream: still refuses to serve', r and r['li']==3)
p.terminate()

# --- robustness
start(1123,'-trust-clock','-rate','0'); time.sleep(0.4)
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); random.seed(3)
for i in range(20000): u.sendto(os.urandom(random.choice([0,1,12,47,48,48,48,68,200])),('127.0.0.1',1123))
time.sleep(0.5); ok('alive after 20k random packets', ask(1123) is not None)
for p in procs:
    if p.poll() is None: p.terminate()
print('FAILS',fails)
