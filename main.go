// Zamantp - a small NTP server.
//
// One static binary, no dependencies outside the Go standard library.
// It serves the host's clock over NTP (RFC 5905, versions 1 to 4). It does
// not set the clock: run chrony, ntpd or systemd-timesyncd for that, and
// Zamantp tells clients the truth about whether the clock can be trusted.
// See README.md.
package main

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"hash/maphash"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// version is set at build time with -ldflags "-X main.version=..."
var version = "dev"

const (
	ntpEpoch   = 2208988800 // seconds from 1900 to 1970
	packetSize = 48
	limitSlots = 1 << 16 // rate-limiter table size; memory use is fixed
	driftPPM   = 15      // assumed worst-case clock drift, per RFC 5905
)

// state is what the server currently says about its clock. It is rebuilt
// once a second and swapped in atomically, so the packet path never locks.
type state struct {
	leap      byte // 0 ok, 1 leap second insert, 2 delete, 3 clock not synchronised
	stratum   byte
	rootDelay uint32
	rootDisp  uint32
	refid     [4]byte
	refTime   uint64
	why       string // reason when unsynchronised, for the log
}

// upstream is the latest measurement against a reference NTP server.
type upstream struct {
	at        time.Time
	stratum   byte
	offset    time.Duration // their clock minus ours
	delay     time.Duration
	rootDelay uint32
	rootDisp  uint32
	refid     [4]byte
}

type server struct {
	st        atomic.Pointer[state]
	up        atomic.Pointer[upstream]
	precision int8
	lim       *limiter

	// configuration
	trustClock bool
	stratum    byte
	refid      [4]byte
	upstreams  []string
	smearExtra map[string]bool // upstreams marked as smearing with -upstream-smear
	poll       time.Duration
	maxOffset  time.Duration

	served, dropped, limited atomic.Uint64
	nts                      *ntsKE // nil when NTS is off
	ntsAuthed, ntsNaks       atomic.Uint64
}

// ---------------------------------------------------------------- time

func ntp64(t time.Time) uint64 {
	return uint64(t.Unix()+ntpEpoch)<<32 | uint64(t.Nanosecond())<<32/1e9
}

// fromNTP64 converts an NTP timestamp to a time, picking the 136-year era
// closest to ref so the 2036 rollover is handled.
func fromNTP64(v uint64, ref time.Time) time.Time {
	sec := int64(v>>32) - ntpEpoch
	for sec < ref.Unix()-(1<<31) {
		sec += 1 << 32
	}
	return time.Unix(sec, int64(v&0xFFFFFFFF)*1e9>>32)
}

// short32 encodes a duration in NTP short format (16.16 fixed-point seconds).
func short32(d time.Duration) uint32 {
	// Clamp before taking the absolute value or multiplying.
	const limit = 65536 * time.Second
	if d >= limit || d <= -limit {
		return 0xFFFFFFFF
	}
	if d < 0 {
		d = -d
	}
	return uint32(int64(d) * 65536 / int64(time.Second))
}

func fromShort32(v uint32) time.Duration {
	return time.Duration(int64(v) * int64(time.Second) / 65536)
}

// clockPrecision measures how finely the system clock can be read and
// returns it as a power of two in seconds, as NTP wants it.
func clockPrecision() int8 {
	best := time.Second
	for i := 0; i < 2000; i++ {
		a := time.Now()
		b := time.Now()
		for b.Equal(a) {
			b = time.Now()
		}
		best = min(best, b.Sub(a))
	}
	p := int8(0)
	for d := time.Second; d > best && p > -31; d /= 2 {
		p--
	}
	return p
}

// ---------------------------------------------------------------- clock state

// kernelClock asks the kernel whether a time daemon is keeping the clock in
// sync, and how large the error could be.
func kernelClock() (leap byte, maxErr time.Duration, ok bool) {
	var tx syscall.Timex
	code, err := syscall.Adjtimex(&tx) // modes = 0: read-only, needs no privilege
	const staUnsync, timeIns, timeDel, timeError = 0x40, 1, 2, 5
	if err != nil || code == timeError || tx.Status&staUnsync != 0 {
		return 3, 0, false
	}
	switch code {
	case timeIns:
		leap = 1
	case timeDel:
		leap = 2
	}
	return leap, time.Duration(tx.Maxerror) * time.Microsecond, true
}

func (s *server) refresh() {
	now := time.Now()
	st := &state{stratum: s.stratum, refid: s.refid}
	var maxErr time.Duration
	synced := true
	if !s.trustClock {
		if st.leap, maxErr, synced = kernelClock(); !synced {
			st.why = "the kernel reports the clock is not synchronised (is chrony, ntpd or timesyncd running?)"
		}
	}
	if synced && len(s.upstreams) > 0 {
		switch u := s.up.Load(); {
		case u == nil:
			synced, st.why = false, "no upstream server has answered yet"
		case now.Sub(u.at) > 4*s.poll+5*time.Second:
			synced, st.why = false, "no upstream server has answered recently"
		case u.offset.Abs() > s.maxOffset:
			synced, st.why = false, fmt.Sprintf("the system clock is %v away from upstream", u.offset.Abs().Round(time.Millisecond))
		default:
			age := now.Sub(u.at)
			st.stratum = u.stratum + 1
			st.refid = u.refid
			st.rootDelay = u.rootDelay + short32(u.delay)
			st.rootDisp = u.rootDisp + short32(u.offset.Abs()+u.delay/2+age*driftPPM/1e6)
			st.refTime = ntp64(u.at)
		}
	} else if synced {
		st.rootDisp = short32(maxErr)
		st.refTime = ntp64(now.Truncate(time.Second))
	}
	if !synced {
		// Unsynchronised on the wire: leap 3, stratum 0. Clients discard us.
		*st = state{leap: 3, why: st.why}
	}
	if old := s.st.Load(); old == nil || old.why != st.why {
		if st.why != "" {
			log.Printf("NOT serving usable time: %s", st.why)
		} else {
			log.Printf("serving time at stratum %d", st.stratum)
		}
	}
	s.st.Store(st)
}

// ---------------------------------------------------------------- upstream check

var errBadReply = errors.New("unusable reply")

const (
	maxUpstreamDistance = 1500 * time.Millisecond // root delay/2 + root dispersion, the limit ntpd uses
	delayTolerance      = time.Millisecond        // timestamp noise allowed in an upstream's reply
)

// query measures our clock against one NTP server. It never adjusts anything.
func query(addr string) (*upstream, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "123")
	}
	c, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	var p [packetSize]byte
	p[0] = 4<<3 | 3 // version 4, client
	t1 := time.Now()
	sent := ntp64(t1)
	binary.BigEndian.PutUint64(p[40:], sent)
	if _, err = c.Write(p[:]); err != nil {
		return nil, err
	}
	var r [128]byte
	for {
		n, err := c.Read(r[:])
		t4 := time.Now()
		if err != nil {
			return nil, err
		}
		// The reply must echo the exact timestamp we sent; anything else is
		// stale or forged and is ignored.
		if n < packetSize || r[0]&7 != 4 || binary.BigEndian.Uint64(r[24:]) != sent {
			continue
		}
		// Stratum 15 is refused too: we would have to announce 16, "not synchronised".
		if r[0]>>6 == 3 || r[1] == 0 || r[1] >= 15 {
			return nil, errBadReply
		}
		if fromShort32(binary.BigEndian.Uint32(r[4:]))/2+fromShort32(binary.BigEndian.Uint32(r[8:])) > maxUpstreamDistance {
			return nil, errBadReply
		}
		t2 := fromNTP64(binary.BigEndian.Uint64(r[32:]), t1)
		t3 := fromNTP64(binary.BigEndian.Uint64(r[40:]), t1)
		// The upstream cannot have held our request for longer than the round
		// trip took, or sent the reply before the request came in.
		if held := t3.Sub(t2); held < -delayTolerance || held > t4.Sub(t1)+delayTolerance {
			return nil, errBadReply
		}
		u := &upstream{at: t4, stratum: r[1],
			offset:    (t2.Sub(t1) + t3.Sub(t4)) / 2,
			delay:     max(t4.Sub(t1)-t3.Sub(t2), 0),
			rootDelay: binary.BigEndian.Uint32(r[4:]),
			rootDisp:  binary.BigEndian.Uint32(r[8:])}
		// Reference ID: the upstream's IPv4 address, or a hash of its IPv6 one.
		if ap, e := netip.ParseAddrPort(c.RemoteAddr().String()); e == nil {
			if a := ap.Addr().Unmap(); a.Is4() {
				u.refid = a.As4()
			} else {
				b := a.As16()
				h := md5.Sum(b[:])
				copy(u.refid[:], h[:4])
			}
		}
		return u, nil
	}
}

// Leap seconds are handled two ways. Some public servers smear: they run
// their clocks slow or fast over 24 hours around the leap second. The rest
// step: the leap second happens at midnight, as in UTC itself. During that
// window the two kinds disagree by up to a second, so comparing the system
// clock against a mix of them would look like a broken clock.
var smearHosts = []string{
	"time.google.com", "time1.google.com", "time2.google.com", "time3.google.com", "time4.google.com",
	"time.aws.com", "169.254.169.123", "fd00:ec2::123",
}

func smears(host string) bool {
	h := host
	if hp, _, err := net.SplitHostPort(host); err == nil {
		h = hp
	}
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	for _, s := range smearHosts {
		if h == s {
			return true
		}
	}
	return false
}

// pick chooses the measurement to judge the system clock by. Smearing and
// stepping upstreams are never mixed: each group's best (lowest delay)
// answer is found, and if the groups disagree, the one that agrees with
// this host's clock wins. A host synced to smeared time then keeps serving
// through the smear, and so does a host that steps. In a group of three or
// more, only answers close to the group's median count, so one upstream with
// a wrong clock cannot win by claiming the lowest delay.
func pick(results []*upstream, smear []bool, maxOffset time.Duration) (best *upstream, disagree time.Duration) {
	var offsets [2][]time.Duration
	group := func(i int) int {
		if smear[i] {
			return 1
		}
		return 0
	}
	for i, u := range results {
		if u != nil {
			offsets[group(i)] = append(offsets[group(i)], u.offset)
		}
	}
	for _, o := range offsets {
		slices.Sort(o)
	}
	var bestOf [2]*upstream
	for i, u := range results {
		if u == nil {
			continue
		}
		g := group(i)
		if o := offsets[g]; len(o) >= 3 && (u.offset-o[len(o)/2]).Abs() > maxOffset {
			continue
		}
		if b := bestOf[g]; b == nil || u.delay < b.delay {
			bestOf[g] = u
		}
	}
	switch {
	case bestOf[0] == nil:
		return bestOf[1], 0
	case bestOf[1] == nil:
		return bestOf[0], 0
	}
	d := (bestOf[0].offset - bestOf[1].offset).Abs()
	if d <= maxOffset {
		// They agree: no leap second in progress, take the closest.
		if bestOf[1].delay < bestOf[0].delay {
			return bestOf[1], 0
		}
		return bestOf[0], 0
	}
	if bestOf[1].offset.Abs() < bestOf[0].offset.Abs() {
		return bestOf[1], d
	}
	return bestOf[0], d
}

func (s *server) watchUpstreams() {
	smear := make([]bool, len(s.upstreams))
	for i, h := range s.upstreams {
		smear[i] = smears(h) || s.smearExtra[h]
	}
	warned := false
	for {
		results := make([]*upstream, len(s.upstreams))
		for i, host := range s.upstreams {
			if u, err := query(host); err == nil {
				results[i] = u
			}
		}
		best, d := pick(results, smear, s.maxOffset)
		if d > 0 && !warned {
			log.Printf("smearing and stepping upstreams disagree by %v (a leap second smear?); judging the clock by the ones that agree with it", d.Round(time.Millisecond))
		}
		warned = d > 0
		if best != nil {
			s.up.Store(best)
		}
		time.Sleep(s.poll)
	}
}

// ---------------------------------------------------------------- rate limit

// limiter gives each client address a small budget of packets. It is a
// fixed-size table of atomics (the GCRA algorithm), so a flood of forged
// source addresses cannot make it grow or lock.
type limiter struct {
	seed     maphash.Seed
	slots    []atomic.Int64
	interval int64 // nanoseconds between packets at the sustained rate
	burst    int64 // nanoseconds of credit a client may run up
}

func newLimiter(rate float64, burst int) *limiter {
	if rate <= 0 {
		return nil
	}
	iv := int64(float64(time.Second) / rate)
	return &limiter{seed: maphash.MakeSeed(), slots: make([]atomic.Int64, limitSlots),
		interval: iv, burst: iv * int64(max(burst, 1))}
}

func (l *limiter) allow(a netip.Addr, now int64) bool {
	if l == nil {
		return true
	}
	b := a.As16()
	n := 16
	if !a.Unmap().Is4() {
		n = 8 // IPv6 clients are limited per /64
	}
	return l.allowKey(b[:n], now)
}

// allowKey spends from the budget of any key: an address, or the NTS key of
// a client that has proved who it is.
func (l *limiter) allowKey(key []byte, now int64) bool {
	if l == nil {
		return true
	}
	slot := &l.slots[maphash.Bytes(l.seed, key)&(limitSlots-1)]
	for {
		old := slot.Load()
		tat := max(old, now)
		if tat-now > l.burst {
			return false
		}
		if slot.CompareAndSwap(old, tat+l.interval) {
			return true
		}
	}
}

// ---------------------------------------------------------------- server

// kernelStamp extracts the kernel's receive timestamp (SO_TIMESTAMPNS) from
// the control data, which is more exact than reading the clock in user space.
func kernelStamp(oob []byte) (time.Time, bool) {
	const hdr = 16 // cmsghdr on 64-bit Linux
	if len(oob) < hdr+16 ||
		binary.NativeEndian.Uint32(oob[8:]) != syscall.SOL_SOCKET ||
		binary.NativeEndian.Uint32(oob[12:]) != syscall.SO_TIMESTAMPNS {
		return time.Time{}, false
	}
	return time.Unix(int64(binary.NativeEndian.Uint64(oob[hdr:])), int64(binary.NativeEndian.Uint64(oob[hdr+8:]))), true
}

func (s *server) serve(c *net.UDPConn) {
	buf := make([]byte, 2048)
	oob := make([]byte, 64)
	var out [packetSize]byte
	for {
		n, oobn, _, from, err := c.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		rx, ok := kernelStamp(oob[:oobn])
		if !ok {
			rx = time.Now()
		}
		// Answer only client requests (mode 3, or mode 0 from NTPv1). Control
		// and private modes 6 and 7, the source of NTP amplification attacks,
		// and replies from other servers are never answered.
		vn, mode := buf[0]>>3&7, buf[0]&7
		if n < packetSize || from.Port() == 0 || vn == 0 || !(mode == 3 || (mode == 0 && vn == 1)) {
			s.dropped.Add(1)
			continue
		}
		out = [packetSize]byte{}
		copy(out[24:32], buf[40:48]) // origin = the client's transmit time
		// NTS requests are checked first (RFC 8915). One that is authentic
		// has its own budget and only then draws on that of its address,
		// which anyone can forge.
		var req *ntsRequest
		var keys *ntsKeys
		if n > packetSize && s.nts != nil {
			if req, err = parseNTS(buf[:n]); err == errNotNTS {
				req = nil
			} else if err != nil {
				s.dropped.Add(1)
				continue
			} else {
				keys = s.nts.authenticate(buf[:n], req, rx)
			}
		}
		allowed := keys != nil && s.lim.allowKey(keys.c2s, rx.UnixNano())
		if !allowed && !s.lim.allow(from.Addr(), rx.UnixNano()) {
			// Over budget: mostly silence, with an occasional "RATE" kiss of
			// death so well-behaved clients know to slow down. A random
			// quarter is answered, so a flood with a forged source address
			// cannot cut that address off.
			if roll := rand.IntN(8); roll >= 2 {
				s.limited.Add(1)
				if roll == 2 {
					out[0] = 3<<6 | vn<<3 | 4
					copy(out[12:], "RATE")
					c.WriteToUDPAddrPort(out[:], from)
				}
				continue
			}
		}
		st := s.st.Load()
		if st == nil {
			st = &state{leap: 3} // the clock has not been checked yet
		}
		out[0] = st.leap<<6 | vn<<3 | 4
		out[1] = st.stratum
		out[2] = buf[2] // poll interval, echoed
		out[3] = byte(s.precision)
		binary.BigEndian.PutUint32(out[4:], st.rootDelay)
		binary.BigEndian.PutUint32(out[8:], st.rootDisp)
		copy(out[12:16], st.refid[:])
		binary.BigEndian.PutUint64(out[16:], st.refTime)
		binary.BigEndian.PutUint64(out[32:], ntp64(rx))
		if req != nil {
			now := time.Now()
			binary.BigEndian.PutUint64(out[40:], ntp64(now))
			reply, authed := s.nts.ntsReply(buf[:n], req, keys, out[:], now)
			if reply == nil {
				s.dropped.Add(1)
				continue
			}
			c.WriteToUDPAddrPort(reply, from)
			if authed {
				s.ntsAuthed.Add(1)
				s.served.Add(1)
			} else {
				s.ntsNaks.Add(1)
			}
			continue
		}
		binary.BigEndian.PutUint64(out[40:], ntp64(time.Now()))
		// The reply is 48 bytes, never larger than the request.
		c.WriteToUDPAddrPort(out[:], from)
		s.served.Add(1)
	}
}

// expand turns a wildcard listen address into one address per local IP, so
// replies always leave from the address the request was sent to.
type binding struct {
	c        *net.UDPConn
	wildcard bool
}

// listeners keeps one socket per local address, so replies leave from the
// address that was asked. Addresses from a wildcard spec (":123") are
// rechecked every few seconds: an anycast address added to lo later is
// served without a restart, and one that is removed is let go.
type listeners struct {
	s      *server
	specs  []string
	bound  map[string]*binding
	failed map[string]bool // logged once, retried quietly
}

func (ls *listeners) bind(a string, wildcard bool) error {
	pc, err := net.ListenPacket("udp", a)
	if err != nil {
		return err
	}
	c := pc.(*net.UDPConn)
	if rc, err := c.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) {
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TIMESTAMPNS, 1)
		})
	}
	for i := 0; i < 4; i++ {
		go ls.s.serve(c)
	}
	ls.bound[a] = &binding{c: c, wildcard: wildcard}
	log.Printf("listening on %s (udp)", a)
	return nil
}

// sync binds new addresses and releases wildcard ones that are gone. At
// startup (first), a fixed address that cannot be bound is fatal.
func (ls *listeners) sync(first bool) error {
	seen := map[string]bool{}
	for _, spec := range ls.specs {
		addrs, wildcard, err := expand(spec)
		if err != nil {
			if first {
				return fmt.Errorf("listen %s: %v", spec, err)
			}
			continue
		}
		for _, a := range addrs {
			seen[a] = true
			if ls.bound[a] != nil {
				continue
			}
			if err := ls.bind(a, wildcard); err != nil {
				if !wildcard && first {
					return fmt.Errorf("listen %s: %v", a, err)
				}
				if !ls.failed[a] {
					log.Printf("cannot listen on %s yet: %v (will retry)", a, err)
					ls.failed[a] = true
				}
				continue
			}
			delete(ls.failed, a)
		}
	}
	for a, b := range ls.bound {
		if b.wildcard && !seen[a] {
			b.c.Close()
			delete(ls.bound, a)
			log.Printf("stopped listening on %s: the address is gone", a)
		}
	}
	for a := range ls.failed {
		if !seen[a] {
			delete(ls.failed, a)
		}
	}
	return nil
}

func expand(addr string) (addrs []string, wildcard bool, err error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, false, err
	}
	want4, want6 := true, true
	if host != "" {
		ip, e := netip.ParseAddr(host)
		if e != nil || !ip.IsUnspecified() {
			return []string{addr}, false, nil
		}
		want4, want6 = ip.Is4(), ip.Is6()
	}
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, true, err
	}
	for _, a := range ifaddrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok || ip.IsLinkLocalUnicast() {
			continue
		}
		ip = ip.Unmap()
		if (ip.Is4() && want4) || (ip.Is6() && want6) {
			addrs = append(addrs, net.JoinHostPort(ip.String(), port))
		}
	}
	return addrs, true, nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	var listen, ups listFlag
	flag.Var(&listen, "listen", "address to listen on (UDP); repeatable (default \":123\", meaning every local address)")
	var smearUps listFlag
	flag.Var(&smearUps, "upstream-smear", "NTP server that smears leap seconds, if it is not a known one (Google, AWS); repeatable, and also used as -upstream")
	flag.Var(&ups, "upstream", "NTP server to check the system clock against; repeatable. Sets stratum and reference ID automatically")
	stratum := flag.Int("stratum", 3, "stratum to announce when no -upstream is given (your time daemon's stratum plus one)")
	refid := flag.String("refid", "127.127.1.0", "reference ID when no -upstream is given: an IPv4 address, or up to 4 letters for stratum 1 (GPS, PPS)")
	rate := flag.Float64("rate", 1, "sustained requests per second allowed per client address; 0 disables the limit")
	burst := flag.Int("burst", 16, "requests a client may send in a burst before the limit applies")
	maxOffset := flag.Duration("max-offset", 100*time.Millisecond, "stop serving time if the system clock differs from upstream by more than this")
	poll := flag.Duration("poll", 64*time.Second, "how often to check the upstream servers")
	rescan := flag.Duration("rescan", 5*time.Second, "how often to look for new or removed local addresses when listening on a wildcard address")
	ntsCert := flag.String("nts-cert", "", "certificate chain (PEM) for NTS key establishment; turns NTS on")
	ntsKey := flag.String("nts-key", "", "private key (PEM) for -nts-cert")
	ntsListen := flag.String("nts-listen", ":4460", "address for NTS key establishment (TLS 1.3)")
	ntsSeed := flag.String("nts-cookie-seed", "", "file of at least 32 random bytes shared by every server in a fleet, so NTS cookies from one work at all; default: random keys per process")
	ntsPort := flag.Uint("nts-ntp-port", 0, "NTP port to tell NTS clients, if not 123")
	ntsServer := flag.String("nts-ntp-server", "", "NTP server name or address to tell NTS clients, if not this one")
	pqOnly := flag.Bool("pq-only", false, "refuse NTS clients that cannot use the post-quantum X25519MLKEM768 key exchange")
	trust := flag.Bool("trust-clock", false, "serve time even if the kernel does not report the clock as synchronised (containers, or hosts synced by a hypervisor)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("zamantp", version)
		return
	}
	log.SetFlags(0)

	if *stratum < 1 || *stratum > 15 {
		log.Fatal("-stratum must be between 1 and 15")
	}
	s := &server{trustClock: *trust, stratum: byte(*stratum), upstreams: ups, poll: max(*poll, time.Second),
		maxOffset: *maxOffset, lim: newLimiter(*rate, *burst), precision: clockPrecision()}
	if a, err := netip.ParseAddr(*refid); err == nil && a.Is4() {
		s.refid = a.As4()
	} else if len(*refid) >= 1 && len(*refid) <= 4 {
		copy(s.refid[:], *refid)
	} else {
		log.Fatalf("bad -refid %q", *refid)
	}

	s.smearExtra = map[string]bool{}
	for _, h := range smearUps {
		s.smearExtra[h] = true
		s.upstreams = append(s.upstreams, h)
	}
	var nSmear int
	for _, h := range s.upstreams {
		if smears(h) || s.smearExtra[h] {
			nSmear++
		}
	}
	if nSmear > 0 && nSmear < len(s.upstreams) {
		log.Printf("note: the upstreams mix leap-smearing and stepping servers; around a leap second they disagree by up to a second, and Zamantp then judges the clock by the group that agrees with it")
	}
	if *ntsCert != "" || *ntsKey != "" {
		if *ntsCert == "" || *ntsKey == "" {
			log.Fatal("-nts-cert and -nts-key go together")
		}
		ck, err := newCookieKeys(*ntsSeed)
		if err != nil {
			log.Fatalf("-nts-cookie-seed: %v", err)
		}
		ke := &ntsKE{cookies: ck, ntpPort: uint16(*ntsPort), ntpServer: *ntsServer, pqOnly: *pqOnly, slots: make(chan struct{}, 256)}
		if err := ke.loadCert(*ntsCert, *ntsKey); err != nil {
			log.Fatal(err)
		}
		l, err := net.Listen("tcp", *ntsListen)
		if err != nil {
			log.Fatalf("-nts-listen %s: %v", *ntsListen, err)
		}
		s.nts = ke
		go ke.serve(l)
		kx := "X25519MLKEM768 preferred"
		if *pqOnly {
			kx = "X25519MLKEM768 only"
		}
		shared := "keys local to this server"
		if *ntsSeed != "" {
			shared = "keys shared through the seed file"
		}
		log.Printf("NTS key establishment on %s (TLS 1.3, %s; cookies: %s)", *ntsListen, kx, shared)
	}
	if len(s.upstreams) > 0 {
		go s.watchUpstreams()
	}
	s.refresh()
	go func() {
		for range time.Tick(time.Second) {
			s.refresh()
		}
	}()

	// Take requests only now that everything they need is in place.
	if len(listen) == 0 {
		listen = listFlag{":123"}
	}
	ls := &listeners{s: s, specs: listen, bound: map[string]*binding{}, failed: map[string]bool{}}
	if err := ls.sync(true); err != nil {
		log.Fatal(err)
	}
	if len(ls.bound) == 0 {
		log.Fatal("could not listen on any address")
	}
	go func() {
		for range time.Tick(*rescan) {
			ls.sync(false)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGINT, syscall.SIGTERM)
	for g := range sig {
		if g == syscall.SIGHUP {
			if s.nts != nil {
				if err := s.nts.loadCert(*ntsCert, *ntsKey); err != nil {
					log.Printf("reload: keeping the old NTS certificate: %v", err)
				} else {
					log.Printf("reload: NTS certificate reloaded")
				}
			}
			continue
		}
		if g != syscall.SIGUSR1 {
			log.Printf("%v, exiting", g)
			return
		}
		st := s.st.Load()
		line := fmt.Sprintf("served %d, rate-limited %d, ignored %d, stratum %d", s.served.Load(), s.limited.Load(), s.dropped.Load(), st.stratum)
		if u := s.up.Load(); u != nil {
			line += fmt.Sprintf(", upstream offset %v delay %v", u.offset.Round(time.Microsecond), u.delay.Round(time.Microsecond))
		}
		if st.why != "" {
			line += ", NOT synchronised: " + st.why
		}
		log.Print(line)
		if s.nts != nil {
			log.Print(s.nts.status(s.ntsAuthed.Load(), s.ntsNaks.Load()))
		}
	}
}
