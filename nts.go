package main

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------------------------------------------------------------- NTS

// Network Time Security (RFC 8915). A client first runs NTS Key
// Establishment: a TLS 1.3 connection to port 4460, here with the hybrid
// post-quantum X25519MLKEM768 key exchange preferred. Both sides export two
// keys from the TLS session, and the server hands the client eight
// cookies: those keys, sealed under a key only the servers know. Each NTP
// request then carries a cookie and is authenticated with AES-SIV; the
// reply is authenticated too and brings a fresh cookie. The NTP path keeps
// no per-client state.

const (
	keRecEnd        = 0
	keRecNextProto  = 1
	keRecError      = 2
	keRecAEAD       = 4
	keRecCookie     = 5
	keRecServer     = 6
	keRecPort       = 7
	keCritical      = 0x8000
	protoNTPv4      = 0
	aeadAESSIVCMAC  = 15
	ntsKeyLen       = 32
	cookiesPerKE    = 8
	keMaxRequest    = 1024
	keMaxPerClient  = 16 // concurrent connections from one client
	exporterLabel   = "EXPORTER-network-time-security"
	efUniqueID      = 0x0104
	efCookie        = 0x0204
	efPlaceholder   = 0x0304
	efAuthenticator = 0x0404
)

// cookieKeys seal and open cookies. Keys rotate daily. With a shared seed
// (-nts-cookie-seed), every server in an anycast fleet derives the same
// keys, so a cookie from one node works at any other.
type cookieKeys struct {
	mu   sync.Mutex
	seed []byte // nil: random keys known only to this process
	keys map[uint32]*siv
}

func newCookieKeys(seedFile string) (*cookieKeys, error) {
	ck := &cookieKeys{keys: map[uint32]*siv{}}
	if seedFile != "" {
		fd, err := syscall.Open(seedFile, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(fd), seedFile)
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return nil, errors.New("NTS cookie seed must be a private regular file (0600 or 0400)")
		}
		b, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil {
			return nil, err
		}
		if len(b) > 4096 {
			return nil, errors.New("NTS cookie seed too large")
		}
		if len(b) < 32 {
			return nil, errors.New("the cookie seed file must hold at least 32 random bytes (head -c 64 /dev/urandom > file)")
		}
		ck.seed = b
	}
	return ck, nil
}

func dayOf(t time.Time) uint32 { return uint32(t.Unix() / 86400) }

// key returns the cookie key for a day, or nil if there is none. The day may
// come from a cookie nobody has checked yet, so only today's date decides
// which random keys are made and which are dropped.
func (ck *cookieKeys) key(day, today uint32) *siv {
	ck.mu.Lock()
	defer ck.mu.Unlock()
	if k := ck.keys[day]; k != nil {
		return k
	}
	raw := make([]byte, 32)
	if ck.seed != nil {
		var info [4]byte
		binary.BigEndian.PutUint32(info[:], day)
		raw, _ = hkdf.Key(sha256.New, ck.seed, []byte("zamantp nts cookie key"), string(info[:]), 32)
	} else if day != today {
		return nil // made by an earlier process, or never
	} else {
		rand.Read(raw)
	}
	k, _ := newSIV(raw)
	ck.keys[day] = k
	for d := range ck.keys { // keep today, the two days before and tomorrow
		if d+2 < today || d > today+1 {
			delete(ck.keys, d)
		}
	}
	return k
}

// Cookie layout: day (4) | nonce (16) | AES-SIV(aead (2) | zero (2) | c2s (32) | s2c (32)),
// 104 bytes: cookies must be a multiple of 4 bytes long.
const cookieLen = 4 + 16 + 16 + 4 + 2*ntsKeyLen

func (ck *cookieKeys) seal(c2s, s2c []byte, now time.Time) []byte {
	day := dayOf(now)
	out := make([]byte, 20, cookieLen)
	binary.BigEndian.PutUint32(out, day)
	rand.Read(out[4:20])
	plain := []byte{0, aeadAESSIVCMAC, 0, 0}
	plain = append(append(plain, c2s...), s2c...)
	return append(out, ck.key(day, day).seal(plain, out[:4], out[4:20])...)
}

func (ck *cookieKeys) open(cookie []byte, now time.Time) (c2s, s2c []byte, err error) {
	if len(cookie) != cookieLen {
		return nil, nil, errors.New("bad cookie length")
	}
	day, today := binary.BigEndian.Uint32(cookie), dayOf(now)
	if day > today+1 || day+2 < today {
		return nil, nil, errors.New("cookie key expired")
	}
	k := ck.key(day, today)
	if k == nil {
		return nil, nil, errors.New("no key for this cookie")
	}
	p, err := k.open(cookie[20:], cookie[:4], cookie[4:20])
	if err != nil || len(p) != 4+2*ntsKeyLen || binary.BigEndian.Uint16(p) != aeadAESSIVCMAC {
		return nil, nil, errors.New("bad cookie")
	}
	return p[4 : 4+ntsKeyLen], p[4+ntsKeyLen:], nil
}

// ---------------------------------------------------------------- key establishment

type ntsKE struct {
	cookies   *cookieKeys
	cert      atomic.Pointer[tls.Certificate]
	ntpPort   uint16 // advertised when not 123
	ntpServer string // advertised when set
	pqOnly    bool
	slots     chan struct{}

	mu      sync.Mutex
	clients map[netip.Prefix]int // open connections per client

	sessions, pqSessions, failed atomic.Uint64
}

func (ke *ntsKE) loadCert(certFile, keyFile string) error {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("loading the NTS certificate: %w", err)
	}
	ke.cert.Store(&c)
	return nil
}

func (ke *ntsKE) tlsConfig() *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	if ke.pqOnly {
		groups = []tls.CurveID{tls.X25519MLKEM768}
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: groups,
		NextProtos:       []string{"ntske/1"},
		GetCertificate:   func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return ke.cert.Load(), nil },
	}
}

func (ke *ntsKE) serve(l net.Listener) {
	cfg := ke.tlsConfig()
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		remote, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		client := clientNet(remote.Addr())
		if !ke.enter(client) {
			c.Close()
			continue
		}
		select {
		case ke.slots <- struct{}{}:
			go func() {
				defer func() { c.Close(); <-ke.slots; ke.leave(client) }()
				if err := ke.session(tls.Server(c, cfg)); err != nil {
					ke.failed.Add(1)
				}
			}()
		default:
			c.Close() // busy
			ke.leave(client)
		}
	}
}

// clientNet is what counts as one client: an IPv4 address or an IPv6 /56.
func clientNet(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := 56
	if a.Is4() {
		bits = 32
	}
	p, _ := a.Prefix(bits)
	return p
}

// enter counts a new connection, or returns false if the client has too many.
func (ke *ntsKE) enter(client netip.Prefix) bool {
	ke.mu.Lock()
	defer ke.mu.Unlock()
	if ke.clients[client] >= keMaxPerClient {
		return false
	}
	if ke.clients == nil {
		ke.clients = map[netip.Prefix]int{}
	}
	ke.clients[client]++
	return true
}

func (ke *ntsKE) leave(client netip.Prefix) {
	ke.mu.Lock()
	defer ke.mu.Unlock()
	if ke.clients[client]--; ke.clients[client] == 0 {
		delete(ke.clients, client)
	}
}

func keRecord(typ uint16, body []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

// session runs one key establishment (RFC 8915 section 4).
func (ke *ntsKE) session(c *tls.Conn) error {
	start := time.Now()
	c.SetDeadline(start.Add(3 * time.Second)) // idle connections give up their slot early
	if err := c.Handshake(); err != nil {
		return err
	}
	c.SetDeadline(start.Add(10 * time.Second))
	cs := c.ConnectionState()
	if cs.NegotiatedProtocol != "ntske/1" {
		return errors.New("client did not negotiate ntske/1")
	}

	var protos, aeads []uint16
	var badCritical, sawProto bool
	buf := make([]byte, 0, 256)
	for done := false; !done; {
		var h [4]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return err
		}
		typ, ln := binary.BigEndian.Uint16(h[:]), int(binary.BigEndian.Uint16(h[2:]))
		if len(buf)+4+ln > keMaxRequest {
			return errors.New("request too long")
		}
		body := make([]byte, ln)
		if _, err := io.ReadFull(c, body); err != nil {
			return err
		}
		buf = append(buf, h[:]...)
		list := func() []uint16 {
			var l []uint16
			for i := 0; i+1 < len(body); i += 2 {
				l = append(l, binary.BigEndian.Uint16(body[i:]))
			}
			return l
		}
		switch typ &^ keCritical {
		case keRecEnd:
			done = true
		case keRecNextProto:
			sawProto, protos = true, list()
		case keRecAEAD:
			aeads = list()
		case keRecServer, keRecPort, 3: // hints and warnings from the client: ignored
		default:
			if typ&keCritical != 0 {
				badCritical = true
			}
		}
	}

	var resp []byte
	switch {
	case badCritical:
		resp = keRecord(keCritical|keRecError, []byte{0, 0}) // unrecognized critical record
	case !sawProto || len(protos) == 0:
		resp = keRecord(keCritical|keRecError, []byte{0, 1}) // bad request
	}
	hasNTP, hasSIV := false, false
	for _, p := range protos {
		hasNTP = hasNTP || p == protoNTPv4
	}
	for _, a := range aeads {
		hasSIV = hasSIV || a == aeadAESSIVCMAC
	}
	if resp == nil {
		if !hasNTP {
			// No protocol we support: an empty list says so.
			resp = keRecord(keCritical|keRecNextProto, nil)
		} else if !hasSIV {
			resp = keRecord(keCritical|keRecNextProto, []byte{0, protoNTPv4})
			resp = append(resp, keRecord(keRecAEAD, nil)...)
		} else {
			ctx := []byte{0, protoNTPv4, 0, aeadAESSIVCMAC, 0}
			c2s, err := cs.ExportKeyingMaterial(exporterLabel, ctx, ntsKeyLen)
			if err != nil {
				return err
			}
			ctx[4] = 1
			s2c, err := cs.ExportKeyingMaterial(exporterLabel, ctx, ntsKeyLen)
			if err != nil {
				return err
			}
			resp = keRecord(keCritical|keRecNextProto, []byte{0, protoNTPv4})
			resp = append(resp, keRecord(keCritical|keRecAEAD, []byte{0, aeadAESSIVCMAC})...)
			if ke.ntpServer != "" {
				resp = append(resp, keRecord(keCritical|keRecServer, []byte(ke.ntpServer))...)
			}
			if ke.ntpPort != 0 && ke.ntpPort != 123 {
				resp = append(resp, keRecord(keCritical|keRecPort, binary.BigEndian.AppendUint16(nil, ke.ntpPort))...)
			}
			now := time.Now()
			for i := 0; i < cookiesPerKE; i++ {
				resp = append(resp, keRecord(keRecCookie, ke.cookies.seal(c2s, s2c, now))...)
			}
			ke.sessions.Add(1)
			if cs.CurveID == tls.X25519MLKEM768 {
				ke.pqSessions.Add(1)
			}
		}
	}
	resp = append(resp, keRecord(keCritical|keRecEnd, nil)...)
	_, err := c.Write(resp)
	return err
}

// ---------------------------------------------------------------- NTP extension fields

// ntsRequest holds what the server needs from an NTS-protected request.
type ntsRequest struct {
	uid          []byte // Unique Identifier field, echoed in the reply
	cookie       []byte
	placeholders int
	authStart    int // offset of the authenticator field
	nonce, ct    []byte
}

var errNotNTS = errors.New("no NTS fields")

// parseNTS walks the extension fields after the 48-byte header.
func parseNTS(pkt []byte) (*ntsRequest, error) {
	r := &ntsRequest{authStart: -1}
	off := packetSize
	for off < len(pkt) {
		if len(pkt)-off < 4 {
			return nil, errors.New("truncated extension field")
		}
		typ := binary.BigEndian.Uint16(pkt[off:])
		ln := int(binary.BigEndian.Uint16(pkt[off+2:]))
		if ln < 4 || ln%4 != 0 || off+ln > len(pkt) {
			return nil, errors.New("bad extension field length")
		}
		body := pkt[off+4 : off+ln]
		switch typ {
		case efUniqueID:
			if r.uid != nil || len(body) < 32 {
				return nil, errors.New("bad unique identifier")
			}
			r.uid = pkt[off : off+ln]
		case efCookie:
			if r.cookie != nil {
				return nil, errors.New("more than one cookie")
			}
			r.cookie = body
		case efPlaceholder:
			r.placeholders++
		case efAuthenticator:
			if len(body) < 4 {
				return nil, errors.New("bad authenticator")
			}
			nl, cl := int(binary.BigEndian.Uint16(body)), int(binary.BigEndian.Uint16(body[2:]))
			np := (nl + 3) &^ 3
			cp := (cl + 3) &^ 3
			if nl < 16 || cl < 16 || 4+np+cp > len(body) {
				return nil, errors.New("bad authenticator lengths")
			}
			r.authStart = off
			r.nonce = body[4 : 4+nl]
			r.ct = body[4+np : 4+np+cl]
			if off+ln != len(pkt) {
				return nil, errors.New("authenticator is not the last field")
			}
		}
		off += ln
	}
	if r.uid == nil && r.cookie == nil && r.authStart < 0 {
		return nil, errNotNTS
	}
	if r.uid == nil || r.cookie == nil || r.authStart < 0 {
		return nil, errors.New("incomplete NTS request")
	}
	return r, nil
}

func extField(typ uint16, body []byte) []byte {
	ln := (4 + len(body) + 3) &^ 3
	b := make([]byte, ln)
	binary.BigEndian.PutUint16(b, typ)
	binary.BigEndian.PutUint16(b[2:], uint16(ln))
	copy(b[4:], body)
	return b
}

// ntsKeys are the two keys a client agreed on in key establishment.
type ntsKeys struct{ c2s, s2c []byte }

// authenticate opens the cookie of an NTS request and checks the request
// against the keys inside. It returns nil if either fails.
func (ke *ntsKE) authenticate(req []byte, r *ntsRequest, now time.Time) *ntsKeys {
	c2s, s2c, err := ke.cookies.open(r.cookie, now)
	if err != nil {
		return nil
	}
	k, err := newSIV(c2s)
	if err != nil {
		return nil
	}
	if _, err = k.open(r.ct, req[:r.authStart], r.nonce); err != nil {
		return nil
	}
	return &ntsKeys{c2s, s2c}
}

// ntsReply builds the protected reply to an authenticated request around
// the 48-byte header. The reply is never larger than the request, so it
// cannot be used for amplification. Without keys it returns a NAK (RFC 8915
// 5.7): a "NTSN" kiss echoing the unique identifier, unauthenticated.
func (ke *ntsKE) ntsReply(req []byte, r *ntsRequest, keys *ntsKeys, header []byte, now time.Time) ([]byte, bool) {
	if keys == nil {
		nak := make([]byte, packetSize, packetSize+len(r.uid))
		copy(nak, header)
		nak[0] = nak[0]&^0xC0 | 3<<6
		nak[1] = 0
		copy(nak[12:16], "NTSN")
		return append(nak, r.uid...), false
	}

	// New cookies, one for the one used and one per placeholder, encrypted
	// for the client under the server-to-client key.
	var plain []byte
	for i := 0; i <= r.placeholders && i < cookiesPerKE; i++ {
		plain = append(plain, extField(efCookie, ke.cookies.seal(keys.c2s, keys.s2c, now))...)
	}
	out := append(append([]byte(nil), header...), r.uid...)
	nonce := make([]byte, 16)
	rand.Read(nonce)
	k, _ := newSIV(keys.s2c)
	ct := k.seal(plain, out, nonce)
	body := binary.BigEndian.AppendUint16(nil, uint16(len(nonce)))
	body = binary.BigEndian.AppendUint16(body, uint16(len(ct)))
	body = append(append(body, nonce...), ct...)
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	out = append(out, extField(efAuthenticator, body)...)
	if len(out) > len(req) {
		return nil, false // would amplify: the client sent too few placeholders
	}
	return out, true
}

// ntsStatus is one log line for SIGUSR1.
func (ke *ntsKE) status(authed, naks uint64) string {
	return fmt.Sprintf("NTS: %d key establishments (%d post-quantum), %d failed; %d authenticated replies, %d NAKs",
		ke.sessions.Load(), ke.pqSessions.Load(), ke.failed.Load(), authed, naks)
}
