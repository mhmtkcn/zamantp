package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func ntsTestServer(t *testing.T, seed []byte, pqOnly bool) (*ntsKE, string, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zamantp test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	kd, _ := x509.MarshalECPrivateKey(k)
	dir := t.TempDir()
	cf, kf, sf := filepath.Join(dir, "c"), filepath.Join(dir, "k"), ""
	os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	if seed != nil {
		sf = filepath.Join(dir, "seed")
		os.WriteFile(sf, seed, 0o600)
	}
	ck, err := newCookieKeys(sf)
	if err != nil {
		t.Fatal(err)
	}
	ke := &ntsKE{cookies: ck, ntpPort: 1234, pqOnly: pqOnly, slots: make(chan struct{}, 256)}
	if err := ke.loadCert(cf, kf); err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go ke.serve(l)
	pool := x509.NewCertPool()
	c, _ := x509.ParseCertificate(der)
	pool.AddCert(c)
	return ke, l.Addr().String(), pool
}

type keResult struct {
	c2s, s2c []byte
	cookies  [][]byte
	port     uint16
	group    tls.CurveID
	records  map[uint16][]byte
}

// keClient runs NTS-KE like a client would.
func keClient(addr string, pool *x509.CertPool, groups []tls.CurveID, req []byte) (*keResult, error) {
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, NextProtos: []string{"ntske/1"}, CurvePreferences: groups})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if req == nil {
		req = keRecord(keCritical|keRecNextProto, []byte{0, 0})
		req = append(req, keRecord(keRecAEAD, []byte{0, 15})...)
		req = append(req, keRecord(keCritical|keRecEnd, nil)...)
	}
	c.Write(req)
	resp, err := io.ReadAll(c)
	if err != nil {
		return nil, err
	}
	r := &keResult{group: c.ConnectionState().CurveID, records: map[uint16][]byte{}}
	for len(resp) >= 4 {
		typ, ln := binary.BigEndian.Uint16(resp), int(binary.BigEndian.Uint16(resp[2:]))
		body := resp[4 : 4+ln]
		resp = resp[4+ln:]
		r.records[typ&^keCritical] = body
		switch typ &^ keCritical {
		case keRecCookie:
			r.cookies = append(r.cookies, body)
		case keRecPort:
			r.port = binary.BigEndian.Uint16(body)
		}
	}
	cs := c.ConnectionState()
	ctx := []byte{0, 0, 0, 15, 0}
	r.c2s, _ = cs.ExportKeyingMaterial(exporterLabel, ctx, 32)
	ctx[4] = 1
	r.s2c, _ = cs.ExportKeyingMaterial(exporterLabel, ctx, 32)
	return r, nil
}

// ntsRequestPacket builds an authenticated NTP request with n placeholders.
func ntsRequestPacket(cookie, c2s []byte, placeholders int) (pkt, uid []byte) {
	pkt = make([]byte, packetSize)
	pkt[0] = 4<<3 | 3
	rand.Read(pkt[40:48])
	uid = make([]byte, 32)
	rand.Read(uid)
	pkt = append(pkt, extField(efUniqueID, uid)...)
	pkt = append(pkt, extField(efCookie, cookie)...)
	for i := 0; i < placeholders; i++ {
		pkt = append(pkt, extField(efPlaceholder, make([]byte, len(cookie)))...)
	}
	nonce := make([]byte, 16)
	rand.Read(nonce)
	k, _ := newSIV(c2s)
	ct := k.seal(nil, pkt, nonce)
	body := binary.BigEndian.AppendUint16(nil, 16)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ct)))
	body = append(append(body, nonce...), ct...)
	return append(pkt, extField(efAuthenticator, body)...), uid
}

func TestNTSKeyEstablishmentPostQuantum(t *testing.T) {
	_, addr, pool := ntsTestServer(t, nil, false)
	r, err := keClient(addr, pool, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.group != tls.X25519MLKEM768 {
		t.Fatalf("key exchange %v, want X25519MLKEM768", r.group)
	}
	if len(r.cookies) != 8 || len(r.cookies[0]) != cookieLen || len(r.cookies[0])%4 != 0 || r.port != 1234 {
		t.Fatalf("%d cookies of %d bytes, port %d", len(r.cookies), len(r.cookies[0]), r.port)
	}
	if !bytes.Equal(r.records[keRecAEAD], []byte{0, 15}) || !bytes.Equal(r.records[keRecNextProto], []byte{0, 0}) {
		t.Fatalf("negotiation records: %x", r.records)
	}
	if r, err := keClient(addr, pool, []tls.CurveID{tls.X25519}, nil); err != nil || r.group != tls.X25519 || len(r.cookies) != 8 {
		t.Fatalf("classical client should still be served: %v", err)
	}
	// Unknown critical record: error 0. No AEAD we know: empty AEAD record.
	bad := append(keRecord(keCritical|99, nil), keRecord(keCritical|keRecEnd, nil)...)
	if r, _ := keClient(addr, pool, nil, append(keRecord(keCritical|keRecNextProto, []byte{0, 0}), bad...)); !bytes.Equal(r.records[keRecError], []byte{0, 0}) || len(r.cookies) != 0 {
		t.Fatalf("unknown critical record: %x", r.records)
	}
	noSIV := append(keRecord(keCritical|keRecNextProto, []byte{0, 0}), keRecord(keRecAEAD, []byte{0, 1})...)
	if r, _ := keClient(addr, pool, nil, append(noSIV, keRecord(keCritical|keRecEnd, nil)...)); len(r.records[keRecAEAD]) != 0 || len(r.cookies) != 0 {
		t.Fatalf("no common AEAD: %x", r.records)
	}

	_, addr2, pool2 := ntsTestServer(t, nil, true)
	if _, err := keClient(addr2, pool2, []tls.CurveID{tls.X25519}, nil); err == nil {
		t.Fatal("pq-only served a classical client")
	}
	if r, err := keClient(addr2, pool2, nil, nil); err != nil || len(r.cookies) != 8 {
		t.Fatalf("pq-only refused a post-quantum client: %v", err)
	}
}

func TestNTSPackets(t *testing.T) {
	ke, addr, pool := ntsTestServer(t, nil, false)
	r, err := keClient(addr, pool, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, packetSize)
	header[0] = 4<<3 | 4
	header[1] = 2
	now := time.Now()

	req, uid := ntsRequestPacket(r.cookies[0], r.c2s, 2)
	p, err := parseNTS(req)
	if err != nil {
		t.Fatal(err)
	}
	reply, ok := ke.ntsReply(req, p, ke.authenticate(req, p, now), header, now)
	if !ok || len(reply) > len(req) {
		t.Fatalf("authenticated reply: ok %v, %d bytes for a %d-byte request", ok, len(reply), len(req))
	}
	// The client's view: unique ID echoed, authenticator valid, 3 cookies inside.
	rp, err := parseNTS(append(append([]byte(nil), reply[:packetSize+len(extField(efUniqueID, uid))]...), reply[packetSize+36:]...))
	if err == nil && rp.cookie != nil {
		t.Fatal("reply should carry no cleartext cookie")
	}
	if !bytes.Equal(reply[packetSize+4:packetSize+36], uid) {
		t.Fatal("unique identifier not echoed")
	}
	authStart := packetSize + 36
	body := reply[authStart+4:]
	nl, cl := int(binary.BigEndian.Uint16(body)), int(binary.BigEndian.Uint16(body[2:]))
	k, _ := newSIV(r.s2c)
	plain, err := k.open(body[4+nl:4+nl+cl], reply[:authStart], body[4:4+nl])
	if err != nil {
		t.Fatalf("reply does not authenticate under the server-to-client key: %v", err)
	}
	n := 0
	for len(plain) >= 4 {
		if binary.BigEndian.Uint16(plain) == efCookie {
			n++
		}
		plain = plain[binary.BigEndian.Uint16(plain[2:]):]
	}
	if n != 3 {
		t.Fatalf("got %d fresh cookies, want 3 (one plus two placeholders)", n)
	}

	// Tampering with the header after the client signed it: NAK.
	bad := append([]byte(nil), req...)
	bad[45] ^= 1
	p, _ = parseNTS(bad)
	if nak, ok := ke.ntsReply(bad, p, ke.authenticate(bad, p, now), header, now); ok || string(nak[12:16]) != "NTSN" || nak[0]>>6 != 3 || !bytes.Contains(nak, uid) {
		t.Fatal("tampered request not answered with an NTSN kiss")
	}
	// A forged cookie: NAK too.
	forged := append([]byte(nil), r.cookies[1]...)
	forged[30] ^= 1
	req2, _ := ntsRequestPacket(forged, r.c2s, 0)
	p, _ = parseNTS(req2)
	if _, ok := ke.ntsReply(req2, p, ke.authenticate(req2, p, now), header, now); ok {
		t.Fatal("forged cookie accepted")
	}
	// Plain NTP and broken extension fields.
	if _, err := parseNTS(make([]byte, 48)); err != errNotNTS {
		t.Fatal("plain packet taken for NTS")
	}
	for _, b := range [][]byte{append(make([]byte, 48), 1, 4, 0, 3), append(make([]byte, 48), 1, 4, 0, 200)} {
		if _, err := parseNTS(b); err == nil {
			t.Fatalf("bad field accepted: %x", b[48:])
		}
	}
}

func TestNTSCookiesAcrossFleet(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 64)
	a, _ := newCookieKeys(writeTemp(t, seed))
	b, _ := newCookieKeys(writeTemp(t, seed))
	other, _ := newCookieKeys(writeTemp(t, bytes.Repeat([]byte{8}, 64)))
	now := time.Now()
	c2s, s2c := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	ck := a.seal(c2s, s2c, now)
	if x, y, err := b.open(ck, now.Add(36*time.Hour)); err != nil || !bytes.Equal(x, c2s) || !bytes.Equal(y, s2c) {
		t.Fatalf("a cookie from one server must open at another with the same seed: %v", err)
	}
	if _, _, err := other.open(ck, now); err == nil {
		t.Fatal("a server with another seed opened the cookie")
	}
	if _, _, err := b.open(ck, now.Add(4*24*time.Hour)); err == nil {
		t.Fatal("a cookie four days old was accepted")
	}
	if _, err := newCookieKeys(writeTemp(t, []byte("short"))); err == nil {
		t.Fatal("a short seed was accepted")
	}
}

func writeTemp(t *testing.T, b []byte) string {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, b, 0o600)
	return p
}

func FuzzParseNTS(f *testing.F) {
	pkt, _ := ntsRequestPacket(make([]byte, cookieLen), make([]byte, 32), 1)
	f.Add(pkt)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= packetSize {
			parseNTS(b)
		}
	})
}

func TestCookieSeedPermissions(t *testing.T) {
	p := writeTemp(t, bytes.Repeat([]byte{1}, 32))
	if _, e := newCookieKeys(p); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := newCookieKeys(p); e == nil {
		t.Fatal("accepted readable seed")
	}
	if e := os.Chmod(p, 0600); e != nil {
		t.Fatal(e)
	}
	link := p + ".link"
	if e := os.Symlink(p, link); e != nil {
		t.Fatal(e)
	}
	if _, e := newCookieKeys(link); e == nil {
		t.Fatal("accepted symlink")
	}
}
