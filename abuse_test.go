package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// startUDP serves s on a loopback port and returns a client socket.
func startUDP(t *testing.T, s *server) net.Conn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go s.serve(pc.(*net.UDPConn))
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// ask sends one packet and returns the reply, or nil if none came.
func ask(c net.Conn, pkt []byte, wait time.Duration) []byte {
	c.Write(pkt)
	c.SetReadDeadline(time.Now().Add(wait))
	b := make([]byte, 2048)
	n, err := c.Read(b)
	if err != nil {
		return nil
	}
	return b[:n]
}

func plainRequest() []byte {
	p := make([]byte, packetSize)
	p[0] = 4<<3 | 3
	return p
}

func TestForgedCookieDayKeepsKeys(t *testing.T) {
	ck, _ := newCookieKeys("")
	now := time.Now()
	c2s, s2c := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	good := ck.seal(c2s, s2c, now)
	for _, delta := range []int{-2, 1, -2, -1, 1, 0} {
		junk := make([]byte, cookieLen)
		rand.Read(junk)
		binary.BigEndian.PutUint32(junk, uint32(int(dayOf(now))+delta))
		if _, _, err := ck.open(junk, now); err == nil {
			t.Fatal("junk cookie accepted")
		}
		if _, _, err := ck.open(good, now); err != nil {
			t.Fatalf("after a forged cookie dated today%+d, a real one fails: %v", delta, err)
		}
	}
	// Keys still rotate: yesterday's cookie opens, one past its time does not.
	for day := 1; day <= 2; day++ {
		later := now.Add(time.Duration(day) * 24 * time.Hour)
		ck.seal(c2s, s2c, later)
		if _, _, err := ck.open(good, later); err != nil {
			t.Fatalf("cookie refused after %d day(s): %v", day, err)
		}
	}
	later := now.Add(3 * 24 * time.Hour)
	ck.seal(c2s, s2c, later)
	if _, _, err := ck.open(good, later); err == nil || len(ck.keys) > 3 {
		t.Fatalf("expired cookie: err %v, %d keys kept", err, len(ck.keys))
	}
}

func TestRequestBeforeFirstClockCheck(t *testing.T) {
	r := ask(startUDP(t, &server{}), plainRequest(), time.Second)
	if r == nil || r[0]>>6 != 3 || r[1] != 0 {
		t.Fatalf("got %x, want an unsynchronised reply", r)
	}
}

func TestOneClientCannotTakeEveryNTSSlot(t *testing.T) {
	ke, addr, _ := ntsTestServer(t, nil, false)
	var held []net.Conn
	for i := 0; i < 60; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		held = append(held, c)
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(ke.slots); n != 16 {
		t.Fatalf("one address holds %d slots, want 16", n)
	}
	// A client that never starts the handshake is let go well before 10 seconds.
	held[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := held[0].Read(make([]byte, 1)); err == nil {
		t.Fatal("unexpected data")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("an idle connection still holds its slot after 5 seconds")
	}
}

func TestFloodDoesNotSilenceAnAddress(t *testing.T) {
	s := &server{lim: newLimiter(0.001, 1)}
	s.st.Store(&state{stratum: 2})
	c := startUDP(t, s)
	answers, kisses := 0, 0
	for i := 0; i < 400; i++ {
		c.Write(plainRequest())
		time.Sleep(50 * time.Microsecond)
	}
	for {
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		b := make([]byte, 100)
		if _, err := c.Read(b); err != nil {
			break
		}
		if string(b[12:16]) == "RATE" {
			kisses++
		} else {
			answers++
		}
	}
	// About a quarter get through, about an eighth are told to slow down.
	if answers < 60 || answers > 140 || kisses < 20 || kisses > 85 {
		t.Fatalf("%d answers and %d RATE notices for 400 requests over the limit", answers, kisses)
	}
}

func TestFloodDoesNotSilenceNTS(t *testing.T) {
	ke, addr, pool := ntsTestServer(t, nil, false)
	r, err := keClient(addr, pool, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{lim: newLimiter(0.001, 4), nts: ke}
	s.st.Store(&state{stratum: 2})
	for i := 0; i < 20; i++ { // use up the address's budget
		s.lim.allow(netip.MustParseAddr("127.0.0.1"), time.Now().UnixNano())
	}
	c := startUDP(t, s)
	// Signed requests have a budget of their own: the first five all pass.
	for i := 0; i < 5; i++ {
		req, _ := ntsRequestPacket(r.cookies[i], r.c2s, 0)
		if b := ask(c, req, time.Second); b == nil || b[1] != 2 {
			t.Fatalf("signed request %d got %x", i+1, b)
		}
	}
	// It is a limit too: past it, about a quarter are answered, as for anyone.
	req, _ := ntsRequestPacket(r.cookies[5], r.c2s, 0)
	before := s.served.Load()
	for i := 0; i < 200; i++ {
		c.Write(req)
		time.Sleep(50 * time.Microsecond)
	}
	time.Sleep(300 * time.Millisecond)
	if n := s.served.Load() - before; n < 20 || n > 90 {
		t.Fatalf("%d of 200 signed requests over the limit answered", n)
	}
}

// fakeUpstream answers one kind of reply, built from the request time.
func fakeUpstream(t *testing.T, edit func(r []byte, t1 time.Time)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 100)
		for {
			_, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			now := time.Now()
			r := make([]byte, packetSize)
			r[0], r[1] = 4<<3|4, 2
			copy(r[24:32], b[40:48])
			binary.BigEndian.PutUint64(r[32:], ntp64(now))
			binary.BigEndian.PutUint64(r[40:], ntp64(now))
			edit(r, now)
			pc.WriteTo(r, from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestImpossibleUpstreamRepliesAreRefused(t *testing.T) {
	stamp := func(r []byte, off int, at time.Time) { binary.BigEndian.PutUint64(r[off:], ntp64(at)) }
	for _, c := range []struct {
		what string
		ok   bool
		edit func(r []byte, now time.Time)
	}{
		{"honest", true, func([]byte, time.Time) {}},
		{"clock far off, honest delay", true, func(r []byte, now time.Time) {
			stamp(r, 32, now.Add(time.Hour))
			stamp(r, 40, now.Add(time.Hour))
		}},
		{"held longer than the round trip", false, func(r []byte, now time.Time) {
			stamp(r, 32, now.Add(-50*time.Millisecond))
			stamp(r, 40, now.Add(50*time.Millisecond))
		}},
		{"sent before received", false, func(r []byte, now time.Time) { stamp(r, 40, now.Add(-50*time.Millisecond)) }},
		{"stratum 15", false, func(r []byte, _ time.Time) { r[1] = 15 }},
		{"huge root delay", false, func(r []byte, _ time.Time) { binary.BigEndian.PutUint32(r[4:], 60<<16) }},
		{"huge root dispersion", false, func(r []byte, _ time.Time) { binary.BigEndian.PutUint32(r[8:], 0xFFFFFFFF) }},
	} {
		if u, err := query(fakeUpstream(t, c.edit)); (err == nil) != c.ok {
			t.Errorf("%s: got %+v, %v", c.what, u, err)
		}
	}
}

func TestPickFollowsTheMajority(t *testing.T) {
	ms := time.Millisecond
	liar := &upstream{offset: 0, delay: 0}
	a, b := &upstream{offset: 700 * ms, delay: 20 * ms}, &upstream{offset: 705 * ms, delay: 10 * ms}
	for _, order := range [][]*upstream{{liar, a, b}, {a, liar, b}, {a, b, liar}} {
		if best, _ := pick(order, make([]bool, 3), 100*ms); best != b {
			t.Fatalf("picked %+v, want the closest of the two that agree", best)
		}
	}
}
