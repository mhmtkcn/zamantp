package main

import (
	"testing"
	"time"
)

func TestSmears(t *testing.T) {
	for h, want := range map[string]bool{
		"time.google.com": true, "TIME2.google.com.": true, "time.google.com:123": true,
		"169.254.169.123": true, "[fd00:ec2::123]:123": true,
		"pool.ntp.org": false, "time.cloudflare.com": false, "ntp.example": false,
	} {
		if smears(h) != want {
			t.Errorf("smears(%q) = %v", h, !want)
		}
	}
}

func TestPick(t *testing.T) {
	ms := time.Millisecond
	step := &upstream{offset: 2 * ms, delay: 9 * ms}
	smear := &upstream{offset: 600 * ms, delay: 1 * ms} // half way through a smear
	both := []bool{false, true}

	// The smearing server is closer, but disagrees with this (stepping)
	// host's clock: the stepping one must be used.
	if best, d := pick([]*upstream{step, smear}, both, 100*ms); best != step || d < 500*ms {
		t.Fatalf("mixed: picked %+v, disagreement %v", best, d)
	}
	// A host that follows the smear is judged by the smearing server.
	stepOff := &upstream{offset: -600 * ms, delay: 1 * ms}
	smearOn := &upstream{offset: 1 * ms, delay: 9 * ms}
	if best, _ := pick([]*upstream{stepOff, smearOn}, both, 100*ms); best != smearOn {
		t.Fatalf("smearing host: picked %+v", best)
	}
	// No leap second: they agree, and the lowest delay wins.
	a, b := &upstream{offset: 2 * ms, delay: 9 * ms}, &upstream{offset: 3 * ms, delay: 1 * ms}
	if best, d := pick([]*upstream{a, b}, both, 100*ms); best != b || d != 0 {
		t.Fatalf("agreeing: picked %+v, disagreement %v", best, d)
	}
	// One group only: unchanged behaviour, even if it is far off.
	far := &upstream{offset: 600 * ms, delay: 1 * ms}
	if best, _ := pick([]*upstream{nil, far}, both, 100*ms); best != far {
		t.Fatal("single group")
	}
	if best, _ := pick([]*upstream{nil, nil}, both, 100*ms); best != nil {
		t.Fatal("nothing answered")
	}
}
