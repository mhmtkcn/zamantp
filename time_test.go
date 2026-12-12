package main

import (
	"testing"
	"time"
)

func TestNTPTimestampRoundTrip(t *testing.T) {
	for _, at := range []time.Time{
		time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Unix(0, 0),
		time.Date(2026, 12, 12, 12, 0, 0, 123456789, time.UTC),
		time.Date(2036, 2, 7, 6, 28, 15, 999999999, time.UTC),
		time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC),
		time.Date(2100, 1, 1, 0, 0, 0, 500000000, time.UTC),
	} {
		t.Run(at.UTC().Format(time.RFC3339Nano), func(t *testing.T) {
			got := fromNTP64(ntp64(at), at)
			if diff := got.Sub(at); diff < -time.Nanosecond || diff > time.Nanosecond {
				t.Fatalf("timestamp round trip differs by %v", diff)
			}
		})
	}
}

func TestNTPEraRollover(t *testing.T) {
	at := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)
	if got := ntp64(at); got != 0 {
		t.Fatalf("rollover timestamp = %d, want 0", got)
	}
	if got := fromNTP64(0, at); !got.Equal(at) {
		t.Fatalf("decoded rollover = %v, want %v", got, at)
	}
}

func TestNTPShortFormat(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want uint32
	}{
		{0, 0},
		{time.Second, 65536},
		{1500 * time.Millisecond, 98304},
		{-1500 * time.Millisecond, 98304},
		{65536 * time.Second, 0xFFFFFFFF},
		{100 * time.Hour, 0xFFFFFFFF},
		{-(100 * time.Hour), 0xFFFFFFFF},
		{time.Duration(-1 << 63), 0xFFFFFFFF},
		{time.Duration(1<<63 - 1), 0xFFFFFFFF},
	} {
		if got := short32(tc.d); got != tc.want {
			t.Errorf("short32(%v) = %#x, want %#x", tc.d, got, tc.want)
		}
	}
	if got := fromShort32(98304); got != 1500*time.Millisecond {
		t.Errorf("decoded duration = %v, want 1.5s", got)
	}
}
