package main

import (
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// RFC 4493 section 4.
func TestCMAC(t *testing.T) {
	key := unhex("2b7e1516 28aed2a6 abf71588 09cf4f3c")
	b, _ := aes.NewCipher(key)
	s := &siv{mac: b}
	var l [16]byte
	b.Encrypt(l[:], l[:])
	s.k1 = dbl(l)
	s.k2 = dbl(s.k1)
	if hex.EncodeToString(s.k1[:]) != "fbeed618357133667c85e08f7236a8de" {
		t.Fatalf("K1 %x", s.k1)
	}
	msg := unhex("6bc1bee2 2e409f96 e93d7e11 7393172a ae2d8a57 1e03ac9c 9eb76fac 45af8e51 30c81c46 a35ce411 e5fbc119 1a0a52ef f69f2445 df4f9b17 ad2b417b e66c3710")
	for _, c := range []struct {
		n    int
		want string
	}{
		{0, "bb1d6929e95937287fa37d129b756746"},
		{16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{40, "dfa66747de9ae63030ca32611497c827"},
		{64, "51f0bebf7e3b9d92fc49741779363cfe"},
	} {
		got := s.cmac(msg[:c.n])
		if hex.EncodeToString(got[:]) != c.want {
			t.Errorf("CMAC of %d bytes: %x, want %s", c.n, got, c.want)
		}
	}
}

// RFC 5297 appendix A.1 (deterministic) and A.2 (nonce-based).
func TestSIVVectors(t *testing.T) {
	s, _ := newSIV(unhex("fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0 f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff"))
	ad := unhex("10111213 14151617 18191a1b 1c1d1e1f 20212223 24252627")
	pt := unhex("11223344 55667788 99aabbcc ddee")
	want := unhex("85632d07 c6e8f37f 950acd32 0a2ecc93 40c02b96 90c4dc04 daef7f6a fe5c")
	if got := s.seal(pt, ad); !bytes.Equal(got, want) {
		t.Fatalf("A.1 seal: %x", got)
	}
	if got, err := s.open(want, ad); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("A.1 open: %x %v", got, err)
	}

	s, _ = newSIV(unhex("7f7e7d7c 7b7a7978 77767574 73727170 40414243 44454647 48494a4b 4c4d4e4f"))
	ad1 := unhex("00112233 44556677 8899aabb ccddeeff deaddada deaddada ffeeddcc bbaa9988 77665544 33221100")
	ad2 := unhex("10203040 50607080 90a0")
	nonce := unhex("09f91102 9d74e35b d84156c5 635688c0")
	pt = unhex("74686973 20697320 736f6d65 20706c61 696e7465 78742074 6f20656e 63727970 74207573 696e6720 5349562d 414553")
	want = unhex("7bdb6e3b 432667eb 06f4d14b ff2fbd0f cb900f2f ddbe4043 26601965 c889bf17 dba77ceb 094fa663 b7a3f748 ba8af829 ea64ad54 4a272e9c 485b62a3 fd5c0d")
	if got := s.seal(pt, ad1, ad2, nonce); !bytes.Equal(got, want) {
		t.Fatalf("A.2 seal: %x", got)
	}
	if got, err := s.open(want, ad1, ad2, nonce); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("A.2 open: %x %v", got, err)
	}
	// Any change to tag, ciphertext, associated data or nonce must fail.
	for i := range want {
		bad := append([]byte(nil), want...)
		bad[i] ^= 1
		if _, err := s.open(bad, ad1, ad2, nonce); err == nil {
			t.Fatalf("flipped byte %d accepted", i)
		}
	}
	if _, err := s.open(want, ad1, ad2, unhex("09f91102 9d74e35b d84156c5 635688c1")); err == nil {
		t.Fatal("wrong nonce accepted")
	}
	if _, err := s.open(want[:15], nonce); err == nil {
		t.Fatal("short input accepted")
	}
}

func FuzzSIVOpen(f *testing.F) {
	s, _ := newSIV(make([]byte, 32))
	f.Add([]byte("0123456789abcdef0123"), []byte("nonce"))
	f.Fuzz(func(t *testing.T, ct, nonce []byte) {
		if p, err := s.open(ct, nonce); err == nil {
			if !bytes.Equal(s.seal(p, nonce), ct) {
				t.Fatal("open accepted something seal would not produce")
			}
		}
	})
}
