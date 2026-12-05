package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
)

// ---------------------------------------------------------------- AES-SIV

// AEAD_AES_SIV_CMAC_256 (RFC 5297), the algorithm NTS uses. It is not in
// the Go standard library, so it is built here from AES, CMAC (RFC 4493)
// and CTR, and checked against the test vectors of both RFCs.
//
// The 32-byte key is two AES-128 keys: the first for S2V (the CMAC-based
// synthetic IV that doubles as the tag), the second for CTR encryption.

type siv struct {
	mac, ctr cipher.Block
	k1, k2   [16]byte // CMAC subkeys
}

var errOpen = errors.New("aes-siv: authentication failed")

func newSIV(key []byte) (*siv, error) {
	if len(key) != 32 {
		return nil, errors.New("aes-siv: key must be 32 bytes")
	}
	mac, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	ctr, err := aes.NewCipher(key[16:])
	if err != nil {
		return nil, err
	}
	s := &siv{mac: mac, ctr: ctr}
	var l [16]byte
	mac.Encrypt(l[:], l[:])
	s.k1 = dbl(l)
	s.k2 = dbl(s.k1)
	return s, nil
}

// dbl is multiplication by x in GF(2^128).
func dbl(b [16]byte) [16]byte {
	var out [16]byte
	carry := b[0] >> 7
	for i := 0; i < 15; i++ {
		out[i] = b[i]<<1 | b[i+1]>>7
	}
	out[15] = b[15] << 1
	out[15] ^= 0x87 * carry
	return out
}

// cmac is AES-CMAC (RFC 4493) with the S2V key.
func (s *siv) cmac(msg []byte) [16]byte {
	var x [16]byte
	n := (len(msg) + 15) / 16
	complete := n > 0 && len(msg)%16 == 0
	if n == 0 {
		n = 1
	}
	for i := 0; i < n-1; i++ {
		subtle.XORBytes(x[:], x[:], msg[i*16:i*16+16])
		s.mac.Encrypt(x[:], x[:])
	}
	var last [16]byte
	rest := msg[(n-1)*16:]
	if complete {
		copy(last[:], rest)
		subtle.XORBytes(last[:], last[:], s.k1[:])
	} else {
		copy(last[:], rest)
		last[len(rest)] = 0x80
		subtle.XORBytes(last[:], last[:], s.k2[:])
	}
	subtle.XORBytes(x[:], x[:], last[:])
	s.mac.Encrypt(x[:], x[:])
	return x
}

// s2v turns the associated data, nonce and plaintext into the synthetic IV.
func (s *siv) s2v(parts ...[]byte) [16]byte {
	var zero [16]byte
	d := s.cmac(zero[:])
	for _, p := range parts[:len(parts)-1] {
		d = dbl(d)
		m := s.cmac(p)
		subtle.XORBytes(d[:], d[:], m[:])
	}
	last := parts[len(parts)-1]
	var t []byte
	if len(last) >= 16 {
		t = append([]byte(nil), last...)
		subtle.XORBytes(t[len(t)-16:], t[len(t)-16:], d[:])
	} else {
		d = dbl(d)
		var p [16]byte
		copy(p[:], last)
		p[len(last)] = 0x80
		subtle.XORBytes(p[:], p[:], d[:])
		t = p[:]
	}
	return s.cmac(t)
}

func (s *siv) xorStream(v [16]byte, dst, src []byte) {
	q := v
	q[8] &= 0x7f // clear bits 63 and 31 of the counter (RFC 5297 2.5)
	q[12] &= 0x7f
	cipher.NewCTR(s.ctr, q[:]).XORKeyStream(dst, src)
}

// seal returns the 16-byte tag followed by the ciphertext. ad may be several
// strings; the nonce, if any, is passed as the last of them.
func (s *siv) seal(plaintext []byte, ad ...[]byte) []byte {
	v := s.s2v(append(ad, plaintext)...)
	out := make([]byte, 16+len(plaintext))
	copy(out, v[:])
	s.xorStream(v, out[16:], plaintext)
	return out
}

func (s *siv) open(ciphertext []byte, ad ...[]byte) ([]byte, error) {
	if len(ciphertext) < 16 {
		return nil, errOpen
	}
	var v [16]byte
	copy(v[:], ciphertext)
	p := make([]byte, len(ciphertext)-16)
	s.xorStream(v, p, ciphertext[16:])
	t := s.s2v(append(ad, p)...)
	if subtle.ConstantTimeCompare(t[:], v[:]) != 1 {
		return nil, errOpen
	}
	return p, nil
}
