package gaiec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"

	faithful "c5full/blockchain/protocol_fidelity/schemea_faithful"
)

// Opening is server-private. Only Delivery is submitted.
type Opening struct {
	Server   int
	Z, Blind *big.Int
}
type Delivery struct {
	Server int
	Blocks []Block
}
type Block struct {
	C0, C1, A0, A1 Point
	D, F           string // canonical 32-byte response scalars in hex
}

func challenge(h, c0, c1, a0, a1 point) *big.Int {
	hash := sha256.New()
	hash.Write([]byte("Gai-EC/secp256k1/ZKPoC/v1"))
	for _, p := range []point{c0, c1, a0, a1, generator, h} {
		b := p.RawBytes()
		hash.Write(b[:])
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(hash.Sum(nil)), q)
}

func response(nonce, c, witness *big.Int) string {
	x := new(big.Int).Mul(c, witness)
	x.Add(x, nonce).Mod(x, q)
	return fmt.Sprintf("%064x", x)
}

func parseResponse(s string) (*big.Int, error) {
	if len(s) != 64 {
		return nil, errors.New("bad response width")
	}
	b, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(b) != s {
		return nil, errors.New("bad response encoding")
	}
	x := new(big.Int).SetBytes(b)
	if !scalar(x) {
		return nil, errors.New("response outside scalar field")
	}
	return x, nil
}

func proveBlock(h point, v, l *big.Int, r io.Reader) (Block, error) {
	a, err := faithful.RandScalar(q, r)
	if err != nil {
		return Block{}, err
	}
	b, err := faithful.RandScalar(q, r)
	if err != nil {
		return Block{}, err
	}
	c0, c1 := base(l), commit(h, v, l)
	a0, a1 := base(b), commit(h, a, b)
	c := challenge(h, c0, c1, a0, a1)
	return Block{encode(c0), encode(c1), encode(a0), encode(a1), response(a, c, v), response(b, c, l)}, nil
}

// Encrypt implements Algorithm 1 and produces all eight proofs (Eq. 13).
func Encrypt(key Point, o Opening, r io.Reader) (Delivery, error) {
	h, err := key.key()
	if err != nil {
		return Delivery{}, err
	}
	if o.Server < 1 || !scalar(o.Z) || !scalar(o.Blind) || r == nil {
		return Delivery{}, errors.New("invalid opening or randomness")
	}
	var l [Chunks]*big.Int
	l[0] = new(big.Int).Set(o.Blind)
	for j := 1; j < Chunks; j++ {
		l[j], err = faithful.RandScalar(q, r)
		if err != nil {
			return Delivery{}, err
		}
		l[0].Sub(l[0], new(big.Int).Mul(weight(j), l[j]))
	}
	l[0].Mod(l[0], q)
	d := Delivery{o.Server, make([]Block, Chunks)}
	for j, v := range field.Split(o.Z, layout) {
		d.Blocks[j], err = proveBlock(h, v, l[j], r)
		if err != nil {
			return Delivery{}, err
		}
	}
	return d, nil
}

type ciphertext struct{ c0, c1 point }

// This is a proof of representation, with no range statement.
func (b Block) verify(h point) (ciphertext, error) {
	var pts [4]point
	for i, s := range []Point{b.C0, b.C1, b.A0, b.A1} {
		p, err := s.decode()
		if err != nil {
			return ciphertext{}, err
		}
		pts[i] = p
	}
	d, err := parseResponse(b.D)
	if err != nil {
		return ciphertext{}, err
	}
	f, err := parseResponse(b.F)
	if err != nil {
		return ciphertext{}, err
	}
	c0, c1, a0, a1 := pts[0], pts[1], pts[2], pts[3]
	c := challenge(h, c0, c1, a0, a1)
	if base(f) != add(a0, mul(c0, c)) || commit(h, d, f) != add(a1, mul(c1, c)) {
		return ciphertext{}, errors.New("invalid ZKPoC")
	}
	return ciphertext{c0, c1}, nil
}

// Accepted is a local verification result. Persist Delivery for later retrieval.
type Accepted struct {
	server  int
	key, cz Point
	blocks  [Chunks]ciphertext
}

// State is derived from the registered trace, never supplied by a delivery.
type State struct {
	H         Point
	Threshold int
	CZ        []Point
}

func (s State) Verify(d Delivery) (Accepted, error) {
	if s.Threshold < 1 || s.Threshold > len(s.CZ) || d.Server < 1 || d.Server > len(s.CZ) || len(d.Blocks) != Chunks {
		return Accepted{}, errors.New("invalid state or delivery shape")
	}
	h, err := s.H.key()
	if err != nil {
		return Accepted{}, err
	}
	expected, err := s.CZ[d.Server-1].decode()
	if err != nil {
		return Accepted{}, err
	}
	out := Accepted{server: d.Server, key: s.H, cz: s.CZ[d.Server-1]}
	var sum point
	for j, b := range d.Blocks {
		ct, err := b.verify(h)
		if err != nil {
			return Accepted{}, fmt.Errorf("block %d: %w", j, err)
		}
		out.blocks[j] = ct
		sum = add(sum, mul(ct.c1, weight(j)))
	}
	if sum != expected {
		return Accepted{}, errors.New("Eq. 18 commitment mismatch")
	}
	return out, nil
}
