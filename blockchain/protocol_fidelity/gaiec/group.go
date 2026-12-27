// Package gaiec is an experimental secp256k1 instantiation of Gai et al.
// It is independent of the authors and of the legacy MODP profiles.
package gaiec

import (
	"encoding/hex"
	"errors"
	"io"
	"math/big"

	faithful "c5full/blockchain/protocol_fidelity/schemea_faithful"
	ec "github.com/consensys/gnark-crypto/ecc/secp256k1"
	"github.com/consensys/gnark-crypto/ecc/secp256k1/fr"
)

const (
	Profile   = "Gai-EC"
	ChunkBits = 32
	Chunks    = 8
)

var (
	q            = fr.Modulus()
	_, generator = ec.Generators()
	// Only the field arithmetic and integer partition methods of Group are used.
	field  = faithful.Group{ExpMod: q}
	layout = faithful.ElGamalConfig{K: Chunks * ChunkBits, ChunkBits: ChunkBits}
)

type point = ec.G1Affine

// Point is the lowercase hex encoding of RawBytes (x || y, 32 bytes each).
// The identity is valid in sums and ciphertexts, but never as a public key.
type Point string

func encode(p point) Point {
	b := p.RawBytes()
	return Point(hex.EncodeToString(b[:]))
}

func (s Point) decode() (point, error) {
	var p point
	if len(s) != 2*ec.SizeOfG1AffineUncompressed {
		return p, errors.New("bad point width")
	}
	b, err := hex.DecodeString(string(s))
	if err != nil {
		return p, err
	}
	if _, err = p.SetBytes(b); err != nil || encode(p) != s {
		return point{}, errors.New("invalid or noncanonical point")
	}
	return p, nil
}

func (s Point) key() (point, error) {
	p, err := s.decode()
	if err != nil || p.IsInfinity() {
		return point{}, errors.New("invalid Gai-EC key")
	}
	return p, nil
}

func scalar(x *big.Int) bool              { return x != nil && x.Sign() >= 0 && x.Cmp(q) < 0 }
func base(x *big.Int) (p point)           { p.ScalarMultiplicationBase(x); return }
func mul(a point, x *big.Int) (p point)   { p.ScalarMultiplication(&a, x); return }
func add(a, b point) (p point)            { p.Add(&a, &b); return }
func commit(h point, v, r *big.Int) point { return add(base(v), mul(h, r)) }
func weight(j int) *big.Int               { return new(big.Int).Lsh(big.NewInt(1), uint(ChunkBits*j)) }

// Clients simulates independent clients in one process. No aggregate secret
// is used for encryption or recovery.
type Clients struct {
	secrets []*big.Int
	h       Point
}

func NewClients(m int, r io.Reader) (*Clients, error) {
	if m < 1 || r == nil {
		return nil, errors.New("invalid client configuration")
	}
	c := &Clients{secrets: make([]*big.Int, m)}
	var sum point
	for i := range c.secrets {
		x, err := faithful.RandScalar(q, r)
		if err != nil {
			return nil, err
		}
		c.secrets[i] = x
		sum = add(sum, base(x))
	}
	if sum.IsInfinity() {
		return nil, errors.New("identity joint key")
	}
	c.h = encode(sum)
	return c, nil
}
func (c *Clients) PublicKey() Point { return c.h }
