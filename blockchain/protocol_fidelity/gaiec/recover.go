package gaiec

import (
	"errors"
	"fmt"
	"math/big"

	faithful "c5full/blockchain/protocol_fidelity/schemea_faithful"
)

const step = 1 << (ChunkBits / 2)

// Table is independent of keys and ciphertexts. Time NewTable separately.
type Table struct {
	baby   map[[64]byte]uint32
	stride point
}

func NewTable() *Table {
	t := &Table{baby: make(map[[64]byte]uint32, step)}
	var p point
	for i := uint32(0); i < step; i++ {
		t.baby[p.RawBytes()] = i
		p = add(p, generator)
	}
	t.stride.Neg(&p)
	return t
}

func (t *Table) solve(p point) (*big.Int, error) {
	for j := uint32(0); j < step; j++ {
		if i, ok := t.baby[p.RawBytes()]; ok {
			return new(big.Int).SetUint64(uint64(j)*step + uint64(i)), nil
		}
		p = add(p, t.stride)
	}
	return nil, errors.New("discrete log outside 32-bit interval")
}

// decrypt computes a separate contribution s_i*C0 for every client (Eq. 20).
func (c *Clients) decrypt(a Accepted, t *Table) (*big.Int, error) {
	values := make([]*big.Int, Chunks)
	for j, b := range a.blocks {
		var sum, target point
		for _, s := range c.secrets {
			sum = add(sum, mul(b.c0, s))
		}
		target.Sub(&b.c1, &sum)
		v, err := t.solve(target)
		if err != nil {
			return nil, fmt.Errorf("server %d block %d: %w", a.server, j, err)
		}
		values[j] = v
	}
	z := field.Recombine(values, layout)
	if !scalar(z) {
		return nil, errors.New("noncanonical reconstructed share")
	}
	return z, nil
}

// Recover consumes only previously verified deliveries from this state.
// It decrypts the entire supplied subset and uses its actual server indices.
func (s State) Recover(c *Clients, t *Table, accepted []Accepted) (*big.Int, error) {
	if c == nil || len(c.secrets) == 0 || c.h != s.H || t == nil || len(t.baby) != step {
		return nil, errors.New("missing or mismatched clients/table")
	}
	if s.Threshold < 1 || len(accepted) < s.Threshold || len(accepted) > len(s.CZ) {
		return nil, errors.New("invalid recovery count")
	}
	seen := map[int]bool{}
	for _, a := range accepted {
		if a.server < 1 || a.server > len(s.CZ) || seen[a.server] || a.key != s.H || a.cz != s.CZ[a.server-1] {
			return nil, errors.New("duplicate or mismatched delivery")
		}
		seen[a.server] = true
	}
	shares := make([]*faithful.Share, len(accepted))
	for i, a := range accepted {
		z, err := c.decrypt(a, t)
		if err != nil {
			return nil, err
		}
		shares[i] = &faithful.Share{J: a.server, S: z}
	}
	return faithful.Reconstruct(shares, q)
}
