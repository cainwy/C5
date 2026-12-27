package gaiec

import (
	"fmt"
	"io"
	"math/big"

	faithful "c5full/blockchain/protocol_fidelity/schemea_faithful"
)

// EncryptTimed runs Encrypt and returns its high-resolution elapsed time.
func EncryptTimed(h Point, opening Opening, r io.Reader) (Delivery, int64, error) {
	t0 := nowNS()
	d, err := Encrypt(h, opening, r)
	return d, nowNS() - t0, err
}

// BSGSEntries is the number of baby steps held by a precomputed Table.
const BSGSEntries = step

// ScalarOrderHex returns the lowercase 32-byte hex encoding of the secp256k1
// scalar field order used by Gai-EC shares, responses and commitments.
func ScalarOrderHex() string { return fmt.Sprintf("%064x", q) }

// BasePointHex returns the lowercase 64-byte x||y encoding of the standard
// secp256k1 generator.
func BasePointHex() string { return string(encode(generator)) }

// ValidatePointHex checks canonical point encoding (identity allowed).
func ValidatePointHex(s string) error {
	_, err := Point(s).decode()
	return err
}

// ValidateKeyHex checks a canonical non-identity public key encoding.
func ValidateKeyHex(s string) error {
	_, err := Point(s).key()
	return err
}

// VerifyTimings splits verification into block ZKPoC checks (including point
// and response decoding) and the Eq. 18 weighted commitment check.
type VerifyTimings struct {
	ZKPoCNS      int64 `json:"zkpoc_verify_ns"`
	CommitmentNS int64 `json:"commitment_verify_ns"`
	TotalNS      int64 `json:"total_ns"`
}

// VerifyStaged performs the same checks as Verify and additionally returns
// stage timings. It calls the existing Block.verify implementation unchanged.
func (s State) VerifyStaged(d Delivery) (Accepted, VerifyTimings, error) {
	var tm VerifyTimings
	start := nowNS()
	if s.Threshold < 1 || s.Threshold > len(s.CZ) || d.Server < 1 || d.Server > len(s.CZ) || len(d.Blocks) != Chunks {
		return Accepted{}, tm, fmt.Errorf("invalid state or delivery shape")
	}
	h, err := s.H.key()
	if err != nil {
		return Accepted{}, tm, err
	}
	expected, err := s.CZ[d.Server-1].decode()
	if err != nil {
		return Accepted{}, tm, err
	}
	out := Accepted{server: d.Server, key: s.H, cz: s.CZ[d.Server-1]}
	var sum point
	for j, b := range d.Blocks {
		t0 := nowNS()
		ct, err := b.verify(h)
		tm.ZKPoCNS += nowNS() - t0
		if err != nil {
			return Accepted{}, tm, fmt.Errorf("block %d: %w", j, err)
		}
		out.blocks[j] = ct
		t1 := nowNS()
		sum = add(sum, mul(ct.c1, weight(j)))
		tm.CommitmentNS += nowNS() - t1
	}
	t2 := nowNS()
	if sum != expected {
		return Accepted{}, tm, fmt.Errorf("Eq. 18 commitment mismatch")
	}
	tm.CommitmentNS += nowNS() - t2
	tm.TotalNS = nowNS() - start
	return out, tm, nil
}

// RecoverTimings splits Eq. 20 chunk decryption, bounded discrete-log recovery
// and Eq. 22 threshold reconstruction.
type RecoverTimings struct {
	ChunkDecryptNS int64 `json:"chunk_decrypt_ns"`
	DLogNS         int64 `json:"dlog_ns"`
	ReconstructNS  int64 `json:"reconstruct_ns"`
	TotalNS        int64 `json:"total_ns"`
}

// RecoverStaged performs the same checks and arithmetic as Recover and
// additionally returns stage timings.
func (s State) RecoverStaged(c *Clients, t *Table, accepted []Accepted) (*big.Int, RecoverTimings, error) {
	var tm RecoverTimings
	start := nowNS()
	if c == nil || len(c.secrets) == 0 || c.h != s.H || t == nil || len(t.baby) != step {
		return nil, tm, fmt.Errorf("missing or mismatched clients/table")
	}
	if s.Threshold < 1 || len(accepted) < s.Threshold || len(accepted) > len(s.CZ) {
		return nil, tm, fmt.Errorf("invalid recovery count")
	}
	seen := map[int]bool{}
	for _, a := range accepted {
		if a.server < 1 || a.server > len(s.CZ) || seen[a.server] || a.key != s.H || a.cz != s.CZ[a.server-1] {
			return nil, tm, fmt.Errorf("duplicate or mismatched delivery")
		}
		seen[a.server] = true
	}
	shares := make([]*faithful.Share, len(accepted))
	for i, a := range accepted {
		values := make([]*big.Int, Chunks)
		for j, b := range a.blocks {
			var sum, target point
			t0 := nowNS()
			for _, sec := range c.secrets {
				sum = add(sum, mul(b.c0, sec))
			}
			target.Sub(&b.c1, &sum)
			tm.ChunkDecryptNS += nowNS() - t0
			t1 := nowNS()
			v, err := t.solve(target)
			tm.DLogNS += nowNS() - t1
			if err != nil {
				return nil, tm, fmt.Errorf("server %d block %d: %w", a.server, j, err)
			}
			values[j] = v
		}
		t2 := nowNS()
		z := field.Recombine(values, layout)
		tm.ChunkDecryptNS += nowNS() - t2
		if !scalar(z) {
			return nil, tm, fmt.Errorf("noncanonical reconstructed share")
		}
		shares[i] = &faithful.Share{J: a.server, S: z}
	}
	t3 := nowNS()
	z, err := faithful.Reconstruct(shares, q)
	tm.ReconstructNS += nowNS() - t3
	if err != nil {
		return nil, tm, err
	}
	tm.TotalNS = nowNS() - start
	return z, tm, nil
}
