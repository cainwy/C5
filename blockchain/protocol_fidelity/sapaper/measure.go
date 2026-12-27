package sapaper

import (
	"fmt"
	"math/big"

	faithful "c5full/blockchain/protocol_fidelity/schemea_faithful"
)

// VerifyTimings splits one finite-field delivery's public verification.
type VerifyTimings struct {
	ZKPoCNS      int64 `json:"zkpoc_verify_ns"`
	CommitmentNS int64 `json:"commitment_verify_ns"`
	TotalNS      int64 `json:"total_ns"`
}

// VerifyServerStaged performs the same checks as Fixture.VerifyServer and
// returns high-resolution timing for the 8 ZKPoC checks and Eq.18 product check.
func (fx *Fixture) VerifyServerStaged(serverIdx1Based int) (VerifyTimings, error) {
	var tm VerifyTimings
	if fx == nil || fx.Task == nil || serverIdx1Based < 1 || serverIdx1Based > len(fx.Servers) {
		return tm, errfProfile("bad server index")
	}
	t := fx.Task
	sm := fx.Servers[serverIdx1Based-1]
	g := t.Group
	t0 := nowNSLocal()
	for j, ct := range sm.Cts {
		t1 := nowNSLocal()
		ok, err := g.VerifyZKPoC(t.PubKey, ct, sm.ZKPoCs[j], t.ZK)
		tm.ZKPoCNS += nowNSLocal() - t1
		if err != nil || !ok {
			return tm, errfDecrypt(serverIdx1Based)
		}
	}
	t1 := nowNSLocal()
	prod := g.HomomorphicProduct(sm.Cts, t.EG)
	if prod.Cmp(sm.ExpectedCommitment) != 0 {
		return tm, errfChannel()
	}
	tm.CommitmentNS += nowNSLocal() - t1
	tm.TotalNS = nowNSLocal() - t0
	return tm, nil
}

// RecoverTimings splits receiver-side recovery of accepted ciphertexts.
type RecoverTimings struct {
	ChunkDecryptNS int64 `json:"chunk_decrypt_ns"`
	DLogNS         int64 `json:"dlog_ns"`
	ReconstructNS  int64 `json:"reconstruct_ns"`
	TotalNS        int64 `json:"total_ns"`
}

// DeliveryGenTimings measures generation of one server delivery.
type DeliveryGenTimings struct {
	TotalNS         int64 `json:"total_ns"`
	EncryptNS       int64 `json:"encrypt_ns"`
	ProofNS         int64 `json:"proof_ns"`
	CiphertextBytes int   `json:"ciphertext_bytes"`
	PoKBytes        int   `json:"proof_bytes"`
}

// GenerateDeliveryTimed encrypts one valid output share and generates its 8
// chunk-wise ZKPoCs with fresh deterministic randomness derived from seed.
func (t *Task) GenerateDeliveryTimed(z, zr *big.Int, seed string) (DeliveryGenTimings, error) {
	var tm DeliveryGenTimings
	if t == nil || t.Group == nil || z == nil || zr == nil {
		return tm, errfProfile("bad generation input")
	}
	r := newSeedReader(seed)
	g := t.Group
	t0 := nowNSLocal()
	enc, err := g.EncryptShare(t.PubKey, z, zr, t.EG, r)
	if err != nil {
		return tm, err
	}
	t1 := nowNSLocal()
	vs := g.Split(z, t.EG)
	for j, ct := range enc.Cts {
		if _, err := g.MakeZKPoC(t.PubKey, ct, vs[j], enc.Ls()[j], t.ZK, r); err != nil {
			return tm, err
		}
	}
	t2 := nowNSLocal()
	tm.EncryptNS = t1 - t0
	tm.ProofNS = t2 - t1
	tm.TotalNS = t2 - t0
	for _, ct := range enc.Cts {
		tm.CiphertextBytes += g.CipherTextBytes(ct)
	}
	return tm, nil
}

// RecoverAcceptedStaged mirrors Task.RecoverAccepted with high-resolution
// per-stage timing. The BSGS table is passed in already precomputed.
func (t *Task) RecoverAcceptedStaged(in []AcceptedCiphertexts, table *faithful.BSGSTable) (*big.Int, RecoverTimings, error) {
	var tm RecoverTimings
	t0 := nowNSLocal()
	if t == nil || t.T < 1 || len(in) < t.T || len(in) > t.N || t.M < 1 || t.KeySet == nil || len(t.KeySet.Shares) != t.M {
		return nil, tm, errfProfile("invalid delivery or client count")
	}
	if table != nil && (table.Chunk != t.EG.ChunkBits || table.P == nil || table.G == nil || table.P.Cmp(t.Group.P) != 0 || table.G.Cmp(t.Group.G) != 0) {
		return nil, tm, errfProfile("wrong BSGS parameters")
	}
	g := t.Group
	mod := t.ScalarMod
	seen := map[int]*ServerMaterial{}
	indices := make([]int, 0, len(in))
	for _, d := range in {
		if d.Index < 1 || d.Index > t.N || seen[d.Index] != nil || len(d.Cts) != t.EG.W() {
			return nil, tm, errfProfile("invalid index, duplicate or chunk count")
		}
		for _, b := range d.Cts {
			if b == nil || b.C0 == nil || b.C1 == nil || b.C0.Sign() <= 0 || b.C1.Sign() <= 0 || b.C0.Cmp(g.P) >= 0 || b.C1.Cmp(g.P) >= 0 {
				return nil, tm, errfProfile("malformed accepted ciphertext")
			}
		}
		seen[d.Index] = &ServerMaterial{Index: d.Index, Cts: d.Cts}
		indices = append(indices, d.Index)
	}
	shares := make([]*faithful.Share, len(indices))
	for k, idx := range indices {
		sm := seen[idx]
		vs := make([]*big.Int, len(sm.Cts))
		for j, ct := range sm.Cts {
			td := nowNSLocal()
			partials := make([]*big.Int, t.M)
			for c := 0; c < t.M; c++ {
				partials[c] = g.PartialDecrypt(ct, t.KeySet.Shares[c])
			}
			gv, err := g.ProductDecrypt(ct, partials)
			if err != nil {
				return nil, tm, err
			}
			tl := nowNSLocal()
			var v *big.Int
			if table != nil {
				v = table.Query(gv)
			} else {
				v = g.BSGS(gv, t.EG.ChunkBits)
			}
			tm.DLogNS += nowNSLocal() - tl
			if v.Sign() < 0 || v.BitLen() > t.EG.ChunkBits {
				return nil, tm, errfDecrypt(idx)
			}
			vs[j] = v
			tm.ChunkDecryptNS += tl - td
		}
		tr := nowNSLocal()
		zv := g.Recombine(vs, t.EG)
		tm.ChunkDecryptNS += nowNSLocal() - tr
		if zv.Cmp(mod) >= 0 {
			return nil, tm, errfDecrypt(idx)
		}
		shares[k] = &faithful.Share{J: idx, S: zv}
	}
	trc := nowNSLocal()
	z, err := faithful.Reconstruct(shares, mod)
	tm.ReconstructNS += nowNSLocal() - trc
	if err != nil {
		return nil, tm, err
	}
	tm.TotalNS = nowNSLocal() - t0
	return z, tm, nil
}

var _ = fmt.Sprintf
