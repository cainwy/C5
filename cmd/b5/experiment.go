package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"

	"c5full/internal/c5/host"
	"c5full/internal/c5/m1"
	"c5full/internal/c5/params"
	"github.com/consensys/gnark/backend/groth16"
)

type measurement struct {
	Server, FirstCoordinate, Width, Bytes                               int
	MaskCtxSHA256, ProofSHA256                                          string
	WitnessNS, ProveNS, SerializeNS, ParseNS, PublicWitnessNS, VerifyNS int64
}

type bundle struct {
	Mode, ParentAlpha, VK string
	L, Servers            int
	Records               []*m1.PublicDeliveryRecord
}

// Synthetic committed output only. The assertion is derived from the fixture
// specification, never from a recovered value, a share or interpolation.
func reference(seed string, j int) *big.Int {
	h := sha256.Sum256([]byte(fmt.Sprintf("B5/output/%d/%s", j+1, seed)))
	x := new(big.Int).SetBytes(h[:])
	return x.Mod(x, params.Q)
}

func fixture(c config) (*m1.Task, error) {
	tau := sha256.Sum256([]byte("B5/task/" + c.Seed))
	t, err := m1.NewTaskWithRNG(3, 1, c.L, string(tau[:12]), m1.NewHashSeedReader([]byte("B5/fixture/"+c.Seed)))
	if err != nil {
		return nil, err
	}
	for j, o := range t.Outputs {
		o.ZCoeff[0] = reference(c.Seed, j)
		t.Outputs[j] = m1.NewOutputPolyFromCoeffs(o.ZCoeff, o.RhoCoeff, nil)
		t.Aout[j] = t.Outputs[j].Acoeff
	}
	t.Alpha = host.HashState(t.TaskCtx, t.Aout)
	return t, nil
}

// The scalar circuit always hashes local index 1. Keep the parent TaskCtx
// (including global L), and bind the full state and global index in the
// 32-byte alpha slot of this experimental view. Never accept a view from a sender.
func views(t *m1.Task, mode string) []*m1.Task {
	if mode == vector || t.L == 1 {
		return []*m1.Task{t}
	}
	out := make([]*m1.Task, t.L)
	for j := range out {
		s := *t
		h := sha256.New()
		h.Write([]byte("B5/PerCoordinate/v1"))
		h.Write(t.Alpha)
		h.Write(host.U32Bytes(t.L))
		h.Write(host.U32Bytes(j + 1))
		s.Alpha = h.Sum(nil)
		s.BindScalarView(t, j+1)
		s.L = 1
		s.Outputs = t.Outputs[j : j+1]
		s.Aout = t.Aout[j : j+1]
		s.Endorsements = make([][]byte, t.N)
		s.Finality = m1.NewFinalityRecord(t.TaskVer)
		out[j] = &s
	}
	return out
}

func (r *report) generate(p *m1.Prover, ts []*m1.Task, b *bundle) error {
	seen := map[string]bool{}
	batch := now()
	for i := 0; i < r.Servers; i++ {
		serverStart := now()
		for j, t := range ts {
			start := now()
			d := t.MakeDelivery(i)
			r.elapsed("envelope", start)
			row := measurement{Server: i + 1, FirstCoordinate: j + 1, Width: t.L, MaskCtxSHA256: digest(t.MaskCtxFor(i + 1))}
			start = now()
			w, err := m1.DeliveryWitness(t, d)
			row.WitnessNS = now() - start
			r.TimingNS["witness"] += row.WitnessNS
			if err != nil {
				return err
			}
			if r.Stage == "witness" {
				// Without a PK, gnark's BSB22 commitment hint is available
				// only in tests. Compare the two public projections here.
				start = now()
				projection, err := w.Public()
				if err != nil {
					return err
				}
				record := t.Restore(m1.PublicDelivery(d))
				if record == nil {
					return fmt.Errorf("invalid public envelope")
				}
				pub, err := p.PublicWitness(t, record)
				if err != nil {
					return err
				}
				got, err := projection.MarshalBinary()
				if err != nil {
					return err
				}
				want, err := pub.MarshalBinary()
				if err != nil {
					return err
				}
				if !bytes.Equal(got, want) {
					return fmt.Errorf("public witness mismatch at server %d coordinate %d", i+1, j+1)
				}
				r.elapsed("public_projection_check", start)
				r.Proofs = append(r.Proofs, row)
				continue
			}
			start = now()
			pf, err := groth16.Prove(p.Ccs, p.Pk, w)
			row.ProveNS = now() - start
			r.TimingNS["prove"] += row.ProveNS
			if err != nil {
				return err
			}
			start = now()
			var buf bytes.Buffer
			_, err = pf.WriteTo(&buf)
			row.SerializeNS = now() - start
			r.TimingNS["proof_serialize"] += row.SerializeNS
			if err != nil {
				return err
			}
			d.Proof = buf.Bytes()
			d.HasProof = true
			row.Bytes = len(d.Proof)
			row.ProofSHA256 = digest(d.Proof)
			if row.Bytes == 0 || seen[row.ProofSHA256] {
				return fmt.Errorf("empty or repeated proof")
			}
			seen[row.ProofSHA256] = true
			t.SignWithProof(d)
			b.Records = append(b.Records, m1.PublicDelivery(d))
			r.Proofs = append(r.Proofs, row)
			r.ProofCount++
			r.ProofBytes += row.Bytes
		}
		r.elapsed(fmt.Sprintf("server_%d_batch", i+1), serverStart)
	}
	if r.Stage == "witness" {
		r.elapsed("witness_check_batch", batch)
		return nil
	}
	r.elapsed("generation_batch", batch)
	if r.ProofCount != r.Servers*len(ts) {
		return fmt.Errorf("incomplete batch")
	}
	start := now()
	err := save(filepath.Join(r.Out, "bundle.json"), b)
	r.elapsed("bundle_save", start)
	return err
}

// Same checks as VerifyDel, with separate clocks for decode, public witness
// construction and the pairing check. Verify from public records exclusively.
func (r *report) verify(p *m1.Prover, ts []*m1.Task, b *bundle) error {
	if b.Mode != r.Mode || b.ParentAlpha != r.ParentAlpha || b.VK != r.ParameterInfo.VK || b.L != r.L ||
		b.Servers != r.Servers || len(b.Records) != len(ts)*r.Servers {
		return fmt.Errorf("wrong task, profile, or record count")
	}
	accepted := make([]map[int]*m1.Delivery, len(ts))
	for j := range ts {
		accepted[j] = map[int]*m1.Delivery{}
	}
	start := now()
	seen := map[string]bool{}
	for k, rec := range b.Records {
		i, j := k/len(ts), k%len(ts)
		t := ts[j]
		d := t.Restore(rec)
		if d == nil || d.I != i || len(d.Proof) == 0 ||
			!t.VerifyCert([]int{0, 1}, t.Endorsements[:2]).IsOK() || !t.VerifyFinalized().IsOK() || !m1.VerifyDeliverySignature(t, d) {
			return fmt.Errorf("invalid record, certificate or signature at %d", k)
		}
		hash := digest(d.Proof)
		if seen[hash] {
			return fmt.Errorf("repeated proof")
		}
		seen[hash] = true
		if r.Stage == "verify" {
			r.Proofs = append(r.Proofs, measurement{Server: i + 1, FirstCoordinate: j + 1, Width: t.L, Bytes: len(d.Proof), ProofSHA256: hash, MaskCtxSHA256: digest(t.MaskCtxFor(i + 1))})
			r.ProofCount++
			r.ProofBytes += len(d.Proof)
		}
		row := &r.Proofs[k]
		if hash != row.ProofSHA256 {
			return fmt.Errorf("proof digest mismatch")
		}
		t0 := now()
		pf, err := p.ParseProof(d.Proof)
		row.ParseNS = now() - t0
		r.TimingNS["proof_parse"] += row.ParseNS
		if err != nil {
			return err
		}
		t0 = now()
		pub, err := p.PublicWitness(t, d)
		row.PublicWitnessNS = now() - t0
		r.TimingNS["public_witness"] += row.PublicWitnessNS
		if err != nil {
			return err
		}
		t0 = now()
		err = p.Verify(pf, pub)
		row.VerifyNS = now() - t0
		r.TimingNS["verify"] += row.VerifyNS
		if err != nil {
			return fmt.Errorf("proof %d: %w", k, err)
		}
		r.VerifiedCount++
		accepted[j][i] = d
	}
	r.elapsed("verification_batch", start)
	if r.Servers < 2 {
		return nil
	}
	start = now()
	var values []*big.Int
	for j, t := range ts {
		res := t.Recover(accepted[j])
		if !res.IsOK() {
			return fmt.Errorf("recovery: %v", res)
		}
		values = append(values, res.Value.([]*big.Int)...)
	}
	r.elapsed("recovery", start)
	if len(values) != r.L {
		return fmt.Errorf("wrong output length")
	}
	for j, v := range values {
		if v.Cmp(reference(r.Seed, j)) != 0 {
			return fmt.Errorf("wrong coordinate %d", j+1)
		}
		r.RecoveredHex = append(r.RecoveredHex, v.Text(16))
	}
	return nil
}

func (r *report) experiment(p *m1.Prover) error {
	start := now()
	parent, err := fixture(r.config)
	if err != nil {
		return err
	}
	r.ParentAlpha = hex.EncodeToString(parent.Alpha)
	r.ReceiverPK = hex.EncodeToString(host.EncodePoint(parent.ReceiverPK, false))
	ts := views(parent, r.Mode)
	r.TotalConstraints = int64(len(ts)*r.Servers) * int64(r.Constraints)
	for _, t := range ts {
		if t.L != p.L || len(t.MaskCtxFor(1)) != p.MaskCtxLen {
			return fmt.Errorf("task/circuit mismatch")
		}
		t.EndorseAll()
		if !t.Finality.Finalize(hex.EncodeToString(t.Alpha)) {
			return fmt.Errorf("finality")
		}
	}
	r.elapsed("fixture_and_auth", start)
	deliveryStart := now()
	b := bundle{Mode: r.Mode, L: r.L, ParentAlpha: r.ParentAlpha, VK: r.ParameterInfo.VK, Servers: r.Servers}
	if r.Stage != "verify" {
		if err = r.generate(p, ts, &b); err != nil {
			return err
		}
		// Capture the worker high-water mark before any verification/recovery.
		if r.Stage != "witness" {
			if r.LoadProvePeakBytes, err = peak(); err != nil {
				return err
			}
		}
		if r.Stage != "delivery" {
			return nil
		}
	} else {
		t := now()
		data, err := os.ReadFile(r.Bundle)
		if err != nil {
			return err
		}
		b = bundle{}
		if err = json.Unmarshal(data, &b); err != nil {
			return err
		}
		r.elapsed("bundle_read", t)
	}
	if err = r.verify(p, ts, &b); err != nil {
		return err
	}
	if r.Stage == "delivery" {
		r.elapsed("delivery_from_committed_with_bundle_io", deliveryStart)
		r.elapsed("delivery_with_fixture_and_bundle_io", start)
	}
	return nil
}
