// Command onchain runs the Fabric-backed experiments: Fig. 2(b) chaincode
// verification, Table 1 cumulative transaction times, and the end-to-end task
// comparison. Every run submits real transactions to a live Fabric network.
package main

import (
	"c5full/blockchain/bridge"
	"c5full/blockchain/experiments/backend"
	"c5full/blockchain/fabric/chaincode/model"
	"c5full/blockchain/fixflow"
	"c5full/internal/c5/m1"
	"c5full/internal/c5/params"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"
)

const schema = "c5-blockchain-exp-v1"

func peakRSSMB() float64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, err := strconv.ParseInt(f[1], 10, 64)
				if err == nil {
					return float64(kb) / 1024.0
				}
			}
		}
	}
	return -1
}

type e2eRaw struct {
	Schema       string `json:"schema"`
	ExperimentID string `json:"experiment_id"`
	Scheme       string `json:"scheme"`
	Backend      string `json:"backend"`
	Rep          int    `json:"rep"`
	Phase        string `json:"phase,omitempty"`
	Profile      string `json:"profile"`
	Task         struct {
		N int `json:"n"`
		F int `json:"f"`
		L int `json:"l"`
	} `json:"task"`
	Fabric         map[string]any   `json:"fabric"`
	NetworkProfile string           `json:"network_profile"`
	SourceHash     string           `json:"source_hash"`
	BlockchainHash string           `json:"blockchain_source_hash"`
	VKHash         string           `json:"vk_hash"`
	TimingNS       map[string]int64 `json:"timing_ns"`
	Bytes          map[string]int   `json:"bytes"`
	Correctness    map[string]any   `json:"correctness"`
	Status         string           `json:"status"`
	FailureReason  string           `json:"failure_reason"`
	MeasurementTag string           `json:"measurement_status"`
}

func copyFabricInfo(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func runOne(prover, verifier *m1.Prover, vkHash string, n, f, l int, seed string, rep int,
	beIn backend.C5Backend, fabInfo map[string]any, bopts m1.BottomBundleOpts) e2eRaw {
	if beIn == nil || beIn.Kind() != "fabric" {
		panic("a Fabric backend is required")
	}
	r := e2eRaw{
		Schema: schema, ExperimentID: "E2E-C5", Scheme: "C5",
		Backend: "fabric", Rep: rep,
		Profile:        "C5-BC-1 (L=1, MaskCtx=507B, constraints=891908)",
		NetworkProfile: "LOCAL(client and network co-located; no client-link simulation)",
		VKHash:         vkHash,
		TimingNS:       map[string]int64{},
		Bytes:          map[string]int{},
		Correctness:    map[string]any{},
		MeasurementTag: "MEASURED(on real Fabric 2.5.7, fabric-gateway)",
		Fabric:         copyFabricInfo(fabInfo),
	}
	r.Task.N, r.Task.F, r.Task.L = n, f, l

	x, y := big.NewInt(0x1234567+int64(rep)), big.NewInt(0x89abcde-int64(rep))
	fullStart := time.Now()
	t0 := fullStart
	ctx := context.Background()
	be := beIn
	slot, err := be.NextC5()
	if err != nil {
		r.Status, r.FailureReason = "FAILED", err.Error()
		return r
	}
	tm := r.TimingNS
	tm["number"] = time.Since(t0).Nanoseconds()
	stamp := time.Now()
	parties, err := fixflow.NewParties(n)
	must(err)
	id := fmt.Sprintf("onchain-%x", sha256.Sum256([]byte(seed)))
	tm["identities"] = time.Since(stamp).Nanoseconds()
	parties.Times = tm
	stamp = time.Now()
	enrollment := parties.Enrollment(id, slot, f)
	tm["desc_pop_first"] = time.Since(stamp).Nanoseconds()
	tm["first_pop"] = tm["pop"]
	tm["first_description"] = tm["description"]
	r.Fabric["task_id"] = id
	r.Fabric["slot"] = slot
	payload := fixflow.Payload(enrollment)
	r.Bytes["enrollment_json_bytes"] = len(payload)
	stamp = time.Now()
	en, err := be.EnrollC5(payload)
	tm["enroll_tx"] = time.Since(stamp).Nanoseconds()
	if err != nil {
		r.Status, r.FailureReason = "FAILED", err.Error()
		return r
	}
	r.Fabric["enrollment_id"] = en.TxID
	r.Fabric["enrollment_block"] = en.BlockNum
	r.TimingNS["enrollment"] = time.Since(t0).Nanoseconds()
	t0 = time.Now()
	tk, bundle, tr, bt, err := fixflow.Compute(be, enrollment, parties, x, y)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "mpc: "+err.Error()
		return r
	}
	r.TimingNS["bottom_preprocess"] = time.Since(t0).Nanoseconds()
	r.TimingNS["bottom_input_share"] = bt.InputShareNS
	r.TimingNS["bottom_triple_prep"] = bt.TriplePrepNS
	r.TimingNS["bottom_online_mul"] = bt.OnlineMulNS()
	r.TimingNS["bottom_bundle"] = bt.BundleNS
	r.Correctness["beaver_non_degenerate"] = true
	r.Correctness["beaver_faithful_requested"] = bopts.FaithfulBeaver
	r.Correctness["views"] = len(tk.Views)
	r.Correctness["signatures"] = len(tk.Endorsements)
	tm["diff_total"] = bt.DiffShareNS
	tm["combine"] = bt.OutputCombineNS

	t1 := time.Now()
	if bad := m1.VerifyBundleInvariant(bundle); bad != -1 {
		r.Status, r.FailureReason = "FAILED", fmt.Sprintf("bundle invariant violated at %d", bad)
		return r
	}
	r.TimingNS["committed_output"] = time.Since(t1).Nanoseconds()
	if tr != nil {
		h := tr.Hash()
		r.Correctness["bottom_trace_sha256"] = hex.EncodeToString(h[:])
	}

	t2 := time.Now()
	err = fixflow.Active(be, enrollment)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "adapter_reject: "+err.Error()
		return r
	}
	r.TimingNS["adapter"] = time.Since(t2).Nanoseconds()
	r.Correctness["maskctx_len"] = len(tk.MaskCtxFor(1))
	r.Correctness["constraints"] = prover.Constraints()
	if len(tk.MaskCtxFor(1)) != 507 || prover.Constraints() != 891908 {
		r.Status, r.FailureReason = "FAILED", "canonical drift (maskctx/constraints)"
		return r
	}

	tCert := time.Now()
	// Each signer already replayed and endorsed inside Compute.
	certIdx := make([]int, 0, n-f)
	for i := 0; i < n-f; i++ {
		certIdx = append(certIdx, i)
	}
	cert, err := bridge.CertificateFromTask(tk, certIdx)
	must(err)
	cert.TaskID = id
	cert.CertHash = bridge.CertHash(cert)
	r.TimingNS["endorse_and_collect"] = time.Since(tCert).Nanoseconds()
	r.TimingNS["certificate"] = r.TimingNS["adapter"] + r.TimingNS["endorse_and_collect"]

	stamp = time.Now()
	taskRec, err := bridge.PublicTaskRecordFromTask(tk, cert.TaskID, "c5-l1-507", vkHash, 507, 891908)
	must(err)

	tm["candidate_prepare"] = time.Since(stamp).Nanoseconds()
	t3 := time.Now()
	if tb, err := json.Marshal(taskRec); err == nil {
		r.Bytes["task_register_json_bytes"] = len(tb)
	}
	regRep, err := be.RegisterC5Task(ctx, taskRec)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "register: "+err.Error()
		return r
	}
	tReg := time.Now()
	r.TimingNS["fabric_register_tx"] = tReg.Sub(t3).Nanoseconds()
	finRep, err := be.FinalizeC5State(ctx, cert.TaskID, cert)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "finalize: "+err.Error()
		return r
	}
	r.TimingNS["fabric_finalize_tx"] = time.Since(tReg).Nanoseconds()
	r.TimingNS["fabric_register_and_finalize_tx"] = time.Since(t3).Nanoseconds()
	{
		tt := be.TimingOf(finRep)
		r.TimingNS["fabric_commit_wait"] = tt.CommitStatusWaitNS
		r.TimingNS["fabric_endorsement_wait"] = tt.EndorsementWaitNS
		rt := be.TimingOf(regRep)
		r.TimingNS["fabric_register_commit_wait"] = rt.CommitStatusWaitNS
		r.TimingNS["fabric_register_endorsement_wait"] = rt.EndorsementWaitNS
		r.Fabric["tx_id"] = finRep.TxID
		r.Fabric["block_number"] = finRep.BlockNum
		r.Fabric["register_tx_id"] = regRep.TxID
		r.Fabric["register_block_number"] = regRep.BlockNum
		r.Fabric["register_tx_total_ns"] = rt.TotalNS
		r.Fabric["finalize_tx_total_ns"] = tt.TotalNS
	}
	stamp = time.Now()
	reader, _, snapshot, err := fixflow.Reader(be, id, nil)
	if err != nil || snapshot.Cert.CertHash != cert.CertHash || !tk.Finality.Finalize(snapshot.Task.AlphaHex) || !reader.VerifyFinalized().IsOK() {
		r.Status, r.FailureReason = "FAILED", "final snapshot"
		return r
	}

	tm["final_read"] = time.Since(stamp).Nanoseconds()
	deliveries := make([]*m1.Delivery, 0, f+1)
	t4 := time.Now()
	var tDeliveryOnly, tProveOnly, tSignOnly int64
	for i := 0; i < f+1; i++ {
		prior := tm["pure_prove"]
		td := time.Now()
		d := tk.MakeDeliveryWithRNG(i, rand.Reader)
		tDeliveryOnly += time.Since(td).Nanoseconds()
		tp := time.Now()
		_, pb, _, err := prover.ProveTimed(tk, d, tm)
		tProveOnly += time.Since(tp).Nanoseconds()
		if err != nil {
			r.Status, r.FailureReason = "FAILED", "prove: "+err.Error()
			return r
		}
		d.Proof = pb
		d.HasProof = true
		d.Sig = nil
		ts := time.Now()
		tk.SignWithProof(d)
		tSignOnly += time.Since(ts).Nanoseconds()
		deliveries = append(deliveries, d)
		elapsed := time.Since(td).Nanoseconds()
		tm[fmt.Sprintf("generation_server_%d", i+1)] = elapsed
		tm[fmt.Sprintf("proof_server_%d", i+1)] = tm["pure_prove"] - prior
	}
	r.TimingNS["proof_generation"] = time.Since(t4).Nanoseconds()
	tm["delivery_construct"] = tDeliveryOnly
	tm["delivery_sign"] = tSignOnly
	r.TimingNS["server_prove"] = tProveOnly
	r.TimingNS["server_delivery_other"] = tDeliveryOnly + tSignOnly
	r.Bytes["proof_bytes_per_delivery"] = len(deliveries[0].Proof)
	r.TimingNS["delivery"] = r.TimingNS["proof_generation"]

	t5 := time.Now()
	var lastVerifyTiming backend.Timing
	verifyTxIDs := make([]string, 0, f+1)
	verifyTxEndorse := make([]int64, 0, f+1)
	verifyTxCommit := make([]int64, 0, f+1)
	verifyTxTotal := make([]int64, 0, f+1)
	for _, d := range deliveries {
		stamp = time.Now()
		payload, err := model.CanonicalDeliveryBytes(d.I+1,
			hex.EncodeToString(pointBytes(d)), hexC(d.C), hex.EncodeToString(d.Sig), hex.EncodeToString(d.Proof))
		if err != nil {
			r.Status, r.FailureReason = "FAILED", "payload: "+err.Error()
			return r
		}
		r.Bytes["delivery_payload_bytes_per_delivery"] = len(payload)
		r.Bytes["delivery_payload_hex_chars"] = len(hex.EncodeToString(payload))
		tm["canonical_encode"] += time.Since(stamp).Nanoseconds()
		vRep, err := be.VerifyC5Delivery(ctx, cert.TaskID, hex.EncodeToString(payload))
		if err != nil {
			r.Status, r.FailureReason = "FAILED", "verify_tx: "+err.Error()
			return r
		}
		lastVerifyTiming = be.TimingOf(vRep)
		verifyTxIDs = append(verifyTxIDs, vRep.TxID)
		verifyTxEndorse = append(verifyTxEndorse, lastVerifyTiming.EndorsementWaitNS)
		verifyTxCommit = append(verifyTxCommit, lastVerifyTiming.CommitStatusWaitNS)
		verifyTxTotal = append(verifyTxTotal, lastVerifyTiming.TotalNS)
	}
	r.TimingNS["fabric_verify_tx_total"] = time.Since(t5).Nanoseconds()
	r.TimingNS["verify_del"] = r.TimingNS["fabric_verify_tx_total"]
	{
		r.TimingNS["fabric_verify_endorsement_wait"] = lastVerifyTiming.EndorsementWaitNS
		r.TimingNS["fabric_verify_commit_wait"] = lastVerifyTiming.CommitStatusWaitNS
		r.Fabric["verify_tx_ids"] = verifyTxIDs
		r.Fabric["verify_tx_endorsement_ns"] = verifyTxEndorse
		r.Fabric["verify_tx_commit_ns"] = verifyTxCommit
		r.Fabric["verify_tx_total_ns"] = verifyTxTotal
	}

	t6 := time.Now()
	rep2, err := be.QueryC5AcceptedDeliveries(ctx, cert.TaskID)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "query: "+err.Error()
		return r
	}
	r.TimingNS["receiver_query"] = time.Since(t6).Nanoseconds()
	r.Bytes["accepted_query_response_bytes"] = len(rep2.Raw)
	var q struct {
		Count   int   `json:"count"`
		Indices []int `json:"indices"`
	}
	must(json.Unmarshal(rep2.Raw, &q))

	// Fetch the accepted delivery records from the ledger and
	// re-bind them to the task, certificate, index and stored digest before
	// recovery. Recovery no longer uses the in-process deliveries slice.
	tFetch := time.Now()
	var fetchQueryNS, fetchCheckNS, recordBytesNS int64
	recordBytes := 0
	fetchedDs := map[int]*m1.Delivery{}
	fetchedIdx := make([]int, 0, len(q.Indices))
	recv, dr, rs, err := fixflow.Reader(be, id, parties.X)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", err.Error()
		return r
	}
	tm["receiver_snapshot"] = time.Since(tFetch).Nanoseconds()
	certHash := rs.Cert.CertHash
	for _, idx := range q.Indices {
		tq := time.Now()
		recRep, err := be.QueryC5AcceptedDelivery(ctx, cert.TaskID, idx)
		fetchQueryNS += time.Since(tq).Nanoseconds()
		if err != nil {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("fetch delivery %d: %v", idx, err)
			return r
		}
		recordBytes += len(recRep.Raw)
		_ = recordBytesNS
		tc := time.Now()
		var rec model.AcceptedDeliveryRecord
		if err := json.Unmarshal(recRep.Raw, &rec); err != nil {
			r.Status, r.FailureReason = "FAILED", "decode fetched delivery: "+err.Error()
			return r
		}
		if rec.TaskID != cert.TaskID || rec.Index != idx || rec.CertHash != certHash {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("fetched delivery %d binding mismatch", idx)
			return r
		}
		canon, err := model.CanonicalDeliveryBytes(rec.Index, rec.RHex, rec.CHex, rec.SigHex, rec.ProofHex)
		if err != nil {
			r.Status, r.FailureReason = "FAILED", "fetched delivery canonical bytes: "+err.Error()
			return r
		}
		sum := sha256.Sum256(canon)
		if hex.EncodeToString(sum[:]) != rec.DigestHex {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("fetched delivery %d digest mismatch", idx)
			return r
		}
		d, err := bridge.DecodeDeliveryFromModel(&rec, n, l)
		if err != nil {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("fetch delivery %d decode: %v", idx, err)
			return r
		}
		fetchCheckNS += time.Since(tc).Nanoseconds()
		stamp = time.Now()
		if !recv.VerifyDel(verifier, dr, d).IsOK() {
			r.Status, r.FailureReason = "FAILED", "receiver reverify"
			return r
		}
		tm["receiver_reverify"] += time.Since(stamp).Nanoseconds()
		fetchedDs[d.I] = d
		fetchedIdx = append(fetchedIdx, rec.Index)
	}
	r.TimingNS["receiver_fetch"] = time.Since(tFetch).Nanoseconds()
	r.TimingNS["receiver_fetch_query"] = fetchQueryNS
	r.TimingNS["receiver_fetch_check"] = fetchCheckNS
	r.Bytes["accepted_record_json_bytes_total"] = recordBytes
	t7 := time.Now()
	rr := recv.Recover(fetchedDs)
	r.TimingNS["receiver_recovery"] = time.Since(t7).Nanoseconds()
	tm["receiver_all"] = time.Since(t6).Nanoseconds()
	tm["full_response"] = time.Since(fullStart).Nanoseconds()
	recoveredOK := false
	if rr.IsOK() {
		vals := rr.Value.([]*big.Int)
		exp := new(big.Int).Mod(new(big.Int).Mul(x, y), params.Q)
		recoveredOK = len(vals) == 1 && vals[0].Cmp(exp) == 0
		r.Correctness["recovered_hex"] = hex.EncodeToString(vals[0].Bytes())
		r.Correctness["expected_xy_mod_q_hex"] = hex.EncodeToString(exp.Bytes())
	}
	r.Correctness["recovered_equals_xy"] = recoveredOK
	r.Correctness["accepted_distinct"] = q.Count
	r.Correctness["accepted_indices"] = q.Indices
	r.Correctness["f_plus_1_satisfied"] = q.Count >= f+1
	r.Correctness["fetched_deliveries"] = len(fetchedDs)
	r.Correctness["fetched_indices"] = fetchedIdx
	r.Correctness["recovery_source"] = be.Kind() + " ledger records (task/cert/digest checked)"
	r.Correctness["receiver_local_reverify"] = "independent snapshot + VerifyDel"
	r.Correctness["state_auth_scope"] = "single dealer, per-signer authenticated gate replay; replay and signing included in bottom_preprocess"
	r.Correctness["certificate_signatures_required"] = n - f
	r.Correctness["deliveries_recovered"] = f + 1
	r.Correctness["ledger_finality_alpha"] = cert.AlphaHex

	r.TimingNS["offline_preprocess"] = r.TimingNS["bottom_triple_prep"]
	r.TimingNS["online_total_excluding_preprocess"] =
		r.TimingNS["full_response"] - r.TimingNS["bottom_triple_prep"]
	r.Bytes["peak_rss_mb"] = int(peakRSSMB())
	if recoveredOK && q.Count >= f+1 {
		r.Status = "PASS"
	} else {
		r.Status, r.FailureReason = "FAILED", "recovery/threshold mismatch"
	}
	return r
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "onchain: %v\n", err)
		os.Exit(1)
	}
}

func pointBytes(d *m1.Delivery) []byte {
	b := make([]byte, 33)
	b[0] = 0x02
	if d.R.Y.BigInt(new(big.Int)).Bit(0) == 1 {
		b[0] = 0x03
	}
	d.R.X.BigInt(new(big.Int)).FillBytes(b[1:])
	return b
}

func hexC(c []*big.Int) []string {
	out := make([]string, len(c))
	for i, x := range c {
		b := make([]byte, 32)
		new(big.Int).Mod(x, params.Q).FillBytes(b)
		out[i] = hex.EncodeToString(b)
	}
	return out
}
