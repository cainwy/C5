// gaiec.go runs the Gai-EC full computation path: trusted-preprocessing MPC,
// per-server encryption + 8 ZKPoC blocks, registration, real chaincode
// verification, retrieval of accepted records, receiver re-verification and recovery.
package main

import (
	"c5full/blockchain/experiments/backend"
	"c5full/blockchain/fabric/chaincode/model"
	"c5full/blockchain/protocol_fidelity/gaiec"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

type gaiecRaw struct {
	Schema         string           `json:"schema"`
	ExperimentID   string           `json:"experiment_id"`
	Scheme         string           `json:"scheme"`
	Backend        string           `json:"backend"`
	Config         string           `json:"config"`
	Rep            int              `json:"rep"`
	Phase          string           `json:"phase"`
	Variant        string           `json:"variant"`
	DecryptionMode string           `json:"decryption_mode"`
	Profile        string           `json:"profile"`
	Actors         map[string]int   `json:"actors"`
	Task           map[string]int   `json:"task"`
	Fabric         map[string]any   `json:"fabric"`
	NetworkProfile string           `json:"network_profile"`
	SourceHash     string           `json:"source_hash,omitempty"`
	TimingNS       map[string]int64 `json:"timing_ns"`
	Bytes          map[string]int   `json:"bytes"`
	Correctness    map[string]any   `json:"correctness"`
	Status         string           `json:"status"`
	FailureReason  string           `json:"failure_reason"`
	MeasurementTag string           `json:"measurement_status"`
}

func gaiecToModel(taskID string, d gaiec.Delivery) *model.GaiECDeliverySubmission {
	blocks := make([]model.GaiECBlockRecord, len(d.Blocks))
	for j, b := range d.Blocks {
		blocks[j] = model.GaiECBlockRecord{
			C0: string(b.C0), C1: string(b.C1), A0: string(b.A0), A1: string(b.A1),
			D: b.D, F: b.F,
		}
	}
	return &model.GaiECDeliverySubmission{
		Schema: model.SchemaID, TaskID: taskID, ServerIndex: d.Server, Blocks: blocks,
	}
}

func runGaiECOne(k, take int, be backend.GaiECBackend, fabInfo map[string]any, networkProfile, measureTag string,
	rep int, phase string, servers, f, t, mClients int, variant, decMode, seed string,
	table *gaiec.Table, tableNS int64) gaiecRaw {
	r := gaiecRaw{
		Schema: "c5-blockchain-exp-v1", ExperimentID: "E2E-GAI-EC", Scheme: "Gai-EC",
		Backend: be.Kind(), Config: fmt.Sprintf("n%d_f%d_m%d", servers, f, mClients),
		Rep: rep, Phase: phase, Variant: variant, DecryptionMode: decMode,
		Profile: fmt.Sprintf("Gai-EC secp256k1 k=256 p=32 w=8 m=%d (%s)", mClients, variant),
		Actors: map[string]int{
			"n_servers": servers, "f": f, "threshold_t": t, "m_clients": mClients,
			"receiver_count": mClients, "recovery_coordinators": 1, "encrypted_shares_per_server": 1,
			"encrypted_shares_total": k, "encrypted_blocks_total": k * gaiec.Chunks,
			"proofs_per_server": gaiec.Chunks, "proofs_total": k * gaiec.Chunks,
			"decrypt_partials_per_server_chunk": mClients, "decrypt_partials_total": take * mClients * gaiec.Chunks,
			"decrypted_shares": take, "verify_tx_count": k, "tx_count": 1 + k,
		},
		Task:   map[string]int{"n": servers, "f": f, "l": 1, "t": t, "m_clients": mClients},
		Fabric: copyFabricInfo(fabInfo), NetworkProfile: networkProfile,
		TimingNS: map[string]int64{"bsgs_table_precompute": tableNS},
		Bytes:    map[string]int{}, Correctness: map[string]any{},
		MeasurementTag: measureTag,
	}
	fullStart := time.Now()
	repSeed := fmt.Sprintf("%s::m%d::rep%d", seed, mClients, rep)
	x, y := big.NewInt(0x1234567+int64(rep)), big.NewInt(0x89abcde-int64(rep))

	t0 := time.Now()
	clients, err := gaiec.NewClients(mClients, cryptorand.Reader)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "clients: "+err.Error()
		return r
	}
	r.TimingNS["client_keygen"] = time.Since(t0).Nanoseconds()

	t1 := time.Now()
	tr, openings, err := gaiec.Compute(clients.PublicKey(), servers, t, x, y, cryptorand.Reader)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "compute: "+err.Error()
		return r
	}
	r.TimingNS["mpc_compute"] = time.Since(t1).Nanoseconds()
	t2 := time.Now()
	st, err := tr.Derive()
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "derive: "+err.Error()
		return r
	}
	r.TimingNS["public_derive"] = time.Since(t2).Nanoseconds()
	r.Correctness["h_hex"] = string(st.H)
	r.Correctness["group_order_hex"] = gaiec.ScalarOrderHex()
	r.Correctness["constraints"] = 0
	r.Correctness["chunk_bits"] = gaiec.ChunkBits
	r.Correctness["w"] = gaiec.Chunks

	taskID := fmt.Sprintf("gaiec-%s-m%d-rep%d", seed, mClients, rep)
	taskRec := &model.GaiECTaskRecord{
		Schema: model.SchemaID, TaskID: taskID, Scheme: "Gai-EC", Profile: model.GaiECProfileID,
		N: servers, F: f, Threshold: t, Clients: mClients, Variant: variant,
		K: gaiec.Chunks * gaiec.ChunkBits, ChunkBits: gaiec.ChunkBits, W: gaiec.Chunks,
		GroupOrder: gaiec.ScalarOrderHex(), HHex: string(st.H),
		Trace: &tr, CZHex: make([]string, len(st.CZ)),
		Notes: fmt.Sprintf("B3.2 real computation seed=%s; single-process client simulation; trusted triple preprocessing", repSeed),
	}
	for i, c := range st.CZ {
		taskRec.CZHex[i] = string(c)
	}
	if tb, err := json.Marshal(taskRec); err == nil {
		r.Bytes["task_register_json_bytes"] = len(tb)
	}

	ctx := context.Background()
	t3 := time.Now()
	regRep, err := be.RegisterGaiECTask(ctx, taskRec)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "register: "+err.Error()
		return r
	}
	r.TimingNS["task_register_tx"] = time.Since(t3).Nanoseconds()
	r.Correctness["registration_status"] = regRep.Status
	if be.Kind() == "fabric" {
		r.Fabric["register_tx_id"] = regRep.TxID
		r.Fabric["register_block_number"] = regRep.BlockNum
		r.TimingNS["fabric_register_tx"] = r.TimingNS["task_register_tx"]
	}

	// Server-side encryption + per-block ZKPoC generation (8 blocks per server).
	t4 := time.Now()
	var encGenNS, serializeNS int64
	subs := make([]*model.GaiECDeliverySubmission, k)
	subJSON := make([]string, k)
	verdictDigest := make([]string, k)
	for i := 0; i < k; i++ {
		te := time.Now()
		d, err := gaiec.Encrypt(st.H, openings[i], cryptorand.Reader)
		encGenNS += time.Since(te).Nanoseconds()
		if err != nil {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("encrypt server %d: %v", i+1, err)
			return r
		}
		ts := time.Now()
		sub := gaiecToModel(taskID, d)
		canon, err := model.CanonicalGaiECDeliveryBytes(sub)
		if err != nil {
			r.Status, r.FailureReason = "FAILED", "canonical delivery bytes: "+err.Error()
			return r
		}
		js, err := json.Marshal(sub)
		if err != nil {
			r.Status, r.FailureReason = "FAILED", "marshal submission: "+err.Error()
			return r
		}
		serializeNS += time.Since(ts).Nanoseconds()
		subs[i] = sub
		subJSON[i] = string(js)
		r.TimingNS[fmt.Sprintf("generation_server_%d", i+1)] = time.Since(te).Nanoseconds()
		r.Bytes["delivery_payload_bytes_total"] += len(canon)
		r.Bytes["delivery_json_bytes_total"] += len(js)
		if i == 0 {
			r.Bytes["delivery_payload_bytes"] = len(canon)
			r.Bytes["delivery_json_bytes"] = len(js)
		}
	}
	r.TimingNS["proof_generation"] = time.Since(t4).Nanoseconds()
	r.TimingNS["delivery_encrypt_and_zkpoc"] = encGenNS
	r.TimingNS["delivery_serialize_and_encode"] = serializeNS
	r.Bytes["proof_bytes_per_server_zkpoc_blocks"] = len(subs[0].Blocks) * 192

	t5 := time.Now()
	txIDs := make([]string, 0, k)
	txBlocks := make([]uint64, 0, k)
	txTotals := make([]int64, 0, k)
	txEndorse := make([]int64, 0, k)
	txCommit := make([]int64, 0, k)
	var lastT backend.Timing
	for i := 0; i < k; i++ {
		ts := time.Now()
		repTx, err := be.VerifyGaiECDelivery(ctx, taskID, subJSON[i])
		if err != nil {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("verify server %d: %v", i+1, err)
			return r
		}
		r.TimingNS[fmt.Sprintf("server_tx_%d", i+1)] = time.Since(ts).Nanoseconds()
		if be.Kind() == "fabric" && repTx.Status != "VALID" {
			r.Status, r.FailureReason = "FAILED", "commit invalid"
			return r
		}
		txIDs = append(txIDs, repTx.TxID)
		txBlocks = append(txBlocks, repTx.BlockNum)
		lastT = be.TimingOf(repTx)
		txTotals = append(txTotals, lastT.TotalNS)
		txEndorse = append(txEndorse, lastT.EndorsementWaitNS)
		txCommit = append(txCommit, lastT.CommitStatusWaitNS)
		var v struct {
			AcceptedDigest string `json:"accepted_digest"`
		}
		if err := json.Unmarshal(repTx.Raw, &v); err != nil || v.AcceptedDigest == "" {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("decode verdict %d: %v", i+1, err)
			return r
		}
		verdictDigest[i] = v.AcceptedDigest
	}
	r.TimingNS["verify_tx_total"] = time.Since(t5).Nanoseconds()
	if be.Kind() == "fabric" {
		r.TimingNS["fabric_verify_tx_total"] = r.TimingNS["verify_tx_total"]
		r.TimingNS["fabric_verify_endorsement_wait"] = lastT.EndorsementWaitNS
		r.TimingNS["fabric_verify_commit_wait"] = lastT.CommitStatusWaitNS
		r.Fabric["valid_verify_commits"] = len(txIDs)
		r.Fabric["tx_ids"] = txIDs
		r.Fabric["block_numbers"] = txBlocks
		r.Fabric["tx_total_ns"] = txTotals
		r.Fabric["tx_endorsement_ns"] = txEndorse
		r.Fabric["tx_commit_ns"] = txCommit
		r.Fabric["last_tx_id"] = txIDs[len(txIDs)-1]
	}

	t6 := time.Now()
	accRep, err := be.QueryGaiECAcceptedDeliveries(ctx, taskID)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "query accepted: "+err.Error()
		return r
	}
	r.TimingNS["accepted_query"] = time.Since(t6).Nanoseconds()
	r.Bytes["accepted_query_response_bytes"] = len(accRep.Raw)
	var q struct {
		Count   int   `json:"count"`
		Indices []int `json:"indices"`
	}
	if err := json.Unmarshal(accRep.Raw, &q); err != nil {
		r.Status, r.FailureReason = "FAILED", "decode accepted query: "+err.Error()
		return r
	}

	// Fetch every accepted delivery record and re-verify it against the
	// registered public state.
	t7 := time.Now()
	var fetchQueryNS, fetchCheckNS int64
	records := make([]*model.AcceptedGaiECDelivery, 0, len(q.Indices))
	if q.Count != k || len(q.Indices) != k {
		r.Status, r.FailureReason = "FAILED", "unexpected accepted count"
		return r
	}
	digestOK := true
	for pos, idx := range q.Indices {
		if idx != pos+1 {
			r.Status, r.FailureReason = "FAILED", "unexpected accepted index"
			return r
		}
		tq := time.Now()
		recRep, err := be.QueryGaiECAcceptedDelivery(ctx, taskID, idx)
		fetchQueryNS += time.Since(tq).Nanoseconds()
		if err != nil {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("fetch accepted %d: %v", idx, err)
			return r
		}
		tc := time.Now()
		r.Bytes["accepted_record_json_bytes"] += len(recRep.Raw)
		var rec model.AcceptedGaiECDelivery
		if err := json.Unmarshal(recRep.Raw, &rec); err != nil {
			r.Status, r.FailureReason = "FAILED", "decode accepted record: "+err.Error()
			return r
		}
		if rec.TaskID != taskID || rec.ServerIndex != idx || len(rec.Blocks) != gaiec.Chunks {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("fetched record %d shape/binding mismatch", idx)
			return r
		}
		sub := &model.GaiECDeliverySubmission{Schema: model.SchemaID, TaskID: rec.TaskID, ServerIndex: rec.ServerIndex, Blocks: rec.Blocks}
		canon, err := model.CanonicalGaiECDeliveryBytes(sub)
		if err != nil {
			r.Status, r.FailureReason = "FAILED", "fetched canonical bytes: "+err.Error()
			return r
		}
		sum := sha256.Sum256(canon)
		gotDigest := hex.EncodeToString(sum[:])
		if gotDigest != rec.DigestHex || rec.DigestHex != verdictDigest[idx-1] {
			r.Status, r.FailureReason = "FAILED", "fetched digest mismatch"
			return r
		}
		fetchCheckNS += time.Since(tc).Nanoseconds()
		records = append(records, &rec)
	}
	r.TimingNS["receiver_fetch"] = time.Since(t7).Nanoseconds()
	r.TimingNS["receiver_fetch_query"] = fetchQueryNS
	r.TimingNS["receiver_fetch_check"] = fetchCheckNS

	t8 := time.Now()
	accepted := make([]gaiec.Accepted, 0, len(records))
	reverifyOK := true
	var zkpocNS, commitNS int64
	for _, rec := range records {
		d := gaiec.Delivery{Server: rec.ServerIndex, Blocks: make([]gaiec.Block, len(rec.Blocks))}
		for j, b := range rec.Blocks {
			d.Blocks[j] = gaiec.Block{C0: gaiec.Point(b.C0), C1: gaiec.Point(b.C1),
				A0: gaiec.Point(b.A0), A1: gaiec.Point(b.A1), D: b.D, F: b.F}
		}
		a, vt, err := st.VerifyStaged(d)
		if err != nil {
			reverifyOK = false
			break
		}
		zkpocNS += vt.ZKPoCNS
		commitNS += vt.CommitmentNS
		accepted = append(accepted, a)
	}
	r.TimingNS["receiver_reverify"] = time.Since(t8).Nanoseconds()
	r.TimingNS["receiver_verify_zkpoc"] = zkpocNS
	r.TimingNS["receiver_verify_commitment"] = commitNS

	expected := new(big.Int).Mul(x, y)
	expected.Mod(expected, mustBig(gaiec.ScalarOrderHex()))

	// One selected recovery per task. Never sum two alternative receiver paths.
	if !reverifyOK || len(accepted) != k {
		r.Status, r.FailureReason = "FAILED", "receiver verification failed"
		return r
	}
	startRec := time.Now()
	z, tm, err := st.RecoverStaged(clients, table, accepted[:take])
	r.TimingNS["receiver_recovery"] = time.Since(startRec).Nanoseconds()
	if err != nil {
		r.Status, r.FailureReason = "FAILED", err.Error()
		return r
	}
	r.TimingNS["receiver_chunk_decrypt"] = tm.ChunkDecryptNS
	r.TimingNS["receiver_dlog"] = tm.DLogNS
	r.TimingNS["receiver_reconstruct"] = tm.ReconstructNS
	ok := z.Cmp(expected) == 0
	r.Correctness["variant"] = variant
	r.Correctness["decryption_participants"] = mClients
	r.Correctness["accepted_count"] = q.Count
	r.Correctness["accepted_indices"] = q.Indices
	r.Correctness["fetched_records"] = len(records)
	r.Correctness["digest_matches_verdict"] = digestOK
	r.Correctness["reverified_count"] = len(accepted)
	r.Correctness["recovered_hex"] = bigHex(z)
	r.Correctness["expected_xy_hex"] = expected.Text(16)
	r.Correctness["recovered_equals_xy"] = ok
	r.Correctness["recovery_source"] = be.Kind() + " ledger records, digest and proofs verified against registered H/CZ"
	r.Correctness["note"] = "single-process simulation of clients/servers with trusted triple preprocessing; not a distributed deployment"
	r.Correctness["task_id"] = taskID
	r.Fabric["task_id"] = taskID
	r.TimingNS["full_response"] = time.Since(fullStart).Nanoseconds()
	r.TimingNS["stage_sum_including_wait"] = r.TimingNS["client_keygen"] + r.TimingNS["mpc_compute"] +
		r.TimingNS["public_derive"] + r.TimingNS["proof_generation"] + r.TimingNS["task_register_tx"] +
		r.TimingNS["verify_tx_total"] + r.TimingNS["accepted_query"] + r.TimingNS["receiver_fetch"] +
		r.TimingNS["receiver_reverify"] + r.TimingNS["receiver_recovery"]
	r.Bytes["proof_bytes_per_delivery"] = gaiec.Chunks * 192
	r.Bytes["ciphertext_bytes_per_delivery"] = gaiec.Chunks * 128
	if ok {
		r.Status = "PASS"
	} else {
		r.Status, r.FailureReason = "FAILED", "EC consistency check failed"
	}
	return r
}

func bigHex(x *big.Int) string {
	if x == nil {
		return ""
	}
	return x.Text(16)
}

func mustBig(hexStr string) *big.Int {
	x, ok := new(big.Int).SetString(hexStr, 16)
	if !ok {
		panic("bad hex bigint")
	}
	return x
}
