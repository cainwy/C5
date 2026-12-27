// Finite-field output-stage verification on a live Fabric ledger.
// sequential_cpu_work      = Σ_i(server_i processing + verify) + register + decrypt + reconstruct
package main

import (
	"c5full/blockchain/experiments/backend"
	schemeaclient "c5full/blockchain/fabric/client/schemea"
	"c5full/blockchain/repro/schemea/paperfixture"
	schemeacore "c5full/internal/mpc/schemea"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

type saMatrixConfig struct {
	Name       string // "n3_f1"
	Servers    int    // n_servers
	F          int    // f
	TShareInit int
}

type saMatrixRaw struct {
	Schema         string           `json:"schema"`
	ExperimentID   string           `json:"experiment_id"`
	Scheme         string           `json:"scheme"`
	Backend        string           `json:"backend"`
	Config         string           `json:"config"`
	Rep            int              `json:"rep"`
	Phase          string           `json:"phase"` // warmup | measured
	DecryptionMode string           `json:"decryption_mode"`
	Pipeline       string           `json:"pipeline_scope"`
	Actors         map[string]int   `json:"actors"`
	Profile        string           `json:"profile"`
	NetworkProfile string           `json:"network_profile"`
	Fabric         map[string]any   `json:"fabric"`
	TimingNS       map[string]int64 `json:"timing_ns"`
	Bytes          map[string]int   `json:"bytes"`
	Correctness    map[string]any   `json:"correctness"`
	Status         string           `json:"status"`
	FailureReason  string           `json:"failure_reason"`
	MeasurementTag string           `json:"measurement_status"`
}

func runSchemeAMatrixOne(sa *schemeaclient.FabricSchemeA, fabInfo map[string]any,
	c saMatrixConfig, mClients int, pid schemeacore.ProfileID, profileDesc, seed string, rep int, phase string, submitK int) saMatrixRaw {
	r := saMatrixRaw{
		Schema: "c5-blockchain-exp-v1", ExperimentID: "BC-EXP-03-SA-CORRECTED", Scheme: "SchemeA",
		Backend: "fabric", Config: c.Name, Rep: rep, Phase: phase,
		DecryptionMode: "SA-PAPER-DECRYPT",
		Pipeline:       "OUTPUT_STAGE_FIXTURE: paperfixture.Build computes plaintext x*y then Shamir-shares; NOT full private-input MPC",
		Actors: map[string]int{
			"n_servers": c.Servers, "t_secret_sharing": c.TShareInit, "m_clients": mClients,
			"K": submitK, "verification_tx_count": submitK, "write_tx_count": 1 + submitK,
			"number_of_decrypt_partials": 0,
		},
		Profile:        profileDesc,
		NetworkProfile: "LOCAL(client and network co-located; no client-link simulation)",
		Fabric:         copyFabricInfo(fabInfo),
		TimingNS:       map[string]int64{},
		Bytes:          map[string]int{},
		Correctness:    map[string]any{},
		MeasurementTag: "MEASURED(FINAL_FULL_TASK_MATRIX_v1 on real Fabric test-network 2.5.7, fabric-gateway)",
	}
	fullStart := time.Now()
	repSeed := fmt.Sprintf("%s::%s::rep%d", seed, c.Name, rep)

	x := big.NewInt(0x1234567 + int64(rep))
	y := big.NewInt(0x89abcde - int64(rep))

	// ① share distribution + output processing + ZKPoC
	t0 := time.Now()
	pf, err := paperfixture.Build(pid, c.Servers, mClients, c.TShareInit, x, y, "off", repSeed)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "paperfixture: "+err.Error()
		return r
	}
	r.TimingNS["client_result_processing"] = time.Since(t0).Nanoseconds()
	rec, err := pf.Fixture.TaskRecord()
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "task_record: "+err.Error()
		return r
	}
	var cpuProc int64
	for _, cost := range pf.Costs {
		cpuProc += cost.ProcessingNS + cost.VerifyNS
	}
	r.TimingNS["cpu_work_server_processing_and_verify"] = cpuProc
	r.Bytes["cts_bytes_per_server"] = pf.Fixture.Outputs[0].CtsBytes
	r.Bytes["zkpoc_bytes_per_server"] = pf.Fixture.Outputs[0].ZKPoCBytes
	r.Bytes["submission_payload_bytes_per_server"] = pf.Fixture.Outputs[0].PayloadBytes
	r.Bytes["submission_json_bytes_per_server"] = len(pf.Fixture.Outputs[0].SubmissionJSON)
	subJSONTotal := 0
	for i := 0; i < submitK; i++ {
		subJSONTotal += len(pf.Fixture.Outputs[i].SubmissionJSON)
	}
	r.Bytes["submission_json_bytes_total"] = subJSONTotal
	if rb, err := json.Marshal(rec); err == nil {
		r.Bytes["task_register_json_bytes"] = len(rb)
	}

	ctx := context.Background()
	taskID := pf.Fixture.TaskID

	// ② register
	t1 := time.Now()
	regRep, err := sa.RegisterSchemeATask(ctx, rec)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "register: "+err.Error()
		return r
	}
	r.TimingNS["fabric_register_tx"] = time.Since(t1).Nanoseconds()
	r.Fabric["register_tx_id"] = regRep.TxID
	r.Fabric["register_block_number"] = regRep.BlockNum

	var lastVerify backend.Timing
	var lastTxID string
	var lastBlock uint64
	txIDs := make([]string, 0, submitK)
	txEndorse := make([]int64, 0, submitK)
	txCommit := make([]int64, 0, submitK)
	txTotal := make([]int64, 0, submitK)
	for i := 0; i < submitK; i++ {
		ts := time.Now()
		rep, err := sa.VerifySchemeAOutput(ctx, taskID, pf.Fixture.Outputs[i].SubmissionJSON)
		if err != nil {
			r.Status, r.FailureReason = "FAILED", fmt.Sprintf("verify server %d: %v", i+1, err)
			return r
		}
		r.TimingNS[fmt.Sprintf("server_tx_%d", i+1)] = time.Since(ts).Nanoseconds()
		lastVerify = sa.TimingOf(rep)
		lastTxID, lastBlock = rep.TxID, rep.BlockNum
		txIDs = append(txIDs, rep.TxID)
		txEndorse = append(txEndorse, lastVerify.EndorsementWaitNS)
		txCommit = append(txCommit, lastVerify.CommitStatusWaitNS)
		txTotal = append(txTotal, lastVerify.TotalNS)
	}
	var txSum int64
	for i := 1; i <= submitK; i++ {
		txSum += r.TimingNS[fmt.Sprintf("server_tx_%d", i)]
	}
	r.TimingNS["fabric_verify_tx_total"] = txSum
	r.TimingNS["fabric_verify_endorsement_wait"] = lastVerify.EndorsementWaitNS
	r.TimingNS["fabric_verify_commit_wait"] = lastVerify.CommitStatusWaitNS
	r.Fabric["tx_id"] = lastTxID
	r.Fabric["block_number"] = lastBlock
	r.Fabric["verify_tx_ids"] = txIDs
	r.Fabric["verify_tx_endorsement_ns"] = txEndorse
	r.Fabric["verify_tx_commit_ns"] = txCommit
	r.Fabric["verify_tx_total_ns"] = txTotal

	// ④ accepted query
	t3 := time.Now()
	accRep, err := sa.QuerySchemeAAcceptedOutputs(ctx, taskID)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "query accepted: "+err.Error()
		return r
	}
	r.TimingNS["sa_accepted_query"] = time.Since(t3).Nanoseconds()
	r.Bytes["accepted_query_response_bytes"] = len(accRep.Raw)
	var q struct {
		Count   int   `json:"count"`
		Indices []int `json:"indices"`
	}
	must(json.Unmarshal(accRep.Raw, &q))
	r.Correctness["accepted_count"] = q.Count
	r.Correctness["submit_k"] = submitK
	r.Correctness["all_servers_accepted"] = q.Count == c.Servers
	r.Correctness["accepted_equals_submit_k"] = q.Count == submitK

	tFetch := time.Now()
	receiver, rawSum, err := fetchPaperOutputs(sa, pf, q.Indices)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", err.Error()
		return r
	}
	r.TimingNS["receiver_fetch"] = time.Since(tFetch).Nanoseconds()
	r.Bytes["accepted_record_json_bytes_total"] = rawSum
	r.Correctness["fetched_records"] = len(q.Indices)
	r.Correctness["recovery_source"] = "Fabric accepted outputs (task, index, digest checked)"
	t4 := time.Now()
	dsum, err := receiver.DecryptServerShares(dlogBoundBits)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "paper decrypt: "+err.Error()
		return r
	}
	zs := dsum.Zs
	partialsPerProduct := dsum.PartialsPerProduct
	r.TimingNS["client_decrypt_eq20_dlog_recompose"] = time.Since(t4).Nanoseconds()
	r.TimingNS["client_decrypt_eq20_only"] = dsum.Eq20NS
	r.TimingNS["client_decrypt_dlog"] = dsum.DLOGNS
	r.Actors["number_of_decrypt_partials"] = partialsPerProduct
	r.Correctness["number_of_decrypt_partials"] = partialsPerProduct
	r.Correctness["decrypt_participants_equals_m_clients"] = partialsPerProduct == mClients
	r.Correctness["total_client_partials"] = dsum.TotalPartials
	r.Correctness["partitions_per_server"] = dsum.PartitionsPerServer

	t5 := time.Now()
	z, err := receiver.Reconstruct(zs, c.TShareInit, c.TShareInit)
	if err != nil {
		r.Status, r.FailureReason = "FAILED", "Eq.(22): "+err.Error()
		return r
	}
	r.TimingNS["output_reconstruction_eq22"] = time.Since(t5).Nanoseconds()
	want := new(big.Int).Mul(x, y)
	want.Mod(want, paperfixture.ShareMod)
	r.Correctness["reconstruction_ok"] = z.Cmp(want) == 0
	r.Correctness["reconstructed_z_hex"] = z.Text(16)
	r.Correctness["expected_xy_hex"] = want.Text(16)
	r.Correctness["privacy"] = "only the w ciphertexts and w ZKPoC are submitted; plaintext shares and client keys stay off chain"

	r.TimingNS["sequential_cpu_work"] = cpuProc + r.TimingNS["fabric_register_tx"] +
		r.TimingNS["client_decrypt_eq20_dlog_recompose"] + r.TimingNS["output_reconstruction_eq22"]
	r.TimingNS["protocol_faithful_wall_clock"] = time.Since(fullStart).Nanoseconds()
	r.TimingNS["full_response"] = r.TimingNS["protocol_faithful_wall_clock"]
	r.TimingNS["protocol_faithful_wall_clock_excluding_dlog"] =
		r.TimingNS["protocol_faithful_wall_clock"] - r.TimingNS["client_decrypt_dlog"]
	r.Correctness["cpu_work_definition"] = "sum over i of (server_i processing + server_i verify) + register + decrypt + reconstruct"
	r.Correctness["wall_clock_definition"] = "output-stage fixture through Fabric retrieval and recovery"
	r.Correctness["headline_basis"] = "protocol_faithful_wall_clock"
	r.Correctness["dlog_normalized_view"] = "protocol_faithful_wall_clock_excluding_dlog, obtained by subtracting the bounded DLOG component of the same run"

	if r.Correctness["reconstruction_ok"] == true && q.Count == submitK && partialsPerProduct == mClients {
		r.Status = "PASS"
	} else {
		r.Status, r.FailureReason = "FAILED", "Eq.(20)/Eq.(22) mismatch"
	}
	return r
}
