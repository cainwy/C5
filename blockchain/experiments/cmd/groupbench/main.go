// Command groupbench measures the B4.5 local group-level comparison under
// identical boundaries: finite-field strict N (P=3072/Q=256, m=2, n=3, f=1,
// K=3 deliveries verified and recovered, 8x32-bit chunks) vs secp256k1 Gai-EC
// (m=2, n=3, f=1, K=3) plus C5 single-proof verification.
package main

import (
	cryptorand "crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"c5full/blockchain/bridge"
	"c5full/blockchain/experiments/analysis/stats"
	"c5full/blockchain/protocol_fidelity/gaiec"
	"c5full/blockchain/protocol_fidelity/sapaper"
	"c5full/blockchain/tests/harness"
)

type row struct {
	Suite   string `json:"suite"`
	Scheme  string `json:"scheme"`
	Profile string `json:"profile"`
	Metric  string `json:"metric"`
	Phase   string `json:"phase"`
	Rep     int    `json:"rep"`
	ValueNS int64  `json:"value_ns"`
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "GROUPBENCH_FAILED: %v\n", err)
	os.Exit(1)
}

func rotate(base []string, shift int) []string {
	out := make([]string, len(base))
	for i := range base {
		out[i] = base[(i+shift)%len(base)]
	}
	return out
}

func main() {
	n := flag.Int("n", 3, "server count")
	f := flag.Int("f", 1, "fault tolerance")
	m := flag.Int("m", 2, "cooperating clients")
	verifyReps := flag.Int("verify-reps", 30, "measured verification/generation reps")
	recoverReps := flag.Int("recover-reps", 5, "measured recovery reps")
	warmup := flag.Int("warmup", 1, "verification/generation warmup reps")
	recoverWarmup := flag.Int("recover-warmup", 1, "recovery warmup reps")
	saProfile := flag.Int("sa-profile", 3072, "finite-field profile 3072 (N) or 1024 (M)")
	seed := flag.String("seed", "fig2-sa-N-n3", "finite-field seed")
	artifacts := flag.String("artifacts", "./artifacts/c5_l1_507", "C5 VK dir")
	c5fx := flag.String("c5-fixture", "./fixtures/c5_l1_507.json", "C5 fixture")
	doC5 := flag.Bool("with-c5", true, "include C5 single-proof verification")
	outDir := flag.String("out", "./data/b4_group", "output directory")
	flag.Parse()
	if *n < 2 || *f < 1 || *n < 2**f+1 || *m < 1 {
		fail(fmt.Errorf("bad n/f/m"))
	}
	t := *f + 1
	k := *n
	if k < t || k > *n {
		fail(fmt.Errorf("bad K"))
	}

	// ---- C5 single-proof verification (reuses existing fixture + VK) ----
	var c5Verify func() error
	var c5Meta map[string]any
	if *doC5 {
		verifier, man, err := bridge.LoadVKOnlyVerifierFromDir(*artifacts, 1, 507)
		if err != nil {
			fail(err)
		}
		cfx, err := harness.LoadC5Fixture(*c5fx)
		if err != nil {
			fail(err)
		}
		taskRec, err := cfx.TaskRecord()
		if err != nil {
			fail(err)
		}
		alpha := cfx.CertJSONAlpha()
		pubTask, err := bridge.RebuildPublicTask(taskRec, &alpha)
		if err != nil {
			fail(err)
		}
		d := harness.MustDecodePayload(cfx.Deliveries[0].PayloadHex, taskRec)
		pf, err := verifier.ParseProof(d.Proof)
		if err != nil {
			fail(err)
		}
		pub, err := verifier.PublicWitness(pubTask, d)
		if err != nil {
			fail(err)
		}
		if man.Constraints != 891908 {
			fail(fmt.Errorf("C5 constraint count drift: %d", man.Constraints))
		}
		c5Verify = func() error { return verifier.Verify(pf, pub) }
		c5Meta = map[string]any{
			"scheme": "C5", "profile": "C5-L1-507", "proof_bytes": len(d.Proof),
			"constraints": man.Constraints, "vk_hash": man.SHA256VK,
			"boundary": "one Groth16 verification of R_del (in-process, QPC, no Fabric)",
		}
	}

	// ---- Finite-field strict N/M real computation fixture ----
	var fk sapaper.ProfileKind
	fseed := *seed
	profName := "SA-PAPER-N-3072-256-P32+BSGS"
	switch *saProfile {
	case 3072:
		fk = sapaper.ProfileN
	case 1024:
		fk = sapaper.ProfileM
		profName = "SA-PAPER-M-1024-256-P32+BSGS"
		if fseed == "fig2-sa-N-n3" {
			fseed = "fig2-sa-M-n3"
		}
	default:
		fail(fmt.Errorf("unsupported -sa-profile %d", *saProfile))
	}
	task, err := sapaper.NewSATaskProfile(fk, *n, t, *m, fseed)
	if err != nil {
		fail(fmt.Errorf("finite profile: %w", err))
	}
	tb := nowNSB4()
	ffx, err := task.BuildComputation(big.NewInt(0x1234567), big.NewInt(0x89abcde), "b4group")
	if err != nil {
		fail(fmt.Errorf("finite compute: %w", err))
	}
	buildNS := nowNSB4() - tb
	for _, sm := range ffx.Servers {
		ok, err := ffx.VerifyServer(sm.Index)
		if err != nil || !ok {
			fail(fmt.Errorf("finite verify server %d: %v", sm.Index, err))
		}
	}
	ffirst := ffx.Servers[0]
	fz := new(big.Int).Set(ffirst.ZShare)
	fzr := new(big.Int).Set(ffirst.ZBlind)
	fVerify := func() (sapaper.VerifyTimings, error) { return ffx.VerifyServerStaged(1) }
	ctB, poKB := ffx.VerifyServerBytes(1)
	fGen := func(s string) (sapaper.DeliveryGenTimings, error) {
		return task.GenerateDeliveryTimed(fz, fzr, s)
	}
	var fRecs []sapaper.AcceptedCiphertexts
	for _, sm := range ffx.Servers {
		fRecs = append(fRecs, sapaper.AcceptedCiphertexts{Index: sm.Index, Cts: sm.Cts})
	}
	tb2 := nowNSB4()
	ftable, err := task.Group.NewBSGSTable(task.EG.ChunkBits)
	if err != nil {
		fail(err)
	}
	fTableNS := nowNSB4() - tb2
	// Verification needs the Fixture (server ciphertexts/proofs) for the full
	// loop; the fixture is only a public-transcript benchmark object and no
	// plaintext reference is present after BuildComputation.
	task.AggregateS = nil
	fExpected := new(big.Int).Mod(new(big.Int).Mul(big.NewInt(0x1234567), big.NewInt(0x89abcde)), task.ScalarMod)
	fRecover := func() (*big.Int, sapaper.RecoverTimings, error) {
		return task.RecoverAcceptedStaged(fRecs, ftable)
	}
	ffMeta := map[string]any{
		"scheme": "Gai-FF", "profile": profName, "P_bits": task.Group.P.BitLen(),
		"Q_bits": task.ScalarMod.BitLen(), "P_hex": fmt.Sprintf("%x", task.Group.P),
		"Q_hex": fmt.Sprintf("%x", task.ScalarMod), "G_hex": fmt.Sprintf("%x", task.Group.G),
		"Q_divides_P_minus_1": new(big.Int).Mod(new(big.Int).Sub(task.Group.P, big.NewInt(1)), task.ScalarMod).Sign() == 0,
		"G_is_order_Q":        new(big.Int).Exp(task.Group.G, task.ScalarMod, task.Group.P).Cmp(big.NewInt(1)) == 0 && task.Group.G.Cmp(big.NewInt(1)) != 0,
		"G_non_identity":      task.Group.G.Cmp(big.NewInt(1)) != 0,
		"n":                   *n, "f": *f, "t": t, "m": *m, "K": k, "k": task.EG.K, "chunk_bits": task.EG.ChunkBits, "w": task.EG.W(),
		"build_computation_total_ns": buildNS,
		"bsgs_table_precompute_ns":   fTableNS, "bsgs_table_entries": ftable.Entries,
		"ciphertext_bytes_per_delivery": ctB, "proof_bytes_per_delivery": poKB,
		"table_policy": "65537-entry BSGS table precomputed once; excluded from RecoverAcceptedStaged timing",
	}
	_ = k

	// ---- EC counterpart ----
	eclients, err := gaiec.NewClients(*m, cryptorand.Reader)
	if err != nil {
		fail(err)
	}
	x, y := big.NewInt(0x1234567), big.NewInt(0x89abcde)
	etr, eopen, err := gaiec.Compute(eclients.PublicKey(), *n, t, x, y, cryptorand.Reader)
	if err != nil {
		fail(err)
	}
	est, err := etr.Derive()
	if err != nil {
		fail(err)
	}
	edeliv := make([]gaiec.Delivery, k)
	eaccepted := make([]gaiec.Accepted, 0, k)
	for i := 0; i < k; i++ {
		d, err := gaiec.Encrypt(est.H, eopen[i], cryptorand.Reader)
		if err != nil {
			fail(err)
		}
		edeliv[i] = d
		a, _, err := est.VerifyStaged(d)
		if err != nil {
			fail(err)
		}
		eaccepted = append(eaccepted, a)
	}
	tb3 := nowNSB4()
	etable := gaiec.NewTable()
	eTableNS := nowNSB4() - tb3
	eVerify := func() (gaiec.VerifyTimings, error) {
		_, tm, err := est.VerifyStaged(edeliv[0])
		return tm, err
	}
	eGen := func(_ string) (int64, error) {
		_, ns, err := gaiec.EncryptTimed(est.H, eopen[0], cryptorand.Reader)
		return ns, err
	}
	eExpected := new(big.Int).Mod(new(big.Int).Mul(x, y), mustBig(gaiec.ScalarOrderHex()))
	eRecover := func() (*big.Int, gaiec.RecoverTimings, error) {
		return est.RecoverStaged(eclients, etable, eaccepted[:])
	}
	ecMeta := map[string]any{
		"scheme": "Gai-EC", "profile": "Gai-EC/secp256k1/k256/p32/w8",
		"curve": "secp256k1", "group_order_hex": gaiec.ScalarOrderHex(), "base_point_hex": gaiec.BasePointHex(),
		"n": *n, "f": *f, "t": t, "m": *m, "K": k, "k": 256, "chunk_bits": gaiec.ChunkBits, "w": gaiec.Chunks,
		"bsgs_table_precompute_ns": eTableNS, "bsgs_table_entries": gaiec.BSGSEntries,
		"ciphertext_bytes_per_delivery": gaiec.Chunks * 128, "proof_bytes_per_delivery": gaiec.Chunks * 192,
		"table_policy": "65536-entry baby-step table precomputed once; excluded from RecoverStaged timing",
	}

	rows := []row{}
	// ---- Verification + generation loop, rotated order ----
	vOrder := []string{"finite", "ec"}
	if c5Verify != nil {
		vOrder = append(vOrder, "c5")
	}
	total := *warmup + *verifyReps
	for i := 0; i < total; i++ {
		phase := "measured"
		if i < *warmup {
			phase = "warmup"
		}
		for _, g := range rotate(vOrder, i%len(vOrder)) {
			switch g {
			case "c5":
				t0 := nowNSB4()
				if err := c5Verify(); err != nil {
					fail(fmt.Errorf("C5 verify: %w", err))
				}
				rows = append(rows, row{Suite: "c5", Scheme: "C5", Profile: "C5-L1-507", Metric: "proof_verification", Phase: phase, Rep: i, ValueNS: nowNSB4() - t0})
			case "ec":
				vt, err := eVerify()
				if err != nil {
					fail(fmt.Errorf("EC verify: %w", err))
				}
				rows = append(rows,
					row{Suite: "ec", Scheme: "Gai-EC", Profile: "Gai-EC(secp256k1,m=2)", Metric: "zkpoc_verify", Phase: phase, Rep: i, ValueNS: vt.ZKPoCNS},
					row{Suite: "ec", Scheme: "Gai-EC", Profile: "Gai-EC(secp256k1,m=2)", Metric: "commitment_check", Phase: phase, Rep: i, ValueNS: vt.CommitmentNS},
					row{Suite: "ec", Scheme: "Gai-EC", Profile: "Gai-EC(secp256k1,m=2)", Metric: "full_verify", Phase: phase, Rep: i, ValueNS: vt.TotalNS})
				ns, err := eGen("")
				if err != nil {
					fail(fmt.Errorf("EC generate: %w", err))
				}
				rows = append(rows, row{Suite: "ec", Scheme: "Gai-EC", Profile: "Gai-EC(secp256k1,m=2)", Metric: "delivery_generation", Phase: phase, Rep: i, ValueNS: ns})
			case "finite":
				vt, err := fVerify()
				if err != nil {
					fail(fmt.Errorf("finite verify: %w", err))
				}
				rows = append(rows,
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "zkpoc_verify", Phase: phase, Rep: i, ValueNS: vt.ZKPoCNS},
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "commitment_check", Phase: phase, Rep: i, ValueNS: vt.CommitmentNS},
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "full_verify", Phase: phase, Rep: i, ValueNS: vt.TotalNS})
				gt, err := fGen(fmt.Sprintf("%s::gen::%d", fseed, i))
				if err != nil {
					fail(fmt.Errorf("finite generate: %w", err))
				}
				rows = append(rows,
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "delivery_generation", Phase: phase, Rep: i, ValueNS: gt.TotalNS},
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "delivery_encrypt", Phase: phase, Rep: i, ValueNS: gt.EncryptNS},
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "delivery_proof_gen", Phase: phase, Rep: i, ValueNS: gt.ProofNS})
			}
		}
	}
	// ---- Recovery loop, alternated finite/EC ----
	rOrder := []string{"finite", "ec"}
	totalR := *recoverWarmup + *recoverReps
	for i := 0; i < totalR; i++ {
		phase := "measured"
		if i < *recoverWarmup {
			phase = "warmup"
		}
		for _, g := range rotate(rOrder, i%len(rOrder)) {
			switch g {
			case "finite":
				z, tm, err := fRecover()
				if err != nil || z.Cmp(fExpected) != 0 {
					fail(fmt.Errorf("finite recovery mismatch: z=%v err=%v", z, err))
				}
				rows = append(rows,
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "recovery_total", Phase: phase, Rep: i, ValueNS: tm.TotalNS},
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "recovery_chunk_decrypt", Phase: phase, Rep: i, ValueNS: tm.ChunkDecryptNS},
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "recovery_dlog", Phase: phase, Rep: i, ValueNS: tm.DLogNS},
					row{Suite: "finite", Scheme: "Gai-FF", Profile: profName, Metric: "recovery_reconstruct", Phase: phase, Rep: i, ValueNS: tm.ReconstructNS})
			case "ec":
				z, tm, err := eRecover()
				if err != nil || z.Cmp(eExpected) != 0 {
					fail(fmt.Errorf("EC recovery mismatch: z=%v err=%v", z, err))
				}
				rows = append(rows,
					row{Suite: "ec", Scheme: "Gai-EC", Profile: "Gai-EC(secp256k1,m=2)", Metric: "recovery_total", Phase: phase, Rep: i, ValueNS: tm.TotalNS},
					row{Suite: "ec", Scheme: "Gai-EC", Profile: "Gai-EC(secp256k1,m=2)", Metric: "recovery_chunk_decrypt", Phase: phase, Rep: i, ValueNS: tm.ChunkDecryptNS},
					row{Suite: "ec", Scheme: "Gai-EC", Profile: "Gai-EC(secp256k1,m=2)", Metric: "recovery_dlog", Phase: phase, Rep: i, ValueNS: tm.DLogNS},
					row{Suite: "ec", Scheme: "Gai-EC", Profile: "Gai-EC(secp256k1,m=2)", Metric: "recovery_reconstruct", Phase: phase, Rep: i, ValueNS: tm.ReconstructNS})
			}
		}
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fail(err)
	}
	fh, err := os.Create(filepath.Join(*outDir, "group_raw.jsonl"))
	if err != nil {
		fail(err)
	}
	enc := json.NewEncoder(fh)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			fail(err)
		}
	}
	_ = fh.Close()

	type mk struct{ Suite, Metric string }
	vals := map[mk][]int64{}
	for _, r := range rows {
		if r.Phase == "measured" {
			vals[mk{r.Suite, r.Metric}] = append(vals[mk{r.Suite, r.Metric}], r.ValueNS)
		}
	}
	statsOut := map[string]any{}
	for k2, v := range vals {
		if statsOut[k2.Suite] == nil {
			statsOut[k2.Suite] = map[string]any{}
		}
		statsOut[k2.Suite].(map[string]any)[k2.Metric] = stats.Summarize(v)
	}
	summary := map[string]any{
		"schema": "c5-b4-groupbench-v1",
		"config": map[string]any{
			"n": *n, "f": *f, "t": t, "m": *m, "K": k,
			"verify_reps": *verifyReps, "verify_warmup": *warmup,
			"recover_reps": *recoverReps, "recover_warmup": *recoverWarmup,
			"order_rule_verify":   "rotate [finite, ec, c5] by rep mod 3",
			"order_rule_recovery": "rotate [finite, ec] by rep mod 2",
			"platform":            "Windows 10, Go 1.25.7, single process; high-resolution QPC timers in each package",
		},
		"metadata":      map[string]any{"c5": c5Meta, "finite": ffMeta, "ec": ecMeta},
		"stats":         statsOut,
		"generated_utc": time.Now().UTC().Format(time.RFC3339),
	}
	b, _ := json.MarshalIndent(summary, "", "  ")
	if err := os.WriteFile(filepath.Join(*outDir, "group_summary.json"), append(b, '\n'), 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("GROUPBENCH_OK rows=%d out=%s\n", len(rows), *outDir)
	for _, s := range []string{"c5", "ec", "finite"} {
		if statsOut[s] == nil {
			continue
		}
		for mname, st := range statsOut[s].(map[string]any) {
			sm := st.(stats.Summary)
			fmt.Printf("  %-6s %-24s median=%10.3f ms n=%d min=%.3f max=%.3f\n", s, mname,
				float64(sm.MedianNS)/1e6, sm.N, float64(sm.MinNS)/1e6, float64(sm.MaxNS)/1e6)
		}
	}
}

func mustBig(hexStr string) *big.Int {
	x, ok := new(big.Int).SetString(hexStr, 16)
	if !ok {
		panic("bad hex bigint")
	}
	return x
}
