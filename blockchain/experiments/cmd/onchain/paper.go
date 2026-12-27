package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"c5full/blockchain/bridge"
	"c5full/blockchain/fabric/chaincode/model"
	"c5full/blockchain/fabric/chaincode/verify"
	"c5full/blockchain/fabric/client/c5"
	ec "c5full/blockchain/fabric/client/gaiec"
	"c5full/blockchain/fabric/client/gateway"
	sa "c5full/blockchain/fabric/client/schemea"
	"c5full/blockchain/protocol_fidelity/gaiec"
	"c5full/internal/c5/m1"
	"c5full/internal/mpc/schemea"
)

const dlogBoundBits = 32 // chunk size of the published finite-field comparison

type job struct {
	N, Rep, K   int
	Phase, Role string
}

func schedule(suite string) (jobs []job) {
	add := func(n, rep int, phase string, roles ...string) {
		for _, role := range roles {
			k := n/2 + 1
			if strings.HasSuffix(role, "n") {
				k = n
			}
			jobs = append(jobs, job{n, rep, k, phase, role})
		}
	}
	for i, n := range []int{3, 5, 9} {
		switch suite {
		case "verification":
			roles := []string{"C5t", "G3072n", "G3072t"}
			if n == 3 {
				roles = []string{"C5t", "G1024n", "G3072n", "G3072t"}
				add(n, 0, "smoke", roles...)
			}
			add(n, 0, "warmup", roles...)
			count := []int{10, 5, 5}[i]
			for r := 1; r <= count; r++ {
				for j := range roles {
					add(n, r, "formal", roles[(j+r-1)%len(roles)])
				}
			}
		case "complete":
			// Sequential arms of the four-position rotation. Only W=1 is reported.
			order := []string{"C5t", "", "ec1", ""}
			for r := 0; r <= 5; r++ {
				phase := "formal"
				if r == 0 {
					phase = "warmup"
				}
				for j := range order {
					if role := order[(j+r+i)%4]; role != "" {
						add(n, r, phase, role)
					}
				}
			}
		case "traffic-ff", "traffic-ec":
			other := "G3072t"
			if suite == "traffic-ec" {
				other = "ec1"
			}
			if n == 3 {
				add(n, 0, "smoke", "C5t", other)
			}
			add(n, 0, "warmup", "C5t", other)
			for r := 1; r <= []int{5, 2, 3}[i]; r++ {
				if (r%2 == 1) != (n == 9) {
					add(n, r, "formal", "C5t", other)
				} else {
					add(n, r, "formal", other, "C5t")
				}
			}
		case "caliper":
			add(n, 0, "fixture", "C5t", "G3072n")
			return
		default:
			panic("unknown suite")
		}
	}
	return
}

type event struct {
	Function                      string
	BeginNS, EndNS, ResponseBytes int64
	Write                         *gateway.TxResult `json:",omitempty"`
}

func main() {
	suite := flag.String("suite", "verification", "verification | complete | traffic-ff | traffic-ec | caliper")
	plan := flag.Bool("plan", false, "print the ordered plan without opening files or connecting")
	art := flag.String("artifacts", "artifacts/c5_l1_507", "local scalar setup")
	samples := flag.String("samples", "third_party/fabric-samples", "fabric-samples root")
	out := flag.String("out", "", "new result directory (required for live runs)")
	peer := flag.String("peer", "127.0.0.1:7051", "Org1 Gateway endpoint")
	flag.Parse()
	jobs := schedule(*suite)
	if *plan {
		must(json.NewEncoder(os.Stdout).Encode(jobs))
		return
	}
	if *out == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	traffic := strings.HasPrefix(*suite, "traffic-")
	p, m, e := bridge.LoadFullProverFromDir(*art)
	must(e)
	if p.Constraints() != 891908 || p.Ccs.GetNbPublicVariables() != 536 || m.SHA256VK != verify.VK || m.MaskCtxLen != 507 {
		panic("unexpected scalar setup or VK build pin")
	}
	v, _, e := bridge.LoadVKOnlyVerifierFromDir(*art, 1, 507)
	must(e)
	cfg, e := gateway.ConfigFromTestNetwork(*samples, "1", *peer, m1.ExecutionDomain, "c5bc")
	must(e)
	gw, e := gateway.Connect(cfg)
	must(e)
	defer gw.Close()
	cb, sb, eb := c5.NewFabricC5(gw), sa.NewFabricSchemeA(gw), ec.NewFabricGaiEC(gw)
	meta := map[string]any{"channel": cfg.Channel, "chaincode": cfg.Chaincode, "peer": *peer, "version": "2.5.7", "cc_version": "1.0", "sequence": 1}
	var table *gaiec.Table
	var tableNS int64
	if *suite == "complete" || *suite == "traffic-ec" {
		t := time.Now()
		table = gaiec.NewTable()
		tableNS = time.Since(t).Nanoseconds()
	}
	must(os.MkdirAll(filepath.Dir(*out), 0700))
	must(os.Mkdir(*out, 0700))
	f, e := os.OpenFile(filepath.Join(*out, "rows.jsonl"), os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
	must(e)
	defer f.Close()
	batch := time.Now().UTC().Format("060102150405")
	input := bufio.NewScanner(os.Stdin)
	if traffic {
		_, e := cb.NextC5()
		must(e)
	}
	for i, j := range jobs {
		if traffic && i%2 == 0 {
			fmt.Printf("Ready for pair %d (n=%d, %s, r=%d). Start recording and press Enter.\n", i/2+1, j.N, j.Phase, j.Rep)
			if !input.Scan() {
				panic("missing recording confirmation")
			}
			time.Sleep(360 * time.Millisecond)
		}
		id := fmt.Sprintf("R%s-T1-%03d-%s-%s", batch, i+1, j.Phase, j.Role)
		var calls []event
		var start, end, first, last time.Time
		var writes, verifications, reads, appBytes int
		var payload map[string]string
		gw.Guard = func(fn string) {
			if !traffic {
				return
			}
			if (first.IsZero() && strings.Contains(fn, ":Verify")) || strings.HasSuffix(fn, "AcceptedDeliveries") || strings.HasSuffix(fn, "AcceptedOutputs") {
				time.Sleep(350 * time.Millisecond)
			}
		}
		gw.Stamp = func(a, b time.Time) { start, end = a, b }
		gw.Observe = func(fn string, args []string, b []byte, tx *gateway.TxResult, ns int64) {
			calls = append(calls, event{fn, start.UnixNano(), end.UnixNano(), int64(len(b)), tx})
			if tx == nil {
				if strings.Contains(fn, ":Query") {
					appBytes += len(b)
					reads++
				}
				return
			}
			if tx.Status != "VALID" || tx.BlockNumber == 0 {
				panic("invalid commit: " + fn)
			}
			writes++
			if !strings.Contains(fn, ":Verify") {
				return
			}
			if first.IsZero() {
				first = start
			}
			last = end
			verifications++
			if *suite == "caliper" && payload == nil {
				key := "submission_json"
				if j.Role == "C5t" {
					key = "delivery_payload_hex"
				}
				payload = map[string]string{"task_id": args[0], key: args[1]}
			}
		}
		n, k := j.N, j.K
		extra := 1
		var raw any
		var status, reason string
		var timing map[string]int64
		switch j.Role {
		case "C5t":
			extra = 3
			a := runOne(p, v, m.SHA256VK, n, n/2, 1, id, j.Rep, cb, meta, m1.BottomBundleOpts{})
			a.Phase = j.Phase
			raw, status, reason, timing = a, a.Status, a.FailureReason, a.TimingNS
		case "ec1":
			a := runGaiECOne(k, k, eb, meta, "LOCAL", "MEASURED", j.Rep, j.Phase, n, n/2, n/2+1, 1, model.GaiECVariantSingle, "Gai-EC-EQ20-SINGLE-RECEIVER-ADAPTATION", id, table, tableNS)
			raw, status, reason, timing = a, a.Status, a.FailureReason, a.TimingNS
		default:
			bits := 3072
			if j.Role == "G1024n" {
				bits = 1024
			}
			pid, ok := schemea.ProfileIDForBits(bits)
			if !ok {
				panic("unknown finite-field profile")
			}
			c := saMatrixConfig{Name: fmt.Sprintf("n%d_f%d", n, n/2), Servers: n, F: n / 2, TShareInit: n/2 + 1}
			a := runSchemeAMatrixOne(sb, meta, c, 2, pid, string(pid), id, j.Rep, j.Phase, k)
			raw, status, reason = a, a.Status, a.FailureReason
		}
		ok := status == "PASS" && verifications == k && writes == extra+k && reads == k+1
		row := map[string]any{"id": id, "suite": *suite, "job": j, "ok": ok, "raw": raw, "calls": calls, "verification_ns": last.Sub(first).Nanoseconds(), "index_and_records_bytes": appBytes}
		if ok && *suite == "complete" {
			var slowest int64
			for s := 1; s <= k; s++ {
				value := timing[fmt.Sprintf("generation_server_%d", s)]
				if value <= 0 {
					panic("missing generation interval")
				}
				slowest = max(slowest, value)
			}
			row["estimated_task_ns"] = timing["full_response"] - timing["proof_generation"] + slowest
		}
		must(json.NewEncoder(f).Encode(row))
		must(f.Sync())
		if !ok {
			panic(fmt.Sprintf("%s failed: %s, writes=%d verification=%d queries=%d", id, reason, writes, verifications, reads))
		}
		if *suite == "caliper" {
			name := "schemea"
			if j.Role == "C5t" {
				name = "c5"
			}
			data, e := json.Marshal(payload)
			must(e)
			must(os.WriteFile(filepath.Join(*out, name+"_payload.real.json"), data, 0600))
		}
		if traffic {
			time.Sleep(350 * time.Millisecond)
		}
		fmt.Println("PASS", id)
		if traffic && i%2 == 1 {
			time.Sleep(800 * time.Millisecond)
			fmt.Println("End recording for pair", i/2+1)
		}
	}
}
