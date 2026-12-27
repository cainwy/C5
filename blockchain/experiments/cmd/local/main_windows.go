// Local Windows QPC measurements for Fig. 2(a) and Fig. 3.
package main

import (
	"c5full/blockchain/bridge"
	"c5full/blockchain/protocol_fidelity/sapaper"
	"c5full/blockchain/repro/schemea/paperfixture"
	"c5full/blockchain/tests/harness"
	"c5full/internal/c5/m1"
	"c5full/internal/mpc/schemea"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const batch = "local"

type rec = map[string]any

var k = syscall.NewLazyDLL("kernel32.dll")
var counter = k.NewProc("QueryPerformanceCounter")
var freq = ticks(k.NewProc("QueryPerformanceFrequency"))

func ticks(f *syscall.LazyProc) int64 {
	var v int64
	ok, _, e := f.Call(uintptr(unsafe.Pointer(&v)))
	if ok == 0 || v <= 0 {
		panic(e)
	}
	return v
}
func now() int64 { return ticks(counter) }
func check(b bool) {
	if !b {
		panic("integrity check")
	}
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func hash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func write(dst string, data any) {
	f, e := os.OpenFile(dst, os.O_WRONLY|os.O_EXCL|os.O_CREATE, 0600)
	must(e)
	defer f.Close()
	must(json.NewEncoder(f).Encode(data))
	must(f.Sync())
}
func row(label, metric string, i int, a, b int64) rec {
	check(a < b)
	phase := "formal"
	rep := i + 1
	if i < 0 {
		phase = "warmup"
		rep = i + 4
	}
	return rec{"batch": batch, "scheme": label, "metric": metric, "phase": phase, "rep": rep, "ticks0": a, "ticks1": b, "hz": freq, "ns": (b - a) * 1000000000 / freq, "ok": true}
}
func fig2(params, fixture, dst string) {
	v, man, e := bridge.LoadVKOnlyVerifierFromDir(params, 1, 507)
	must(e)
	c, e := harness.LoadC5Fixture(fixture)
	must(e)
	task, e := c.TaskRecord()
	must(e)
	a := c.CertJSONAlpha()
	pub, e := bridge.RebuildPublicTask(task, &a)
	must(e)
	d := harness.MustDecodePayload(c.Deliveries[0].PayloadHex, task)
	proof, e := v.ParseProof(d.Proof)
	must(e)
	input, e := v.PublicWitness(pub, d)
	must(e)
	check(man.Constraints == 891908 && len(d.Proof) == 292)
	data := []rec{}
	for i := -3; i < 30; i++ {
		t := now()
		if e := v.Verify(proof, input); e != nil {
			panic(e)
		}
		end := now()
		q := row("C5", "proof", i, t, end)
		q["profile"] = "L1-507"
		q["vk"] = man.SHA256VK
		q["proof_bytes"] = len(d.Proof)
		q["delivery_sha256"] = hash(c.Deliveries[0].PayloadHex)
		data = append(data, q)
	}
	for _, bits := range []int{1024, 3072} {
		pid, ok := schemea.ProfileIDForBits(bits)
		check(ok && (bits == 1024 && pid == schemea.PUB1024 || bits == 3072 && pid == schemea.PUB128))
		pf, e := paperfixture.Build(pid, 3, 3, 2, big.NewInt(0x1234567), big.NewInt(0x89abcde), "off", fmt.Sprintf("fig1a-sa-%d", bits))
		must(e)
		r, e := pf.Fixture.TaskRecord()
		must(e)
		sp, e := bridge.SAParamsFromRecord(r)
		must(e)
		width := pf.Fixture.Width()
		sub, e := pf.Fixture.Submission(0)
		must(e)
		ct, pfs, e := bridge.DecodeSchemeAOutput(sub, width)
		must(e)
		order := new(big.Int).Sub(sp.Params.P, big.NewInt(1))
		expected, e := bridge.DecodeSchemeAElement(r.ExpectedCommitmentsHex[0], width)
		must(e)
		check(sp.Params.P.BitLen() == bits && len(ct) == 8 && len(pfs) == 8 && pf.Fixture.W == 8 && pf.Fixture.ChunkBits == 32)
		name := fmt.Sprintf("Gai-%d", bits)
		bb, e := json.Marshal(sub)
		must(e)
		finger := hash(string(bb))
		for i := -3; i < 30; i++ {
			start := now()
			n, err := bridge.VerifyZKPoCsBoundToCiphertexts(sp, ct, pfs, order)
			if err != nil {
				panic(err)
			}
			end := now()
			check(n == 8)
			t := now()
			ok, err := bridge.VerifyCiphertextsAgainstCommitment(sp.Params, ct, expected)
			if err != nil || !ok {
				panic("commitment")
			}
			last := now()
			for _, u := range []rec{row(name, "proof", i, start, end), row(name, "commitment", i, t, last)} {
				u["profile"] = pid
				u["m"] = 3
				u["chunks"] = n
				u["chunk_bits"] = pf.Fixture.ChunkBits
				u["p_bits"] = sp.Params.P.BitLen()
				u["p_sha256"] = hash(sp.Params.P.Text(16))
				u["exponent"] = "P-1"
				u["delivery_sha256"] = finger
				data = append(data, u)
			}
		}
	}
	write(dst, rec{"n": 3, "f": 1, "t": 2, "L": 1, "clock": "QPC", "go": runtime.Version(), "rows": data})
}
func candidates(dst string) []*sapaper.Task {
	tasks := []*sapaper.Task{}
	audit := []rec{}
	for _, s := range []string{"M", "N"} {
		bits, kind := 1024, sapaper.ProfileM
		if s == "N" {
			bits, kind = 3072, sapaper.ProfileN
		}
		for _, n := range []int{3, 5, 9} {
			base := fmt.Sprintf("fig2-sa-%s-n%d", s, n)
			selected := false
			for i := 0; i <= 128; i++ {
				seed := base
				if i > 0 {
					seed += fmt.Sprintf("-candidate-%03d", i)
				}
				task, e := sapaper.NewSATaskProfile(kind, n, n/2+1, 3, seed)
				u := rec{"seed": seed, "profile": s, "n": n, "f": n / 2, "t": n/2 + 1, "m": 3, "goal_p": bits, "selected": false}
				if e != nil {
					u["reason"] = e.Error()
					audit = append(audit, u)
					continue
				}
				p, q, g := task.Group.P, task.ScalarMod, task.Group.G
				check(task.N == n && task.T == n/2+1 && task.M == 3 && task.EG.ChunkBits == 32 && task.Profile.W == 8 && task.EG.K == 256 && task.Group.ExpMod.Cmp(q) == 0)
				u["p_bits"] = p.BitLen()
				u["q_bits"] = q.BitLen()
				u["parameters"] = fmt.Sprintf("%x/%x/%x", p, q, g)
				u["fingerprint"] = hash(u["parameters"].(string))
				u["frozen_checks"] = true
				selected = p.BitLen() == bits && q.BitLen() == 256
				u["selected"] = selected
				if selected {
					u["reason"] = "first valid"
					tasks = append(tasks, task)
				} else {
					u["reason"] = "actual bit length"
				}
				audit = append(audit, u)
				fmt.Println(seed, p.BitLen(), q.BitLen(), selected)
				if selected {
					break
				}
			}
			check(selected)
		}
	}
	write(dst, audit)
	return tasks
}
func fig3(dst string) {
	ts := candidates(dst + "/candidates.json")
	for _, g := range ts {
		n := g.N
		f := n / 2
		s := "M"
		if g.Group.P.BitLen() == 3072 {
			s = "N"
		}
		fx, e := g.BuildFixture(big.NewInt(0x1234567), big.NewInt(0x89abcde), "fig2")
		must(e)
		tab, e := g.Group.NewBSGSTable(g.EG.ChunkBits)
		must(e)
		indices := make([]int, g.T)
		for i := range indices {
			indices[i] = i + 1
		}
		cseed := fmt.Sprintf("fig2-c5-n%d", n)
		tk, e := m1.NewTask(n, f, 1, cseed)
		must(e)
		ds := map[int]*m1.Delivery{}
		for i := 0; i <= f; i++ {
			ds[i] = tk.MakeDelivery(i)
		}
		data := []rec{}
		for i := 0; i < 5; i++ {
			a := now()
			out := tk.Recover(ds)
			if !out.IsOK() {
				panic("C5 recovery")
			}
			b := now()
			got := out.Value.([]*big.Int)
			check(len(got) == 1 && got[0].Cmp(tk.Outputs[0].ZCoeff[0]) == 0)
			u := row("C5", "recovery", i, a, b)
			u["recovered_hash"] = hash(got[0].Text(16))
			u["expected_hash"] = hash(tk.Outputs[0].ZCoeff[0].Text(16))
			data = append(data, u)
		}
		for i := 0; i < 5; i++ {
			a := now()
			z, e := fx.RecoverOutputWithTable(indices, tab)
			must(e)
			if z.Cmp(fx.Expected) != 0 {
				panic("Gai recovery")
			}
			b := now()
			u := row("Gai", "recovery", i, a, b)
			u["recovered_hash"] = hash(z.Text(16))
			u["expected_hash"] = hash(fx.Expected.Text(16))
			data = append(data, u)
		}
		write(fmt.Sprintf("%s/%s%d.json", dst, s, n), rec{"profile": s, "n": n, "f": f, "t": g.T, "m": g.M, "L": 1, "w": g.Profile.W, "bits": g.EG.ChunkBits, "seed": g.Seed, "cseed": cseed, "p_bits": g.Group.P.BitLen(), "q_bits": g.ScalarMod.BitLen(), "indices": indices, "rows": data})
		fmt.Println("OK", s, n, time.Now())
	}
}
func main() {
	check(runtime.GOMAXPROCS(0) == 4 && runtime.GOOS == "windows" && runtime.GOARCH == "amd64")
	if len(os.Args) < 2 || (os.Args[1] == "f2" && len(os.Args) != 5) || (os.Args[1] == "f3" && len(os.Args) != 3) {
		panic("usage: local f2 PARAMS FIXTURE OUTPUT.json | local f3 OUTPUT_DIR")
	}
	now()
	switch os.Args[1] {
	case "f2":
		fig2(os.Args[2], os.Args[3], os.Args[4])
	case "f3":
		must(os.Mkdir(os.Args[2], 0700))
		fig3(os.Args[2])
	default:
		panic("f2 or f3")
	}
	fmt.Println("PASS", time.Now())
}
