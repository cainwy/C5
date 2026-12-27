// b7fix is a correctness driver only. All positive transactions wait for validation.
package main

import (
	"bytes"
	"c5full/blockchain/bridge"
	"c5full/blockchain/experiments/backend"
	"c5full/blockchain/fabric/chaincode/model"
	"c5full/blockchain/fabric/chaincode/verify"
	"c5full/blockchain/fabric/client/c5"
	"c5full/blockchain/fabric/client/gateway"
	"c5full/blockchain/fixflow"
	"c5full/internal/c5/host"
	"c5full/internal/c5/m1"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/hyperledger/fabric-gateway/pkg/client"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/gateway"
	"google.golang.org/grpc/status"
	"math/big"
	"strings"
	"time"
)

var ctx = context.Background()
var be backend.C5Backend
var prover *m1.Prover
var tag string

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func check(ok bool, label string) {
	if !ok {
		panic(label)
	}
}
func log(id, layer string, x any) {
	b, e := json.Marshal(map[string]any{"case": id, "layer": layer, "observed": x})
	must(e)
	fmt.Println(string(b))
}
func valid(id string, r *backend.Reply, e error) {
	must(e)
	check(r.Status == "VALID" && r.BlockNum > 0, id)
	log(id, "VALID", []any{r.TxID, r.BlockNum, 0})
}
func reject(id string, e error, want string) {
	check(e != nil, id+" accepted")
	s := status.Convert(e)
	for _, d := range s.Details() {
		if v, ok := d.(*pb.ErrorDetail); ok && strings.Contains(v.Message, "chaincode response 500") && strings.Contains(v.Message, want) {
			log(id, "ENDORSEMENT_REJECTED", v.Message)
			return
		}
	}
	panic(fmt.Sprintf("%s wrong rejection: %v %v", id, e, s.Details()))
}
func connect(samples, org, addr string) *gateway.Client {
	cfg, e := gateway.ConfigFromTestNetwork(samples, org, addr, m1.ExecutionDomain, "c5bc")
	must(e)
	gw, e := gateway.Connect(cfg)
	must(e)
	return gw
}

type job struct {
	id  string
	p   *fixflow.Parties
	a   verify.Enrollment
	t   *m1.Task
	rec *model.PublicTaskRecord
	c   *model.CertificateRecord
}

func presence(id, want string) {
	b, e := be.ReadC5(id, "presence")
	must(e)
	var got string
	must(json.Unmarshal(b, &got))
	check(got == want, "presence "+id+got)
	log(id, "active/task/cert/final", got)
}
func prepare(label string, p *fixflow.Parties, f int) *job {
	slot, e := be.NextC5()
	must(e)
	j := &job{p: p, id: tag + "-" + label}
	j.a = p.Enrollment(j.id, slot, f)
	r, e := be.EnrollC5(fixflow.Payload(j.a))
	valid(label+" enroll", r, e)
	must(fixflow.Active(be, j.a))
	log(label, "forward/reverse/slot", []string{j.id, j.a.Reverse(), slot})
	t, _, _, _, e := fixflow.Compute(be, j.a, p, big.NewInt(11), big.NewInt(13))
	must(e)
	j.t = t
	check(len(t.Views) == t.N && t.Outputs[0].ZCoeff[0].Cmp(big.NewInt(143)) == 0, "views/product")
	j.rec, e = bridge.PublicTaskRecordFromTask(t, j.id, "c5-l1-507", verify.VK, 507, 891908)
	must(e)
	r, e = be.RegisterC5Task(ctx, j.rec)
	valid(label+" candidate", r, e)
	ix := []int{}
	for i := 0; i < t.N-t.F; i++ {
		ix = append(ix, i)
	}
	j.c = j.cert(ix...)
	return j
}
func (j *job) cert(ix ...int) *model.CertificateRecord {
	c, e := bridge.CertificateFromTask(j.t, ix)
	must(e)
	c.TaskID = j.id
	c.CertHash = bridge.CertHash(c)
	return c
}
func (j *job) final() {
	r, e := be.FinalizeC5State(ctx, j.id, j.c)
	valid(j.id+" finalize", r, e)
	_, _, s, e := fixflow.Reader(be, j.id, nil)
	must(e)
	check(s.Cert.CertHash == j.c.CertHash && j.t.Finality.Finalize(s.Task.AlphaHex), "final hash")
	log(j.id, "verified final", s.Final.CertHash)
}
func (j *job) prove(i int) *m1.Delivery {
	t, dr, s, e := fixflow.Reader(be, j.id, nil)
	must(e)
	check(s.Cert.CertHash == j.c.CertHash && j.t.VerifyFinalized().IsOK(), "before proof")
	d := j.t.MakeDelivery(i)
	_, d.Proof, _, e = prover.Prove(j.t, d)
	must(e)
	d.HasProof = true
	j.t.SignWithProof(d)
	check(t.VerifyDel(prover, dr, d).IsOK(), "local proof")
	log(j.id, "local VerifyDel", []any{i + 1, len(d.Proof), fmt.Sprintf("%x", sha256.Sum256(d.Proof))})
	return d
}
func payload(d *m1.Delivery, i int) string {
	var c []string
	for _, u := range d.C {
		c = append(c, fmt.Sprintf("%064x", u))
	}
	b, e := model.CanonicalDeliveryBytes(i, hex.EncodeToString(host.EncodePoint(d.R, false)), c, hex.EncodeToString(d.Sig), hex.EncodeToString(d.Proof))
	must(e)
	return hex.EncodeToString(b)
}
func indices(id string) string {
	r, e := be.QueryC5AcceptedDeliveries(ctx, id)
	must(e)
	var q struct {
		Indices []int
		Count   int
	}
	must(json.Unmarshal(r.Raw, &q))
	check(len(q.Indices) == q.Count, "count")
	return fmt.Sprint(q.Indices)
}
func submit(label, id string, d *m1.Delivery, index int, want, post string) {
	pre := indices(id)
	r, e := be.VerifyC5Delivery(ctx, id, payload(d, index))
	if want == "" {
		valid(label, r, e)
	} else {
		reject(label, e, want)
		check(pre == post, label+" changed")
	}
	got := indices(id)
	log(label, "accepted", []string{pre, got})
	check(got == post, label+" post "+got)
}
func recover(id string, x *big.Int, ids ...int) {
	t, dr, s, e := fixflow.Reader(be, id, x)
	must(e)
	ds := map[int]*m1.Delivery{}
	for _, i := range ids {
		r, e := be.QueryC5AcceptedDelivery(ctx, id, i)
		must(e)
		var rec model.AcceptedDeliveryRecord
		must(json.Unmarshal(r.Raw, &rec))
		d, e := bridge.DecodeDeliveryFromModel(&rec, t.N, t.L)
		must(e)
		b, e := hex.DecodeString(payload(d, i))
		must(e)
		check(rec.TaskID == id && rec.Index == i && rec.CertHash == s.Final.CertHash && fmt.Sprintf("%x", sha256.Sum256(b)) == rec.DigestHex && t.VerifyDel(prover, dr, d).IsOK(), "receiver read")
		ds[i-1] = d
	}
	result := t.Recover(ds)
	if len(ds) < t.F+1 {
		check(result.Status == m1.StatusInsufficientThreshold, "threshold")
	} else {
		check(result.IsOK() && result.Value.([]*big.Int)[0].Cmp(big.NewInt(143)) == 0, "output")
	}
	log(id, "fresh reader", []any{ids, result.Status})
}
func race(g *gateway.Client, p *fixflow.Parties) {
	slot, e := be.NextC5()
	must(e)
	var txs []*client.Transaction
	var enroll []verify.Enrollment
	for _, suffix := range []string{"left", "right"} {
		a := p.Enrollment(tag+"-"+suffix, slot, 1)
		enroll = append(enroll, a)
		prop, e := g.Contract().NewProposal("C5Contract:EnrollC5", client.WithArguments(fixflow.Payload(a)))
		must(e)
		tr, e := prop.Endorse()
		must(e)
		txs = append(txs, tr)
		log("B3", "endorsed", []string{tr.TransactionID(), a.Desc.Task.TaskID, a.Reverse(), slot})
	}
	var commits []*client.Commit
	for _, tr := range txs {
		c, e := tr.Submit()
		must(e)
		commits = append(commits, c)
	}
	winners := 0
	for i, c := range commits {
		s, e := c.Status()
		must(e)
		a := enroll[i]
		id := a.Desc.Task.TaskID
		log("B3", "validation", []any{id, s.TransactionID, s.BlockNumber, int32(s.Code), s.Successful})
		if s.Successful {
			winners++
			must(fixflow.Active(be, a))
			presence(id, "1000")
		} else {
			check(int32(s.Code) == 11, "expected MVCC")
			presence(id, "0000")
		}
	}
	check(winners == 1 && enroll[0].Reverse() == enroll[1].Reverse(), "competition")
}
func main() {
	samples := flag.String("samples", "", "isolated network root")
	artifacts := flag.String("artifacts", "", "original parameter directory")
	flag.StringVar(&tag, "tag", "", "fresh task prefix")
	flag.Parse()
	check(tag != "", "tag")
	gw := connect(*samples, "1", "localhost:7051")
	defer gw.Close()
	be = c5.NewFabricC5(gw)
	var e error
	prover, _, e = bridge.LoadFullProverFromDir(*artifacts)
	must(e)
	check(prover.Ccs.GetNbPublicVariables() == 536 && prover.Constraints() == 891908 && prover.MaskCtxLen == 507, "CCS")
	p, e := fixflow.NewParties(3)
	must(e)
	a := prepare("A", p, 1)
	a.final()
	log("S0", "verified", a.id)
	d0 := a.prove(0)
	d1 := a.prove(1)
	d2 := a.prove(2)
	log("S1", "verified", "3 local")
	submit("N1", a.id, d0, 1, "", "[1]")
	recover(a.id, p.X, 1)
	start := time.Now()
	time.Sleep(3 * time.Second)
	log("N2", "wait_ms", time.Since(start).Milliseconds())
	submit("N2", a.id, d1, 2, "", "[1 2]")
	recover(a.id, p.X, 1, 2)
	log("H1", "withheld", "server 3 absent")
	submit("N3", a.id, d2, 3, "", "[1 2 3]")
	for _, pair := range [][]int{{1, 2}, {1, 3}, {2, 3}} {
		recover(a.id, p.X, pair...)
	}
	alias := *a.rec
	alias.TaskID = tag + "-alias"
	_, e = be.RegisterC5Task(ctx, &alias)
	reject("R4", e, "REJECT_TASK_NOT_FOUND")
	presence(alias.TaskID, "0000")
	_, e = be.EnrollC5(fixflow.Payload(p.Enrollment(alias.TaskID, a.a.Desc.Task.Tau, 1)))
	reject("reverse", e, "EXEC_OCCUPIED_1")
	slot, e := be.NextC5()
	must(e)
	other, e := fixflow.NewParties(3)
	must(e)
	_, e = be.EnrollC5(fixflow.Payload(other.Enrollment(a.id, slot, 1)))
	reject("sameID", e, "EXEC_OCCUPIED_0")
	bad := p.Enrollment(tag+"-bad", slot, 1)
	bad.U = "0"
	_, e = be.EnrollC5(fixflow.Payload(bad))
	reject("PoP", e, "POP_INVALID")
	presence(bad.Desc.Task.TaskID, "0000")
	gw2 := connect(*samples, "2", "localhost:9051")
	defer gw2.Close()
	_, e = c5.NewFabricC5(gw2).EnrollC5(fixflow.Payload(p.Enrollment(tag+"-denied", slot, 1)))
	reject("authority", e, "REGISTRAR_DENIED")
	presence(tag+"-denied", "0000")
	race(gw, p)
	k := prepare("cert", p, 1)
	submit("B1", k.id, d0, 1, "no certificate", "[]")
	badCert := func(label string, c *model.CertificateRecord, reason, after string) {
		c.CertHash = bridge.CertHash(c)
		_, e := be.FinalizeC5State(ctx, k.id, c)
		reject(label, e, reason)
		presence(k.id, after)
	}
	c := k.cert(0, 1, 0, 2)
	c.SigsHex[3] = strings.Repeat("00", 64)
	badCert("C1", c, "indices/sigs", "1100")
	c = k.cert(0, 0, 2)
	c.SigsHex[2] = c.SigsHex[0]
	badCert("C2", c, "duplicate signer", "1100")
	badCert("A4-dup", k.cert(0, 1, 0), "duplicate signer", "1100")
	c = k.cert(0, 1, 2)
	c.SigsHex[2] = strings.Repeat("00", 64)
	badCert("A4-sig", c, "certificate validity failed", "1100")
	k.final()
	badCert("retry", c, "certificate validity failed", "1111")
	_, _, snapshot, e := fixflow.Reader(be, k.id, nil)
	must(e)
	check(snapshot.Cert.CertHash == k.c.CertHash, "retry changed")
	b := prepare("B", other, 1)
	b.final()
	p2 := *p
	p2.X = other.X
	rc := prepare("C", &p2, 1)
	rc.final()
	sig := "delivery signature invalid"
	proof := "groth16 verify failed"
	submit("R1", b.id, d0, 1, sig, "[]")
	submit("R2a", rc.id, d0, 1, sig, "[]")
	alt := *d0
	rc.t.SignWithProof(&alt)
	submit("R2b", rc.id, &alt, 1, proof, "[]")
	submit("R3a", k.id, d0, 1, sig, "[]")
	alt = *d0
	k.t.SignWithProof(&alt)
	submit("R3b", k.id, &alt, 1, proof, "[]")
	fresh := rc.prove(0)
	submit("fresh", rc.id, fresh, 1, "", "[1]")
	// A fresh, valid finalized task with no previously accepted contributions.
	t0 := k.prove(0)
	t1 := k.prove(1)
	alt = *t0
	alt.C = []*big.Int{new(big.Int).Add(t0.C[0], big.NewInt(1))}
	submit("T1", k.id, &alt, 1, sig, "[]")
	k.t.SignWithProof(&alt)
	submit("T2", k.id, &alt, 1, proof, "[]")
	alt = *t0
	alt.Proof = make([]byte, 26)
	k.t.SignWithProof(&alt)
	submit("T3", k.id, &alt, 1, "proof parse failed", "[]")
	alt = *t0
	alt.Proof = t1.Proof
	k.t.SignWithProof(&alt)
	submit("T4", k.id, &alt, 1, proof, "[]")
	alt = *t0
	alt.Sig = append([]byte{}, alt.Sig...)
	alt.Sig[10] ^= 1
	submit("T5", k.id, &alt, 1, sig, "[]")
	submit("T6", k.id, t0, 4, "index out of range", "[]")
	unknown := tag + "-absent"
	presence(unknown, "0000")
	_, e = be.VerifyC5Delivery(ctx, unknown, payload(t0, 1))
	reject("T7", e, "REJECT_TASK_NOT_FOUND")
	presence(unknown, "0000")
	alt = *t0
	alt.Proof = make([]byte, 1025)
	k.t.SignWithProof(&alt)
	submit("T8", k.id, &alt, 1, "proof length out of range", "[]")
	submit("first", k.id, t0, 1, "", "[1]")
	dup := "duplicate accepted contribution"
	submit("D1", k.id, t0, 1, dup, "[1]")
	fresh = k.prove(0)
	check(!bytes.Equal(fresh.Proof, t0.Proof), "fresh proof")
	submit("D2", k.id, fresh, 1, dup, "[1]")
	submit("H2", k.id, t0, 1, dup, "[1]")
	recover(k.id, p.X, 1)
	recv, dr, _, e := fixflow.Reader(be, k.id, p.X)
	must(e)
	col := m1.NewCollector()
	check(col.Add(0).IsOK() && !col.Add(0).IsOK() && col.Available() == 1 && recv.CollectAndRecover(prover, dr, []*m1.Delivery{t0, t0}).Status == m1.StatusInsufficientThreshold, "D3")
	log("D3", "local", "one distinct, insufficient")
	p5, e := fixflow.NewParties(5)
	must(e)
	j := prepare("N5", p5, 2)
	j.final()
	five, one, three := j.prove(4), j.prove(0), j.prove(2)
	recv, dr, _, e = fixflow.Reader(be, j.id, p5.X)
	must(e)
	check(recv.CollectAndRecover(prover, dr, []*m1.Delivery{five, one}).Status == m1.StatusInsufficientThreshold, "H3 insufficient")
	out := recv.CollectAndRecover(prover, dr, []*m1.Delivery{five, one, three})
	check(out.IsOK() && out.Value.([]*big.Int)[0].Cmp(big.NewInt(143)) == 0, "H3")
	log("H3", "local", "[5 1] insufficient; [5 1 3] correct")
	check(recv.CollectAndRecover(prover, dr, []*m1.Delivery{five, five, one}).Status == m1.StatusInsufficientThreshold, "H4")
	log("H4", "local", "[5 5 1] insufficient")
	log("END", "PASS", tag)
}
