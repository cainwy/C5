// Package fixflow connects the fixed one-gate experiment to committed enrollment.
package fixflow

import (
	"bytes"
	"c5full/blockchain/experiments/backend"
	"c5full/blockchain/fabric/chaincode/model"
	"c5full/blockchain/fabric/chaincode/verify"
	actor "c5full/blockchain/protocol_fidelity/c5"
	"c5full/internal/bottomc5"
	"c5full/internal/c5/host"
	"c5full/internal/c5/m1"
	"c5full/internal/c5/params"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc/secp256k1"
	"math/big"
	"strconv"
	"time"
)

type Parties struct {
	Times  map[string]int64
	Sizes  map[string]int
	X      *big.Int
	Keys   []ed25519.PrivateKey
	source ed25519.PrivateKey
}

func NewParties(n int) (*Parties, error) {
	p := new(Parties)
	for i := 0; i <= n; i++ {
		_, sk, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return nil, e
		}
		if i < n {
			p.Keys = append(p.Keys, sk)
		} else {
			p.source = sk
		}
	}
	v, e := rand.Int(rand.Reader, new(big.Int).Sub(params.Q, big.NewInt(1)))
	if e != nil {
		return nil, e
	}
	p.X = v.Add(v, big.NewInt(1))
	return p, nil
}
func (p *Parties) Enrollment(id, slot string, f int) verify.Enrollment {
	stamp := time.Now()
	pk := host.ScalarMulBase(p.X)
	t := m1.Task{N: len(p.Keys), F: f, L: 1, Seed: slot, TaskVer: 2, ReceiverPK: pk}
	r := model.PublicTaskRecord{TaskID: id, Schema: model.SchemaID, N: t.N, F: f, L: 1, Tau: slot, TaskVer: 2, TaskCtxHex: hex.EncodeToString(t.CanonicalContext()), ReceiverPK: hex.EncodeToString(host.EncodePoint(pk, false)), ParamSetID: "secp256k1-rfc9380xmd-v1", ProfileID: "gnark-v0.15.0-groth16-bls12-381-v1", VKID: "c5-l1-507", VKHash: verify.VK, MaskCtxLen: 507, Constraints: 891908}
	for i, k := range p.Keys {
		r.XiDec = append(r.XiDec, strconv.Itoa(i+1))
		r.ServerPub = append(r.ServerPub, hex.EncodeToString(k.Public().(ed25519.PublicKey)))
	}
	d := verify.Description{Domain: m1.ExecutionDomain, Circuit: verify.Circuit, Receiver: "rcvr", Source: hex.EncodeToString(p.source.Public().(ed25519.PublicKey)), Task: r}
	if p.Times != nil {
		p.Times["description"] += time.Since(stamp).Nanoseconds()
	}
	stamp = time.Now()
	pop, _ := m1.MakePoP(p.X, d.Transcript())
	if p.Times != nil {
		p.Times["pop"] += time.Since(stamp).Nanoseconds()
	}
	return verify.Enrollment{Desc: d, T: hex.EncodeToString(host.EncodePoint(pop.T, false)), U: pop.U.Text(16)}
}
func Payload(a verify.Enrollment) string { b, _ := json.Marshal(a); return string(b) }
func Active(be backend.C5Backend, a verify.Enrollment) error {
	b, e := be.ReadC5(a.Desc.Task.TaskID, "active")
	if e != nil {
		return e
	}
	var got verify.Enrollment
	if json.Unmarshal(b, &got) != nil || Payload(got) != Payload(a) {
		return fmt.Errorf("active registration mismatch")
	}
	return got.Validate()
}

type point = secp256k1.G1Affine
type pair struct{ v, r *big.Int }

// The only private inputs to one replay are its five local openings.
type transcript struct {
	W             [5][]*point // x,y,a,b,c
	SourceSig     []byte
	Contributions []actor.DiffShareEnvelope
	OpenD, OpenE  *big.Int
}

func (tr transcript) message(a verify.Enrollment) []byte {
	h := sha256.New()
	h.Write([]byte("C5/gate/1/triple/1/x-y-a-b-c"))
	h.Write(a.Desc.Transcript())
	for _, row := range tr.W {
		for _, p := range row {
			h.Write(host.EncodePoint(p, false))
		}
	}
	return h.Sum(nil)
}
func publicKeys(a verify.Enrollment) []ed25519.PublicKey {
	var keys []ed25519.PublicKey
	for _, k := range a.Desc.Task.ServerPub {
		v, _ := hex.DecodeString(k)
		keys = append(keys, v)
	}
	return keys
}
func checkLocal(tr transcript, a verify.Enrollment, i int, local [5]pair) error {
	for _, row := range tr.W {
		if len(row) != a.Desc.Task.F+1 {
			return fmt.Errorf("wire shape")
		}
		for _, p := range row {
			if p == nil || !p.IsOnCurve() {
				return fmt.Errorf("wire point")
			}
		}
	}
	src, _ := hex.DecodeString(a.Desc.Source)
	if !ed25519.Verify(src, tr.message(a), tr.SourceSig) {
		return fmt.Errorf("wire source")
	}
	for j, w := range tr.W {
		if local[j].v == nil || local[j].r == nil || !bottomc5.CheckOpening(w, big.NewInt(int64(i+1)), local[j].v, local[j].r) {
			return fmt.Errorf("local opening")
		}
	}
	return nil
}
func linear(x, y []*point) []*point {
	out := make([]*point, len(x))
	for i := range out {
		out[i] = host.AddPoints(x[i], host.ScalarMul(y[i], big.NewInt(-1)))
	}
	return out
}
func replay(a verify.Enrollment, tr transcript, i int, local [5]pair) (m1.OutputView, error) {
	var v m1.OutputView
	if e := a.Validate(); e != nil {
		return v, e
	}
	r := a.Desc.Task
	if i < 0 || i >= r.N || tr.OpenD == nil || tr.OpenE == nil {
		return v, fmt.Errorf("missing trace")
	}
	if e := checkLocal(tr, a, i, local); e != nil {
		return v, e
	}
	keys := publicKeys(a)
	reg := map[int]ed25519.PublicKey{}
	for k, p := range keys {
		reg[k] = p
	}
	msg := tr.message(a)
	dx, dy := linear(tr.W[0], tr.W[2]), linear(tr.W[1], tr.W[3])
	seen := map[int]bool{}
	var xs, ds, es []*big.Int
	for _, env := range tr.Contributions {
		s, e := actor.VerifyDiffShareEnvelope(env, msg, reg)
		if e != nil || seen[s.Index] {
			continue
		}
		xi := big.NewInt(int64(s.Index + 1))
		if !actor.VerifyDiffShareOpening(s, xi, dx, dy) {
			continue
		}
		seen[s.Index] = true
		xs = append(xs, xi)
		ds = append(ds, s.D)
		es = append(es, s.E)
	}
	k := r.F + 1
	if len(xs) < k {
		return v, fmt.Errorf("insufficient authenticated contributions")
	}
	d, e := m1.Reconstruct(xs[:k], ds[:k]), m1.Reconstruct(xs[:k], es[:k])
	if d.Cmp(tr.OpenD) != 0 || e.Cmp(tr.OpenE) != 0 {
		return v, fmt.Errorf("opened values")
	}
	de := new(big.Int).Mul(d, e)
	de.Mod(de, params.Q)
	row := make([]*point, k)
	for j := range row {
		row[j] = host.AddPoints(tr.W[4][j], host.ScalarMul(tr.W[3][j], d), host.ScalarMul(tr.W[2][j], e))
	}
	row[0] = host.AddPoints(row[0], host.ScalarMulBase(de))
	combine := func(c, b, a, extra *big.Int) *big.Int {
		u := new(big.Int).Mul(b, d)
		u.Add(u, new(big.Int).Mul(a, e))
		u.Add(u, c)
		u.Add(u, extra)
		return u.Mod(u, params.Q)
	}
	z := combine(local[4].v, local[3].v, local[2].v, de)
	rho := combine(local[4].r, local[3].r, local[2].r, new(big.Int))
	if !bottomc5.CheckOpening(row, big.NewInt(int64(i+1)), z, rho) {
		return v, fmt.Errorf("local result opening")
	}
	ctx, _ := hex.DecodeString(r.TaskCtxHex)
	return m1.OutputView{Context: ctx, Registry: keys, Index: i, Commit: [][]*point{row}, Z: []*big.Int{z}, Rho: []*big.Int{rho}}, nil
}

type run struct {
	tr     transcript
	locals [][5]pair
}

func (q *run) observe(a verify.Enrollment, p *Parties, d *bottomc5.Dealer) error {
	wires := []*bottomc5.Wire{d.WireX, d.WireY, d.WireA, d.WireB, d.WireC}
	for j, w := range wires {
		q.tr.W[j] = w.Commit
	}
	msg := q.tr.message(a)
	q.tr.SourceSig = ed25519.Sign(p.source, msg)
	for i, x := range d.Xi() {
		var local [5]pair
		for j, w := range wires {
			local[j].v, local[j].r = bottomc5.WireShareOf(w, x)
		}
		if e := checkLocal(q.tr, a, i, local); e != nil {
			return e
		}
		q.locals = append(q.locals, local)
	}
	for _, s := range d.DiffTries {
		q.tr.Contributions = append(q.tr.Contributions, actor.SignDiffShare(p.Keys[s.Index], msg, s.Index, s))
	}
	return nil
}
func Compute(be backend.C5Backend, a verify.Enrollment, p *Parties, x, y *big.Int) (*m1.Task, *bottomc5.CommittedOutputBundle, *bottomc5.Trace, bottomc5.StageTimings, error) {
	start := time.Now()
	add := func(k string, t time.Time) {
		if p.Times != nil {
			p.Times[k] += time.Since(t).Nanoseconds()
		}
	}
	var q run
	var zero bottomc5.StageTimings
	if e := Active(be, a); e != nil {
		return nil, nil, nil, zero, e
	}
	add("compute_active1", start)
	start = time.Now()
	r := a.Desc.Task
	if !bytes.Equal(a.Desc.Transcript(), p.Enrollment(r.TaskID, r.Tau, r.F).Desc.Transcript()) {
		return nil, nil, nil, zero, fmt.Errorf("party mismatch")
	}
	add("party_check", start)
	start = time.Now()
	d := bottomc5.NewDealer(bottomc5.Params{N: r.N, F: r.F, L: 1}, x, y, rand.Reader)
	d.BeforeOpen = func(d *bottomc5.Dealer) error {
		ts := time.Now()
		err := q.observe(a, p, d)
		add("authenticate_diff", ts)
		return err
	}
	b, tr, tm, err := d.RunWithTimings()
	if err != nil {
		return nil, b, tr, tm, err
	}
	if !d.TripleNonDegenerate() {
		return nil, b, tr, tm, fmt.Errorf("triple")
	}
	add("dealer", start)
	start = time.Now()
	q.tr.OpenD, q.tr.OpenE = d.OpenD, d.OpenE
	t, err := m1.NewTaskFromCommittedOutput(b, m1.ReceiverConfig{ReceiverX: p.X, Authorized: true}, rand.Reader)
	if err != nil {
		return nil, b, tr, tm, err
	}
	t.TaskVer = 2
	t.Seed = r.Tau
	t.TaskCtx = t.CanonicalContext()
	t.Alpha = host.HashState(t.TaskCtx, t.Aout)
	t.ServerPriv = p.Keys
	t.ServerPub = publicKeys(a)
	t.Finality = m1.NewFinalityRecord(2)
	add("output_adapter", start)
	start = time.Now()
	for i, local := range q.locals {
		ts := time.Now()
		v, e := replay(a, q.tr, i, local)
		if e != nil {
			return nil, b, tr, tm, e
		}
		t.Views = append(t.Views, v)
		add("replay_"+strconv.Itoa(i+1), ts)
	}
	add("all_replay", start)
	start = time.Now()
	if err = Active(be, a); err != nil {
		return nil, b, tr, tm, err
	}
	add("compute_active2", start)
	start = time.Now()
	t.EndorseAll()
	add("compare_open_sign", start)
	if p.Sizes != nil {
		b, _ := json.Marshal(q.tr.Contributions)
		p.Sizes["diff_envelopes_json"] = len(b)
		p.Sizes["source_sig"] = len(q.tr.SourceSig)
	}
	for _, sig := range t.Endorsements {
		if len(sig) != 64 {
			return nil, b, tr, tm, fmt.Errorf("independent endorsement")
		}
	}
	return t, b, tr, tm, nil
}
func Reader(be backend.C5Backend, id string, x *big.Int) (*m1.Task, *m1.DeliveryRecord, *verify.Snapshot, error) {
	b, e := be.ReadC5(id, "final")
	if e != nil {
		return nil, nil, nil, e
	}
	var s verify.Snapshot
	if e = json.Unmarshal(b, &s); e != nil {
		return nil, nil, nil, e
	}
	t, c, e := s.Open(id)
	if e != nil {
		return nil, nil, nil, e
	}
	if x != nil {
		if !host.PointEqual(host.ScalarMulBase(x), t.ReceiverPK) {
			return nil, nil, nil, fmt.Errorf("wrong recipient")
		}
		t.ReceiverX = new(big.Int).Set(x)
	}
	return t, c, &s, nil
}
