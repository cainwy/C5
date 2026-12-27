package verify

import (
	"bytes"
	"c5full/blockchain/bridge"
	"c5full/blockchain/fabric/chaincode/model"
	"c5full/internal/c5/host"
	"c5full/internal/c5/m1"
	"c5full/internal/c5/params"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
)

// One authenticated channel, one C5 namespace. A reader's next-slot hint
// reserves nothing. The endorsers must all read the same counter version.
const serialKey = "exec:counter"
const Circuit = "multiply(x,y)->z/v1"

// Pin the local setup digest at build time with -ldflags -X. The archived
// digest remains the default for the original parameter set.
var VK = "0da6a524b4602e7ad971efe67bb90b04f23c224629280734ce1f34350d0fa704"

type Description struct {
	Domain, Circuit, Receiver, Source string
	Task                              model.PublicTaskRecord // No candidate output or Alpha.
}
type Enrollment struct {
	Desc Description
	T, U string
}

func (d Description) Transcript() []byte {
	b, _ := json.Marshal(d)
	return append([]byte("C5/authorized-registration/v2\x00"), b...)
}
func (a Enrollment) Reverse() string {
	ctx, _ := hex.DecodeString(a.Desc.Task.TaskCtxHex)
	return fmt.Sprintf("exec:index:%x", sha256.Sum256(append([]byte("C5/task-index/v1\x00"), ctx...)))
}
func (a Enrollment) Validate() error {
	d := a.Desc
	r := d.Task
	if len(m1.ExecutionDomain) != 17 || d.Domain != m1.ExecutionDomain || d.Circuit != Circuit || d.Receiver != "rcvr" || r.TaskVer != 2 || r.L != 1 || r.N < 1 || r.F < 0 || r.F > (r.N-1)/2 || len(r.ServerPub) != r.N || len(r.XiDec) != r.N || !regexp.MustCompile("^[A-Za-z0-9._-]{1,160}$").MatchString(r.TaskID) || !regexp.MustCompile("^[0-9a-f]{12}$").MatchString(r.Tau) || r.VKHash != VK || r.VKID != "c5-l1-507" || r.MaskCtxLen != 507 || r.Constraints != 891908 || r.AoutHex != nil || r.AlphaHex != "" || r.ParamSetID != "secp256k1-rfc9380xmd-v1" || r.ProfileID != "gnark-v0.15.0-groth16-bls12-381-v1" || r.Schema != model.SchemaID {
		return fmt.Errorf("DESC_INVALID")
	}
	keys := map[string]bool{}
	for i, k := range r.ServerPub {
		b, e := hex.DecodeString(k)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != k || keys[k] || r.XiDec[i] != strconv.Itoa(i+1) {
			return fmt.Errorf("REGISTRY_INVALID")
		}
		keys[k] = true
	}
	src, e := hex.DecodeString(d.Source)
	if e != nil || len(src) != 32 || keys[d.Source] {
		return fmt.Errorf("SOURCE_INVALID")
	}
	b, e := model.DecodePointHex(r.ReceiverPK)
	if e != nil {
		return e
	}
	pk, e := host.DecodePoint(b, true)
	if e != nil || pk.IsInfinity() || hex.EncodeToString(host.EncodePoint(pk, false)) != r.ReceiverPK {
		return fmt.Errorf("PK_INVALID")
	}
	t := m1.Task{ReceiverPK: pk, TaskVer: 2, N: r.N, F: r.F, L: 1, Seed: r.Tau}
	if hex.EncodeToString(t.CanonicalContext()) != r.TaskCtxHex {
		return fmt.Errorf("CONTEXT_INVALID")
	}
	b, e = model.DecodePointHex(a.T)
	if e != nil {
		return fmt.Errorf("POP_INVALID")
	}
	p, e := host.DecodePoint(b, true)
	u, ok := new(big.Int).SetString(a.U, 16)
	if e != nil || !ok || u.Sign() < 0 || u.Cmp(params.Q) >= 0 || !m1.VerifyPoP(d.Transcript(), pk, &m1.PoP{T: p, U: u}) {
		return fmt.Errorf("POP_INVALID")
	}
	return nil
}
func NextSlot(l Ledger) (string, error) {
	raw, e := l.GetState(serialKey)
	if e != nil {
		return "", e
	}
	var n uint64
	if len(raw) > 0 {
		n, e = strconv.ParseUint(string(raw), 16, 48)
		if e != nil || fmt.Sprintf("%012x", n) != string(raw) {
			return "", fmt.Errorf("COUNTER_CORRUPT")
		}
	}
	if n == (1<<48)-1 {
		return "", fmt.Errorf("COUNTER_EXHAUSTED")
	}
	return fmt.Sprintf("%012x", n+1), nil
}
func Enroll(l Ledger, a Enrollment) error {
	if e := a.Validate(); e != nil {
		return e
	}
	r := a.Desc.Task
	slot, e := NextSlot(l)
	if e != nil {
		return e
	}
	keys := []string{"exec:id:" + r.TaskID, a.Reverse(), "exec:slot:" + r.Tau}
	for i, k := range keys {
		b, e := l.GetState(k)
		if e != nil {
			return e
		}
		if len(b) > 0 {
			return fmt.Errorf("EXEC_OCCUPIED_%d", i)
		}
	}
	if slot != r.Tau {
		return fmt.Errorf("STALE_NUMBER")
	}
	b, _ := json.Marshal(a)
	for i, k := range append(keys, serialKey) {
		if e = l.PutState(k, [][]byte{b, []byte(r.TaskID), []byte(r.TaskID), []byte(slot)}[i]); e != nil {
			return e
		}
	}
	return nil
}
func ReadEnrollment(l Ledger, id string) (a Enrollment, err error) {
	b, e := l.GetState("exec:id:" + id)
	if e != nil {
		return a, e
	}
	if len(b) == 0 {
		return a, model.Reject(model.CodeTaskNotFound, "no active execution")
	}
	if e = json.Unmarshal(b, &a); e != nil {
		return a, e
	}
	if e = a.Validate(); e != nil {
		return a, e
	}
	if a.Desc.Task.TaskID != id {
		return a, fmt.Errorf("EXEC_ID")
	}
	for _, k := range []string{a.Reverse(), "exec:slot:" + a.Desc.Task.Tau} {
		b, e = l.GetState(k)
		if e != nil || string(b) != id {
			return a, fmt.Errorf("EXEC_INDEX")
		}
	}
	return a, nil
}
func (a Enrollment) Match(r model.PublicTaskRecord) error {
	r.AoutHex = nil
	r.AlphaHex = ""
	x, _ := json.Marshal(r)
	y, _ := json.Marshal(a.Desc.Task)
	if !bytes.Equal(x, y) {
		return fmt.Errorf("DESC_CHANGED")
	}
	return nil
}
func bound(l Ledger, id string, r *model.PublicTaskRecord) error {
	a, e := ReadEnrollment(l, id)
	if e != nil {
		return e
	}
	if e = a.Match(*r); e != nil {
		return e
	}
	return bridge.VerifyRegisteredCtx(r)
}

type Snapshot struct {
	Enrollment Enrollment
	Task       model.PublicTaskRecord
	Cert       model.CertificateRecord
	Final      model.FinalizedStateRecord
}

func (s Snapshot) Open(id string) (*m1.Task, *m1.DeliveryRecord, error) {
	r, c, f := s.Task, s.Cert, s.Final
	if e := s.Enrollment.Validate(); e != nil {
		return nil, nil, e
	}
	if e := s.Enrollment.Match(r); e != nil {
		return nil, nil, e
	}
	if e := bridge.VerifyRegisteredCtx(&r); e != nil {
		return nil, nil, e
	}
	if e := c.ValidateCertShape(r.N); e != nil {
		return nil, nil, e
	}
	if id != r.TaskID || id != c.TaskID || id != f.TaskID || c.Schema != model.SchemaID || f.Schema != model.SchemaID || !f.Finalized || f.TaskVer != r.TaskVer || c.AlphaHex != r.AlphaHex || f.AlphaHex != r.AlphaHex || c.CertHash != bridge.CertHash(&c) || f.CertHash != c.CertHash || f.CertThreshold != r.N-r.F || f.CertSigsValid != len(c.Indices) {
		return nil, nil, model.Reject(model.CodeCertMismatch, "final references")
	}
	t, e := bridge.RebuildPublicTask(&r, &f.AlphaHex)
	if e != nil {
		return nil, nil, e
	}
	dr := &m1.DeliveryRecord{CertIndices: c.Indices}
	for _, h := range c.SigsHex {
		b, _ := hex.DecodeString(h)
		dr.CertSigs = append(dr.CertSigs, b)
	}
	if !t.VerifyCert(dr.CertIndices, dr.CertSigs).IsOK() {
		return nil, nil, model.Reject(model.CodeInvalidCert, "snapshot signatures")
	}
	return t, dr, nil
}
func ReadFinal(l Ledger, id string) (s Snapshot, err error) {
	s.Enrollment, err = ReadEnrollment(l, id)
	if err != nil {
		return
	}
	for i, k := range []string{KeyC5Task, KeyC5Cert, KeyC5Fin} {
		b, e := l.GetState(k + id)
		if e != nil {
			return s, e
		}
		if len(b) == 0 {
			return s, model.Reject(model.CodeFinalityPending, "missing final record")
		}
		if e = json.Unmarshal(b, []any{&s.Task, &s.Cert, &s.Final}[i]); e != nil {
			return s, e
		}
	}
	_, _, err = s.Open(id)
	return
}

func Presence(l Ledger, id string) (string, error) {
	out := ""
	for _, k := range []string{"exec:id:", KeyC5Task, KeyC5Cert, KeyC5Fin} {
		b, e := l.GetState(k + id)
		if e != nil {
			return "", e
		}
		if len(b) > 0 {
			out += "1"
		} else {
			out += "0"
		}
	}
	return out, nil
}
