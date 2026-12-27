package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"c5full/blockchain/fabric/chaincode/model"
	"c5full/blockchain/protocol_fidelity/gaiec"
)

const (
	KeyGaiECTask      = "gaiecs:" // + taskID
	KeyGaiECDelPrefix = "gaiecd:" // + taskID + ":" + serverIndex
	PrefixGaiECDel    = "gaiecd:"
)

func keyGaiECDel(taskID string, serverIndex1Based int) string {
	return fmt.Sprintf("%s%s:%d", KeyGaiECDelPrefix, taskID, serverIndex1Based)
}

// RegisterGaiECTask stores the public registration state (H, threshold and
// authoritative output commitments CZ) that deliveries are verified against.
func RegisterGaiECTask(l Ledger, rec *model.GaiECTaskRecord) (*Verdict, error) {
	t0 := time.Now()
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	if rec.GroupOrder != gaiec.ScalarOrderHex() {
		return nil, model.Reject(model.CodeProfileMismatch, "group_order_hex != secp256k1 scalar order")
	}
	if err := gaiec.ValidateKeyHex(rec.HHex); err != nil {
		return nil, model.Reject(model.CodeNonCanonicalPoint, "invalid H: "+err.Error())
	}
	for i, c := range rec.CZHex {
		if err := gaiec.ValidatePointHex(c); err != nil {
			return nil, model.Reject(model.CodeNonCanonicalPoint, fmt.Sprintf("invalid CZ[%d]: %v", i, err))
		}
	}
	// Bind all registered CZ to the public computation trace.
	tr := rec.Trace
	if tr == nil || tr.N != rec.N || tr.T != rec.Threshold || string(tr.H) != rec.HHex {
		return nil, model.Reject(model.CodeShapeMismatch, "missing or mismatched computation trace")
	}
	state, err := tr.Derive()
	if err != nil {
		return nil, model.Reject(model.CodeCommitmentMismatch, err.Error())
	}
	for i, cz := range state.CZ {
		if string(cz) != rec.CZHex[i] {
			return nil, model.Reject(model.CodeCommitmentMismatch, "CZ differs from Eq. 16")
		}
	}
	if b, err := l.GetState(KeyGaiECTask + rec.TaskID); err != nil {
		return nil, err
	} else if len(b) != 0 {
		var prev model.GaiECTaskRecord
		if err := json.Unmarshal(b, &prev); err != nil {
			return nil, model.Reject(model.CodeMalformedRecord, "corrupt stored Gai-EC task")
		}
		if reflect.DeepEqual(prev.Trace, rec.Trace) && prev.HHex == rec.HHex && prev.Threshold == rec.Threshold && prev.N == rec.N &&
			prev.Clients == rec.Clients && prev.Variant == rec.Variant && sameStrings(prev.CZHex, rec.CZHex) {
			return &Verdict{OK: true, TaskID: rec.TaskID, Notes: []string{"idempotent re-registration"},
				Timing: Timing{StateReadNS: time.Since(t0).Nanoseconds()}}, nil
		}
		return nil, model.Reject(model.CodeTaskExists, "Gai-EC task already registered with different content")
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if err := l.PutState(KeyGaiECTask+rec.TaskID, raw); err != nil {
		return nil, err
	}
	return &Verdict{OK: true, TaskID: rec.TaskID, Notes: []string{"registered", "scheme=Gai-EC", "curve=secp256k1"},
		Timing: Timing{StateReadNS: time.Since(t0).Nanoseconds(), StateWritePrepareNS: time.Since(t0).Nanoseconds()}}, nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// VerifyGaiECDeliveryCore performs real chain-side secp256k1 verification:
// canonical group-element decoding, eight per-block ZKPoC checks and the Eq. 18
// weighted commitment check against the registered CZ.
func VerifyGaiECDeliveryCore(l Ledger, taskID string, sub *model.GaiECDeliverySubmission) (*Verdict, *model.GaiECTaskRecord, error) {
	start := time.Now()
	raw, err := l.GetState(KeyGaiECTask + taskID)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 {
		return nil, nil, model.Reject(model.CodeTaskNotFound, "Gai-EC task not registered")
	}
	var rec model.GaiECTaskRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, nil, model.Reject(model.CodeMalformedRecord, "corrupt stored Gai-EC task")
	}
	readNS := time.Since(start).Nanoseconds()
	if err := rec.Validate(); err != nil {
		return nil, nil, err
	}
	if sub == nil {
		return nil, nil, model.Reject(model.CodeMalformedRecord, "nil Gai-EC submission")
	}
	if err := sub.Validate(); err != nil {
		return nil, nil, err
	}
	if sub.ServerIndex > rec.N {
		return nil, nil, model.Reject(model.CodeInvalidIndex, "server index out of range")
	}
	if sub.TaskID != "" && sub.TaskID != taskID {
		return nil, nil, model.Reject(model.CodeMalformedRecord, "submission task_id != ledger task_id")
	}

	cz := make([]gaiec.Point, len(rec.CZHex))
	for i, c := range rec.CZHex {
		cz[i] = gaiec.Point(c)
	}
	st := gaiec.State{H: gaiec.Point(rec.HHex), Threshold: rec.Threshold, CZ: cz}
	d := gaiec.Delivery{Server: sub.ServerIndex, Blocks: make([]gaiec.Block, len(sub.Blocks))}
	for j, b := range sub.Blocks {
		d.Blocks[j] = gaiec.Block{
			C0: gaiec.Point(b.C0), C1: gaiec.Point(b.C1),
			A0: gaiec.Point(b.A0), A1: gaiec.Point(b.A1),
			D: b.D, F: b.F,
		}
	}
	_, vt, verr := st.VerifyStaged(d)
	if verr != nil {
		return nil, nil, gaiecReject(verr)
	}

	tr := time.Now()
	canon, err := model.CanonicalGaiECDeliveryBytes(sub)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(canon)
	digestNS := time.Since(tr).Nanoseconds()

	coreNS := time.Since(start).Nanoseconds()
	return &Verdict{
		OK: true, TaskID: taskID, Index: sub.ServerIndex,
		AcceptedDigest: hex.EncodeToString(sum[:]),
		Timing: Timing{
			StateReadNS:        readNS,
			ZKPoCVerifyNS:      vt.ZKPoCNS,
			CommitmentVerifyNS: vt.CommitmentNS,
			VerifyCoreNS:       coreNS,
			RecordDecodeNS:     digestNS,
		},
		Notes: []string{
			"Gai-EC real verification: 8 secp256k1 ZKPoC blocks + Eq.18 commitment check",
			"group_order=secp256k1_scalar_q",
			"profile=k256/p32/w8",
		},
	}, &rec, nil
}

func gaiecReject(err error) error {
	if err == nil {
		return nil
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "Eq. 18"):
		return model.Reject(model.CodeCommitmentMismatch, s)
	case strings.Contains(s, "point") || strings.Contains(s, "key"):
		return model.Reject(model.CodeNonCanonicalPoint, s)
	case strings.Contains(s, "response") || strings.Contains(s, "scalar"):
		return model.Reject(model.CodeNonCanonicalScalar, s)
	case strings.Contains(s, "invalid ZKPoC"):
		return model.Reject(model.CodeInvalidZKPoC, s)
	default:
		return model.Reject(model.CodeInvalidZKPoC, s)
	}
}

// AcceptGaiECDelivery verifies and stores the complete public delivery so a
// receiver can later fetch and re-verify it against the registered state.
func AcceptGaiECDelivery(l Ledger, taskID string, sub *model.GaiECDeliverySubmission) (*Verdict, error) {
	v, rec, err := VerifyGaiECDeliveryCore(l, taskID, sub)
	if err != nil {
		return nil, err
	}
	_ = rec
	key := keyGaiECDel(taskID, sub.ServerIndex)
	if b, err := l.GetState(key); err != nil {
		return nil, err
	} else if len(b) != 0 {
		return nil, model.Reject(model.CodeDuplicateGaiECDelivery, "duplicate accepted Gai-EC delivery")
	}
	acc := &model.AcceptedGaiECDelivery{
		Schema: model.SchemaID, TaskID: taskID, ServerIndex: sub.ServerIndex,
		Blocks: sub.Blocks, DigestHex: v.AcceptedDigest,
	}
	raw, err := json.Marshal(acc)
	if err != nil {
		return nil, err
	}
	tw := time.Now()
	if err := l.PutState(key, raw); err != nil {
		return nil, err
	}
	v.Timing.StateWritePrepareNS = time.Since(tw).Nanoseconds()
	return v, nil
}

func CountAcceptedGaiECDeliveries(l Ledger, taskID string) (int, []int, error) {
	keys, err := rangeKeys(l, PrefixGaiECDel+taskID+":")
	if err != nil {
		return 0, nil, err
	}
	sort.Strings(keys)
	idx := make([]int, 0, len(keys))
	for _, k := range keys {
		b, err := l.GetState(k)
		if err != nil {
			return 0, nil, err
		}
		var rec model.AcceptedGaiECDelivery
		if err := json.Unmarshal(b, &rec); err != nil {
			continue
		}
		idx = append(idx, rec.ServerIndex)
	}
	sort.Ints(idx)
	return len(idx), idx, nil
}

func GetAcceptedGaiECDelivery(l Ledger, taskID string, serverIndex1Based int) (*model.AcceptedGaiECDelivery, error) {
	if serverIndex1Based < 1 {
		return nil, model.Reject(model.CodeInvalidIndex, "server index must be >= 1")
	}
	b, err := l.GetState(keyGaiECDel(taskID, serverIndex1Based))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, model.Reject(model.CodeInvalidIndex, "accepted Gai-EC delivery not found")
	}
	var rec model.AcceptedGaiECDelivery
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, model.Reject(model.CodeMalformedRecord, "corrupt accepted Gai-EC delivery")
	}
	return &rec, nil
}

// GetAcceptedC5Delivery returns the stored public AcceptedDeliveryRecord for
// one accepted C5 delivery, supporting real chain retrieval by a receiver.
func GetAcceptedC5Delivery(l Ledger, taskID string, index1Based int) (*model.AcceptedDeliveryRecord, error) {
	if index1Based < 1 {
		return nil, model.Reject(model.CodeInvalidIndex, "index must be >= 1")
	}
	b, err := l.GetState(keyC5Del(taskID, index1Based))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, model.Reject(model.CodeInvalidIndex, "accepted C5 delivery not found")
	}
	var rec model.AcceptedDeliveryRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, model.Reject(model.CodeMalformedRecord, "corrupt accepted C5 delivery")
	}
	s, e := ReadFinal(l, taskID)
	if e != nil {
		return nil, e
	}
	if rec.TaskID != taskID || rec.CertHash != s.Cert.CertHash || rec.Index != index1Based || index1Based > s.Task.N {
		return nil, model.Reject(model.CodeCertMismatch, "accepted binding")
	}
	return &rec, nil
}
