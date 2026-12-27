package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"c5full/blockchain/fabric/chaincode/model"
	schemeaclient "c5full/blockchain/fabric/client/schemea"
	"c5full/blockchain/repro/schemea/paperfixture"
	"c5full/blockchain/tests/harness"
)

// fetchPaperOutputs builds a receiver-only view from accepted ledger records.
// It accepts either the full set (indices 1..n) or the contiguous subset
// 1..K submitted in equal-validation-transaction mode. Never copies sender
// Outputs, Shares or Secret.
func fetchPaperOutputs(sa *schemeaclient.FabricSchemeA, pf *paperfixture.PaperSAFixture, indices []int) (*paperfixture.PaperSAFixture, int, error) {
	pub := pf.Fixture
	if len(indices) == 0 || len(indices) > pub.Servers {
		return nil, 0, fmt.Errorf("incomplete or oversized accepted set")
	}
	fx := &harness.SAFixture{
		TaskID: pub.TaskID, PrimeBits: pub.PrimeBits,
		Outputs: make([]harness.SAOutput, len(indices)),
		Servers: len(indices),
	}
	rawTotal := 0
	for pos, idx := range indices {
		if idx != pos+1 {
			return nil, 0, fmt.Errorf("non-contiguous accepted index %d at position %d", idx, pos+1)
		}
		raw, err := sa.QuerySchemeAAcceptedOutputRaw(pub.TaskID, idx)
		if err != nil {
			return nil, 0, err
		}
		rawTotal += len(raw)
		var rec model.AcceptedSchemeAOutput
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, 0, err
		}
		sub := rec.Submission
		if rec.TaskID != pub.TaskID || rec.ServerIndex != idx || sub == nil || sub.TaskID != pub.TaskID || sub.ServerIndex != idx {
			return nil, 0, fmt.Errorf("misbound accepted output %d", idx)
		}
		canon, err := model.CanonicalSchemeAOutputBytes(sub, fx.Width())
		if err != nil {
			return nil, 0, err
		}
		sum := sha256.Sum256(canon)
		if rec.DigestHex != hex.EncodeToString(sum[:]) {
			return nil, 0, fmt.Errorf("accepted digest mismatch %d", idx)
		}
		b, err := json.Marshal(sub)
		if err != nil {
			return nil, 0, err
		}
		fx.Outputs[pos] = harness.SAOutput{ServerIndex: idx, SubmissionJSON: string(b)}
	}
	return &paperfixture.PaperSAFixture{Ring: pf.Ring, Params: pf.Params, Fixture: fx}, rawTotal, nil
}
