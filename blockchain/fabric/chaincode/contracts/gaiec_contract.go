package contracts

import (
	"encoding/json"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"

	"c5full/blockchain/fabric/chaincode/model"
	"c5full/blockchain/fabric/chaincode/verify"
	"c5full/blockchain/protocol_fidelity/gaiec"
)

type GaiECContract struct {
	contractapi.Contract
}

func (g *GaiECContract) RegisterGaiECTask(ctx contractapi.TransactionContextInterface, payloadJSON string) (*verify.Verdict, error) {
	l, err := ledgerOf(ctx)
	if err != nil {
		return nil, err
	}
	var rec model.GaiECTaskRecord
	if err := json.Unmarshal([]byte(payloadJSON), &rec); err != nil {
		return nil, model.Reject(model.CodeMalformedRecord, "Gai-EC task payload is not valid JSON")
	}
	v, err := verify.RegisterGaiECTask(l, &rec)
	if err != nil {
		return nil, err
	}
	logTiming(txID(ctx), "GaiECContract", "RegisterGaiECTask", "Gai-EC", v)
	return stripTiming(v), nil
}

func (g *GaiECContract) VerifyGaiECDelivery(ctx contractapi.TransactionContextInterface, taskID string, submissionJSON string) (*verify.Verdict, error) {
	l, err := ledgerOf(ctx)
	if err != nil {
		return nil, err
	}
	var sub model.GaiECDeliverySubmission
	if err := json.Unmarshal([]byte(submissionJSON), &sub); err != nil {
		return nil, model.Reject(model.CodeMalformedRecord, "Gai-EC submission is not valid JSON")
	}
	v, err := verify.AcceptGaiECDelivery(l, taskID, &sub)
	if err != nil {
		return nil, err
	}
	logTiming(txID(ctx), "GaiECContract", "VerifyGaiECDelivery", "Gai-EC", v)
	return stripTiming(v), nil
}

func (g *GaiECContract) QueryGaiECAcceptedDeliveries(ctx contractapi.TransactionContextInterface, taskID string) (string, error) {
	l, err := ledgerOf(ctx)
	if err != nil {
		return "", err
	}
	n, idx, err := verify.CountAcceptedGaiECDeliveries(l, taskID)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string]any{"count": n, "indices": idx})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (g *GaiECContract) QueryGaiECAcceptedDelivery(ctx contractapi.TransactionContextInterface, taskID string, serverIndex int) (string, error) {
	l, err := ledgerOf(ctx)
	if err != nil {
		return "", err
	}
	rec, err := verify.GetAcceptedGaiECDelivery(l, taskID, serverIndex)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (g *GaiECContract) GaiECChaincodeProfile(ctx contractapi.TransactionContextInterface) (string, error) {
	out := map[string]any{
		"schema":             model.SchemaID,
		"contract":           "GaiECContract",
		"scheme":             "Gai-EC",
		"curve":              "secp256k1",
		"group_order_hex":    gaiec.ScalarOrderHex(),
		"base_point_hex":     gaiec.BasePointHex(),
		"k":                  gaiec.Chunks * gaiec.ChunkBits,
		"chunk_bits":         gaiec.ChunkBits,
		"w":                  gaiec.Chunks,
		"profile":            model.GaiECProfileID,
		"plaintext_inputs":   false,
		"dlog_on_chain":      false,
		"proof_per_delivery": gaiec.Chunks,
		"verify_steps": []string{
			"registration-derive-eq16-verify-eq17",
			"decode-canonical-points-and-responses",
			"per-block-zkpoc-eq13-14",
			"eq18-weighted-commitment",
		},
		"note": "real secp256k1 arithmetic in chaincode; no mock or fixed accept; ZKPoC is representation-only (no range proof)",
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
