package gaiecclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"

	"c5full/blockchain/experiments/backend"
	"c5full/blockchain/fabric/chaincode/model"
	"c5full/blockchain/fabric/client/gateway"
)

const measuredBy = "fabric-gateway"

type FabricGaiEC struct {
	gw      *gateway.Client
	mu      sync.Mutex
	timings map[*backend.Reply]backend.Timing
}

var _ backend.GaiECBackend = (*FabricGaiEC)(nil)

func NewFabricGaiEC(gw *gateway.Client) *FabricGaiEC {
	return &FabricGaiEC{gw: gw, timings: map[*backend.Reply]backend.Timing{}}
}

func (f *FabricGaiEC) Kind() string { return "fabric" }

func (f *FabricGaiEC) TimingOf(r *backend.Reply) backend.Timing {
	if r == nil {
		return backend.Timing{}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.timings[r]
}

func (f *FabricGaiEC) RegisterGaiECTask(ctx context.Context, rec *model.GaiECTaskRecord) (*backend.Reply, error) {
	b, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("gaiec: marshal task record: %w", err)
	}
	return f.submit(ctx, "GaiECContract:RegisterGaiECTask", string(b))
}

func (f *FabricGaiEC) VerifyGaiECDelivery(ctx context.Context, taskID, submissionJSON string) (*backend.Reply, error) {
	return f.submit(ctx, "GaiECContract:VerifyGaiECDelivery", taskID, submissionJSON)
}

func (f *FabricGaiEC) QueryGaiECAcceptedDeliveries(_ context.Context, taskID string) (*backend.Reply, error) {
	return f.evaluate("GaiECContract:QueryGaiECAcceptedDeliveries", taskID)
}

func (f *FabricGaiEC) QueryGaiECAcceptedDelivery(_ context.Context, taskID string, serverIndex1Based int) (*backend.Reply, error) {
	return f.evaluate("GaiECContract:QueryGaiECAcceptedDelivery", taskID, strconv.Itoa(serverIndex1Based))
}

func (f *FabricGaiEC) Profile(_ context.Context) ([]byte, error) {
	b, _, err := f.gw.EvaluatePhased("GaiECContract:GaiECChaincodeProfile")
	return b, err
}

func (f *FabricGaiEC) submit(ctx context.Context, fn string, args ...string) (*backend.Reply, error) {
	res, err := f.gw.SubmitPhased(ctx, fn, args...)
	if res == nil {
		return nil, err
	}
	rep := &backend.Reply{Raw: res.Payload, TxID: res.TxID, BlockNum: res.BlockNumber, Status: res.Status, MeasuredBy: measuredBy}
	f.remember(rep, backend.Timing{
		ProposalBuildNS: res.Timing.ProposalBuildNS, EndorsementWaitNS: res.Timing.EndorsementWaitNS,
		SubmitOrderNS: res.Timing.SubmitOrderNS, CommitStatusWaitNS: res.Timing.CommitStatusWaitNS,
		TotalNS: res.Timing.TotalNS,
	})
	return rep, err
}

func (f *FabricGaiEC) evaluate(fn string, args ...string) (*backend.Reply, error) {
	b, elapsedNS, err := f.gw.EvaluatePhased(fn, args...)
	rep := &backend.Reply{Raw: b, Status: "VALID", MeasuredBy: measuredBy}
	if err != nil {
		rep.Status = "EVALUATE_FAILED"
	}
	f.remember(rep, backend.Timing{TotalNS: elapsedNS})
	return rep, err
}

func (f *FabricGaiEC) remember(r *backend.Reply, t backend.Timing) {
	f.mu.Lock()
	f.timings[r] = t
	f.mu.Unlock()
}
