package sapaper

import (
	"math/big"

	faithful "c5full/blockchain/protocol_fidelity/schemea_faithful"
)

// AcceptedCiphertexts is the receiver view of an already verified record.
// Authenticate the task, index and ciphertexts against the accepted ledger
// entry before calling RecoverAccepted. No plaintext opening is required.
type AcceptedCiphertexts struct {
	Index int
	Cts   []*faithful.CipherText
}

func (t *Task) RecoverAccepted(in []AcceptedCiphertexts, table *faithful.BSGSTable) (*big.Int, error) {
	if t.T < 1 || len(in) < t.T || len(in) > t.N || t.M < 1 || t.KeySet == nil || len(t.KeySet.Shares) != t.M {
		return nil, errfProfile("invalid delivery or client count")
	}
	if table != nil && (table.Chunk != t.EG.ChunkBits || table.P == nil || table.G == nil || table.P.Cmp(t.Group.P) != 0 || table.G.Cmp(t.Group.G) != 0) {
		return nil, errfProfile("wrong BSGS parameters")
	}
	fx := Fixture{Task: t, Servers: make([]*ServerMaterial, t.N)}
	idx := make([]int, len(in))
	for i, d := range in {
		if d.Index < 1 || d.Index > t.N || fx.Servers[d.Index-1] != nil || len(d.Cts) != t.EG.W() {
			return nil, errfProfile("invalid index, duplicate or chunk count")
		}
		for _, b := range d.Cts {
			if b == nil || b.C0 == nil || b.C1 == nil || b.C0.Sign() <= 0 || b.C1.Sign() <= 0 || b.C0.Cmp(t.Group.P) >= 0 || b.C1.Cmp(t.Group.P) >= 0 {
				return nil, errfProfile("malformed accepted ciphertext")
			}
		}
		idx[i] = d.Index
		fx.Servers[d.Index-1] = &ServerMaterial{Index: d.Index, Cts: d.Cts}
	}
	return fx.recover(idx, table, false)
}
