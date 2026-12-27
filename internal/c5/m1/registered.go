package m1

import (
	"bytes"
	"c5full/internal/c5/host"
	"c5full/internal/c5/params"
	"crypto/ed25519"
	"crypto/sha256"
	"github.com/consensys/gnark-crypto/ecc/secp256k1"
	"math/big"
)

// OutputView is the result of a single signer's authenticated gate replay.
type OutputView struct {
	Context  []byte
	Registry []ed25519.PublicKey
	Index    int
	Commit   [][]*secp256k1.G1Affine
	Z, Rho   []*big.Int
}

func (v OutputView) Matches(t *Task, i int) bool {
	if i != v.Index || !bytes.Equal(t.TaskCtx, v.Context) || len(v.Registry) != t.N || len(v.Commit) != t.L || len(v.Z) != t.L || len(v.Rho) != t.L {
		return false
	}
	for k, p := range v.Registry {
		if !bytes.Equal(p, t.ServerPub[k]) {
			return false
		}
	}
	for j, row := range v.Commit {
		if len(row) != t.F+1 {
			return false
		}
		for k, p := range row {
			if p == nil || !host.PointEqual(p, t.Aout[j][k]) {
				return false
			}
		}
		if v.Z[j] == nil || v.Rho[j] == nil || !host.PointEqual(EvalComM1(row, t.Xi[i]), host.Pedersen(v.Z[j], v.Rho[j])) {
			return false
		}
	}
	return true
}

// BindScalarView records the locally built B5 parent, never a sender's assertion.
func (t *Task) BindScalarView(parent *Task, coordinate int) {
	t.parent = parent
	t.coordinate = coordinate
}
func (t *Task) scalarBinding() bool {
	p, j := t.parent, t.coordinate
	if p == nil || p.parent != nil || p.TaskVer != 1 || t.TaskVer != 1 || !p.validState() || j < 1 || j > p.L || t.L != 1 || t.N != p.N || t.F != p.F || !bytes.Equal(t.TaskCtx, p.TaskCtx) || !host.PointEqual(t.ReceiverPK, p.ReceiverPK) {
		return false
	}
	for k, x := range t.ServerPub {
		if !bytes.Equal(x, p.ServerPub[k]) {
			return false
		}
	}
	for k, x := range t.Aout[0] {
		if !host.PointEqual(x, p.Aout[j-1][k]) {
			return false
		}
	}
	h := sha256.New()
	h.Write([]byte("B5/PerCoordinate/v1"))
	h.Write(p.Alpha)
	h.Write(host.U32Bytes(p.L))
	h.Write(host.U32Bytes(j))
	return bytes.Equal(t.Alpha, h.Sum(nil))
}
func (t *Task) CollectCertificate(pool []int) []int {
	var out []int
	seen := map[int]bool{}
	for _, i := range pool {
		if i >= 0 && i < t.N && i < len(t.Endorsements) && !seen[i] && verifyTranscript(t.ServerPub[i], params.DSTOutEndorse, t.Endorsements[i], t.TaskCtx, t.Alpha) {
			seen[i] = true
			out = append(out, i)
		}
	}
	return out
}
