package gaiec

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"

	faithful "c5full/blockchain/protocol_fidelity/schemea_faithful"
)

// Trace contains public coefficient commitments, followed by the masked
// openings in server order. Register H and the polynomials before the reveals.
type Trace struct {
	H                   Point
	N, T                int
	X, Y, A, B, C, Unit []Point
	Reveals             []faithful.MulIntermediates
}

type wire struct {
	shares []*faithful.Share
	coeff  []Point
}

// Share a value and verify each opening against the coefficient commitments.
// A nil constant blind requests fresh randomness.
func share(h point, v, blind *big.Int, n, t int, r io.Reader) (wire, error) {
	p := faithful.ResharePoly{Fc: make([]*big.Int, t), Gc: make([]*big.Int, t)}
	w := wire{make([]*faithful.Share, n), make([]Point, t)}
	coeff := make([]point, t)
	p.Fc[0], p.Gc[0] = v, blind
	for k := 0; k < t; k++ {
		var err error
		if k > 0 {
			p.Fc[k], err = rand.Int(r, q)
			if err != nil {
				return wire{}, err
			}
		}
		if k > 0 || p.Gc[k] == nil {
			p.Gc[k], err = rand.Int(r, q)
			if err != nil {
				return wire{}, err
			}
		}
		coeff[k] = commit(h, p.Fc[k], p.Gc[k])
		w.coeff[k] = encode(coeff[k])
	}
	for i := range w.shares {
		z, rho := field.DeShare(&p, big.NewInt(1), i+1)
		if commit(h, z, rho) != eval(coeff, big.NewInt(int64(i+1))) {
			return wire{}, fmt.Errorf("VSS opening mismatch at server %d", i+1)
		}
		w.shares[i] = &faithful.Share{J: i + 1, S: z, Tb: rho}
	}
	return w, nil
}

// Compute simulates trusted triple preparation and one multiplication gate.
// Inputs, triple shares and output openings stay local to the simulation.
func Compute(key Point, n, t int, x, y *big.Int, r io.Reader) (Trace, []Opening, error) {
	h, err := key.key()
	if err != nil {
		return Trace{}, nil, err
	}
	if t < 1 || n < t || !scalar(x) || !scalar(y) || r == nil {
		return Trace{}, nil, errors.New("invalid MPC parameters")
	}
	a, err := faithful.RandScalar(q, r)
	if err != nil {
		return Trace{}, nil, err
	}
	b, err := faithful.RandScalar(q, r)
	if err != nil {
		return Trace{}, nil, err
	}
	var wires [6]wire
	for k, v := range []*big.Int{x, y, a, b, faithful.ConstMulOp(a, b, q), big.NewInt(1)} {
		var blind *big.Int
		if k == 5 { // predetermined resharing of (1,0) for d*e
			blind = big.NewInt(0)
		}
		wires[k], err = share(h, v, blind, n, t, r)
		if err != nil {
			return Trace{}, nil, err
		}
	}
	wx, wy, wa, wb, wc, unit := wires[0], wires[1], wires[2], wires[3], wires[4], wires[5]
	tr := Trace{
		H: key, N: n, T: t, X: wx.coeff, Y: wy.coeff,
		A: wa.coeff, B: wb.coeff, C: wc.coeff, Unit: unit.coeff,
		Reveals: make([]faithful.MulIntermediates, n),
	}
	for i := range tr.Reveals {
		sx, sy, sa, sb := wx.shares[i], wy.shares[i], wa.shares[i], wb.shares[i]
		d, e := faithful.MulReveal(sx.S, sy.S, sa.S, sb.S, q)
		rd, re := faithful.MulReveal(sx.Tb, sy.Tb, sa.Tb, sb.Tb, q)
		tr.Reveals[i] = faithful.MulIntermediates{Server: i + 1, D: d, E: e, RD: rd, RE: re}
	}
	d, e, err := tr.globals()
	if err != nil {
		return Trace{}, nil, err
	}
	de := faithful.ConstMulOp(d, e, q)
	out := make([]Opening, n)
	for i := range out {
		sa, sb, sc, u := wa.shares[i], wb.shares[i], wc.shares[i], unit.shares[i]
		z, rho := field.MulLocal(sc.S, sa.S, sb.S, d, e, faithful.ConstMulOp(de, u.S, q),
			sa.Tb, sb.Tb, sc.Tb, faithful.ConstMulOp(de, u.Tb, q))
		out[i] = Opening{i + 1, z, rho}
	}
	return tr, out, nil
}

func (tr Trace) globals() (*big.Int, *big.Int, error) {
	ds, es := make([]*faithful.Share, tr.T), make([]*faithful.Share, tr.T)
	for i, m := range tr.Reveals[:tr.T] {
		ds[i] = &faithful.Share{J: m.Server, S: m.D}
		es[i] = &faithful.Share{J: m.Server, S: m.E}
	}
	d, err := faithful.Reconstruct(ds, q)
	if err != nil {
		return nil, nil, err
	}
	e, err := faithful.Reconstruct(es, q)
	return d, e, err
}

func eval(coeff []point, x *big.Int) point {
	var s point
	for j := len(coeff) - 1; j >= 0; j-- {
		s = add(mul(s, x), coeff[j])
	}
	return s
}

// Derive verifies every Eq. 17 opening before interpolation and computes
// Eq. 16 from public data only. Triple correctness is a preprocessing assumption.
func (tr Trace) Derive() (State, error) {
	h, err := tr.H.key()
	if err != nil {
		return State{}, err
	}
	if tr.T < 1 || tr.N < tr.T || len(tr.Reveals) != tr.N {
		return State{}, errors.New("invalid trace shape")
	}
	var poly [6][]point
	for k, coeff := range [][]Point{tr.X, tr.Y, tr.A, tr.B, tr.C, tr.Unit} {
		if len(coeff) != tr.T {
			return State{}, errors.New("invalid polynomial length")
		}
		for _, s := range coeff {
			p, err := s.decode()
			if err != nil {
				return State{}, err
			}
			poly[k] = append(poly[k], p)
		}
	}
	if poly[5][0] != generator {
		return State{}, errors.New("invalid resharing constant")
	}
	for i, m := range tr.Reveals {
		if m.Server != i+1 || !scalar(m.D) || !scalar(m.E) || !scalar(m.RD) || !scalar(m.RE) {
			return State{}, errors.New("invalid masked opening")
		}
		x := big.NewInt(int64(m.Server))
		if eval(poly[0], x) != add(eval(poly[2], x), commit(h, m.D, m.RD)) ||
			eval(poly[1], x) != add(eval(poly[3], x), commit(h, m.E, m.RE)) {
			return State{}, fmt.Errorf("Eq. 17 failed at server %d", m.Server)
		}
	}
	d, e, err := tr.globals()
	if err != nil {
		return State{}, err
	}
	de := faithful.ConstMulOp(d, e, q)
	z := make([]point, tr.T)
	for k := range z {
		z[k] = add(add(poly[4][k], mul(poly[2][k], e)), add(mul(poly[3][k], d), mul(poly[5][k], de)))
	}
	st := State{tr.H, tr.T, make([]Point, tr.N)}
	for i := range st.CZ {
		st.CZ[i] = encode(eval(z, big.NewInt(int64(i+1))))
	}
	return st, nil
}
