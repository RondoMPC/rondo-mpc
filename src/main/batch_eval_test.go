package main

import (
	"fmt"
	"hacss/src/hacss"
	"testing"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/group/edwards25519"
)

func TestBatchEval(test *testing.T) {
	G := edwards25519.NewBlakeSHA256Ed25519()
	var g []kyber.Point
	for i := 0; i < 3; i++ {
		g = append(g, G.Point().Mul(G.Scalar().SetInt64(int64(i)), G.Point().Base()))
	}

	h := G.Point().Mul(G.Scalar().SetInt64(111), G.Point().Base())
	crs := hacss.ConstructCRS(G, g, h)
	s := [][]kyber.Scalar{
		{G.Scalar().SetInt64(1), G.Scalar().SetInt64(1), G.Scalar().SetInt64(1)},
		{G.Scalar().SetInt64(2), G.Scalar().SetInt64(2), G.Scalar().SetInt64(2)},
		{G.Scalar().SetInt64(3), G.Scalar().SetInt64(3), G.Scalar().SetInt64(3)}}

	y := [][]kyber.Scalar{
		{G.Scalar().SetInt64(1), G.Scalar().SetInt64(1)},
		{G.Scalar().SetInt64(1), G.Scalar().SetInt64(2)},
		{G.Scalar().SetInt64(1), G.Scalar().SetInt64(4)}}

	S_hat := hacss.BatchCommitForS(crs, s, 2)

	V, phi := hacss.BatchEval(crs, s, y, S_hat, 2)

	for i := 0; i < len(phi); i++ {
		// Parse params from PhiElement
		y_tmp := make([]kyber.Scalar, len(y))
		for j := 0; j < len(y); j++ {
			y_tmp[j] = y[j][i]
		}

		v := make([]kyber.Scalar, len(V))
		for j := 0; j < len(V); j++ {
			v[j] = V[j][i]
		}
		phi_element := phi[i]
		fmt.Println(hacss.BatchVerifyEval(crs, S_hat, v, y_tmp, phi_element, 2))
	}
}
