package triodist

import (
	"hacss/src/hacss"
	"testing"
	"time"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/group/edwards25519"
)

func TestLagrangeCoefficientsAtZero(t *testing.T) {
	G := edwards25519.NewBlakeSHA256Ed25519()
	nodes := []int{0, 1, 3}
	lambdas := lagrangeCoefficientsAtZero(G, nodes)

	c0 := G.Scalar().SetInt64(5)
	c1 := G.Scalar().SetInt64(7)
	c2 := G.Scalar().SetInt64(11)

	shares := make([]kyber.Scalar, len(nodes))
	for i, node := range nodes {
		x := G.Scalar().SetInt64(int64(node + 1))
		x2 := G.Scalar().Mul(x, x)
		linear := G.Scalar().Mul(c1, x)
		quad := G.Scalar().Mul(c2, x2)
		shares[i] = G.Scalar().Add(c0, G.Scalar().Add(linear, quad))
	}

	recovered := G.Scalar().Zero()
	for i := range nodes {
		term := G.Scalar().Mul(lambdas[i], shares[i])
		recovered = G.Scalar().Add(recovered, term)
	}

	if !recovered.Equal(c0) {
		t.Fatalf("interpolation at zero mismatch: got %v, want %v", recovered, c0)
	}
}

func TestComputeVDataDigestDeterministic(t *testing.T) {
	a := computeVDataDigest(0, 1000, 2, []int{0, 1, 2})
	b := computeVDataDigest(0, 1000, 2, []int{0, 1, 2})
	c := computeVDataDigest(0, 1001, 2, []int{0, 1, 2})

	if string(a) != string(b) {
		t.Fatalf("same vdata payload produced different digests")
	}
	if string(a) == string(c) {
		t.Fatalf("different ACRDS instance produced identical digest")
	}
}

func TestMaybeDeriveTriplesProducesBeaverCShare(t *testing.T) {
	G := edwards25519.NewBlakeSHA256Ed25519()
	hacss.CRS_blitz_bt.G = G

	evalLine := func(c0 int64, c1 int64, node int) kyber.Scalar {
		x := G.Scalar().SetInt64(int64(node + 1))
		return G.Scalar().Add(G.Scalar().SetInt64(c0), G.Scalar().Mul(G.Scalar().SetInt64(c1), x))
	}
	evalQuad := func(c0 int64, c1 int64, c2 int64, node int) kyber.Scalar {
		x := G.Scalar().SetInt64(int64(node + 1))
		x2 := G.Scalar().Mul(x, x)
		linear := G.Scalar().Mul(G.Scalar().SetInt64(c1), x)
		quad := G.Scalar().Mul(G.Scalar().SetInt64(c2), x2)
		return G.Scalar().Add(G.Scalar().SetInt64(c0), G.Scalar().Add(linear, quad))
	}

	localNode := 3
	st := &protocolState{
		Instance:               99,
		LocalID:                localNode,
		NNodes:                 4,
		T:                      1,
		D:                      1,
		StartTime:              time.Now(),
		PhaseOpenBroadcastDone: time.Now(),
		A:                      []kyber.Scalar{evalLine(3, 2, localNode)},
		B:                      []kyber.Scalar{evalLine(5, 4, localNode)},
		RT:                     []kyber.Scalar{evalLine(7, 6, localNode)},
		OpenShares:             make(map[int][]kyber.Scalar),
		Q:                      map[int]bool{0: true, 1: true, 2: true},
		PendingOpen:            make(map[int]OpenMessage),
	}

	for node := 0; node < 3; node++ {
		a := evalLine(3, 2, node)
		b := evalLine(5, 4, node)
		r2 := evalQuad(7, 8, 9, node)
		st.OpenShares[node] = []kyber.Scalar{G.Scalar().Sub(G.Scalar().Mul(a, b), r2)}
	}

	maybeDeriveTriples(st)
	if !st.Done || len(st.Triples) != 1 {
		t.Fatalf("TRIO derivation did not complete")
	}

	wantC := G.Scalar().Add(G.Scalar().SetInt64(15), G.Scalar().Mul(G.Scalar().SetInt64(6), G.Scalar().SetInt64(4)))
	if !st.Triples[0].C.Equal(wantC) {
		t.Fatalf("C share mismatch: got %v, want %v", st.Triples[0].C, wantC)
	}
}
