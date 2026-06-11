package hacss

import (
	"bytes"
	"hacss/src/cryptolib"
	"testing"

	"go.dedis.ch/kyber/v3"
)

func legacyFiatShamirChallenges(group kyber.Group, points []kyber.Point) []kyber.Scalar {
	prefix := make([]byte, 0)
	for _, point := range points {
		raw, _ := point.MarshalBinary()
		prefix = append(prefix, raw...)
	}

	challenges := make([]kyber.Scalar, len(points))
	for i := range points {
		transcript := make([]byte, len(prefix)+1)
		copy(transcript, prefix)
		transcript[len(prefix)] = byte(i)
		challenges[i] = group.Scalar().SetBytes(cryptolib.GenHash(transcript))
	}
	return challenges
}

func fiatShamirBenchmarkPoints(b *testing.B, count int) (kyber.Group, []kyber.Point) {
	b.Helper()
	crs, _ := cryptolib.GeneratePairingCRS(2)
	group := crs.Group
	points := make([]kyber.Point, count)
	for i := range points {
		points[i] = group.Point().Mul(group.Scalar().SetInt64(int64(i+1)), nil)
	}
	return group, points
}

func TestGenerateRandomNumberByFiatShamirMatchesLegacyTranscript(t *testing.T) {
	crs, _ := cryptolib.GeneratePairingCRS(2)
	group := crs.Group

	points := make([]kyber.Point, 300)
	for i := range points {
		points[i] = group.Point().Mul(group.Scalar().SetInt64(int64(i+1)), nil)
	}

	prefix := make([]byte, 0)
	for _, point := range points {
		raw, err := point.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		prefix = append(prefix, raw...)
	}

	got := GenerateRandomNumberByFiatShamir(group, points)
	for i := range points {
		transcript := make([]byte, len(prefix)+1)
		copy(transcript, prefix)
		transcript[len(prefix)] = byte(i)
		want := group.Scalar().SetBytes(cryptolib.GenHash(transcript))
		if !got[i].Equal(want) {
			t.Fatalf("challenge %d differs from legacy transcript", i)
		}
	}
}

func BenchmarkFiatShamirLegacyN13D200(b *testing.B) {
	group, points := fiatShamirBenchmarkPoints(b, 13*160)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		legacyFiatShamirChallenges(group, points)
	}
}

func BenchmarkFiatShamirOptimizedN13D200(b *testing.B) {
	group, points := fiatShamirBenchmarkPoints(b, 13*160)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		GenerateRandomNumberByFiatShamir(group, points)
	}
}

func TestBlitzSetSendCommonSerializationMatchesRegularPath(t *testing.T) {
	crs, _ := cryptolib.GeneratePairingCRS(2)
	group := crs.Group
	point := func(v int64) kyber.Point {
		return group.Point().Mul(group.Scalar().SetInt64(v), nil)
	}
	scalar := func(v int64) kyber.Scalar {
		return group.Scalar().SetInt64(v)
	}
	phi := func(v int64) PhiElement {
		return PhiElement{D_hat: point(v), V_D_i: scalar(v)}
	}

	set := Blitz_SetSend{
		C:         []byte("root"),
		branches:  [][][]byte{{[]byte("branch")}},
		idxresult: [][]int64{{0}},
		F_hat:     []kyber.Point{point(1), point(2)},
		S_hat:     []kyber.Point{point(3), point(4), point(5)},
		EncF:      []EncodedPoly{{CoeffEnc: []kyber.Point{point(6), point(7)}}},
		Y_S_j:     []kyber.Scalar{scalar(8), scalar(9)},
		Phi_S_j:   phi(10),
		Y_T_j:     []kyber.Scalar{scalar(11), scalar(12)},
		Phi_T_j:   phi(13),
		EchoForward: []Blitz_EchoForward{
			{S_hat_new: []kyber.Point{point(14)}, Y_new: []kyber.Scalar{scalar(15)}, Phi_new: phi(16)},
			{S_hat_new: []kyber.Point{point(17)}, Y_new: []kyber.Scalar{scalar(18)}, Phi_new: phi(19)},
		},
	}

	regular, err := set.Serialize_Blitz_SetSend()
	if err != nil {
		t.Fatal(err)
	}

	echoForwardSHat := make([][]kyber.Point, len(set.EchoForward))
	for i := range set.EchoForward {
		echoForwardSHat[i] = set.EchoForward[i].S_hat_new
	}
	common, err := PrepareBlitzSetSendSerializationCommon(set.F_hat, set.S_hat, set.EncF, echoForwardSHat)
	if err != nil {
		t.Fatal(err)
	}
	cached, err := set.Serialize_Blitz_SetSendWithCommon(common)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(regular, cached) {
		t.Fatal("common serialization changed the BLITZ_SEND payload")
	}
}

func TestBlitzSetSendCompactForwardSHatRoundTrips(t *testing.T) {
	crs, _ := cryptolib.GeneratePairingCRS(2)
	group := crs.Group
	point := func(v int64) kyber.Point {
		return group.Point().Mul(group.Scalar().SetInt64(v), nil)
	}
	scalar := func(v int64) kyber.Scalar {
		return group.Scalar().SetInt64(v)
	}
	phi := func(v int64) PhiElement {
		return PhiElement{D_hat: point(v), V_D_i: scalar(v)}
	}

	set := Blitz_SetSend{
		C:         []byte("root"),
		branches:  [][][]byte{{[]byte("branch")}},
		idxresult: [][]int64{{0}},
		F_hat:     []kyber.Point{point(1), point(2)},
		S_hat: []kyber.Point{
			point(10), point(11),
			point(20), point(21),
		},
		EncF:    []EncodedPoly{{CoeffEnc: []kyber.Point{point(6), point(7)}}},
		Y_S_j:   []kyber.Scalar{scalar(8), scalar(9)},
		Phi_S_j: phi(10),
		Y_T_j:   []kyber.Scalar{scalar(11), scalar(12)},
		Phi_T_j: phi(13),
		EchoForward: []Blitz_EchoForward{
			{S_hat_new: []kyber.Point{point(10), point(11)}, Y_new: []kyber.Scalar{scalar(15)}, Phi_new: phi(16)},
			{S_hat_new: []kyber.Point{point(20), point(21)}, Y_new: []kyber.Scalar{scalar(18)}, Phi_new: phi(19)},
		},
	}

	echoForwardSHat := make([][]kyber.Point, len(set.EchoForward))
	for i := range set.EchoForward {
		echoForwardSHat[i] = set.EchoForward[i].S_hat_new
	}
	common, err := PrepareBlitzSetSendSerializationCommon(set.F_hat, set.S_hat, set.EncF, echoForwardSHat)
	if err != nil {
		t.Fatal(err)
	}
	regular, err := set.Serialize_Blitz_SetSendWithCommon(common)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := set.Serialize_Blitz_SetSendCompactForwardSHat(common)
	if err != nil {
		t.Fatal(err)
	}
	if len(compact) >= len(regular) {
		t.Fatalf("compact SEND payload did not shrink: regular=%d compact=%d", len(regular), len(compact))
	}

	got, err := Deserialize_Blitz_SetSend(group, compact)
	if err != nil {
		t.Fatal(err)
	}
	for i := range set.EchoForward {
		for k := range set.EchoForward[i].S_hat_new {
			if !got.EchoForward[i].S_hat_new[k].Equal(set.EchoForward[i].S_hat_new[k]) {
				t.Fatalf("recovered EchoForward[%d].S_hat_new[%d] differs", i, k)
			}
		}
	}
}

func TestBlitzSetEchoCommonSerializationMatchesRegularPath(t *testing.T) {
	crs, _ := cryptolib.GeneratePairingCRS(2)
	group := crs.Group
	point := func(v int64) kyber.Point {
		return group.Point().Mul(group.Scalar().SetInt64(v), nil)
	}
	scalar := func(v int64) kyber.Scalar {
		return group.Scalar().SetInt64(v)
	}
	phi := func(v int64) PhiElement {
		return PhiElement{D_hat: point(v), V_D_i: scalar(v)}
	}

	echo := Blitz_SetEcho{
		C:         []byte("root"),
		branches:  [][][]byte{{[]byte("branch")}},
		idxresult: [][]int64{{0}},
		F_hat:     []kyber.Point{point(1), point(2)},
		S_hat_new: []kyber.Point{point(3), point(4)},
		EncF:      []EncodedPoly{{CoeffEnc: []kyber.Point{point(5), point(6)}}},
		Y_new:     []kyber.Scalar{scalar(7), scalar(8)},
		Phi_new:   phi(9),
	}

	regular, err := echo.Serialize_Blitz_SetEcho()
	if err != nil {
		t.Fatal(err)
	}

	common, err := PrepareBlitzSetEchoSerializationCommon(
		echo.F_hat,
		echo.EncF,
		[][]kyber.Point{echo.S_hat_new},
	)
	if err != nil {
		t.Fatal(err)
	}
	cached, err := echo.Serialize_Blitz_SetEchoWithCommon(common, 0)
	if err != nil {
		t.Fatal(err)
	}

	regularEcho, err := Deserialize_Blitz_SetEcho(group, regular)
	if err != nil {
		t.Fatal(err)
	}
	cachedEcho, err := Deserialize_Blitz_SetEcho(group, cached)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(regularEcho.C, cachedEcho.C) ||
		!samePointSlice(regularEcho.F_hat, cachedEcho.F_hat) ||
		!samePointSlice(regularEcho.S_hat_new, cachedEcho.S_hat_new) ||
		!sameEncodedPolySlice(regularEcho.EncF, cachedEcho.EncF) ||
		!sameScalarSlice(regularEcho.Y_new, cachedEcho.Y_new) ||
		!regularEcho.Phi_new.D_hat.Equal(cachedEcho.Phi_new.D_hat) ||
		!regularEcho.Phi_new.V_D_i.Equal(cachedEcho.Phi_new.V_D_i) {
		t.Fatal("common serialization changed the BLITZ_ECHO semantics")
	}
}

func samePointSlice(a, b []kyber.Point) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

func sameScalarSlice(a, b []kyber.Scalar) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

func sameEncodedPolySlice(a, b []EncodedPoly) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !samePointSlice(a[i].CoeffEnc, b[i].CoeffEnc) {
			return false
		}
	}
	return true
}

func TestBatchEvalSingleColumnVerifies(t *testing.T) {
	crsPair, _ := cryptolib.GeneratePairingCRS(4)
	crs := CRS{
		G:    crsPair.Group,
		GVec: crsPair.G[:3],
		H:    crsPair.H,
	}

	s := [][]kyber.Scalar{
		{crs.G.Scalar().SetInt64(3), crs.G.Scalar().SetInt64(4), crs.G.Scalar().SetInt64(5)},
		{crs.G.Scalar().SetInt64(7), crs.G.Scalar().SetInt64(8), crs.G.Scalar().SetInt64(9)},
	}
	sHat := BatchCommitForS(crs, s, 2)
	y := []kyber.Scalar{
		crs.G.Scalar().SetInt64(1),
		crs.G.Scalar().SetInt64(2),
		crs.G.Scalar().SetInt64(4),
	}

	v, phi := BatchEvalSingleColumn(crs, s, y, sHat, 2)
	if len(v) != len(s) {
		t.Fatalf("single-column eval length=%d, want %d", len(v), len(s))
	}
	if !BatchVerifyEval(crs, sHat, v, y, phi, 2) {
		t.Fatal("single-column BatchEval proof failed verification")
	}
}
