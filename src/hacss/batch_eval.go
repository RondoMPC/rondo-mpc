package hacss

import (
	"crypto/sha256"
	"encoding"
	"hacss/src/cryptolib"
	"math/rand"
	"runtime"
	"sync"
	"time"

	"go.dedis.ch/kyber/v3"
)

type Phi []PhiElement

type batchVerifyEvalCachedBase struct {
	gamma []kyber.Scalar
	sdHat kyber.Point
}

type batchVerifyEvalPendingBase struct {
	done chan struct{}
}

const batchEvalParallelThreshold = 1024
const batchEvalMaxParallelWorkers = 2

var batchVerifyEvalBaseCache = struct {
	sync.RWMutex
	m       map[string]batchVerifyEvalCachedBase
	pending map[string]batchVerifyEvalPendingBase
}{
	m:       make(map[string]batchVerifyEvalCachedBase),
	pending: make(map[string]batchVerifyEvalPendingBase),
}

func resetBatchVerifyEvalBaseCache() {
	batchVerifyEvalBaseCache.Lock()
	defer batchVerifyEvalBaseCache.Unlock()
	batchVerifyEvalBaseCache.m = make(map[string]batchVerifyEvalCachedBase)
	batchVerifyEvalBaseCache.pending = make(map[string]batchVerifyEvalPendingBase)
}

func ConstructCRS(G kyber.Group, g []kyber.Point, h kyber.Point) CRS {
	return CRS{G, g, h}
}

func BatchCommitForS(crs CRS, s [][]kyber.Scalar, p int) []kyber.Point {
	res := make([]kyber.Point, len(s))

	for i := 0; i < len(s); i++ {
		res[i] = crs.G.Point().Null()
		for j := 0; j < len(s[i]); j++ {
			res[i] = crs.G.Point().Add(res[i], crs.G.Point().Mul(s[i][j], crs.GVec[j]))
		}
	}

	return res
}

func BatchCommitForSAndD(crs CRS, s_and_d []kyber.Scalar, p int) kyber.Point {
	res := crs.G.Point().Null()
	for i := 0; i < len(s_and_d); i++ {
		res = crs.G.Point().Add(res, crs.G.Point().Mul(s_and_d[i], crs.GVec[i]))
	}

	return res
}

func GenerateBlindMask(crs CRS, p int) ([]kyber.Scalar, kyber.Point) {
	// uniformly select (p + 1) random numbers from Z_(p+1)
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	d := make([]kyber.Scalar, p+1)
	for i := 0; i < p+1; i++ {
		// TODO use group's order
		d[i] = crs.G.Scalar().SetInt64(int64(r.Intn(p + 1)))
	}

	// compute the commitment D_hat
	D_hat := crs.G.Point().Null()
	for i := 0; i < p+1; i++ {
		D_hat = crs.G.Point().Add(D_hat, crs.G.Point().Mul(d[i], crs.GVec[i]))
	}

	return d, D_hat
}

func GenerateEvalMatrices(G kyber.Group, d []kyber.Scalar, s, y [][]kyber.Scalar) ([][]kyber.Scalar, []kyber.Scalar) {
	V := make([][]kyber.Scalar, len(s))
	if len(s) >= batchEvalParallelThreshold {
		parallelFor(len(s), func(start, end int) {
			for i := start; i < end; i++ {
				V[i] = InnerProduct(G, s[i], y)
			}
		})
	} else {
		for i := 0; i < len(s); i++ {
			V[i] = InnerProduct(G, s[i], y)
		}
	}

	V_D := InnerProduct(G, d, y)

	return V, V_D
}

func parallelFor(total int, fn func(start, end int)) {
	workers := batchEvalWorkerCount(total)
	if workers < 2 || total < batchEvalParallelThreshold {
		fn(0, total)
		return
	}
	chunk := (total + workers - 1) / workers
	var wg sync.WaitGroup
	for start := 0; start < total; start += chunk {
		end := start + chunk
		if end > total {
			end = total
		}
		wg.Add(1)
		go func(s, e int) {
			defer wg.Done()
			fn(s, e)
		}(start, end)
	}
	wg.Wait()
}

func batchEvalWorkerCount(total int) int {
	workers := runtime.GOMAXPROCS(0)
	if workers > batchEvalMaxParallelWorkers {
		workers = batchEvalMaxParallelWorkers
	}
	if workers > total {
		workers = total
	}
	if workers < 1 {
		return 1
	}
	return workers
}

func parallelScalarInnerProduct(G kyber.Group, a []kyber.Scalar, b []kyber.Scalar) kyber.Scalar {
	if len(a) != len(b) {
		panic("The sizes of scalar vectors do not match")
	}
	workers := batchEvalWorkerCount(len(a))
	if len(a) < batchEvalParallelThreshold || workers < 2 {
		acc := G.Scalar().Zero()
		for i := 0; i < len(a); i++ {
			acc = G.Scalar().Add(acc, G.Scalar().Mul(a[i], b[i]))
		}
		return acc
	}

	partials := make([]kyber.Scalar, workers)
	chunk := (len(a) + workers - 1) / workers
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		start := w * chunk
		end := start + chunk
		if end > len(a) {
			end = len(a)
		}
		if start >= end {
			continue
		}
		wg.Add(1)
		go func(idx, s, e int) {
			defer wg.Done()
			acc := G.Scalar().Zero()
			for i := s; i < e; i++ {
				acc = G.Scalar().Add(acc, G.Scalar().Mul(a[i], b[i]))
			}
			partials[idx] = acc
		}(w, start, end)
	}
	wg.Wait()

	acc := G.Scalar().Zero()
	for _, partial := range partials {
		if partial != nil {
			acc = G.Scalar().Add(acc, partial)
		}
	}
	return acc
}

func parallelPointLinearCombination(G kyber.Group, scalars []kyber.Scalar, points []kyber.Point) kyber.Point {
	if len(scalars) != len(points) {
		panic("The sizes of scalar and point vectors do not match")
	}
	workers := batchEvalWorkerCount(len(scalars))
	if len(scalars) < batchEvalParallelThreshold || workers < 2 {
		acc := G.Point().Null()
		for i := 0; i < len(scalars); i++ {
			acc = G.Point().Add(acc, G.Point().Mul(scalars[i], points[i]))
		}
		return acc
	}

	partials := make([]kyber.Point, workers)
	chunk := (len(scalars) + workers - 1) / workers
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		start := w * chunk
		end := start + chunk
		if end > len(scalars) {
			end = len(scalars)
		}
		if start >= end {
			continue
		}
		wg.Add(1)
		go func(idx, s, e int) {
			defer wg.Done()
			acc := G.Point().Null()
			for i := s; i < e; i++ {
				acc = G.Point().Add(acc, G.Point().Mul(scalars[i], points[i]))
			}
			partials[idx] = acc
		}(w, start, end)
	}
	wg.Wait()

	acc := G.Point().Null()
	for _, partial := range partials {
		if partial != nil {
			acc = G.Point().Add(acc, partial)
		}
	}
	return acc
}

func innerProductColumn(G kyber.Group, a []kyber.Scalar, y []kyber.Scalar) kyber.Scalar {
	if len(a) != len(y) {
		panic("The sizes of vectors a and y do not match")
	}
	res := G.Scalar().Zero()
	for i := 0; i < len(a); i++ {
		res = G.Scalar().Add(res, G.Scalar().Mul(a[i], y[i]))
	}
	return res
}

func scalarColumnAsMatrix(y []kyber.Scalar) [][]kyber.Scalar {
	out := make([][]kyber.Scalar, len(y))
	for i := range y {
		out[i] = []kyber.Scalar{y[i]}
	}
	return out
}

func serializePointsForFiatShamir(S_hat []kyber.Point) []byte {
	S_hat_bytes := make([]byte, 0)
	if len(S_hat) > 0 {
		first, _ := S_hat[0].MarshalBinary()
		S_hat_bytes = make([]byte, 0, len(first)*len(S_hat))
		S_hat_bytes = append(S_hat_bytes, first...)
	}
	for i := 1; i < len(S_hat); i++ {
		data, _ := S_hat[i].MarshalBinary()
		S_hat_bytes = append(S_hat_bytes, data...)
	}

	return S_hat_bytes
}

func fiatShamirChallengesFromBytes(G kyber.Group, S_hat_bytes []byte, count int) []kyber.Scalar {
	gamma := make([]kyber.Scalar, count)

	// Compute exactly the same gamma[i] <- H(S_hat || byte(i)), but clone the
	// SHA-256 state after hashing S_hat once. Both BatchEval and
	// BatchVerifyEval use this function, and the transcript bytes are unchanged.
	prefix := sha256.New()
	_, _ = prefix.Write(S_hat_bytes)
	state, err := prefix.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		panic(err)
	}

	for i := 0; i < count; i++ {
		h := sha256.New()
		if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
			panic(err)
		}
		_, _ = h.Write([]byte{byte(i)})
		gamma[i] = G.Scalar().SetBytes(h.Sum(nil))
	}

	return gamma
}

func GenerateRandomNumberByFiatShamir(G kyber.Group, S_hat []kyber.Point) []kyber.Scalar {
	// Serialize S_hat once. The previous implementation then called GenHash on
	// S_hat_bytes || byte(i) for every i, repeatedly hashing the same large
	// prefix. Blitz Line 18 can contain thousands of commitments, making that
	// repeated prefix work substantial.
	return fiatShamirChallengesFromBytes(G, serializePointsForFiatShamir(S_hat), len(S_hat))
}

func batchVerifyEvalBase(crs CRS, S_hat []kyber.Point) ([]kyber.Scalar, kyber.Point) {
	S_hatBytes := serializePointsForFiatShamir(S_hat)
	keyHash := sha256.Sum256(S_hatBytes)
	key := string(keyHash[:])

	for {
		batchVerifyEvalBaseCache.Lock()
		if cached, ok := batchVerifyEvalBaseCache.m[key]; ok {
			batchVerifyEvalBaseCache.Unlock()
			return cached.gamma, cached.sdHat
		}
		if pending, ok := batchVerifyEvalBaseCache.pending[key]; ok {
			batchVerifyEvalBaseCache.Unlock()
			<-pending.done
			continue
		}
		pending := batchVerifyEvalPendingBase{done: make(chan struct{})}
		batchVerifyEvalBaseCache.pending[key] = pending
		batchVerifyEvalBaseCache.Unlock()

		gamma := fiatShamirChallengesFromBytes(crs.G, S_hatBytes, len(S_hat))
		sdHat := parallelPointLinearCombination(crs.G, gamma, S_hat)

		batchVerifyEvalBaseCache.Lock()
		batchVerifyEvalBaseCache.m[key] = batchVerifyEvalCachedBase{gamma: gamma, sdHat: sdHat}
		delete(batchVerifyEvalBaseCache.pending, key)
		close(pending.done)
		batchVerifyEvalBaseCache.Unlock()
		return gamma, sdHat
	}
}

func GenerateSigma(crs CRS, s [][]kyber.Scalar, S_hat []kyber.Point) ([]kyber.Scalar, []kyber.Scalar) {
	sigma := make([]kyber.Scalar, len(s[0]))
	for i := range sigma {
		sigma[i] = crs.G.Scalar().Zero()
	}

	gamma := GenerateRandomNumberByFiatShamir(crs.G, S_hat)
	workers := batchEvalWorkerCount(len(s))
	if len(s) >= batchEvalParallelThreshold && workers >= 2 {
		partials := make([][]kyber.Scalar, workers)
		chunk := (len(s) + workers - 1) / workers
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			start := w * chunk
			end := start + chunk
			if end > len(s) {
				end = len(s)
			}
			if start >= end {
				continue
			}
			wg.Add(1)
			go func(idx, begin, finish int) {
				defer wg.Done()
				local := make([]kyber.Scalar, len(s[0]))
				for j := range local {
					local[j] = crs.G.Scalar().Zero()
				}
				for i := begin; i < finish; i++ {
					for j := 0; j < len(s[0]); j++ {
						local[j] = crs.G.Scalar().Add(local[j], crs.G.Scalar().Mul(gamma[i], s[i][j]))
					}
				}
				partials[idx] = local
			}(w, start, end)
		}
		wg.Wait()
		for _, local := range partials {
			if local == nil {
				continue
			}
			for j := range sigma {
				sigma[j] = crs.G.Scalar().Add(sigma[j], local[j])
			}
		}
	} else {
		for i := 0; i < len(s); i++ {
			for j := 0; j < len(s[0]); j++ {
				sigma[j] = crs.G.Scalar().Add(sigma[j], crs.G.Scalar().Mul(gamma[i], s[i][j]))
			}
		}
	}

	return gamma, sigma
}

func GenerateCorrespondEval(G kyber.Group, gamma, V_D []kyber.Scalar, V [][]kyber.Scalar) []kyber.Scalar {
	V_quota := make([]kyber.Scalar, len(V_D))
	for i := range V_quota {
		V_quota[i] = G.Scalar().Zero()
	}

	for i := 0; i < len(V); i++ {
		for j := 0; j < len(V[i]); j++ {
			V_quota[j] = G.Scalar().Add(V_quota[j], G.Scalar().Mul(gamma[i], V[i][j]))
		}
	}

	for i := 0; i < len(V_quota); i++ {
		V_quota[i] = G.Scalar().Add(V_quota[i], V_D[i])
	}

	return V_quota
}

func GenerateStatementChallenges(G kyber.Group, SD_hat kyber.Point, V_quota []kyber.Scalar, y [][]kyber.Scalar) []kyber.Scalar {
	z := make([]kyber.Scalar, len(V_quota))

	SD_hat_bytes, _ := SD_hat.MarshalBinary()

	y_bytes := make([][]byte, len(y[0]))
	for i := 0; i < len(y); i++ {
		for j := 0; j < len(y[i]); j++ {
			tmp_bytes, _ := y[i][j].MarshalBinary()
			y_bytes[j] = append(y_bytes[j], tmp_bytes...)
		}
	}

	for i := 0; i < len(z); i++ {
		stmt := make([]byte, 0)
		stmt = append(stmt, SD_hat_bytes...)
		stmt = append(stmt, y_bytes[i]...)
		tmp_bytes, _ := V_quota[i].MarshalBinary()
		stmt = append(stmt, tmp_bytes...)
		z[i] = G.Scalar().SetBytes(cryptolib.GenHash(stmt))
	}

	return z
}

func GenerateInnerProductProof(crs CRS, SD_hat kyber.Point, V_quota, s_and_d []kyber.Scalar, y [][]kyber.Scalar, p int) [][]IProofUnit {
	SD_hat_quota := make([]kyber.Point, len(V_quota))

	z := GenerateStatementChallenges(crs.G, SD_hat, V_quota, y)
	for i := 0; i < len(z); i++ {
		SD_hat_quota[i] = crs.G.Point().Add(SD_hat, crs.G.Point().Mul(crs.G.Scalar().Mul(z[i], V_quota[i]), crs.H))
	}

	h_z := make([]kyber.Point, len(z))
	for i := 0; i < len(h_z); i++ {
		h_z[i] = crs.G.Point().Mul(z[i], crs.H)
	}

	var tmp_phi [][]IProofUnit
	group_params := GroupParameters{crs.G, crs.GVec, h_z}
	inner_proof_units := InnerProductProofFunc(tmp_phi, group_params, SD_hat_quota, y, p, s_and_d)
	return inner_proof_units
}

/*
	   s = [s_11, s_12, ... , s_1(p+1)]
		   [s_21, s_22, ... , s_2(p+1)]
		   				...
		   [s_B1, s_B2, ... , s_B(p+1)]

	   y = [y_11, y_12, ... , y_1n]
	       [y_21, y_22, ... , y_2n]
		   				...
		   [y_(p+1)1, y_(p+1)2, ... , y_(p+1)n]
*/
func BatchEval(crs CRS, s, y [][]kyber.Scalar, S_hat []kyber.Point, p int) ([][]kyber.Scalar, Phi) {
	//fmt.Println("********************************************")
	//fmt.Println("********************************************")
	//fmt.Println("********************************************")
	//fmt.Println("batch eval is activated!")
	// Line 02
	d, D_hat := GenerateBlindMask(crs, p)
	// Line 03
	V, V_D := GenerateEvalMatrices(crs.G, d, s, y)
	// Line 04
	gamma, sigma := GenerateSigma(crs, s, S_hat)
	s_and_d := make([]kyber.Scalar, len(sigma))
	for i := 0; i < len(sigma); i++ {
		s_and_d[i] = crs.G.Scalar().Add(sigma[i], d[i])
	}
	// Line 05
	SD_hat := BatchCommitForSAndD(crs, s_and_d, p)
	// Line 06
	V_quota := GenerateCorrespondEval(crs.G, gamma, V_D, V)
	// Line 07-10
	tmp_GVec := append([]kyber.Point(nil), crs.GVec...)
	crs_tmp := CRS{crs.G, tmp_GVec, crs.H.Clone()}
	inner_proof_units := GenerateInnerProductProof(crs_tmp, SD_hat, V_quota, s_and_d, y, p+1)
	// Line 11-12
	phi_tmp := make([][]IProofUnit, len(inner_proof_units[0]))
	for i := 0; i < len(inner_proof_units); i++ {
		for j := 0; j < len(inner_proof_units[i]); j++ {
			phi_tmp[j] = append(phi_tmp[j], inner_proof_units[i][j])
		}
	}
	phi := make(Phi, len(inner_proof_units[0]))
	for i := 0; i < len(inner_proof_units[0]); i++ {
		phi_element := PhiElement{phi_tmp[i], D_hat, V_D[i]}
		phi[i] = phi_element
	}

	return V, phi
}

// BatchEvalSingleColumn is the single-receiver form of BatchEval.
//
// In B1itz Share lines 10-11, the T route for receiver P_i only needs the
// evaluation/proof for y_i. The previous implementation generated a full
// n-column BatchEval and then discarded n-1 columns. This helper keeps the same
// Fiat-Shamir and inner-product verification relation for that one column while
// avoiding the unused proofs.
func BatchEvalSingleColumn(crs CRS, s [][]kyber.Scalar, y []kyber.Scalar, S_hat []kyber.Point, p int) ([]kyber.Scalar, PhiElement) {
	d, D_hat := GenerateBlindMask(crs, p)

	V := make([]kyber.Scalar, len(s))
	for i := 0; i < len(s); i++ {
		V[i] = innerProductColumn(crs.G, s[i], y)
	}
	V_D := innerProductColumn(crs.G, d, y)

	gamma, sigma := GenerateSigma(crs, s, S_hat)
	s_and_d := make([]kyber.Scalar, len(sigma))
	for i := 0; i < len(sigma); i++ {
		s_and_d[i] = crs.G.Scalar().Add(sigma[i], d[i])
	}

	SD_hat := BatchCommitForSAndD(crs, s_and_d, p)
	vQuota := crs.G.Scalar().Zero()
	for i := 0; i < len(V); i++ {
		vQuota = crs.G.Scalar().Add(vQuota, crs.G.Scalar().Mul(gamma[i], V[i]))
	}
	vQuota = crs.G.Scalar().Add(vQuota, V_D)

	tmp_GVec := append([]kyber.Point(nil), crs.GVec...)
	crsTmp := CRS{crs.G, tmp_GVec, crs.H.Clone()}
	innerProofUnits := GenerateInnerProductProof(crsTmp, SD_hat, []kyber.Scalar{vQuota}, s_and_d, scalarColumnAsMatrix(y), p+1)
	return V, PhiElement{IProof: innerProofUnits[0], D_hat: D_hat, V_D_i: V_D}
}

func BatchVerifyEval(crs CRS, S_hat []kyber.Point, v []kyber.Scalar, y []kyber.Scalar, phi_element PhiElement, p int) bool {
	//fmt.Println("********************************************")
	//fmt.Println("********************************************")
	//fmt.Println("********************************************")
	//fmt.Println("batch verify eval is activated!")
	// Parse params from PhiElement
	D_hat := phi_element.D_hat
	v_D := phi_element.V_D_i
	gamma, sdHatBase := batchVerifyEvalBase(crs, S_hat)
	v_quota := parallelScalarInnerProduct(crs.G, gamma[:len(v)], v)
	//fmt.Println(v_quota)
	//fmt.Println(v_D)
	v_quota = crs.G.Scalar().Add(v_quota, v_D)

	SD_hat := crs.G.Point().Add(sdHatBase, D_hat)

	// Generate stmt and H(stmt)
	stmt_bytes := make([]byte, 0)
	SD_hat_bytes, _ := SD_hat.MarshalBinary()
	stmt_bytes = append(stmt_bytes, SD_hat_bytes...)
	y_bytes := make([]byte, 0)
	for i := 0; i < len(y); i++ {
		tmp_bytes, _ := y[i].MarshalBinary()
		y_bytes = append(y_bytes, tmp_bytes...)
	}
	stmt_bytes = append(stmt_bytes, y_bytes...)
	v_quota_bytes, _ := v_quota.MarshalBinary()
	stmt_bytes = append(stmt_bytes, v_quota_bytes...)
	z := crs.G.Scalar().SetBytes(cryptolib.GenHash(stmt_bytes))

	// Compute SD_hat_quota
	SD_hat_quota := crs.G.Point().Add(SD_hat, crs.G.Point().Mul(crs.G.Scalar().Mul(z, v_quota), crs.H))
	h_z := crs.G.Point().Mul(z, crs.H)
	// InnerProductVerifyFunc folds its CRS.GVec slice in place. Use a private
	// slice so repeated Blitz verifications do not mutate the shared CRS.
	innerGVec := append([]kyber.Point(nil), crs.GVec...)
	crs_for_inner_proof := CRS{crs.G, innerGVec, h_z}

	// Verify
	return InnerProductVerifyFunc(crs_for_inner_proof, SD_hat_quota, y, p+1, phi_element.IProof)
}
