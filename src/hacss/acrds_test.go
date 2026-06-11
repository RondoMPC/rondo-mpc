package hacss

// =============================================================================
// acrds_test.go — ACRDS 协议 (Fig. 4) 单机多方模拟测试
//
// 本测试文件模拟 n 个节点运行完整的 ACRDS 协议，验证：
// 1. 所有节点输出一致的 CS（共识集合）
// 2. 任意 t+1 个节点的 derived t-shares 能恢复出相同的 secret
// 3. Double-shares 的 degree-t 和 degree-2t 部分一致性
// 4. Vandermonde 矩阵正确性
// =============================================================================

import (
	"hacss/src/cryptolib"
	"log"
	"testing"

	"go.dedis.ch/kyber/v3"
)

// =====================================================================
// Test: 基本参数设置与 ACRDS 完整流程
// =====================================================================

// TestACRDS_Basic tests the full ACRDS protocol with n=4, t=1, N=2, B=2.
// It verifies:
//   - All 4 nodes complete successfully
//   - Final ACRDS(N,B) outputs have correct dimensions after padding trim
//   - All nodes agree on the same CS
//   - t+1 nodes' shares can reconstruct consistent secrets
func TestACRDS_Basic(t *testing.T) {
	n := 4
	tt := 1 // threshold t (use tt to avoid shadowing testing.T)
	N_sec := 2
	B_bat := 2

	log.Printf("=== TestACRDS_Basic: n=%d, t=%d, N=%d, B=%d ===", n, tt, N_sec, B_bat)

	// Initialize the global CRS variables AND the parameter globals (N, B, p, n, thre_p)
	// that RunBlitzShare_Local uses (mirrors the Start_Blitz / InitBlitz path).
	setupGlobalCRS(tt, n, N_sec, B_bat)

	cfg := ACRDSConfig{
		N_nodes:   n,
		T:         tt,
		N_secrets: N_sec,
		B_batch:   B_bat,
	}

	// ---- Run ACRDS ----
	outputs, cs, err := RunACRDS_Local(cfg)
	if err != nil {
		t.Fatalf("RunACRDS_Local failed: %v", err)
	}

	// ---- Verify: CS size ----
	expectedCSSize := 2*tt + 1
	if len(cs) != expectedCSSize {
		t.Fatalf("CS size = %d, want %d", len(cs), expectedCSSize)
	}
	t.Logf("CS = %v (size %d) ✓", cs, len(cs))

	// ---- Verify: output dimensions (Fig. 4 Lines 20-21) ----
	expectedTShares := N_sec
	expectedDoubleShares := B_bat

	for i, out := range outputs {
		if len(out.TShares) != expectedTShares {
			t.Fatalf("node %d: TShares length = %d, want %d", i, len(out.TShares), expectedTShares)
		}
		if len(out.DoubleTShares) != expectedDoubleShares {
			t.Fatalf("node %d: DoubleTShares length = %d, want %d", i, len(out.DoubleTShares), expectedDoubleShares)
		}
		if len(out.Double2TShares) != expectedDoubleShares {
			t.Fatalf("node %d: Double2TShares length = %d, want %d", i, len(out.Double2TShares), expectedDoubleShares)
		}
	}
	t.Logf("All %d nodes output correct dimensions: %d TShares, %d DoubleTShares, %d Double2TShares ✓",
		n, expectedTShares, expectedDoubleShares, expectedDoubleShares)

	// ---- Verify: t-share consistency ----
	// For each derived secret index, collect shares from all n nodes,
	// then verify that any t+1 of them reconstruct the same value.
	grp := CRS_blitz_bt.G

	t.Log("--- Verifying t-share consistency ---")
	for k := 0; k < expectedTShares; k++ {
		shares := make([]kyber.Scalar, n)
		for i := 0; i < n; i++ {
			shares[i] = outputs[i].TShares[k]
		}

		secret, err := VerifyTShareConsistency(grp, shares, n, tt)
		if err != nil {
			t.Fatalf("TShares[%d] consistency check failed: %v", k, err)
		}
		secretBytes, _ := secret.MarshalBinary()
		t.Logf("  TShares[%d]: reconstructed secret = %x ✓", k, secretBytes[:8])
	}

	// ---- Verify: double-share t-part consistency ----
	t.Log("--- Verifying double-share (t-part) consistency ---")
	for k := 0; k < expectedDoubleShares; k++ {
		shares := make([]kyber.Scalar, n)
		for i := 0; i < n; i++ {
			shares[i] = outputs[i].DoubleTShares[k]
		}

		secret, err := VerifyTShareConsistency(grp, shares, n, tt)
		if err != nil {
			t.Fatalf("DoubleTShares[%d] consistency check failed: %v", k, err)
		}
		secretBytes, _ := secret.MarshalBinary()
		t.Logf("  DoubleTShares[%d]: reconstructed secret = %x ✓", k, secretBytes[:8])
	}

	// ---- Verify: double-share t-part and 2t-part reconstruct the same value ----
	t.Log("--- Verifying double-share t/2t agreement ---")
	for k := 0; k < expectedDoubleShares; k++ {
		tShares := make([]kyber.Scalar, n)
		twoTShares := make([]kyber.Scalar, n)
		for i := 0; i < n; i++ {
			tShares[i] = outputs[i].DoubleTShares[k]
			twoTShares[i] = outputs[i].Double2TShares[k]
		}

		secretT, err := VerifyTShareConsistency(grp, tShares, n, tt)
		if err != nil {
			t.Fatalf("DoubleTShares[%d] consistency check failed: %v", k, err)
		}
		secret2T, err := VerifyTShareConsistency(grp, twoTShares, n, 2*tt)
		if err != nil {
			t.Fatalf("Double2TShares[%d] consistency check failed: %v", k, err)
		}
		if !secretT.Equal(secret2T) {
			t.Fatalf("double-share %d reconstructs different t and 2t secrets", k)
		}
	}

	t.Log("=== TestACRDS_Basic PASSED ===")
}

// =====================================================================
// Test: Vandermonde 矩阵正确性
// =====================================================================

// TestACRDS_VandermondeMatrix verifies the Vandermonde matrix construction.
// M[r][c] = (c+1)^r, where r ∈ [0,t], c ∈ [0,2t]
func TestACRDS_VandermondeMatrix(t *testing.T) {
	grp := NewGroupForTest()
	rows := 3 // t+1 = 3 (t=2)
	cols := 5 // 2t+1 = 5

	M := GenerateVandermondeMatrix(grp, rows, cols)

	if len(M) != rows {
		t.Fatalf("Vandermonde rows = %d, want %d", len(M), rows)
	}

	for r := 0; r < rows; r++ {
		if len(M[r]) != cols {
			t.Fatalf("Vandermonde row %d cols = %d, want %d", r, len(M[r]), cols)
		}

		for c := 0; c < cols; c++ {
			// Expected: (c+1)^r
			expected := grp.Scalar().One()
			base := grp.Scalar().SetInt64(int64(c + 1))
			for k := 0; k < r; k++ {
				expected = grp.Scalar().Mul(expected, base)
			}

			if !M[r][c].Equal(expected) {
				t.Fatalf("M[%d][%d] mismatch: got %v, want %v", r, c, M[r][c], expected)
			}
		}
	}

	// First row should be all 1s
	for c := 0; c < cols; c++ {
		one := grp.Scalar().One()
		if !M[0][c].Equal(one) {
			t.Fatalf("M[0][%d] should be 1, got %v", c, M[0][c])
		}
	}

	// Second row should be 1, 2, 3, 4, 5
	for c := 0; c < cols; c++ {
		expected := grp.Scalar().SetInt64(int64(c + 1))
		if !M[1][c].Equal(expected) {
			t.Fatalf("M[1][%d] = %v, want %v", c, M[1][c], expected)
		}
	}

	t.Logf("Vandermonde matrix (%d×%d) verified ✓", rows, cols)
}

// =====================================================================
// Test: 线性组合正确性
// =====================================================================

// TestACRDS_LinearCombine verifies that LinearCombineShares computes
// the correct inner product of coefficients and shares.
func TestACRDS_LinearCombine(t *testing.T) {
	grp := NewGroupForTest()

	// coeffs = [2, 3], shares = [5, 7]
	// expected = 2*5 + 3*7 = 10 + 21 = 31
	coeffs := []kyber.Scalar{
		grp.Scalar().SetInt64(2),
		grp.Scalar().SetInt64(3),
	}
	shares := []kyber.Scalar{
		grp.Scalar().SetInt64(5),
		grp.Scalar().SetInt64(7),
	}

	result := LinearCombineShares(grp, coeffs, shares)
	expected := grp.Scalar().SetInt64(31)

	if !result.Equal(expected) {
		t.Fatalf("LinearCombineShares: got %v, want %v (31)", result, expected)
	}

	t.Log("LinearCombineShares verified ✓")
}

// =====================================================================
// Test: LocalSimMVBA 正确性
// =====================================================================

// TestACRDS_LocalSimMVBA verifies the local MVBA simulation returns a
// deterministic common set of size 2t+1.
func TestACRDS_LocalSimMVBA(t *testing.T) {
	n := 4
	tt := 1

	// All nodes have S_i = {0, 1, 2, 3}
	allSets := make([][]int, n)
	for i := 0; i < n; i++ {
		allSets[i] = []int{0, 1, 2, 3}
	}

	// LocalSimMVBA is the single-machine analogue of constmvba.StartMVBA / QueryValue.
	// In the real protocol, each node would call:
	//   constmvba.StartMVBA(instanceID, epoch, S_i)
	//   for !constmvba.QueryStatus(instanceID) { sleep }
	//   cs := constmvba.QueryValue(instanceID)
	cs, err := LocalSimMVBA(allSets, n, tt)
	if err != nil {
		t.Fatalf("LocalSimMVBA failed: %v", err)
	}
	expectedSize := 2*tt + 1 // 3

	if len(cs) != expectedSize {
		t.Fatalf("LocalSimMVBA CS size = %d, want %d", len(cs), expectedSize)
	}

	// Should be [0, 1, 2] (sorted, first 2t+1)
	for i, v := range cs {
		if v != i {
			t.Fatalf("LocalSimMVBA CS[%d] = %d, want %d", i, v, i)
		}
	}

	t.Logf("LocalSimMVBA: CS = %v ✓", cs)
}

// =====================================================================
// Test: 更大参数的 ACRDS
// =====================================================================

// TestACRDS_LargerParams tests ACRDS with n=7, t=2, N=3, B=3.
func TestACRDS_LargerParams(t *testing.T) {
	n := 7
	tt := 2
	N_sec := 3
	B_bat := 3

	log.Printf("=== TestACRDS_LargerParams: n=%d, t=%d, N=%d, B=%d ===", n, tt, N_sec, B_bat)

	setupGlobalCRS(tt, n, N_sec, B_bat)

	cfg := ACRDSConfig{
		N_nodes:   n,
		T:         tt,
		N_secrets: N_sec,
		B_batch:   B_bat,
	}

	outputs, cs, err := RunACRDS_Local(cfg)
	if err != nil {
		t.Fatalf("RunACRDS_Local failed: %v", err)
	}

	// Verify CS size
	expectedCSSize := 2*tt + 1 // 5
	if len(cs) != expectedCSSize {
		t.Fatalf("CS size = %d, want %d", len(cs), expectedCSSize)
	}
	t.Logf("CS = %v ✓", cs)

	// Verify output dimensions after Fig. 4 re-indexing.
	expectedTShares := N_sec
	expectedDoubleShares := B_bat

	for i, out := range outputs {
		if len(out.TShares) != expectedTShares {
			t.Fatalf("node %d: TShares len = %d, want %d", i, len(out.TShares), expectedTShares)
		}
		if len(out.DoubleTShares) != expectedDoubleShares {
			t.Fatalf("node %d: DoubleTShares len = %d, want %d", i, len(out.DoubleTShares), expectedDoubleShares)
		}
		if len(out.Double2TShares) != expectedDoubleShares {
			t.Fatalf("node %d: Double2TShares len = %d, want %d", i, len(out.Double2TShares), expectedDoubleShares)
		}
	}

	// Verify t-share consistency
	grp := CRS_blitz_bt.G
	for k := 0; k < expectedTShares; k++ {
		shares := make([]kyber.Scalar, n)
		for i := 0; i < n; i++ {
			shares[i] = outputs[i].TShares[k]
		}
		_, err := VerifyTShareConsistency(grp, shares, n, tt)
		if err != nil {
			t.Fatalf("TShares[%d] consistency failed: %v", k, err)
		}
	}

	t.Logf("All %d t-shares verified consistent ✓", expectedTShares)

	// Verify double-share t-part consistency
	for k := 0; k < expectedDoubleShares; k++ {
		shares := make([]kyber.Scalar, n)
		for i := 0; i < n; i++ {
			shares[i] = outputs[i].DoubleTShares[k]
		}
		_, err := VerifyTShareConsistency(grp, shares, n, tt)
		if err != nil {
			t.Fatalf("DoubleTShares[%d] consistency failed: %v", k, err)
		}
	}

	t.Logf("All %d double-t-shares verified consistent ✓", expectedDoubleShares)
	t.Log("=== TestACRDS_LargerParams PASSED ===")
}

// TestACRDS_PaddingAndTrim checks Fig. 4 Lines 01 and 20-21 explicitly:
// source counts are padded by ceil(.../(t+1)), then extra derived outputs are
// discarded so the public ACRDS(N,B) interface returns exactly N and B outputs.
func TestACRDS_PaddingAndTrim(t *testing.T) {
	n := 4
	tt := 1
	N_sec := 3 // eN=ceil(3/2)=2 -> derives 4, keeps 3
	B_bat := 1 // eB=ceil(1/2)=1 -> derives 2, keeps 1

	setupGlobalCRS(tt, n, N_sec, B_bat)

	sourceN, sourceB := ACRDSSourceCounts(N_sec, B_bat, tt)
	if sourceN != 2 || sourceB != 1 {
		t.Fatalf("ACRDSSourceCounts = (%d,%d), want (2,1)", sourceN, sourceB)
	}

	cfg := ACRDSConfig{
		N_nodes:   n,
		T:         tt,
		N_secrets: N_sec,
		B_batch:   B_bat,
	}
	outputs, _, err := RunACRDS_Local(cfg)
	if err != nil {
		t.Fatalf("RunACRDS_Local failed: %v", err)
	}

	for i, out := range outputs {
		if len(out.TShares) != N_sec {
			t.Fatalf("node %d: TShares len = %d, want %d", i, len(out.TShares), N_sec)
		}
		if len(out.DoubleTShares) != B_bat {
			t.Fatalf("node %d: DoubleTShares len = %d, want %d", i, len(out.DoubleTShares), B_bat)
		}
		if len(out.Double2TShares) != B_bat {
			t.Fatalf("node %d: Double2TShares len = %d, want %d", i, len(out.Double2TShares), B_bat)
		}
	}
}

// TestACRDS_Line09UsesDegree2TZeroShare checks the exact Fig. 4 Line 09
// ingredient supplied by the local Blitz wrapper:
//
//	J es_k K_2t = J s_{eN+k} K_t + J 0_k K_2t.
//
// The second term must be a real degree-2t zero sharing, not a multiplication
// by the old compatibility slot that shares constant 1.
func TestACRDS_Line09UsesDegree2TZeroShare(t *testing.T) {
	n := 4
	tt := 1
	N_sec := 1
	B_bat := 1

	setupGlobalCRS(tt, n, N_sec, B_bat)

	dealerResult, err := RunBlitzShare_Local(0, n, nil)
	if err != nil {
		t.Fatalf("RunBlitzShare_Local failed: %v", err)
	}

	if len(dealerResult.Outputs) != n {
		t.Fatalf("dealer outputs node count = %d, want %d", len(dealerResult.Outputs), n)
	}

	zeroShares := make([]kyber.Scalar, n)
	for i := 0; i < n; i++ {
		if len(dealerResult.Outputs[i].Zero2TShares) != B {
			t.Fatalf("node %d: Zero2TShares len = %d, want %d", i, len(dealerResult.Outputs[i].Zero2TShares), B)
		}
		zeroShares[i] = dealerResult.Outputs[i].Zero2TShares[0]
	}

	recoveredZero, err := VerifyTShareConsistency(CRS_blitz_bt.G, zeroShares, n, 2*tt)
	if err != nil {
		t.Fatalf("degree-2t zero share reconstruction failed: %v", err)
	}
	if !recoveredZero.Equal(CRS_blitz_bt.G.Scalar().Zero()) {
		t.Fatalf("degree-2t zero share reconstructed non-zero secret: %v", recoveredZero)
	}
}

// =====================================================================
// Test: DeriveFromCS 独立测试
// =====================================================================

// TestACRDS_DeriveFromCS tests the derivation phase independently,
// by manually constructing Blitz outputs and verifying the result.
func TestACRDS_DeriveFromCS(t *testing.T) {
	grp := NewGroupForTest()
	tt := 1
	N_sec := 3
	B_bat := 2
	sourceN, sourceB := ACRDSSourceCounts(N_sec, B_bat, tt)
	csSize := 2*tt + 1 // 3
	cs := []int{0, 1, 2}

	// Create mock BlitzLocalOutputs for 3 dealers
	blitzOutputs := make(map[int]BlitzLocalOutput)
	for _, d := range cs {
		tShares := make([]kyber.Scalar, sourceN+sourceB)
		for k := 0; k < sourceN+sourceB; k++ {
			// Use deterministic values: dealer d, secret k → (d+1)*(k+1)
			tShares[k] = grp.Scalar().SetInt64(int64((d + 1) * (k + 1)))
		}

		twoTShares := make([]kyber.Scalar, sourceB)
		for k := 0; k < sourceB; k++ {
			twoTShares[k] = grp.Scalar().SetInt64(int64((d + 1) * (k + 1) * 10))
		}

		blitzOutputs[d] = BlitzLocalOutput{
			DealerID:   d,
			Completed:  true,
			TShares:    tShares,
			OneShare:   grp.Scalar().One(),
			TwoTShares: twoTShares,
		}
	}

	// Pre-compute Vandermonde matrix M once and pass it into DeriveFromCS.
	M := GenerateVandermondeMatrix(grp, tt+1, csSize)

	out, err := DeriveFromCS(grp, cs, blitzOutputs, tt, N_sec, B_bat, sourceN, sourceB, M)
	if err != nil {
		t.Fatalf("DeriveFromCS failed: %v", err)
	}

	// Verify final output dimensions after padding trim.
	if len(out.TShares) != N_sec {
		t.Fatalf("DeriveFromCS TShares len = %d, want %d", len(out.TShares), N_sec)
	}
	if len(out.DoubleTShares) != B_bat {
		t.Fatalf("DeriveFromCS DoubleTShares len = %d, want %d", len(out.DoubleTShares), B_bat)
	}
	if len(out.Double2TShares) != B_bat {
		t.Fatalf("DeriveFromCS Double2TShares len = %d, want %d", len(out.Double2TShares), B_bat)
	}

	// Manually verify first derived t-share (k=0, row=0)
	// M[0] = [1, 1, 1]  (Vandermonde row 0 is all 1s)
	// col_0 = [TShares[0] from dealer 0, 1, 2] = [1, 2, 3]
	// expected = 1*1 + 1*2 + 1*3 = 6
	col0 := make([]kyber.Scalar, csSize)
	for j, d := range cs {
		col0[j] = blitzOutputs[d].TShares[0]
	}
	expected := LinearCombineShares(grp, M[0], col0)
	if !out.TShares[0].Equal(expected) {
		t.Fatalf("DeriveFromCS TShares[0] = %v, want %v", out.TShares[0], expected)
	}

	// Manually verify first derived double-2t-share (k=0, row=0)
	// col_2t_0 = [twoTShares[0] from dealer 0, 1, 2] = [10, 20, 30]
	// expected = 1*10 + 1*20 + 1*30 = 60
	col2T0 := make([]kyber.Scalar, csSize)
	for j, d := range cs {
		col2T0[j] = blitzOutputs[d].TwoTShares[0]
	}
	expected2T := LinearCombineShares(grp, M[0], col2T0)
	if !out.Double2TShares[0].Equal(expected2T) {
		t.Fatalf("DeriveFromCS Double2TShares[0] = %v, want %v", out.Double2TShares[0], expected2T)
	}

	t.Log("DeriveFromCS verified ✓")
}

// =====================================================================
// Helper: setup global CRS and parameter globals for existing Blitz code
// =====================================================================

// setupGlobalCRS initializes the package-level latest-Blitz CRS and parameter
// variables that RunBlitzShare_Local depends on.
//
// This mirrors what InitBlitz() does in the distributed setting:
//   - CRS_blitz_2t / CRS_blitz_t and CRS_blitz_bt / CRS_blitz_bp;
//   - Blitz_N=eN+eB and Blitz_B=eB.
func setupGlobalCRS(t int, numNodes int, requestedN int, requestedB int) {
	CRS_blitz_2t, PairCRS_blitz = cryptolib.GeneratePairingCRS(2 * t)
	CRS_blitz_t.Group = CRS_blitz_2t.Group
	CRS_blitz_t.G = CRS_blitz_2t.G[:t+1]
	CRS_blitz_t.H = CRS_blitz_2t.H

	CRS_blitz_bt.G = CRS_blitz_t.Group
	CRS_blitz_bt.GVec = CRS_blitz_t.G
	CRS_blitz_bt.H = CRS_blitz_t.H

	CRS_blitz_bp.G = CRS_blitz_2t.Group
	CRS_blitz_bp.GVec = CRS_blitz_2t.G
	CRS_blitz_bp.H = CRS_blitz_2t.H

	sourceN, sourceB := ACRDSSourceCounts(requestedN, requestedB, t)

	Blitz_N = sourceN + sourceB
	Blitz_B = sourceB
	Blitz_L = Blitz_N + Blitz_B
	Blitz_t = t
	Blitz_p = 2 * t

	// Legacy globals are kept coherent for helper assertions that still refer
	// to B/p by name.
	B = sourceB    // eB source double slots
	p = t          // fault tolerance threshold (= t in paper notation)
	n = numNodes   // total number of nodes
	thre_p = t + 1 // polynomial degree threshold
}
