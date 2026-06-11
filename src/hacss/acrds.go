package hacss

// =============================================================================
// acrds.go — ACRDS protocol (Fig. 4: ACRDS for node Pi) 单机本地模拟版本
//
// 本文件严格按照论文 Fig. 4 的 Phase 划分实现 ACRDS 协议。
// 所有通信均在本地模拟，Blitz 调用复用最新 Blitz 的槽语义：
// Blitz_N = eN+eB 个 regular degree-t 槽，Blitz_B = eB 个 0 的 degree-2t 槽。
// MVBA 以 LocalSimMVBA 封装，接口与真实 constmvba.StartMVBA / QueryValue 对应，
// 单机测试阶段用确定性实现替代网络版本。
//
// 协议输出:
//   - N 个 degree-t random shares (ordinary)
//   - B 个 degree-t + degree-2t double-shares
//
// Fig. 4 内部先用 ceil(N/(t+1)) 和 ceil(B/(t+1)) 做 padding，
// Vandermonde 派生后再丢弃 padding 多出来的输出。
// =============================================================================

import (
	"fmt"
	"hacss/src/cryptolib"
	"log"
	"sort"
	"strings"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/group/edwards25519"
	"go.dedis.ch/kyber/v3/share"
)

// =====================================================================
// Data Structures
// =====================================================================

// ACRDSConfig holds all protocol parameters for a single ACRDS execution.
type ACRDSConfig struct {
	N_nodes   int // n: total number of nodes
	T         int // t: threshold parameter (fault tolerance)
	N_secrets int // N: final number of ordinary t-share secrets requested by ACRDS(N,B)
	B_batch   int // B: final number of double-share secrets requested by ACRDS(N,B)
}

// ACRDSNodeState holds the local state of one node during ACRDS.
type ACRDSNodeState struct {
	NodeID int
	Config ACRDSConfig

	// ---- Commitment phase output ----
	// BlitzOutputs[dealerID] = BlitzLocalOutput from dealer d
	BlitzOutputs map[int]BlitzLocalOutput
	// S_i: set of completed dealer IDs (|S_i| >= 2t+1 triggers Phase 2)
	S_i []int

	// ---- Agreement phase output ----
	// CS: agreed common set from MVBA, |CS| = 2t+1
	CS []int

	// ---- Derivation phase output ----
	DerivedOutput ACRDSLocalOutput
}

// ACRDSLocalOutput is the final per-node output of ACRDS.
// (Reuses the existing ARDSLocalOutput type structure from hacss_blitz.go)
type ACRDSLocalOutput = ARDSLocalOutput

// DealerBlitzResult holds the no-network latest-Blitz output for one dealer.
// Outputs[i] is the ACRDS-facing local Blitz output received by node P_i.
type DealerBlitzResult struct {
	DealerID int
	Outputs  []BlitzLocalOutput
}

// ACRDSSourceCounts implements Fig. 4, Line 01:
//
//	eN = ceil(N/(t+1)), eB = ceil(B/(t+1)).
//
// The paper then calls B1itz with bN=eN+eB regular slots and bB=eB
// high-threshold zero slots. The latest Blitz implementation exposes exactly
// that layout, so ACRDS reads the 0_{2t} slots directly from Blitz output.
func ACRDSSourceCounts(requestedN int, requestedB int, t int) (int, int) {
	width := t + 1
	return ceilDiv(requestedN, width), ceilDiv(requestedB, width)
}

func ceilDiv(x int, y int) int {
	if x <= 0 {
		return 0
	}
	return (x + y - 1) / y
}

// =====================================================================
// Top-Level Entry: RunACRDS_Local
// =====================================================================

// RunACRDS_Local runs the complete ACRDS protocol for all n nodes locally.
// It simulates n dealers each running Blitz.share, then MVBA agreement,
// then derivation.
//
// IMPORTANT: Before calling this function, the caller MUST initialize
// CRS_blitz_2t / CRS_blitz_t and CRS_blitz_bt / CRS_blitz_bp, matching
// InitBlitz. RunACRDS_Local itself sets the latest Blitz slot counters from
// Fig. 4 Line 01 so the local simulation uses padded source-slot counts, not
// final output counts.
//
// Returns: per-node ACRDSLocalOutput slice (length n), and the agreed CS.
func RunACRDS_Local(cfg ACRDSConfig) ([]ACRDSLocalOutput, []int, error) {
	nn := cfg.N_nodes
	t := cfg.T
	N_sec := cfg.N_secrets
	B_bat := cfg.B_batch
	if t < 0 {
		return nil, nil, fmt.Errorf("invalid threshold t=%d", t)
	}
	if nn < 2*t+1 {
		return nil, nil, fmt.Errorf("invalid parameters: n=%d is smaller than 2t+1=%d", nn, 2*t+1)
	}
	if N_sec < 0 || B_bat < 0 {
		return nil, nil, fmt.Errorf("invalid output counts: N=%d, B=%d", N_sec, B_bat)
	}
	if CRS_blitz_bt.G == nil {
		return nil, nil, fmt.Errorf("CRS_blitz_bt.G is nil; initialize CRS before RunACRDS_Local")
	}
	if len(CRS_blitz_bt.GVec) < t+1 {
		return nil, nil, fmt.Errorf("CRS_blitz_bt.GVec has length %d, want at least %d", len(CRS_blitz_bt.GVec), t+1)
	}

	// =====================================================================
	// Initialization Phase (Fig. 4, Lines 01-03)
	// =====================================================================
	//
	// Line 01:
	//   eN = ceil(N/(t+1)), eB = ceil(B/(t+1)).
	//
	// The paper writes bN = eN + eB and bB = eB for B1itz. The latest Blitz
	// code exposes this directly: bN regular slots followed by bB degree-2t
	// zero slots.
	//
	// Line 02:
	//   Each node initializes S_i = empty.
	//
	// Line 03:
	//   CS, shares and vdata are initially empty. The local simulator stores
	//   shares inside each ACRDSNodeState. vdata derivation is marked below;
	//   vdata is represented by the latest Blitz Raw output in the distributed
	//   path; the local simulator focuses on scalar shares.
	sourceN, sourceB := ACRDSSourceCounts(N_sec, B_bat, t)

	// Mirror the distributed InitBlitz shape used by ACRDS:
	//   latest Blitz regular slots = eN + eB
	//   latest Blitz high-threshold zero slots = eB
	//
	// The legacy B/p globals are kept coherent for older helper tests that
	// still inspect them, but RunBlitzShare_Local below reads Blitz_*.
	B = sourceB
	n = nn
	p = t
	thre_p = t + 1
	Blitz_N = sourceN + sourceB
	Blitz_B = sourceB
	Blitz_L = Blitz_N + Blitz_B
	Blitz_t = t
	Blitz_p = 2 * t

	log.Printf("========== ACRDS START ==========")
	log.Printf("Parameters: n=%d, t=%d, requested N=%d, requested B=%d", nn, t, N_sec, B_bat)
	log.Printf("Fig. 4 padding: eN=%d, eB=%d; latest Blitz regular=%d zero2t=%d", sourceN, sourceB, Blitz_N, Blitz_B)

	// =====================================================================
	// Commitment Phase (Fig. 4, Lines 04-10)
	// =====================================================================
	//
	// Line 04:
	//   Every dealer P_d samples eN+eB source secrets. In latest Blitz these
	//   are regular degree-t slots Freg.
	//
	// Line 05:
	//   Query B1itz_d.Share and participate in all other B1itz instances.
	//   Locally, all n dealers run RunBlitzShare_Local sequentially. This
	//   is the no-network analogue of latest Start_Blitz: it returns each
	//   receiver's local Blitz output directly.
	//
	// Lines 06-07:
	//   Upon completing B1itz_d, add d to S_i.
	//
	// Lines 08-10:
	//   For each double source k, compute
	//     J es_k^(d) K_2t = J s_{eN+k}^(d) K_t + J 0_k^(d) K_2t.
	//   Latest Blitz directly generates the J0_k^(d)K_2t high-threshold
	//   zero slots, so no extra ACRDS compatibility sharing is needed.
	// =====================================================================

	log.Printf("========== Commitment Phase (Fig. 4, Lines 04-10) ==========")

	// dealerResults[d].Outputs[i] holds node i's local latest-Blitz output
	// for dealer d.
	dealerResults := make([]DealerBlitzResult, nn)

	for d := 0; d < nn; d++ {
		log.Printf("--- Dealer %d: running latest Blitz.share (local simulation) ---", d)
		dr, err := RunBlitzShare_Local(d, nn, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("dealer %d: RunBlitzShare_Local failed: %v", d, err)
		}
		dealerResults[d] = dr
	}

	// Initialize per-node states (Line 02: S_i is empty for each node).
	nodes := make([]ACRDSNodeState, nn)
	for i := 0; i < nn; i++ {
		nodes[i] = ACRDSNodeState{
			NodeID:       i,
			Config:       cfg,
			BlitzOutputs: make(map[int]BlitzLocalOutput),
			S_i:          make([]int, 0),
		}
	}

	// Each node receives a completed local Blitz output from every dealer.
	// In the distributed protocol, this completion is reached after the latest
	// Blitz SEND/ECHO/READY path. The local simulator collapses that network
	// path while preserving ACRDS Fig. 4 Lines 06-10 state updates.
	for d := 0; d < nn; d++ {
		dr := dealerResults[d]
		if len(dr.Outputs) != nn {
			return nil, nil, fmt.Errorf("dealer %d: local Blitz outputs length = %d, want %d", d, len(dr.Outputs), nn)
		}
		for i := 0; i < nn; i++ {
			localOut := dr.Outputs[i]
			if !localOut.Completed {
				return nil, nil, fmt.Errorf("node %d: dealer %d local Blitz output is not completed", i, d)
			}
			if len(localOut.TShares) != sourceN+sourceB {
				return nil, nil, fmt.Errorf("node %d: dealer %d t-share slots = %d, want %d",
					i, d, len(localOut.TShares), sourceN+sourceB)
			}
			if len(localOut.Zero2TShares) != sourceB || len(localOut.TwoTShares) != sourceB {
				return nil, nil, fmt.Errorf("node %d: dealer %d high-threshold slots zero2t=%d two2t=%d, want %d",
					i, d, len(localOut.Zero2TShares), len(localOut.TwoTShares), sourceB)
			}

			nodes[i].BlitzOutputs[d] = localOut
			nodes[i].S_i = append(nodes[i].S_i, d)

			log.Printf("  Node %d: latest Blitz from dealer %d completed, |S_i|=%d, line09_two2t=%s",
				i, d, len(nodes[i].S_i), scalarSliceBrief(localOut.TwoTShares, 4))
		}
	}

	// =====================================================================
	// Agreement Phase (Fig. 4, Lines 11-13)
	// =====================================================================
	//
	// Line 11:
	//   When |S_i| = 2t+1, node P_i invokes MVBA.
	//
	// Line 12:
	//   The real protocol inputs the n-bit indicator vector of S_i. Our local
	//   simulator keeps S_i as a set of dealer IDs, which is equivalent here.
	//
	// Line 13:
	//   Wait for MVBA output S, store it as CS, and order the dealers in CS.
	//
	// We wrap agreement in LocalSimMVBA(), matching the real constmvba
	// lifecycle while avoiding network goroutines in this single-machine test:
	//
	//   constmvba.StartMVBA(instanceID, epoch, S_i)
	//   for !constmvba.QueryStatus(instanceID) { sleep }
	//   cs := constmvba.QueryValue(instanceID)
	//
	// For single-machine testing, LocalSimMVBA() takes ALL nodes' S_i sets
	// simultaneously and produces the same deterministic output that a real
	// MVBA would eventually agree on (the intersection of all honest S_i sets,
	// trimmed to exactly 2t+1 elements).
	// =====================================================================

	log.Printf("========== Agreement Phase (Fig. 4, Lines 11-13) ==========")

	// Verify all nodes have enough completed dealers before invoking MVBA
	for i := 0; i < nn; i++ {
		if len(nodes[i].S_i) < 2*t+1 {
			return nil, nil, fmt.Errorf("node %d: |S_i|=%d < 2t+1=%d", i, len(nodes[i].S_i), 2*t+1)
		}
		log.Printf("  Node %d: |S_i|=%d >= 2t+1=%d, ready to invoke MVBA", i, len(nodes[i].S_i), 2*t+1)
	}

	// Collect all per-node S_i sets as MVBA input
	allSets := make([][]int, nn)
	for i := 0; i < nn; i++ {
		allSets[i] = nodes[i].S_i
	}

	// Call LocalSimMVBA: the single-machine analogue of constmvba.StartMVBA / QueryValue.
	cs, err := LocalSimMVBA(allSets, nn, t)
	if err != nil {
		return nil, nil, fmt.Errorf("MVBA failed: %v", err)
	}
	log.Printf("  MVBA output CS = %v (|CS| = %d)", cs, len(cs))

	// Store the ordered common set in each node (Line 13).
	for i := 0; i < nn; i++ {
		nodes[i].CS = cs
	}

	// =====================================================================
	// Local Completion Guard (after Fig. 4, Line 13)
	// =====================================================================
	//
	// Fig. 4's MVBA predicate says that for every dealer j in the agreed set,
	// j must be in S_i. In the networked protocol, a node that learns CS before
	// receiving some selected dealer's local Blitz output would wait for Blitz
	// completeness/reconstruction. In this local honest simulation all Blitz
	// instances completed before MVBA, so this block is a direct assertion that
	// every node has the selected dealer outputs.
	// =====================================================================

	log.Printf("========== Local Completion Guard (after Fig. 4, Line 13) ==========")

	for i := 0; i < nn; i++ {
		for _, d := range cs {
			if _, ok := nodes[i].BlitzOutputs[d]; !ok {
				// In real protocol: invoke Blitz.reconstruct(ID.d) and wait.
				// For local simulation this should never happen (all honest).
				return nil, nil, fmt.Errorf("node %d: missing Blitz output for CS dealer %d (would invoke Blitz.reconstruct)", i, d)
			}
		}
		log.Printf("  Node %d: S_i ⊇ CS, all CS dealers available", i)
	}

	// =====================================================================
	// Derivation Phase (Fig. 4, Lines 14-21)
	// =====================================================================
	//
	// Lines 14-15:
	//   For each ordinary source slot k in [1,eN], multiply the vector of
	//   selected dealer t-shares by M, producing t+1 derived t-shares.
	//
	// Lines 16-18:
	//   For each double source slot k in [1,eB], apply the same M to both the
	//   degree-t side and degree-2t side, preserving the double-sharing pair.
	//
	// Line 19:
	//   The paper also derives vdata by applying the same linear combinations
	//   to coefficient encodings and commitments. The local simulator derives
	//   scalar shares only; distributed latest-Blitz Raw output is retained for
	//   future vdata wiring.
	//
	// Lines 20-21:
	//   Re-index the derived eN*(t+1) ordinary outputs to exactly N, and the
	//   eB*(t+1) double outputs to exactly B, discarding padding.
	// =====================================================================

	log.Printf("========== Derivation Phase (Fig. 4, Lines 14-21) ==========")

	// Pre-compute M once: M in F^{(t+1) x (2t+1)} over points 1,2,...,2t+1.
	M := GenerateVandermondeMatrix(CRS_blitz_bt.G, t+1, 2*t+1)
	log.Printf("  Vandermonde matrix M: %d rows × %d cols (pre-computed, passed to DeriveFromCS)", len(M), len(M[0]))

	outputs := make([]ACRDSLocalOutput, nn)

	for i := 0; i < nn; i++ {
		out, err := DeriveFromCS(CRS_blitz_bt.G, cs, nodes[i].BlitzOutputs, t, N_sec, B_bat, sourceN, sourceB, M)
		if err != nil {
			return nil, nil, fmt.Errorf("node %d: derivation failed: %v", i, err)
		}
		nodes[i].DerivedOutput = out
		outputs[i] = out

		log.Printf("  Node %d: derived %d t-shares, %d double-t-shares, %d double-2t-shares",
			i, len(out.TShares), len(out.DoubleTShares), len(out.Double2TShares))
	}

	log.Printf("========== ACRDS COMPLETE ==========")
	return outputs, cs, nil
}

// =====================================================================
// Commitment Helper: RunBlitzShare_Local
// =====================================================================

// RunBlitzShare_Local is the pure-function no-network analogue of latest
// Start_Blitz for ACRDS tests.
//
// It mirrors the latest Blitz slot semantics used by distributed ACRDS:
//
//   - Blitz_N = eN + eB regular degree-t slots Freg_k with random constants.
//   - Blitz_B = eB high-threshold degree-2t slots Fhi_k with constant 0.
//
// Fig. 4 Line 05 is simulated by returning every receiver's local output
// directly. Fig. 4 Lines 08-10 are implemented when the receiver-side output
// is assembled:
//
//	[s_k]_{2t} = [s_{eN+k}]_t + [0_k]_{2t}.
func RunBlitzShare_Local(dealerID int, numNodes int, _ [][]kyber.Scalar) (DealerBlitzResult, error) {
	G := CRS_blitz_bt.G
	if G == nil {
		G = CRS_blitz_2t.Group
	}
	if G == nil {
		return DealerBlitzResult{}, fmt.Errorf("CRS_blitz_bt.G is nil")
	}

	regularSlots := Blitz_N
	zeroSlots := Blitz_B
	sourceN := regularSlots - zeroSlots
	if regularSlots == 0 && zeroSlots == 0 {
		return DealerBlitzResult{}, fmt.Errorf("latest Blitz parameters are unset")
	}
	if sourceN < 0 {
		return DealerBlitzResult{}, fmt.Errorf("invalid latest Blitz shape: regular=%d zero2t=%d", regularSlots, zeroSlots)
	}

	thresholdT := Blitz_t
	if thresholdT == 0 {
		thresholdT = p
	}
	degree2T := Blitz_p
	if degree2T == 0 {
		degree2T = 2 * thresholdT
	}

	// Latest Blitz Share line 03:
	// sample regular degree-t polynomials with random constants.
	regularPolys := make([]*cryptolib.PriPoly, regularSlots)
	for k := 0; k < regularSlots; k++ {
		secret := GenerateRandSecret(G, cryptolib.Suite.RandomStream())
		regularPolys[k] = GenerateRandPolynomial(G, thresholdT+1, secret, cryptolib.Suite.RandomStream())
	}

	// Latest Blitz Share line 04:
	// sample high-threshold degree-2t zero polynomials.
	zeroPolys := make([]*cryptolib.PriPoly, zeroSlots)
	for k := 0; k < zeroSlots; k++ {
		zeroPolys[k] = GenerateRandPolynomial(G, degree2T+1, G.Scalar().Zero(), cryptolib.Suite.RandomStream())
	}

	outputs := make([]BlitzLocalOutput, numNodes)
	for node := 0; node < numNodes; node++ {
		tShares := make([]kyber.Scalar, regularSlots)
		for k := 0; k < regularSlots; k++ {
			tShares[k] = cloneACRDSScalar(G, regularPolys[k].Eval(node).V)
		}

		zero2T := make([]kyber.Scalar, zeroSlots)
		twoT := make([]kyber.Scalar, zeroSlots)
		for k := 0; k < zeroSlots; k++ {
			zero2T[k] = cloneACRDSScalar(G, zeroPolys[k].Eval(node).V)

			// Fig. 4 Line 09:
			// [s_k]_{2t} = [s_{eN+k}]_t + [0_k]_{2t}.
			twoT[k] = G.Scalar().Add(tShares[sourceN+k], zero2T[k])
		}

		outputs[node] = BlitzLocalOutput{
			DealerID:     dealerID,
			Completed:    true,
			TShares:      tShares,
			Zero2TShares: zero2T,
			TwoTShares:   twoT,
		}
	}

	return DealerBlitzResult{
		DealerID: dealerID,
		Outputs:  outputs,
	}, nil
}

// GenerateVandermondeMatrix precomputes the public matrix M used in
// Fig. 4 Lines 14-18.
//
// M[r][c] = (c+1)^r for r in [0, rows) and c in [0, cols). ACRDS calls it as
// rows=t+1 and cols=2t+1 so each row linearly combines the CS-ordered dealer
// source shares into one derived output share.
func GenerateVandermondeMatrix(G kyber.Group, rows int, cols int) [][]kyber.Scalar {
	M := make([][]kyber.Scalar, rows)
	for r := 0; r < rows; r++ {
		M[r] = make([]kyber.Scalar, cols)
		for c := 0; c < cols; c++ {
			base := G.Scalar().SetInt64(int64(c + 1))
			value := G.Scalar().One()
			for power := 0; power < r; power++ {
				value = G.Scalar().Mul(value, base)
			}
			M[r][c] = value
		}
	}
	return M
}

// LinearCombineShares computes sum_i coeffs[i] * shares[i]. It is the scalar
// inner product used by Fig. 4 Lines 14-18 for both degree-t and degree-2t
// columns.
func LinearCombineShares(G kyber.Group, coeffs []kyber.Scalar, shares []kyber.Scalar) kyber.Scalar {
	acc := G.Scalar().Zero()
	limit := len(coeffs)
	if len(shares) < limit {
		limit = len(shares)
	}
	for i := 0; i < limit; i++ {
		term := G.Scalar().Mul(coeffs[i], shares[i])
		acc = G.Scalar().Add(acc, term)
	}
	return acc
}

// =====================================================================
// Agreement Helper: LocalSimMVBA
// =====================================================================

// LocalSimMVBA is the single-machine analogue of the distributed MVBA protocol.
//
// In the real distributed setting, each node P_i would call:
//
//	constmvba.StartMVBA(instanceID, epoch, S_i)     // broadcast S_i
//	for !constmvba.QueryStatus(instanceID) { sleep } // wait for agreement
//	cs := constmvba.QueryValue(instanceID)           // read agreed output
//
// The real constmvba (IACS-main/src/mvba/constmvba) internally uses WRBC + RABA
// over the network, which requires live network connections. For single-machine
// testing we replace it with a deterministic simulation:
//
//  1. Collect all nodes' S_i inputs (the "broadcast" step of WRBC).
//  2. Compute the set of dealers that appear in ALL nodes' S_i (intersection),
//     which is what an honest MVBA is guaranteed to output a subset of.
//  3. Return the first 2t+1 dealers (sorted for determinism).
//
// This is semantically equivalent to the real MVBA output in the all-honest case.
func LocalSimMVBA(allSets [][]int, numNodes int, t int) ([]int, error) {
	// Step 1: Count how many nodes have each dealer in their S_i.
	countMap := make(map[int]int)
	for _, si := range allSets {
		for _, d := range si {
			countMap[d]++
		}
	}

	// Step 2: Collect dealers that appear in ALL nodes' S_i (full intersection).
	// In the honest simulation, every dealer d is in all n nodes' S_i.
	var candidates []int
	for d, cnt := range countMap {
		if cnt == numNodes {
			candidates = append(candidates, d)
		}
	}

	// Sort for determinism (MVBA outputs are unordered in general, but we fix
	// the order here for reproducibility in tests).
	sort.Ints(candidates)

	csSize := 2*t + 1
	if len(candidates) < csSize {
		// Fallback: if full-intersection is too small (can happen with faults),
		// use the union and take the first 2t+1. Should not occur in honest sim.
		log.Printf("  LocalSimMVBA: intersection smaller than 2t+1=%d, falling back to union", csSize)
		unionSet := make(map[int]bool)
		for _, si := range allSets {
			for _, d := range si {
				unionSet[d] = true
			}
		}
		candidates = candidates[:0]
		for d := range unionSet {
			candidates = append(candidates, d)
		}
		sort.Ints(candidates)
	}

	if len(candidates) < csSize {
		return nil, fmt.Errorf("LocalSimMVBA: not enough candidates (%d) for CS of size %d", len(candidates), csSize)
	}

	// Step 3: Return first 2t+1 as the agreed CS.
	cs := make([]int, csSize)
	copy(cs, candidates[:csSize])
	return cs, nil
}

// =====================================================================
// Derivation Helper: DeriveFromCS
// =====================================================================

// DeriveFromCS derives the final ACRDS output for one node.
// It takes the Blitz local outputs for all dealers in CS, applies the
// pre-computed Vandermonde matrix M, and then trims the padded outputs.
//
// This corresponds to Fig. 4, Lines 14-21.
//
// Parameters:
//
//	G            — the elliptic curve group (for scalar arithmetic)
//	cs           — the agreed common set of dealer IDs, |cs| = 2t+1
//	blitzOutputs — this node's BlitzLocalOutput for each dealer in CS
//	requestedN, requestedB — final output counts of ACRDS(N,B)
//	sourceN, sourceB — padded source counts eN,eB from Fig. 4 Line 01
//	M            — pre-computed Vandermonde matrix ∈ F^{(t+1)×(2t+1)}
//	               computed once in RunACRDS_Local and passed here.
func DeriveFromCS(
	G kyber.Group,
	cs []int,
	blitzOutputs map[int]BlitzLocalOutput,
	t int,
	requestedN int,
	requestedB int,
	sourceN int,
	sourceB int,
	M [][]kyber.Scalar,
) (ACRDSLocalOutput, error) {

	csSize := 2*t + 1
	if len(cs) != csSize {
		return ACRDSLocalOutput{}, fmt.Errorf("invalid CS size: got %d, want %d", len(cs), csSize)
	}
	if len(M) != t+1 || len(M[0]) != csSize {
		return ACRDSLocalOutput{}, fmt.Errorf("invalid M dimensions: got %dx%d, want %dx%d",
			len(M), len(M[0]), t+1, csSize)
	}
	if requestedN > (t+1)*sourceN {
		return ACRDSLocalOutput{}, fmt.Errorf("requested N=%d exceeds padded ordinary capacity %d", requestedN, (t+1)*sourceN)
	}
	if requestedB > (t+1)*sourceB {
		return ACRDSLocalOutput{}, fmt.Errorf("requested B=%d exceeds padded double capacity %d", requestedB, (t+1)*sourceB)
	}

	// Collect Blitz outputs in CS order
	outs := make([]BlitzLocalOutput, csSize)
	for j, dealerID := range cs {
		out, ok := blitzOutputs[dealerID]
		if !ok || !out.Completed {
			return ACRDSLocalOutput{}, fmt.Errorf("missing Blitz output for dealer %d", dealerID)
		}
		if len(out.TShares) < sourceN+sourceB {
			return ACRDSLocalOutput{}, fmt.Errorf("dealer %d has %d t-shares, want at least %d",
				dealerID, len(out.TShares), sourceN+sourceB)
		}
		if len(out.TwoTShares) < sourceB {
			return ACRDSLocalOutput{}, fmt.Errorf("dealer %d has %d 2t-shares, want at least %d",
				dealerID, len(out.TwoTShares), sourceB)
		}
		outs[j] = out
	}

	// ---------------------------------------------------------------
	// Lines 14-15: Derive ordinary degree-t shares.
	//
	//   For each source slot k in [0, eN-1]:
	//     col_k = [outs[0].TShares[k], ..., outs[2t].TShares[k]]
	//             (one column from the (2t+1) dealers in CS)
	//     For each row r ∈ [0, t]:
	//       derivedTShares[k*(t+1)+r] = M[r] * col_k
	//
	//   This yields eN*(t+1) shares; Line 20 keeps the first requestedN.
	// ---------------------------------------------------------------
	derivedTShares := make([]kyber.Scalar, 0, (t+1)*sourceN)

	for k := 0; k < sourceN; k++ {
		// Build column k from the 2t+1 dealers' degree-t shares
		col := make([]kyber.Scalar, csSize)
		for j := 0; j < csSize; j++ {
			col[j] = outs[j].TShares[k]
		}
		// Multiply by each row of M (Lines 14-15: matrix-vector product).
		for r := 0; r <= t; r++ {
			newShare := LinearCombineShares(G, M[r], col)
			derivedTShares = append(derivedTShares, newShare)
		}
	}

	// ---------------------------------------------------------------
	// Lines 16-18: Derive double-shares.
	//
	//   For each source slot k in [0, eB-1]:
	//     col_t_k  = [outs[j].TShares[eN+k]  for j in CS] — degree-t side
	//     col_2t_k = [outs[j].TwoTShares[k]  for j in CS] — degree-2t side
	//
	//     For each row r ∈ [0, t]:
	//       derivedDoubleTShares[k*(t+1)+r]  = M[r] · col_t_k
	//       derivedDouble2TShares[k*(t+1)+r] = M[r] · col_2t_k
	//
	//   This yields eB*(t+1) pairs; Line 20 keeps the first requestedB.
	// ---------------------------------------------------------------
	derivedDoubleTShares := make([]kyber.Scalar, 0, (t+1)*sourceB)
	derivedDouble2TShares := make([]kyber.Scalar, 0, (t+1)*sourceB)

	for k := 0; k < sourceB; k++ {
		colT := make([]kyber.Scalar, csSize)
		col2T := make([]kyber.Scalar, csSize)
		for j := 0; j < csSize; j++ {
			colT[j] = outs[j].TShares[sourceN+k] // degree-t side of k-th double source
			col2T[j] = outs[j].TwoTShares[k]     // degree-2t side of k-th double source
		}
		// Multiply by each row of M (Lines 16-18).
		for r := 0; r <= t; r++ {
			newT := LinearCombineShares(G, M[r], colT)
			new2T := LinearCombineShares(G, M[r], col2T)
			derivedDoubleTShares = append(derivedDoubleTShares, newT)
			derivedDouble2TShares = append(derivedDouble2TShares, new2T)
		}
	}

	// Lines 20-21: Re-index and discard padded outputs.
	return ACRDSLocalOutput{
		TShares:        append([]kyber.Scalar(nil), derivedTShares[:requestedN]...),
		DoubleTShares:  append([]kyber.Scalar(nil), derivedDoubleTShares[:requestedB]...),
		Double2TShares: append([]kyber.Scalar(nil), derivedDouble2TShares[:requestedB]...),
	}, nil
}

// =====================================================================
// Verification Helpers (used in tests)
// =====================================================================

// VerifyTShareConsistency checks that for any derived t-share index idx,
// t+1 nodes' shares can reconstruct the same secret.
// shares[i] = node i's share for that particular derived secret.
func VerifyTShareConsistency(G kyber.Group, shares []kyber.Scalar, n, t int) (kyber.Scalar, error) {
	thre := t + 1
	if len(shares) < thre {
		return nil, fmt.Errorf("need at least %d shares, got %d", thre, len(shares))
	}

	// Build PriShares using node indices 0..n-1
	priShares := make([]*share.PriShare, len(shares))
	for i, s := range shares {
		priShares[i] = &share.PriShare{I: i, V: s}
	}

	// Use first t+1 shares to recover
	nArray := make([]int, thre)
	for i := 0; i < thre; i++ {
		nArray[i] = priShares[i].I + 1 // 1-indexed
	}
	product, err := OpProduct_new(G, thre, nArray)
	if err != nil {
		return nil, fmt.Errorf("OpProduct_new failed: %v", err)
	}

	secret, err := RecoverSecretop(G, priShares[:thre], thre, n, product)
	if err != nil {
		return nil, fmt.Errorf("RecoverSecretop failed: %v", err)
	}

	// Verify with a different subset (if enough shares)
	if len(shares) >= thre+1 {
		altShares := make([]*share.PriShare, thre)
		// Use shares [1, 2, ..., t+1] instead of [0, 1, ..., t]
		for j := 0; j < thre; j++ {
			altShares[j] = priShares[j+1]
		}
		altNArray := make([]int, thre)
		for j := 0; j < thre; j++ {
			altNArray[j] = altShares[j].I + 1
		}
		altProduct, err := OpProduct_new(G, thre, altNArray)
		if err != nil {
			return nil, fmt.Errorf("alt OpProduct_new failed: %v", err)
		}
		altSecret, err := RecoverSecretop(G, altShares, thre, n, altProduct)
		if err != nil {
			return nil, fmt.Errorf("alt RecoverSecretop failed: %v", err)
		}
		if !secret.Equal(altSecret) {
			return nil, fmt.Errorf("inconsistent reconstruction: different subsets yield different secrets")
		}
	}

	return secret, nil
}

func cloneACRDSScalar(G kyber.Group, value kyber.Scalar) kyber.Scalar {
	if value == nil {
		return nil
	}
	return G.Scalar().Set(value)
}

func scalarSliceBrief(values []kyber.Scalar, limit int) string {
	if len(values) == 0 {
		return "[]"
	}
	if limit <= 0 || limit > len(values) {
		limit = len(values)
	}
	parts := make([]string, 0, limit+1)
	for i := 0; i < limit; i++ {
		raw, err := cryptolib.SerializeScalar(values[i])
		if err != nil {
			parts = append(parts, "serialize-error")
			continue
		}
		if len(raw) > 8 {
			raw = raw[:8]
		}
		parts = append(parts, fmt.Sprintf("%d:%x", i, raw))
	}
	if len(values) > limit {
		parts = append(parts, fmt.Sprintf("... total=%d", len(values)))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// NewGroupForTest creates a fresh edwards25519 group instance for test usage.
func NewGroupForTest() kyber.Group {
	return edwards25519.NewBlakeSHA256Ed25519()
}
