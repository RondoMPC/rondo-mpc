package hacss

import (
	"fmt"
	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/share"
	"hacss/src/cryptolib"
	"log"
)

// Define the Data Structure of Send Info for new Blitz
type Blitz_SetSend struct {
	C         []byte // Merkle root
	branches  [][][]byte
	idxresult [][]int64

	F_hat []kyber.Point
	S_hat []kyber.Point
	EncF  []EncodedPoly

	Y_S_j   []kyber.Scalar
	Phi_S_j PhiElement

	Y_T_j       []kyber.Scalar
	Phi_T_j     PhiElement
	EchoForward []Blitz_EchoForward
}

type Blitz_EchoForward struct {
	S_hat_new []kyber.Point
	Y_new     []kyber.Scalar
	Phi_new   PhiElement
}

// Define the Data Structure of Echo Info for new Blitz
type Blitz_SetEcho struct {
	C         []byte // Merkle root
	branches  [][][]byte
	idxresult [][]int64

	F_hat []kyber.Point

	// S_hat_new contains {S_hat[k,j]}_{k∈[L]} for one target party P_j.
	S_hat_new []kyber.Point

	EncF []EncodedPoly

	// y_new contains {S_{k,j}(i)}_{k∈[L]}.
	Y_new   []kyber.Scalar
	Phi_new PhiElement
}

// Define the Data Structure of Ready Info for new Blitz
type Blitz_SetReady struct {
	C []byte // Merkle root
}

type EncodedPoly struct {
	CoeffEnc []kyber.Point // g^{f_0}, g^{f_1}, ..., g^{f_{2t}}
}

// Define the local output of new Blitz
type Blitz_LocalOutput struct {
	C []byte

	// ScalarShares[k] = share of F_k for this node
	ScalarShares []*share.PriShare

	F_hat []kyber.Point
	EncF  []EncodedPoly

	// Local validation data parsed as dealer_to_i in Reconstruction line 03.
	Set Blitz_SetSend
}

// Define the Data Structure of Reconstruct Share Info for new Blitz
type Blitz_ReconstructShare struct {
	// TargetSlots is the reconstruction target slot set I.
	// If empty, the handler falls back to reconstructing all slots for backward compatibility.
	TargetSlots []int
	C           []byte // Merkle root
	branches    [][][]byte
	idxresult   [][]int64

	F_hat []kyber.Point
	S_hat []kyber.Point
	EncF  []EncodedPoly

	// witShares_j in the paper
	Y_S_j   []kyber.Scalar
	Phi_S_j PhiElement

	// witInts_j in the paper
	Y_T_j   []kyber.Scalar
	Phi_T_j PhiElement
}

// Define the Reconstruction Output for local test
type Blitz_ReconstructOutput struct {
	C []byte

	// TargetSlots[pos] is the slot index idx.
	TargetSlots []int

	// Values[pos] is reconstructed z_idx.
	Values []kyber.Scalar
}

// Blitz_Attempt 用于本地功能测试新版的Blitz的相关功能，继承于BatchHaven，增加Enc(F)及CoffCheck及SlotCheck功能
func Blitz_Attempt() {
	// test algorithm 1 and algorithm 2
	B := 3 //define the number of double shares
	N := 3 //define the number of single shares
	L := N + B
	n := 4     //define the node number
	t := 1     //define parameter t
	p := 2 * t //define parameter p
	//	thre_p := p + 1 //define it

	// ============================================================
	// Generate CRS for 2t and t
	// ============================================================

	var CRS_for_2t cryptolib.Common_Reference_String
	var PairCRS cryptolib.PairingCoeffCRS

	CRS_for_2t, PairCRS = cryptolib.GeneratePairingCRS(p)

	// Local group for the new Blitz.
	// IMPORTANT: use this group everywhere in Blitz_Attempt.
	// Do not mix with the old global g.
	blitzGroup := CRS_for_2t.Group

	var CRS_for_t cryptolib.Common_Reference_String
	CRS_for_t.Group = CRS_for_2t.Group
	CRS_for_t.G = CRS_for_2t.G[:t+1]
	CRS_for_t.H = CRS_for_2t.H

	// Define CRS objects used by BatchEval / BatchVerifyEval.
	var CRS_bt CRS
	CRS_bt.G = CRS_for_t.Group
	CRS_bt.GVec = CRS_for_t.G
	CRS_bt.H = CRS_for_t.H

	var CRS_bp CRS
	CRS_bp.G = CRS_for_2t.Group
	CRS_bp.GVec = CRS_for_2t.G
	CRS_bp.H = CRS_for_2t.H

	// used for Enc(F)
	encBase := PairCRS.EncBase

	// ============================================================
	// Share Phase: line 03-14
	// Generate regular and high-threshold slot polynomials
	// ============================================================

	log.Println("**************************************")
	log.Println("**************Share Phase*************")
	log.Println("**************************************")

	slotSecrets := make([]kyber.Scalar, L)
	F_all := make([]*cryptolib.PriPoly, L)

	reg_Secrets := make([]kyber.Scalar, N)
	F_reg := make([]*cryptolib.PriPoly, N)
	hi_Secrets := make([]kyber.Scalar, B)
	F_hi := make([]*cryptolib.PriPoly, B)

	// line 03:
	// For k ∈ [N], sample a degree-t polynomial Freg_k(X)
	// such that Freg_k(0)=s_k.
	// Padding to length 2t+1 will be handled when extracting coefficients.
	for k := 0; k < N; k++ {
		sk := GenerateRandSecret(blitzGroup, PairCRS.Suite.RandomStream())
		reg_Secrets[k] = sk
		F_reg[k] = GenerateRandPolynomial(blitzGroup, t+1, sk, PairCRS.Suite.RandomStream())
		F_reg[k].Coeffs = PadCoeffs(blitzGroup, F_reg[k].Coeffs, p+1)
		log.Printf("[Blitz] regular slot %d: deg<=t, secret=%v, poly=%v", k, sk, F_reg[k])
	}

	// line 04:
	// For k ∈ [B], sample a degree-2t polynomial Fhi_k(X)
	// such that Fhi_k(0)=0.
	for k := 0; k < B; k++ {
		idx := k
		zero := blitzGroup.Scalar().Zero()
		hi_Secrets[idx] = zero
		F_hi[idx] = GenerateRandPolynomial(blitzGroup, p+1, zero, PairCRS.Suite.RandomStream())
		// padding 不需要，p+1 = 2t+1
		log.Printf("[Blitz] high-threshold slot %d: deg<=2t, secret=0, poly=%v", idx, F_hi[idx])
	}

	// line 05: a) merge regular and high-threshold slots into F_all for later BatchCommit
	for k := 0; k < N; k++ {
		F_all[k] = F_reg[k]
		slotSecrets[k] = reg_Secrets[k]
	}
	for k := 0; k < B; k++ {
		F_all[N+k] = F_hi[k]
		slotSecrets[N+k] = hi_Secrets[k]
	}

	// line 05: b) Compute F_hat <- BatchCommit(crs, F, 2t)
	F_hat := cryptolib.BatchCommit(CRS_for_2t, F_all, p)

	if len(F_hat) != L {
		log.Printf("[Blitz] Fatal: len(F_hat)=%d, expected L=%d", len(F_hat), L)
		return
	}

	log.Printf("[Blitz] BatchCommit F_hat size = %d", len(F_hat))
	log.Printf("[Blitz] F_hat = %v", F_hat)

	// line 06: Compute Enc(F) for all slot polynomials.
	// Enc(F_k) = (g^{f_0}, g^{f_1}, ..., g^{f_{2t}})
	EncF := make([]EncodedPoly, L)

	for k := 0; k < L; k++ {
		EncF[k] = EncodePolynomialCoeffs(
			CRS_for_2t.Group,
			encBase,
			F_all[k],
			p+1, // coefficient length = 2t+1
		)

		if len(EncF[k].CoeffEnc) != p+1 {
			log.Printf("[Blitz] Fatal: len(EncF[%d])=%d, expected=%d", k, len(EncF[k].CoeffEnc), p+1)
			return
		}

		log.Printf("[Blitz] Enc(F)[%d] size=%d", k, len(EncF[k].CoeffEnc))
	}

	// line 07:
	// For k ∈ [L], j ∈ [n], sample a degree-t polynomial S_{k,j}(X)
	// such that S_{k,j}(j)=F_k(j), and set T_{k,j}=F_k-S_{k,j}.

	// First compute F_k(1), ..., F_k(n)
	F_Poly_Shares := make([][]*share.PriShare, L)
	for k := 0; k < L; k++ {
		F_Poly_Shares[k] = cryptolib.GenRPloyShares(F_all[k], n)
	}

	// Generate S_{k,j}
	S_kj := make([][]*cryptolib.PriPoly, L)
	for k := 0; k < L; k++ {
		SSharePoly := cryptolib.GenSSharePoly(
			t,
			n,
			blitzGroup,
			PairCRS.Suite.RandomStream(),
			F_Poly_Shares[k],
		)
		S_kj[k] = SSharePoly
	}

	// Compute T_{k,j}=F_k-S_{k,j}
	T_kj := make([][]*cryptolib.PriPoly, L)
	for k := 0; k < L; k++ {
		T_kj[k] = make([]*cryptolib.PriPoly, n)
		for j := 0; j < n; j++ {
			var err error
			T_kj[k][j], err = F_all[k].Neg(S_kj[k][j])
			if err != nil {
				log.Printf("[Blitz] Fatal: failed to compute T[%d][%d]: %v", k, j, err)
				return
			}
		}
	}

	log.Printf("[Blitz] Generated S_kj and T_kj for L=%d slots and n=%d parties", L, n)

	// line 08:
	// Compute S_hat <- BatchCommit(crs, {S_{k,j}}_{k∈[L],j∈[n]}, t).
	// For each j ∈ [n], compute T_hat_j <- BatchCommit(crs, {T_{k,j}}_{k∈[L]}, 2t).

	// 1) Re-index S_{k,j} to S_{j,k}, so each party j owns a batch {S_{k,j}}_{k∈[L]}.
	S_jk := cryptolib.Poly_Struct_Switch(S_kj, L, n)
	log.Printf("[Blitz] Struct Change for S_kj -> S_jk: %v", S_jk)

	// 2) For each j, commit to {S_{k,j}}_{k∈[L]} with degree t.
	S_hat_double := make([][]kyber.Point, n)
	for j := 0; j < n; j++ {
		S_hat_double[j] = cryptolib.BatchCommit(CRS_for_t, S_jk[j], t)
	}
	log.Printf("[Blitz] Vector S_hat_double = %v", S_hat_double)

	// 3) Flatten S_hat_double into S_hat.
	//    S_hat layout:
	//    S_hat[j*L + k] = commitment to S_{k,j}
	S_hat := array_to_s_hat(S_hat_double)
	log.Printf("[Blitz] Flattened S_hat length = %d", len(S_hat))

	if len(S_hat) != n*L {
		log.Printf("[Blitz] Fatal: len(S_hat)=%d, expected=%d", len(S_hat), n*L)
		return
	}

	// 4) Re-index T_{k,j} to T_{j,k}.
	T_jk := cryptolib.Poly_Struct_Switch(T_kj, L, n)
	log.Printf("[Blitz] Struct Change for T_kj -> T_jk: %v", T_jk)

	// 5) For each j, compute T_hat_j = BatchCommit(crs, {T_{k,j}}_{k∈[L]}, 2t).
	T_hat_double := make([][]kyber.Point, n)
	for j := 0; j < n; j++ {
		T_hat_double[j] = cryptolib.BatchCommit(CRS_for_2t, T_jk[j], p)
	}
	log.Printf("[Blitz] Vector T_hat_double = %v", T_hat_double)

	// 6) Flatten T_hat_double only for later BatchEval convenience.
	//    T_hat 不进入 C，C 只绑定 F_hat 和 S_hat。
	T_hat := array_to_s_hat(T_hat_double)
	log.Printf("[Blitz] Flattened T_hat length = %d", len(T_hat))

	if len(T_hat) != n*L {
		log.Printf("[Blitz] Fatal: len(T_hat)=%d, expected=%d", len(T_hat), n*L)
		return
	}

	// ============================================================
	// line 09:
	// Set C <- vCom(F_hat, S_hat).
	// We instantiate vCom by a Merkle tree as in BatchHAVEN.
	// Leaf layout:
	//   leafs[0 : L]       = F_hat[0 : L]
	//   leafs[L : L+n*L]   = S_hat[0 : n*L]
	// T_hat is NOT included in C.
	// ============================================================

	leafs := make([][]byte, L+n*L)

	for i := 0; i < L; i++ {
		leafs[i] = cryptolib.GenHash(HashMerkle(F_hat[i]))
	}

	for i := L; i < L+n*L; i++ {
		leafs[i] = cryptolib.GenHash(HashMerkle(S_hat[i-L]))
	}

	C_hash, Branches, idxResult, ok := GenerateVectorCommitment(leafs)
	if !ok {
		log.Printf("[Blitz] Fatal: failed to generate vector commitment root C")
		return
	}

	log.Printf("[Blitz] Vector commitment root C = %v", C_hash)
	log.Printf("[Blitz] Merkle leaf count = %d", len(leafs))

	// ============================================================
	// line 10-12:
	// Compute (Y_S, Phi_S) <- BatchEval(crs, {S_{k,j}}_{k∈[L],j∈[n]}, S_hat, (1,...,n), t).
	// Compute (Y_T, Phi_T) <- BatchEval(crs, {T_{k,j}}_{k∈[L],j∈[n]}, T_hat, (1,...,n), 2t).
	// ============================================================

	// Evaluation matrix for degree-t polynomials.
	// Shape: (t+1) x n.
	Y_value_S := make([][]kyber.Scalar, t+1)
	Y_value_S = GenerateEvaluationPoints(blitzGroup, t+1, n)

	// Evaluation matrix for degree-2t polynomials.
	// Shape: (2t+1) x n.
	Y_value_T := make([][]kyber.Scalar, p+1)
	Y_value_T = GenerateEvaluationPoints(blitzGroup, p+1, n)

	// ------------------------------------------------------------
	// S route BatchEval
	// ------------------------------------------------------------

	// Extract coefficient matrix of S_jk.
	// S_jk[j][k] = S_{k,j}, degree <= t.
	s_jk_value := cryptolib.Get_Poly_value(S_jk, t)

	var Y_S [][]kyber.Scalar
	var Phi_S []PhiElement

	Y_S, Phi_S = BatchEval(CRS_bt, s_jk_value, Y_value_S, S_hat, t)

	// Switch layout so that Y_S[j] is the vector intended for party P_j.
	Y_S = Switch_Row(Y_S)

	if len(Y_S) != n {
		log.Printf("[Blitz] Fatal: len(Y_S)=%d, expected n=%d", len(Y_S), n)
		return
	}

	if len(Phi_S) != n {
		log.Printf("[Blitz] Fatal: len(Phi_S)=%d, expected n=%d", len(Phi_S), n)
		return
	}

	log.Printf("[Blitz] S route BatchEval done: len(Y_S)=%d, len(Phi_S)=%d", len(Y_S), len(Phi_S))

	// ------------------------------------------------------------
	// T route BatchEval
	// ------------------------------------------------------------

	Y_T := make([][]kyber.Scalar, n)
	Phi_T := make([]PhiElement, n)

	for i := 0; i < n; i++ {
		// Compute T_hat_i[k] = F_hat[k] - S_hat[k,i]
		T_hat_i := ComputeTHatForParty(blitzGroup, F_hat, S_hat, i, L)

		// T_jk[i] = {T_{k,i}}_{k∈[L]}
		t_i_value := cryptolib.Get_Breeze_Poly_value(T_jk[i], p)

		Y_T_all, Phi_T_all := BatchEval(CRS_bp, t_i_value, Y_value_T, T_hat_i, p)
		Y_T_all = Switch_Row(Y_T_all)

		// Dealer sends to P_i only the evaluation/proof at point i.
		Y_T[i] = Y_T_all[i]
		Phi_T[i] = Phi_T_all[i]

		if len(Y_T[i]) != L {
			log.Printf("[Blitz] Fatal: len(Y_T[%d])=%d, expected L=%d", i, len(Y_T[i]), L)
			return
		}
	}

	log.Printf("[Blitz] T route BatchEval done: len(Y_T)=%d, len(Phi_T)=%d", len(Y_T), len(Phi_T))

	// line 12-13 or dealer send phase:
	// For each party P_j, send set_j containing: (C, F_hat, S_hat, EncF, Y_S_j, Phi_S_j, Y_T_j, Phi_T_j)

	var AllSet []Blitz_SetSend

	for j := 0; j < n; j++ {
		set_j := Blitz_SetSend{
			C:         C_hash,
			branches:  Branches,
			idxresult: idxResult,

			F_hat: F_hat,
			S_hat: S_hat,
			EncF:  EncF,

			Y_S_j:   Y_S[j],
			Phi_S_j: Phi_S[j],

			Y_T_j:   Y_T[j],
			Phi_T_j: Phi_T[j],
		}

		AllSet = append(AllSet, set_j)
	}

	log.Printf("[Blitz] Dealer generated %d SetSend messages", len(AllSet))

	//**************************************
	//*********This is for Echo stage*******
	//**************************************
	log.Println("**************************************")
	log.Println("**************Start Echo.*************")
	log.Println("**************************************")
	// Initializing for line 18 verification.
	// y_tmp_S[i] corresponds to the evaluation point of party P_i.
	// Since GenerateEvaluationPoints uses 1,...,n internally,
	// index i here means evaluation point i+1.
	// Evaluation matrix for degree-t polynomials.
	// Shape: (t+1) x n.
	Y_value_S_echo := make([][]kyber.Scalar, t+1)
	Y_value_S_echo = GenerateEvaluationPoints(blitzGroup, t+1, n)

	// Evaluation matrix for degree-2t polynomials.
	// Shape: (2t+1) x n.
	Y_value_T_echo := make([][]kyber.Scalar, p+1)
	Y_value_T_echo = GenerateEvaluationPoints(blitzGroup, p+1, n)

	y_tmp_S := Switch_Row(Y_value_S_echo)
	y_tmp_T := Switch_Row(Y_value_T_echo)

	valid := make([]bool, n)
	AllInfo := make([][]Blitz_SetEcho, n)
	for j := 0; j < n; j++ {
		AllInfo[j] = make([]Blitz_SetEcho, 0)
	}

	for i, set_i := range AllSet {
		log.Printf("[Blitz][Echo] Node %d receives send/set_i from dealer", i)

		// line 16: Verify that C = vCom(F_hat, S_hat).
		// Check all Merkle inclusion proofs for F_hat || S_hat.

		// Verify F_hat leaves
		for k := 0; k < L; k++ {
			leaf := cryptolib.GenHash(HashMerkle(set_i.F_hat[k]))
			if !VerifyMerkleRoot(leaf, set_i.branches[k], set_i.idxresult[k], set_i.C) {
				log.Printf("[Blitz][Echo] Node %d failed line 16: F_hat leaf %d not in C", i, k)
				return
			}
		}

		// Verify S_hat leaves
		for k := 0; k < n*L; k++ {
			leafIndex := L + k
			leaf := cryptolib.GenHash(HashMerkle(set_i.S_hat[k]))
			if !VerifyMerkleRoot(leaf, set_i.branches[leafIndex], set_i.idxresult[leafIndex], set_i.C) {
				log.Printf("[Blitz][Echo] Node %d failed line 16: S_hat leaf %d not in C", i, k)
				return
			}
		}

		log.Printf("[Blitz][Echo] Node %d passed line 16: C = vCom(F_hat, S_hat)", i)

		// line 17: Verify that CoeffCheck(F_hat, Enc(F)) = true.
		if !PairingCoeffCheck(PairCRS, set_i.F_hat, set_i.EncF, p) {
			log.Printf("[Blitz][Echo] Node %d failed line 17: CoeffCheck failed", i)
			return
		}

		log.Printf("[Blitz][Echo] Node %d passed line 17: CoeffCheck", i)

		// line 18: Verify S route evaluation proof.
		if !BatchVerifyEval(CRS_bt, set_i.S_hat, set_i.Y_S_j, y_tmp_S[i], set_i.Phi_S_j, t) {
			log.Printf("[Blitz][Echo] Node %d failed line 18: BatchVerifyEval for S route failed", i)
			return
		}

		log.Printf("[Blitz][Echo] Node %d passed line 18: BatchVerifyEval for S route", i)

		// line 19:
		// For k ∈ [L], compute T_hat_i[k] <- F_hat[k] * S_hat[k,i]^{-1}.
		// In additive notation: T_hat_i[k] = F_hat[k] - S_hat[k,i].
		// Verify BatchVerifyEval(crs, T_hat_i, yT_i, (i), 2t; phiT_i) = true
		// and yT_i = 0.

		T_hat_i := ComputeTHatForParty(blitzGroup, set_i.F_hat, set_i.S_hat, i, L)

		if len(set_i.Y_T_j) != L {
			log.Printf("[Blitz][Echo] Node %d failed line 19: len(Y_T_j)=%d, expected L=%d",
				i, len(set_i.Y_T_j), L)
			return
		}

		if !BatchVerifyEval(CRS_bp, T_hat_i, set_i.Y_T_j, y_tmp_T[i], set_i.Phi_T_j, p) {
			log.Printf("[Blitz][Echo] Node %d failed line 19: BatchVerifyEval for T route failed", i)
			return
		}

		if !ScalarVectorIsZero(blitzGroup, set_i.Y_T_j) {
			log.Printf("[Blitz][Echo] Node %d failed line 19: Y_T_j is not zero", i)
			return
		}

		log.Printf("[Blitz][Echo] Node %d passed line 19: T route BatchVerifyEval and Y_T_j=0", i)

		// line 20:
		// Verify that SlotCheck(Enc(F)) = true.
		if !SlotCheck(blitzGroup, set_i.EncF, N, B, t, p) {
			log.Printf("[Blitz][Echo] Node %d failed line 20: SlotCheck failed", i)
			return
		}

		log.Printf("[Blitz][Echo] Node %d passed line 20: SlotCheck", i)

		// line 22:
		// If all checks pass, set valid_i <- true.
		valid[i] = true

		// line 21-22:
		// For each j ∈ [n], compute S_hat_new, y_new, phi_new,
		// and send (ID.d, echo, info_i,j) to P_j.
		//
		// 本地版用 AllInfo[j] 表示 P_j 收到的 echo 消息。
		// 结构体里不额外存 From / To，保持 BatchHaven 风格。
		for j := 0; j < n; j++ {
			// S_hat_new[k] <- S_hat[k,j]
			S_hat_new := ExtractSHatForParty(set_i.S_hat, j, L)

			// 注意：
			// phi_new[k,j] 是从 phiS_i[k,j] 拆出来的。
			// BatchEval 返回的是聚合 PhiElement，不是二维 proof。
			// 为了保持本地功能可验证，这里对 {S_{k,j}}_{k∈[L]} 重新生成一次 receiver-specific proof

			s_j_value := cryptolib.Get_Breeze_Poly_value(S_jk[j], t)

			Y_new_all, Phi_new_all := BatchEval(
				CRS_bt,
				s_j_value,
				Y_value_S,
				S_hat_new,
				t,
			)

			Y_new_all = Switch_Row(Y_new_all)

			// P_i 发给 P_j 的 echo 中，y_new 是在点 i 上的 evaluation。
			Y_new := Y_new_all[i]
			Phi_new := Phi_new_all[i]

			if len(Y_new) != L {
				log.Printf("[Blitz][Echo] Node %d failed line 21: len(Y_new)=%d, expected L=%d",
					i, len(Y_new), L)
				return
			}

			infoIM := Blitz_SetEcho{
				C:         set_i.C,
				branches:  set_i.branches,
				idxresult: set_i.idxresult,
				F_hat:     set_i.F_hat,
				S_hat_new: S_hat_new,
				EncF:      set_i.EncF,
				Y_new:     Y_new,
				Phi_new:   Phi_new,
			}
			// Local simulation:
			// P_i sends info_i,j to P_j.
			// We do not store From/To in the struct; AllInfo[j]'s append order corresponds to sender index i in this local honest run.
			AllInfo[j] = append(AllInfo[j], infoIM)
		}

		log.Printf("[Blitz][Echo] Node %d sets valid=true and sends echo info to all parties", i)

	}

	//**************************************
	//*********This is for Ready stage******
	//**************************************
	log.Println("**************************************")
	log.Println("**************Start Ready.************")
	log.Println("**************************************")

	ready := make([]bool, n)

	// E[i] is E_i, the set of valid echo messages accepted by P_i.
	E := make([][]Blitz_SetEcho, n)
	for i := 0; i < n; i++ {
		E[i] = make([]Blitz_SetEcho, 0)
	}

	// ReadyInfo[j] stores ready messages received by P_j.
	ReadyInfo := make([][]Blitz_SetReady, n)
	for j := 0; j < n; j++ {
		ReadyInfo[j] = make([]Blitz_SetReady, 0)
	}

	for i := 0; i < n; i++ {
		log.Printf("[Blitz][Ready] Node %d starts processing echo messages", i)

		// AllInfo[i] means all echo messages received by P_i.
		// In this local honest simulation, the index j corresponds to the echo sender P_j.
		for j, infoJI := range AllInfo[i] {
			log.Printf("[Blitz][Ready] Node %d receives echo/info from Node %d", i, j)

			// line 24:
			// Parse C, F_hat, S_hat_new, EncF, Y_new, Phi_new from info_{j,i}.
			// Verify that F_hat and all entries of S_hat_new are in C.
			//
			// Merkle leaf layout:
			//   leafs[0 : L]       = F_hat[0 : L]
			//   leafs[L : L+n*L]   = S_hat[0 : n*L]
			//
			// Since infoJI is info_{j,i}, S_hat_new[k] corresponds to S_hat[k,i].
			// With current flatten layout:
			//   S_hat[i*L+k] = commitment to S_{k,i}
			// so its Merkle leaf index is:
			//   L + i*L + k.

			// Verify F_hat entries are in C.
			for k := 0; k < L; k++ {
				leaf := cryptolib.GenHash(HashMerkle(infoJI.F_hat[k]))

				if !VerifyMerkleRoot(leaf, infoJI.branches[k], infoJI.idxresult[k], infoJI.C) {
					log.Printf("[Blitz][Ready] Node %d failed line 24: F_hat leaf %d from echo sender %d not in C",
						i, k, j)
					return
				}
			}

			// Verify S_hat_new entries are in C.
			for k := 0; k < L; k++ {
				sHatOriginalIndex := i*L + k
				leafIndex := L + sHatOriginalIndex

				leaf := cryptolib.GenHash(HashMerkle(infoJI.S_hat_new[k]))

				if !VerifyMerkleRoot(leaf, infoJI.branches[leafIndex], infoJI.idxresult[leafIndex], infoJI.C) {
					log.Printf("[Blitz][Ready] Node %d failed line 24: S_hat_new[%d] from echo sender %d not in C",
						i, k, j)
					return
				}
			}

			log.Printf("[Blitz][Ready] Node %d passed line 24 for echo from Node %d", i, j)

			// line 25:
			// Verify that CoeffCheck(F_hat, Enc(F)) = true.
			if !PairingCoeffCheck(PairCRS, infoJI.F_hat, infoJI.EncF, p) {
				log.Printf("[Blitz][Ready] Node %d failed line 25: CoeffCheck failed for echo from Node %d",
					i, j)
				return
			}

			log.Printf("[Blitz][Ready] Node %d passed line 25 for echo from Node %d", i, j)

			// line 26:
			// Verify that BatchVerifyEval(crs, S_hat_new, ynew[:,i], (j), t; phi_new[:,i]) = true.
			//
			// Important:
			// infoJI is sent from P_j to P_i.
			// Therefore the evaluation point should be j, i.e., y_tmp_S[j].
			if !BatchVerifyEval(CRS_bt, infoJI.S_hat_new, infoJI.Y_new, y_tmp_S[j], infoJI.Phi_new, t) {
				log.Printf("[Blitz][Ready] Node %d failed line 26: BatchVerifyEval failed for echo from Node %d",
					i, j)
				return
			}

			log.Printf("[Blitz][Ready] Node %d passed line 26 for echo from Node %d", i, j)

			// line 27:
			// Verify that SlotCheck(Enc(F)) = true.
			if !SlotCheck(blitzGroup, infoJI.EncF, N, B, t, p) {
				log.Printf("[Blitz][Ready] Node %d failed line 27: SlotCheck failed for echo from Node %d",
					i, j)
				return
			}

			log.Printf("[Blitz][Ready] Node %d passed line 27 for echo from Node %d", i, j)

			// line 28:
			// If all checks pass, add the echo message to E_i.
			// If E_i is empty, accept this C as the reference C for E_i.
			// Otherwise, require the new echo message to have the same C.
			if len(E[i]) > 0 {
				if !EqualBytes(E[i][0].C, infoJI.C) {
					log.Printf("[Blitz][Ready] Node %d failed line 28: echo C from Node %d differs from E_i reference C",
						i, j)
					return
				}
			}

			E[i] = append(E[i], infoJI)

			log.Printf("[Blitz][Ready] Node %d adds echo from Node %d to E_i, |E_i|=%d",
				i, j, len(E[i]))

			// line 29:
			// If |E_i| >= 2t+1 for the same C and ready_i=false,
			// set ready_i <- true and send (ID.d, ready, C) to all parties.
			if len(E[i]) >= 2*t+1 && !ready[i] {
				ready[i] = true

				readyMsg := Blitz_SetReady{
					C: infoJI.C,
				}

				// Local simulation: P_i sends ready(C) to all parties P_j.
				for recv := 0; recv < n; recv++ {
					ReadyInfo[recv] = append(ReadyInfo[recv], readyMsg)
				}

				log.Printf("[Blitz][Ready] Node %d sets ready=true and broadcasts ready(C) to all parties", i)
			}
		}
	}

	// ============================================================
	// line 30-32:
	// Upon receiving (ID.d, ready, C) from P_j for the first time:
	// 31: If t+1 ready messages with the same C are received and ready_i=false,
	//     set ready_i <- true and send (ID.d, ready, C) to all parties.
	// 32: If 2t+1 ready messages with the same C are received,
	//     wait until |E_i| >= t+1.
	// ============================================================

	deliver := make([]bool, n)
	deliverC := make([][]byte, n)

	// Since this is a local simulation without real network handlers,
	// we iterate until no new ready message is broadcast.
	progress := true
	for progress {
		progress = false

		for i := 0; i < n; i++ {
			// ReadyInfo[i] means all ready messages received by P_i.
			for _, readyMsg := range ReadyInfo[i] {
				readyCount := CountReadyMessagesForC(ReadyInfo[i], readyMsg.C)

				// line 31:
				// If t+1 ready messages with the same C are received
				// and ready_i=false, then P_i also broadcasts ready(C).
				if readyCount >= t+1 && !ready[i] {
					ready[i] = true

					newReadyMsg := Blitz_SetReady{
						C: readyMsg.C,
					}

					for recv := 0; recv < n; recv++ {
						ReadyInfo[recv] = append(ReadyInfo[recv], newReadyMsg)
					}

					progress = true

					log.Printf("[Blitz][Ready] Node %d receives %d ready messages for same C, sets ready=true and broadcasts ready(C)",
						i, readyCount)
				}

				// line 32:
				// If 2t+1 ready messages with the same C are received,
				// wait until |E_i| >= t+1.
				readyCount = CountReadyMessagesForC(ReadyInfo[i], readyMsg.C)

				if readyCount >= 2*t+1 && !deliver[i] {
					if len(E[i]) >= t+1 {
						deliver[i] = true
						deliverC[i] = readyMsg.C
						progress = true

						log.Printf("[Blitz][Ready] Node %d receives %d ready messages and |E_i|=%d, ready for Deliver phase",
							i, readyCount, len(E[i]))
					} else {
						log.Printf("[Blitz][Ready] Node %d receives %d ready messages but waits for |E_i|>=t+1, current |E_i|=%d",
							i, readyCount, len(E[i]))
					}
				}
			}
		}
	}

	for i := 0; i < n; i++ {
		if deliver[i] {
			log.Printf("[Blitz][Ready] Node %d can enter Deliver phase with C=%v", i, deliverC[i])
		}
	}

	//**************************************
	//********This is for Deliver stage*****
	//**************************************
	log.Println("**************************************")
	log.Println("*************Start Deliver.***********")
	log.Println("**************************************")

	BlitzOutputs := make([]Blitz_LocalOutput, n)

	for i := 0; i < n; i++ {
		if !deliver[i] {
			log.Printf("[Blitz][Deliver] Node %d cannot deliver yet", i)
			continue
		}

		var scalarShares []*share.PriShare

		// line 33:
		// If valid_i = true, output { yS_i[k,i] }_{k∈[L]}.
		if valid[i] {
			scalarShares = ExtractOwnSharesFromYS(AllSet[i].Y_S_j, i, L)

			log.Printf("[Blitz][Deliver] Node %d valid=true, directly outputs shares from dealer send", i)
		} else {
			// Otherwise, interpolate {S_{k,i}}_{k∈[L]} from valid echo messages in E_i
			// and output {S_{k,i}(i)}_{k∈[L]}.
			var err error
			scalarShares, err = RecoverOwnSharesFromEcho(blitzGroup, E[i], i, L, t, n)
			if err != nil {
				log.Printf("[Blitz][Deliver] Node %d failed to recover shares from echo messages: %v", i, err)
				return
			}

			log.Printf("[Blitz][Deliver] Node %d valid=false, recovers shares from E_i", i)
		}

		if len(scalarShares) != L {
			log.Printf("[Blitz][Deliver] Node %d fatal: len(scalarShares)=%d, expected L=%d",
				i, len(scalarShares), L)
			return
		}

		// line 34:
		// Output (ID.d, out, shared, set_i) with scalar shares and validation data.
		BlitzOutputs[i] = Blitz_LocalOutput{
			C:            deliverC[i],
			ScalarShares: scalarShares,
			F_hat:        AllSet[i].F_hat,
			EncF:         AllSet[i].EncF,
			Set:          AllSet[i],
		}

		for k := 0; k < L; k++ {
			log.Printf("[Blitz][Deliver] Node %d output share[%d] = %v",
				i, k, scalarShares[k].V)
		}

		log.Printf("[Blitz][Deliver] Node %d outputs (out, shared) with %d scalar shares and validation data",
			i, len(scalarShares))
	}

	log.Printf("[Blitz][Deliver] Blitz local outputs generated for %d nodes", n)

	//**************************************
	//*****This is for Reconstruction*******
	//**************************************
	log.Println("**************************************")
	log.Println("*********Start Reconstruction.********")
	log.Println("**************************************")

	// reconstruction line 01:
	// rec_i <- false and R_i <- empty.
	rec := make([]bool, n)

	// RSenders[i] stores the sender indices j accepted by P_i.
	RSenders := make([][]int, n)

	// RValues[i][r][pos] stores Z_j[idx] accepted by P_i,
	// where r is the r-th accepted sender and pos corresponds to targetSlots[pos].
	RValues := make([][][]kyber.Scalar, n)

	for i := 0; i < n; i++ {
		RSenders[i] = make([]int, 0)
		RValues[i] = make([][]kyber.Scalar, 0)
	}

	// Input target slot set I.
	// 本地测试：默认重构全部 L 个 slot。
	targetSlots := make([]int, L)
	for idx := 0; idx < L; idx++ {
		targetSlots[idx] = idx
	}

	// reconstruction line 02:
	// Upon receiving (ID.d, in, reconstruct, I).
	// 本地模拟中，直接触发所有节点对 targetSlots 的重构请求。
	log.Printf("[Blitz][Reconstruct] Target slot set I = %v", targetSlots)

	// reconstruction line 03-05:
	// Each party parses its local sharing output set_i and broadcasts reconstruct-share.
	var AllReconstruct []Blitz_ReconstructShare

	for i := 0; i < n; i++ {
		if !deliver[i] {
			log.Printf("[Blitz][Reconstruct] Node %d has not delivered, skip reconstruct-share", i)
			continue
		}

		// line 03:
		// Parse dealer_to_i from local sharing output.
		set_i := BlitzOutputs[i].Set

		// line 04:
		dI := ReconstructionDegree(targetSlots, N, t, p)
		log.Printf("[Blitz][Reconstruct] Node %d uses d_I=%d before broadcasting reconstruct-share", i, dI)

		// line 05:
		reconstructMsg := Blitz_ReconstructShare{
			C:         set_i.C,
			branches:  set_i.branches,
			idxresult: set_i.idxresult,

			F_hat: set_i.F_hat,
			S_hat: set_i.S_hat,
			EncF:  set_i.EncF,

			Y_S_j:   set_i.Y_S_j,
			Phi_S_j: set_i.Phi_S_j,

			Y_T_j:   set_i.Y_T_j,
			Phi_T_j: set_i.Phi_T_j,
		}

		AllReconstruct = append(AllReconstruct, reconstructMsg)

		log.Printf("[Blitz][Reconstruct] Node %d broadcasts reconstruct-share", i)
	}

	// reconstruction line 06-17:
	// Each party P_i receives reconstruct-share messages from P_j.
	ReconstructOutputs := make([]Blitz_ReconstructOutput, n)

	for i := 0; i < n; i++ {
		log.Printf("[Blitz][Reconstruct] Node %d starts receiving reconstruct-share messages", i)

		// d_I is determined by target slot set I.
		dI := ReconstructionDegree(targetSlots, N, t, p)
		log.Printf("[Blitz][Reconstruct] Node %d uses d_I=%d", i, dI)

		for j, recMsg := range AllReconstruct {
			log.Printf("[Blitz][Reconstruct] Node %d receives reconstruct-share from Node %d", i, j)

			// line 07:
			// Verify that C = vCom(F_hat, S_hat).
			// Merkle layout:
			//   leafs[0:L]       = F_hat[0:L]
			//   leafs[L:L+n*L]   = S_hat[0:n*L]
			for k := 0; k < L; k++ {
				leaf := cryptolib.GenHash(HashMerkle(recMsg.F_hat[k]))
				if !VerifyMerkleRoot(leaf, recMsg.branches[k], recMsg.idxresult[k], recMsg.C) {
					log.Printf("[Blitz][Reconstruct] Node %d failed line 07: F_hat leaf %d from Node %d not in C",
						i, k, j)
					return
				}
			}

			for k := 0; k < n*L; k++ {
				leafIndex := L + k
				leaf := cryptolib.GenHash(HashMerkle(recMsg.S_hat[k]))
				if !VerifyMerkleRoot(leaf, recMsg.branches[leafIndex], recMsg.idxresult[leafIndex], recMsg.C) {
					log.Printf("[Blitz][Reconstruct] Node %d failed line 07: S_hat leaf %d from Node %d not in C",
						i, k, j)
					return
				}
			}

			log.Printf("[Blitz][Reconstruct] Node %d passed line 07 for Node %d", i, j)

			// line 08:
			// Verify CoeffCheck(F_hat, Enc(F)) = true.
			if !PairingCoeffCheck(PairCRS, recMsg.F_hat, recMsg.EncF, p) {
				log.Printf("[Blitz][Reconstruct] Node %d failed line 08: CoeffCheck failed for Node %d",
					i, j)
				return
			}

			log.Printf("[Blitz][Reconstruct] Node %d passed line 08 for Node %d", i, j)

			// line 09:
			// Verify BatchVerifyEval(crs, S_hat, witShares_j, (j), t; phi_j^S) = true.
			// Since recMsg is from P_j, use y_tmp_S[j].
			if !BatchVerifyEval(CRS_bt, recMsg.S_hat, recMsg.Y_S_j, y_tmp_S[j], recMsg.Phi_S_j, t) {
				log.Printf("[Blitz][Reconstruct] Node %d failed line 09: BatchVerifyEval(S) failed for Node %d",
					i, j)
				return
			}

			log.Printf("[Blitz][Reconstruct] Node %d passed line 09 for Node %d", i, j)

			// line 10:
			// For k in [L], compute T_hat_j[k] <- F_hat[k] * S_hat[k,j]^{-1}.
			// In additive notation: T_hat_j[k] = F_hat[k] - S_hat[k,j].
			// Verify BatchVerifyEval(crs, T_hat_j, witInts_j, (j), 2t; phi_j^T)=true
			// and witInts_j = 0.
			T_hat_j := ComputeTHatForParty(blitzGroup, recMsg.F_hat, recMsg.S_hat, j, L)

			if !BatchVerifyEval(CRS_bp, T_hat_j, recMsg.Y_T_j, y_tmp_T[j], recMsg.Phi_T_j, p) {
				log.Printf("[Blitz][Reconstruct] Node %d failed line 10: BatchVerifyEval(T) failed for Node %d",
					i, j)
				return
			}

			if !ScalarVectorIsZero(blitzGroup, recMsg.Y_T_j) {
				log.Printf("[Blitz][Reconstruct] Node %d failed line 10: witInts_j is not zero for Node %d",
					i, j)
				return
			}

			log.Printf("[Blitz][Reconstruct] Node %d passed line 10 for Node %d", i, j)

			// line 11:
			// Verify SlotCheck(Enc(F)) = true.
			if !SlotCheck(blitzGroup, recMsg.EncF, N, B, t, p) {
				log.Printf("[Blitz][Reconstruct] Node %d failed line 11: SlotCheck failed for Node %d",
					i, j)
				return
			}

			log.Printf("[Blitz][Reconstruct] Node %d passed line 11 for Node %d", i, j)

			// line 12:
			// If all checks pass, set Z_j <- { witShares_j[idx,j] }_{idx in I}
			// and add (j, Z_j) to R_i.
			//
			// Current layout of witShares_j = recMsg.Y_S_j:
			//   recMsg.Y_S_j[j*L + idx] = S_{idx,j}(j) = F_idx(j).
			Z_j := make([]kyber.Scalar, len(targetSlots))

			for pos, idx := range targetSlots {
				yIndex := j*L + idx

				if yIndex >= len(recMsg.Y_S_j) {
					log.Printf("[Blitz][Reconstruct] Node %d failed line 12: yIndex=%d out of range for Node %d",
						i, yIndex, j)
					return
				}

				Z_j[pos] = recMsg.Y_S_j[yIndex]
			}

			RSenders[i] = append(RSenders[i], j)
			RValues[i] = append(RValues[i], Z_j)

			log.Printf("[Blitz][Reconstruct] Node %d adds (Node %d, Z_j) to R_i, |R_i|=%d",
				i, j, len(RSenders[i]))

			// line 13:
			// If |R_i| >= d_I+1 and rec_i=false.
			if len(RSenders[i]) >= dI+1 && !rec[i] {
				// line 14:
				// Choose J subset of senders in R_i with |J|=d_I+1.
				J := make([]int, dI+1)
				selectedZ := make([][]kyber.Scalar, dI+1)

				for r := 0; r < dI+1; r++ {
					J[r] = RSenders[i][r]
					selectedZ[r] = RValues[i][r]
				}

				log.Printf("[Blitz][Reconstruct] Node %d line 14 chooses J=%v", i, J)

				// line 15:
				// For each j in J, compute lambda_j = prod_{m in J\{j}} (-m)/(j-m).
				// In code, party index j is zero-based, while evaluation point is x_j=j+1.
				lambdas := ComputeLagrangeCoefficientsAtZero(blitzGroup, J)

				// line 16:
				// For each idx in I, compute z_idx = sum_{j in J} lambda_j * Z_j[idx].
				reconstructedValues := ReconstructValuesFromZ(
					blitzGroup,
					selectedZ,
					lambdas,
					len(targetSlots),
				)

				// line 17:
				// Set rec_i <- true and output reconstructed values.
				rec[i] = true

				ReconstructOutputs[i] = Blitz_ReconstructOutput{
					C:           recMsg.C,
					TargetSlots: targetSlots,
					Values:      reconstructedValues,
				}

				for pos, idx := range targetSlots {
					log.Printf("[Blitz][Reconstruct] Node %d reconstructed slot[%d] = %v",
						i, idx, reconstructedValues[pos])

					// 本地测试：对比 dealer 本地真实 slotSecrets。
					log.Printf("[Blitz][Reconstruct] Node %d reconstruct result for slot[%d] = %v",
						i, idx, reconstructedValues[pos].Equal(slotSecrets[idx]))
				}

				log.Printf("[Blitz][Reconstruct] Node %d outputs (out, reconstructed) for target slots %v",
					i, targetSlots)
			}
		}
	}

}

// Blitz__with_Serialize is the old smoke-test entry point kept as a thin
// compatibility wrapper after porting the latest Blitz implementation.
func Blitz__with_Serialize() {
	Blitz_Attempt()
}

// PadCoeffs used for line 03 - padding to length 2t+1 will be handled when extracting coefficients.
func PadCoeffs(group kyber.Group, coeffs []kyber.Scalar, targetLen int) []kyber.Scalar {

	if len(coeffs) >= targetLen {
		return coeffs
	}

	padded := make([]kyber.Scalar, targetLen)

	copy(padded, coeffs)

	for i := len(coeffs); i < targetLen; i++ {
		padded[i] = group.Scalar().Zero()
	}

	return padded
}

// EncodePolynomialCoeffs used for line 06 - enc(F)
func EncodePolynomialCoeffs(group kyber.Group, base kyber.Point, poly *cryptolib.PriPoly, coeffLen int) EncodedPoly {
	enc := EncodedPoly{
		CoeffEnc: make([]kyber.Point, coeffLen),
	}

	for i := 0; i < coeffLen; i++ {
		var coeff kyber.Scalar

		if i < len(poly.Coeffs) {
			coeff = poly.Coeffs[i]
		} else {
			coeff = group.Scalar().Zero()
		}

		enc.CoeffEnc[i] = group.Point().Mul(coeff, base)
	}

	return enc
}

// PairingCoeffCheck used for line 17 - CoeffCheck(F_hat, Enc(F)).
// =======================================================================
// Paper equation:
//
//	C_alpha = Π_k F_hat[k]^{alpha_k}
//	E_{ell,alpha} = Π_k Enc(F_k)[ell]^{alpha_k}
//
// Accept iff:
//
//	e(C_alpha, h) = Π_ell e(E_{ell,alpha}, \bar{g}_ell)
//
// Kyber uses additive notation:
//
//	product of group elements -> Point.Add
//	exponentiation -> Point.Mul(scalar, point)
//
// =======================================================================
func PairingCoeffCheck(
	pcrs cryptolib.PairingCoeffCRS,
	F_hat []kyber.Point,
	encF []EncodedPoly,
	degree int,
) bool {
	L := len(F_hat)

	if L != len(encF) {
		log.Printf("[Blitz] CoeffCheck failed: len(F_hat)=%d, len(EncF)=%d", L, len(encF))
		return false
	}

	for k := 0; k < L; k++ {
		if len(encF[k].CoeffEnc) != degree+1 {
			log.Printf("[Blitz] CoeffCheck failed: EncF[%d] length=%d, expected=%d",
				k, len(encF[k].CoeffEnc), degree+1)
			return false
		}
	}

	// TODO: replace deterministic alpha with Fiat-Shamir.
	// For local test, alpha_k = k+1.
	alphas := make([]kyber.Scalar, L)
	for k := 0; k < L; k++ {
		alphas[k] = pcrs.G1.Scalar().SetInt64(int64(k + 1))
	}

	// C_alpha = sum_k alpha_k * F_hat[k]
	CAlpha := pcrs.G1.Point().Null()
	for k := 0; k < L; k++ {
		tmp := pcrs.G1.Point().Mul(alphas[k], F_hat[k])
		CAlpha = pcrs.G1.Point().Add(CAlpha, tmp)
	}

	// left = e(C_alpha, h)
	left := pcrs.Suite.Pair(CAlpha, pcrs.H2)

	// right = sum_ell e(E_{ell,alpha}, bar_g_ell)
	right := pcrs.GT.Point().Null()

	for ell := 0; ell <= degree; ell++ {
		// E_{ell,alpha} = sum_k alpha_k * EncF[k][ell]
		EAlpha := pcrs.G1.Point().Null()

		for k := 0; k < L; k++ {
			tmp := pcrs.G1.Point().Mul(alphas[k], encF[k].CoeffEnc[ell])
			EAlpha = pcrs.G1.Point().Add(EAlpha, tmp)
		}

		pairTerm := pcrs.Suite.Pair(EAlpha, pcrs.BarG[ell])
		right = pcrs.GT.Point().Add(right, pairTerm)
	}

	if !left.Equal(right) {
		log.Printf("[Blitz] CoeffCheck failed: pairing equation mismatch")
		return false
	}

	return true
}

// ComputeTHatForParty computes \hat{T}_i[k] = \hat{F}[k] - \hat{S}[k,i]
// because Kyber points use additive notation.
// S_hat layout:
//
//	S_hat[i*L + k] = commitment to S_{k,i}
func ComputeTHatForParty(
	group kyber.Group,
	F_hat []kyber.Point,
	S_hat []kyber.Point,
	partyID int,
	L int,
) []kyber.Point {
	T_hat_i := make([]kyber.Point, L)

	for k := 0; k < L; k++ {
		sIdx := partyID*L + k

		negS := group.Point().Neg(S_hat[sIdx])
		T_hat_i[k] = group.Point().Add(F_hat[k], negS)
	}

	return T_hat_i
}

// ScalarVectorIsZero checks whether every scalar in vec is zero.
func ScalarVectorIsZero(group kyber.Group, vec []kyber.Scalar) bool {
	zero := group.Scalar().Zero()

	for i := 0; i < len(vec); i++ {
		if !vec[i].Equal(zero) {
			return false
		}
	}

	return true
}

// SlotCheck used for line 20.
// It checks:
// 1) regular slots k in [N]: coefficients t+1,...,2t are zero;
// 2) high-threshold slots N+k: constant coefficient is zero.
//
// Since Enc(F)[ell] = g^{f_ell}, checking f_ell=0 is equivalent to
// checking Enc(F)[ell] == identity.
func SlotCheck(
	group kyber.Group,
	encF []EncodedPoly,
	N int,
	B int,
	t int,
	p int,
) bool {
	L := N + B

	if len(encF) != L {
		log.Printf("[Blitz] SlotCheck failed: len(EncF)=%d, expected L=%d", len(encF), L)
		return false
	}

	identity := group.Point().Null()

	// Check regular slots:
	// For k in [N], Enc(F_k)[ell] must be identity for ell=t+1,...,2t.
	for k := 0; k < N; k++ {
		if len(encF[k].CoeffEnc) != p+1 {
			log.Printf("[Blitz] SlotCheck failed: EncF[%d] length=%d, expected=%d",
				k, len(encF[k].CoeffEnc), p+1)
			return false
		}

		for ell := t + 1; ell <= p; ell++ {
			if !encF[k].CoeffEnc[ell].Equal(identity) {
				log.Printf("[Blitz] SlotCheck failed: regular slot %d has non-zero coefficient at degree %d", k, ell)
				return false
			}
		}
	}

	// Check high-threshold zero slots:
	// For k in [B], Enc(F_{N+k})[0] must be identity.
	for k := 0; k < B; k++ {
		idx := N + k

		if len(encF[idx].CoeffEnc) != p+1 {
			log.Printf("[Blitz] SlotCheck failed: EncF[%d] length=%d, expected=%d",
				idx, len(encF[idx].CoeffEnc), p+1)
			return false
		}

		if !encF[idx].CoeffEnc[0].Equal(identity) {
			log.Printf("[Blitz] SlotCheck failed: high-threshold slot %d has non-zero constant coefficient", idx)
			return false
		}
	}

	return true
}

func ExtractSHatForParty(S_hat []kyber.Point, partyID int, L int) []kyber.Point {
	S_hat_new := make([]kyber.Point, L)

	start := partyID * L
	for k := 0; k < L; k++ {
		S_hat_new[k] = S_hat[start+k]
	}

	return S_hat_new
}

func EqualBytes(a []byte, b []byte) bool {
	if len(a) != len(b) {
		return false
	}

	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

func CountReadyMessagesForC(readyMsgs []Blitz_SetReady, C []byte) int {
	count := 0

	for _, msg := range readyMsgs {
		if EqualBytes(msg.C, C) {
			count++
		}
	}

	return count
}

func ExtractOwnSharesFromYS(
	Y_S_i []kyber.Scalar,
	partyID int,
	L int,
) []*share.PriShare {
	scalarShares := make([]*share.PriShare, L)

	start := partyID * L
	for k := 0; k < L; k++ {
		scalarShares[k] = &share.PriShare{
			I: partyID,
			V: Y_S_i[start+k],
		}
	}

	return scalarShares
}

func RecoverOwnSharesFromEcho(
	group kyber.Group,
	E_i []Blitz_SetEcho,
	partyID int,
	L int,
	t int,
	n int,
) ([]*share.PriShare, error) {
	if len(E_i) < t+1 {
		return nil, fmt.Errorf("not enough echo messages: got=%d, need=%d", len(E_i), t+1)
	}

	scalarShares := make([]*share.PriShare, L)

	for k := 0; k < L; k++ {
		var points []*share.PriShare

		// In this local honest simulation, E_i's append order corresponds to echo sender index.
		// We use the first t+1 valid echo messages.
		for senderID := 0; senderID < len(E_i) && len(points) < t+1; senderID++ {
			if len(E_i[senderID].Y_new) <= k {
				return nil, fmt.Errorf("invalid Y_new length from echo sender %d", senderID)
			}

			points = append(points, &share.PriShare{
				I: senderID,
				V: E_i[senderID].Y_new[k],
			})
		}

		recoveredPoly, err := cryptolib.RecoverPriPoly(group, points, t+1, n)
		if err != nil {
			return nil, err
		}

		// Output S_{k,i}(i).
		// PriPoly.Eval uses zero-based party index and internally evaluates at partyID+1.
		scalarShares[k] = recoveredPoly.Eval(partyID)
	}

	return scalarShares, nil
}

// ReconstructionDegree implements line 04.
// d_I = t if all target slots are regular slots;
// otherwise d_I = 2t.
func ReconstructionDegree(
	targetSlots []int,
	N int,
	t int,
	p int,
) int {
	for _, idx := range targetSlots {
		if idx >= N {
			return p
		}
	}
	return t
}

// ComputeLagrangeCoefficientsAtZero implements line 15.
// The paper writes lambda_j = prod_{m != j} (-m)/(j-m).
// In this code, party IDs are zero-based, while the evaluation point is partyID+1.
func ComputeLagrangeCoefficientsAtZero(
	group kyber.Group,
	nodeIDs []int,
) []kyber.Scalar {
	lambdas := make([]kyber.Scalar, len(nodeIDs))

	for a, idA := range nodeIDs {
		xA := group.Scalar().SetInt64(int64(idA + 1))

		num := group.Scalar().One()
		den := group.Scalar().One()

		for b, idB := range nodeIDs {
			if a == b {
				continue
			}

			xB := group.Scalar().SetInt64(int64(idB + 1))

			// numerator *= (0 - xB)
			negXB := group.Scalar().Neg(xB)
			num = group.Scalar().Mul(num, negXB)

			// denominator *= (xA - xB)
			diff := group.Scalar().Sub(xA, xB)
			den = group.Scalar().Mul(den, diff)
		}

		denInv := group.Scalar().Inv(den)
		lambdas[a] = group.Scalar().Mul(num, denInv)
	}

	return lambdas
}

// ReconstructValuesFromZ implements line 16.
// selectedZ[r][pos] is Z_j[idx] for the r-th selected sender j
// and targetSlots[pos].
func ReconstructValuesFromZ(
	group kyber.Group,
	selectedZ [][]kyber.Scalar,
	lambdas []kyber.Scalar,
	targetLen int,
) []kyber.Scalar {
	reconstructed := make([]kyber.Scalar, targetLen)

	for pos := 0; pos < targetLen; pos++ {
		acc := group.Scalar().Zero()

		for r := 0; r < len(lambdas); r++ {
			term := group.Scalar().Mul(lambdas[r], selectedZ[r][pos])
			acc = group.Scalar().Add(acc, term)
		}

		reconstructed[pos] = acc
	}

	return reconstructed
}
