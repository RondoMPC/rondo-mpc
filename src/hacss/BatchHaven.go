package hacss

import (
	// "bytes"
	"fmt"

	"go.dedis.ch/kyber/v3"

	"go.dedis.ch/kyber/v3/share"
	"hacss/src/cryptolib"
	"log"
)

type Poly struct {
	g      kyber.Group    // Cryptographic group
	Coeffs []kyber.Scalar // Coefficients of the polynomial
}

// Define the Data Structure of Send Info
type Batch_SetSend struct {
	C         []byte //merkle root
	branches  [][][]byte
	idxresult [][]int64
	R_hat     []kyber.Point
	S_hat     []kyber.Point
	Y_S_k     []kyber.Scalar
	Phi_S_k   PhiElement
	Y_T_k     []kyber.Scalar
	Phi_T_k   PhiElement
}

// Define the Data Structure of Echo Info
type Batch_SetEcho struct {
	C         []byte //merkle root
	branches  [][][]byte
	idxresult [][]int64
	R_hat     []kyber.Point
	S_hat     []kyber.Point
	Y_new     []kyber.Scalar
	Phi_new   PhiElement
}

// Define the Data Structure of Ready Info
type Batch_SetReady struct {
	C []byte //merkle root
}

var R_hat []kyber.Point

// Sharing and Recover Process of BatchHaven
func BatchHaven() {
	// test algorithm 1 and algorithm 2
	B := 3 //define the batching size
	n := 4
	t := 1          //define it
	p := 2 * t      //define it
	thre_p := p + 1 //define it

	// Generate the CRS
	var CRS_for_t cryptolib.Common_Reference_String
	CRS_for_t = cryptolib.GenerateCRS(p)
	var CRS_for_s cryptolib.Common_Reference_String
	CRS_for_s.Group = CRS_for_t.Group
	CRS_for_s.G = CRS_for_t.G[:t+1]
	CRS_for_s.H = CRS_for_t.H

	//Define a new type of CRS to fit the construct in BulletProof
	var CRS_bp CRS
	CRS_bp.G = CRS_for_t.Group
	CRS_bp.GVec = CRS_for_t.G
	CRS_bp.H = CRS_for_t.H

	var CRS_bt CRS
	CRS_bt.G = CRS_for_t.Group
	CRS_bt.GVec = CRS_for_t.G[:t+1]
	CRS_bt.H = CRS_for_t.H

	//**************************************
	//*********This is for Share Phase*******
	//**************************************
	log.Println("**************************************")
	log.Println("**************Share Phase*************")
	log.Println("**************************************")
	//line 1 to 5
	batching_secrets := make([]kyber.Scalar, B)
	//line1 Generate Batching Secrets
	for k := 0; k < B; k++ {
		secret := GenerateRandSecret(g, g.RandomStream())
		batching_secrets[k] = secret
	}
	log.Printf("Secrets are %v", batching_secrets)

	//line2 Generate Polynomial for Batching Secrets
	Batching_PolyR := make([]*cryptolib.PriPoly, B)
	for k := 0; k < B; k++ {
		Batching_PolyR[k] = GenerateRandPolynomial(g, thre_p, batching_secrets[k], g.RandomStream())
		log.Printf("Poly R_B are %v", Batching_PolyR[k])
	}
	log.Printf("Poly R_B total are %v", Batching_PolyR)
	//line3 Generate Share Polynomial for Batching Secrets
	Batching_R_Ploy_Shares := make([][]*share.PriShare, B)
	for k := 0; k < B; k++ {
		RPloyShares := cryptolib.GenRPloyShares(Batching_PolyR[k], n) //compute Rk(1)--Rk(n)
		Batching_R_Ploy_Shares[k] = RPloyShares
	}
	for i := 0; i < B; i++ {
		log.Printf("Batching_R_Ploy_Shares is %v", Batching_R_Ploy_Shares[i])
	}
	Batching_S_Share_Poly := make([][]*cryptolib.PriPoly, B)
	for k := 0; k < B; k++ {
		SShare_Poly := cryptolib.GenSSharePoly(t, n, g, g.RandomStream(), Batching_R_Ploy_Shares[k]) //generate n poly(s) with degree t, where Skj(j)=Rj(j)
		Batching_S_Share_Poly[k] = SShare_Poly
	}
	for i := 0; i < B; i++ {
		for j := 0; j < n; j++ {
			log.Printf("Batching_S_Share_Poly is %v", Batching_S_Share_Poly[i][j])
		}
	}
	log.Printf("Batching_S_Share_Polys in Total are %v", Batching_S_Share_Poly)
	//ling4 T_kj computing
	Batching_T_KJ := make([][]*cryptolib.PriPoly, B)
	Batching_T_KJ_tmp := make([]*cryptolib.PriPoly, n)
	for k := 0; k < B; k++ {
		Batching_T_KJ[k] = Batching_T_KJ_tmp
	}
	for k := 0; k < B; k++ {
		for j := 0; j < n; j++ {
			Batching_T_KJ[k][j], _ = Batching_PolyR[k].Neg(Batching_S_Share_Poly[k][j])
		}
	}
	for i := 0; i < B; i++ {
		for j := 0; j < n; j++ {
			log.Printf("Batching_T_KJ is %v", Batching_T_KJ[i][j])
		}
	}
	//line 5-6 BatchCommit for [Rj,Skj,Tkj]
	R_hat = cryptolib.BatchCommit(CRS_for_t, Batching_PolyR, p)
	log.Printf("Batch_Commitment for R is %v", R_hat)

	T_jk := make([][]*cryptolib.PriPoly, n)
	T_jk = cryptolib.Poly_Struct_Switch(Batching_T_KJ, B, n)
	log.Printf("Struct for T_kj is %v", Batching_T_KJ)
	log.Printf("Struct Change for T_kj is %v", T_jk)
	T_hat_double := make([][]kyber.Point, n)
	for i := 0; i < n; i++ {
		T_hat_double[i] = cryptolib.BatchCommit(CRS_for_t, T_jk[i], p)
	}
	log.Printf("Victor T_hat is %v", T_hat_double)

	S_jk := make([][]*cryptolib.PriPoly, n)
	S_jk = cryptolib.Poly_Struct_Switch(Batching_S_Share_Poly, B, n)
	log.Printf("Struct Change for S_kj is %v", S_jk)
	S_hat_double := make([][]kyber.Point, n)

	for i := 0; i < n; i++ {
		S_hat_double[i] = cryptolib.BatchCommit(CRS_for_s, S_jk[i], t)
	}
	log.Printf("Vector S_hat is %v", S_hat_double)

	//line 7  Generate Root Commitment C for B size Secrets
	S_hat := array_to_s_hat(S_hat_double)
	fmt.Println(S_hat)
	T_hat := array_to_s_hat(T_hat_double)
	fmt.Println(T_hat)
	// Calculate the leafs and then the whole merkle tree
	leafs := make([][]byte, (B + n*B))
	fmt.Println("n*B + 1", len(leafs))
	for i := 0; i < B; i++ {
		leafs[i] = cryptolib.GenHash(HashMerkle(R_hat[i]))
	}
	for i := B; i < (B + n*B); i++ {
		leafs[i] = cryptolib.GenHash(HashMerkle(S_hat[i-B]))
	}
	C_hash, Branches, idxResult, _ := GenerateVectorCommitment(leafs)
	fmt.Println(C_hash)

	//Calculating Y_value
	//[1,1,1]
	//[1,2,3]
	//[1,4,9]
	Y_value := make([][]kyber.Scalar, t+1)
	Y_value = GenerateEvaluationPoints(group, t+1, n)
	Y_value_tkj := make([][]kyber.Scalar, p+1)
	Y_value_tkj = GenerateEvaluationPoints(group, p+1, n)
	fmt.Println(Y_value)

	//line 8-9 Calculating BatchEval with PolyShare_S and Degree t
	//Get the coeffs of the PloyShare
	s_jk_value := cryptolib.Get_Poly_value(S_jk, t)
	fmt.Println(s_jk_value)
	//Let Y_S_k and Phi_S_k be the V and phi
	var Y_S_k [][]kyber.Scalar
	var Phi_S_k []PhiElement
	Y_S_k, Phi_S_k = BatchEval(CRS_bt, s_jk_value, Y_value, S_hat, t)
	Y_S_k = Switch_Row(Y_S_k)
	fmt.Println("V s_jk is", Y_S_k)
	fmt.Println("phi s_jk is", Phi_S_k)

	//line 9-10 Calculating BatchEval with PolyShare_T and Degree p
	//Get the coeffs of the PloyShare_T
	//===========================================================
	t_jk_value := cryptolib.Get_Poly_value(T_jk, p)
	fmt.Println(Batching_T_KJ)
	fmt.Println(t_jk_value)
	//Let Y_T_k and Phi_T_k be the V and phi
	var Y_T_k [][]kyber.Scalar
	var Phi_T_k []PhiElement
	Y_T_k, Phi_T_k = BatchEval(CRS_bp, t_jk_value, Y_value_tkj, T_hat, p)
	Y_T_k = Switch_Row(Y_T_k)
	fmt.Println("V is", Y_T_k)
	fmt.Println("phi is", Phi_T_k)

	//line 11 Sending message set_k to other nodes
	var AllSet []Batch_SetSend
	for i := 0; i < n; i++ {
		set_i := Batch_SetSend{
			C:         C_hash,
			branches:  Branches,
			idxresult: idxResult,
			R_hat:     R_hat,
			S_hat:     S_hat,
			Y_S_k:     Y_S_k[i],
			Phi_S_k:   Phi_S_k[i],
			Y_T_k:     Y_T_k[i],
			Phi_T_k:   Phi_T_k[i],
		}
		AllSet = append(AllSet, set_i)
	}

	//Y_value_echo := make([][]kyber.Scalar, t+1)
	//Y_value_echo = GenerateEvaluationPoints(group, t+1, n)
	//Y_value_tkj_echo := make([][]kyber.Scalar, p+1)
	//Y_value_tkj_echo = GenerateEvaluationPoints(group, p+1, n)
	//y_tmp := Switch_Row(Y_value_echo)
	//y_tmp_tkj := Switch_Row(Y_value_tkj_echo)
	//BatchVerifyEval(CRS_bt, S_hat, Y_S_k[0], y_tmp[0], Phi_S_k[0], t)
	//BatchVerifyEval(CRS_bp, T_hat, Y_T_k[0], y_tmp_tkj[0], Phi_T_k[0], p)

	//**************************************
	//*********This is for Echo stage*******
	//**************************************
	log.Println("**************************************")
	log.Println("**************Start Echo.*************")
	log.Println("**************************************")
	//line 12
	var AllInfo []Batch_SetEcho
	Y_value_echo := make([][]kyber.Scalar, t+1)
	Y_value_echo = GenerateEvaluationPoints(group, t+1, n)
	Y_value_tkj_echo := make([][]kyber.Scalar, p+1)
	Y_value_tkj_echo = GenerateEvaluationPoints(group, p+1, n)
	y_tmp := Switch_Row(Y_value_echo)
	y_tmp_tkj := Switch_Row(Y_value_tkj_echo)
	y_new := make([][]kyber.Scalar, n)
	Phi_new := make([]PhiElement, n)
	for i, set_i := range AllSet {
		//line 13-14

		if !BatchVerifyEval(CRS_bt, set_i.S_hat, set_i.Y_S_k, y_tmp[i], set_i.Phi_S_k, t) {
			log.Printf("[%v] Fatal to BatchVerifyEval for Echo (S_kj)", i)
			return
		}
		if !BatchVerifyEval(CRS_bp, T_hat, set_i.Y_T_k, y_tmp_tkj[i], set_i.Phi_T_k, p) {
			log.Printf("[%v] Fatal to BatchVerifyEval for Echo (T_kj)", i)
			return
		}

		// line 14
		for k := 0; k < (n*B + B); k++ {
			if !VerifyMerkleRoot(leafs[k], set_i.branches[k], set_i.idxresult[k], set_i.C) {
				fmt.Println("Echo Merkle Tree is wrong!")
				return
			}
		}
		fmt.Println("Echo Merkle tree is correct!")

		//line 15
		y_new[i] = set_i.Y_S_k
		Phi_new[i] = set_i.Phi_S_k

		//line 16
		infoIM := Batch_SetEcho{
			C:         set_i.C,
			branches:  Branches,
			idxresult: idxResult,
			R_hat:     set_i.R_hat,
			S_hat:     set_i.S_hat,
			Y_new:     y_new[i],
			Phi_new:   Phi_new[i],
		}
		AllInfo = append(AllInfo, infoIM)
	}
	log.Printf("Success verify all set send to each replica.\n\n")
	log.Printf("All Info for Rach Echo Message is : %v", AllInfo)

	//**************************************
	//*********This is for Ready stage******
	//**************************************
	log.Println("**************************************")
	log.Println("**************Start Ready.************")
	log.Println("**************************************")
	var ReadyInfo []Batch_SetReady
	for i := 0; i < n; i++ {
		infoMI := AllInfo[i]
		//line 18
		for j := 0; j < (B + n*B); j++ {
			if !VerifyMerkleRoot(leafs[j], infoMI.branches[j], infoMI.idxresult[j], infoMI.C) {
				fmt.Println("Ready Merkle Tree is wrong!")
				return
			}
		}
		fmt.Println("Ready Merkle tree is correct!")

		//line 19
		s_hat_array := back_to_array(infoMI.S_hat, n)
		fmt.Println("s_hat_array is", s_hat_array)
		s_hat := array_to_s_hat(s_hat_array)

		//line 20
		if !BatchVerifyEval(CRS_bt, s_hat, infoMI.Y_new, y_tmp[i], infoMI.Phi_new, t) {
			log.Printf("[%v] Fatal to BatchVerifyEval for Echo (T_kj)", i)
			return
		}

		//line 21-23
		//C sends to All parties
		infoIM := Batch_SetReady{
			C: infoMI.C,
		}
		ReadyInfo = append(ReadyInfo, infoIM)
	}
	//**************************************
	//********This is for Deliver stage*****
	//**************************************
	log.Println("**************************************")
	log.Println("*************Start Deliver.***********")
	log.Println("**************************************")
	//Wait until Pi receives t + 1 valid echo messages with C.
	//line 28 interpolate {Sji, j ∈ [1, B]} from these B(t + 1) valid echo messages
	AllShare := make([][]*share.PriShare, n)
	for i := 0; i < n; i++ {
		var SShare []*share.PriShare
		for j := 0; j < B; j++ {
			SShare = append(SShare, Batching_R_Ploy_Shares[j][i])
		}
		AllShare[i] = SShare
	}
	fmt.Println("AllShare are", AllShare)

	//**************************************
	//********This is for Recover stage*****
	//**************************************
	log.Println("**************************************")
	log.Println("*************Start recover.***********")
	log.Println("**************************************")
	simulateShare := make([][]*share.PriShare, B)
	//The reconstruction stage of BatchHaven, for node Pi and tag ID.d.
	for j := 0; j < B; j++ {
		for i := 0; i < n; i++ {
			simulateShare[j] = append(simulateShare[j], AllShare[i][j])
		}
		reRpoly, err := InterpolatePolynomial(g, simulateShare[j], thre_p, n)
		if err != nil {
			log.Printf("Fail to recover R poly.%v", err)
		}
		log.Printf("Recover poly R is %v", reRpoly)

		reSec, err := share.RecoverSecret(g, simulateShare[j], thre_p, n)
		if err != nil {
			log.Printf("Fail to recover secret.%v", err)
		}

		log.Printf("Recover batched secret is %v", reSec)
		log.Printf("Recover batched secret result:%v", reSec.Equal(batching_secrets[j]))
	}
	log.Println("**************************************")
	log.Println("************Succeed Recover.***********")
	log.Println("**************************************")
}

func array_to_s_hat(array [][]kyber.Point) []kyber.Point {
	s_hat := make([]kyber.Point, 0)
	for i := 0; i < len(array); i++ {
		temp := array[i]
		s_hat = append(s_hat, temp...)
	}
	return s_hat
}

func back_to_array(s_hat []kyber.Point, n int) [][]kyber.Point {
	s_hat_kj := make([][]kyber.Point, n)
	batch := len(s_hat) / n
	for i := 0; i < n; i++ {
		start := i * batch
		end := (i+1)*batch - 1
		for j := start; j <= end; j++ {
			s_hat_kj[i] = append(s_hat_kj[i], s_hat[j])
		}
	}
	return s_hat_kj
}

func HashMerkle(R kyber.Point) []byte {
	// Deserialize R to bytes
	C_bytes, _ := R.MarshalBinary()
	C_hash := cryptolib.GenHash(C_bytes)
	return C_hash
}

func Switch_Row(Value [][]kyber.Scalar) [][]kyber.Scalar {
	V_new := make([][]kyber.Scalar, len(Value[0]))
	for i := 0; i < len(Value[0]); i++ {
		y_tmp := make([]kyber.Scalar, len(Value))
		for j := 0; j < len(Value); j++ {
			y_tmp[j] = Value[j][i]
		}
		V_new[i] = y_tmp
	}
	return V_new
}

func GenerateEvaluationPoints(group kyber.Group, p int, n int) [][]kyber.Scalar {
	res := make([][]kyber.Scalar, p)
	for i := 0; i < p; i++ {
		res[i] = make([]kyber.Scalar, n)
	}

	for j := 0; j < n; j++ {
		x := group.Scalar().SetInt64(int64(j + 1))
		pow := group.Scalar().SetInt64(1)

		for i := 0; i < p; i++ {
			res[i][j] = pow.Clone()
			pow = group.Scalar().Mul(pow, x)
		}
	}

	return res
}
