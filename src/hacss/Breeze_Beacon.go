package hacss

import (
	"errors"
	"fmt"
	"hacss/src/cryptolib"
	"log"
	"math/rand"
	"sort"
	"time"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/share"
	"go.dedis.ch/kyber/v3/util/key"
)

// Breeze_Attempt 用于测试Breeze本地运行结果正确性，并与Hotstuff结合完成Beacon完全测试
func Breeze_Attempt() {
	// test algorithm 1 and algorithm 2
	B := 3          //define the batching size
	n := 4          //define the node number
	t := 1          //define parameter t
	thre_p := t + 1 //define parameter thre_t

	//Line1 - Line7 share phase
	//**************************************
	//*********This is for Share Phase*******
	//**************************************

	log.Println("**************************************")
	log.Println("**************Share Phase*************")
	log.Println("**************************************")
	// line 1 Upon receiving (ID.d, in,share, s1, · · · , sB), as a dealer (i.e., Pi = Pd):
	// Generate Batching Secrets  s1, · · · , sB
	Batched_secrets := make([]kyber.Scalar, B)
	for k := 0; k < B; k++ {
		secret := GenerateRandSecret(g, g.RandomStream())
		Batched_secrets[k] = secret
	}
	log.Printf("Secrets are %v", Batched_secrets)

	// line 2 For k ∈ [1, B], randomly choose a recovery polynomial Rk ∈ F[x] of degree t s.t. Rk(0) = sk.
	Batched_PolyR := make([]*cryptolib.PriPoly, B)
	for k := 0; k < B; k++ {
		Batched_PolyR[k] = GenerateRandPolynomial(g, thre_p, Batched_secrets[k], g.RandomStream())
		log.Printf("Poly R_B are %v", Batched_PolyR[k])
	}
	log.Printf("Poly R_B total are %v", Batched_PolyR)

	// line 3 Compute ˆR ← BatchCommit(crs, {Rk|k ∈ [1, B]}, t).
	CRS_new := cryptolib.GenerateCRS(t)
	R_hat_breeze := cryptolib.BatchCommit(CRS_new, Batched_PolyR, t)
	log.Printf("Batch_Commitment for R is %v", R_hat_breeze)

	// line 4 Compute C ← vCom( ˆR[1], · · · , ˆR[B])
	var data [][]byte
	//todo: serialize R_hat_commitment, and append to "data", mow a wrong way
	for _, v := range R_hat_breeze {
		tmp, err := v.MarshalBinary() //
		if err != nil {
			log.Printf("Commitment Serialize Err: %v", err)
		}
		data = append(data, tmp)
	}
	log.Printf("data is %v", data)
	C, branches, idxresult, suc := GenerateVectorCommitment(data)
	if !suc {
		log.Printf("Fail to get merkle branch when start HACSS for instance!")
		return
	}
	log.Printf("Vector commitment root is %v", C)
	var R_hat_witness []Witness_Breeze
	for i := 0; i < B; i++ {
		tmpWitness := Witness_Breeze{
			PolyCommit:   R_hat_breeze[i],
			MerkleBranch: branches[i],
			MerkleIndex:  idxresult[i],
		}
		R_hat_witness = append(R_hat_witness, tmpWitness)
	}

	// line 5  Compute (Y, Φ) ← BatchEval(crs, {Rk |k ∈ [1, B], j ∈ [1, n]}, ˆR,(1, . . . , n), t)
	// Generate Y(1,....n)
	Y_value := make([][]kyber.Scalar, t+1)
	Y_value = GenerateEvaluationPoints_N(CRS_new.Group, t+1, n)

	//Get the coeffs of the PloyShare
	R_poly_value := cryptolib.Get_Breeze_Poly_value(Batched_PolyR, t)
	fmt.Println(R_poly_value)
	//Let Y_S_k and Phi_S_k be the V and phi
	var Y_k [][]kyber.Scalar
	var Phi_k []PhiElement
	var CRS_bt CRS
	CRS_bt.G = CRS_new.Group
	CRS_bt.GVec = CRS_new.G[:t+1]
	CRS_bt.H = CRS_new.H
	Y_k, Phi_k = BatchEval(CRS_bt, R_poly_value, Y_value, R_hat_breeze, t)
	fmt.Println("len:", len(Y_value))
	fmt.Println("V s_jk is", Y_k)
	for i := 0; i < len(Phi_k); i++ {
		fmt.Println("phi s_jk is", Phi_k[i])
	}

	// line 6  For k ∈ [1, n], yk ← Y [:, k], ϕk ← Φ[k].
	Y_k = Switch_Row_Breeze(Y_k)

	// line 7  For k ∈ [1, n], send (ID.d,send,setk) to node Pk, where setk = {C, ˆR, yk, ϕk}.
	// Sending message set_k to other nodes
	var AllSet []Breeze_SetSend
	for i := 0; i < n; i++ {
		set_i := Breeze_SetSend{
			C:         C,
			R_hat:     R_hat_breeze,
			R_Witness: R_hat_witness,
			Y_k:       Y_k[i],
			Phi_k:     Phi_k[i],
		}
		AllSet = append(AllSet, set_i)
	}

	//Line8 - Line12 reply phase
	//**************************************
	//*********This is for Reply Phase*******
	//**************************************

	log.Println("**************************************")
	log.Println("**************Reply Phase*************")
	log.Println("**************************************")
	// line 8  Upon receiving (ID.d,send,seti) from the dealer Pd for the first time:
	var AllInfo_Reply []Breeze_Reply
	// Init for Verification
	Y_value_echo := make([][]kyber.Scalar, t+1)
	Y_value_echo = GenerateEvaluationPoints_N(CRS_bt.G, t+1, n)
	y_tmp := Switch_Row(Y_value_echo)

	for i, set_i := range AllSet {

		// line 9 Verify that BatchVerifyEval(crs, ˆR, yi,(i), ϕi, t) returns true.
		if !BatchVerifyEval(CRS_bt, set_i.R_hat, set_i.Y_k, y_tmp[i], set_i.Phi_k, t) {
			log.Printf("[%v] Fatal to BatchVerifyEval for R_k", i)
			return
		}

		// line 10 Verify that all entries of ˆR are in C.
		for k, wit := range set_i.R_Witness {
			var PolyCommit_data []byte
			commit := wit.PolyCommit
			PolyCommit_data, _ = commit.MarshalBinary()
			if !VerifyMerkleRoot(PolyCommit_data, wit.MerkleBranch, wit.MerkleIndex, set_i.C) {
				log.Printf("Replica Node[%v] Fatal to verify merkel root for Batched R_hash[%v]", i, k)
				return
			} else {
				log.Printf("==================================================================")
				log.Printf("Replica Node[%v] Sucessfully verified merkel root for Batched R_hash[%v]", i, k)
				log.Printf("==================================================================")
			}
		}

		// line 11 Set flag1 ← true and create a digital signature σi for C.
		public_key := key.NewKeyPair(group)
		Sign_for_C, err := Sign(group, public_key.Private, set_i.C)
		if err != nil {
			// fmt.Println("Couldn't sign msg: %s: %v", set_i.C, err)
		}

		// line 12 Send (ID.d,reply, σi) to dealer Pd. cerd = {σ1, σ2, σ3}
		infoIM := Breeze_Reply{
			C:      set_i.C,
			Sign:   Sign_for_C,        //Signature for C
			Public: public_key.Public, //Public Key for i-th Node
		}
		AllInfo_Reply = append(AllInfo_Reply, infoIM)
	}

	//Line13 - Line22 reply phase
	//**************************************
	//*********This is for Reply Phase*******
	//**************************************

	log.Println("**************************************")
	log.Println("**************Confirm Phase***********")
	log.Println("**************************************")
	// line 13 If Pi is the dealer (i.e. Pi = Pd) then
	var AllInfo_Comfirm []Breeze_Comfirm
	// line 14 Let cer_i be the set of signatures received from other nodes, cer_i ← [⊥].
	var cer_i [][]byte
	var PK_i []kyber.Point
	for i, set_i := range AllInfo_Reply {

		// line 15 Upon receiving (ID.d,reply, info j,i) from Pj for the first time:
		// line 16 If σj is a valid signature for C, then ceri ← ceri ∪ {σj}
		err := Verify(group, set_i.Public, set_i.C, set_i.Sign)
		if err != nil {
			fmt.Printf("Couldn't verify Node [%v]'s signature: [%v] \n for msg:'[%v]'. \n Error:[%v]", i, set_i.Sign, set_i.C, err)
		} else {
			cer_i = append(cer_i, set_i.Sign)
			PK_i = append(PK_i, set_i.Public)
			fmt.Println("Successfully verified Node", i, "'s signature.")
			fmt.Println("Already successfully verified ", len(cer_i), "signatures.")
		}

		//line 17 If |ceri| ≥ 2t + 1 then
		Verified_sign := len(cer_i)
		if Verified_sign >= (2*t + 1) {
			for j := 0; j < n; j++ {
				infoIM := Breeze_Comfirm{
					C:      set_i.C,
					Sign:   cer_i, //Signature for C
					Public: PK_i,  //Public Key for i-th Node
				}
				AllInfo_Comfirm = append(AllInfo_Comfirm, infoIM)
			}
			// line 18 Send (ID.d, confirm, C, ceri) to all nodes
			fmt.Println("Dealer has received", Verified_sign, "Correct reply messages and sends confirm message to all nodes.")
			// line 19 Output (ID.d, out,shared,seti).
			set_d := Breeze_SetSend{
				C:         AllSet[0].C,
				R_hat:     AllSet[0].R_hat,
				R_Witness: AllSet[0].R_Witness,
				Y_k:       AllSet[0].Y_k,
				Phi_k:     AllSet[0].Phi_k,
			}
			fmt.Println("Dealer Output shared message for set_i.", set_d)
			break
		}
	}
	// Pi isn't the dealer then
	// line 20 Upon receiving (ID.d, confirm, C, cer_d) from Pd for the first time, where cer_d is a valid certificate for C
	for i, set_i := range AllInfo_Comfirm {
		// line 21 If f lag1 = true then
		for j := 0; j < len(set_i.Public); j++ {

			err := Verify(group, set_i.Public[j], set_i.C, set_i.Sign[j])
			if err != nil {
				fmt.Printf("Couldn't verify Node [%v]'s signature: [%v] \n for msg:'[%v]'. \n Error:[%v]", j, set_i.Sign, set_i.C, err)
				break
			} else {
				fmt.Println("Already successfully verified", j, "signatures.")
			}
		}
		// line 22 Output (ID.d, out,shared,set_i)
		ouput_i := Breeze_SetSend{
			C:         AllSet[i].C,
			R_hat:     AllSet[i].R_hat,
			R_Witness: AllSet[i].R_Witness,
			Y_k:       AllSet[i].Y_k,
			Phi_k:     AllSet[i].Phi_k,
		}
		fmt.Println("Node", i, "Output shared message for set_i.", ouput_i)
		if ParVerify(set_i.Sign, set_i.Public, AllSet[i], CRS_bt, y_tmp[i], t) {
			fmt.Println("ParVerify Correct for Node", i)
		} else {
			fmt.Println("Fail to ParVerify for Node", i)
		}
	}

	//**************************************
	//*******This is for Recover Phase******
	//**************************************

	log.Println("**************************************")
	log.Println("**************Recover Phase***********")
	log.Println("**************************************")
	// line 1 - Upon receiving (ID.d, in,reconstruct, idx, R_idx[i]):
	rand.Seed(time.Now().UnixNano())
	var idx = rand.Intn(B)
	Batched_R_Ploy_Shares := make([][]*share.PriShare, B)
	for k := 0; k < B; k++ {
		RPloyShares := cryptolib.GenRPloyShares(Batched_PolyR[k], n) //compute Rk(1)--Rk(n)
		Batched_R_Ploy_Shares[k] = RPloyShares
	}
	var simulateShare []*share.PriShare
	var AllInfo_Recover []Breeze_Recover_share
	// Each node Pi may hold the shares {Rk(i)|k ∈ [1, B]} as the partial output of the sharing stage
	// line 2 - Send (ID.d, reconstruct-share, C, ˆR[idx], yi[idx], ϕi[idx]) to node Pj , for j ∈ [1, n]
	for i := 0; i < n; i++ {
		var Batched_Shares []*share.PriShare
		for j := 0; j < B; j++ {
			tmp := &share.PriShare{
				I: i,
				V: AllSet[i].Y_k[j],
			}
			Batched_Shares = append(Batched_Shares, tmp)
		}
		recover_i := Breeze_Recover_share{
			C:         AllSet[i].C,
			R_hat:     AllSet[i].R_hat,
			R_Witness: AllSet[i].R_Witness,
			Y_k:       AllSet[i].Y_k,
			Phi_k:     AllSet[i].Phi_k,
			idx:       idx,
			R_k:       Batched_Shares[idx],
		}
		AllInfo_Recover = append(AllInfo_Recover, recover_i)
	}

	// line 3 - Upon receiving (ID.d, reconstruct-share, C, ˆR[idx], ym[idx], ϕm[idx]) from node Pm:
	//product, _ := OpProduct(group, thre_p, n)
	var n_array = make([]int, thre_p)
	for i := 0; i < thre_p; i++ {
		n_array[i] = i + 1
	}
	product, _ := OpProduct_new(group, thre_p, n_array)
	for i, set_i := range AllInfo_Recover {
		var PolyCommit_data []byte
		var tmp = set_i.R_Witness[set_i.idx]
		commit := tmp.PolyCommit
		PolyCommit_data, _ = commit.MarshalBinary()
		// line 4 - If ˆR[idx] is in C and BatchVerifyEval(crs, ˆR[idx], ym[idx],(m), ϕm[idx], t) returns true then
		if VerifyMerkleRoot(PolyCommit_data, tmp.MerkleBranch, tmp.MerkleIndex, set_i.C) && BatchVerifyEval(CRS_bt, set_i.R_hat, set_i.Y_k, y_tmp[i], set_i.Phi_k, t) {
			simulateShare = append(simulateShare, set_i.R_k)
			log.Printf("Node [%v]: Correct for [%v]-th Secret Share", i, set_i.idx)
			// line 5 - If t + 1 valid reconstruct-share messages with the same C are received then
			if len(simulateShare) >= t+1 {
				// line 6: - Interpolate R[idx] from the t + 1 valid points.
				log.Printf("Received Shares are %v", simulateShare)
				reRpoly, err := InterpolatePolynomial(group, simulateShare, thre_p, n)
				if err != nil {
					log.Printf("Fail to recover R poly.%v", err)
				}
				log.Printf("Recover poly R is %v", reRpoly)
				// line 7 - Output (ID.d, out,reconstructed, R[idx](0))
				reSec, err := RecoverSecretop(group, simulateShare, thre_p, n, product)
				//reSec, err := share.RecoverSecret(group, simulateShare, thre_p, n)
				log.Printf("Recover batched secret is %v", reSec)
				log.Printf("Recover batched secret result:%v", reSec.Equal(Batched_secrets[set_i.idx]))
			}
		} else {
			log.Printf("Replica Node[%v] Fatal to verify [%v]-th Secret Share", i, set_i.idx)
			break
		}

	}

}

func Breeze_with_Serialize() {
	// test algorithm 1 and algorithm 2
	B := 3          //define the batching size
	n := 7          //define the node number
	t := 2          //define parameter t
	thre_p := t + 1 //define parameter thre_t
	CRS_breeze = cryptolib.GenerateCRS(t)

	//Line1 - Line7 share phase
	//**************************************
	//*********This is for Share Phase*******
	//**************************************

	log.Println("**************************************")
	log.Println("**************Share Phase*************")
	log.Println("**************************************")
	// line 1 Upon receiving (ID.d, in,share, s1, · · · , sB), as a dealer (i.e., Pi = Pd):
	// Generate Batching Secrets  s1, · · · , sB
	Batched_secrets := make([]kyber.Scalar, B)
	for k := 0; k < B; k++ {
		secret := GenerateRandSecret(g, g.RandomStream())
		Batched_secrets[k] = secret
	}
	log.Printf("Secrets are %v", Batched_secrets)

	// line 2 For k ∈ [1, B], randomly choose a recovery polynomial Rk ∈ F[x] of degree t s.t. Rk(0) = sk.
	Batched_PolyR := make([]*cryptolib.PriPoly, B)
	for k := 0; k < B; k++ {
		Batched_PolyR[k] = GenerateRandPolynomial(g, thre_p, Batched_secrets[k], g.RandomStream())
		log.Printf("Poly R_B are %v", Batched_PolyR[k])
	}
	log.Printf("Poly R_B total are %v", Batched_PolyR)

	// line 3 Compute ˆR ← BatchCommit(crs, {Rk|k ∈ [1, B]}, t).
	var CRS_new cryptolib.Common_Reference_String
	CRS_new.Group = CRS_breeze.Group
	CRS_new.G = CRS_breeze.G
	CRS_new.H = CRS_breeze.H
	R_hat_breeze := cryptolib.BatchCommit(CRS_new, Batched_PolyR, t)
	log.Printf("Batch_Commitment for R is %v", R_hat_breeze)

	// line 4 Compute C ← vCom( ˆR[1], · · · , ˆR[B])
	var data [][]byte
	//todo: serialize R_hat_commitment, and append to "data", mow a wrong way
	for _, v := range R_hat_breeze {
		tmp, err := v.MarshalBinary() //
		if err != nil {
			log.Printf("Commitment Serialize Err: %v", err)
		}
		data = append(data, tmp)
	}
	log.Printf("data is %v", data)
	C, branches, idxresult, suc := GenerateVectorCommitment(data)
	if !suc {
		log.Printf("Fail to get merkle branch when start HACSS for instance!")
		return
	}
	log.Printf("Vector commitment root is %v", C)
	var R_hat_witness []Witness_Breeze
	for i := 0; i < B; i++ {
		tmpWitness := Witness_Breeze{
			PolyCommit:   R_hat_breeze[i],
			MerkleBranch: branches[i],
			MerkleIndex:  idxresult[i],
		}
		R_hat_witness = append(R_hat_witness, tmpWitness)
	}

	// line 5  Compute (Y, Φ) ← BatchEval(crs, {Rk |k ∈ [1, B], j ∈ [1, n]}, ˆR,(1, . . . , n), t)
	// Generate Y(1,....n)
	Y_value := make([][]kyber.Scalar, t+1)
	Y_value = GenerateEvaluationPoints_N(CRS_new.Group, t+1, n)

	//Get the coeffs of the PloyShare
	R_poly_value := cryptolib.Get_Breeze_Poly_value(Batched_PolyR, t)
	fmt.Println(R_poly_value)
	//Let Y_S_k and Phi_S_k be the V and phi
	var Y_k [][]kyber.Scalar
	var Phi_k []PhiElement
	var CRS_bt CRS
	CRS_bt.G = CRS_breeze.Group
	CRS_bt.GVec = CRS_breeze.G[:t+1]
	CRS_bt.H = CRS_breeze.H
	Y_k, Phi_k = BatchEval(CRS_bt, R_poly_value, Y_value, R_hat_breeze, t)
	fmt.Println("len:", len(Phi_k[0].IProof))
	fmt.Println("V s_jk is", Y_k)
	for i := 0; i < len(Phi_k); i++ {
		fmt.Println("phi s_jk is", Phi_k[i])
	}

	// line 6  For k ∈ [1, n], yk ← Y [:, k], ϕk ← Φ[k].
	Y_k = Switch_Row_Breeze(Y_k)

	// line 7  For k ∈ [1, n], send (ID.d,send,setk) to node Pk, where setk = {C, ˆR, yk, ϕk}.
	// Sending message set_k to other nodes
	var AllSet [][]byte
	for i := 0; i < n; i++ {
		set_i := Breeze_SetSend{
			C:         C,
			R_hat:     R_hat_breeze,
			R_Witness: R_hat_witness,
			Y_k:       Y_k[i],
			Phi_k:     Phi_k[i],
		}
		tmpByte, err := set_i.Serialize_Breeze_SetSend()
		if err != nil {
			log.Printf("Fail to serialize setSend %d: %v", i, err)
			return
		}
		AllSet = append(AllSet, tmpByte)
	}

	//Line8 - Line12 reply phase
	//**************************************
	//*********This is for Reply Phase*******
	//**************************************

	log.Println("**************************************")
	log.Println("**************Reply Phase*************")
	log.Println("**************************************")
	// line 8  Upon receiving (ID.d,send,seti) from the dealer Pd for the first time:
	var AllInfo_Reply_Bytes [][]byte
	// Init for Verification
	Y_value_echo := make([][]kyber.Scalar, t+1)
	Y_value_echo = GenerateEvaluationPoints_N(CRS_bt.G, t+1, n)
	y_tmp := Switch_Row(Y_value_echo)

	for i, set_i_byte := range AllSet {

		set_i := Deserialize_Breeze_SetSend(set_i_byte)
		// line 9 Verify that BatchVerifyEval(crs, ˆR, yi,(i), ϕi, t) returns true.
		// log.Printf("set_i.Phi_k", set_i.Phi_k)
		if !BatchVerifyEval(CRS_bt, set_i.R_hat, set_i.Y_k, y_tmp[i], set_i.Phi_k, t) {
			log.Printf("[%v] Fatal to BatchVerifyEval for R_k", i)
			return
		}

		// line 10 Verify that all entries of ˆR are in C.
		for k, wit := range set_i.R_Witness {
			var PolyCommit_data []byte
			commit := wit.PolyCommit
			PolyCommit_data, _ = commit.MarshalBinary()
			if !VerifyMerkleRoot(PolyCommit_data, wit.MerkleBranch, wit.MerkleIndex, set_i.C) {
				log.Printf("Replica Node[%v] Fatal to verify merkel root for Batched R_hash[%v]", i, k)
				return
			} else {
				log.Printf("==================================================================")
				log.Printf("Replica Node[%v] Sucessfully verified merkel root for Batched R_hash[%v]", i, k)
				log.Printf("==================================================================")
			}
		}

		// line 11 Set flag1 ← true and create a digital signature σi for C.
		public_key := key.NewKeyPair(group)
		Sign_for_C, err := Sign(group, public_key.Private, set_i.C)
		if err != nil {
			// fmt.Println("Couldn't sign msg: %s: %v", set_i.C, err)
		}

		// line 12 Send (ID.d,reply, σi) to dealer Pd. cerd = {σ1, σ2, σ3}
		infoIM := Breeze_Reply{
			C:      set_i.C,
			Sign:   Sign_for_C,        //Signature for C
			Public: public_key.Public, //Public Key for i-th Node
		}
		tmpByte, err := infoIM.Serialize_Breeze_Reply()
		if err != nil {
			log.Printf("Fail to serialize setSend %d: %v", i, err)
			return
		}
		AllInfo_Reply_Bytes = append(AllInfo_Reply_Bytes, tmpByte)
	}
	//Line13 - Line22 reply phase
	//**************************************
	//*********This is for Reply Phase*******
	//**************************************

	log.Println("**************************************")
	log.Println("**************Confirm Phase***********")
	log.Println("**************************************")
	// line 13 If Pi is the dealer (i.e. Pi = Pd) then
	var AllInfo_Comfirm [][]byte
	// line 14 Let cer_i be the set of signatures received from other nodes, cer_i ← [⊥].
	var cer_i [][]byte
	var PK_i []kyber.Point
	for i, set_i_byte := range AllInfo_Reply_Bytes {
		set_i := Deserialize_Breeze_Reply(set_i_byte)
		// line 15 Upon receiving (ID.d,reply, info j,i) from Pj for the first time:
		// line 16 If σj is a valid signature for C, then ceri ← ceri ∪ {σj}
		err := Verify(group, set_i.Public, set_i.C, set_i.Sign)
		if err != nil {
			fmt.Printf("Couldn't verify Node [%v]'s signature: [%v] \n for msg:'[%v]'. \n Error:[%v]", i, set_i.Sign, set_i.C, err)
		} else {
			cer_i = append(cer_i, set_i.Sign)
			PK_i = append(PK_i, set_i.Public)
			fmt.Println("Successfully verified Node", i, "'s signature.")
			fmt.Println("Already successfully verified ", len(cer_i), "signatures.")
		}

		//line 17 If |ceri| ≥ 2t + 1 then
		Verified_sign := len(cer_i)
		if Verified_sign >= (2*t + 1) {
			for j := 0; j < n; j++ {
				infoIM := Breeze_Comfirm{
					C:      set_i.C,
					Sign:   cer_i, //Signature for C
					Public: PK_i,  //Public Key for i-th Node
				}
				payload, _ := infoIM.Serialize_Breeze_Comfirm()
				AllInfo_Comfirm = append(AllInfo_Comfirm, payload)
			}
			// line 18 Send (ID.d, confirm, C, ceri) to all nodes
			fmt.Println("Dealer has received", Verified_sign, "Correct reply messages and sends confirm message to all nodes.")
			// line 19 Output (ID.d, out,shared,seti).
			sendReq.Init()
			sendReq.Insert(0, AllSet[0])
			Allset_Dealer_byte, _ := sendReq.Get(0)
			Allset_Dealer := Deserialize_Breeze_SetSend(Allset_Dealer_byte)
			set_d := Breeze_SetSend{
				C:         Allset_Dealer.C,
				R_hat:     Allset_Dealer.R_hat,
				R_Witness: Allset_Dealer.R_Witness,
				Y_k:       Allset_Dealer.Y_k,
				Phi_k:     Allset_Dealer.Phi_k,
			}
			fmt.Println("Dealer Output shared message for set_i.", set_d)
			break
		}
	}
	// Pi isn't the dealer then
	// line 20 Upon receiving (ID.d, confirm, C, cer_d) from Pd for the first time, where cer_d is a valid certificate for C
	for i, set_i_bytes := range AllInfo_Comfirm {
		set_i := Deserialize_Breeze_Confirm(set_i_bytes)
		// line 21 If f lag1 = true then
		for j := 0; j < len(set_i.Public); j++ {

			err := Verify(group, set_i.Public[j], set_i.C, set_i.Sign[j])
			if err != nil {
				fmt.Printf("Couldn't verify Node [%v]'s signature: [%v] \n for msg:'[%v]'. \n Error:[%v]", j, set_i.Sign, set_i.C, err)
				break
			} else {
				fmt.Println("Already successfully verified", j, "signatures.")
			}
		}
		// line 22 Output (ID.d, out,shared,set_i)
		receivedReq.Init()
		receivedReq.Insert(0, AllSet[i])
		Allset_byte, _ := receivedReq.Get(0)
		Allset_i := Deserialize_Breeze_SetSend(Allset_byte)
		ouput_i := Breeze_SetSend{
			C:         Allset_i.C,
			R_hat:     Allset_i.R_hat,
			R_Witness: Allset_i.R_Witness,
			Y_k:       Allset_i.Y_k,
			Phi_k:     Allset_i.Phi_k,
		}
		fmt.Println("Node", i, "Output shared message for set_i.", ouput_i)
		if ParVerify(set_i.Sign, set_i.Public, Allset_i, CRS_bt, y_tmp[i], t) {
			fmt.Println("ParVerify Correct for Node", i)
		} else {
			fmt.Println("Fail to ParVerify for Node", i)
		}
	}

}

func ParVerify_sign(cer_d [][]byte, pk_i []kyber.Point, set_i Breeze_SetSend) bool {
	for i := 0; i < len(pk_i); i++ {
		err := Verify(group, pk_i[i], set_i.C, cer_d[i])
		if err != nil {
			// fmt.Printf("Couldn't verify Node [%v]'s signature: [%v] \n for msg:'[%v]'. \n Error:[%v]", i, err)
			break
		}
	}
	return true
}

// ParVerify implement
func ParVerify(cer_d [][]byte, pk_i []kyber.Point, set_i Breeze_SetSend, crs CRS, y_value []kyber.Scalar, t int) bool {
	// line 23: - If cerd is a valid certificate for C and C = seti.C and BatchVerifyEval(crs, ˆR, yk,(i), ϕi, t) then
	if ParVerify_sign(cer_d, pk_i, set_i) && BatchVerifyEval(crs, set_i.R_hat, set_i.Y_k, y_value, set_i.Phi_k, t) {
		// line 24: - Output true. //the partial output is validated
		return true
	} else {
		// line 25: - Output false.
		return false
	}
}

func Switch_Row_Breeze(Value [][]kyber.Scalar) [][]kyber.Scalar {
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

func GenerateEvaluationPoints_N(group kyber.Group, p int, n int) [][]kyber.Scalar {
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

func OpProduct(g kyber.Group, t, n int) ([]kyber.Scalar, error) {
	x := make([]kyber.Scalar, t)
	for i := 0; i < len(x); i++ {
		x[i] = g.Scalar().SetInt64(int64(i + 1))
	}
	//fmt.Println("x", x)
	var result = make([]kyber.Scalar, len(x))
	if len(x) < t {
		return nil, errors.New("share: not enough shares to recover secret")
	}
	num := g.Scalar()
	den := g.Scalar()

	for i, xi := range x {
		num.One()
		den.One()
		for j, xj := range x {
			if i == j {
				continue
			}
			num = g.Scalar().Mul(num, xj)
			den = g.Scalar().Mul(den, g.Scalar().Sub(xj, xi))
		}
		result[i] = g.Scalar().Div(num, den)
	}
	return result, nil
}

func OpProduct_new(g kyber.Group, t int, count []int) ([]kyber.Scalar, error) {
	x := make([]kyber.Scalar, len(count))
	for i := 0; i < len(x); i++ {
		tmp := count[i]
		x[i] = g.Scalar().SetInt64(int64(tmp))
	}
	//fmt.Println("x", x)
	var result = make([]kyber.Scalar, len(x))
	if len(x) < t {
		return nil, errors.New("share: not enough shares to recover secret")
	}
	num := g.Scalar()
	den := g.Scalar()

	for i, xi := range x {
		num.One()
		den.One()
		for j, xj := range x {
			if i == j {
				continue
			}
			num = g.Scalar().Mul(num, xj)
			den = g.Scalar().Mul(den, g.Scalar().Sub(xj, xi))
		}
		result[i] = g.Scalar().Div(num, den)
	}
	return result, nil
}

type byIndexScalar []*share.PriShare

func (s byIndexScalar) Len() int           { return len(s) }
func (s byIndexScalar) Swap(i, j int)      { s[i], s[j] = s[j], s[i] }
func (s byIndexScalar) Less(i, j int) bool { return s[i].I < s[j].I }

// xyScalar returns the list of (x_i, y_i) pairs indexed. The first map returned
// is the list of x_i and the second map is the list of y_i, both indexed in
// their respective map at index i.
func xyScalar(g kyber.Group, shares []*share.PriShare, t, n int) (map[int]kyber.Scalar, map[int]kyber.Scalar) {
	// we are sorting first the shares since the shares may be unrelated for
	// some applications. In this case, all participants needs to interpolate on
	// the exact same order shares.
	sorted := make([]*share.PriShare, 0, n)
	for _, share := range shares {
		if share != nil {
			sorted = append(sorted, share)
		}
	}
	sort.Sort(byIndexScalar(sorted))

	x := make(map[int]kyber.Scalar)
	y := make(map[int]kyber.Scalar)
	for _, s := range sorted {
		if s == nil || s.V == nil || s.I < 0 {
			continue
		}
		idx := s.I
		x[idx] = g.Scalar().SetInt64(int64(idx + 1))
		y[idx] = s.V
		if len(x) == t {
			break
		}
	}
	return x, y
}

func RecoverSecretop(g kyber.Group, shares []*share.PriShare, t, n int, product []kyber.Scalar) (kyber.Scalar, error) {
	x, y := xyScalar(g, shares, t, n)
	//log.Println("y is ", y)
	acc := g.Scalar().Zero()
	tmp := g.Scalar()
	for i := 0; i < len(x); i++ {
		//log.Println("len of x", len(x))
		yi := y[shares[i].I]
		acc.Add(acc, tmp.Mul(yi, product[i]))
	}
	return acc, nil
}
