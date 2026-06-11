package hacss

import (
	"fmt"
	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/group/edwards25519"
	"go.dedis.ch/kyber/v3/share"
	"hacss/src/communication/sender"
	"hacss/src/config"
	"hacss/src/cryptolib"
	"hacss/src/logging"
	"hacss/src/message"
	"hacss/src/quorum"
	"hacss/src/utils"
	"log"
	"time"
)

var B int // B Define the Batch Size of Secrets
var group = edwards25519.NewBlakeSHA256Ed25519()
var p int
var thre_p int
var CRS_breeze cryptolib.Common_Reference_String
var CRS_breeze_bt CRS
var flag_1 bool
var Start_breeze time.Time
var Cost_breeze time.Duration
var Breeze_Latency IntInt_time
var Cost_Recover time.Duration
var Recover_Latency IntInt_time
var Recover_status utils.IntIntMapArr
var Share_latency Int_latency

func Start_Breeze(instanceid int, input []byte) {
	elock.Lock()
	Start_breeze = time.Now()
	Breeze_Latency.InsertValue(epoch.Get(), instanceid, Start_breeze)
	elock.Unlock()
	log.Printf("Starting Breeze %v for epoch %v\n", instanceid, epoch.Get())
	pl := fmt.Sprintf("[%v] Starting Breeze for epoch %v", instanceid, epoch.Get())
	logging.PrintLog(verbose, logging.NormalLog, pl)

	// line 1 Upon receiving (ID.d, in,share, s1, · · · , sB), as a dealer (i.e., Pi = Pd):
	// Generate Batching Secrets  s1, · · · , sB
	Batched_secrets := make([]kyber.Scalar, B)
	for k := 0; k < B; k++ {
		secret := GenerateRandSecret(g, g.RandomStream())
		Batched_secrets[k] = secret
	}
	//log.Printf("Secrets are %v", Batched_secrets)

	// line 2 For k ∈ [1, B], randomly choose a recovery polynomial Rk ∈ F[x] of degree t s.t. Rk(0) = sk.
	Batched_PolyR := make([]*cryptolib.PriPoly, B)
	for k := 0; k < B; k++ {
		Batched_PolyR[k] = GenerateRandPolynomial(g, thre_p, Batched_secrets[k], g.RandomStream())
		//log.Printf("Poly R_B are %v", Batched_PolyR[k])
	}
	RecovePoly.Insert(instanceid, Batched_PolyR)
	//log.Printf("Poly R_B total are %v", Batched_PolyR)

	// line 3 Compute ˆR ← BatchCommit(crs, {Rk|k ∈ [1, B]}, t).
	R_hat_breeze := cryptolib.BatchCommit(CRS_breeze, Batched_PolyR, p)
	//log.Printf("Batch_Commitment for R is %v", R_hat_breeze)

	// line 4 Compute C ← vCom( ˆR[1], · · · , ˆR[B])
	var data_breeze [][]byte
	//todo: serialize R_hat_commitment, and append to "data", mow a wrong way
	for _, v := range R_hat_breeze {
		tmp, err := v.MarshalBinary() //
		if err != nil {
			log.Printf("Commitment Serialize Err: %v", err)
		}
		data_breeze = append(data_breeze, tmp)
	}
	//log.Printf("data is %v", data_breeze)
	C, branches, idxresult, suc := GenerateVectorCommitment(data_breeze)
	if !suc {
		log.Printf("Fail to get merkle branch when start HACSS for instance!")
		return
	}
	//log.Printf("Vector commitment root is %v", C)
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
	Y_value := make([][]kyber.Scalar, p+1)
	Y_value = GenerateEvaluationPoints_N(CRS_breeze.Group, p+1, n)

	//Get the coeffs of the PloyShare
	R_poly_value := cryptolib.Get_Breeze_Poly_value(Batched_PolyR, p)
	//log.Println(R_poly_value)

	//Let Y_S_k and Phi_S_k be the V and phi
	var Y_k [][]kyber.Scalar
	var Phi_k []PhiElement
	Y_k, Phi_k = BatchEval(CRS_breeze_bt, R_poly_value, Y_value, R_hat_breeze, p)
	//log.Println("len:", len(Y_value))
	//log.Println("V s_jk is", Y_k)
	//for i := 0; i < len(Phi_k); i++ {
	//	log.Println("phi s_jk is", Phi_k[i])
	//}

	// line 6  For k ∈ [1, n], yk ← Y [:, k], ϕk ← Φ[k].
	Y_k = Switch_Row_Breeze(Y_k)

	// line 7  For k ∈ [1, n], send (ID.d,send,setk) to node Pk, where setk = {C, ˆR, yk, ϕk}.
	// Sending message set_k to other nodes
	for i := 0; i < n; i++ {
		set_i := Breeze_SetSend{
			C:         C,
			R_hat:     R_hat_breeze,
			R_Witness: R_hat_witness,
			Y_k:       Y_k[i],
			Phi_k:     Phi_k[i],
		}
		payload, _ := set_i.Serialize_Breeze_SetSend()
		msg := message.ReplicaMessage{
			Mtype:    message.BREEZE_SHARE,
			Instance: instanceid,
			Source:   id,
			TS:       utils.MakeTimestamp(),
			Payload:  payload,
			Epoch:    epoch.Get(),
		}
		msgbyte, err := msg.Serialize()
		if err != nil {
			log.Fatalf("failed to serialize HACSS message")
		}
		if i == int(id) {
			sendReq.Insert(instanceid, payload)
		} else {
			recoverReq.Insert(instanceid, payload)
		}
		//Broadcast each element to corresponding replica.
		sender.SendToNode(msgbyte, int64(i), message.BREEZE)
	}
}

func HandleBreezeMsg(inputMsg []byte) {

	tmp := message.DeserializeMessageWithSignature(inputMsg)
	t := make([]byte, len(tmp.Msg))
	copy(t, tmp.Msg)
	input := cryptolib.CBCDecrypterAES(t)
	content := message.DeserializeReplicaMessage(input)
	mtype := content.Mtype

	if !cryptolib.VerifyMAC(content.Source, tmp.Msg, tmp.Sig) {
		log.Printf("[Authentication Error] The MAC of hacss message has not been verified.")
		return
	}

	log.Printf("Handling message from Node-[%v], type %v", content.Source, mtype)

	switch mtype {
	case message.BREEZE_SHARE:
		Handle_BREEZESend(content)
	case message.BREEZE_REPLY:
		Handle_BREEZEReply(content)
	case message.BREEZE_CONFIRM:
		Handle_BREEZECondirm(content)
	case message.BREEZE_RECONSTRUCT:
		HandleBreezeReconstruct(content)
	default:
		log.Printf("not supported")
	}
}

// HandleBreeze_ReconstructMsg [Testing]-Client broadcast the commitment and share to other replicas.
func HandleBreeze_ReconstructMsg(inputMsg []byte) {
	elock.Lock()

	rawMessage := message.DeserializeMessageWithSignature(inputMsg)
	m := message.DeserializeClient_Reover_Request(rawMessage.Msg)
	instanceID := utils.BytesToInt(m.OP)
	idx := m.B
	log.Printf("Handling reconstruct request for instance %v", instanceID)
	Start_recover := time.Now()
	Recover_Latency.InsertValue(idx, instanceID, Start_recover)
	elock.Unlock()

	var recoverset_byte []byte
	if instanceID != int(id) {
		recoverset_byte, _ = receivedReq.Get(instanceID)
	} else {
		recoverset_byte, _ = sendReq.Get(instanceID)
	}

	//line 1 to 3, Algorithm 2
	recoveryset := Deserialize_Breeze_SetSend(recoverset_byte)
	var Batched_Shares []*share.PriShare
	for i := 0; i < B; i++ {
		tmp := &share.PriShare{
			I: int(id),
			V: recoveryset.Y_k[i],
		}
		Batched_Shares = append(Batched_Shares, tmp)
	}
	//Batch_idx_share := &share.PriShare{
	//	I: int(id),
	//	V: recoveryset.Y_k[idx],
	//}

	// Each node Pi may hold the shares {Rk(i)|k ∈ [1, B]} as the partial output of the sharing stage
	// line 2 - Send (ID.d, reconstruct-share, C, ˆR[idx], yi[idx], ϕi[idx]) to node Pj , for j ∈ [1, n]
	for i := 0; i < n; i++ {
		recover_i := Breeze_Recover_share{
			C:         recoveryset.C,
			R_hat:     recoveryset.R_hat,
			R_Witness: recoveryset.R_Witness,
			Y_k:       recoveryset.Y_k,
			Phi_k:     recoveryset.Phi_k,
			idx:       idx,
			R_k:       Batched_Shares[idx],
		}
		payload, _ := recover_i.Serialize_Breeze_Recover()
		msg := message.ReplicaMessage{
			Mtype:    message.BREEZE_RECONSTRUCT,
			Instance: instanceID,
			Source:   id,
			TS:       utils.MakeTimestamp(),
			Payload:  payload,
			Epoch:    epoch.Get(),
		}
		msgbyte, er := msg.Serialize()
		if er != nil {
			log.Fatalf("failed to serialize HACSS message")
		}
		sender.SendToNode(msgbyte, int64(i), message.BREEZE)
	}
}

// Rondo_ReconstructMsg broadcast the commitment and share to other replicas.
func Rondo_ReconstructMsg(inputMsg int) {
	elock.Lock()

	instanceID := int(id)
	idx := inputMsg
	log.Printf("Handling reconstruct request for instance %v", instanceID)
	Start_recover := time.Now()
	Recover_Latency.InsertValue(idx, instanceID, Start_recover)
	elock.Unlock()

	var recoverset_byte []byte
	if instanceID != int(id) {
		recoverset_byte, _ = receivedReq.Get(instanceID)
	} else {
		recoverset_byte, _ = sendReq.Get(instanceID)
	}

	//line 1 to 3, Algorithm 2
	recoveryset := Deserialize_Breeze_SetSend(recoverset_byte)
	var Batched_Shares []*share.PriShare
	for i := 0; i < B; i++ {
		tmp := &share.PriShare{
			I: int(id),
			V: recoveryset.Y_k[i],
		}
		Batched_Shares = append(Batched_Shares, tmp)
	}
	//Batch_idx_share := &share.PriShare{
	//	I: int(id),
	//	V: recoveryset.Y_k[idx],
	//}

	// Each node Pi may hold the shares {Rk(i)|k ∈ [1, B]} as the partial output of the sharing stage
	// line 2 - Send (ID.d, reconstruct-share, C, ˆR[idx], yi[idx], ϕi[idx]) to node Pj , for j ∈ [1, n]
	for i := 0; i < n; i++ {
		recover_i := Breeze_Recover_share{
			C:         recoveryset.C,
			R_hat:     recoveryset.R_hat,
			R_Witness: recoveryset.R_Witness,
			Y_k:       recoveryset.Y_k,
			Phi_k:     recoveryset.Phi_k,
			idx:       idx,
			R_k:       Batched_Shares[idx],
		}
		payload, _ := recover_i.Serialize_Breeze_Recover()
		msg := message.ReplicaMessage{
			Mtype:    message.BREEZE_RECONSTRUCT,
			Instance: instanceID,
			Source:   id,
			TS:       utils.MakeTimestamp(),
			Payload:  payload,
			Epoch:    epoch.Get(),
		}
		msgbyte, er := msg.Serialize()
		if er != nil {
			log.Fatalf("failed to serialize HACSS message")
		}
		sender.SendToNode(msgbyte, int64(i), message.BREEZE)
	}
}

func InitBreeze(thisid int64, numNodes int, BatchSize int, ver bool) {
	id = thisid
	n = numNodes
	B = BatchSize
	verbose = ver
	flag_1 = false
	quorum.StartQuorum(n)
	t := quorum.FSize() //define it

	if config.ThresholdMode() == int(LowThreshold) {
		p = t          //define it
		thre_p = p + 1 //define it
	} else if config.ThresholdMode() == int(HighThreshold) {
		p = 2 * t      //define it
		thre_p = p + 1 //define it
	}
	CRS_breeze = cryptolib.GenerateCRS(p)
	CRS_breeze_bt.G = CRS_breeze.Group
	CRS_breeze_bt.GVec = CRS_breeze.G[:p+1]
	CRS_breeze_bt.H = CRS_breeze.H
	//log.Printf("ini rstatus %v",rstatus.GetAll())
	rstatus.Init()
	instancestatus.Init()
	cachestatus.Init()
	receivedReq.Init()
	received.Init()
	sendReq.Init()
	recoverReq.Init()

	recoverShare.Init()
	recoverSk.Init()
	recoverPk.Init()
	AllReceivedCerpk.Init()
	AllReceivedSign.Init()
	RecovePoly.Init()

	receivedRoot.Init()
	receivedG.Init()
	receivedFrag.Init()
	receivedReconstructFrag.Init()
	//receivedBranch.Init()
	Cost_breeze_Count_average.Init()
	epoch.Init()
	Cost.Init()
	Breeze_Latency.Init()
	Cost_Recover_average.Init()
	Batch_count.Init()
	Recover_Latency.Init()
	Secret.Init()
	Recover_status.Init()
	Share_latency.Init()
}

func ClearStatus() {
	for i := 0; i < n; i++ {
		instancestatus.Delete(i)
		//cachestatus.Delete(i)
		//receivedReq.Delete(i)
		//sendReq.Delete(i)
		//recoverReq.Delete(i)
		//recoverShare.Delete(i)
		AllReceivedCerpk.Delete(i)
		AllReceivedSign.Delete(i)
		//RecovePoly.Delete(i)
		//receivedRoot.Delete(i)
		//receivedG.Delete(i)
		//receivedFrag.Delete(i)
		//receivedReconstructFrag.Delete(i)
	}

}
func Clear_Reconstruct() {
	for i := 0; i < B; i++ {
		Batch_count.Delete(i)
		Secret.Delete(i)
	}
}

func Get_Breezeshare_Status(thisid int64) bool {
	result, exist2 := rstatus.Get(int(thisid))
	if exist2 && result {
		return false
	}
	stats, _ := instancestatus.Get(int(thisid))
	if stats == int(Breeze_STATUS_shared) {
		return true
	} else {
		return false
	}
}

func Get_Recover_Status(round int, thisid int64) bool {
	result, exist2 := rstatus.Get(int(thisid))
	if exist2 && result {
		return false
	}
	stats := Recover_status.GetValue(round, int(thisid))
	if stats == int(Breeze_STATUS_recovered) {
		return true
	} else {
		return false
	}
}
