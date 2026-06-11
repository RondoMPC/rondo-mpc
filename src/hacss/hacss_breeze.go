package hacss

import (
	"fmt"
	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/share"
	"go.dedis.ch/kyber/v3/util/key"
	"hacss/src/communication/sender"
	"hacss/src/logging"
	"hacss/src/message"
	"hacss/src/quorum"
	"hacss/src/utils"
	"log"
	"strconv"
	"time"
)

type BREEZEStatus int

const (
	Breeze_STATUS_share     BREEZEStatus = 0
	Breeze_STATUS_reply     BREEZEStatus = 1
	Breeze_STATUS_comfirm   BREEZEStatus = 2
	Breeze_STATUS_shared    BREEZEStatus = 2
	Breeze_STATUS_recovered BREEZEStatus = 3
)

var AllReceivedCerpk IntPointMap
var AllReceivedSign utils.IntByteMap
var sendReq utils.IntByteMap
var recoverReq utils.IntByteMap
var RecovePoly Int_BatchPolyMap
var Cost_breeze_Count_average Int_latency
var Cost utils.IntIntMapArr
var Cost_Recover_average Int_latency
var Batch_count utils.IntIntMapArr
var Secret IntIntScalr

func Handle_BREEZESend(m message.ReplicaMessage) {

	result, exist := rstatus.Get(m.Instance)
	if exist && result {
		return
	}
	// line 8  Upon receiving (ID.d,send,seti) from the dealer Pd for the first time:
	message := fmt.Sprintf("[%v] Handling send message from node %v", id, m.Source)
	logging.PrintLog(verbose, logging.NormalLog, message)

	// Init for Verification
	Y_value_echo := make([][]kyber.Scalar, p+1)
	Y_value_echo = GenerateEvaluationPoints_N(CRS_breeze_bt.G, p+1, n)
	y_tmp := Switch_Row(Y_value_echo)
	//line 9
	set_i := Deserialize_Breeze_SetSend(m.Payload)
	// line 9 Verify that BatchVerifyEval(crs, ˆR, yi,(i), ϕi, t) returns true.
	if !BatchVerifyEval(CRS_breeze_bt, set_i.R_hat, set_i.Y_k, y_tmp[id], set_i.Phi_k, p) {
		log.Printf("[%v] Fatal to BatchVerifyEval for R_k", id)
		return
	}

	// line 10 Verify that all entries of ˆR are in C.
	for k, wit := range set_i.R_Witness {
		var PolyCommit_data []byte
		commit := wit.PolyCommit
		PolyCommit_data, _ = commit.MarshalBinary()
		if !VerifyMerkleRoot(PolyCommit_data, wit.MerkleBranch, wit.MerkleIndex, set_i.C) {
			log.Printf("Replica Node[%v] Fatal to verify merkel root for Batched R_hash[%v]", id, k)
			return
		} //else {
		//log.Printf("==================================================================")
		//log.Printf("Replica Node[%v] Sucessfully verified merkel root for Batched R_hash[%v]", id, k)
		//log.Printf("==================================================================")
		//}
	}

	// store some metadata
	instancestatus.Insert(m.Instance, int(Breeze_STATUS_share))
	if !received.IsTrue(m.Instance) {
		receivedReq.Insert(m.Instance, m.Payload)
		receivedRoot.Insert(m.Instance, set_i.C)
		received.AddItem(m.Instance)
	}

	// line 11 Set flag1 ← true and create a digital signature σi for C.
	flag_1 = true
	public_key := key.NewKeyPair(group)
	Sign_for_C, err := Sign(group, public_key.Private, set_i.C)
	if err != nil {
		fmt.Printf("Couldn't sign msg: %s: %v\n", set_i.C, err)
	}
	// line 12 Send (ID.d,reply, σi) to dealer Pd. cerd = {σ1, σ2, σ3}
	infoIM := Breeze_Reply{
		C:      set_i.C,
		Sign:   Sign_for_C,        //Signature for C
		Public: public_key.Public, //Public Key for i-th Node
	}
	payload, err := infoIM.Serialize_Breeze_Reply()
	if SendReplyMessage(payload, m.Instance, id, m.Source) {
		log.Printf("Already send reply message from %v to dealer %v\n", id, m.Source)
	}
}

func Handle_BREEZEReply(m message.ReplicaMessage) {
	elock.Lock()
	result, exist := rstatus.Get(m.Instance)
	if exist && result {
		return
	}
	msg_1 := fmt.Sprintf("[%v] Handling Rely message from node %v", m.Instance, m.Source)
	logging.PrintLog(verbose, logging.NormalLog, msg_1)

	// line 13 If Pi is the dealer (i.e. Pi = Pd) then
	instancestatus.Insert(m.Instance, int(Breeze_STATUS_reply))
	// line 14 Let cer_i be the set of signatures received from other nodes, cer_i ← [⊥].
	set_i := Deserialize_Breeze_Reply(m.Payload)
	err := Verify(group, set_i.Public, set_i.C, set_i.Sign)
	if err != nil {
		log.Printf("Couldn't verify Node [%v]'s signature: [%v] \n for msg:'[%v]'. \n Error:[%v]", m.Source, set_i.Sign, set_i.C, err)
	} else {
		// line 15 Upon receiving (ID.d,reply, info j,i) from Pj for the first time:
		// line 16 If σj is a valid signature for C, then ceri ← ceri ∪ {σj}
		AllReceivedCerpk.Insert(int(m.Source), set_i.Public)
		AllReceivedSign.Insert(int(m.Source), set_i.Sign)
		elock.Unlock()
		//log.Println("Successfully verified Node", m.Source, "'s signature.")
	}

	//line 17 If |ceri| ≥ 2t + 1 then
	var cer_i = make([]kyber.Point, n)
	for k, v := range AllReceivedCerpk.GetAll() {
		cer_i[k] = v
	}
	var sign_i = make([][]byte, n)
	for k, v := range AllReceivedSign.GetAll() {
		sign_i[k] = v
	}
	Verified_sign := AllReceivedCerpk.GetCount()

	if Verified_sign >= quorum.SQuorumSize() {
		for j := 0; j < n; j++ {
			infoConfirm := Breeze_Comfirm{
				C:      set_i.C,
				Sign:   sign_i, //Signature for C
				Public: cer_i,  //Public Key for i-th Node
			}
			payload, _ := infoConfirm.Serialize_Breeze_Comfirm()
			msg := message.ReplicaMessage{
				Mtype:    message.BREEZE_CONFIRM,
				Instance: m.Instance,
				Source:   id,
				TS:       utils.MakeTimestamp(),
				Payload:  payload,
				Epoch:    epoch.Get(),
			}
			msgbyte, er := msg.Serialize()
			if er != nil {
				log.Fatalf("failed to serialize HACSS message")
			}
			// line 18 Send (ID.d, confirm, C, ceri) to all nodes
			sender.SendToNode(msgbyte, int64(j), message.BREEZE)
			// line 19 Output (ID.d, out,shared,seti).

		}
		start_time, _ := Breeze_Latency.GetValue(epoch.Get(), int(id))
		Cost_breeze = time.Since(start_time)
		value := Cost.GetValue(epoch.Get(), int(id))
		if value == epoch.Get() {
			return
		} else {
			Cost.InsertValue(epoch.Get(), int(id), epoch.Get())
			msg := "Dealer: Cost for instance [" + strconv.Itoa(m.Instance) + "] is [" + Cost_breeze.String() + "] for Epoch [" + strconv.Itoa(epoch.Get()) + "]"
			log.Println(msg)
			logging.PrintLog(true, logging.EvaluationLog, msg)
			instancestatus.Insert(m.Instance, int(Breeze_STATUS_shared))
			Share_latency.Insert(m.Instance, Cost_breeze)
			//Cost_breeze_Count_average.Insert(epoch.Get(), Cost_breeze)
			//exist2 := Cost.GetValue(19, int(id))
			//exist3 := Cost.GetValue(18, int(id))
			//if exist2 == 19 && exist3 == 18 {
			//	var time_count time.Duration
			//	for j := 4; j < 14; j++ {
			//		tmp, _ := Cost_breeze_Count_average.Get(j)
			//		time_count = time_count + tmp
			//	}
			//	avg_time := time_count / 10
			//	msg_avg := "Dealer: Cost Average for instance [" + strconv.Itoa(m.Instance) + "] from Epoch 5 to Epoch 15 is [" + avg_time.String() + "]"
			//	log.Println(msg_avg)
			//	logging.PrintLog(true, logging.EvaluationLog, msg_avg)
			//	//for i := 0; i < 20; i++ {
			//	//	cost.Delete(i)
			//	//	Cost_breeze_Count_average.Delete(i)
			//	//}
			//	return
			//}
			return
		}
	} else {
		//log.Println("Already Successfully verified", Verified_sign, "signatures.")
		return
	}

}

func Handle_BREEZECondirm(m message.ReplicaMessage) {
	elock.Lock()
	result, exist := rstatus.Get(m.Instance)
	if exist && result {
		return
	}
	msg_2 := fmt.Sprintf("[%v] Handling Condirm message from node %v", m.Instance, m.Source)
	logging.PrintLog(verbose, logging.NormalLog, msg_2)
	// line 21 If f lag1 = true then
	if flag_1 {
		set_i := Deserialize_Breeze_Confirm(m.Payload)
		instancestatus.Insert(int(m.Source), int(Breeze_STATUS_comfirm))
		for j := 0; j < len(set_i.Public); j++ {
			if set_i.Public[j] != nil && set_i.Sign[j] != nil {
				err := Verify(group, set_i.Public[j], set_i.C, set_i.Sign[j])
				if err != nil {
					fmt.Printf("Couldn't verify Node [%v]'s signature: [%v] \n for msg:'[%v]'. \n Error:[%v]", j, set_i.Sign, set_i.C, err)
					return
				} else {
					instancestatus.Insert(int(m.Source), int(Breeze_STATUS_shared))
					fmt.Println("Already successfully verified", j, " confirm messages.")
				}
			}
		}
	} else {
		log.Println("flag_1 isn't true")
		return
	}

	// line 22 Output (ID.d, out,shared,set_i)
	//start_time, _ := Breeze_Latency.Get(epoch.Get())
	//Cost_breeze = time.Since(start_time)
	exist1 := Cost.GetValue(epoch.Get(), int(m.Source))
	//Breeze_Latency.Delete(epoch.Get())

	elock.Unlock()
	if exist1 == epoch.Get() {
		return
	} else {
		Cost.InsertValue(epoch.Get(), int(m.Source), epoch.Get())
		//msg := "Non Dealer: Cost for instance [" + strconv.Itoa(m.Instance) + "] is [" + Cost_breeze.String() + "] for Epoch [" + strconv.Itoa(epoch.Get()) + "]"
		//log.Println(msg)
		//logging.PrintLog(true, logging.EvaluationLog, msg)
		//Cost_breeze_Count_average.Insert(epoch.Get(), Cost_breeze)
		//_, exist2 := Cost.Get(19)
		//_, exist3 := Cost.Get(18)
		//if exist2 && exist3 {
		//	var time_count time.Duration
		//	for j := 4; j < 14; j++ {
		//		tmp, _ := Cost_breeze_Count_average.Get(j)
		//		time_count = time_count + tmp
		//	}
		//	avg_time := time_count / 10
		//	msg_avg := "Non Dealer: Stable Cost Average for instance [" + strconv.Itoa(m.Instance) + "]  from Epoch 5 to Epoch 15 is [" + avg_time.String() + "]"
		//	log.Println(msg_avg)
		//	logging.PrintLog(true, logging.EvaluationLog, msg_avg)
		//	return
		//}

	}
}

func HandleBreezeReconstruct(m message.ReplicaMessage) {
	rlock.Lock()
	q := fmt.Sprintf("[%v] Handling reconstruct message from node %v", m.Instance, m.Source)
	logging.PrintLog(verbose, logging.NormalLog, q)
	set_i := Deserialize_Breeze_Recover(m.Payload)
	var PolyCommit_data []byte
	var tmp = set_i.R_Witness[set_i.idx]
	commit := tmp.PolyCommit
	PolyCommit_data, _ = commit.MarshalBinary()
	// Init for Verification
	Y_value_echo := make([][]kyber.Scalar, p+1)
	Y_value_echo = GenerateEvaluationPoints_N(CRS_breeze_bt.G, p+1, n)
	y_tmp := Switch_Row(Y_value_echo)
	var shares []*share.PriShare
	//product, _ := OpProduct(group, quorum.SQuorumSize(), n)

	//line 4, Algorithm 2
	if !VerifyMerkleRoot(PolyCommit_data, tmp.MerkleBranch, tmp.MerkleIndex, set_i.C) && BatchVerifyEval(CRS_breeze_bt, set_i.R_hat, set_i.Y_k, y_tmp[int(id)], set_i.Phi_k, p) {
		log.Printf("[%v] Fatal to verify vector commitment of Echo and BatchEval from  %v", m.Instance, m.Source)
		message := fmt.Sprintf("[%v] Fatal to verify vector commitment and BatchEval of Echo from  %v", m.Instance, m.Source)
		logging.PrintLog(verbose, logging.ErrorLog, message)
		return
	}

	//store the frag received from other replicas, i.e. Pi receive Sm(m) from Pm
	receivedReconstructFrag.Insert(set_i.idx, int(m.Source), set_i.R_k)
	//product, _ := share.OpProduct(group, thre_p, n)
	wtf, _ := Secret.GetValue(set_i.idx, m.Instance)
	//log.Printf("secret is [%v]:  %v", wtf, exist0)
	rlock.Unlock()
	if wtf != nil {
		return
	} else {
		//line 8, Algorithm 2
		//get frag from receivedReconstructFrag, and recover the polynomial R
		//now frags is a map[int]PolyResult, i.e. replicaID j corresponding poly result S_j(j)
		frags, exi := receivedReconstructFrag.Get(set_i.idx)
		if !exi {
			log.Printf("[%v]Fail to get reconstruct frags", m.Instance)
			return
		}

		var shares_tmp = make([]*share.PriShare, n)
		var received_n []int
		for k, v := range frags.GetAll() {
			shares_tmp[k] = v
			shares = append(shares, shares_tmp[k])
		}
		if len(shares) < quorum.SQuorumSize() {
			log.Printf("[%v]Not enough reconstruct frags", m.Instance)
			return
		}
		for i := 0; i < len(shares); i++ {
			tmp2 := shares[i].I
			received_n = append(received_n, tmp2+1)
		}
		product, _ := OpProduct_new(group, len(shares), received_n)
		reSec, err := RecoverSecretop(group, shares, len(shares), n, product)
		//reSec, err := share.RecoverSecret(g, shares, quorum.SQuorumSize(), n)
		if err != nil {
			log.Printf("[%v]Fail to recover secret. %v", m.Instance, err)
			return
			//log.Printf("All received Shares are", shares)
		}
		Secret.InsertValue(set_i.idx, m.Instance, reSec)
		msg_sre := "Node [" + strconv.Itoa(m.Instance) + "]'s " + strconv.Itoa(set_i.idx) + "-th" + " is " + reSec.String()
		log.Print(msg_sre)
		//logging.PrintLog(true, logging.EvaluationLog, msg_sre)
		Batch_count.InsertValue(set_i.idx, int(id), set_i.idx)
		start_time, _ := Recover_Latency.GetValue(set_i.idx, m.Instance)
		Cost_Recover = time.Since(start_time)
		//msg := "Node" + strconv.Itoa(int(id)) + ": Latency for instance for Reconstructing [" + strconv.Itoa(set_i.idx) + "] -th Secret is [" + Cost_Recover.String() + "]."
		Cost_Recover_average.Insert(set_i.idx, Cost_Recover)
		//log.Println(msg)
		//logging.PrintLog(true, logging.EvaluationLog, msg)
		Recover_status.InsertValue(set_i.idx, int(id), int(Breeze_STATUS_recovered))
		if Batch_count.GetValue(set_i.idx, int(id)) == B-1 && set_i.idx == B-1 {
			var time_count time.Duration
			for j := 0; j < B; j++ {
				tmp1, _ := Cost_Recover_average.Get(j)
				time_count = time_count + tmp1
			}
			//avg_time := float64(time_count) / float64(B) / 1000 / 1000
			//msg_avg := "Node" + strconv.Itoa(int(id)) + ": Average latency for instance for Reconstructing [" + strconv.Itoa(B) + "] Secrets is [" + strconv.FormatFloat(avg_time, 'f', 4, 64) + " ms]."
			//log.Println(msg_avg)
			//logging.PrintLog(true, logging.EvaluationLog, msg_avg)
			return
		}
	}

}

func SendReplyMessage(payload []byte, instanceid int, id int64, source int64) bool {

	msg := message.ReplicaMessage{
		Mtype:    message.BREEZE_REPLY,
		Instance: instanceid,
		Source:   id,
		TS:       utils.MakeTimestamp(),
		Payload:  payload,
		Epoch:    epoch.Get(),
	}
	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("failed to serialize HACSS message")
		return false
	} else {
		//lin 12 Send (ID.d,reply, σi) to dealer Pd. cerd = {σ1, σ2, σ3}
		sender.SendToNode(msgbyte, source, message.BREEZE)
		return true
	}
}

func Get_Share_latency(thisid int64) time.Duration {

	lat, _ := Share_latency.Get(int(thisid))
	return lat
}
