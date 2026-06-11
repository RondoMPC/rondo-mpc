package consensus

import (
	"fmt"
	"hacss/src/communication/sender"
	"hacss/src/config"
	"hacss/src/cryptolib"
	"hacss/src/logging"
	"hacss/src/message"
	pb "hacss/src/proto/communication"
	"hacss/src/quorum"
	"hacss/src/utils"
	"log"
	"time"
)

var view int
var leader bool
var endorser bool

const UintSize = 32 << (^uint(0) >> 32 & 1)

//ID of the leader according to the view number
func LeaderID(view int) int {
	return LeaderDyMem(view)
}

func LeaderDyMem(view int) int {
	if config.FetchNumReplicas() == 0 {
		time.Sleep(time.Duration(5) * time.Millisecond)
	}
	if config.FetchNumReplicas() == 0 {
		logging.PrintLog(true, logging.ErrorLog, "Failed to get a correct leader according to the view number")
		return 0
	}
	return view % config.FetchNumReplicas()
}

func Endorser() bool {
	return endorser
}

// Check whether this node is the leader
func Leader() bool {
	return leader
}

// Set up leader status, returns true if this node is the leader
func SetLeader(input bool) {
	leader = input
}

// Return view number
func LocalView() int {
	return view
}

// Set view number
func SetView(v int) {
	view = v

	tmp, _ := utils.Int64ToInt(id)
	if LeaderID(v) == tmp {
		leader = true
	} else {
		leader = false
	}
}

// Start view change by sending a VIEWCHANGE message
func StartViewChange() {
	if curStatus.Get() == VIEWCHANGE {
		return
	}

	curStatus.Set(VIEWCHANGE)

	view = view + 1
	//log.Printf("Starting view change for view %v", view)
	HotStuffStartVC()

}

func HotStuffStartVC() {
	log.Printf("hostuff start vc %v", LocalView())
	vcTime = utils.MakeTimestamp()

	curStatus.Set(VIEWCHANGE)

	msg := message.HotStuffMessage{
		Mtype:  pb.MessageType_VIEWCHANGE,
		Source: id,
		View:   LocalView(),
		TS:     utils.MakeTimestamp(),
		Num:    quorum.NSize(),
	}

	msg.Seq = curBlock.Height
	blockbyte, _ := curBlock.Serialize()
	msg.PreHash = blockbyte
	awaitingBlocks.Init()
	awaitingDecision.Init()
	awaitingDecisionCopy.Init()

	msgbyte, err := msg.Serialize()

	if err != nil {
		logging.PrintLog(true, logging.ErrorLog, "[QCVCMessage Error] Not able to serialize the message")
		return
	}

	curLeader := LeaderID(LocalView())
	cl := utils.IntToInt64(curLeader)
	p := fmt.Sprintf("[QC] starting view change to view %d sending qc-vc to %d", LocalView(), cl)
	logging.PrintLog(verbose, logging.NormalLog, p)

	sender.SendToNode(msgbyte, cl, message.HotStuff)
}

func VerifyQC(qc message.QCBlock) bool {
	if qc.Hash == nil {
		return true
	}

	if len(qc.QC) != len(qc.IDs) || len(qc.QC) == 0 {
		return false
	}

	//log.Printf("--[%v] length of QC %v", qc.Height, len(qc.QC))

	//t1 := utils.MakeTimestamp()
	for i := 0; i < len(qc.QC); i++ {
		if !cryptolib.VerifySig(qc.IDs[i], qc.Hash, qc.QC[i]) {
			p := fmt.Sprintf("signature not verified for height %v, source %v", qc.Height, qc.IDs[i])
			logging.PrintLog(true, logging.ErrorLog, p)
			return true
		}
	}
	//t2 := utils.MakeTimestamp()
	//log.Printf("time for verify QC %v", t2-t1)
	//log.Printf("[%v] signature verified ", qc.Height)
	return true
}

func HandleQCVCMessage(content message.HotStuffMessage, vcm message.MessageWithSignature) { //For new leader to collect vc messages. Todo: double check VC rules @QC

	if content.View != LocalView() && content.View != LocalView()+1 {
		p := fmt.Sprintf("[QC] Handle view change to view %d from %v, local view %d", content.View, content.Source, LocalView())
		logging.PrintLog(true, logging.ErrorLog, p)
		return
	}
	tmp, _ := utils.Int64ToInt(id)
	if LeaderID(content.View) != tmp {
		return
	}

	cb := message.DeserializeQCBlock(content.PreHash)

	if !VerifyQC(cb) {
		log.Printf("qc not verified in QCVC %v", content.View)
		return
	}

	if cb.Hash != nil && cb.Height >= curBlock.Height {
		curBlock = cb
		UpdateSeq(cb.Height)
		vs, _ := vcAwaitingVotes.Get(content.View)
		if cb.Height > vs {
			vcAwaitingVotes.Delete(content.View)
		}
	}

	//quorum.Add(content.Source, hash, content.PreHash, quorum.PP, content.View)

	quorum.AddToIntBuffer(content.View, content.Source, vcm, quorum.VC)

	//if quorum.CheckQuorum(hash, content.View, quorum.PP) {
	hash := utils.BytesToString(cryptolib.GenHash(utils.IntToBytes(content.View)))
	vcblock.Lock()
	v, _ := GetBufferContent(hash, BUFFER)
	if v == PREPARED {
		vcblock.Unlock()
		return
	}

	if curStatus.Get() == READY {
		vcblock.Unlock()
		return
	}

	if quorum.CheckIntQuorum(content.View, quorum.VC) {
		SetView(content.View)
		UpdateBufferContent(hash, PREPARED, BUFFER)

		curStatus.Set(READY)
		//timer.Stop()
		//HandleCachedMsg()
		go RequestMonitor()
	}
	vcblock.Unlock()
}

func StartQCNewView() {

	V := quorum.GetVCMsgs(view, quorum.VC)

	o := GetQCOpsfromV(V, false)

	msg := message.ViewChangeMessage{
		Mtype:  pb.MessageType_NEWVIEW,
		View:   view,
		Source: id,
		V:      quorum.GetVCMsgs(view, quorum.VC),
		O:      o,
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		p := fmt.Sprintf("[View Change Error] Not able to serialize NEW-VIEW message: %v", err)
		logging.PrintLog(true, logging.ErrorLog, p)
	} else {
		sender.RBCByteBroadcast(msgbyte)
	}
	go RequestMonitor()
	//storage.ClearInMemoryStoreVC(lastSeq, Leader()) //Clear in memory data for view
}

func GetQCOpsfromV(VV []message.MessageWithSignature, verify bool) map[int]message.MessageWithSignature {
	o := make(map[int]message.MessageWithSignature)
	min := 1<<(UintSize-1) - 1 // set min to inifinity
	max := 0

	for i := 0; i < len(VV); i++ {
		V := message.DeserializeViewChangeMessage(VV[i].Msg)
		pCer := V.P
		for k, v := range pCer {
			msgs := v.GetMsgs()[0]
			bl := message.DeserializeQCBlock(msgs)
			//log.Printf("k %v, height %v, hash %s", k, bl.Height, bl.Hash)
			_, exist := o[k]
			if exist {
				continue
			}
			if !VerifyQC(bl) {
				continue
			}
			if k < min {
				min = k
			}
			if k > max {
				max = k
			}

			tmpmsg := message.HotStuffMessage{
				Mtype:   pb.MessageType_QC,
				Seq:     k,
				Source:  id,
				View:    view,
				Hash:    bl.Hash,
				PreHash: msgs,
			}
			op := message.CreateMessageWithSig(tmpmsg)

			o[k] = op
		}

	}

	return o
}

func HandleQCNewView(rawmsg []byte) {
	vcm := message.DeserializeViewChangeMessage(rawmsg)

	nlID, _ := utils.Int64ToInt(id)
	if LeaderID(vcm.View) == nlID {
		p := fmt.Sprintf("[View Change] Replica %d becomes leader", id)
		logging.PrintLog(verbose, logging.NormalLog, p)
		leader = true
	} else {
		leader = false
	}

	curStatus.Set(READY)
	//timer.Stop()
	OPS := vcm.O
	for k, rm := range OPS {
		msg, err := rm.Serialize()
		if err != nil {
			p := fmt.Sprintf("[New View Error] Serialize the PRE-PREPARE message of OPS in the NEW-VIEW message failed: %v", err)
			logging.PrintLog(true, logging.ErrorLog, p)
		}

		p := fmt.Sprintf("[New View] handle PP from new view, seq = %d", k)
		logging.PrintLog(verbose, logging.NormalLog, p)

		HandleQCByteMsg(msg)
	}
}
