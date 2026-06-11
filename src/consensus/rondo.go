package consensus

import (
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

var Seq int
var Record_time Int_time
var Sequence utils.IntValue

func InitRondo(thisid int64, mem string) {
	buffer.Init()
	quorum.StartQuorum(n)

	memqueue.Init()
	tmHost.Init()
	tmPort.Init()
	Record_time.Init()
	Sequence.Init()
	votedBlocks.Init()
	awaitingBlocks.Init()
	awaitingDecision.Init()
	awaitingDecisionCopy.Init()
	SetView(0)
	InitializeMembership()

	if mem == "1" {
		cryptolib.StartECDSA(-1)
	} else {
		cryptolib.StartECDSA(thisid)
	}

	config.SetHomeDir()

	if config.EvalMode() > 0 {
		curOPS.Init()
		totalOPS.Init()
	}
}

func HandleMembershipRequest(inputMsg []byte) {
	tmp := message.DeserializeMessageWithSignature(inputMsg)
	input := tmp.Msg

	content := message.DeserializeJoinMessage(input)
	mtype := content.Mtype
	source := content.Source
	memInfo := content.MInfo
	log.Printf("handling membership request from node %d, mtype %d", source, mtype)

	if !cryptolib.VerifyNewServer(memInfo.Key, input, tmp.Sig) {
		logging.PrintLog(true, logging.ErrorLog, "Not able to verify signature or information of the new node.")
		return
	}

	m := message.MemMessage{
		JMsg: content,
	}
	msgbyte, _ := m.Serialize()
	memqueue.Append(msgbyte)

}

func StartRondo(batch []pb.RawMessage) {
	Seq = Increment()
	msg := message.HotStuffMessage{
		Mtype:  pb.MessageType_QC,
		Seq:    Seq,
		Source: id,
		View:   LocalView(),
		OPS:    batch,
		TS:     utils.MakeTimestamp(),
		Num:    quorum.NSize(),
	}

	msg.QC = FetchBlockInfo(Seq)
	tmphash := msg.GetMsgHash()
	msg.Hash = ObtainCurHash(tmphash, Seq)
	curHash.Set(msg.Hash)
	awaitingBlocks.Insert(Seq, msg.Hash)
	awaitingDecisionCopy.Insert(Seq, msg.Hash)

	log.Printf("proposing block with height %d, awaiting %d", Seq, awaitingDecisionCopy.GetLen())

	if Seq%config.FetchBatchSize() == 0 {

		//hacss.SetEpoch(seq/config.FetchBatchSize() - 1)
		//hacss.Start_Breeze(int(id), nil)
		//for {
		//	if hacss.Get_Breezeshare_Status(id) {
		//		hacss.ClearStatus()
		//		break
		//	}
		//}
		time_rondo := time.Now()
		Record_time.Insert(Seq/config.FetchBatchSize(), time_rondo)
		log.Printf("****Beginning of an epoch. Should process membership request if any. Meanwhile, wait for VSS to complete!")
		if !memqueue.IsEmpty() {
			msg.MemOPS = memqueue.Grab()
			memqueue.Clear()
			UpdateTemMembershipInfo(msg.MemOPS)
			log.Printf("***tbd. We need more work")
		}
	}
	msgbyte, _ := msg.Serialize()
	request, _ := message.SerializeWithSignature(id, msgbyte)
	HandleQCByteMsg(request)
	sender.RBCByteBroadcast(msgbyte)
}
