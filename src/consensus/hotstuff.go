package consensus

import (
	"bytes"
	"fmt"
	"hacss/src/communication"
	"hacss/src/communication/sender"
	"hacss/src/config"
	"hacss/src/cryptolib"
	"hacss/src/hacss"
	"hacss/src/logging"
	"hacss/src/message"
	pb "hacss/src/proto/communication"
	"hacss/src/quorum"
	"hacss/src/utils"
	"log"
	"strconv"
	"sync"
	"time"
)

/*all the parameter for hotstuff protocols*/
//var Sequence utils.IntValue  //current Sequence number
var curBlock message.QCBlock //recently voted block
var votedBlocks utils.IntByteMap
var lockedBlock message.QCBlock //locked block
var curHash utils.ByteValue     //current hash
var awaitingBlocks utils.IntByteMap
var awaitingDecision utils.IntByteMap
var awaitingDecisionCopy utils.IntByteMap
var vcAwaitingVotes utils.IntIntMap
var vcTime int64

var timer *time.Timer // timer for view changes

var cblock sync.Mutex
var vcblock sync.Mutex

// A replica will only send out messages of a step if it enters the previous step
var buffer utils.StringIntMap

// evaluation
var curOPS utils.IntValue
var totalOPS utils.IntValue
var beginTime int64
var lastTime int64
var clock sync.Mutex

func InitHotStuff(thisid int64) {
	buffer.Init()
	quorum.StartQuorum(n)

	Sequence.Init()
	votedBlocks.Init()
	awaitingBlocks.Init()
	awaitingDecision.Init()
	awaitingDecisionCopy.Init()
	Record_time.Init()
	SetView(0)

	cryptolib.StartECDSA(thisid)

	if config.EvalMode() > 0 {
		curOPS.Init()
		totalOPS.Init()
	}
}

func StartHotStuff(batch []pb.RawMessage) {
	seq := Increment()
	msg := message.HotStuffMessage{
		Mtype:  pb.MessageType_QC,
		Seq:    seq,
		Source: id,
		View:   LocalView(),
		OPS:    batch,
		TS:     utils.MakeTimestamp(),
		Num:    quorum.NSize(),
	}

	msg.QC = FetchBlockInfo(seq)
	tmphash := msg.GetMsgHash()
	msg.Hash = ObtainCurHash(tmphash, seq)
	curHash.Set(msg.Hash)
	awaitingBlocks.Insert(seq, msg.Hash)
	awaitingDecisionCopy.Insert(seq, msg.Hash)

	log.Printf("proposing block with height %d, awaiting %d", seq, awaitingDecisionCopy.GetLen())

	msgbyte, _ := msg.Serialize()
	request, _ := message.SerializeWithSignature(id, msgbyte)
	HandleQCByteMsg(request)
	sender.RBCByteBroadcast(msgbyte)
}

func FetchBlockInfo(seq int) []byte {
	if seq == 1 || curBlock.Height == 0 {
		return nil //return nil, representing initial block
	}
	var msg []byte
	var err error
	cblock.Lock()
	msg, err = curBlock.Serialize()
	cblock.Unlock()
	if err != nil {
		log.Printf("fail to serialize curblock")
		return []byte("")
	}

	return msg
}

func GetSeq() int {
	return Sequence.Get()
}

func Increment() int {
	return Sequence.Increment()
}

func UpdateSeq(seq int) {
	if seq > GetSeq() {
		Sequence.Set(seq)
	}
}

func GenHashOfTwoVal(input1 []byte, input2 []byte) []byte {
	tmp := make([][]byte, 2, 2)
	tmp[0] = input1
	tmp[1] = input2
	b := bytes.Join(tmp, []byte(""))
	return cryptolib.GenHash(b)
}

func ObtainCurHash(input []byte, seq int) []byte {
	var result []byte
	bh := GenHashOfTwoVal(utils.IntToBytes(seq), input)
	ch := curHash.Get()
	result = GenHashOfTwoVal(ch, bh)
	return result
}

/*
Get data from buffer and cache. Used for consensus status
*/
func GetBufferContent(key string, btype TypeOfBuffer) (ConsensusStatus, bool) {
	switch btype {
	case BUFFER:
		v, exist := buffer.Get(key)
		return ConsensusStatus(v), exist
	}
	return 0, false
}

/*
Update buffer and cache. Used for consensus status
*/
func UpdateBufferContent(key string, value ConsensusStatus, btype TypeOfBuffer) {
	switch btype {
	case BUFFER:
		buffer.Insert(key, int(value))
	}
}

/*
Delete buffer and cache. Used for consensus status
*/
func DeleteBuffer(key string, btype TypeOfBuffer) {
	switch btype {
	case BUFFER:
		buffer.Delete(key)
	}
}

func HandleQCByteMsg(inputMsg []byte) {

	tmp := message.DeserializeMessageWithSignature(inputMsg)
	input := tmp.Msg

	content := message.DeserializeHotStuffMessage(input)
	mtype := content.Mtype
	source := content.Source
	communication.SetLive(utils.Int64ToString(source))

	switch mtype {
	case pb.MessageType_QC:
		HandleNormalMsg(content)
	case pb.MessageType_QCREP:
		HandleNormalRepMsg(content)
	case pb.MessageType_VIEWCHANGE:
		HandleQCVCMessage(content, tmp)
	case pb.MessageType_NEWVIEW:
		HandleQCNewView(tmp.Msg)
	}
}

func rank(block message.QCBlock, blocktwo message.QCBlock) int {
	//log.Printf("blockview %v, two view %v, height %v, %v", block.View, blocktwo.View, block.Height, blocktwo.Height)
	if block.View < blocktwo.View {
		return -1
	}
	if block.Height < blocktwo.Height {
		return -1
	} else if block.Height == blocktwo.Height {
		return 0
	}
	return 1
}

func VerifyBlock(curSeq int, blockinfo message.QCBlock) bool {
	if curSeq == 1 {
		return true
	}

	if blockinfo.Height <= lockedBlock.Height {
		return true
	}

	if len(blockinfo.QC) < quorum.QuorumSize() { // blockinfo.View != LocalView()||
		return false
	}
	if !VerifyQC(blockinfo) {
		p := fmt.Sprintf("[QC] block signature %d not verified", blockinfo.Height)
		logging.PrintLog(true, logging.ErrorLog, p)
		return false
	}
	return true

}

func HandleNormalMsg(content message.HotStuffMessage) { //For replica to process proposals from the leader
	//nv := false
	hash := ""
	source := content.Source

	hash = utils.BytesToString(content.Hash)
	if config.EvalMode() > 0 {
		evaluation(len(content.OPS), content.Seq)
	}

	if vcTime > 0 {
		vcdTime := utils.MakeTimestamp()
		log.Printf("processing block height %v, %v ms", content.Seq, vcdTime-vcTime)
	}

	if content.OPS != nil {
		awaitingDecision.Insert(content.Seq, content.Hash)
		//dTime := utils.MakeTimestamp()
		//diff,_ := utils.Int64ToInt(dTime - cTime)
		//log.Printf("[%v] ++latency-1 for QCM %v ms", content.Seq, diff)
		if !Leader() {
			awaitingDecisionCopy.Insert(content.Seq, content.Hash)
		}
	}
	blockinfo := message.DeserializeQCBlock(content.QC)
	if !VerifyBlock(content.Seq, blockinfo) {
		log.Printf("[QC] HotStuff Block %d not verified", blockinfo.Height)
		p := fmt.Sprintf("[QC] HotStuff Block %d not verified", blockinfo.Height)
		logging.PrintLog(true, logging.ErrorLog, p)
		return
	}
	/*if content.OPS != nil{
		dTime := utils.MakeTimestamp()
		diff,_ := utils.Int64ToInt(dTime - cTime)
		log.Printf("[%v] ++latency-2 for QCM %v ms", content.Seq, diff)
	}*/
	p := fmt.Sprintf("[QC] HotStuff processing QC proposed at height %d", content.Seq)
	logging.PrintLog(verbose, logging.NormalLog, p)

	ProcessQCInfo(hash, blockinfo, content)
	msg := message.HotStuffMessage{
		Mtype:  pb.MessageType_QCREP,
		Source: id,
		View:   LocalView(),
		Hash:   content.Hash,
		Seq:    content.Seq,
	}

	sig := cryptolib.GenSig(id, content.Hash)
	msg.Sig = sig

	msgbyte, err := msg.Serialize()

	if err != nil {
		logging.PrintLog(true, logging.ErrorLog, "[QCMessage Error] Not able to serialize the message")
		return
	}

	msgwithsig, _ := message.SerializeWithSignature(id, msgbyte)

	if Leader() {
		HandleQCByteMsg(msgwithsig)
	}

	go sender.SendToNode(msgbyte, source, message.HotStuff)
}

func HandleQueue(ch string, ops []pb.RawMessage) {
	if Leader() {
		return
	}
	if queueHead.Get() != "" {
		//log.Printf("stop queue head %s", queueHead)
		queueHead.Set("")
		timer.Stop()
	}
}

func ProcessQCInfo(hash string, blockinfo message.QCBlock, content message.HotStuffMessage) {
	if blockinfo.PreHash != nil {
		lockedBlock = curBlock
		votedBlocks.Delete(curBlock.Height)
	}
	if !Leader() && blockinfo.Height > curBlock.Height {
		cblock.Lock()
		curBlock = blockinfo
		cblock.Unlock()
		curHash.Set(curBlock.Hash)
	}
	//if content.Seq%config.FetchBatchSize() == 0 && content.Seq < config.FetchBatchSize() {
	//	time_rondo := time.Now()
	//	Record_time.Insert(Seq/config.FetchBatchSize(), time_rondo)
	//}

	if content.Seq > 3 {
		//awaitingBlocks.Delete(content.Seq-3)
		awaitingDecision.Delete(content.Seq - 3)
		awaitingDecisionCopy.Delete(content.Seq - 3)
		if content.Seq >= config.FetchBatchSize()+config.FetchNSize() {
			log.Printf("Reconstruct Secret %d", content.Seq)
			if (content.Seq-config.FetchBatchSize()-config.FetchNSize())%(config.FetchBatchSize()+config.FetchNSize()) != 0 {
				//go hacss.Rondo_ReconstructMsg(content.Seq - config.FetchBatchSize())
				hacss.Rondo_Blitz_ReconstructMsg(content.Seq - config.FetchBatchSize() - config.FetchNSize())
			}
			if content.Seq > (config.FetchBatchSize()+config.FetchNSize()) && (content.Seq-config.FetchBatchSize()-config.FetchNSize())%(config.FetchBatchSize()+config.FetchNSize()) == 0 {
				var rondo_time time.Duration
				time_tmp, _ := Record_time.Get(content.Seq/(config.FetchBatchSize()+config.FetchNSize()) - 1)
				rondo_time = time.Since(time_tmp)
				share_time := hacss.Get_Share_latency(id)
				rondo_time = rondo_time + share_time
				tps := float64((config.FetchBatchSize() + config.FetchNSize())) / rondo_time.Minutes()
				string_tps := strconv.FormatFloat(tps, 'f', 4, 64)
				msg_rondo := "Node" + strconv.Itoa(int(id)) + ": Rondo Consensus and Recover latency for " + strconv.Itoa((config.FetchBatchSize() + config.FetchNSize())) + " Beacons is " + rondo_time.String() + "Throughput is " + string_tps + "Beacons/Minutes"
				log.Println(msg_rondo)
				logging.PrintLog(true, logging.EvaluationLog, msg_rondo)
				for {
					if hacss.Get_Recover_Status(content.Seq-(config.FetchBatchSize()-config.FetchNSize()), id) {
						break
					}
				}
			}

		}
		log.Printf("[!!!] Ready to output a value for height %d", content.Seq-3)
	}

	if curBlock.PrePreHash != nil {

		ch := utils.BytesToString(curBlock.PrePreHash)
		p := fmt.Sprintf("[QC] HotStuff deliver block at height %d", content.Seq-3)
		logging.PrintLog(verbose, logging.NormalLog, p)

		/*if vcTime >0 {
			vcdTime := utils.MakeTimestamp()
			log.Printf("deliver block height %v, %v ms", content.Seq-3, vcdTime - vcTime)
		}*/
		//log.Printf("***[%v] deliver request, curSeq %v", content.Seq-3, sequence.GetSeq())
		if config.EvalMode() == 0 {
			//todo deliver block
		} else {

		}

		if content.OPS != nil {
			go HandleQueue(ch, content.OPS)
		}
	} else {
		UpdateSeq(content.Seq)
	}
	//curStatus.Set(READY)
}

func HandleNormalRepMsg(content message.HotStuffMessage) {
	//startTime := utils.MakeTimestamp()

	h, exist := awaitingBlocks.Get(content.Seq)
	if exist && bytes.Compare(h, content.Hash) != 0 {
		p := fmt.Sprintf("[QC] hash not matching", content.Seq)
		logging.PrintLog(true, logging.ErrorLog, p)
		return
	}
	if !cryptolib.VerifySig(content.Source, content.Hash, content.Sig) {
		p := fmt.Sprintf("[QC] signature for QCRep with height %v not verified", content.Seq)
		logging.PrintLog(true, logging.ErrorLog, p)
		return
	}
	hash := utils.BytesToString(content.Hash)

	//qcrlock.Lock()
	v, _ := GetBufferContent(hash, BUFFER)
	if v == PREPARED {
		//qcrlock.Unlock()
		return
	}

	quorum.Add(content.Source, hash, content.Sig, quorum.PP)
	if quorum.CheckQuorum(hash, quorum.PP) {
		UpdateBufferContent(hash, PREPARED, BUFFER)
		//qcrlock.Unlock()

		cer_byte := quorum.FetchCer(hash)
		if cer_byte == nil {
			p := fmt.Sprintf("[QC] cannnot obtain certificate from cache for block %v", content.Seq)
			logging.PrintLog(verbose, logging.ErrorLog, p)
		}
		_, sigs, ids := message.DeserializeSignatures(cer_byte)

		qcblock := message.QCBlock{
			View:   LocalView(),
			Height: content.Seq,
			QC:     sigs,
			IDs:    ids,
			Hash:   content.Hash,
		}

		ph, any := awaitingBlocks.Get(content.Seq - 1)
		if any && ph != nil {
			qcblock.PreHash = ph
		}
		ph, any = awaitingBlocks.Get(content.Seq - 2)
		if any && ph != nil {
			qcblock.PrePreHash = ph
		}

		if content.Seq > curBlock.Height {
			cblock.Lock()
			curBlock = qcblock
			cblock.Unlock()
			curStatus.Set(READY)
		}
	}

}

// Get the throughput of the system
func evaluation(lenOPS int, seq int) {
	if lenOPS > 1 {
		//log.Printf("[Replica] evaluation mode with %d ops", lenOPS)
		var p = fmt.Sprintf("[Replica] evaluation mode with %d ops", lenOPS)
		logging.PrintLog(verbose, logging.EvaluationLog, p)
	}

	clock.Lock()
	defer clock.Unlock()
	val := curOPS.Get()
	if seq == 1 {
		beginTime = utils.MakeTimestamp()
		lastTime = beginTime
	}

	tval := totalOPS.Get()
	lenOPS = lenOPS //* 5
	tval = tval + lenOPS
	totalOPS.Set(tval)

	if val+lenOPS >= 1000 {
		curOPS.Set(0)
		var endTime = utils.MakeTimestamp()
		var throughput int
		lat, _ := utils.Int64ToInt(endTime - beginTime)
		if lat > 0 {
			throughput = 1000 * (val + lenOPS) / lat
		}

		log.Printf("[Replica] Processed %d (ops=%d, seq=%v) operations using %d ms. Throughput %d tx/s. ", tval, lenOPS, seq, lat, throughput)
		var p = fmt.Sprintf("[Replica] Processed %d operations using %d ms. Throughput %d tx/s", tval, lat, throughput)
		logging.PrintLog(true, logging.EvaluationLog, p)
		beginTime = endTime
		lastTime = beginTime
	} else {
		curOPS.Set(val + lenOPS)
	}
}
