package apid1

import (
	"fmt"
	"log"
	"reti/src/aba/cobalt"
	"reti/src/broadcast/ra1"
	"reti/src/communication/sender"
	"reti/src/cryptolib"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"time"
)

var id int64
var n int
var verbose bool
var epoch utils.IntValue
var exitproof utils.IntBoolMap
var sleepTimerValue int

var dispersestatus utils.IntSetMap   // 自己在某epoch下分散的消息被哪些id回复完成过
var finalstatus utils.IntBoolMap     // 自己是否对instianceid的apid已经做出delver
var decidedvalue utils.IntByteMap    // 自己对instanceid的apid deliver的结果
var forwardnilstatus utils.IntSetMap // 关于instanceid的FORWARD收到为nil的id

var RAIsstart utils.IntBoolMap  // ra是否已经开始/发过echo
var ABAIsstart utils.IntBoolMap // aba是否已经开始
var breakdownStart utils.IntIntMap
var breakdownRADone utils.IntIntMap
var breakdownABADone utils.IntIntMap
var cachedMsg utils.IntBytesMap

func init() {
	cachedMsg.Init()
}

func DisperseRepStatus(e int) int { // 自己在某epoch下分散的消息被哪些id回复完成过，数目
	v := dispersestatus.Get(localInstanceForEpoch(e))
	return len(v)
}

func QueryStatus(instanceid int) bool { // 自己是否对instianceid的apid已经做出delver
	v, exist := finalstatus.Get(instanceid)
	return exist && v
}

func QueryValue(instanceid int) []byte { // 自己对instanceid的apid deliver的结果
	v, exi := decidedvalue.Get(instanceid)
	if exi {
		return v
	}
	return nil
}

func QueryRAIsStart(instanceid int) bool { // 查询广播实例是否已经开始
	v, exist := RAIsstart.Get(instanceid)
	return v && exist
}

func QueryABAIsStart(instanceid int) bool { // 查询aba是否已经开始
	v, exist := ABAIsstart.Get(instanceid)
	return v && exist
}

func epochFromInstance(instanceid int) int {
	if n <= 0 {
		return epoch.Get()
	}
	return instanceid / n
}

func localInstanceForEpoch(e int) int {
	if n <= 0 {
		return e
	}
	return e*n + int(id)
}

func Startdisperse(instanceid int, input []byte) {
	msgEpoch := epochFromInstance(instanceid)
	inputSummary := message.FormatClientInput(input)
	log.Printf("starting apid1-disperse-phase epoch %v, instanceid %v, input %s", msgEpoch, instanceid, inputSummary)
	p := fmt.Sprintf("starting apid1-disperse-phase epoch %v, instanceid %v, input %s", msgEpoch, instanceid, inputSummary)
	logging.PrintLog(verbose, logging.NormalLog, p)

	v := input
	sig := cryptolib.GenSig(id, input)
	payload := VstructToBytes(Vstruct{v, sig})

	msg := message.ReplicaMessage{
		Mtype:    message.APID_SEND,
		Instance: instanceid,
		Source:   id,
		TS:       utils.MakeTimestamp(),
		Payload:  payload,
		Epoch:    msgEpoch,
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("failed to serialize APID_SEND message")
	}
	//log.Printf("sending message APID_SEND")
	sender.MACBroadcast(msgbyte, message.APID)
}

func HandleAPIDMsg(inputMsg []byte) {
	tmp := message.DeserializeMessageWithSignature(inputMsg) // 解序列化
	input := tmp.Msg
	content := message.DeserializeReplicaMessage(input)

	if !cryptolib.VerifyMAC(content.Source, tmp.Msg, tmp.Sig) {
		log.Printf("HandleAPIDMsg [Authentication Error] The signature of APID message has not been verified.")
		return
	}

	curEpoch := epoch.Get()
	if content.Epoch > curEpoch {
		CacheMsg(content.Epoch, input)
		//log.Printf("[%v] cache future APID message type=%v msg_epoch=%v cur_epoch=%v", content.Instance, content.Mtype, content.Epoch, curEpoch)
		return
	}
	if content.Epoch < curEpoch {
		//log.Printf("[%v] drop stale APID message type=%v msg_epoch=%v cur_epoch=%v", content.Instance, content.Mtype, content.Epoch, curEpoch)
		return
	}

	HandleCachedMsg(curEpoch)
	dispatchAPIDMsg(content)
}

func dispatchAPIDMsg(content message.ReplicaMessage) {
	mtype := content.Mtype
	switch mtype {
	case message.APID_SEND:
		HandleAPID_SEND(content)
	case message.APID_REP:
		HandleAPID_REP(content)
	case message.APID_FORWARD:
		HandleAPID_FORWARD(content)
	case message.APID_EXIT:
		HandleAPID_EXIT(content)
	default:
		log.Printf("apid not supported")
	}
}

func CacheMsg(e int, msg []byte) {
	cachedMsg.Insert(e, msg)
}

func HandleCachedMsg(e int) {
	msgs, any := cachedMsg.GetAndClear(e)
	if !any {
		return
	}
	//log.Printf("[%v] handling cached APID messages, len=%v", e, len(msgs))
	for i := 0; i < len(msgs); i++ {
		content := message.DeserializeReplicaMessage(msgs[i])
		dispatchAPIDMsg(content)
	}
}

func Startrecover(instanceid int) {
	msgEpoch := epochFromInstance(instanceid)
	if _, exist := breakdownStart.Get(instanceid); !exist {
		breakdownStart.Insert(instanceid, int(utils.MakeTimestamp()))
	}
	var payload []byte
	v, exist := V.Get(instanceid)
	if !exist {
		payload = nil
		log.Printf("%v nil APID_FORWARD payload", instanceid)
	} else {
		payload = VstructToBytes(v)
		Collect(instanceid, v.V, v.Sigma)
	}

	msg := message.ReplicaMessage{
		Mtype:    message.APID_FORWARD,
		Instance: instanceid,
		Source:   id,
		TS:       utils.MakeTimestamp(),
		Payload:  payload,
		Epoch:    msgEpoch,
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("failed to serialize APID_FORWARD message")
	}
	//log.Printf("sending message APID_FORWARD")
	sender.MACBroadcast(msgbyte, message.APID)
}

func Collect(instanceid int, v []byte, sigma []byte) {
	if !QueryRAIsStart(instanceid) {
		RAIsstart.Insert(instanceid, true)
		ra1.StartRA(instanceid, v)
		go MonitorRAStatus(instanceid)
	}
	_, eLen := E.InsertIfAbsentByVUnderLimit(instanceid, Vstruct{v, sigma}, 2)
	if eLen == 2 {
		Exit(instanceid)
	}
}

func Exit(instanceid int) {
	msgEpoch := epochFromInstance(instanceid)
	log.Printf("exit instance %v, epoch %v", instanceid, msgEpoch)
	if !QueryABAIsStart(instanceid) {
		ABAIsstart.Insert(instanceid, true)
		cobalt.StartABAFromRoundZero(instanceid, 0)
		go MonitorABAStatus(instanceid)
	}

	v, _ := exitproof.Get(instanceid)
	if !v && E.GetLen(instanceid) == 2 {
		exitproof.Insert(instanceid, true)
		v, _ := E.Get(instanceid)
		payload := VstructSliceToBytes(v)

		msg := message.ReplicaMessage{
			Mtype:    message.APID_EXIT,
			Instance: instanceid,
			Source:   id,
			TS:       utils.MakeTimestamp(),
			Payload:  payload,
			Epoch:    msgEpoch,
		}

		msgbyte, err := msg.Serialize()
		if err != nil {
			log.Fatalf("failed to serialize APID_EXIT message")
		}
		sender.MACBroadcast(msgbyte, message.APID)
	}
}

func MonitorRAStatus(instanceid int) {
	for {
		if ra1.QueryStatus(instanceid) {
			if _, exist := breakdownRADone.Get(instanceid); !exist {
				breakdownRADone.Insert(instanceid, int(utils.MakeTimestamp()))
			}
			log.Printf("ra status for instance %v is true", instanceid)
			O.Insert(instanceid, ra1.QueryReq(instanceid))
			if !QueryABAIsStart(instanceid) {
				ABAIsstart.Insert(instanceid, true)
				cobalt.StartABAFromRoundZero(instanceid, 1)
				go MonitorABAStatus(instanceid)
			}
			return
		} else {
			time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
		}
	}
}

func MonitorABAStatus(instanceid int) {
	for {
		if cobalt.QueryStatus(instanceid) {
			if _, exist := breakdownABADone.Get(instanceid); !exist {
				breakdownABADone.Insert(instanceid, int(utils.MakeTimestamp()))
			}
			b := cobalt.QueryValue(instanceid)
			if b == 1 {
				v := WaitUntilONon_empty(instanceid)
				decidedvalue.Insert(instanceid, v)
				finalstatus.Insert(instanceid, true)

				valueSummary := message.FormatClientInput(v)
				log.Printf("cobalt status for instance %v is 1, value is %s", instanceid, valueSummary)
				p := fmt.Sprintf("cobalt status for instance %v is 1, value is %s", instanceid, valueSummary)
				logging.PrintLog(verbose, logging.NormalLog, p)
			} else {
				decidedvalue.Insert(instanceid, nil)
				finalstatus.Insert(instanceid, true)

				log.Printf("cobalt status for instance %v is 0, value is nil", instanceid)
				p := fmt.Sprintf("cobalt status for instance %v is 0, value is nil", instanceid)
				logging.PrintLog(verbose, logging.NormalLog, p)
			}
			start, okStart := breakdownStart.Get(instanceid)
			raDone, okRA := breakdownRADone.Get(instanceid)
			abaDone, okABA := breakdownABADone.Get(instanceid)
			if okStart && okRA && okABA {
				raMs := raDone - start
				abaMs := abaDone - raDone
				breakdown := fmt.Sprintf("APIDMVBA epoch=%v RA:ABA %v %v", epochFromInstance(instanceid), raMs, abaMs)
				logging.PrintLog(true, logging.BreakdownLog, breakdown)
			}
			return

		} else {
			time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
		}
	}
}

func WaitUntilONon_empty(instanceid int) []byte {
	for {
		v, exist := O.Get(instanceid)
		if exist {
			return v
		} else {
			time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
		}
	}
}

func SetEpoch(e int) {
	epoch.Set(e)
	HandleCachedMsg(e)
}

func InitAPID(thisid int64, numNodes int, ver bool, st int) {
	id = thisid
	n = numNodes
	verbose = ver
	quorum.StartQuorum(n)

	decidedvalue.Init()
	finalstatus.Init()
	dispersestatus.Init()
	forwardnilstatus.Init()
	exitproof.Init()

	V.Init()
	E.Init()
	O.Init()

	cryptolib.StartECDSA(id, n)

	sleepTimerValue = st

	RAIsstart.Init()
	ABAIsstart.Init()
	breakdownStart.Init()
	breakdownRADone.Init()
	breakdownABADone.Init()

}
