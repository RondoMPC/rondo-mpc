package apid2

import (
	"fmt"
	"log"
	pisa "reti/src/aba/pisa"
	ra "reti/src/broadcast/ra2"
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
var archiveHook func(instanceid int, payload []byte)

var dispersestatus utils.IntSetMap   // 自己在某epoch下分散的消息被哪些id回复完成过
var finalstatus utils.IntBoolMap     // 自己是否对instianceid的apid已经做出delver
var decidedvalue utils.IntByteMap    // 自己对instanceid的apid deliver的结果
var forwardnilstatus utils.IntSetMap // 关于instanceid的FORWARD收到为nil的id

var RAIsstart utils.IntBoolMap  // ra是否已经开始/发过echo
var ABAIsstart utils.IntBoolMap // aba是否已经开始
var breakdownStart utils.IntIntMap
var breakdownRADone utils.IntIntMap
var breakdownABADone utils.IntIntMap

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

func markBreakdownStartFromValidMessage(instanceid int) {
	if _, exist := breakdownStart.Get(instanceid); !exist {
		breakdownStart.Insert(instanceid, int(utils.MakeTimestamp()))
	}
}

func Startdisperse(instanceid int, input []byte) {
	msgEpoch := epochFromInstance(instanceid)
	inputSummary := message.FormatClientInput(input)
	log.Printf("starting apid2-disperse-phase epoch %v, instanceid %v, input %s", msgEpoch, instanceid, inputSummary)
	p := fmt.Sprintf("starting apid2-disperse-phase epoch %v, instanceid %v, input %s", msgEpoch, instanceid, inputSummary)
	logging.PrintLog(verbose, logging.NormalLog, p)

	datatmp, suctmp := ra.ErasureEncodingWithMerkle(input, quorum.SQuorumSize(), quorum.NSize())
	if !suctmp {
		log.Fatal("Fail to apply erasure coding for APID2 Startdisperse!")
		p := fmt.Sprintf("Fail to apply erasure coding for APID2 Startdisperse!")
		logging.PrintLog(verbose, logging.NormalLog, p)
	}

	v := input
	h := datatmp[0].MerkleRoot
	sig := cryptolib.GenSig(id, h)
	payload := VstructToBytes(Vstruct{V: v, Sigma: sig, H: h})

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
		p := fmt.Sprintf("failed to serialize APID_SEND message")
		logging.PrintLog(verbose, logging.NormalLog, p)
	}
	sender.MACBroadcast(msgbyte, message.APID)
}

func HandleAPIDMsg(inputMsg []byte) {
	tmp := message.DeserializeMessageWithSignature(inputMsg) // 解序列化
	input := tmp.Msg
	content := message.DeserializeReplicaMessage(input)
	mtype := content.Mtype

	if !cryptolib.VerifyMAC(content.Source, tmp.Msg, tmp.Sig) {
		log.Printf("HandleAPIDMsg [Authentication Error] The signature of APID message has not been verified.")
		p := fmt.Sprintf("HandleAPIDMsg [Authentication Error] The signature of APID message has not been verified.")
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}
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
		p := fmt.Sprintf("apid not supported")
		logging.PrintLog(verbose, logging.NormalLog, p)
	}
}

func Startrecover(instanceid int) {
	msgEpoch := epochFromInstance(instanceid)
	v, exist := V.Get(instanceid)
	if !exist {
		log.Printf("%v nil APID_FORWARD payload", instanceid)
		p := fmt.Sprintf("%v nil APID_FORWARD payload", instanceid)
		logging.PrintLog(verbose, logging.NormalLog, p)

		msg := message.ReplicaMessage{
			Mtype:    message.APID_FORWARD,
			Instance: instanceid,
			Source:   id,
			TS:       utils.MakeTimestamp(),
			Payload:  nil,
			Epoch:    msgEpoch,
		}

		msgbyte, err := msg.Serialize()
		if err != nil {
			log.Fatalf("failed to serialize APID_FORWARD message")
			p := fmt.Sprintf("failed to serialize APID_FORWARD message")
			logging.PrintLog(verbose, logging.NormalLog, p)
		}
		sender.MACBroadcast(msgbyte, message.APID)

	} else {
		tmpv := v.V
		data, suc := ra.ErasureEncodingWithMerkle(tmpv, quorum.SQuorumSize(), quorum.NSize())

		if !suc {
			log.Fatal("Fail to apply erasure coding for APID2 Startrecover!")
			p := fmt.Sprintf("Fail to apply erasure coding for APID2 Startrecover!")
			logging.PrintLog(verbose, logging.NormalLog, p)
		}

		var msgs [][]byte
		for _, frag := range data {
			frag.Sigma = v.Sigma
			tmp := ra.ShardWithMerkleToBytes(frag)
			msg := message.ReplicaMessage{
				Mtype:    message.APID_FORWARD,
				Instance: instanceid,
				Source:   id,
				TS:       utils.MakeTimestamp(),
				Payload:  tmp,
				Epoch:    msgEpoch,
			}
			msgbyte, err := msg.Serialize()
			if err != nil {
				log.Fatalf("failed to serialize APID_FORWARD message")
				p := fmt.Sprintf("failed to serialize APID_FORWARD message")
				logging.PrintLog(verbose, logging.NormalLog, p)
			}
			msgs = append(msgs, msgbyte)
		}
		sender.MACBroadcastWithErasureCode(msgs, message.APID, true)

		Collect(instanceid, data[id].Data, data[id].Path, data[id].Index, data[id].MerkleRoot, v.Sigma)
	}
}

func Collect(instanceid int, data []byte, path [][]byte, index []uint64, root []byte, sigma []byte) {
	if !QueryRAIsStart(instanceid) {
		RAIsstart.Insert(instanceid, true)
		ra.StartRA(instanceid, data, path, index, root)
		go MonitorRAStatus(instanceid)
	}
	_, eLen := E.InsertIfAbsentByHUnderLimit(instanceid, Vstruct{H: root, Sigma: sigma}, 2)
	if eLen == 2 {
		//输出 E 的值，便于调试
		tmpE, _ := E.Get(instanceid)
		E1 := tmpE[0]
		E2 := tmpE[1]
		log.Printf("!!!!!!!!!!!Collect E.GetLen(instanceid) == 2,exit,E values: H1=%v Sigma1=%v, H2=%v Sigma2=%v", E1.H, E1.Sigma, E2.H, E2.Sigma)
		p := "!!!!!!!!!!!Collect E.GetLen(instanceid) == 2,exit"
		logging.PrintLog(verbose, logging.NormalLog, p)
		Exit(instanceid)
	}
}

func Exit(instanceid int) {
	msgEpoch := epochFromInstance(instanceid)
	log.Printf("！！！！！exit！！！！！")
	p := "！！！！！exit！！！！！"
	logging.PrintLog(verbose, logging.NormalLog, p)

	if !QueryABAIsStart(instanceid) {
		ABAIsstart.Insert(instanceid, true)
		pisa.StartABAFromRoundZero(instanceid, 0)
		go MonitorABAStatus(instanceid)
	}
	hasExitProof, _ := exitproof.Get(instanceid)
	if !hasExitProof && E.GetLen(instanceid) == 2 {
		eValues, _ := E.Get(instanceid)
		if len(eValues) >= 2 {
			log.Printf("APID_EXIT proof values for instance %v: v={H:%x Sigma:%x}, v'={H:%x Sigma:%x}", instanceid, eValues[0].H, eValues[0].Sigma, eValues[1].H, eValues[1].Sigma)
			p := fmt.Sprintf("APID_EXIT proof values for instance %v: v={H:%x Sigma:%x}, v'={H:%x Sigma:%x}", instanceid, eValues[0].H, eValues[0].Sigma, eValues[1].H, eValues[1].Sigma)
			logging.PrintLog(verbose, logging.NormalLog, p)
		}

		exitproof.Insert(instanceid, true)
		payload := VstructSliceToBytes(eValues)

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
		if ra.QueryStatus(instanceid) {
			if _, exist := breakdownRADone.Get(instanceid); !exist {
				breakdownRADone.Insert(instanceid, int(utils.MakeTimestamp()))
			}
			O.Insert(instanceid, ra.QueryReq(instanceid))
			if !QueryABAIsStart(instanceid) {
				ABAIsstart.Insert(instanceid, true)
				pisa.StartABAFromRoundZero(instanceid, 1)
				go MonitorABAStatus(instanceid)
			} else {
				pisa.StartABAFromRoundZero(instanceid, 1)
			}
			return
		} else {
			time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
		}
	}
}

func MonitorABAStatus(instanceid int) {
	for {
		if pisa.QueryStatus(instanceid) {
			if _, exist := breakdownABADone.Get(instanceid); !exist {
				breakdownABADone.Insert(instanceid, int(utils.MakeTimestamp()))
			}
			b := pisa.QueryValue(instanceid)
			if b == 1 {
				v := WaitUntilONon_empty(instanceid)
				decidedvalue.Insert(instanceid, v)
				finalstatus.Insert(instanceid, true)

				valueSummary := message.FormatClientInput(v)
				log.Printf("pisa status for instance %v is 1, value is %s", instanceid, valueSummary)
				p := fmt.Sprintf("pisa status for instance %v is 1, value is %s", instanceid, valueSummary)
				logging.PrintLog(verbose, logging.NormalLog, p)
			} else {
				decidedvalue.Insert(instanceid, nil)
				finalstatus.Insert(instanceid, true)

				log.Printf("pisa status for instance %v is 0, value is nil", instanceid)
				p := fmt.Sprintf("pisa status for instance %v is 0, value is nil", instanceid)
				logging.PrintLog(verbose, logging.NormalLog, p)
			}
			start, okStart := breakdownStart.Get(instanceid)
			raDone, okRA := breakdownRADone.Get(instanceid)
			abaDone, okABA := breakdownABADone.Get(instanceid)

			p := fmt.Sprintf("Start: %v, RA: %v, ABA: %v", okStart, okRA, okABA)
			logging.PrintLog(verbose, logging.NormalLog, p)
			if okStart && okRA && okABA {
				raMs := raDone - start
				abaMs := abaDone - raDone
				breakdown := fmt.Sprintf("Reti epoch=%v RA:ABA %v %v", epochFromInstance(instanceid), raMs, abaMs)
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
}

func InitAPID(thisid int64, numNodes int, ver bool, st int) {
	id = thisid
	n = numNodes
	verbose = ver
	sleepTimerValue = st
	quorum.StartQuorum(n)

	decidedvalue.Init()
	finalstatus.Init()
	dispersestatus.Init()
	forwardnilstatus.Init()
	exitproof.Init()

	V.Init()
	E.Init()
	O.Init()

	sleepTimerValue = st

	cryptolib.StartECDSA(id, n)

	RAIsstart.Init()
	ABAIsstart.Init()
	breakdownStart.Init()
	breakdownRADone.Init()
	breakdownABADone.Init()

}

func QueryDispersedValue(instanceid int) []byte {
	v, exist := V.Get(instanceid)
	if exist {
		return v.V
	}
	return nil
}

func SetArchiveHook(hook func(instanceid int, payload []byte)) {
	archiveHook = hook
}
