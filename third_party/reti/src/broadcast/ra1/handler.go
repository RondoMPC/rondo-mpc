package ra1

import (
	"fmt"
	"log"
	"reti/src/communication/sender"
	"reti/src/cryptolib"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
)

var id int64
var n int
var verbose bool
var sleepTimerValue int

func StartRA(instanceid int, input []byte) {
	log.Printf("[%v] Starting RA for epoch %v\n", instanceid, epoch.Get())
	p := fmt.Sprintf("[%v] Starting RA for epoch %v", instanceid, epoch.Get())
	logging.PrintLog(verbose, logging.NormalLog, p)

	msg := message.ReplicaMessage{
		Mtype:    message.RA_ECHO,
		Instance: instanceid,
		Source:   id,
		Hash:     cryptolib.GenInstanceHash(utils.IntToBytes(instanceid), input),
		TS:       utils.MakeTimestamp(),
		Payload:  input,
		Epoch:    epoch.Get(),
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("[%v] failed to serialize RA_ECHO message", instanceid)
		p := fmt.Sprintf("[%v] failed to serialize RA_ECHO message", instanceid)
		logging.PrintLog(verbose, logging.NormalLog, p)
	}
	sender.MACBroadcast(msgbyte, message.RA)
}

func HandleRAMsg(inputMsg []byte) {
	tmp := message.DeserializeMessageWithSignature(inputMsg)
	input := tmp.Msg
	content := message.DeserializeReplicaMessage(input)
	mtype := content.Mtype

	if !cryptolib.VerifyMAC(content.Source, tmp.Msg, tmp.Sig) {
		log.Printf("[%v] [Authentication Error] The signature of RA message has not been verified.", content.Instance)
		p := fmt.Sprintf("[%v] [Authentication Error] The signature of RA message has not been verified.", content.Instance)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	// log.Printf("[%v] handling message from %v, type %v", content.Instance, content.Source, mtype)
	// p := fmt.Sprintf("[%v] handling message from %v, type %v", content.Instance, content.Source, mtype)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	switch mtype {
	case message.RA_ECHO:
		HandleEcho(content)
	case message.RA_READY:
		HandleReady(content)
	default:
		log.Printf("[%v] message type not supported", content.Instance)
		p := fmt.Sprintf("[%v] message type not supported", content.Instance)
		logging.PrintLog(verbose, logging.NormalLog, p)
	}
}

func SetEpoch(e int) {
	epoch.Set(e)
}

func InitRA(thisid int64, numNodes int, ver bool, st int) {
	id = thisid
	n = numNodes
	verbose = ver
	sleepTimerValue = st

	quorum.StartQuorum(n)
	rstatus.Init()
	instancestatus.Init()
	receivedReq.Init()
	received.Init()
}

func ClearRAStatus(instanceid int) {
	rstatus.Delete(instanceid)
	instancestatus.Delete(instanceid)
	receivedReq.Delete(instanceid)
	received.RemoveItem(instanceid)
}
