package rbc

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
var epoch utils.IntValue
var wrbc bool

func StartRBCWithHash(instanceid int, input []byte, hash []byte) { // wrbc mode
	log.Printf("[%v] Starting WRBC for epoch %v\n", instanceid, epoch.Get())
	p := fmt.Sprintf("[%v] Starting WRBC for epoch %v", instanceid, epoch.Get())
	logging.PrintLog(verbose, logging.NormalLog, p)

	msg := message.ReplicaMessage{
		Mtype:    message.RBC_SEND,
		Instance: instanceid,
		Source:   id,
		TS:       utils.MakeTimestamp(),
		Payload:  input,
		Sig:      hash, //use it to store state hash (for parND only)
		Epoch:    epoch.Get(),
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("[%v] failed to serialize RBC_SEND message", instanceid)
	}
	sender.MACBroadcast(msgbyte, message.RBC)
}

func StartRBC(instanceid int, input []byte) {
	log.Printf("[%v] Starting RBC for epoch %v\n", instanceid, epoch.Get())
	p := fmt.Sprintf("[%v] Starting RBC for epoch %v", instanceid, epoch.Get())
	logging.PrintLog(verbose, logging.NormalLog, p)

	msg := message.ReplicaMessage{
		Mtype:    message.RBC_SEND,
		Instance: instanceid,
		Source:   id,
		TS:       utils.MakeTimestamp(),
		Payload:  input,
		Epoch:    epoch.Get(),
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("[%v] failed to serialize RBC_SEND message", instanceid)
	}
	sender.MACBroadcast(msgbyte, message.RBC)
}

func HandleRBCMsg(inputMsg []byte) {
	tmp := message.DeserializeMessageWithSignature(inputMsg)
	input := tmp.Msg
	content := message.DeserializeReplicaMessage(input)
	mtype := content.Mtype

	if !cryptolib.VerifyMAC(content.Source, tmp.Msg, tmp.Sig) {
		log.Printf("[%v] [Authentication Error] The signature of RBC message has not been verified.", content.Instance)
		return
	}

	log.Printf("[%v] handling message from %v, type %v", content.Instance, content.Source, mtype)
	switch mtype {
	case message.RBC_SEND:
		HandleSend(content)
	case message.RBC_ECHO:
		HandleEcho(content)
	case message.RBC_READY:
		HandleReady(content)
	default:
		log.Printf("[%v] message type not supported", content.Instance)
	}

}

func SetHash() { // use hash for the echo and ready phase
	wrbc = true
}

func SetEpoch(e int) {
	epoch.Set(e)
}

func InitRBC(thisid int64, numNodes int, ver bool) {
	id = thisid
	n = numNodes
	verbose = ver
	quorum.StartQuorum(n)
	wrbc = false
	rstatus.Init()
	instancestatus.Init()
	cachestatus.Init()
	receivedReq.Init()
	received.Init()
	receivedSig.Init()
	epoch.Init()
}

func ClearRBCStatus(instanceid int) {
	rstatus.Delete(instanceid)
	instancestatus.Delete(instanceid)
	cachestatus.Delete(instanceid)
	receivedReq.Delete(instanceid)
}
