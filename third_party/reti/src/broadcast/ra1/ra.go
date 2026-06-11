package ra1

import (
	"fmt"
	"log"
	"reti/src/communication/sender"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sync"
)

type RAStatus int

const (
	STATUS_IDLE  RAStatus = 0
	STATUS_ECHO  RAStatus = 1
	STATUS_READY RAStatus = 2
)

var epoch utils.IntValue
var rstatus utils.IntBoolMap       // ra status,only has value when RA Deliver
var instancestatus utils.IntIntMap // status for each instance, used in RA
var receivedReq utils.IntByteMap   // req is serialized RawOPS or replica msg
var received utils.IntSet
var elock sync.Mutex
var rlock sync.Mutex

// check whether the instance has been deliver in RA
func QueryStatus(instanceid int) bool {
	v, exist := rstatus.Get(instanceid)
	return v && exist
}

func QueryStatusCount() int {
	return rstatus.GetCount()
}

func QueryReq(instanceid int) []byte {
	v, exist := receivedReq.Get(instanceid)
	if !exist {
		return nil
	}
	return v
}

func HandleEcho(m message.ReplicaMessage) {
	result, exist := rstatus.Get(m.Instance)
	if exist && result {
		return
	}

	// log.Printf("[%v] Handling RA_ECHO message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling RA_ECHO message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	stat, statExist := instancestatus.Get(m.Instance)
	if !statExist || stat < int(STATUS_ECHO) {
		instancestatus.Insert(m.Instance, int(STATUS_ECHO))
	}

	hash := utils.BytesToString(m.Hash)
	quorum.Add(m.Source, hash, nil, quorum.PP)

	if quorum.CheckQuorum(hash, quorum.PP) {
		if !received.IsTrue(m.Instance) {
			receivedReq.Insert(m.Instance, m.Payload)
			received.AddItem(m.Instance)
		}
		SendReady(m)
	}
}

func SendReady(m message.ReplicaMessage) {
	elock.Lock()
	stat, _ := instancestatus.Get(m.Instance)

	if stat != int(STATUS_READY) {
		instancestatus.Insert(m.Instance, int(STATUS_READY))
		elock.Unlock()

		// log.Printf("[%v] Sending RA_READY message for instance id %v", m.Instance, m.Instance)
		// p := fmt.Sprintf("[%v] Sending RA_READY message for instance id %v", m.Instance, m.Instance)
		// logging.PrintLog(verbose, logging.NormalLog, p)

		msg := m
		msg.Source = id
		msg.Mtype = message.RA_READY
		msgbyte, err := msg.Serialize()
		if err != nil {
			log.Fatalf("[%v] failed to serialize RA_READY message", m.Instance)
			p := fmt.Sprintf("[%v] failed to serialize RA_READY message", m.Instance)
			logging.PrintLog(verbose, logging.NormalLog, p)
		}
		sender.MACBroadcast(msgbyte, message.RA)
	} else {
		elock.Unlock()
	}
}

func HandleReady(m message.ReplicaMessage) {
	result, exist := rstatus.Get(m.Instance)
	if exist && result {
		return
	}

	// log.Printf("[%v] Handling RA_READY message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling RA_READY message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	hash := utils.BytesToString(m.Hash)
	quorum.Add(m.Source, hash, nil, quorum.CM)

	if quorum.CheckOverSmallQuorum(hash) {
		if !received.IsTrue(m.Instance) {
			receivedReq.Insert(m.Instance, m.Payload)
			received.AddItem(m.Instance)
		}
		SendReady(m)
	}

	if quorum.CheckQuorum(hash, quorum.CM) {
		Deliver(m)
	}
}

func Deliver(m message.ReplicaMessage) {
	rlock.Lock()
	delivered, exist := rstatus.Get(m.Instance)
	if exist && delivered {
		rlock.Unlock()
		return
	}

	stat, _ := instancestatus.Get(m.Instance)
	if stat != int(STATUS_READY) {
		rlock.Unlock()
		return
	}

	if !received.IsTrue(m.Instance) {
		receivedReq.Insert(m.Instance, m.Payload)
		received.AddItem(m.Instance)
	}
	payload := QueryReq(m.Instance)
	if payload == nil {
		payload = m.Payload
	}
	rstatus.Insert(m.Instance, true)
	rlock.Unlock()

	payloadSummary := message.FormatClientInput(payload)

	log.Printf("[%v] RA Deliver the request, data:%s", m.Instance, payloadSummary)
	p := fmt.Sprintf("[%v] RA Deliver the request, data:%s", m.Instance, payloadSummary)
	logging.PrintLog(verbose, logging.NormalLog, p)
}
