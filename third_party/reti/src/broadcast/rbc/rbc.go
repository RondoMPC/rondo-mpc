package rbc

import (
	"log"
	"reti/src/communication/sender"
	"reti/src/cryptolib"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sync"
)

type RBCStatus int

const (
	STATUS_IDLE  RBCStatus = 0
	STATUS_SEND  RBCStatus = 1
	STATUS_ECHO  RBCStatus = 2
	STATUS_READY RBCStatus = 3
)

var rstatus utils.IntBoolMap       //broadcast status,only has value when  RBC Deliver
var instancestatus utils.IntIntMap // status for each instance, used in RBC
var cachestatus utils.IntIntMap    // status for each instance
var receivedReq utils.IntByteMap   //req is serialized RawOPS or replica msg
var received utils.IntSet
var elock sync.Mutex
var rlock sync.Mutex
var receivedSig utils.IntByteMap

// check whether the instance has been deliver in RBC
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

func QueryECHOStatus(instanceid int) bool {
	stat, _ := instancestatus.Get(instanceid)
	v, _ := receivedSig.Get(instanceid)
	return stat >= int(STATUS_ECHO) && v != nil
}

func QuerySig(instanceid int) []byte {
	v, _ := receivedSig.Get(instanceid)
	return v
}

func HandleSend(m message.ReplicaMessage) {
	result, exist := rstatus.Get(m.Instance)
	if exist && result {
		return
	}

	// log.Printf("[%v] Handling RBC_SEND message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling RBC_SEND message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	instancestatus.Insert(m.Instance, int(STATUS_SEND))

	msg := m
	msg.Source = id
	msg.Mtype = message.RBC_ECHO
	msg.Hash = cryptolib.GenInstanceHash(utils.IntToBytes(m.Instance), m.Payload)
	if wrbc { // we do not need the payload
		m.Payload = nil
	}
	if !received.IsTrue(m.Instance) {
		receivedReq.Insert(m.Instance, m.Payload)
		received.AddItem(m.Instance)
		receivedSig.Insert(m.Instance, m.Sig)
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("[%v] failed to serialize RBC_ECHO message", m.Instance)
	}
	sender.MACBroadcast(msgbyte, message.RBC)

	v, exist := cachestatus.Get(m.Instance)
	if exist && v >= int(STATUS_ECHO) {
		SendReady(m)
	}
	if exist && v == int(STATUS_READY) {
		Deliver(m)
	}
}

func HandleEcho(m message.ReplicaMessage) {
	result, exist := rstatus.Get(m.Instance)
	if exist && result {
		return
	}

	// log.Printf("[%v] Handling RBC_ECHO message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling RBC_ECHO message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	hash := utils.BytesToString(m.Hash)
	quorum.Add(m.Source, hash, nil, quorum.PP)

	if quorum.CheckQuorum(hash, quorum.PP) {
		if !received.IsTrue(m.Instance) && !wrbc {
			receivedReq.Insert(m.Instance, m.Payload)
			received.AddItem(m.Instance)
		}
		SendReady(m)
	}
}

func SendReady(m message.ReplicaMessage) {
	elock.Lock()
	stat, _ := instancestatus.Get(m.Instance)

	if stat == int(STATUS_SEND) {
		instancestatus.Insert(m.Instance, int(STATUS_ECHO))
		elock.Unlock()
		// log.Printf("[%v] Sending RBC_READY message for instance id %v", m.Instance, m.Instance)
		// p := fmt.Sprintf("[%v] Sending RBC_READY message for instance id %v", m.Instance, m.Instance)
		// logging.PrintLog(verbose, logging.NormalLog, p)

		msg := m
		msg.Source = id
		msg.Mtype = message.RBC_READY
		msgbyte, err := msg.Serialize()
		if err != nil {
			log.Fatalf("[%v] failed to serialize RBC_READY message", m.Instance)
		}
		sender.MACBroadcast(msgbyte, message.RBC)
	} else {
		v, exist := cachestatus.Get(m.Instance)
		elock.Unlock()
		if exist && v == int(STATUS_READY) {
			instancestatus.Insert(m.Instance, int(STATUS_ECHO))
			Deliver(m)
		} else {
			cachestatus.Insert(m.Instance, int(STATUS_ECHO))
		}
	}
}

func HandleReady(m message.ReplicaMessage) {
	result, exist := rstatus.Get(m.Instance)
	if exist && result {
		return
	}

	// log.Printf("[%v] Handling RBC_READY message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling RBC_READY message from node %v", m.Instance, m.Source)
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
	stat, _ := instancestatus.Get(m.Instance)

	if stat == int(STATUS_ECHO) {
		if !received.IsTrue(m.Instance) && !wrbc {
			receivedReq.Insert(m.Instance, m.Payload)
			received.AddItem(m.Instance)
		}
		instancestatus.Insert(m.Instance, int(STATUS_READY))
		rlock.Unlock()

		// log.Printf("[%v] RBC Deliver the request epoch %v, curEpoch %v", m.Instance, m.Epoch, epoch.Get())
		// p := fmt.Sprintf("[%v] RBC Deliver the request epoch %v, curEpoch %v", m.Instance, m.Epoch, epoch.Get())
		// logging.PrintLog(verbose, logging.NormalLog, p)

		rstatus.Insert(m.Instance, true)

	} else {
		rlock.Unlock()
		cachestatus.Insert(m.Instance, int(STATUS_READY))
	}
}
