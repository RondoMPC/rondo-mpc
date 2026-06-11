package ra2

import (
	"bytes"
	"fmt"
	"log"
	"reti/src/communication/sender"
	"reti/src/cryptolib"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sync"
	"time"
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
var receivedFrag utils.DoubleKeyFragMap
var decodedInstance utils.IntBytesMap // decode the erasure for instance upon receive f+1 frags
var decodeStatus utils.Set            // set true if decode
var entireInstance utils.IntByteMap   // set the decoded instance payload
var decodeLock sync.Mutex
var elock sync.Mutex
var rlock sync.Mutex

// func tryDecode(instanceID int, hash string) {
// 	if QueryReq(instanceID) != nil {
// 		return
// 	}

// 	if receivedFrag.GetCount(instanceID, hash) < quorum.SQuorumSize() {
// 		return
// 	}

// 	decodeLock.Lock()
// 	defer decodeLock.Unlock()

// 	if QueryReq(instanceID) != nil {
// 		return
// 	}
// 	decodeLock.Lock()
// 	ErasureDecoding(instanceID, hash, quorum.SQuorumSize(), quorum.NSize())
// 	decodeLock.Unlock()
// }

// func tryDeliver(instanceID int, hash string) {
// 	if !quorum.CheckQuorum(hash, quorum.CM) {
// 		return
// 	}

// 	tryDecode(instanceID, hash)
// 	if QueryReq(instanceID) == nil {
// 		return
// 	}

// 	Deliver(instanceID)
// }

// check whether the instance has been deliver in RA
func QueryStatus(instanceid int) bool {
	v, exist := rstatus.Get(instanceid)
	return v && exist
}

func QueryStatusCount() int {
	return rstatus.GetCount()
}

func QueryReq(instanceid int) []byte {
	v, exist := entireInstance.Get(instanceid)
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

	payload, err := BytesToShardWithMerkle(m.Payload)
	if err != nil {
		log.Printf("RA2 %v HandleEcho decode payload error for epoch %v: %v", m.Instance, m.Epoch, err)
		p := fmt.Sprintf("RA2 %v HandleEcho decode payload error for epoch %v: %v", m.Instance, m.Epoch, err)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	if !VerifyMerkleProof(payload) {
		log.Printf("RA2 %v HandleEcho for epoch %v !VerifyMerkleProof\n", m.Instance, m.Epoch)
		p := fmt.Sprintf("RA2 %v HandleEcho for epoch %v !VerifyMerkleProof\n", m.Instance, m.Epoch)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	h := payload.MerkleRoot
	expected := cryptolib.GenInstanceHash(utils.IntToBytes(m.Instance), h)
	if !bytes.Equal(expected, m.Hash) {
		log.Printf("RA2 %v HandleEcho for epoch %v hash mismatch\n", m.Instance, m.Epoch)
		p := fmt.Sprintf("RA2 %v HandleEcho for epoch %v hash mismatch", m.Instance, m.Epoch)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	hash := utils.BytesToString(cryptolib.GenInstanceHash(utils.IntToBytes(m.Instance), h))
	quorum.Add(m.Source, hash, nil, quorum.PP)
	receivedFrag.InsertValueAndInt(m.Instance, hash, payload.Data, m.Source)

	if quorum.CheckQuorum(hash, quorum.PP) {
		decodeLock.Lock()
		ErasureDecoding(m.Instance, hash, quorum.SQuorumSize(), quorum.NSize())
		decodeLock.Unlock()

		vtmp := QueryReq(m.Instance)
		datatmp, suctmp := ErasureEncodingWithMerkle(vtmp, quorum.SQuorumSize(), quorum.NSize())
		if !suctmp {
			log.Fatal("Fail to apply erasure coding for RA2Check!")
		}
		if !bytes.Equal(datatmp[0].MerkleRoot, h) {
			log.Printf("RA2 %v HandleEcho for epoch %v !bytes.Equal\n", m.Instance, m.Epoch)
			p := fmt.Sprintf("RA2 %v HandleEcho for epoch %v !bytes.Equal\n", m.Instance, m.Epoch)
			logging.PrintLog(verbose, logging.NormalLog, p)
			return
		}
		SendReady(m)
	}

	//tryDeliver(m.Instance, hash)
}

func SendReady(m message.ReplicaMessage) {
	elock.Lock()
	stat, _ := instancestatus.Get(m.Instance)

	if stat != int(STATUS_READY) {
		instancestatus.Insert(m.Instance, int(STATUS_READY))
		elock.Unlock()
		// log.Printf("[%v] Sending RA_READY for instance id %v", m.Instance, m.Instance)
		// p := fmt.Sprintf("[%v] Sending RA_READY for instance id %v", m.Instance, m.Instance)
		// logging.PrintLog(verbose, logging.NormalLog, p)

		var payload []byte
		if m.Mtype == message.RA_ECHO {
			decoded, err := BytesToShardWithMerkle(m.Payload)
			if err != nil {
				log.Printf("RA2 %v SendReady decode payload error for epoch %v: %v", m.Instance, m.Epoch, err)
				p := fmt.Sprintf("RA2 %v SendReady decode payload error for epoch %v: %v", m.Instance, m.Epoch, err)
				logging.PrintLog(verbose, logging.NormalLog, p)
				return
			}
			payload = decoded.MerkleRoot
		} else {
			payload = m.Payload
		}

		msg := m
		msg.Source = id
		msg.Mtype = message.RA_READY
		msg.Payload = payload
		msg.Hash = cryptolib.GenInstanceHash(utils.IntToBytes(m.Instance), payload)
		msgbyte, err := msg.Serialize()

		if err != nil {
			log.Fatalf("failed to serialize RA_READY message")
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

	hash := utils.BytesToString(cryptolib.GenInstanceHash(utils.IntToBytes(m.Instance), m.Payload))
	quorum.Add(m.Source, hash, nil, quorum.CM)

	if quorum.CheckOverSmallQuorum(hash) {
		SendReady(m)
	}

	//tryDeliver(m.Instance, hash)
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

	WaituntilQueryReqnonil(m.Instance)

	payload := QueryReq(m.Instance)
	rstatus.Insert(m.Instance, true)
	rlock.Unlock()

	payloadSummary := message.FormatClientInput(payload)

	log.Printf("[%v] RA2 Deliver the request, data:%s", m.Instance, payloadSummary)
	p := fmt.Sprintf("[%v] RA2 Deliver the request, data:%s", m.Instance, payloadSummary)
	logging.PrintLog(verbose, logging.NormalLog, p)
}

func WaituntilQueryReqnonil(instanceID int) {
	for {
		if QueryReq(instanceID) != nil {
			return
		}
		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
	}
}

// func Deliver(instanceID int) {
// 	rlock.Lock()
// 	defer rlock.Unlock()

// 	if delivered, exist := rstatus.Get(instanceID); exist && delivered {
// 		return
// 	}

// 	stat, _ := instancestatus.Get(instanceID)
// 	if stat != int(STATUS_READY) {
// 		return
// 	}

// 	if QueryReq(instanceID) == nil {
// 		return
// 	}

// 	rstatus.Insert(instanceID, true)

// 	payloadSummary := message.FormatClientInput(QueryReq(instanceID))
// 	log.Printf("[%v] RA2 Deliver the request, data:%s", instanceID, payloadSummary)
// 	p := fmt.Sprintf("[%v] RA2 Deliver the request, data:%s", instanceID, payloadSummary)
// 	logging.PrintLog(verbose, logging.NormalLog, p)
// }
