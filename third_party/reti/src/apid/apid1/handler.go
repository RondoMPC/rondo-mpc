package apid1

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"log"
	"reti/src/communication/sender"
	"reti/src/cryptolib"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sync"
)

type Vstruct struct {
	V     []byte
	Sigma []byte
}

type IntVstructMap struct {
	sync.RWMutex
	m map[int]Vstruct
}

func (s *IntVstructMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]Vstruct)
}
func (s *IntVstructMap) Insert(key int, value Vstruct) {
	s.Lock()
	defer s.Unlock()
	s.m[key] = value
}
func (s *IntVstructMap) Get(key int) (Vstruct, bool) {
	s.RLock()
	defer s.RUnlock()
	v, exi := s.m[key]
	return v, exi
}

type IntVstructArrMap struct {
	sync.RWMutex
	m map[int][]Vstruct
}

func (s *IntVstructArrMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int][]Vstruct)
}
func (s *IntVstructArrMap) Insert(key int, value Vstruct) {
	s.Lock()
	defer s.Unlock()
	s.m[key] = append(s.m[key], value)
}

func (s *IntVstructArrMap) InsertIfAbsentByVUnderLimit(key int, value Vstruct, limit int) (bool, int) {
	s.Lock()
	defer s.Unlock()

	for _, existing := range s.m[key] {
		if bytes.Equal(existing.V, value.V) {
			return false, len(s.m[key])
		}
	}

	if limit > 0 && len(s.m[key]) >= limit {
		return false, len(s.m[key])
	}

	s.m[key] = append(s.m[key], value)
	return true, len(s.m[key])
}

func (s *IntVstructArrMap) Get(key int) ([]Vstruct, bool) {
	s.RLock()
	defer s.RUnlock()
	v, exi := s.m[key]
	return v, exi
}
func (s *IntVstructArrMap) GetLen(key int) int {
	s.RLock()
	defer s.RUnlock()
	return len(s.m[key])
}
func (s *IntVstructArrMap) IsContains_v(key int, v []byte) bool {
	s.RLock()
	defer s.RUnlock()
	arr, ok := s.m[key]
	if !ok {
		return false
	}
	for _, value := range arr {
		if bytes.Equal(value.V, v) {
			return true
		}
	}
	return false
}

func VstructToBytes(s Vstruct) []byte {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	err := encoder.Encode(s)
	if err != nil {
		log.Fatalf("failed to encode Vstruct: %v", err)
	}
	return buf.Bytes()
}

func BytesToVstruct(data []byte) (Vstruct, error) {
	var result Vstruct
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	err := decoder.Decode(&result)
	if err != nil {
		return Vstruct{}, err
	}
	return result, nil
}

// []Vstruct 转换为字节流
func VstructSliceToBytes(slice []Vstruct) []byte {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	err := encoder.Encode(slice)
	if err != nil {
		log.Fatalf("failed to encode Vstruct: %v", err)
	}
	return buf.Bytes()
}

// 字节流转换回 []Vstruct
func BytesToVstructSlice(data []byte) ([]Vstruct, error) {
	var result []Vstruct
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	err := decoder.Decode(&result)
	if err != nil {
		return nil, err
	}
	return result, nil
}

var V IntVstructMap
var E IntVstructArrMap
var O utils.IntByteMap

func isConsistentInstanceEpoch(instanceid int, msgEpoch int) bool {
	if n <= 0 {
		return false
	}
	return msgEpoch == instanceid/n
}

func HandleAPID_SEND(m message.ReplicaMessage) {
	// log.Printf("[%v] Handling apid-send message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling apid-send message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	if !isConsistentInstanceEpoch(m.Instance, m.Epoch) {
		log.Printf("[%v] inconsistent instance/epoch in APID_SEND: epoch=%v", m.Instance, m.Epoch)
		return
	}

	decoded, err := BytesToVstruct(m.Payload)
	if err != nil {
		log.Printf("[%v] malformed APID_SEND payload from node %v: %v", m.Instance, m.Source, err)
		return
	}
	v, sig := decoded.V, decoded.Sigma

	if cryptolib.VerifySig(m.Source, v, sig) && m.Source == int64(m.Instance%n) {
		V.Insert(m.Instance, Vstruct{v, sig})
		E.InsertIfAbsentByVUnderLimit(m.Instance, Vstruct{v, sig}, 2)
	} else {
		log.Printf("!VerifySig:%v ; m.Source != int64(m.Instance%%n):%v\n", !cryptolib.VerifySig(m.Source, v, sig), m.Source != int64(m.Instance%n))
		p := fmt.Sprintf("!VerifySig:%v ; m.Source != int64(m.Instance%%n):%v\n", !cryptolib.VerifySig(m.Source, v, sig), m.Source != int64(m.Instance%n))
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	msg := message.ReplicaMessage{
		Mtype:    message.APID_REP,
		Instance: m.Instance,
		Source:   id,
		TS:       utils.MakeTimestamp(),
		Payload:  nil,
		Epoch:    m.Epoch,
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("failed to serialize APID_REP message")
	}
	//log.Printf("sending message APID_REP")
	sender.SendToNode(msgbyte, m.Source, message.APID)
}

func HandleAPID_REP(m message.ReplicaMessage) {
	// log.Printf("[%v] Handling apid-rep message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling apid-rep message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	if !isConsistentInstanceEpoch(m.Instance, m.Epoch) {
		log.Printf("[%v] inconsistent instance/epoch in APID_REP: epoch=%v", m.Instance, m.Epoch)
		return
	}

	expectedInstance := localInstanceForEpoch(m.Epoch)
	if m.Instance != expectedInstance {
		log.Printf("[%v] ignoring APID_REP for non-local instance, expected instance %v", m.Instance, expectedInstance)
		return
	}

	dispersestatus.Insert(m.Instance, int(m.Source))
}

func HandleAPID_FORWARD(m message.ReplicaMessage) {
	// log.Printf("[%v] Handling apid-forward message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling apid-forward message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	if !isConsistentInstanceEpoch(m.Instance, m.Epoch) {
		log.Printf("[%v] inconsistent instance/epoch in APID_FORWARD: epoch=%v", m.Instance, m.Epoch)
		return
	}

	payload := m.Payload
	if payload == nil {
		forwardnilstatus.Insert(m.Instance, int(m.Source))
		v := forwardnilstatus.Get(m.Instance)
		if len(v) >= quorum.QuorumSize() {
			log.Printf("forwardnilstatus quorum size reached for instance %v, exiting", m.Instance)
			Exit(m.Instance)
		}
		return
	}

	v, err := BytesToVstruct(payload)
	if err != nil {
		log.Printf("[%v] malformed APID_FORWARD payload from node %v: %v", m.Instance, m.Source, err)
		return
	}
	if cryptolib.VerifySig(utils.IntToInt64(m.Instance%n), v.V, v.Sigma) {
		Collect(m.Instance, v.V, v.Sigma)
	}

}

func HandleAPID_EXIT(m message.ReplicaMessage) {
	log.Printf("[%v] Handling apid-exit message from node %v", m.Instance, m.Source)
	p := fmt.Sprintf("[%v] Handling apid-exit message from node %v", m.Instance, m.Source)
	logging.PrintLog(verbose, logging.NormalLog, p)

	if !isConsistentInstanceEpoch(m.Instance, m.Epoch) {
		log.Printf("[%v] inconsistent instance/epoch in APID_EXIT: epoch=%v", m.Instance, m.Epoch)
		return
	}

	payload := m.Payload
	s, err := BytesToVstructSlice(payload)
	if err != nil {
		log.Printf("[%v] malformed APID_EXIT payload from node %v: %v", m.Instance, m.Source, err)
		return
	}

	if len(s) == 2 {
		v0, s0 := s[0].V, s[0].Sigma
		v1, s1 := s[1].V, s[1].Sigma
		if bytes.Equal(v0, v1) {
			log.Printf("[%v] ignoring APID_EXIT from node %v: proof is not conflicting", m.Instance, m.Source)
			return
		}
		if cryptolib.VerifySig(utils.IntToInt64(m.Instance%n), v0, s0) && cryptolib.VerifySig(utils.IntToInt64(m.Instance%n), v1, s1) {
			log.Printf("len(s) == 2 Collecting exit message for instance %v", m.Instance)
			Exit(m.Instance)
		}
	}
}
