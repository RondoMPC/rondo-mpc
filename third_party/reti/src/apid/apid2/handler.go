package apid2

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"log"
	"reti/src/broadcast/ra2"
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
	H     []byte
	Bi    []byte
	Di    []byte
}
type IntVstructMap struct {
	m map[int]Vstruct
	sync.RWMutex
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
	s.Lock()
	defer s.Unlock()
	v, exi := s.m[key]
	return v, exi
}

type IntVstructArrMap struct {
	m map[int][]Vstruct
	sync.RWMutex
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

func (s *IntVstructArrMap) InsertIfAbsentByHUnderLimit(key int, value Vstruct, limit int) (bool, int) {
	s.Lock()
	defer s.Unlock()

	for _, existing := range s.m[key] {
		if bytes.Equal(existing.H, value.H) {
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
	for _, value := range s.m[key] {
		if bytes.Equal(value.V, v) {
			return true
		}
	}
	return false
}

func (s *IntVstructArrMap) IsContains_H(key int, v []byte) bool {
	s.RLock()
	defer s.RUnlock()
	for _, value := range s.m[key] {
		if bytes.Equal(value.H, v) {
			return true
		}
	}
	return false
}

var V IntVstructMap
var E IntVstructArrMap
var O utils.IntByteMap

func HandleAPID_SEND(m message.ReplicaMessage) {
	// log.Printf("[%v] Handling apid-send message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling apid-send message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	decoded, err := BytesToVstruct(m.Payload)
	if err != nil {
		log.Printf("[%v] malformed APID_SEND payload from node %v: %v", m.Instance, m.Source, err)
		p := fmt.Sprintf("[%v] malformed APID_SEND payload from node %v: %v", m.Instance, m.Source, err)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}
	v, sig, h := decoded.V, decoded.Sigma, decoded.H

	datatmp, suctmp := ra2.ErasureEncodingWithMerkle(v, quorum.SQuorumSize(), quorum.NSize())
	if !suctmp {
		log.Printf("[%v] failed to recompute erasure coding in APID_SEND from node %v", m.Instance, m.Source)
		p := fmt.Sprintf("[%v] failed to recompute erasure coding in APID_SEND from node %v", m.Instance, m.Source)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}
	if !bytes.Equal(datatmp[0].MerkleRoot, h) {
		log.Printf("[%v] invalid APID_SEND payload from node %v: root mismatch", m.Instance, m.Source)
		p := fmt.Sprintf("[%v] invalid APID_SEND payload from node %v: root mismatch", m.Instance, m.Source)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	if cryptolib.VerifySig(m.Source, h, sig) && m.Source == int64(m.Instance%n) {
		markBreakdownStartFromValidMessage(m.Instance)
		V.Insert(m.Instance, Vstruct{V: v, Sigma: sig})
		E.InsertIfAbsentByHUnderLimit(m.Instance, Vstruct{H: h, Sigma: sig}, 2)
		if archiveHook != nil {
			archiveHook(m.Instance, v)
		}
	} else {
		log.Printf("!VerifySig:%v ; m.Source != int64(m.Instance%%n):%v\n", !cryptolib.VerifySig(m.Source, h, sig), m.Source != int64(m.Instance%n))
		p := fmt.Sprintf("!VerifySig:%v ; m.Source != int64(m.Instance%%n):%v\n", !cryptolib.VerifySig(m.Source, h, sig), m.Source != int64(m.Instance%n))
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
	sender.SendToNode(msgbyte, m.Source, message.APID)
}

func HandleAPID_REP(m message.ReplicaMessage) {
	// log.Printf("[%v] Handling apid-rep message from node %v", m.Instance, m.Source)
	// p := fmt.Sprintf("[%v] Handling apid-rep message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	expectedInstance := localInstanceForEpoch(m.Epoch)
	if m.Instance != expectedInstance {
		log.Printf("[%v] ignoring APID_REP for non-local instance, expected instance %v", m.Instance, expectedInstance)
		p := fmt.Sprintf("[%v] ignoring APID_REP for non-local instance, expected instance %v", m.Instance, expectedInstance)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	dispersestatus.Insert(m.Instance, int(m.Source))
}

func HandleAPID_FORWARD(m message.ReplicaMessage) {
	// p := fmt.Sprintf("[%v] Handling apid-forward message from node %v", m.Instance, m.Source)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	payload := m.Payload
	if payload == nil {
		forwardnilstatus.Insert(m.Instance, int(m.Source))
		v := forwardnilstatus.Get(m.Instance)
		if len(v) >= quorum.QuorumSize() {
			log.Printf("HandleAPID_FORWARD len(v) >= quorum.QuorumSize(),exit")
			p := "HandleAPID_FORWARD len(v) >= quorum.QuorumSize(),exit"
			logging.PrintLog(verbose, logging.NormalLog, p)
			Exit(m.Instance)
		}
		return
	}

	v, err := ra2.BytesToShardWithMerkle(payload)
	if err != nil {
		log.Printf("[%v] malformed APID_FORWARD payload from node %v: %v", m.Instance, m.Source, err)
		p := fmt.Sprintf("[%v] malformed APID_FORWARD payload from node %v: %v", m.Instance, m.Source, err)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}
	if cryptolib.VerifySig(utils.IntToInt64(m.Instance%n), v.MerkleRoot, v.Sigma) && ra2.VerifyMerkleProof(v) {
		markBreakdownStartFromValidMessage(m.Instance)
		Collect(m.Instance, v.Data, v.Path, v.Index, v.MerkleRoot, v.Sigma)
	} else {
		log.Printf("APID2 %v HandleFORWARD for epoch %v !VerifyMerkleProof\n", m.Instance, m.Epoch)
		p := fmt.Sprintf("APID2 %v HandleFORWARD for epoch %v !VerifyMerkleProof\n", m.Instance, m.Epoch)
		logging.PrintLog(verbose, logging.NormalLog, p)
	}

}

func HandleAPID_EXIT(m message.ReplicaMessage) {
	p := fmt.Sprintf("[%v] Handling apid-exit message from node %v", m.Instance, m.Source)
	logging.PrintLog(verbose, logging.NormalLog, p)

	payload := m.Payload
	s, err := BytesToVstructSlice(payload)
	if err != nil {
		log.Printf("[%v] malformed APID_EXIT payload from node %v: %v", m.Instance, m.Source, err)
		p := fmt.Sprintf("[%v] malformed APID_EXIT payload from node %v: %v", m.Instance, m.Source, err)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	if len(s) == 2 {
		h0, s0 := s[0].H, s[0].Sigma
		h1, s1 := s[1].H, s[1].Sigma
		if bytes.Equal(h0, h1) {
			log.Printf("[%v] ignoring APID_EXIT from node %v: proof is not conflicting,h0=%v,h1=%v", m.Instance, m.Source, h0, h1)
			p := fmt.Sprintf("[%v] ignoring APID_EXIT from node %v: proof is not conflicting,h0=%v,h1=%v", m.Instance, m.Source, h0, h1)
			logging.PrintLog(verbose, logging.NormalLog, p)
			return
		}
		if cryptolib.VerifySig(utils.IntToInt64(m.Instance%n), h0, s0) && cryptolib.VerifySig(utils.IntToInt64(m.Instance%n), h1, s1) {
			log.Printf("HandleAPID_EXIT cryptolib.VerifySig,exit,h0=%v,h1=%v", h0, h1)
			p := fmt.Sprintf("HandleAPID_EXIT cryptolib.VerifySig,exit,h0=%v,h1=%v", h0, h1)
			logging.PrintLog(verbose, logging.NormalLog, p)
			Exit(m.Instance)
		}
	}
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
