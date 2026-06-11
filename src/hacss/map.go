package hacss

import (
	"go.dedis.ch/kyber/v3"
	"sync"
	"time"
)

type Int_BatchPolyMap struct {
	m map[int]Batch_Poly
	sync.RWMutex
}

func (s *Int_BatchPolyMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]Batch_Poly)
}

func (s *Int_BatchPolyMap) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		delete(s.m, key)
	}
}

func (s *Int_BatchPolyMap) Get(key int) (Batch_Poly, bool) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		return s.m[key], true
	}
	var emp Batch_Poly
	return emp, false
}

func (s *Int_BatchPolyMap) GetAll() map[int]Batch_Poly {
	s.Lock()
	defer s.Unlock()
	return s.m
}

func (s *Int_BatchPolyMap) Insert(key int, value Batch_Poly) {
	s.Lock()
	defer s.Unlock()
	s.m[key] = value
}

func (s *Int_BatchPolyMap) GetCount() int {
	s.Lock()
	defer s.Unlock()
	var tmp []Batch_Poly
	for _, v := range s.m {
		tmp = append(tmp, v)
	}
	return len(tmp)
}

type IntPolyresultMap struct {
	m map[int]PolyResult
	sync.RWMutex
}

func (s *IntPolyresultMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]PolyResult)
}

func (s *IntPolyresultMap) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		delete(s.m, key)
	}
}

func (s *IntPolyresultMap) Get(key int) (PolyResult, bool) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		return s.m[key], true
	}
	var emp PolyResult
	return emp, false
}

func (s *IntPolyresultMap) GetAll() map[int]PolyResult {
	s.Lock()
	defer s.Unlock()
	return s.m
}

func (s *IntPolyresultMap) Insert(key int, value PolyResult) {
	s.Lock()
	defer s.Unlock()
	s.m[key] = value
}

func (s *IntPolyresultMap) GetCount() int {
	s.Lock()
	defer s.Unlock()
	var tmp []PolyResult
	for _, v := range s.m {
		tmp = append(tmp, v)
	}
	return len(tmp)
}

type IntIntPolyresultMap struct {
	m map[int]IntPolyresultMap
	sync.RWMutex
}

func (s *IntIntPolyresultMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]IntPolyresultMap)
}

func (s *IntIntPolyresultMap) Insert(index int, input int, value PolyResult) {
	s.Lock()
	defer s.Unlock()
	es, exi := s.m[index]
	if !exi {
		var newtmp IntPolyresultMap
		newtmp.Init()
		newtmp.Insert(input, value)
		s.m[index] = newtmp
		return
	}
	es.Insert(input, value)
	s.m[index] = es
}

func (s *IntIntPolyresultMap) Get(key int) (IntPolyresultMap, bool) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		return s.m[key], true
	}
	var emp IntPolyresultMap
	return emp, false
}

func (s *IntIntPolyresultMap) GetCount(index int, rindex int, input int) int {
	s.Lock()
	defer s.Unlock()
	es, exi := s.m[index]
	if !exi {
		return 0
	}
	return es.GetCount()
}

func (s *IntIntPolyresultMap) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, key)
}

type IntPointMap struct {
	m map[int]kyber.Point
	sync.RWMutex
}

func (s *IntPointMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]kyber.Point)
}

func (s *IntPointMap) Insert(input int, value kyber.Point) {
	s.Lock()
	defer s.Unlock()
	s.m[input] = value
}

func (s *IntPointMap) Get(key int) (kyber.Point, bool) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		return s.m[key], true
	}
	var emp kyber.Point
	return emp, false
}

func (s *IntPointMap) GetAll() map[int]kyber.Point {
	s.Lock()
	defer s.Unlock()
	return s.m
}

func (s *IntPointMap) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		delete(s.m, key)
	}
}

func (s *IntPointMap) GetCount() int {
	s.Lock()
	defer s.Unlock()
	var tmp []kyber.Point
	for _, v := range s.m {
		tmp = append(tmp, v)
	}
	return len(tmp)
}

type IntScalarMap struct {
	m map[int]kyber.Scalar
	sync.RWMutex
}

func (s *IntScalarMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]kyber.Scalar)
}

func (s *IntScalarMap) Insert(input int, value kyber.Scalar) {
	s.Lock()
	defer s.Unlock()
	s.m[input] = value
}

func (s *IntScalarMap) Get(key int) (kyber.Scalar, bool) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		return s.m[key], true
	}
	var emp kyber.Scalar
	return emp, false
}

func (s *IntScalarMap) GetAll() map[int]kyber.Scalar {
	s.Lock()
	defer s.Unlock()
	return s.m
}

func (s *IntScalarMap) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		delete(s.m, key)
	}
}

func (s *IntScalarMap) GetCount() int {
	s.Lock()
	defer s.Unlock()
	var tmp []kyber.Scalar
	for _, v := range s.m {
		tmp = append(tmp, v)
	}
	return len(tmp)
}

type IntIntScalr struct {
	msg map[int]IntScalarMap
	sync.RWMutex
}

func (s *IntIntScalr) Init() {
	s.Lock()
	defer s.Unlock()
	s.msg = make(map[int]IntScalarMap)
}

func (s *IntIntScalr) Get(index int) *IntScalarMap {
	s.Lock()
	defer s.Unlock()
	data, exi := s.msg[index]
	if !exi {
		var tmp IntScalarMap
		return &tmp
	}
	return &data
}

func (s *IntIntScalr) Insert(index int, input *IntScalarMap) {
	s.Lock()
	defer s.Unlock()
	s.msg[index] = *input
}

func (s *IntIntScalr) InsertValue(index int, rindex int, msg kyber.Scalar) {
	s.Lock()
	defer s.Unlock()

	tmp, exi := s.msg[index]
	if !exi {
		var newtmp IntScalarMap
		newtmp.Init()
		newtmp.Insert(rindex, msg)
		s.msg[index] = newtmp
		return
	}
	tmp.Insert(rindex, msg)
	s.msg[index] = tmp
}

func (s *IntIntScalr) GetValue(index int, rindex int) (kyber.Scalar, bool) {
	s.RLock()
	defer s.RUnlock()

	tmp, exi := s.msg[index]
	if !exi {
		var emp kyber.Scalar
		return emp, false
	}
	v, e := tmp.Get(rindex)
	if !e {
		var emp kyber.Scalar
		return emp, false
	}
	return v, true
}

func (s *IntIntScalr) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.msg[key]
	if exist {
		delete(s.msg, key)
	}
}

type Int_latency struct {
	m map[int]time.Duration
	sync.RWMutex
}

func (s *Int_latency) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]time.Duration)
}

func (s *Int_latency) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		delete(s.m, key)
	}
}

func (s *Int_latency) Get(key int) (time.Duration, bool) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		return s.m[key], true
	}
	var emp time.Duration
	return emp, false
}

func (s *Int_latency) GetAll() map[int]time.Duration {
	s.Lock()
	defer s.Unlock()
	return s.m
}

func (s *Int_latency) Insert(key int, value time.Duration) {
	s.Lock()
	defer s.Unlock()
	s.m[key] = value
}

func (s *Int_latency) GetCount() int {
	s.Lock()
	defer s.Unlock()
	var tmp []time.Duration
	for _, v := range s.m {
		tmp = append(tmp, v)
	}
	return len(tmp)
}

type Int_time struct {
	m map[int]time.Time
	sync.RWMutex
}

func (s *Int_time) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]time.Time)
}

func (s *Int_time) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		delete(s.m, key)
	}
}

func (s *Int_time) Get(key int) (time.Time, bool) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.m[key]
	if exist {
		return s.m[key], true
	}
	var emp time.Time
	return emp, false
}

func (s *Int_time) GetAll() map[int]time.Time {
	s.Lock()
	defer s.Unlock()
	return s.m
}

func (s *Int_time) Insert(key int, value time.Time) {
	s.Lock()
	defer s.Unlock()
	s.m[key] = value
}

func (s *Int_time) GetCount() int {
	s.Lock()
	defer s.Unlock()
	var tmp []time.Time
	for _, v := range s.m {
		tmp = append(tmp, v)
	}
	return len(tmp)
}

type IntInt_time struct {
	msg map[int]Int_time
	sync.RWMutex
}

func (s *IntInt_time) Init() {
	s.Lock()
	defer s.Unlock()
	s.msg = make(map[int]Int_time)
}

func (s *IntInt_time) Get(index int) *Int_time {
	s.Lock()
	defer s.Unlock()
	data, exi := s.msg[index]
	if !exi {
		var tmp Int_time
		return &tmp
	}
	return &data
}

func (s *IntInt_time) Insert(index int, input *Int_time) {
	s.Lock()
	defer s.Unlock()
	s.msg[index] = *input
}

func (s *IntInt_time) InsertValue(index int, rindex int, msg time.Time) {
	s.Lock()
	defer s.Unlock()

	tmp, exi := s.msg[index]
	if !exi {
		var newtmp Int_time
		newtmp.Init()
		newtmp.Insert(rindex, msg)
		s.msg[index] = newtmp
		return
	}
	tmp.Insert(rindex, msg)
	s.msg[index] = tmp
}

func (s *IntInt_time) GetValue(index int, rindex int) (time.Time, bool) {
	s.RLock()
	defer s.RUnlock()

	tmp, exi := s.msg[index]
	if !exi {
		var emp time.Time
		return emp, false
	}
	v, e := tmp.Get(rindex)
	if !e {
		var emp time.Time
		return emp, false
	}
	return v, true
}

func (s *IntInt_time) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	_, exist := s.msg[key]
	if exist {
		delete(s.msg, key)
	}
}
