package hacss

import "sync"

// IntBlitzSetSendMap stores one Blitz_SetSend per instance.
type IntBlitzSetSendMap struct {
	m map[int]Blitz_SetSend
	sync.RWMutex
}

func (s *IntBlitzSetSendMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]Blitz_SetSend)
}

func (s *IntBlitzSetSendMap) Insert(key int, value Blitz_SetSend) {
	s.Lock()
	defer s.Unlock()
	s.m[key] = value
}

func (s *IntBlitzSetSendMap) Get(key int) (Blitz_SetSend, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[key]
	return v, ok
}

func (s *IntBlitzSetSendMap) Delete(key int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, key)
}

func (s *IntBlitzSetSendMap) GetAll() map[int]Blitz_SetSend {
	s.RLock()
	defer s.RUnlock()
	res := make(map[int]Blitz_SetSend, len(s.m))
	for k, v := range s.m {
		res[k] = v
	}
	return res
}

// IntBlitzEchoMap stores echo messages keyed by sender id for one instance.
type IntBlitzEchoMap struct {
	m map[int]Blitz_SetEcho
	sync.RWMutex
}

func (s *IntBlitzEchoMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]Blitz_SetEcho)
}

func (s *IntBlitzEchoMap) Insert(sender int, value Blitz_SetEcho) {
	s.Lock()
	defer s.Unlock()
	s.m[sender] = value
}

func (s *IntBlitzEchoMap) Get(sender int) (Blitz_SetEcho, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[sender]
	return v, ok
}

func (s *IntBlitzEchoMap) GetAll() map[int]Blitz_SetEcho {
	s.RLock()
	defer s.RUnlock()
	res := make(map[int]Blitz_SetEcho, len(s.m))
	for k, v := range s.m {
		res[k] = v
	}
	return res
}

func (s *IntBlitzEchoMap) GetCount() int {
	s.RLock()
	defer s.RUnlock()
	return len(s.m)
}

func (s *IntBlitzEchoMap) Delete(sender int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, sender)
}

// IntIntBlitzEchoMap stores instance -> sender -> Blitz_SetEcho.
type IntIntBlitzEchoMap struct {
	m map[int]IntBlitzEchoMap
	sync.RWMutex
}

func (s *IntIntBlitzEchoMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]IntBlitzEchoMap)
}

func (s *IntIntBlitzEchoMap) Insert(instance int, sender int, value Blitz_SetEcho) {
	s.Lock()
	defer s.Unlock()
	inner, ok := s.m[instance]
	next := IntBlitzEchoMap{m: make(map[int]Blitz_SetEcho)}
	if ok {
		for k, v := range inner.m {
			next.m[k] = v
		}
	}
	next.m[sender] = value
	s.m[instance] = next
}

func (s *IntIntBlitzEchoMap) Get(instance int) (IntBlitzEchoMap, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[instance]
	return v, ok
}

func (s *IntIntBlitzEchoMap) GetCount(instance int) int {
	s.RLock()
	inner, ok := s.m[instance]
	s.RUnlock()
	if !ok {
		return 0
	}
	return inner.GetCount()
}

func (s *IntIntBlitzEchoMap) Delete(instance int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, instance)
}

// IntBlitzReadyMap stores ready messages keyed by sender id for one instance.
type IntBlitzReadyMap struct {
	m map[int]Blitz_SetReady
	sync.RWMutex
}

func (s *IntBlitzReadyMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]Blitz_SetReady)
}

func (s *IntBlitzReadyMap) Insert(sender int, value Blitz_SetReady) {
	s.Lock()
	defer s.Unlock()
	s.m[sender] = value
}

func (s *IntBlitzReadyMap) Get(sender int) (Blitz_SetReady, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[sender]
	return v, ok
}

func (s *IntBlitzReadyMap) GetAll() map[int]Blitz_SetReady {
	s.RLock()
	defer s.RUnlock()
	res := make(map[int]Blitz_SetReady, len(s.m))
	for k, v := range s.m {
		res[k] = v
	}
	return res
}

func (s *IntBlitzReadyMap) GetCount() int {
	s.RLock()
	defer s.RUnlock()
	return len(s.m)
}

func (s *IntBlitzReadyMap) Delete(sender int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, sender)
}

// IntIntBlitzReadyMap stores instance -> sender -> Blitz_SetReady.
type IntIntBlitzReadyMap struct {
	m map[int]IntBlitzReadyMap
	sync.RWMutex
}

func (s *IntIntBlitzReadyMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]IntBlitzReadyMap)
}

func (s *IntIntBlitzReadyMap) Insert(instance int, sender int, value Blitz_SetReady) {
	s.Lock()
	defer s.Unlock()
	inner, ok := s.m[instance]
	next := IntBlitzReadyMap{m: make(map[int]Blitz_SetReady)}
	if ok {
		for k, v := range inner.m {
			next.m[k] = v
		}
	}
	next.m[sender] = value
	s.m[instance] = next
}

func (s *IntIntBlitzReadyMap) Get(instance int) (IntBlitzReadyMap, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[instance]
	return v, ok
}

func (s *IntIntBlitzReadyMap) GetCount(instance int) int {
	s.RLock()
	inner, ok := s.m[instance]
	s.RUnlock()
	if !ok {
		return 0
	}
	return inner.GetCount()
}

func (s *IntIntBlitzReadyMap) Delete(instance int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, instance)
}

// IntBlitzLocalOutputMap stores local sharing output per instance.
type IntBlitzLocalOutputMap struct {
	m map[int]Blitz_LocalOutput
	sync.RWMutex
}

func (s *IntBlitzLocalOutputMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]Blitz_LocalOutput)
}

func (s *IntBlitzLocalOutputMap) Insert(instance int, value Blitz_LocalOutput) {
	s.Lock()
	defer s.Unlock()
	s.m[instance] = value
}

func (s *IntBlitzLocalOutputMap) Get(instance int) (Blitz_LocalOutput, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[instance]
	return v, ok
}

func (s *IntBlitzLocalOutputMap) Delete(instance int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, instance)
}

// IntBlitzReconstructShareMap stores reconstruct-share messages keyed by sender id.
type IntBlitzReconstructShareMap struct {
	m map[int]Blitz_ReconstructShare
	sync.RWMutex
}

func (s *IntBlitzReconstructShareMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]Blitz_ReconstructShare)
}

func (s *IntBlitzReconstructShareMap) Insert(sender int, value Blitz_ReconstructShare) {
	s.Lock()
	defer s.Unlock()
	s.m[sender] = value
}

func (s *IntBlitzReconstructShareMap) Get(sender int) (Blitz_ReconstructShare, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[sender]
	return v, ok
}

func (s *IntBlitzReconstructShareMap) GetAll() map[int]Blitz_ReconstructShare {
	s.RLock()
	defer s.RUnlock()
	res := make(map[int]Blitz_ReconstructShare, len(s.m))
	for k, v := range s.m {
		res[k] = v
	}
	return res
}

func (s *IntBlitzReconstructShareMap) GetCount() int {
	s.RLock()
	defer s.RUnlock()
	return len(s.m)
}

func (s *IntBlitzReconstructShareMap) Delete(sender int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, sender)
}

// IntIntBlitzReconstructShareMap stores instance -> sender -> reconstruct-share.
type IntIntBlitzReconstructShareMap struct {
	m map[int]IntBlitzReconstructShareMap
	sync.RWMutex
}

func (s *IntIntBlitzReconstructShareMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]IntBlitzReconstructShareMap)
}

func (s *IntIntBlitzReconstructShareMap) Insert(instance int, sender int, value Blitz_ReconstructShare) {
	s.Lock()
	defer s.Unlock()
	inner, ok := s.m[instance]
	next := IntBlitzReconstructShareMap{m: make(map[int]Blitz_ReconstructShare)}
	if ok {
		for k, v := range inner.m {
			next.m[k] = v
		}
	}
	next.m[sender] = value
	s.m[instance] = next
}

func (s *IntIntBlitzReconstructShareMap) Get(instance int) (IntBlitzReconstructShareMap, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[instance]
	return v, ok
}

func (s *IntIntBlitzReconstructShareMap) GetCount(instance int) int {
	s.RLock()
	inner, ok := s.m[instance]
	s.RUnlock()
	if !ok {
		return 0
	}
	return inner.GetCount()
}

func (s *IntIntBlitzReconstructShareMap) Delete(instance int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, instance)
}

// IntBlitzReconstructOutputMap stores reconstruction output per instance.
type IntBlitzReconstructOutputMap struct {
	m map[int]Blitz_ReconstructOutput
	sync.RWMutex
}

func (s *IntBlitzReconstructOutputMap) Init() {
	s.Lock()
	defer s.Unlock()
	s.m = make(map[int]Blitz_ReconstructOutput)
}

func (s *IntBlitzReconstructOutputMap) Insert(instance int, value Blitz_ReconstructOutput) {
	s.Lock()
	defer s.Unlock()
	s.m[instance] = value
}

func (s *IntBlitzReconstructOutputMap) Get(instance int) (Blitz_ReconstructOutput, bool) {
	s.RLock()
	defer s.RUnlock()
	v, ok := s.m[instance]
	return v, ok
}

func (s *IntBlitzReconstructOutputMap) Delete(instance int) {
	s.Lock()
	defer s.Unlock()
	delete(s.m, instance)
}
