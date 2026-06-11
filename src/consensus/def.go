package consensus

import (
	"hacss/src/aba/waterbear"
	"hacss/src/communication/sender"
	"hacss/src/config"
	"hacss/src/cryptolib"
	"hacss/src/hacss"
	"hacss/src/utils"
	"log"
	"sync"
	"time"
)

type ConsensusType int

const (
	WaterBearBiased ConsensusType = 1
	HotStuff        ConsensusType = 2
	Rondo           ConsensusType = 3
)

type RbcType int

const (
	RBC   RbcType = 0
	ECRBC RbcType = 1
)

type TypeOfBuffer int32

const (
	BUFFER TypeOfBuffer = 0
	CACHE  TypeOfBuffer = 1
)

type ConsensusStatus int

const (
	PREPREPARED ConsensusStatus = 0
	PREPARED    ConsensusStatus = 1
	COMMITTED   ConsensusStatus = 2
	BOTHPANDC   ConsensusStatus = 3
)

func GetInstanceID(input int) int {
	return input + n*epoch.Get() //baseinstance*epoch.Get()
}

func GetIndexFromInstanceID(input int, e int) int {
	return input - n*e
}

func GetInstanceIDsOfEpoch() []int {
	var output []int
	for i := 0; i < len(members); i++ {
		output = append(output, GetInstanceID(members[i]))
	}
	return output
}

func StartHandler(rid string, mem string) {
	id, errs = utils.StringToInt64(rid)
	if errs != nil {
		log.Printf("[Error] Replica id %v is not valid. Double check the configuration file", id)
		return
	}
	iid, _ = utils.StringToInt(rid)

	config.LoadConfig()
	cryptolib.StartCrypto(id, config.CryptoOption())
	consensus = ConsensusType(config.Consensus())

	n = config.FetchNumReplicas()
	B = config.FetchBatchSize()
	N = config.FetchNSize()
	curStatus.Init()
	epoch.Init()
	midTime = make(map[int]int64)
	queue.Init()
	verbose = config.FetchVerbose()
	sleepTimerValue = config.FetchSleepTimer()

	InitializeMembership()

	log.Printf("sleeptimer value %v", sleepTimerValue)
	switch consensus {
	case WaterBearBiased:
		log.Printf("running WaterBearBiased-BFT")
		InitWaterBearBFT(true)

		log.Printf("running HACSS")
		hacss.InitHACSS(id, n, verbose)

		waterbear.InitABA(id, n, verbose, members, sleepTimerValue)
		if config.ThresholdMode() == int(hacss.LowThreshold) {
			log.Println("start LowThreshold")
		} else if config.ThresholdMode() == int(hacss.HighThreshold) {
			log.Println("start HighThreshold")
		}
	case HotStuff:
		log.Printf("running HotStuff")
		InitHotStuff(id)
	case Rondo:
		log.Printf("running Rondo")
		InitRondo(id, mem)

		if mem == "0" {
			//hacss.InitBreeze(id, n, B, verbose) // Sisi's comments: need to double check the condition for inititalization
			// Latest Blitz uses InitBlitz(id, n, regularSlots, zero2TSlots).
			hacss.InitBlitz(id, n, N+B, B, verbose)
		}

	default:
		log.Fatalf("Consensus type not supported")
	}

	sender.StartSender(rid)
	go RequestMonitor()

	if consensus == Rondo {
		MemBershipRequest(mem)
	}
}

type QueueHead struct {
	Head string
	sync.RWMutex
}

func (c *QueueHead) Set(head string) {
	c.Lock()
	defer c.Unlock()
	c.Head = head
}

func (c *QueueHead) Get() string {
	c.RLock()
	defer c.RUnlock()
	return c.Head
}

type CurStatus struct {
	enum Status
	sync.RWMutex
}

type Status int

const (
	READY      Status = 0
	PROCESSING Status = 1
	VIEWCHANGE Status = 2
)

func (c *CurStatus) Set(status Status) {
	c.Lock()
	defer c.Unlock()
	c.enum = status
}

func (c *CurStatus) Init() {
	c.Lock()
	defer c.Unlock()
	c.enum = READY
}

func (c *CurStatus) Get() Status {
	c.RLock()
	defer c.RUnlock()
	return c.enum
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
