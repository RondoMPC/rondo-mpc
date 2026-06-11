package consensus

import (
	"log"
	"reti/src/broadcast/ecrbc"
	"reti/src/communication/sender"
	"reti/src/config"
	"reti/src/cryptolib"
	"reti/src/mvba/constmvba"
	"reti/src/utils"
	"sync"
)

type ConsensusType int

const (
	PACE       ConsensusType = 6
	ProtoConst ConsensusType = 17
	APIDMVBA   ConsensusType = 50
	Reti       ConsensusType = 51
)

type RbcType int

const (
	RBC   RbcType = 0
	ECRBC RbcType = 1
)

func StartProcessing(data []byte) {
	switch consensus {
	case ProtoConst:
		StartProtoConst(data)
	case APIDMVBA:
		StartAPIDMVBA(data)
	case Reti:
		StartReti(data)
	}

}

func GetInstanceID(input int) int {
	return input + n*epoch.Get() //baseinstance*epoch.Get()
}

func GetInstanceIDsOfEpoch() []int {
	var output []int
	for i := 0; i < len(members); i++ {
		output = append(output, GetInstanceID(members[i]))
	}
	return output
}

func StartHandler(rid string) {
	id, errs = utils.StringToInt64(rid)

	if errs != nil {
		log.Printf("[Error] Replica id %v is not valid. Double check the configuration file", id)
		return
	}
	iid, _ = utils.StringToInt(rid)

	config.LoadConfig()
	cryptolib.StartCrypto(id, config.CryptoOption())
	consensus = ConsensusType(config.Consensus())
	rbcType = RbcType(config.RBCType())

	n = config.FetchNumReplicas()
	curStatus.Init()
	epoch.Init()
	queue.Init()
	verbose = config.FetchVerbose()
	sleepTimerValue = config.FetchSleepTimer()

	nodes := config.FetchNodes()
	for i := 0; i < len(nodes); i++ {
		nid, _ := utils.StringToInt(nodes[i])
		members = append(members, nid)
	}

	log.Printf("sleeptimer value %v", sleepTimerValue)
	switch consensus {
	case ProtoConst:
		log.Printf("running Const")
		InitProtoConst()
		ecrbc.InitECRBC(id, n, verbose)
		constmvba.InitMVBA(id, n, verbose, members, sleepTimerValue)
	case APIDMVBA:
		log.Printf("running APIDMVBA")
		//InitMVBA()
	case Reti:
		log.Printf("running Reti")
		InitReti()
	default:
		log.Fatalf("Consensus type not supported")
	}

	sender.StartSender(rid)
	go RequestMonitor()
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
