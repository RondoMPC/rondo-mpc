package constmvba

import (
	"log"
	aba "reti/src/aba/pisa"
	"reti/src/broadcast/wrbc"
	"reti/src/quorum"
	"reti/src/utils"
	"sync"
)

var epoch utils.IntValue //epoch number
var id int64
var iid int
var n int
var verbose bool
var members []int
var sleepTimerValue int
var mapMembers map[int]int
var allids []int
var shuffledids []int

// ///newly added for constmvba
var curList []int
var insList []int
var llock sync.RWMutex
var receivedstatus utils.BoolValue
var committedhash []byte
var aba_t1 int64
var aba_t2 int64
var rbc_t1 int64
var rbc_t2 int64
var rbc_t3 int64
var iterationLock sync.Mutex
var iterationStarted utils.IntBoolMap
var decisionCallback func(epoch int)
var decisionCallbackLock sync.RWMutex

func QueryStatus(instanceid int) bool {
	llock.RLock()
	v, exist := finalstatus.Get(instanceid)
	llock.RUnlock()
	return exist && v == int(STATUS_TERMINATE)
}

func QueryValue(instanceid int) []int {
	llock.RLock()
	defer llock.RUnlock()
	return decidedvalue.Get(instanceid)
}

func UpdateList(input []int) {
	llock.Lock()
	defer llock.Unlock()
	tmp := make([]int, len(input))
	curList = tmp
	insList = tmp
	for i := 0; i < len(input); i++ {
		curList[i] = input[i]
		insList[i] = input[i]
	}

	for i := 0; i < len(input); i++ {
		if input[i] == 1 {
			insList[i] = allids[i]
		}
	}
	wrbc.UpdateList(insList)
}

func StartMVBA(instanceid int, e int, input []int) {
	log.Printf("starting const mvba epoch %v, instanceid %v, input %v", e, instanceid, input)
	rbc_t3 = utils.MakeTimestamp()
	wrbc.SetEpoch(e)
	wrbc.IterateCachedMsg(e)
	wrbc.StartRBC(instanceid, input)
	ProcessWRBCStatus(e)
}

func ProcessWRBCStatus(e int) {
	if epoch.Get() > e || len(allids) == 0 {
		return
	}

	for i := 0; i < n && i < len(allids); i++ {
		instanceid := allids[i]
		status := wrbc.QueryStatus(instanceid)
		if !astatus.GetStatus(instanceid) && status {
			llock.Lock()
			astatus.Insert(instanceid, true)
			RabaReprop(instanceid, e)
			llock.Unlock()
		}
	}
	if astatus.GetCount() >= quorum.QuorumSize() {
		startIterationOnce(e)
	}
}

func startIterationOnce(e int) {
	iterationLock.Lock()
	if iterationStarted.GetStatus(e) {
		iterationLock.Unlock()
		return
	}
	iterationStarted.Insert(e, true)
	iterationLock.Unlock()
	go ProceedToIteration(e)
}

func SetDecisionCallback(callback func(epoch int)) {
	decisionCallbackLock.Lock()
	decisionCallback = callback
	decisionCallbackLock.Unlock()
}

func notifyDecision(e int) {
	decisionCallbackLock.RLock()
	callback := decisionCallback
	decisionCallbackLock.RUnlock()
	if callback != nil {
		go callback(e)
	}
}

func InitMVBA(thisid int64, numNodes int, ver bool, mem []int, st int) {
	id = thisid
	iid, _ = utils.Int64ToInt(id)
	n = numNodes

	verbose = ver
	quorum.StartQuorum(n)
	members = mem
	sleepTimerValue = st

	round.Init()
	curK.Init()

	//initialize round numbers to 0 for all instances
	mapMembers = make(map[int]int)
	for i := 0; i < len(members); i++ {
		mapMembers[members[i]] = i
	}

	InitParameters()
	wrbc.SetDeliverCallback(func(instanceid int) {
		ProcessWRBCStatus(epoch.Get())
	})

	baseinstance = 1000 //hard-code to 1000 to avoid conflicts

	InitPer()

	aba.InitABA(id, n, verbose, members, sleepTimerValue)
	aba.InitCoinType(true)
}

func InitParameters() {
	epoch.Init()
	finalstatus.Init()
	wrbc.InitRBC(id, n, verbose, sleepTimerValue)
	decidedvalue.Init()
	astatus.Init()
	iterationStarted.Init()
}

func InitParametersForEpoch(e int, instanceids []int) {
	if epoch.Get() < e {
		epoch.Set(e)
	} else {
		return
	}
	allids = instanceids

	var tmp []int
	curList = tmp
	wrbc.InitRBC(id, n, verbose, sleepTimerValue)
	wrbc.SetDeliverCallback(func(instanceid int) {
		ProcessWRBCStatus(e)
	})
	astatus.Init()
}
