package apidmvba

import (
	"fmt"
	"log"
	aba "reti/src/aba/cobalt"
	apid "reti/src/apid/apid1"
	ra "reti/src/broadcast/ra1"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sync"
	"time"
)

var epoch utils.IntValue
var id int64
var iid int
var n int
var verbose bool
var members []int
var sleepTimerValue int
var mapMembers map[int]int
var allids []int
var curList []int

var llock sync.RWMutex

func QueryStatus(instanceid int) bool {
	llock.RLock()
	v, exist := finalstatus.Get(instanceid)
	llock.RUnlock()
	return exist && v
}

func QueryValue(instanceid int) []byte {
	llock.RLock()
	defer llock.RUnlock()
	v, exi := decidedvalue.Get(instanceid)
	if exi {
		return v
	}
	return nil
}

func StartMVBA(instanceid int, input []byte) {
	inputSummary := message.FormatClientInput(input)
	log.Printf("starting apid mvba epoch %v, instanceid %v, input %s", epoch.Get(), instanceid, inputSummary)
	p := fmt.Sprintf("starting apid mvba epoch %v, instanceid %v, input %s", epoch.Get(), instanceid, inputSummary)
	logging.PrintLog(verbose, logging.NormalLog, p)

	apid.Startdisperse(instanceid, input)
	go MonitorAPIDdisperseStatus(epoch.Get())
}

func MonitorAPIDdisperseStatus(e int) {
	for {
		if epoch.Get() > e {
			return
		}

		if apid.DisperseRepStatus(e) >= quorum.QuorumSize() {
			//log.Printf("MVBA epoch %v, instanceid %v, ProceedToIteration", e, GetInstanceID(e, iid))
			ProceedToIteration(e)
			return
		}
		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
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

	mapMembers = make(map[int]int)
	for i := 0; i < len(members); i++ {
		mapMembers[members[i]] = i
	}

	finalstatus.Init()
	decidedvalue.Init()

	InitPer()

	aba.InitABA(id, n, verbose, members, sleepTimerValue)
	aba.InitCoinType(true)
	var tmp []int
	curList = tmp
	ra.InitRA(id, n, verbose, sleepTimerValue)
	apid.InitAPID(id, n, verbose, sleepTimerValue)
	astatus.Init()
}

func InitParametersForEpoch(e int, instanceids []int) {
	epoch.Set(e)
	allids = instanceids
}
