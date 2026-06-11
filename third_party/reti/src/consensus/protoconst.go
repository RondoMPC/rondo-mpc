package consensus

import (
	"log"
	"reti/src/broadcast/ecrbc"
	"reti/src/broadcast/wrbc"
	"reti/src/mvba/constmvba"
	"reti/src/quorum"
	"reti/src/utils"
	"sync"
	"time"
)

var fulllist utils.Vec
var checker utils.IntValue
var started bool
var finalvec utils.Vec
var llock sync.RWMutex

func ProtoConstMonitorRBCStatus(e int) {

	for {
		if epoch.Get() > e {
			return
		}

		for i := 0; i < n; i++ {
			llock.RLock()
			curCount := astatus.GetCount()
			instanceid := GetInstanceID(members[i])
			status := ecrbc.QueryStatus(instanceid)
			llock.RUnlock()

			if !astatus.GetStatus(instanceid) && status {
				llock.Lock()
				astatus.Insert(instanceid, true)
				fulllist.Set(instanceid%n, 1)
				if astatus.GetCount() > curCount {
					//log.Printf("curcount %v, astatus.GetCount() %v, fulllist %v", curCount, astatus.GetCount(), fulllist.Get())
					constmvba.UpdateList(fulllist.Get())
				}
				llock.Unlock()
			}

			if astatus.GetCount() >= quorum.QuorumSize() {
				//llock.Lock()

				//llock.Unlock()

				elock.Lock()
				if !started {
					//log.Printf("fulllist %v", fulllist.Get())
					StartConstMVBAPhase(e)
					started = true
				}
				elock.Unlock()

			}

			elock.Lock()
			if astatus.GetCount() == n {
				elock.Unlock()
				return
			}
			elock.Unlock()

		}
		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
	}
}

func StartConstMVBAPhase(e int) {
	constmvba.StartMVBA(GetInstanceID(iid), e, fulllist.Get())
	go MonitorConstMVBAStatus(e)
}

func MonitorConstMVBAStatus(e int) {
	for {
		if epoch.Get() > e {
			return
		}

		status := constmvba.QueryStatus(e)
		if status {
			val := constmvba.QueryValue(e)
			WaitUntilReceived(val) //val=[1 0 1 1]
			log.Printf("[diag] protocol complete: ProtoConst epoch=%v queue_len=%v output_size=%v", e, queue.GrabQLen(), len(val))
			outputSize.Set(len(val))
			curStatus.Set(READY)

			ExitEpoch()
			constmvba.InitParametersForEpoch(epoch.Get(), GetInstanceIDsOfEpoch())
			return
		}

		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
	}
}

func WaitUntilReceived(vec []int) {
	allids := GetInstanceIDsOfEpoch() //allids=[8 9 10 11]
	for {
		for i := 0; i < len(vec); i++ {
			if vec[i] == 1 {
				ins := allids[i]
				if ecrbc.QueryReq(ins) != nil || ecrbc.QueryStatus(ins) == true {
					//if ecrbc.QueryStatus(ins) == true{
					finalvec.Set(i, 1) //Could be ecrbc decode error
				}
			}
		}
		if CheckVecStatus(vec, finalvec.Get()) {
			return
		}
	}
}

func CheckVecStatus(vec1 []int, vec2 []int) bool {
	for i := 0; i < len(vec1); i++ {
		if vec1[i] == 1 && vec2[i] == 0 {
			return false
		}
	}
	return true
}

func StartProtoConst(data []byte) {
	t1 = utils.MakeTimestamp()
	InitProtoConst()

	log.Printf("[diag] StartProtoConst: epoch=%v instance=%v queue_len=%v", epoch.Get(), GetInstanceID(iid), queue.GrabQLen())
	rbc_t1 := utils.MakeTimestamp()
	constmvba.GetRBCtT1(rbc_t1)
	ecrbc.StartECRBC(GetInstanceID(iid), data)
	go ProtoConstMonitorRBCStatus(epoch.Get())

}

func InitProtoConst() {
	InitStatus(n) //e++

	fulllist.Init(n)
	finalvec.Init(n)
	checker.Init()

	elock.Lock()
	started = false
	elock.Unlock()

	constmvba.InitParametersForEpoch(epoch.Get(), GetInstanceIDsOfEpoch())

	wrbc.SetEpoch(epoch.Get())
	ecrbc.SetEpoch(epoch.Get())
}
