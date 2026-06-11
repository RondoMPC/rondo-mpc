package consensus

import (
	"log"
	apid "reti/src/apid/apid1"
	ra "reti/src/broadcast/ra1"
	"reti/src/mvba/apidmvba"
	"reti/src/utils"
	"time"
)

func APIDMonitorAPIDMVBAStatus(e int) {
	for {
		if epoch.Get() > e {
			return
		}

		status := apidmvba.QueryStatus(e) // 获取e的mvba finalstatus
		if status {
			val := apidmvba.QueryValue(e) // 获取e的mvba decidedvalue
			log.Printf("[diag] protocol complete: APIDMVBA epoch=%v queue_len=%v output_size=%v", e, queue.GrabQLen(), len(val))

			outputSize.Set(1)
			curStatus.Set(READY)

			ExitEpoch()
			return
		}

		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
	}
}

func StartAPIDMVBA(data []byte) {
	t1 = utils.MakeTimestamp()
	InitMVBA()

	log.Printf("[diag] StartAPIDMVBA: epoch=%v instance=%v queue_len=%v", epoch.Get(), GetInstanceID(iid), queue.GrabQLen())
	apidmvba.StartMVBA(GetInstanceID(iid), data)
	go APIDMonitorAPIDMVBAStatus(epoch.Get())
}

func InitMVBA() {
	InitStatus(n) //e++

	apidmvba.InitMVBA(id, n, verbose, members, sleepTimerValue)
	apidmvba.InitParametersForEpoch(epoch.Get(), GetInstanceIDsOfEpoch())
	ra.SetEpoch(epoch.Get())
	apid.SetEpoch(epoch.Get())

}
