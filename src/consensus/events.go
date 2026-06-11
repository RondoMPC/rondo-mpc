package consensus

import (
	"encoding/json"
	"fmt"
	"hacss/src/hacss"
	"hacss/src/logging"
	"hacss/src/message"
	"hacss/src/quorum"
	"hacss/src/utils"
	"log"
	"time"
)

var verbose bool //verbose level
var id int64     //id of server
var iid int      //id in type int, start a RBC using it to instanceid
var errs error
var queue Queue         // cached client requests
var queueHead QueueHead // hash of the request that is in the fist place of the queue
var sleepTimerValue int // sleeptimer for the while loop that continues to monitor the queue or the request status
var consensus ConsensusType
var rbcType RbcType
var n int
var members []int
var t1 int64
var baseinstance int
var B int
var N int
var batchSize int
var requestSize int

var midTime map[int]int64

func ExitEpoch() {
	t2 := utils.MakeTimestamp()
	if (t2 - t1) == 0 {
		log.Printf("Latancy is zero!")
		return
	}
	if outputSize.Get() == 0 {
		log.Printf("Finish zero instacne!")
		return
	}
	log.Printf("*****epoch ends, latency %v ms.", t2-t1)
	//log.Printf("*****epoch ends with  output size %v, latency %v ms, throughput %d, quorum tps %d", outputSize.Get(), t2-t1, int64(outputSize.Get()*batchSize*1000)/(t2-t1), int64(quorum.QuorumSize()*batchSize*1000)/(t2-t1))
	t3, exi := midTime[epoch.Get()]
	if !exi {
		log.Printf("can not get mid time for epoch %v", epoch.Get())
	} else {
		p := fmt.Sprintf("%v %v %v %v %v %v %v %v %v", quorum.FSize(), batchSize, int64(outputSize.Get()*batchSize*1000)/(t2-t1), int64(quorum.QuorumSize()*batchSize*1000)/(t2-t1), t2-t1, requestSize, outputSize.Get(), t3-t1, t2-t3)
		logging.PrintLog(true, logging.EvaluationLog, p)
	}

}

func CaptureRBCLat() {
	t3 := utils.MakeTimestamp()
	if (t3 - t1) == 0 {
		log.Printf("Latancy is zero!")
		return
	}
	log.Printf("*****RBC phase ends with %v ms", t3-t1)

}

func CaptureLastRBCLat() {
	t3 := utils.MakeTimestamp()
	if (t3 - t1) == 0 {
		log.Printf("Latancy is zero!")
		return
	}
	log.Printf("*****Final RBC phase ends with %v ms", t3-t1)

}

func RequestMonitor() {
	for {
		switch consensus {
		case WaterBearBiased:
			if curStatus.Get() == READY && !queue.IsEmpty() {
				curStatus.Set(PROCESSING)

				batch := queue.GrabWtihMaxLenAndClear()
				rops := message.RawOPS{
					OPS: batch,
				}
				data, err := rops.Serialize()
				if err != nil {
					continue
				}
				StartWaterBear(data, true)
			} else {
				time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
			}

		case HotStuff:
			if !Leader() {
				return
			}

			if !(curStatus.Get() == READY && (awaitingDecisionCopy.GetLen() > 0 || !queue.IsEmpty())) {
				if queue.IsEmpty() {
					time.Sleep(time.Duration(5*sleepTimerValue) * time.Millisecond)
				} else {
					time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
				}
				continue
			}
			curStatus.Set(PROCESSING)
			batch := queue.GrabWtihMaxLenAndClear()
			StartHotStuff(batch)

		case Rondo:
			/* Sisi's comments:
					1) we can use sleeptimervalue as the beacon frequency.
			        2) to use the rondo architecture, we need another condition that checks whether vss fo the current epoch has completed or not.
					3) the vss can proceed without waiting for the current one to complete
					4) we need to use epoch numbers (StartRondo function)
					TODO: for on-chain beacon, we need to remove transactions from the queue. */
			if !Leader() {
				return
			}

			if !(curStatus.Get() == READY && (awaitingDecisionCopy.GetLen() > 0 || !queue.IsEmpty())) {
				if queue.IsEmpty() {
					time.Sleep(time.Duration(5*sleepTimerValue) * time.Millisecond)
				} else {
					time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
				}
				continue
			}
			curStatus.Set(PROCESSING)
			batch := queue.GrabWtihMaxLenAndClear()
			StartRondo(batch)

		}
	}
}

func HandleRequest(request []byte, hash string) {
	//log.Printf("Handling request")
	//rawMessage := message.DeserializeMessageWithSignature(request)
	//m := message.DeserializeClientRequest(rawMessage.Msg)

	/*if !cryptolib.VerifySig(m.ID, rawMessage.Msg, rawMessage.Sig) {
		log.Printf("[Authentication Error] The signature of client request has not been verified.")
		return
	}*/
	//log.Printf("Receive len %v op %v\n",len(request),m.OP)
	batchSize = 1
	requestSize = len(request)
	queue.Append(request)
}

func HandleBatchRequest(requests []byte) {
	requestArr := DeserializeRequests(requests)
	//var hashes []string
	Len := len(requestArr)
	log.Printf("Handling batch requests with len %v\n", Len)
	//for i:=0;i<Len;i++{
	//	hashes = append(hashes,string(cryptolib.GenHash(requestArr[i])))
	//}
	//for i:=0;i<Len;i++{
	//	HandleRequest(requestArr[i],hashes[i])
	//}
	/*for i:=0;i<Len;i++{
		rawMessage := message.DeserializeMessageWithSignature(requestArr[i])
		m := message.DeserializeClientRequest(rawMessage.Msg)

		if !cryptolib.VerifySig(m.ID, rawMessage.Msg, rawMessage.Sig) {
			log.Printf("[Authentication Error] The signature of client logout request has not been verified.")
			return
		}
	}*/
	batchSize = Len
	requestSize = len(requestArr[0])
	queue.AppendBatch(requestArr)
}

// HandleTestHacssMsg start a hacss with a random secret.
func HandleTestHacssMsg(inputMsg []byte) {
	log.Printf("Handling test request.")
	hacss.StartHACSS(GetInstanceID(int(id)), nil)
}

// HandleTestBreezeMsg start a hacss with a random secret.
func HandleTestBreezeMsg(inputMsg []byte) {
	log.Printf("Handling test request.")
	for i := 0; i < 1; i++ {
		hacss.Cost.Delete(i)
		hacss.Cost_breeze_Count_average.Delete(i)
	}
	for i := 0; i < 1; i++ {
		hacss.SetEpoch(i)
		hacss.Start_Breeze(GetInstanceID(int(id)), nil)
		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond * 10)
		hacss.ClearStatus()

	}

}

// HandleTestBlitzMsg start a hacss with a random secret.
func HandleTestBlitzMsg(inputMsg []byte) {
	log.Printf("Handling test request.")
	for i := 0; i < 1; i++ {
		hacss.Cost.Delete(i)
		hacss.Cost_breeze_Count_average.Delete(i)
	}
	for i := 0; i < 1; i++ {
		hacss.SetEpoch(i)
		hacss.Start_Blitz(GetInstanceID(int(id)), nil)
		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond * 10)
		hacss.ClearStatus()

	}

}

// HandleRondoMsg start a hacss with a random secret.
func HandleRondoMsg(inputMsg []byte) {
	log.Printf("Handling Rondo Test Request.")
	//hacss.SetEpoch(epoch.Get())
	//hacss.Start_Breeze(GetInstanceID(int(id)), nil)
	hacss.Start_Blitz(GetInstanceID(int(id)), nil)

}

func DeserializeRequests(input []byte) [][]byte {
	var requestArr [][]byte
	json.Unmarshal(input, &requestArr)
	return requestArr
}
