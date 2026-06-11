package apidmvba

import (
	"log"
	"math/rand"
	"reti/src/aba/coin"
	apid "reti/src/apid/apid1"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sort"
	"time"
)

var round utils.IntIntMap
var curK utils.IntIntMap // tracking current instance number inside the consensus loop, map epoch to k
var astatus utils.IntBoolMap

var finalstatus utils.IntBoolMap
var decidedvalue utils.IntByteMap
var permutation []int
var shuffledids []int

func GetInstanceID(e int, r int) int {
	return r + n*e
}

func mvbaCoinInstance(e int) int {
	return 1000000 + e
}

func InitPer() {
	coin.InitCoin(n, id, quorum.SQuorumSize(), members, verbose)
}

func GetRandomPermutation(e int) []int { // shuffle of instance ids instead of node identities
	//log.Printf("MVBA epoch [%v] start to get permutation", e)
	// p := fmt.Sprintf("MVBA epoch [%v] start to get permutation", e)
	// logging.PrintLog(verbose, logging.NormalLog, p)
	if len(allids) == 0 {
		log.Printf("MVBA epoch [%v] permutation empty", e)
		return nil
	}

	coinval := make(chan int)
	go GetCoin(mvbaCoinInstance(e), 0, coinval)
	c := <-coinval

	// p := fmt.Sprintf("MVBA epoch [%v] raw allids=%v", e, allids)
	//logging.PrintLog(verbose, logging.NormalLog, p)

	shuffledids = append([]int(nil), allids...)
	sort.Ints(shuffledids)
	// p = fmt.Sprintf("MVBA epoch [%v] coin=%v candidates=%v", e, c, shuffledids)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	r := rand.New(rand.NewSource(utils.IntToInt64(c)))
	r.Shuffle(len(shuffledids), func(i, j int) { shuffledids[i], shuffledids[j] = shuffledids[j], shuffledids[i] })
	// p = fmt.Sprintf("MVBA epoch [%v] permutation %v", e, shuffledids)
	// logging.PrintLog(verbose, logging.NormalLog, p)
	return shuffledids
}

func GetCoin(instanceid int, roundnum int, r chan int) {
	waitTime := 1
	coin.ClearCoin(instanceid)
	coin.SetModeForInstance(instanceid, false)
	coin.GenCoin(id, instanceid, roundnum)
	for {
		v, ok := coin.QueryCoinOk(instanceid, roundnum)
		if ok {
			r <- v
			return
		}
		time.Sleep(time.Duration(waitTime) * time.Millisecond)
		waitTime = waitTime * 2
	}
}

func ProceedToIteration(e int) {
	permutation = GetRandomPermutation(e)
	if len(permutation) == 0 {
		log.Printf("MVBA epoch [%v] permutation empty after generation", e)
		return
	}

	// p := fmt.Sprintf("APIDMVBA epoch [%v] permutation %v", e, permutation)
	// logging.PrintLog(verbose, logging.NormalLog, p)
	StartLoop(e)
}

func StartLoop(e int) {
	r, _ := round.Get(e)
	if r >= n {
		log.Printf("Faltal error, number of iterations is longer than n")
		return
	}

	k := permutation[r]
	llock.Lock()
	curK.Insert(e, k)
	llock.Unlock()

	log.Printf("MVBA epoch [%v] round=%v permutation=%v selected_k=%v", e, r, permutation, k)
	apid.Startrecover(k)

	for {
		status := apid.QueryStatus(k)
		if status {
			break
		}
		time.Sleep(time.Duration(2*sleepTimerValue) * time.Millisecond)
	}

	value := apid.QueryValue(k)
	if value != nil {
		log.Printf("epoch: %v, value: %s", e, message.FormatClientInput(value))
		decidedvalue.Insert(e, value)
		finalstatus.Insert(e, true)
	} else {
		round.Increment(e)
		StartLoop(e)
	}
}
