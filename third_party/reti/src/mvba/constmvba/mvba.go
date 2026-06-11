package constmvba

import (
	"bytes"
	"fmt"
	"log"
	"math/rand"
	"reti/src/aba/coin"
	aba "reti/src/aba/pisa"
	"reti/src/broadcast/wrbc"
	"reti/src/communication/sender"
	"reti/src/cryptolib"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sort"
)

type BAStatus int

const (
	STATUS_READY     BAStatus = 0
	STATUS_DECIDED   BAStatus = 1
	STATUS_TERMINATE BAStatus = 2
)

var baseinstance int
var finalstatus utils.IntIntMap // status for each instance, mape instance id to status
var round utils.IntIntMap
var curK utils.IntIntMap //tracking current instance number inside the consensus loop, map epoch to k
var astatus utils.IntBoolMap
var decidedvalue utils.IntVec  //map epoch to round number
var abastarted utils.BoolValue // used to track whether pi has already aba-proposed.
var permutation []int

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
	log.Printf("MVBA epoch [%v] start to get permutation", e)
	p := fmt.Sprintf("MVBA epoch [%v] start to get permutation", e)
	logging.PrintLog(verbose, logging.NormalLog, p)

	c := GetCoin(mvbaCoinInstance(e), 0)

	log.Printf("MVBA epoch [%v] raw allids=%v", e, allids)

	shuffledids = append([]int(nil), allids...)
	sort.Ints(shuffledids)
	log.Printf("MVBA epoch [%v] coin=%v candidates=%v", e, c, shuffledids)

	r := rand.New(rand.NewSource(utils.IntToInt64(c)))
	r.Shuffle(len(shuffledids), func(i, j int) { shuffledids[i], shuffledids[j] = shuffledids[j], shuffledids[i] })
	log.Printf("MVBA epoch [%v] permutation %v", e, shuffledids)
	return shuffledids
}

func GetCoin(instanceid int, roundnum int) int {
	coin.ClearCoin(instanceid)
	coin.SetModeForInstance(instanceid, false)
	coin.GenCoin(id, instanceid, roundnum)
	return coin.WaitCoin(instanceid, roundnum)
}

func ProceedToIteration(e int) {
	rbc_t2 = utils.MakeTimestamp()
	permutation = GetRandomPermutation(e)
	if len(permutation) == 0 {
		log.Printf("MVBA epoch [%v] permutation empty after generation", e)
		return
	}

	p := fmt.Sprintf("MVBA epoch [%v] permutation  %v", e, permutation)
	logging.PrintLog(verbose, logging.NormalLog, p)
	aba_t1 = utils.MakeTimestamp()
	StartLoop(e)
}

func StartLoop(e int) {
	abastarted.Set(false)
	r, _ := round.Get(e)
	if r >= n {
		log.Printf("Faltal error, number of iterations is longer than n")
		return
	}

	k := permutation[r]
	llock.Lock()
	curK.Insert(e, k)
	llock.Unlock()

	log.Printf("k: %v, e: %v, r: %v", k, e, r)

	_, any := astatus.Get(k)

	abainstanceid := GetInstanceID(e, r)
	if any {
		aba.StartABAFromRoundZero(abainstanceid, 1)
	} else {
		abastarted.Set(true)
		aba.StartABAFromRoundZero(abainstanceid, 0)
	}

	aba.WaitStatus(abainstanceid)

	value := aba.QueryValue(abainstanceid)

	if value == 1 {
		aba_t2 = utils.MakeTimestamp()
		p := fmt.Sprintf("RBC1:RBC2:RABA %v %v %v", rbc_t3-rbc_t1, rbc_t2-rbc_t3, aba_t2-aba_t1)
		logging.PrintLog(true, logging.BreakdownLog, p)
		Decide(e, k, r)
	} else {
		round.Increment(e)
		StartLoop(e)
	}
}

func GetRBCtT1(t1 int64) {
	rbc_t1 = t1
}

func Decide(e int, k int, r int) {

	committedhash = wrbc.WaitReq(k)

	waitLogged := false
	for {
		llock.RLock()
		fs, exist := finalstatus.Get(e)
		llock.RUnlock()
		if exist && fs == int(STATUS_TERMINATE) {
			return
		}

		vec := wrbc.WaitVal(k)
		if vec == nil {
			if !waitLogged {
				log.Printf("MVBA epoch [%v] waiting for WRBC value after ABA=1, instance=%v, round=%v", e, k, r)
				waitLogged = true
			}
			continue
		}

		wmsg := message.WRBCMessage{
			Value: vec,
		}
		tmp, _ := wmsg.Serialize()
		curhash := cryptolib.GenInstanceHash(utils.IntToBytes(k), tmp)
		if bytes.Compare(committedhash, curhash) != 0 {
			log.Printf("MVBA epoch [%v] ignores WRBC value with mismatched hash, instance=%v, round=%v", e, k, r)
			return
		}

		llock.Lock()
		finalstatus.Insert(e, int(STATUS_TERMINATE))
		decidedvalue.Insert(e, vec)
		llock.Unlock()
		notifyDecision(e)

		msg := message.WRBCMessage{
			Mtype:    message.MVBA_DISTRIBUTE,
			Source:   id,
			Value:    vec,
			Instance: k,
			Epoch:    e,
		}

		msgbyte, err := msg.Serialize()
		if err != nil {
			log.Fatalf("failed to serialize RBC message")
		}
		sender.MACBroadcast(msgbyte, message.MVBA)
		return
	}
}

func RabaReprop(instanceid int, e int) {
	k, exi := curK.Get(e)
	if !exi {
		return
	}
	if instanceid != k {
		return
	}
	v := abastarted.Get()
	r, _ := round.Get(e)
	abainstanceid := GetInstanceID(e, r)
	if v {
		aba.StartABAFromRoundZero(abainstanceid, 1) //repropose
	}
}

func HandleDistributeMsg(inputMsg []byte) {
	tmpmsg := message.DeserializeMessageWithSignature(inputMsg)
	input := tmpmsg.Msg
	content := message.DeserializeWRBCMessage(input)

	llock.RLock()
	fs, exist := finalstatus.Get(content.Epoch)
	llock.RUnlock()
	if exist && fs == int(STATUS_TERMINATE) {
		return
	}

	if !cryptolib.VerifyMAC(content.Source, tmpmsg.Msg, tmpmsg.Sig) {
		log.Printf("[Authentication Error] The signature of distribute message has not been verified.")
		return
	}

	if content.Epoch != epoch.Get() {
		return
	}
	wmsg := message.WRBCMessage{
		Value: content.Value,
	}
	tmp, _ := wmsg.Serialize()
	curhash := cryptolib.GenInstanceHash(utils.IntToBytes(content.Instance), tmp)
	// A slow node may receive MVBA_DISTRIBUTE before its local ABA path reaches
	// Decide and assigns the package-level committedhash.  Validate the
	// distributed value against the WRBC commitment for the decided instance
	// carried in the message instead of the local current-round cache.
	committed := wrbc.WaitReq(content.Instance)
	if bytes.Compare(committed, curhash) == 0 {
		e := content.Epoch
		llock.Lock()
		finalstatus.Insert(e, int(STATUS_TERMINATE))
		decidedvalue.Insert(e, content.Value)
		llock.Unlock()
		notifyDecision(e)
	}
}
