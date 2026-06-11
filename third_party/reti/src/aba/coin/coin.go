package coin

import (
	"log"
	"reti/src/communication/sender"
	"reti/src/cryptolib"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sync"
)

var curCoin utils.IntIntMapArr
var n int
var coinnodes utils.IntIntInt64SetMap
var coinShares utils.IntIntBytesMapArr
var alock sync.Mutex
var coinCond *sync.Cond
var round utils.IntIntMap //round number
var cachedMsg utils.IntIntBytesMapArr
var mapMembers map[int]int
var members []int
var verbose bool
var coinmode bool
var coinModeByInstance utils.IntBoolMap

func QueryCoin(instanceid int, roundnum int) int {
	return curCoin.GetValue(instanceid, roundnum)
}

func QueryCoinOk(instanceid int, roundnum int) (int, bool) {
	tmp := curCoin.Get(instanceid)
	if tmp == nil {
		return 0, false
	}
	return tmp.Get(roundnum)
}

func WaitCoin(instanceid int, roundnum int) int {
	ensureCoinCond()
	coinCond.L.Lock()
	defer coinCond.L.Unlock()
	for {
		if v, ok := QueryCoinOk(instanceid, roundnum); ok {
			return v
		}
		coinCond.Wait()
	}
}

func ensureCoinCond() {
	if coinCond == nil {
		coinCond = sync.NewCond(&sync.Mutex{})
	}
}

func signalCoinReady() {
	ensureCoinCond()
	coinCond.L.Lock()
	coinCond.Broadcast()
	coinCond.L.Unlock()
}

func modeForInstance(instanceid int) bool {
	v, exist := coinModeByInstance.Get(instanceid)
	if exist {
		return v
	}
	return coinmode
}

func SetModeForInstance(instanceid int, cm bool) {
	coinModeByInstance.Insert(instanceid, cm)
}

func GetIndex(instanceid int) int {
	return mapMembers[instanceid]
}

func GenCoin(nodeid int64, instanceid int, roundnum int) {
	round.Insert(instanceid, roundnum)
	// log.Printf("[coin] GenCoin start: node=%v instance=%v round=%v mode_full=%v", nodeid, instanceid, roundnum, !modeForInstance(instanceid))
	// p := fmt.Sprintf("[coin] GenCoin start: node=%v instance=%v round=%v mode_full=%v", nodeid, instanceid, roundnum, !modeForInstance(instanceid))
	// logging.PrintLog(verbose, logging.NormalLog, p)
	go HandleCachedMsg(instanceid, roundnum)
	sender.CoinBroadcast(nodeid, instanceid, roundnum, message.PRF)
}

func CacheMsg(instanceid int, roundnum int, msg []byte) {
	cachedMsg.InsertValue(instanceid, roundnum, msg)
}

func HandleCachedMsg(instanceid int, r int) {

	msgs := cachedMsg.GetAndClear(instanceid, r)

	if len(msgs) == 0 {
		return
	}

	// log.Printf("[%v] Handling cached coin message for round %v, len(msgs) %v", instanceid, r, len(msgs))
	// p := fmt.Sprintf("[%v] Handling cached coin message for round %v, len(msgs) %v", instanceid, r, len(msgs))
	// logging.PrintLog(verbose, logging.NormalLog, p)

	for i := 0; i < len(msgs); i++ {
		HandleCoinMsg(msgs[i])
	}

}

func HandleCoinMsg(rawMsg []byte) {
	m := message.DeserializeReplicaMessage(rawMsg)
	if !cryptolib.VerifyShare(m.Hash, m.Source, m.Payload) {
		log.Printf("ERROR! Cannot verify share from node %v", m.Source)
		return
	}

	//alock.Lock()
	r, exist := round.Get(m.Instance)

	if !exist {
		// log.Printf("[coin] cache share for unknown instance: instance=%v round=%v source=%v", m.Instance, m.Round, m.Source)
		// p := fmt.Sprintf("[coin] cache share for unknown instance: instance=%v round=%v source=%v", m.Instance, m.Round, m.Source)
		// logging.PrintLog(verbose, logging.NormalLog, p)
		CacheMsg(m.Instance, m.Round, rawMsg)
		return
	}

	// log.Printf("[%v] Handling coin message for round %v from node %v, curR %v", m.Instance, m.Round, m.Source, r)
	// p := fmt.Sprintf("[%v] Handling coin message for round %v from node %v, curR %v", m.Instance, m.Round, m.Source, r)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	go HandleCachedMsg(m.Instance, r)

	if m.Round < r {
		// log.Printf("[coin] drop stale share: instance=%v round=%v source=%v cur_round=%v", m.Instance, m.Round, m.Source, r)
		// p := fmt.Sprintf("[coin] drop stale share: instance=%v round=%v source=%v cur_round=%v", m.Instance, m.Round, m.Source, r)
		// logging.PrintLog(verbose, logging.NormalLog, p)
		//alock.Unlock()
		return
	}
	if m.Round > r {
		//alock.Unlock()
		// p := fmt.Sprintf("[%v] cache coin message for round %v from node %v, curR %v", m.Instance, m.Round, m.Source, r)
		// logging.PrintLog(verbose, logging.NormalLog, p)
		// log.Printf("[coin] cache future share: instance=%v round=%v source=%v cur_round=%v", m.Instance, m.Round, m.Source, r)
		// p:= fmt.Sprintf("[coin] cache future share: instance=%v round=%v source=%v cur_round=%v", m.Instance, m.Round, m.Source, r)
		// logging.PrintLog(verbose, logging.NormalLog, p)
		CacheMsg(m.Instance, m.Round, rawMsg)
		return
	}

	//

	len1 := coinnodes.GetLen(m.Instance, m.Round)
	coinnodes.Insert(m.Instance, m.Round, m.Source)
	len2 := coinnodes.GetLen(m.Instance, m.Round)
	if len2 > len1 {
		coinShares.InsertValueAndInt(m.Instance, m.Round, m.Payload, m.Source)
	}

	idarr, shares := coinShares.GetAllValue(m.Instance, m.Round)
	// log.Printf("[coin] share tally: instance=%v round=%v unique_nodes=%v share_count=%v threshold=%v ids=%v", m.Instance, m.Round, len2, len(idarr), quorum.SQuorumSize(), idarr)
	// p := fmt.Sprintf("[coin] share tally: instance=%v round=%v unique_nodes=%v share_count=%v threshold=%v ids=%v", m.Instance, m.Round, len2, len(idarr), quorum.SQuorumSize(), idarr)
	// logging.PrintLog(verbose, logging.NormalLog, p)
	if len2 >= quorum.SQuorumSize() && len(idarr) >= quorum.SQuorumSize() {

		prfval := cryptolib.CombineShares(idarr, shares)
		h := cryptolib.GenHash(prfval)
		var coin int
		cm := modeForInstance(m.Instance)
		if cm {
			coin = int(h[1]) & 1
		} else {
			coin = utils.BytesToInt(h)
		}

		//log.Printf("[Coin %v], round %v, value %v, len shares %v, idarr %v, prfval %s, h[0] %v", m.Instance, m.Round, coin, len(shares), idarr, prfval, int(h[0]))
		curCoin.InsertValue(m.Instance, m.Round, coin)
		// log.Printf("[coin] coin ready: instance=%v round=%v value=%v mode_full=%v ids=%v", m.Instance, m.Round, coin, !cm, idarr)
		// p:= fmt.Sprintf("[coin] coin ready: instance=%v round=%v value=%v mode_full=%v ids=%v", m.Instance, m.Round, coin, !cm, idarr)
		// logging.PrintLog(verbose, logging.NormalLog, p)
		//p = fmt.Sprintf("[%v]----round %v, coin value %v", m.Instance, r, coin)
		//logging.PrintLog(verbose, logging.NormalLog, p)
		signalCoinReady()
	}
	//alock.Unlock()
}

func SetMode(cm bool) {
	coinmode = cm
}

func InitCoin(num int, id int64, k int, mem []int, ver bool) {
	n = num
	verbose = ver
	coinmode = true
	coinCond = sync.NewCond(&sync.Mutex{})
	coinModeByInstance.Init()
	curCoin.Init()
	coinnodes.Init()
	coinShares.Init(n)
	cachedMsg.Init(n)
	round.Init()
	cryptolib.StartThSig(id, k)
	members = mem
	mapMembers = make(map[int]int)
	for i := 0; i < len(members); i++ {
		round.Insert(members[i], 0)
		mapMembers[members[i]] = i
	}
}

func ClearCoin(instanceid int) {
	//coinShares.Delete(instanceid)
	//coinnodes.Delete(instanceid)
	// log.Printf("[coin] ClearCoin noop: instance=%v", instanceid)
	// p:= fmt.Sprintf("[coin] ClearCoin noop: instance=%v", instanceid)
	// logging.PrintLog(verbose, logging.NormalLog, p)
}
