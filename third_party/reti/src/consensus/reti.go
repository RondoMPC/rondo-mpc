package consensus

import (
	"fmt"
	"log"
	"math/rand"
	"reti/src/aba/coin"
	pisa "reti/src/aba/pisa"
	apid "reti/src/apid/apid2"
	ra "reti/src/broadcast/ra2"
	"reti/src/cryptolib"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"
	"sort"
	"time"

	"github.com/vmihailenco/msgpack"
)

type RetiPayload struct {
	Hash  []byte // h_{i,e}，把当前 batch 和上一 epoch 的 hash 串起来
	Value []byte // 当前 epoch 真正要分散的业务值
}

var retiReady utils.IntBoolMap   // R[e]，本地第 e 个传输 epoch 是否已经拿到 n-f 个 Rep
var retiWindow utils.IntIntMap   // W[k]，sender k 下一次还没交付的起始 epoch
var retiArchive utils.IntByteMap // 归档每个 gcins{k,e} 的本地已分散值，供后续跨 epoch 拼接

var permutation []int
var shuffledids []int
var allids []int
var curK utils.IntIntMap

func retiLog(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("%s", msg)
	logging.PrintLog(true, logging.NormalLog, msg)
}

func (p *RetiPayload) Serialize() ([]byte, error) {
	return msgpack.Marshal(p)
}

func DeserializeRetiPayload(input []byte) (RetiPayload, error) {
	var payload RetiPayload
	err := msgpack.Unmarshal(input, &payload)
	return payload, err
}

func retiInstanceID(senderID int, e int) int {
	return senderID + n*e // 把 sender 和 epoch 映射到唯一 gcins{k,e}
}

func retiCoinInstance(e int) int {
	return 1000000 + e
}

func retiBuildPayload(e int, value []byte) []byte {
	var prevHash []byte
	if e > 1 {
		prevInstance := retiInstanceID(iid, e-1) // 当前节点自己上一 epoch 的实例
		if prevPayload, exist := retiArchive.Get(prevInstance); exist {
			parsed, err := DeserializeRetiPayload(prevPayload)
			if err == nil {
				prevHash = parsed.Hash // 取出 h_{i,e-1}，实现 tex 里的链式哈希
			}
		}
	}

	hashInput := append([]byte(nil), value...) // 先放当前 batch
	hashInput = append(hashInput, prevHash...) // 再拼上上一 epoch 的 hash，形成 h_{i,e}=H(v_{i,e},h_{i,e-1})
	payload := RetiPayload{
		Hash:  cryptolib.GenHash(hashInput),
		Value: value,
	}
	serialized, err := payload.Serialize()
	if err != nil {
		log.Fatalf("failed to serialize reti payload: %v", err)
	}
	retiLog("Reti build payload: epoch=%v instance=%v has_prev_hash=%v hash_len=%v input=%s",
		e, retiInstanceID(iid, e), len(prevHash) > 0, len(payload.Hash), message.FormatClientInput(value))
	return serialized
}

func retiArchiveEpoch(e int, localPayload []byte) {
	localInstance := retiInstanceID(iid, e) // 先归档本节点本轮的 payload
	archivedCount := 0
	if localPayload != nil {
		retiArchive.Insert(localInstance, localPayload)
		archivedCount++
	}

	for _, senderID := range members {
		instanceid := retiInstanceID(senderID, e)
		if payload := apid.QueryDispersedValue(instanceid); payload != nil {
			retiArchive.Insert(instanceid, payload) // 再把当前 epoch 已知的其他 sender 值一起归档下来
			archivedCount++
		}
	}
	retiLog("Reti archive epoch=%v archived_entries=%v local_instance=%v", e, archivedCount, localInstance)
}

func retiArchiveInsert(instanceid int, payload []byte) {
	if payload == nil {
		return
	}
	retiArchive.Insert(instanceid, payload)
	//retiLog("Reti archive hook: instance=%v payload_len=%v", instanceid, len(payload))
}

func InitPer() {
	coin.InitCoin(n, id, quorum.SQuorumSize(), members, verbose)
}

func GetRandomPermutation(e int) []int { // shuffle of instance ids instead of node identities
	log.Printf("Reti epoch [%v] start to get permutation", e)
	p := fmt.Sprintf("Reti epoch [%v] start to get permutation", e)
	logging.PrintLog(verbose, logging.NormalLog, p)
	if len(allids) == 0 {
		retiLog("Reti epoch=%v permutation empty", e)
		return nil
	}

	coinval := make(chan int)
	go GetCoin(retiCoinInstance(e), 0, coinval)
	c := <-coinval

	log.Printf("Reti epoch [%v] raw allids=%v", e, allids)

	shuffledids = append([]int(nil), allids...)
	sort.Ints(shuffledids)
	log.Printf("Reti epoch [%v] coin=%v candidates=%v", e, c, shuffledids)

	r := rand.New(rand.NewSource(utils.IntToInt64(c)))
	r.Shuffle(len(shuffledids), func(i, j int) { shuffledids[i], shuffledids[j] = shuffledids[j], shuffledids[i] })
	log.Printf("Reti epoch [%v] permutation %v", e, shuffledids)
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

func retiAssembleBlocks(senderID int, e int, currentPayload []byte) ([][]byte, bool) {
	startEpoch, exist := retiWindow.Get(senderID)
	if !exist {
		startEpoch = 1 // sender 第一次被交付时，从 epoch 1 开始回放
	}
	if startEpoch < e {
		hasArchivedPrefix := false
		for epochIdx := startEpoch; epochIdx < e; epochIdx++ {
			instanceid := retiInstanceID(senderID, epochIdx)
			if v, ok := retiArchive.Get(instanceid); ok && len(v) > 0 {
				hasArchivedPrefix = true
				break
			}
		}
		if !hasArchivedPrefix {
			retiLog("Reti assemble fallback: sender=%v requested_start=%v current_epoch=%v fallback_start=%v", senderID, startEpoch, e, e)
			startEpoch = e
		}
	}
	if startEpoch > e {
		retiLog("Reti assemble abort: sender=%v start_epoch=%v current_epoch=%v", senderID, startEpoch, e)
		return nil, false
	}
	retiLog("Reti assemble start: sender=%v start_epoch=%v end_epoch=%v", senderID, startEpoch, e)

	var delivered [][]byte
	for epochIdx := startEpoch; epochIdx <= e; epochIdx++ {
		var payloadBytes []byte
		if epochIdx == e {
			payloadBytes = currentPayload // 当前 epoch 的值直接用刚 recover 出来的 payload
		} else {
			instanceid := retiInstanceID(senderID, epochIdx)
			v, ok := retiArchive.Get(instanceid)
			if !ok || len(v) == 0 {
				retiLog("Reti assemble missing payload: sender=%v epoch=%v instance=%v", senderID, epochIdx, instanceid)
				return nil, false // 只要中间有缺口，就不能交付这个 sender 的连续前缀
			}
			payloadBytes = v
		}

		payload, err := DeserializeRetiPayload(payloadBytes)
		if err != nil || len(payload.Value) == 0 || len(payload.Hash) == 0 {
			retiLog("Reti assemble invalid payload: sender=%v epoch=%v err=%v payload_len=%v", senderID, epochIdx, err, len(payloadBytes))
			return nil, false // 任一历史值无法解析时，按 tex 语义整体 abort，视为 bot
		}
		delivered = append(delivered, payload.Value) // 收集 sender 从 W[k] 到 e 的连续块
	}
	retiLog("Reti assemble success: sender=%v blocks=%v start_epoch=%v end_epoch=%v", senderID, len(delivered), startEpoch, e)
	return delivered, true
}

func retiDeliverBlocks(senderID int, e int, currentPayload []byte) int {
	if currentPayload == nil {
		return 0
	}

	blocks, ok := retiAssembleBlocks(senderID, e, currentPayload)
	if !ok || len(blocks) == 0 {
		retiLog("Reti deliver skipped: epoch=%v sender=%v has_current=%v", e, senderID, currentPayload != nil)
		return 0
	}

	for idx, block := range blocks {
		output.AddItem(block) // 逐个把该 sender 的连续块加入本轮输出
		retiLog("Reti deliver block: epoch=%v sender=%v offset=%v payload=%s", e, senderID, idx, message.FormatClientInput(block))
	}

	retiWindow.Insert(senderID, e+1) // 该 sender 到 e 为止已经交付完成，下次从 e+1 继续
	retiLog("Reti window advance: sender=%v next_epoch=%v", senderID, e+1)
	return len(blocks)
}

func RetiMonitorEpoch(e int, localPayload []byte) {
	for {
		if epoch.Get() > e {
			return
		}

		if apid.DisperseRepStatus(e) >= quorum.QuorumSize() {
			retiReady.Insert(e, true) // 对应 tex 里的 R[e] <- 1
			retiLog("Reti ready reached: epoch=%v rep_count=%v quorum=%v", e, apid.DisperseRepStatus(e), quorum.QuorumSize())
			break
		}
		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
	}

	permutation = GetRandomPermutation(e)

	p := fmt.Sprintf("Reti epoch [%v] permutation %v", e, permutation)
	logging.PrintLog(verbose, logging.NormalLog, p)
	if len(permutation) == 0 {
		retiLog("Reti epoch=%v permutation empty after generation", e)
		return
	}

	k := permutation[0] // 方案 B 中 k 表示当前 epoch 被选中的 instanceid
	senderID := k % n
	llock.Lock()
	curK.Insert(e, k)
	llock.Unlock()

	log.Printf("Reti epoch [%v] permutation=%v selected_k=%v selected_sender=%v", e, permutation, k, senderID)
	for {
		if epoch.Get() > e {
			return
		}
		if apid.QueryDispersedValue(k) != nil {
			retiLog("Reti local value ready: epoch=%v instance=%v sender=%v", e, k, senderID)
			break
		}
		time.Sleep(time.Duration(sleepTimerValue) * time.Millisecond)
	}
	apid.Startrecover(k)

	for { // 等待 apid_k 完成
		status := apid.QueryStatus(k) // 自己是否对 apid_k 做出 deliver
		if status {
			break
		} else {
			time.Sleep(time.Duration(2*sleepTimerValue) * time.Millisecond)
		}
	}

	currentPayload := apid.QueryValue(k)                             // recover 完成后取出 gcins{k,e} 的值
	deliveredCount := retiDeliverBlocks(senderID, e, currentPayload) // 按 W[k]..e 组装并交付连续前缀
	retiArchiveEpoch(e, localPayload)                                // 当前 epoch 结束前把已知分散值归档，供未来 epoch 使用

	retiLog("Reti recover done: epoch=%v instance=%v sender=%v recovered=%v delivered=%v", e, k, senderID, currentPayload != nil, deliveredCount)
	retiLog("[diag] protocol complete: Reti epoch=%v queue_len=%v delivered=%v ", e, queue.GrabQLen(), deliveredCount)
	outputSize.Set(deliveredCount) // 这一轮实际交付了多少个块
	curStatus.Set(READY)           // 让 RequestMonitor 可以接着处理下一轮手动触发的 epoch
	ExitEpoch()
}

func StartReti(data []byte) {
	t1 = utils.MakeTimestamp()
	InitRetiEpochStable()

	e := epoch.Get()                     // 当前外层手动驱动的 epoch
	instanceid := retiInstanceID(iid, e) // 本节点在该 epoch 的传输实例 gcins{i,e}
	payload := retiBuildPayload(e, data) // 把原始 batch 封装成 h_{i,e}||v_{i,e} 语义对应的 payload
	retiLog("[diag] StartReti: epoch=%v instance=%v queue_len=%v", e, instanceid, queue.GrabQLen())

	apid.Startdisperse(instanceid, payload) // 先走传输过程：分散本节点当前 epoch 的值
	go RetiMonitorEpoch(e, payload)         // 后台并行等 R[e]、选 sender、恢复并交付
}

func InitRetiEpochStable() {
	InitStatus(n)

	e := epoch.Get()
	allids = GetInstanceIDsOfEpoch()
	coin.SetModeForInstance(retiCoinInstance(e), false)
	apid.SetEpoch(e) // APID2 在启动时初始化一次即可，这里只更新 epoch，避免清空提前到达的远端 APID_SEND
	ra.SetEpoch(e)

	p := fmt.Sprintf("*************Starting Reti epoch %v************", e)
	logging.PrintLog(verbose, logging.NormalLog, p)
}

func InitReti() {
	retiReady.Init()
	retiWindow.Init()
	retiArchive.Init()
	curK.Init()
	for _, senderID := range members {
		retiWindow.Insert(senderID, 1) // 初始时每个 sender 都从 epoch 1 开始等待交付
	}

	pisa.InitABA(id, n, verbose, members, sleepTimerValue)
	pisa.InitCoinType(true)
	ra.InitRA(id, n, verbose, sleepTimerValue)
	apid.InitAPID(id, n, verbose, sleepTimerValue)
	apid.SetArchiveHook(retiArchiveInsert)
}

func InitRetiEpoch() {
	InitStatus(n)

	e := epoch.Get()
	allids = GetInstanceIDsOfEpoch()
	coin.SetModeForInstance(retiCoinInstance(e), false)
	apid.InitAPID(id, n, verbose, sleepTimerValue) // 每个外层 epoch 重新初始化本轮 APID2 的易失状态
	apid.SetEpoch(e)                               // 把当前 epoch 传给 APID2，保证消息里的 epoch 字段一致
	ra.InitRA(id, n, verbose, sleepTimerValue)     // RA2 也按当前 epoch 重置易失状态
	ra.SetEpoch(e)

	p := fmt.Sprintf("*************Starting Reti epoch %v************", e)
	logging.PrintLog(verbose, logging.NormalLog, p)
}
