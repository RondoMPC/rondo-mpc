package ra2

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"fmt"
	"log"
	"reti/src/communication/sender"
	"reti/src/cryptolib"
	"reti/src/logging"
	"reti/src/message"
	"reti/src/quorum"
	"reti/src/utils"

	"github.com/klauspost/reedsolomon"
)

var id int64
var n int
var verbose bool
var sleepTimerValue int

type ShardWithMerkle struct {
	Data       []byte
	Hash       []byte
	Path       [][]byte
	Index      []uint64
	MerkleRoot []byte
	Sigma      []byte
}

func ShardWithMerkleToBytes(s ShardWithMerkle) []byte {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	err := encoder.Encode(s)
	if err != nil {
		log.Fatalf("failed to encode ShardWithMerkle: %v", err)
	}
	return buf.Bytes()
}

func BytesToShardWithMerkle(data []byte) (ShardWithMerkle, error) {
	var result ShardWithMerkle
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	err := decoder.Decode(&result)
	if err != nil {
		return ShardWithMerkle{}, err
	}
	return result, nil
}

func StartRA(instanceid int, data []byte, path [][]byte, index []uint64, root []byte) {
	log.Printf("[%v] Starting RA2 for epoch %v\n", instanceid, epoch.Get())
	p := fmt.Sprintf("[%v] Starting RA2 for epoch %v", instanceid, epoch.Get())
	logging.PrintLog(verbose, logging.NormalLog, p)

	tmp := ShardWithMerkle{
		Data:       data,
		Hash:       cryptolib.ObtainMerkleNodeHash(data),
		Path:       path,
		Index:      index,
		MerkleRoot: root,
	}

	if !VerifyMerkleProof(tmp) {
		log.Printf("[%v] RA2 StartRA for epoch %v !VerifyMerkleProof\n", instanceid, epoch.Get())
		p := fmt.Sprintf("[%v] RA2 StartRA for epoch %v !VerifyMerkleProof\n", instanceid, epoch.Get())
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	payload := ShardWithMerkleToBytes(tmp)

	msg := message.ReplicaMessage{
		Mtype:    message.RA_ECHO,
		Instance: instanceid,
		Source:   id,
		Hash:     cryptolib.GenInstanceHash(utils.IntToBytes(instanceid), root),
		TS:       utils.MakeTimestamp(),
		Payload:  payload,
		Epoch:    epoch.Get(),
	}

	msgbyte, err := msg.Serialize()
	if err != nil {
		log.Fatalf("[%v] failed to serialize RA_ECHO message", instanceid)
		p := fmt.Sprintf("[%v] failed to serialize RA_ECHO message", instanceid)
		logging.PrintLog(verbose, logging.NormalLog, p)
	}
	sender.MACBroadcast(msgbyte, message.RA)
}

func HandleRAMsg(inputMsg []byte) {
	tmp := message.DeserializeMessageWithSignature(inputMsg)
	input := tmp.Msg
	content := message.DeserializeReplicaMessage(input)
	mtype := content.Mtype

	if !cryptolib.VerifyMAC(content.Source, tmp.Msg, tmp.Sig) {
		log.Printf("[%v] [Authentication Error] The signature of ra message has not been verified.", content.Instance)
		p := fmt.Sprintf("[%v] [Authentication Error] The signature of ra message has not been verified.", content.Instance)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	// log.Printf("[%v] handling message from %v, type %v", content.Instance, content.Source, mtype)
	// p := fmt.Sprintf("[%v] handling message from %v, type %v", content.Instance, content.Source, mtype)
	// logging.PrintLog(verbose, logging.NormalLog, p)

	switch mtype {
	case message.RA_ECHO:
		HandleEcho(content)
	case message.RA_READY:
		HandleReady(content)
	default:
		log.Printf("[%v] message type not supported", content.Instance)
		p := fmt.Sprintf("[%v] message type not supported", content.Instance)
		logging.PrintLog(verbose, logging.NormalLog, p)
	}
}

func SetEpoch(e int) {
	epoch.Set(e)
}

func InitRA(thisid int64, numNodes int, ver bool, st int) {
	id = thisid
	n = numNodes
	verbose = ver
	sleepTimerValue = st

	quorum.StartQuorum(n)
	rstatus.Init()
	instancestatus.Init()
	receivedFrag.Init()
	decodedInstance.Init()
	decodeStatus = *utils.NewSet()
	entireInstance.Init()
}

func ClearRAStatus(instanceid int) {
	rstatus.Delete(instanceid)
	instancestatus.Delete(instanceid)
	receivedFrag.Delete(instanceid)
	decodedInstance.Delete(instanceid)
	entireInstance.Delete(instanceid)
	decodeStatus.RemoveItem(int64(instanceid))
}

/*
if the length of input is not an integer multiple of size, padding "0" in the end
*/
func PaddingInput(input *[]byte, size int) {
	if size == 0 {
		return
	}
	initLen := len(*input)
	remainder := initLen % size
	if remainder == 0 {
		return
	} else {
		padding := size - remainder
		ending := make([]byte, padding)
		*input = append(*input, ending...)
	}
}

func ErasureEncodingWithMerkle(input []byte, dataShards int, totalShards int) ([]ShardWithMerkle, bool) {
	if dataShards <= 0 || totalShards < dataShards {
		log.Println("Invalid shard counts: dataShards and totalShards")
		return nil, false
	}

	enc, err := reedsolomon.New(dataShards, totalShards-dataShards)
	if err != nil {
		log.Println("Fail to execute New() in reed-solomon:", err)
		return nil, false
	}

	// 强制保证 input 长度至少 dataShards*1，避免分片为0
	if len(input) == 0 {
		input = bytes.Repeat([]byte{0}, dataShards*32)
	}

	// 使用 PaddingInput 补齐 input 长度为 dataShards 的整数倍
	PaddingInput(&input, dataShards)
	paritySize := len(input) / dataShards

	data := make([][]byte, totalShards)
	for i := 0; i < totalShards; i++ {
		data[i] = make([]byte, paritySize)
		if i < dataShards {
			start := i * paritySize
			end := start + paritySize
			if end > len(input) {
				end = len(input)
			}
			copy(data[i], input[start:end])
		}
	}

	if err := enc.Encode(data); err != nil {
		log.Println("Fail to encode the input to erasure code:", err)
		p := fmt.Sprintf("Fail to encode the input to erasure code: %v", err)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return nil, false
	}
	ok, verifyErr := enc.Verify(data)
	if verifyErr != nil || !ok {
		log.Println("Fail to verify the erasure code:", verifyErr)
		p := fmt.Sprintf("Fail to verify the erasure code: %v", verifyErr)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return nil, false
	}

	// 构建 Merkle Root 和 Merkle Path
	merkleRoot := cryptolib.GenMerkleTreeRoot(data)
	paths, indices := cryptolib.ObtainMerklePath(data)

	var shards []ShardWithMerkle
	for i := 0; i < totalShards; i++ {
		var indexUint64 []uint64
		if i < len(indices) {
			indexUint64, _ = ConvertInt64ToUint64Slice(indices[i])
		}
		shards = append(shards, ShardWithMerkle{
			Data:       data[i],
			Hash:       cryptolib.ObtainMerkleNodeHash(data[i]),
			Path:       paths[i],
			Index:      indexUint64,
			MerkleRoot: merkleRoot,
		})
	}
	return shards, true
}

func ErasureDecoding(instanceID int, hash string, dataShards int, totalShards int) {
	if decodeStatus.HasItem(int64(instanceID)) {
		return
	}
	ids, frags := receivedFrag.GetAllValue(instanceID, hash)
	if len(ids) != len(frags) {
		log.Printf("len(ids) != len(frags): ids=%v, frags=%v", ids, frags)
		p := fmt.Sprintf("len(ids) != len(frags): ids=%v, frags=%v", ids, frags)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}
	data := make([][]byte, totalShards)
	for index, id := range ids {
		if id >= 0 && int(id) < totalShards {
			data[id] = frags[index]
		} else {
			log.Printf("ErasureDecoding: id %d out of range [0, %d)", id, totalShards)
			p := fmt.Sprintf("ErasureDecoding: id %d out of range [0, %d)", id, totalShards)
			logging.PrintLog(verbose, logging.NormalLog, p)
			return
		}
	}

	entireInstanceData := DecodeData(data, dataShards, totalShards)
	if entireInstanceData == nil {
		log.Printf("ErasureDecoding: DecodeData failed for instanceID=%d", instanceID)
		p := fmt.Sprintf("ErasureDecoding: DecodeData failed for instanceID=%d", instanceID)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return
	}

	decodeStatus.AddItem(int64(instanceID))
	decodedInstance.SetValue(instanceID, data)
	entireInstance.Insert(instanceID, entireInstanceData)
}

func DecodeData(data [][]byte, dataShards int, totalShards int) []byte {
	enc, err := reedsolomon.New(dataShards, totalShards-dataShards)
	if err != nil {
		log.Println("Fail to execute New() in reed-solomon:", err)
		p := fmt.Sprintf("Fail to execute New() in reed-solomon: %v", err)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return nil
	}
	err = enc.Reconstruct(data)
	if err != nil {
		log.Println("Fail to decode the erasure code:", err)
		p := fmt.Sprintf("Fail to decode the erasure code: %v", err)
		logging.PrintLog(verbose, logging.NormalLog, p)
		return nil
	}

	var entireIns []byte

	// 用dataShards更规范
	for i := 0; i < dataShards; i++ {
		if data[i] == nil {
			log.Println("DecodeData: Data shard", i, "is nil after reconstruct")
			p := fmt.Sprintf("DecodeData: Data shard %d is nil after reconstruct", i)
			logging.PrintLog(verbose, logging.NormalLog, p)
			return nil
		}
		entireIns = append(entireIns, data[i]...)
	}

	// 去掉结尾补0（只在你确定补零填充时用）
	for len(entireIns) > 0 && entireIns[len(entireIns)-1] == 0 {
		entireIns = entireIns[:len(entireIns)-1]
	}

	if len(entireIns) == 0 {
		return nil
	}
	return entireIns
}

func VerifyMerkleProof(input ShardWithMerkle) bool {
	current := cryptolib.ObtainMerkleNodeHash(input.Data)

	if len(input.Path) != len(input.Index) {
		return false
	}

	for i, sibling := range input.Path {
		if input.Index[i] == 0 {
			// sibling 在左，当前在右
			current = hashTwo(sibling, current)
		} else {
			// sibling 在右，当前在左
			current = hashTwo(current, sibling)
		}
	}

	return bytes.Equal(current, input.MerkleRoot)
}

func hashTwo(left, right []byte) []byte {
	h := sha256.New()
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

func ConvertInt64ToUint64Slice(in []int64) ([]uint64, error) {
	out := make([]uint64, len(in))
	for i, v := range in {
		if v < 0 {
			return nil, fmt.Errorf("negative index %d cannot be converted to uint64", v)
		}
		out[i] = uint64(v)
	}
	return out, nil
}
