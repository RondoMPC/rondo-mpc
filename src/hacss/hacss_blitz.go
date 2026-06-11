package hacss

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hacss/src/communication/sender"
	"hacss/src/cryptolib"
	"hacss/src/logging"
	"hacss/src/message"
	"hacss/src/utils"
	"log"
	"sync"
	"time"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/share"
)

// ============================================================
// Communication handlers for the new BatchHAVEN-based Blitz.
// This file will be filled phase by phase from Blitz_Attempt_WithSerialize.
// For now, these handlers provide the same split as hacss.go / hacss_breeze.go
// so the message system can be wired first.
// ============================================================

type BLITZStatus int

const (
	Blitz_STATUS_INIT          BLITZStatus = 0
	Blitz_STATUS_SEND_RECEIVED BLITZStatus = 1
	Blitz_STATUS_ECHO_SENT     BLITZStatus = 2
	Blitz_STATUS_READY_SENT    BLITZStatus = 3
	Blitz_STATUS_SHARED        BLITZStatus = 4
	Blitz_STATUS_RECONSTRUCTED BLITZStatus = 5
)

const blitzTrace = false

type blitzCoeffSlotPendingVerification struct {
	done  chan struct{}
	valid bool
}

var blitzVerifiedCoeffSlotCache = struct {
	sync.RWMutex
	m       map[string]struct{}
	pending map[string]*blitzCoeffSlotPendingVerification
}{
	m:       make(map[string]struct{}),
	pending: make(map[string]*blitzCoeffSlotPendingVerification),
}

var blitzVerifiedFHatMembershipCache = struct {
	sync.RWMutex
	m map[string]struct{}
}{m: make(map[string]struct{})}

var blitzDeliverGuard = struct {
	sync.Mutex
	active map[int]struct{}
}{active: make(map[int]struct{})}

var blitzEncodedEvalCache = struct {
	sync.RWMutex
	m map[string][]kyber.Point
}{m: make(map[string][]kyber.Point)}

var blitzActiveInstanceFilter = struct {
	sync.RWMutex
	enabled bool
	active  map[int]struct{}
}{active: make(map[int]struct{})}

func blitzTracef(format string, args ...interface{}) {
	if blitzTrace {
		log.Printf(format, args...)
	}
}

func resetBlitzVerificationCache() {
	blitzVerifiedCoeffSlotCache.Lock()
	blitzVerifiedCoeffSlotCache.m = make(map[string]struct{})
	blitzVerifiedCoeffSlotCache.pending = make(map[string]*blitzCoeffSlotPendingVerification)
	blitzVerifiedCoeffSlotCache.Unlock()

	blitzVerifiedFHatMembershipCache.Lock()
	blitzVerifiedFHatMembershipCache.m = make(map[string]struct{})
	blitzVerifiedFHatMembershipCache.Unlock()
}

func isBlitzCoeffSlotVerifiedKey(key string) bool {
	blitzVerifiedCoeffSlotCache.RLock()
	defer blitzVerifiedCoeffSlotCache.RUnlock()
	_, ok := blitzVerifiedCoeffSlotCache.m[key]
	return ok
}

func markBlitzCoeffAndSlotVerifiedKey(key string) {
	blitzVerifiedCoeffSlotCache.Lock()
	defer blitzVerifiedCoeffSlotCache.Unlock()
	blitzVerifiedCoeffSlotCache.m[key] = struct{}{}
}

func resetBlitzDeliverGuard() {
	blitzDeliverGuard.Lock()
	defer blitzDeliverGuard.Unlock()
	blitzDeliverGuard.active = make(map[int]struct{})
}

func resetBlitzEncodedEvalCache() {
	blitzEncodedEvalCache.Lock()
	defer blitzEncodedEvalCache.Unlock()
	blitzEncodedEvalCache.m = make(map[string][]kyber.Point)
}

func ClearBlitzActiveInstanceFilter() {
	blitzActiveInstanceFilter.Lock()
	defer blitzActiveInstanceFilter.Unlock()
	blitzActiveInstanceFilter.enabled = false
	blitzActiveInstanceFilter.active = make(map[int]struct{})
}

func SetBlitzActiveInstances(instances []int) {
	blitzActiveInstanceFilter.Lock()
	defer blitzActiveInstanceFilter.Unlock()
	blitzActiveInstanceFilter.active = make(map[int]struct{}, len(instances))
	for _, instance := range instances {
		blitzActiveInstanceFilter.active[instance] = struct{}{}
	}
	blitzActiveInstanceFilter.enabled = true
}

func IsBlitzInstanceActive(instanceID int) bool {
	blitzActiveInstanceFilter.RLock()
	defer blitzActiveInstanceFilter.RUnlock()
	if !blitzActiveInstanceFilter.enabled {
		return true
	}
	_, ok := blitzActiveInstanceFilter.active[instanceID]
	return ok
}

func tryEnterBlitzDeliver(instanceID int) bool {
	blitzDeliverGuard.Lock()
	defer blitzDeliverGuard.Unlock()
	if _, ok := blitzDeliverGuard.active[instanceID]; ok {
		return false
	}
	if blitzDelivered.GetStatus(instanceID) {
		return false
	}
	blitzDeliverGuard.active[instanceID] = struct{}{}
	return true
}

func leaveBlitzDeliver(instanceID int) {
	blitzDeliverGuard.Lock()
	defer blitzDeliverGuard.Unlock()
	delete(blitzDeliverGuard.active, instanceID)
}

func blitzCoeffSlotCacheKey(instanceID int, C []byte, FHat []kyber.Point, encF []EncodedPoly) string {
	h := sha256.New()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(instanceID))
	h.Write(b[:])
	h.Write(C)
	for _, point := range FHat {
		if point == nil {
			h.Write([]byte("nil"))
			continue
		}
		raw, err := point.MarshalBinary()
		if err == nil {
			h.Write(raw)
		}
	}
	for _, poly := range encF {
		for _, point := range poly.CoeffEnc {
			if point == nil {
				h.Write([]byte("nil"))
				continue
			}
			raw, err := point.MarshalBinary()
			if err == nil {
				h.Write(raw)
			}
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func blitzFHatMembershipCacheKey(instanceID int, C []byte, FHat []kyber.Point) string {
	h := sha256.New()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(instanceID))
	h.Write(b[:])
	h.Write(C)
	for _, point := range FHat {
		if point == nil {
			h.Write([]byte("nil"))
			continue
		}
		raw, err := point.MarshalBinary()
		if err == nil {
			h.Write(raw)
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func isBlitzFHatMembershipVerified(instanceID int, C []byte, FHat []kyber.Point) bool {
	key := blitzFHatMembershipCacheKey(instanceID, C, FHat)
	blitzVerifiedFHatMembershipCache.RLock()
	defer blitzVerifiedFHatMembershipCache.RUnlock()
	_, ok := blitzVerifiedFHatMembershipCache.m[key]
	return ok
}

func markBlitzFHatMembershipVerified(instanceID int, C []byte, FHat []kyber.Point) {
	key := blitzFHatMembershipCacheKey(instanceID, C, FHat)
	blitzVerifiedFHatMembershipCache.Lock()
	blitzVerifiedFHatMembershipCache.m[key] = struct{}{}
	blitzVerifiedFHatMembershipCache.Unlock()
}

// verifyBlitzCoeffAndSlot implements Blitz's CoeffCheck and SlotCheck predicate.
// The predicate is content-addressed by instance, C, F_hat and Enc(F), so honest
// Echo messages for the same dealer can reuse the first successful expensive
// pairing/slot verification while a Byzantine node with different Enc(F) still
// has to pass the real checks.
func verifyBlitzCoeffAndSlot(instanceID int, C []byte, FHat []kyber.Point, encF []EncodedPoly) bool {
	key := blitzCoeffSlotCacheKey(instanceID, C, FHat, encF)
	for {
		blitzVerifiedCoeffSlotCache.Lock()
		if _, ok := blitzVerifiedCoeffSlotCache.m[key]; ok {
			blitzVerifiedCoeffSlotCache.Unlock()
			return true
		}
		if pending, ok := blitzVerifiedCoeffSlotCache.pending[key]; ok {
			blitzVerifiedCoeffSlotCache.Unlock()
			<-pending.done
			return pending.valid
		}
		pending := &blitzCoeffSlotPendingVerification{done: make(chan struct{})}
		blitzVerifiedCoeffSlotCache.pending[key] = pending
		blitzVerifiedCoeffSlotCache.Unlock()

		valid := PairingCoeffCheck(PairCRS_blitz, FHat, encF, Blitz_p) &&
			SlotCheck(CRS_blitz_2t.Group, encF, Blitz_N, Blitz_B, Blitz_t, Blitz_p)

		blitzVerifiedCoeffSlotCache.Lock()
		if valid {
			blitzVerifiedCoeffSlotCache.m[key] = struct{}{}
		}
		pending.valid = valid
		delete(blitzVerifiedCoeffSlotCache.pending, key)
		close(pending.done)
		blitzVerifiedCoeffSlotCache.Unlock()
		return valid
	}
}

func markBlitzCoeffAndSlotVerified(instanceID int, C []byte, FHat []kyber.Point, encF []EncodedPoly) {
	key := blitzCoeffSlotCacheKey(instanceID, C, FHat, encF)
	blitzVerifiedCoeffSlotCache.Lock()
	blitzVerifiedCoeffSlotCache.m[key] = struct{}{}
	blitzVerifiedCoeffSlotCache.Unlock()
}

func blitzEncodedEvalCacheKey(encF []EncodedPoly, pointID int, p int) string {
	h := sha256.New()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(pointID))
	h.Write(b[:])
	binary.LittleEndian.PutUint64(b[:], uint64(p))
	h.Write(b[:])
	for _, poly := range encF {
		for _, point := range poly.CoeffEnc {
			if point == nil {
				h.Write([]byte("nil"))
				continue
			}
			raw, err := point.MarshalBinary()
			if err == nil {
				h.Write(raw)
			}
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func evalEncodedPolysAtPointCached(group kyber.Group, encF []EncodedPoly, pointID int, p int) ([]kyber.Point, bool) {
	key := blitzEncodedEvalCacheKey(encF, pointID, p)
	blitzEncodedEvalCache.RLock()
	if cached, ok := blitzEncodedEvalCache.m[key]; ok {
		blitzEncodedEvalCache.RUnlock()
		return cached, true
	}
	blitzEncodedEvalCache.RUnlock()

	x := group.Scalar().SetInt64(int64(pointID + 1))
	evals := make([]kyber.Point, len(encF))
	for k := 0; k < len(encF); k++ {
		if len(encF[k].CoeffEnc) < p+1 {
			log.Printf("[Blitz] LinkCheck failed: EncF[%d] length=%d, expected at least %d", k, len(encF[k].CoeffEnc), p+1)
			return nil, false
		}

		acc := group.Point().Null()
		pow := group.Scalar().One()
		for ell := 0; ell <= p; ell++ {
			term := group.Point().Mul(pow, encF[k].CoeffEnc[ell])
			acc.Add(acc, term)
			pow.Mul(pow, x)
		}
		evals[k] = acc
	}

	blitzEncodedEvalCache.Lock()
	blitzEncodedEvalCache.m[key] = evals
	blitzEncodedEvalCache.Unlock()
	return evals, true
}

func linkCheckRho(group kyber.Group, pointID int, slot int, eval kyber.Point, value kyber.Scalar) kyber.Scalar {
	h := sha256.New()
	h.Write([]byte("BlitzLinkCheckRLC"))
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(pointID))
	h.Write(b[:])
	binary.LittleEndian.PutUint64(b[:], uint64(slot))
	h.Write(b[:])
	if eval != nil {
		raw, err := eval.MarshalBinary()
		if err == nil {
			h.Write(raw)
		}
	}
	if value != nil {
		raw, err := value.MarshalBinary()
		if err == nil {
			h.Write(raw)
		}
	}
	return group.Scalar().SetBytes(h.Sum(nil))
}

// BlitzLinkCheck verifies a random linear combination of
// g^{y_k} = Enc(F_k)(pointID+1) over all slots k. Enc(F_k)(pointID+1) is cached
// per point so repeated Echo/Deliver/Reconstruct checks can reuse it.
func BlitzLinkCheck(group kyber.Group, base kyber.Point, encF []EncodedPoly, values []kyber.Scalar, pointID int, p int) bool {
	if len(encF) != len(values) {
		log.Printf("[Blitz] LinkCheck failed: len(EncF)=%d, len(values)=%d", len(encF), len(values))
		return false
	}
	if pointID < 0 {
		log.Printf("[Blitz] LinkCheck failed: invalid pointID=%d", pointID)
		return false
	}

	evals, ok := evalEncodedPolysAtPointCached(group, encF, pointID, p)
	if !ok {
		return false
	}

	sumValues := group.Scalar().Zero()
	sumEncoded := group.Point().Null()
	for k := 0; k < len(values); k++ {
		if values[k] == nil || evals[k] == nil {
			log.Printf("[Blitz] LinkCheck failed: nil value/eval at slot=%d", k)
			return false
		}

		rho := linkCheckRho(group, pointID, k, evals[k], values[k])
		weightedValue := group.Scalar().Mul(rho, values[k])
		sumValues.Add(sumValues, weightedValue)
		weightedEval := group.Point().Mul(rho, evals[k])
		sumEncoded.Add(sumEncoded, weightedEval)
	}

	left := group.Point().Mul(sumValues, base)
	if !left.Equal(sumEncoded) {
		log.Printf("[Blitz] LinkCheck failed at point=%d", pointID)
		return false
	}
	return true
}

func ExtractOwnScalarsFromYS(Y_S []kyber.Scalar, partyID int, L int) ([]kyber.Scalar, bool) {
	if partyID < 0 || L < 0 {
		return nil, false
	}
	start := partyID * L
	end := start + L
	if len(Y_S) < end {
		return nil, false
	}
	values := make([]kyber.Scalar, L)
	copy(values, Y_S[start:end])
	return values, true
}

// buildCompactBlitzEchoWitness keeps only the Merkle branches needed by
// Blitz Echo lines 24-26 for info_{i,j}: all F_hat leaves plus the target
// party's S_hat_new leaves. The dealer SEND still carries the full witness so
// P_i can verify C=vCom(F_hat,S_hat) in line 16; Echo does not need to resend
// the full n*L S_hat witness matrix.
func buildCompactBlitzEchoWitness(set Blitz_SetSend, targetID int) ([][][]byte, [][]int64, bool) {
	if targetID < 0 || targetID >= n {
		return nil, nil, false
	}
	if len(set.branches) < Blitz_L+n*Blitz_L || len(set.idxresult) < Blitz_L+n*Blitz_L {
		return nil, nil, false
	}

	branches := make([][][]byte, 0, 2*Blitz_L)
	idxresult := make([][]int64, 0, 2*Blitz_L)
	for k := 0; k < Blitz_L; k++ {
		branches = append(branches, set.branches[k])
		idxresult = append(idxresult, set.idxresult[k])
	}
	for k := 0; k < Blitz_L; k++ {
		leafIndex := Blitz_L + targetID*Blitz_L + k
		branches = append(branches, set.branches[leafIndex])
		idxresult = append(idxresult, set.idxresult[leafIndex])
	}
	return branches, idxresult, true
}

func computeBlitzSendCommitmentWitness(FHat []kyber.Point, SHat []kyber.Point) ([]byte, [][][]byte, [][]int64, bool) {
	if len(FHat) != Blitz_L || len(SHat) != n*Blitz_L {
		return nil, nil, nil, false
	}

	leafs := make([][]byte, Blitz_L+n*Blitz_L)
	for k := 0; k < Blitz_L; k++ {
		leafs[k] = cryptolib.GenHash(HashMerkle(FHat[k]))
	}
	for k := 0; k < n*Blitz_L; k++ {
		leafs[Blitz_L+k] = cryptolib.GenHash(HashMerkle(SHat[k]))
	}

	C, branches, idxresult, ok := GenerateVectorCommitment(leafs)
	return C, branches, idxresult, ok
}

// ensureBlitzSetSendWitness reconstructs the full vector-commitment witness
// from F_hat and S_hat when BLITZ_SEND omits it. This keeps SEND compact while
// preserving line 16's C=vCom(F_hat,S_hat) check and enabling compact Echo
// witnesses for line 21.
func ensureBlitzSetSendWitness(set *Blitz_SetSend) bool {
	if len(set.branches) >= Blitz_L+n*Blitz_L && len(set.idxresult) >= Blitz_L+n*Blitz_L {
		return true
	}

	C, branches, idxresult, ok := computeBlitzSendCommitmentWitness(set.F_hat, set.S_hat)
	if !ok {
		return false
	}
	if len(set.C) > 0 && !EqualBytes(set.C, C) {
		return false
	}
	set.C = C
	set.branches = branches
	set.idxresult = idxresult
	return true
}

// SendOrHandleBLITZLocal sends a Blitz ReplicaMessage through the normal sender path,
// but directly dispatches it when the destination is the local node. The shared
// sender.SendToNode intentionally ignores self-sends, while Blitz thresholds need
// the local party to count its own send/echo/ready/reconstruct messages.
func SendOrHandleBLITZLocal(msg message.ReplicaMessage, dest int64) bool {
	if dest == id {
		go func() {
			switch msg.Mtype {
			case message.BLITZ_SEND:
				Handle_BLITZSend(msg)
			case message.BLITZ_ECHO:
				Handle_BLITZEcho(msg)
			case message.BLITZ_READY:
				Handle_BLITZReady(msg)
			case message.BLITZ_RECONSTRUCT:
				Handle_BLITZReconstruct(msg)
			default:
				log.Printf("[Blitz] unsupported local message type: %v", msg.Mtype)
			}
		}()
		return true
	}

	msgBytes, err := msg.Serialize()
	if err != nil {
		log.Printf("[Blitz] failed to serialize ReplicaMessage for network send: type=%v, dest=%d, err=%v", msg.Mtype, dest, err)
		return false
	}

	sender.SendToNode(msgBytes, dest, message.BLITZ)
	return true
}

// Handle_BLITZSend corresponds to Echo phase lines 15-22.
// Upon receiving (ID.d, send, set_i) from the dealer, P_i verifies the set
// and sends echo information info_{i,j} to every P_j.
func Handle_BLITZSend(m message.ReplicaMessage) {
	start := time.Now()
	instanceID := m.Instance
	receiverID := int(id)
	blitzGroup := CRS_blitz_2t.Group

	blitzTracef("[Blitz][Echo] Handle_BLITZSend: instance=%d, source=%d, receiver=%d", instanceID, m.Source, receiverID)

	// Record local share start time for non-dealer nodes.
	// Dealer nodes already insert the start time in Start_Blitz.
	if _, ok := Blitz_Latency.GetValue(epoch.Get(), instanceID); !ok {
		Blitz_Latency.InsertValue(epoch.Get(), instanceID, time.Now())
	}

	// line 15:
	// Upon receiving (ID.d, send, set_i) from P_d for the first time.
	set_i, err := Deserialize_Blitz_SetSend(blitzGroup, m.Payload)
	if err != nil {
		log.Printf("[Blitz][Echo] failed to deserialize BLITZ_SEND: instance=%d, source=%d, err=%v", instanceID, m.Source, err)
		return
	}

	if receiverID < 0 || receiverID >= n {
		log.Printf("[Blitz][Echo] invalid local receiver id=%d, n=%d", receiverID, n)
		return
	}

	if len(set_i.F_hat) != Blitz_L {
		log.Printf("[Blitz][Echo] line 16 failed: len(F_hat)=%d, expected=%d", len(set_i.F_hat), Blitz_L)
		return
	}

	if len(set_i.S_hat) != n*Blitz_L {
		log.Printf("[Blitz][Echo] line 16 failed: len(S_hat)=%d, expected=%d", len(set_i.S_hat), n*Blitz_L)
		return
	}

	if !ensureBlitzSetSendWitness(&set_i) {
		log.Printf("[Blitz][Echo] line 16 failed: cannot reconstruct or validate C=vCom(F_hat,S_hat)")
		return
	}

	if len(set_i.branches) < Blitz_L+n*Blitz_L || len(set_i.idxresult) < Blitz_L+n*Blitz_L {
		log.Printf("[Blitz][Echo] line 16 failed: Merkle witness length is insufficient")
		return
	}

	// line 16:
	// Verify that C = vCom(F_hat, S_hat).
	for k := 0; k < Blitz_L; k++ {
		leaf := cryptolib.GenHash(HashMerkle(set_i.F_hat[k]))
		if !VerifyMerkleRoot(leaf, set_i.branches[k], set_i.idxresult[k], set_i.C) {
			log.Printf("[Blitz][Echo] line 16 failed: F_hat leaf %d not in C", k)
			return
		}
	}

	for k := 0; k < n*Blitz_L; k++ {
		leafIndex := Blitz_L + k
		leaf := cryptolib.GenHash(HashMerkle(set_i.S_hat[k]))
		if !VerifyMerkleRoot(leaf, set_i.branches[leafIndex], set_i.idxresult[leafIndex], set_i.C) {
			log.Printf("[Blitz][Echo] line 16 failed: S_hat leaf %d not in C", k)
			return
		}
	}

	line16Done := time.Now()
	blitzTracef("[Blitz][Echo] line 16 passed: C=vCom(F_hat,S_hat)")

	// lines 17 and 20:
	// Verify that CoeffCheck(F_hat, Enc(F)) and SlotCheck(Enc(F)) hold.
	if !verifyBlitzCoeffAndSlot(instanceID, set_i.C, set_i.F_hat, set_i.EncF) {
		log.Printf("[Blitz][Echo] lines 17/20 failed: CoeffCheck or SlotCheck failed")
		return
	}

	line17And20Done := time.Now()
	blitzTracef("[Blitz][Echo] lines 17/20 passed: CoeffCheck and SlotCheck")

	// Prepare evaluation point vectors for local receiver P_i.
	yTmpS := blitzEvalPointsSByParty

	// line 18:
	// Verify BatchVerifyEval(crs, S_hat, yS_i, (i), t; phiS_i)=true.
	if !BatchVerifyEval(CRS_blitz_bt, set_i.S_hat, set_i.Y_S_j, yTmpS[receiverID], set_i.Phi_S_j, Blitz_t) {
		log.Printf("[Blitz][Echo] line 18 failed: BatchVerifyEval for S route failed")
		return
	}

	line18Done := time.Now()
	blitzTracef("[Blitz][Echo] line 18 passed: BatchVerifyEval for S route")

	// line 19:
	// Verify that the local scalar shares in Y_S are linked to Enc(F).
	ownValues, ok := ExtractOwnScalarsFromYS(set_i.Y_S_j, receiverID, Blitz_L)
	if !ok {
		log.Printf("[Blitz][Echo] line 19 failed: cannot extract local Y_S values for receiver=%d", receiverID)
		return
	}
	if !BlitzLinkCheck(blitzGroup, PairCRS_blitz.EncBase, set_i.EncF, ownValues, receiverID, Blitz_p) {
		log.Printf("[Blitz][Echo] line 19 failed: LinkCheck failed")
		return
	}

	line19Done := time.Now()
	blitzTracef("[Blitz][Echo] line 19 passed: LinkCheck")

	// Persist local send/set_i for later deliver/reconstruction.
	blitzReceivedReq.Insert(instanceID, m.Payload)
	blitzReceivedRoot.Insert(instanceID, set_i.C)
	blitzValidFlag.Insert(instanceID, true)
	blitzStatus.Insert(instanceID, int(Blitz_STATUS_SEND_RECEIVED))

	// line 21-22:
	// If all checks pass, set valid_i=true. For each j, send echo info_{i,j}.
	//
	// Communication note:
	// The current BatchEval proof type is aggregate. In the local attempt version,
	// echo forwarding material was recomputed from S_jk. In the communication
	// version, receiver P_i does not have S_jk, so Start_Blitz precomputes
	// EchoForward[j] inside set_i. We only verify set_i and forward it.
	if len(set_i.EchoForward) != n {
		log.Printf("[Blitz][Echo] line 21 failed: len(EchoForward)=%d, expected n=%d", len(set_i.EchoForward), n)
		return
	}

	echoBroadcastStart := time.Now()
	echoSHatNewByTarget := make([][]kyber.Point, n)
	for target := 0; target < n; target++ {
		echoSHatNewByTarget[target] = set_i.EchoForward[target].S_hat_new
	}
	echoCommon, err := PrepareBlitzSetEchoSerializationCommon(set_i.F_hat, set_i.EncF, echoSHatNewByTarget)
	if err != nil {
		log.Printf("[Blitz][Echo] line 21 failed: prepare common BLITZ_ECHO serialization: %v", err)
		return
	}

	var echoPayloadTotal int
	for j := 0; j < n; j++ {
		forward := set_i.EchoForward[j]
		if len(forward.S_hat_new) != Blitz_L || len(forward.Y_new) != Blitz_L {
			log.Printf("[Blitz][Echo] line 21 failed: invalid EchoForward[%d] size", j)
			return
		}
		echoBranches, echoIdx, ok := buildCompactBlitzEchoWitness(set_i, j)
		if !ok {
			log.Printf("[Blitz][Echo] line 21 failed: cannot build compact Merkle witness for target %d", j)
			return
		}

		info_ij := Blitz_SetEcho{
			C:         set_i.C,
			branches:  echoBranches,
			idxresult: echoIdx,

			F_hat:     set_i.F_hat,
			S_hat_new: forward.S_hat_new,
			EncF:      set_i.EncF,

			Y_new:   forward.Y_new,
			Phi_new: forward.Phi_new,
		}

		payload, err := info_ij.Serialize_Blitz_SetEchoWithCommon(echoCommon, j)
		if err != nil {
			log.Printf("[Blitz][Echo] failed to serialize BLITZ_ECHO for node %d: %v", j, err)
			return
		}
		echoPayloadTotal += len(payload)

		echoMsg := message.ReplicaMessage{
			Mtype:    message.BLITZ_ECHO,
			Instance: instanceID,
			Source:   id,
			TS:       utils.MakeTimestamp(),
			Payload:  payload,
			Epoch:    epoch.Get(),
		}

		if !SendOrHandleBLITZLocal(echoMsg, int64(j)) {
			log.Printf("[Blitz][Echo] failed to send BLITZ_ECHO for node %d", j)
			return
		}
		blitzTracef("[Blitz][Echo] sends BLITZ_ECHO: instance=%d, to=%d", instanceID, j)
	}

	blitzStatus.Insert(instanceID, int(Blitz_STATUS_ECHO_SENT))
	avgEchoPayloadBytes := 0
	if n > 0 {
		avgEchoPayloadBytes = echoPayloadTotal / n
	}
	log.Printf("[Blitz][Echo] instance=%d dealer=%d node=%d phase_latency: line16_vCom=%s lines17+20_CoeffSlot=%s line18_BatchVerifyS=%s line19_LinkCheck=%s line21-22_broadcast_echo=%s avg_ECHO_payload=%dB total=%s",
		instanceID, m.Source, receiverID,
		line16Done.Sub(start), line17And20Done.Sub(line16Done), line18Done.Sub(line17And20Done),
		line19Done.Sub(line18Done), time.Since(echoBroadcastStart), avgEchoPayloadBytes, time.Since(start))
}

// Handle_BLITZEcho corresponds to Ready phase lines 23-29.
// Upon receiving (ID.d, echo, info_{j,i}) from P_j, P_i verifies the echo
// information, adds it to E_i, and broadcasts ready(C) once |E_i| >= 2t+1.
func Handle_BLITZEcho(m message.ReplicaMessage) {
	start := time.Now()
	instanceID := m.Instance
	senderID := int(m.Source)
	receiverID := int(id)
	blitzGroup := CRS_blitz_2t.Group

	blitzTracef("[Blitz][Ready] Handle_BLITZEcho: instance=%d, source=%d, receiver=%d", instanceID, senderID, receiverID)

	if senderID < 0 || senderID >= n {
		log.Printf("[Blitz][Ready] invalid echo sender id=%d, n=%d", senderID, n)
		return
	}

	if receiverID < 0 || receiverID >= n {
		log.Printf("[Blitz][Ready] invalid local receiver id=%d, n=%d", receiverID, n)
		return
	}

	// line 23:
	// Upon receiving (ID.d, echo, info_{j,i}) from P_j for the first time.
	if inner, ok := blitzEchoMsg.Get(instanceID); ok {
		if _, exists := inner.Get(senderID); exists {
			blitzTracef("[Blitz][Ready] duplicate BLITZ_ECHO ignored: instance=%d, sender=%d", instanceID, senderID)
			return
		}
	}

	infoJI, err := Deserialize_Blitz_SetEcho(blitzGroup, m.Payload)
	if err != nil {
		log.Printf("[Blitz][Ready] failed to deserialize BLITZ_ECHO: instance=%d, source=%d, err=%v", instanceID, m.Source, err)
		return
	}

	if len(infoJI.F_hat) != Blitz_L {
		log.Printf("[Blitz][Ready] line 24 failed: len(F_hat)=%d, expected=%d", len(infoJI.F_hat), Blitz_L)
		return
	}

	if len(infoJI.S_hat_new) != Blitz_L {
		log.Printf("[Blitz][Ready] line 24 failed: len(S_hat_new)=%d, expected=%d", len(infoJI.S_hat_new), Blitz_L)
		return
	}

	compactWitness := len(infoJI.branches) == 2*Blitz_L && len(infoJI.idxresult) == 2*Blitz_L
	fullWitness := len(infoJI.branches) >= Blitz_L+n*Blitz_L && len(infoJI.idxresult) >= Blitz_L+n*Blitz_L
	if !compactWitness && !fullWitness {
		log.Printf("[Blitz][Ready] line 24 failed: Merkle witness length is insufficient, got branches=%d idx=%d", len(infoJI.branches), len(infoJI.idxresult))
		return
	}

	// line 24:
	// Parse C, F_hat, S_hat_new, Enc(F), ynew[:,i], and phi_new[:,i].
	// Verify that F_hat and all entries of S_hat_new are in C.
	if !isBlitzFHatMembershipVerified(instanceID, infoJI.C, infoJI.F_hat) {
		for k := 0; k < Blitz_L; k++ {
			leaf := cryptolib.GenHash(HashMerkle(infoJI.F_hat[k]))
			if !VerifyMerkleRoot(leaf, infoJI.branches[k], infoJI.idxresult[k], infoJI.C) {
				log.Printf("[Blitz][Ready] line 24 failed: F_hat leaf %d from sender %d not in C", k, senderID)
				return
			}
		}
		markBlitzFHatMembershipVerified(instanceID, infoJI.C, infoJI.F_hat)
	}

	for k := 0; k < Blitz_L; k++ {
		// info_{j,i} carries S_hat_new[k] = S_hat[k,i].
		// S_hat is flattened as S_hat[i*L+k], and vector commitment leaves are F_hat || S_hat.
		leafIndex := Blitz_L + receiverID*Blitz_L + k
		witnessIndex := leafIndex
		if compactWitness {
			witnessIndex = Blitz_L + k
		}
		leaf := cryptolib.GenHash(HashMerkle(infoJI.S_hat_new[k]))

		if !VerifyMerkleRoot(leaf, infoJI.branches[witnessIndex], infoJI.idxresult[witnessIndex], infoJI.C) {
			log.Printf("[Blitz][Ready] line 24 failed: S_hat_new[%d] from sender %d not in C", k, senderID)
			return
		}
	}

	line24Done := time.Now()
	blitzTracef("[Blitz][Ready] line 24 passed for echo from Node %d", senderID)

	// line 25:
	// Verify that CoeffCheck(F_hat, Enc(F)) = true.
	// line 27:
	// Verify that SlotCheck(Enc(F)) = true.
	if !verifyBlitzCoeffAndSlot(instanceID, infoJI.C, infoJI.F_hat, infoJI.EncF) {
		log.Printf("[Blitz][Ready] line 25/27 failed: CoeffCheck or SlotCheck failed for echo from Node %d", senderID)
		return
	}

	line25And27Done := time.Now()
	blitzTracef("[Blitz][Ready] line 25/27 passed for echo from Node %d", senderID)

	// line 26:
	// Verify BatchVerifyEval(crs, S_hat_new, ynew[:,i], (j), t; phi_new[:,i]) = true.
	// Since this echo is from P_j, the evaluation point is senderID.
	yTmpS := blitzEvalPointsSByParty
	if !BatchVerifyEval(CRS_blitz_bt, infoJI.S_hat_new, infoJI.Y_new, yTmpS[senderID], infoJI.Phi_new, Blitz_t) {
		log.Printf("[Blitz][Ready] line 26 failed: BatchVerifyEval(S_new) failed for echo from Node %d", senderID)
		return
	}

	line26Done := time.Now()
	blitzTracef("[Blitz][Ready] line 26 passed for echo from Node %d", senderID)

	// line 28:
	// If all checks pass, add the echo message to E_i.
	// We also keep blitzEchoMsg as the "received once" cache.
	blitzEchoMsg.Insert(instanceID, senderID, infoJI)

	if existingE, ok := blitzE.Get(instanceID); ok {
		for _, echoMsg := range existingE.GetAll() {
			if !EqualBytes(echoMsg.C, infoJI.C) {
				log.Printf("[Blitz][Ready] line 28 failed: echo C from Node %d differs from existing E_i reference C", senderID)
				return
			}
			break
		}
	}

	blitzE.Insert(instanceID, senderID, infoJI)
	echoMap, _ := blitzE.Get(instanceID)
	echoCountForC := CountBlitzEchoMessagesForC(echoMap, infoJI.C)

	if echoCountForC == 1 || echoCountForC == Blitz_t+1 || echoCountForC == 2*Blitz_t+1 {
		log.Printf("[Blitz][Ready] instance=%d node=%d milestone |E_i(C)|=%d after echo from=%d; line24_vCom=%s line25+27_coeff_slot=%s line26_BatchVerifyS=%s total=%s",
			instanceID, receiverID, echoCountForC, senderID,
			line24Done.Sub(start), line25And27Done.Sub(line24Done), line26Done.Sub(line25And27Done), time.Since(start))
	} else {
		blitzTracef("[Blitz][Ready] line 28 passed: added echo from Node %d to E_i, |E_i(C)|=%d", senderID, echoCountForC)
	}

	// If ready messages arrived before enough valid echoes, line 32 may have been
	// waiting. Re-check deliverability whenever E_i grows.
	if readyMap, ok := blitzReadyMsg.Get(instanceID); ok {
		readyCountForC := CountBlitzReadyMessagesForC(readyMap, infoJI.C)
		if readyCountForC >= 2*Blitz_t+1 && echoCountForC >= Blitz_t+1 && !blitzDelivered.GetStatus(instanceID) {
			log.Printf("[Blitz][Ready] line 32 now satisfied after echo arrival: ready=%d, |E_i(C)|=%d", readyCountForC, echoCountForC)
			BLITZDeliver(instanceID, infoJI.C)
		}
	}

	// line 29:
	// If |E_i| >= 2t+1 for the same C and ready_i=false,
	// set ready_i=true and send (ID.d, ready, C) to all parties.
	if echoCountForC >= 2*Blitz_t+1 && !blitzReadyFlag.GetStatus(instanceID) {
		blitzReadyFlag.Insert(instanceID, true)
		blitzStatus.Insert(instanceID, int(Blitz_STATUS_READY_SENT))

		if !BroadcastBLITZReady(instanceID, infoJI.C) {
			log.Printf("[Blitz][Ready] line 29 failed: broadcast ready(C) failed")
			return
		}

		log.Printf("[Blitz][Ready] line 29 passed: |E_i(C)|=%d, broadcast BLITZ_READY", echoCountForC)
	}
}

// BroadcastBLITZReady sends (ID.d, ready, C) to all parties.
// It is used in ready phase line 29 and later in line 31.
func BroadcastBLITZReady(instanceID int, C []byte) bool {
	start := time.Now()
	readyMsg := Blitz_SetReady{
		C: C,
	}

	payload, err := readyMsg.Serialize_Blitz_SetReady()
	if err != nil {
		log.Printf("[Blitz][Ready] failed to serialize BLITZ_READY: instance=%d, err=%v", instanceID, err)
		return false
	}

	for recv := 0; recv < n; recv++ {
		msg := message.ReplicaMessage{
			Mtype:    message.BLITZ_READY,
			Instance: instanceID,
			Source:   id,
			TS:       utils.MakeTimestamp(),
			Payload:  payload,
			Epoch:    epoch.Get(),
		}

		if !SendOrHandleBLITZLocal(msg, int64(recv)) {
			log.Printf("[Blitz][Ready] failed to send BLITZ_READY for node %d", recv)
			return false
		}
		blitzTracef("[Blitz][Ready] sends BLITZ_READY: instance=%d, to=%d", instanceID, recv)
	}

	log.Printf("[Blitz][Ready] broadcast BLITZ_READY: instance=%d destinations=%d latency=%s", instanceID, n, time.Since(start))
	return true
}

// CountBlitzEchoMessagesForC counts accepted valid echo messages with the same C.
func CountBlitzEchoMessagesForC(echoes IntBlitzEchoMap, C []byte) int {
	count := 0
	for _, echoMsg := range echoes.GetAll() {
		if EqualBytes(echoMsg.C, C) {
			count++
		}
	}
	return count
}

// Handle_BLITZReady corresponds to Ready propagation lines 31-32 and triggers Deliver lines 33-34.
// Upon receiving (ID.d, ready, C) from P_j for the first time:
// line 31: If t+1 ready messages with the same C are received and ready_i=false,
//
//	set ready_i=true and relay ready(C) to all parties.
//
// line 32: If 2t+1 ready messages with the same C are received,
//
//	wait until |E_i|>=t+1, then enter Deliver.
func Handle_BLITZReady(m message.ReplicaMessage) {
	instanceID := m.Instance
	senderID := int(m.Source)

	blitzTracef("[Blitz][ReadyRelay] Handle_BLITZReady: instance=%d, source=%d, receiver=%d", instanceID, senderID, id)

	if senderID < 0 || senderID >= n {
		log.Printf("[Blitz][ReadyRelay] invalid ready sender id=%d, n=%d", senderID, n)
		return
	}

	// line 30:
	// Upon receiving (ID.d, ready, C) from P_j for the first time.
	if inner, ok := blitzReadyMsg.Get(instanceID); ok {
		if _, exists := inner.Get(senderID); exists {
			blitzTracef("[Blitz][ReadyRelay] duplicate BLITZ_READY ignored: instance=%d, sender=%d", instanceID, senderID)
			return
		}
	}

	readyMsg, err := Deserialize_Blitz_SetReady(m.Payload)
	if err != nil {
		log.Printf("[Blitz][ReadyRelay] failed to deserialize BLITZ_READY: instance=%d, source=%d, err=%v", instanceID, m.Source, err)
		return
	}

	blitzReadyMsg.Insert(instanceID, senderID, readyMsg)

	readyMap, _ := blitzReadyMsg.Get(instanceID)
	readyCountForC := CountBlitzReadyMessagesForC(readyMap, readyMsg.C)

	if readyCountForC == Blitz_t+1 || readyCountForC == 2*Blitz_t+1 {
		log.Printf("[Blitz][ReadyRelay] instance=%d node=%d milestone ready(C)=%d after ready from=%d", instanceID, id, readyCountForC, senderID)
	} else {
		blitzTracef("[Blitz][ReadyRelay] received ready(C) from Node %d, count for C=%d", senderID, readyCountForC)
	}

	// line 31:
	// If t+1 ready messages with the same C are received and ready_i=false,
	// set ready_i=true and send ready(C) to all parties.
	if readyCountForC >= Blitz_t+1 && !blitzReadyFlag.GetStatus(instanceID) {
		blitzReadyFlag.Insert(instanceID, true)
		blitzStatus.Insert(instanceID, int(Blitz_STATUS_READY_SENT))

		if !BroadcastBLITZReady(instanceID, readyMsg.C) {
			log.Printf("[Blitz][ReadyRelay] line 31 failed: relay ready(C) failed")
			return
		}

		log.Printf("[Blitz][ReadyRelay] line 31 passed: relayed BLITZ_READY for instance=%d", instanceID)
	}

	// Re-read count because line 31 may have caused local ready broadcast asynchronously.
	readyMap, _ = blitzReadyMsg.Get(instanceID)
	readyCountForC = CountBlitzReadyMessagesForC(readyMap, readyMsg.C)

	// line 32:
	// If 2t+1 ready messages with the same C are received, wait until |E_i|>=t+1.
	// In this handler, if |E_i| already satisfies the condition, immediately deliver;
	// otherwise later accepted echoes can call BLITZDeliver again.
	if readyCountForC >= 2*Blitz_t+1 {
		echoMap, ok := blitzE.Get(instanceID)
		if !ok {
			blitzTracef("[Blitz][ReadyRelay] line 32 waiting: no valid echo set E_i yet")
			return
		}

		echoCountForC := CountBlitzEchoMessagesForC(echoMap, readyMsg.C)
		if echoCountForC < Blitz_t+1 {
			blitzTracef("[Blitz][ReadyRelay] line 32 waiting: ready=%d but |E_i(C)|=%d, need=%d",
				readyCountForC, echoCountForC, Blitz_t+1)
			return
		}

		log.Printf("[Blitz][ReadyRelay] line 32 passed: ready=%d and |E_i(C)|=%d, enter Deliver",
			readyCountForC, echoCountForC)

		BLITZDeliver(instanceID, readyMsg.C)
	}
}

// BLITZDeliver corresponds to Deliver lines 33-34.
// line 33: If valid_i=true, output {yS_i[k,i]}_{k in [L]}.
//
//	Otherwise, recover {S_{k,i}} from t+1 valid echo messages in E_i and output {S_{k,i}(i)}.
//
// line 34: Output (ID.d, out, shared, set_i) with scalar shares and validation data.
func BLITZDeliver(instanceid int, C []byte) {
	if blitzDelivered.GetStatus(instanceid) {
		blitzTracef("[Blitz][Deliver] duplicate deliver ignored: instance=%d", instanceid)
		return
	}
	if !tryEnterBlitzDeliver(instanceid) {
		blitzTracef("[Blitz][Deliver] duplicate concurrent deliver ignored: instance=%d", instanceid)
		return
	}
	defer leaveBlitzDeliver(instanceid)

	blitzGroup := CRS_blitz_2t.Group
	partyID := int(id)

	if partyID < 0 || partyID >= n {
		log.Printf("[Blitz][Deliver] invalid local party id=%d, n=%d", partyID, n)
		return
	}

	echoMap, ok := blitzE.Get(instanceid)
	if !ok {
		log.Printf("[Blitz][Deliver] cannot deliver: E_i is empty for instance=%d", instanceid)
		return
	}

	if CountBlitzEchoMessagesForC(echoMap, C) < Blitz_t+1 {
		log.Printf("[Blitz][Deliver] cannot deliver: |E_i(C)|=%d, need=%d",
			CountBlitzEchoMessagesForC(echoMap, C), Blitz_t+1)
		return
	}

	var scalarShares []*share.PriShare
	var set_i Blitz_SetSend

	// Try to parse the local dealer send/set_i.
	// For the dealer itself, SendToNode does not go through the network path, so
	// its local set_i is stored in blitzSendReq. Other parties read blitzReceivedReq.
	var reqBytes []byte
	var hasReq bool
	if int64(instanceid) == id {
		reqBytes, hasReq = blitzSendReq.Get(instanceid)
	} else {
		reqBytes, hasReq = blitzReceivedReq.Get(instanceid)
	}
	if hasReq {
		parsedSet, err := Deserialize_Blitz_SetSend(blitzGroup, reqBytes)
		if err != nil {
			log.Printf("[Blitz][Deliver] failed to deserialize local set_i: instance=%d, err=%v", instanceid, err)
			return
		}
		if !ensureBlitzSetSendWitness(&parsedSet) {
			log.Printf("[Blitz][Deliver] failed to reconstruct local set_i vector commitment witness: instance=%d", instanceid)
			return
		}
		set_i = parsedSet
	}

	// line 33:
	// If valid_i=true, directly output own shares from the dealer send message.
	if blitzValidFlag.GetStatus(instanceid) {
		if len(set_i.Y_S_j) == 0 {
			log.Printf("[Blitz][Deliver] valid=true but local set_i is missing")
			return
		}

		scalarShares = ExtractOwnSharesFromYS(set_i.Y_S_j, partyID, Blitz_L)
		blitzTracef("[Blitz][Deliver] line 33: valid=true, output shares directly from yS_i")
	} else {
		// Otherwise, interpolate S_{k,i} from valid echo messages in E_i.
		var err error
		scalarShares, err = RecoverOwnSharesFromEchoMap(blitzGroup, echoMap, partyID, Blitz_L, Blitz_t, n, C)
		if err != nil {
			log.Printf("[Blitz][Deliver] line 33 failed: recover own shares from E_i failed: %v", err)
			return
		}

		blitzTracef("[Blitz][Deliver] line 33: valid=false, recovered shares from E_i")
	}

	if len(scalarShares) != Blitz_L {
		log.Printf("[Blitz][Deliver] fatal: len(scalarShares)=%d, expected=%d", len(scalarShares), Blitz_L)
		return
	}

	// line 34:
	// Output (ID.d, out, shared, set_i) with scalar shares and validation data.
	// If set_i was unavailable in the valid=false path, fill F_hat/EncF from one accepted echo.
	if len(set_i.F_hat) == 0 || len(set_i.EncF) == 0 {
		for _, echo := range echoMap.GetAll() {
			if EqualBytes(echo.C, C) {
				set_i.C = echo.C
				set_i.branches = echo.branches
				set_i.idxresult = echo.idxresult
				set_i.F_hat = echo.F_hat
				set_i.EncF = echo.EncF
				break
			}
		}
	}

	if len(set_i.EncF) != Blitz_L {
		log.Printf("[Blitz][Deliver] line 34 failed: missing EncF validation data")
		return
	}

	if !blitzValidFlag.GetStatus(instanceid) {
		shareValues := make([]kyber.Scalar, Blitz_L)
		for k := 0; k < Blitz_L; k++ {
			if scalarShares[k] == nil || scalarShares[k].V == nil {
				log.Printf("[Blitz][Deliver] line 34 failed: nil scalar share at slot=%d", k)
				return
			}
			shareValues[k] = scalarShares[k].V
		}
		if !BlitzLinkCheck(blitzGroup, PairCRS_blitz.EncBase, set_i.EncF, shareValues, partyID, Blitz_p) {
			log.Printf("[Blitz][Deliver] line 34 failed: recovered output shares do not match EncF")
			return
		}
	}

	output := Blitz_LocalOutput{
		C:            C,
		ScalarShares: scalarShares,
		F_hat:        set_i.F_hat,
		EncF:         set_i.EncF,
		Set:          set_i,
	}

	blitzLocalOutput.Insert(instanceid, output)
	blitzDelivered.Insert(instanceid, true)
	blitzStatus.Insert(instanceid, int(Blitz_STATUS_SHARED))

	for k := 0; k < Blitz_L; k++ {
		blitzTracef("[Blitz][Deliver] output share[%d] = %v", k, scalarShares[k].V)
	}

	RecordBlitzShareLatency(instanceid, C)

	log.Printf("[Blitz][Deliver] line 34 passed: local shared output stored for instance=%d", instanceid)
}

// RecordBlitzShareLatency records the end-to-end sharing latency for this node.
// The start time is inserted by the dealer in Start_Blitz and by non-dealer
// nodes when they first receive BLITZ_SEND.
func RecordBlitzShareLatency(instanceid int, C []byte) {
	startTime, ok := Blitz_Latency.GetValue(epoch.Get(), instanceid)
	if !ok || startTime.IsZero() {
		log.Printf("[Blitz][Evaluation] share start time missing: instance=%d, epoch=%d", instanceid, epoch.Get())
		return
	}

	Cost_blitz = time.Since(startTime)
	msg := fmt.Sprintf("Node [%d]: Blitz Share latency for instance [%d] in epoch [%d] is [%s]", id, instanceid, epoch.Get(), Cost_blitz.String())
	log.Println(msg)
	logging.PrintLog(true, logging.EvaluationLog, msg)
}

// RecordBlitzReconstructLatency records reconstruction latency for this node.
// The start time is inserted in Start_BLITZReconstruct, or on first received
// reconstruct-share if the node did not explicitly trigger reconstruction.
func RecordBlitzReconstructLatency(instanceid int, targetSlots []int) {
	startTime, ok := Blitz_Reconstruct_Latency.GetValue(epoch.Get(), instanceid)
	if !ok || startTime.IsZero() {
		log.Printf("[Blitz][Evaluation] reconstruct start time missing: instance=%d, epoch=%d", instanceid, epoch.Get())
		return
	}

	Cost_blitz_reconstruct = time.Since(startTime)
	msg := fmt.Sprintf("Node [%d]: Blitz Reconstruction latency for instance [%d], targetSlots %v, epoch [%d] is [%s]", id, instanceid, targetSlots, epoch.Get(), Cost_blitz_reconstruct.String())
	log.Println(msg)
	logging.PrintLog(true, logging.EvaluationLog, msg)
}

// CountBlitzReadyMessagesForC counts ready messages with the same C.
func CountBlitzReadyMessagesForC(readies IntBlitzReadyMap, C []byte) int {
	count := 0
	for _, readyMsg := range readies.GetAll() {
		if EqualBytes(readyMsg.C, C) {
			count++
		}
	}
	return count
}

// RecoverOwnSharesFromEchoMap recovers P_i's own shares from valid echo messages in E_i.
// It is used only when valid_i=false in Deliver line 33.
// The map key is the echo sender id, so the interpolation point is senderID+1.
func RecoverOwnSharesFromEchoMap(
	group kyber.Group,
	echoMap IntBlitzEchoMap,
	partyID int,
	L int,
	t int,
	n int,
	C []byte,
) ([]*share.PriShare, error) {
	if CountBlitzEchoMessagesForC(echoMap, C) < t+1 {
		return nil, fmt.Errorf("not enough echo messages with the same C")
	}

	scalarShares := make([]*share.PriShare, L)
	echoes := echoMap.GetAll()

	for k := 0; k < L; k++ {
		var points []*share.PriShare

		for senderID, echo := range echoes {
			if !EqualBytes(echo.C, C) {
				continue
			}

			if len(echo.Y_new) <= k {
				return nil, fmt.Errorf("invalid Y_new length from echo sender %d", senderID)
			}

			points = append(points, &share.PriShare{
				I: senderID,
				V: echo.Y_new[k],
			})

			if len(points) >= t+1 {
				break
			}
		}

		if len(points) < t+1 {
			return nil, fmt.Errorf("not enough interpolation points for slot %d", k)
		}

		recoveredPoly, err := cryptolib.RecoverPriPoly(group, points, t+1, n)
		if err != nil {
			return nil, err
		}

		// Output S_{k,i}(i).
		// PriPoly.Eval uses zero-based party index and internally evaluates at partyID+1.
		scalarShares[k] = recoveredPoly.Eval(partyID)
	}

	return scalarShares, nil
}

// Start_BLITZReconstruct starts the reconstruction stage for a target slot set I.
// It corresponds to reconstruction lines 02-05.
//
// line 02: Upon receiving (ID.d, in, reconstruct, I).
// line 03: Parse local dealer_to_i from the local sharing output.
// line 04: Set d_I according to the target slot set.
// line 05: Send reconstruct-share to all parties.
func Start_BLITZReconstruct(instanceID int, targetSlots []int) {
	blitzGroup := CRS_blitz_2t.Group

	Start_blitz_reconstruct = time.Now()
	Blitz_Reconstruct_Latency.InsertValue(epoch.Get(), instanceID, Start_blitz_reconstruct)

	if len(targetSlots) == 0 {
		targetSlots = BuildBlitzDefaultTargetSlots()
	}

	localOutput, ok := blitzLocalOutput.Get(instanceID)
	if !ok {
		log.Printf("[Blitz][Reconstruct] Start failed: local sharing output not found for instance=%d", instanceID)
		return
	}

	set_i := localOutput.Set
	if len(set_i.F_hat) != Blitz_L || len(set_i.S_hat) != n*Blitz_L {
		log.Printf("[Blitz][Reconstruct] Start failed: invalid local set_i for instance=%d", instanceID)
		return
	}
	if !ensureBlitzSetSendWitness(&set_i) {
		log.Printf("[Blitz][Reconstruct] Start failed: cannot reconstruct local set_i witness for instance=%d", instanceID)
		return
	}

	dI := ReconstructionDegree(targetSlots, Blitz_N, Blitz_t, Blitz_p)
	log.Printf("[Blitz][Reconstruct] line 04: targetSlots=%v, d_I=%d", targetSlots, dI)

	// line 05: send reconstruct-share to all parties.
	reconstructMsg := Blitz_ReconstructShare{
		TargetSlots: targetSlots,

		C:         set_i.C,
		branches:  set_i.branches,
		idxresult: set_i.idxresult,

		F_hat: set_i.F_hat,
		S_hat: set_i.S_hat,
		EncF:  set_i.EncF,

		Y_S_j:   set_i.Y_S_j,
		Phi_S_j: set_i.Phi_S_j,
	}

	payload, err := reconstructMsg.Serialize_Blitz_ReconstructShare()
	if err != nil {
		log.Printf("[Blitz][Reconstruct] failed to serialize BLITZ_RECONSTRUCT: instance=%d, err=%v", instanceID, err)
		return
	}

	// A small local self-check before network send. This catches group mismatch
	// after serialization early.
	testMsg, err := Deserialize_Blitz_ReconstructShare(blitzGroup, payload)
	if err != nil {
		log.Printf("[Blitz][Reconstruct] failed local deserialize check: instance=%d, err=%v", instanceID, err)
		return
	}
	if len(testMsg.F_hat) != Blitz_L {
		log.Printf("[Blitz][Reconstruct] failed local deserialize check: len(F_hat)=%d", len(testMsg.F_hat))
		return
	}

	for recv := 0; recv < n; recv++ {
		msg := message.ReplicaMessage{
			Mtype:    message.BLITZ_RECONSTRUCT,
			Instance: instanceID,
			Source:   id,
			TS:       utils.MakeTimestamp(),
			Payload:  payload,
			Epoch:    epoch.Get(),
		}

		if !SendOrHandleBLITZLocal(msg, int64(recv)) {
			log.Printf("[Blitz][Reconstruct] failed to send BLITZ_RECONSTRUCT for node %d", recv)
			return
		}
		log.Printf("[Blitz][Reconstruct] sends BLITZ_RECONSTRUCT: instance=%d, to=%d, targetSlots=%v", instanceID, recv, targetSlots)
	}
}

// Handle_BLITZReconstruct corresponds to Blitz reconstruction stage lines 06-17.
func Handle_BLITZReconstruct(m message.ReplicaMessage) {
	instanceID := m.Instance
	senderID := int(m.Source)
	receiverID := int(id)
	blitzGroup := CRS_blitz_2t.Group

	log.Printf("[Blitz][Reconstruct] Handle_BLITZReconstruct: instance=%d, source=%d, receiver=%d", instanceID, senderID, receiverID)

	// If this node did not explicitly start reconstruction, measure latency from
	// the first reconstruct-share it receives.
	if _, ok := Blitz_Reconstruct_Latency.GetValue(epoch.Get(), instanceID); !ok {
		Blitz_Reconstruct_Latency.InsertValue(epoch.Get(), instanceID, time.Now())
	}

	if senderID < 0 || senderID >= n {
		log.Printf("[Blitz][Reconstruct] invalid reconstruct sender id=%d, n=%d", senderID, n)
		return
	}

	if receiverID < 0 || receiverID >= n {
		log.Printf("[Blitz][Reconstruct] invalid local receiver id=%d, n=%d", receiverID, n)
		return
	}

	// line 06:
	// Upon receiving reconstruct-share from P_j for the first time.
	if inner, ok := blitzReconstructMsg.Get(instanceID); ok {
		if _, exists := inner.Get(senderID); exists {
			log.Printf("[Blitz][Reconstruct] duplicate BLITZ_RECONSTRUCT ignored: instance=%d, sender=%d", instanceID, senderID)
			return
		}
	}

	recMsg, err := Deserialize_Blitz_ReconstructShare(blitzGroup, m.Payload)
	if err != nil {
		log.Printf("[Blitz][Reconstruct] failed to deserialize BLITZ_RECONSTRUCT: instance=%d, source=%d, err=%v", instanceID, m.Source, err)
		return
	}

	targetSlots := recMsg.TargetSlots
	if len(targetSlots) == 0 {
		// Backward-compatible path: if the serialized struct has not yet been
		// extended with TargetSlots, default to reconstructing all slots.
		targetSlots = BuildBlitzDefaultTargetSlots()
	}

	dI := ReconstructionDegree(targetSlots, Blitz_N, Blitz_t, Blitz_p)

	if len(recMsg.F_hat) != Blitz_L {
		log.Printf("[Blitz][Reconstruct] line 07 failed: len(F_hat)=%d, expected=%d", len(recMsg.F_hat), Blitz_L)
		return
	}

	if len(recMsg.S_hat) != n*Blitz_L {
		log.Printf("[Blitz][Reconstruct] line 07 failed: len(S_hat)=%d, expected=%d", len(recMsg.S_hat), n*Blitz_L)
		return
	}

	if len(recMsg.branches) < Blitz_L+n*Blitz_L || len(recMsg.idxresult) < Blitz_L+n*Blitz_L {
		log.Printf("[Blitz][Reconstruct] line 07 failed: Merkle witness length is insufficient")
		return
	}

	// line 07:
	// Verify that C = vCom(F_hat, S_hat).
	for k := 0; k < Blitz_L; k++ {
		leaf := cryptolib.GenHash(HashMerkle(recMsg.F_hat[k]))
		if !VerifyMerkleRoot(leaf, recMsg.branches[k], recMsg.idxresult[k], recMsg.C) {
			log.Printf("[Blitz][Reconstruct] line 07 failed: F_hat leaf %d from Node %d not in C", k, senderID)
			return
		}
	}

	for k := 0; k < n*Blitz_L; k++ {
		leafIndex := Blitz_L + k
		leaf := cryptolib.GenHash(HashMerkle(recMsg.S_hat[k]))
		if !VerifyMerkleRoot(leaf, recMsg.branches[leafIndex], recMsg.idxresult[leafIndex], recMsg.C) {
			log.Printf("[Blitz][Reconstruct] line 07 failed: S_hat leaf %d from Node %d not in C", k, senderID)
			return
		}
	}

	log.Printf("[Blitz][Reconstruct] line 07 passed for Node %d", senderID)

	// lines 08 and 11:
	// Verify CoeffCheck(F_hat, Enc(F)) and SlotCheck(Enc(F)).
	if !verifyBlitzCoeffAndSlot(instanceID, recMsg.C, recMsg.F_hat, recMsg.EncF) {
		log.Printf("[Blitz][Reconstruct] lines 08/11 failed: CoeffCheck or SlotCheck failed for Node %d", senderID)
		return
	}

	log.Printf("[Blitz][Reconstruct] lines 08/11 passed for Node %d", senderID)

	yTmpS := blitzEvalPointsSByParty

	// line 09:
	// Verify BatchVerifyEval(crs, S_hat, witShares_j, (j), t; phi_j^S)=true.
	if !BatchVerifyEval(CRS_blitz_bt, recMsg.S_hat, recMsg.Y_S_j, yTmpS[senderID], recMsg.Phi_S_j, Blitz_t) {
		log.Printf("[Blitz][Reconstruct] line 09 failed: BatchVerifyEval(S) failed for Node %d", senderID)
		return
	}

	log.Printf("[Blitz][Reconstruct] line 09 passed for Node %d", senderID)

	// line 10:
	// Verify that witShares_j is linked to Enc(F) at P_j's evaluation point.
	senderValues, ok := ExtractOwnScalarsFromYS(recMsg.Y_S_j, senderID, Blitz_L)
	if !ok {
		log.Printf("[Blitz][Reconstruct] line 10 failed: cannot extract Y_S values for Node %d", senderID)
		return
	}
	if !BlitzLinkCheck(blitzGroup, PairCRS_blitz.EncBase, recMsg.EncF, senderValues, senderID, Blitz_p) {
		log.Printf("[Blitz][Reconstruct] line 10 failed: LinkCheck failed for Node %d", senderID)
		return
	}

	log.Printf("[Blitz][Reconstruct] line 10 passed for Node %d", senderID)

	// line 12:
	// If all checks pass, set Z_j = {witShares_j[idx,j]}_{idx in I}
	// and add (j, Z_j) to R_i.
	//
	// Current layout:
	//   recMsg.Y_S_j[j*L + idx] = S_{idx,j}(j) = F_idx(j).
	if _, err := ExtractBlitzZVector(recMsg, senderID, targetSlots); err != nil {
		log.Printf("[Blitz][Reconstruct] line 12 failed: %v", err)
		return
	}

	blitzReconstructMsg.Insert(instanceID, senderID, recMsg)

	reconstructMap, _ := blitzReconstructMsg.Get(instanceID)
	validCount := CountBlitzReconstructMessagesForCAndTarget(reconstructMap, recMsg.C, targetSlots)

	log.Printf("[Blitz][Reconstruct] line 12 passed: added Node %d to R_i, |R_i(C,I)|=%d", senderID, validCount)

	// line 13:
	// If |R_i| >= d_I+1 and rec_i=false.
	if validCount < dI+1 {
		log.Printf("[Blitz][Reconstruct] line 13 waiting: |R_i|=%d, need=%d", validCount, dI+1)
		return
	}

	if blitzRecFlag.GetStatus(instanceID) {
		log.Printf("[Blitz][Reconstruct] line 13 ignored: already reconstructed instance=%d", instanceID)
		return
	}

	// line 14:
	// Choose J subset of senders in R_i with |J|=d_I+1.
	J, selectedZ, ok := SelectBlitzReconstructSet(reconstructMap, recMsg.C, targetSlots, dI+1)
	if !ok {
		log.Printf("[Blitz][Reconstruct] line 14 failed: cannot select enough valid reconstruct points")
		return
	}

	log.Printf("[Blitz][Reconstruct] line 14 chooses J=%v for targetSlots=%v", J, targetSlots)

	// line 15:
	// For each j in J, compute lambda_j = prod_{m in J\{j}} (-m)/(j-m).
	// Party IDs are zero-based, while evaluation points are partyID+1.
	lambdas := ComputeLagrangeCoefficientsAtZero(blitzGroup, J)

	// line 16:
	// For each idx in I, compute z_idx=sum_j lambda_j*Z_j[idx].
	reconstructedValues := ReconstructValuesFromZ(
		blitzGroup,
		selectedZ,
		lambdas,
		len(targetSlots),
	)

	// line 17:
	// Set rec_i=true and output reconstructed values.
	output := Blitz_ReconstructOutput{
		C:           recMsg.C,
		TargetSlots: targetSlots,
		Values:      reconstructedValues,
	}

	blitzReconstructOutput.Insert(instanceID, output)
	blitzRecFlag.Insert(instanceID, true)
	blitzStatus.Insert(instanceID, int(Blitz_STATUS_RECONSTRUCTED))

	for pos, idx := range targetSlots {
		log.Printf("[Blitz][Reconstruct] output slot[%d] = %v", idx, reconstructedValues[pos])
	}

	RecordBlitzReconstructLatency(instanceID, targetSlots)

	log.Printf("[Blitz][Reconstruct] line 17 passed: reconstructed targetSlots=%v for instance=%d", targetSlots, instanceID)
}

// BuildBlitzDefaultTargetSlots returns I=[0,...,L-1].
func BuildBlitzDefaultTargetSlots() []int {
	targetSlots := make([]int, Blitz_L)
	for i := 0; i < Blitz_L; i++ {
		targetSlots[i] = i
	}
	return targetSlots
}

// SameBlitzTargetSlots checks whether two target slot sets are identical.
// For this first communication version, the target slots are expected to be in
// the same order.
func SameBlitzTargetSlots(a []int, b []int) bool {
	if len(a) != len(b) {
		return false
	}

	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

// ExtractBlitzZVector implements reconstruction line 12.
// It returns Z_j={witShares_j[idx,j]}_{idx in I}.
func ExtractBlitzZVector(recMsg Blitz_ReconstructShare, senderID int, targetSlots []int) ([]kyber.Scalar, error) {
	Z := make([]kyber.Scalar, len(targetSlots))

	for pos, idx := range targetSlots {
		if idx < 0 || idx >= Blitz_L {
			return nil, fmt.Errorf("target slot idx=%d out of range [0,%d)", idx, Blitz_L)
		}

		yIndex := senderID*Blitz_L + idx
		if yIndex >= len(recMsg.Y_S_j) {
			return nil, fmt.Errorf("yIndex=%d out of range for sender=%d, len(Y_S_j)=%d", yIndex, senderID, len(recMsg.Y_S_j))
		}

		Z[pos] = recMsg.Y_S_j[yIndex]
	}

	return Z, nil
}

// CountBlitzReconstructMessagesForCAndTarget counts verified reconstruct-share messages
// with the same root C and the same target slot set I.
func CountBlitzReconstructMessagesForCAndTarget(reconstructMap IntBlitzReconstructShareMap, C []byte, targetSlots []int) int {
	count := 0
	for _, msg := range reconstructMap.GetAll() {
		if EqualBytes(msg.C, C) && SameBlitzTargetSlots(msg.TargetSlots, targetSlots) {
			count++
		}
	}
	return count
}

// SelectBlitzReconstructSet chooses the first need valid reconstruct points for the same (C,I).
// It returns J and selectedZ, where selectedZ[r][pos]=Z_j[idx].
func SelectBlitzReconstructSet(
	reconstructMap IntBlitzReconstructShareMap,
	C []byte,
	targetSlots []int,
	need int,
) ([]int, [][]kyber.Scalar, bool) {
	J := make([]int, 0, need)
	selectedZ := make([][]kyber.Scalar, 0, need)

	for senderID, msg := range reconstructMap.GetAll() {
		if !EqualBytes(msg.C, C) || !SameBlitzTargetSlots(msg.TargetSlots, targetSlots) {
			continue
		}

		Z, err := ExtractBlitzZVector(msg, senderID, targetSlots)
		if err != nil {
			log.Printf("[Blitz][Reconstruct] select failed for sender=%d: %v", senderID, err)
			continue
		}

		J = append(J, senderID)
		selectedZ = append(selectedZ, Z)

		if len(J) >= need {
			return J, selectedZ, true
		}
	}

	return J, selectedZ, false
}
