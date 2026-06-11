package hacss

import (
	"fmt"
	"hacss/src/cryptolib"
	"hacss/src/logging"
	"hacss/src/message"
	"hacss/src/quorum"
	"hacss/src/utils"
	"log"
	"sync"
	"time"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/share"
)

// ============================================================
// Blitz global parameters and local caches.
// This file intentionally mirrors handler.go / handler_breeze.go:
// - InitBlitz initializes parameters, CRS and maps;
// - Start_Blitz executes the dealer-side Share phase and sends BLITZ_SEND;
// - HandleBlitzMsg authenticates and dispatches messages.
// ============================================================

var Blitz_N int
var Blitz_B int
var Blitz_L int
var Blitz_t int
var Blitz_p int

var CRS_blitz_2t cryptolib.Common_Reference_String
var CRS_blitz_t cryptolib.Common_Reference_String
var PairCRS_blitz cryptolib.PairingCoeffCRS

var CRS_blitz_bt CRS
var CRS_blitz_bp CRS

// Evaluation points depend only on (n,t). Blitz handlers reuse them for every
// dealer instance instead of rebuilding and transposing them per message.
var blitzEvalPointsS [][]kyber.Scalar
var blitzEvalPointsT [][]kyber.Scalar
var blitzEvalPointsSByParty [][]kyber.Scalar
var blitzEvalPointsTByParty [][]kyber.Scalar

var Start_blitz time.Time
var Cost_blitz time.Duration
var Blitz_Latency IntInt_time

// Reconstruction timing for Blitz evaluation logs.
var Start_blitz_reconstruct time.Time
var Cost_blitz_reconstruct time.Duration
var Blitz_Reconstruct_Latency IntInt_time

// Local message/state caches.
var blitzSendReq utils.IntByteMap
var blitzReceivedReq utils.IntByteMap
var blitzReceivedRoot utils.IntByteMap

var blitzEchoMsg IntIntBlitzEchoMap
var blitzE IntIntBlitzEchoMap
var blitzReadyMsg IntIntBlitzReadyMap
var blitzReconstructMsg IntIntBlitzReconstructShareMap

var blitzLocalOutput IntBlitzLocalOutputMap
var blitzReconstructOutput IntBlitzReconstructOutputMap

var blitzReadyFlag utils.IntBoolMap
var blitzValidFlag utils.IntBoolMap
var blitzDelivered utils.IntBoolMap
var blitzRecFlag utils.IntBoolMap
var blitzStatus utils.IntIntMap

// InitBlitz initializes the communication version of Blitz.
// NSize: number of regular slots; BSize: number of high-threshold slots.
func InitBlitz(thisid int64, numNodes int, NSize int, BSize int, ver bool) {
	id = thisid
	n = numNodes
	verbose = ver

	Blitz_N = NSize
	Blitz_B = BSize
	Blitz_L = Blitz_N + Blitz_B

	quorum.StartQuorum(n)
	Blitz_t = quorum.FSize()
	Blitz_p = 2 * Blitz_t

	CRS_blitz_2t, PairCRS_blitz = cryptolib.GeneratePairingCRS(Blitz_p)

	CRS_blitz_t.Group = CRS_blitz_2t.Group
	CRS_blitz_t.G = CRS_blitz_2t.G[:Blitz_t+1]
	CRS_blitz_t.H = CRS_blitz_2t.H

	CRS_blitz_bt.G = CRS_blitz_t.Group
	CRS_blitz_bt.GVec = CRS_blitz_t.G
	CRS_blitz_bt.H = CRS_blitz_t.H

	CRS_blitz_bp.G = CRS_blitz_2t.Group
	CRS_blitz_bp.GVec = CRS_blitz_2t.G
	CRS_blitz_bp.H = CRS_blitz_2t.H

	blitzEvalPointsS = GenerateEvaluationPoints(CRS_blitz_2t.Group, Blitz_t+1, n)
	blitzEvalPointsT = GenerateEvaluationPoints(CRS_blitz_2t.Group, Blitz_p+1, n)
	blitzEvalPointsSByParty = Switch_Row(blitzEvalPointsS)
	blitzEvalPointsTByParty = Switch_Row(blitzEvalPointsT)

	blitzSendReq.Init()
	blitzReceivedReq.Init()
	blitzReceivedRoot.Init()

	blitzEchoMsg.Init()
	blitzE.Init()
	blitzReadyMsg.Init()
	blitzReconstructMsg.Init()

	blitzLocalOutput.Init()
	blitzReconstructOutput.Init()

	blitzReadyFlag.Init()
	blitzValidFlag.Init()
	blitzDelivered.Init()
	blitzRecFlag.Init()
	blitzStatus.Init()
	resetBlitzVerificationCache()
	resetBlitzDeliverGuard()
	resetBlitzEncodedEvalCache()
	ClearBlitzActiveInstanceFilter()
	resetBatchVerifyEvalBaseCache()

	Blitz_Latency.Init()
	Blitz_Reconstruct_Latency.Init()

	logging.SetID(utils.Int64ToString(thisid))
	log.Printf("[Blitz] InitBlitz done: id=%d, n=%d, t=%d, N=%d, B=%d, L=%d", id, n, Blitz_t, Blitz_N, Blitz_B, Blitz_L)
}

// Start_Blitz is the dealer-side entry point.
// It corresponds to the Blitz Share phase and sends BLITZ_SEND to every party.
func Start_Blitz(instanceid int, input []byte) {
	Start_blitz = time.Now()
	Blitz_Latency.InsertValue(epoch.Get(), instanceid, Start_blitz)
	sharePhaseStart := Start_blitz

	msg := fmt.Sprintf("[%v] Starting Blitz for epoch %v", instanceid, epoch.Get())
	logging.PrintLog(verbose, logging.NormalLog, msg)

	blitzGroup := CRS_blitz_2t.Group
	encBase := PairCRS_blitz.EncBase

	log.Println("**************************************")
	log.Println("***********Blitz Share Phase**********")
	log.Println("**************************************")

	// ============================================================
	// Share phase lines 03-04:
	// Generate regular degree-t slots and high-threshold degree-2t zero slots.
	// ============================================================
	lines0304Start := time.Now()
	slotSecrets := make([]kyber.Scalar, Blitz_L)
	F_all := make([]*cryptolib.PriPoly, Blitz_L)

	regSecrets := make([]kyber.Scalar, Blitz_N)
	F_reg := make([]*cryptolib.PriPoly, Blitz_N)
	hiSecrets := make([]kyber.Scalar, Blitz_B)
	F_hi := make([]*cryptolib.PriPoly, Blitz_B)

	// line 03: For k in [N], sample degree-t Freg_k with Freg_k(0)=s_k;
	// pad to coefficient length 2t+1.
	for k := 0; k < Blitz_N; k++ {
		sk := GenerateRandSecret(blitzGroup, PairCRS_blitz.Suite.RandomStream())
		regSecrets[k] = sk
		F_reg[k] = GenerateRandPolynomial(blitzGroup, Blitz_t+1, sk, PairCRS_blitz.Suite.RandomStream())
		F_reg[k].Coeffs = PadCoeffs(blitzGroup, F_reg[k].Coeffs, Blitz_p+1)
	}

	// line 04: For k in [B], sample degree-2t Fhi_k with Fhi_k(0)=0.
	for k := 0; k < Blitz_B; k++ {
		zero := blitzGroup.Scalar().Zero()
		hiSecrets[k] = zero
		F_hi[k] = GenerateRandPolynomial(blitzGroup, Blitz_p+1, zero, PairCRS_blitz.Suite.RandomStream())
	}

	// line 05(a): Let F = {Freg_k}_{k in [N]} union {Fhi_k}_{k in [B]}.
	for k := 0; k < Blitz_N; k++ {
		F_all[k] = F_reg[k]
		slotSecrets[k] = regSecrets[k]
	}
	for k := 0; k < Blitz_B; k++ {
		F_all[Blitz_N+k] = F_hi[k]
		slotSecrets[Blitz_N+k] = hiSecrets[k]
	}
	lines0304Done := time.Now()

	// line 05(b): Compute F_hat <- BatchCommit(crs, F, 2t).
	line05Start := time.Now()
	F_hat := cryptolib.BatchCommitLinearCRS(CRS_blitz_2t, F_all, Blitz_p)
	if len(F_hat) != Blitz_L {
		log.Printf("[Blitz] Fatal: len(F_hat)=%d, expected=%d", len(F_hat), Blitz_L)
		return
	}
	line05Done := time.Now()

	// line 06: Compute Enc(F) for all slot polynomials.
	line06Start := time.Now()
	EncF := make([]EncodedPoly, Blitz_L)
	for k := 0; k < Blitz_L; k++ {
		EncF[k] = EncodePolynomialCoeffs(blitzGroup, encBase, F_all[k], Blitz_p+1)
	}
	line06Done := time.Now()

	// line 07: For k in [L], j in [n], generate S_{k,j}.
	line07Start := time.Now()
	F_Poly_Shares := make([][]*share.PriShare, Blitz_L)
	for k := 0; k < Blitz_L; k++ {
		F_Poly_Shares[k] = cryptolib.GenRPloyShares(F_all[k], n)
	}

	S_kj := make([][]*cryptolib.PriPoly, Blitz_L)
	for k := 0; k < Blitz_L; k++ {
		S_kj[k] = cryptolib.GenSSharePoly(
			Blitz_t,
			n,
			blitzGroup,
			PairCRS_blitz.Suite.RandomStream(),
			F_Poly_Shares[k],
		)
	}
	line07Done := time.Now()

	// line 08: Compute S_hat.
	line08Start := time.Now()
	S_jk := cryptolib.Poly_Struct_Switch(S_kj, Blitz_L, n)
	S_hat_double := make([][]kyber.Point, n)
	var commitWG sync.WaitGroup
	for j := 0; j < n; j++ {
		commitWG.Add(1)
		go func(j int) {
			defer commitWG.Done()
			S_hat_double[j] = cryptolib.BatchCommitLinearCRS(CRS_blitz_t, S_jk[j], Blitz_t)
		}(j)
	}
	commitWG.Wait()
	S_hat := array_to_s_hat(S_hat_double)
	if len(S_hat) != n*Blitz_L {
		log.Printf("[Blitz] Fatal: len(S_hat)=%d, expected=%d", len(S_hat), n*Blitz_L)
		return
	}
	line08Done := time.Now()

	// line 09: Set C <- vCom(F_hat, S_hat).
	line09Start := time.Now()
	leafs := make([][]byte, Blitz_L+n*Blitz_L)
	for i := 0; i < Blitz_L; i++ {
		leafs[i] = cryptolib.GenHash(HashMerkle(F_hat[i]))
	}
	for i := Blitz_L; i < Blitz_L+n*Blitz_L; i++ {
		leafs[i] = cryptolib.GenHash(HashMerkle(S_hat[i-Blitz_L]))
	}

	C_hash, Branches, idxResult, ok := GenerateVectorCommitment(leafs)
	if !ok {
		log.Printf("[Blitz] Fatal: failed to generate vector commitment root C")
		return
	}
	line09Done := time.Now()

	// lines 10-11: BatchEval for S route.
	lines1011Start := time.Now()
	Y_value_S := blitzEvalPointsS

	s_jk_value := cryptolib.Get_Poly_value(S_jk, Blitz_t)
	Y_S, Phi_S := BatchEval(CRS_blitz_bt, s_jk_value, Y_value_S, S_hat, Blitz_t)
	Y_S = Switch_Row(Y_S)
	lines1011Done := time.Now()

	// lines 12-13: For each party P_j, send set_j.
	//
	// Communication note:
	// The local Blitz_Attempt could recompute echo forwarding proofs from S_jk.
	// A real receiver will not have S_jk. Therefore the dealer includes
	// receiver-specific forwarding material EchoForward[target] inside set_j.
	// Handle_BLITZSend only forwards the already serialized/verified material.
	//
	// Performance note:
	// EchoForward[target] is a BatchEval proof for S_hat[:,target] at all
	// receiver evaluation points. It is independent of the outer receiver j,
	// and set_j only selects the j-th evaluation/proof from that batch. The
	// previous implementation recomputed this same BatchEval inside the j loop,
	// causing n*n BatchEval calls in Fig. 4 Line 05's Blitz.Share. Precomputing
	// once per target preserves the same proof relation while matching the
	// paper's batched evaluation intent.
	type echoForwardPrecompute struct {
		S_hat_new []kyber.Point
		YNewAll   [][]kyber.Scalar
		PhiNewAll Phi
	}
	echoPrecomputeStart := time.Now()
	echoPrecomputed := make([]echoForwardPrecompute, n)
	var echoWG sync.WaitGroup
	for target := 0; target < n; target++ {
		echoWG.Add(1)
		go func(target int) {
			defer echoWG.Done()
			S_hat_new := ExtractSHatForParty(S_hat, target, Blitz_L)
			sTargetValue := cryptolib.Get_Breeze_Poly_value(S_jk[target], Blitz_t)
			YNewAll, PhiNewAll := BatchEval(
				CRS_blitz_bt,
				sTargetValue,
				Y_value_S,
				S_hat_new,
				Blitz_t,
			)
			YNewAll = Switch_Row(YNewAll)
			echoPrecomputed[target] = echoForwardPrecompute{
				S_hat_new: S_hat_new,
				YNewAll:   YNewAll,
				PhiNewAll: PhiNewAll,
			}
		}(target)
	}
	echoWG.Wait()
	log.Printf("[Blitz] Share phase precomputed EchoForward BatchEval proofs: targets=%d latency=%s", n, time.Since(echoPrecomputeStart))

	lines1213Start := time.Now()
	echoForwardSHat := make([][]kyber.Point, n)
	for target := 0; target < n; target++ {
		echoForwardSHat[target] = echoPrecomputed[target].S_hat_new
	}
	sendCommon, err := PrepareBlitzSetSendSerializationCommon(F_hat, S_hat, EncF, echoForwardSHat)
	if err != nil {
		log.Printf("[Blitz] failed to prepare common BLITZ_SEND serialization: %v", err)
		return
	}

	payloadSizes := make([]int, n)
	var sendWG sync.WaitGroup
	var sendMu sync.Mutex
	var sendErr error
	for j := 0; j < n; j++ {
		sendWG.Add(1)
		go func(j int) {
			defer sendWG.Done()

			echoForward := make([]Blitz_EchoForward, n)
			for target := 0; target < n; target++ {
				pre := echoPrecomputed[target]

				echoForward[target] = Blitz_EchoForward{
					S_hat_new: pre.S_hat_new,
					Y_new:     pre.YNewAll[j],
					Phi_new:   pre.PhiNewAll[j],
				}
			}

			set_j := Blitz_SetSend{
				C:         C_hash,
				branches:  Branches,
				idxresult: idxResult,

				F_hat: F_hat,
				S_hat: S_hat,
				EncF:  EncF,

				Y_S_j:   Y_S[j],
				Phi_S_j: Phi_S[j],

				EchoForward: echoForward,
			}

			payload, err := set_j.Serialize_Blitz_SetSendCompactForwardSHat(sendCommon)
			if err != nil {
				sendMu.Lock()
				if sendErr == nil {
					sendErr = fmt.Errorf("serialize BLITZ_SEND for node %d: %w", j, err)
				}
				sendMu.Unlock()
				return
			}
			payloadSizes[j] = len(payload)

			msg := message.ReplicaMessage{
				Mtype:    message.BLITZ_SEND,
				Instance: instanceid,
				Source:   id,
				TS:       utils.MakeTimestamp(),
				Payload:  payload,
				Epoch:    epoch.Get(),
			}

			if j == int(id) {
				blitzSendReq.Insert(instanceid, payload)
			}

			if !SendOrHandleBLITZLocal(msg, int64(j)) {
				sendMu.Lock()
				if sendErr == nil {
					sendErr = fmt.Errorf("send BLITZ_SEND for instance %d to node %d", instanceid, j)
				}
				sendMu.Unlock()
				return
			}
			blitzTracef("[Blitz] Dealer sends BLITZ_SEND for instance %d to node %d", instanceid, j)
		}(j)
	}
	sendWG.Wait()
	if sendErr != nil {
		log.Printf("[Blitz] failed to %v", sendErr)
		return
	}
	totalPayloadBytes := 0
	for _, size := range payloadSizes {
		totalPayloadBytes += size
	}
	lines1213Done := time.Now()

	shareSendCost := time.Since(Start_blitz)
	avgPayloadBytes := 0
	if n > 0 {
		avgPayloadBytes = totalPayloadBytes / n
	}
	log.Printf("[Blitz][Share] instance=%d dealer=%d phase_latency: lines03-04_sample_slots=%s line05_BatchCommitF=%s line06_EncF=%s line07_make_S=%s line08_BatchCommitS=%s line09_vCom=%s lines10-11_BatchEval_S=%s lines12-13_EchoForward=%s lines12-13_serialize_send=%s avg_SEND_payload=%dB total=%s",
		instanceid, id,
		lines0304Done.Sub(lines0304Start),
		line05Done.Sub(line05Start),
		line06Done.Sub(line06Start),
		line07Done.Sub(line07Start),
		line08Done.Sub(line08Start),
		line09Done.Sub(line09Start),
		lines1011Done.Sub(lines1011Start),
		lines1213Start.Sub(lines1011Done),
		lines1213Done.Sub(lines1213Start),
		avgPayloadBytes,
		time.Since(sharePhaseStart))
	msgDone := fmt.Sprintf("Node [%d]: Blitz dealer Share-send phase for instance [%d] in epoch [%d] costs [%s]", id, instanceid, epoch.Get(), shareSendCost.String())
	log.Println(msgDone)
	logging.PrintLog(true, logging.EvaluationLog, msgDone)
	log.Printf("[Blitz] Start_Blitz completed Share phase for instance %d", instanceid)
}

// HandleBlitzMsg authenticates and dispatches Blitz messages.
func HandleBlitzMsg(inputMsg []byte) {
	tmp := message.DeserializeMessageWithSignature(inputMsg)
	ciphertext := make([]byte, len(tmp.Msg))
	copy(ciphertext, tmp.Msg)
	input := cryptolib.CBCDecrypterAES(ciphertext)
	content := message.DeserializeReplicaMessage(input)
	mtype := content.Mtype

	if !cryptolib.VerifyMAC(content.Source, tmp.Msg, tmp.Sig) {
		log.Printf("[Authentication Error] The MAC of Blitz message has not been verified.")
		return
	}

	blitzTracef("[Blitz] Handling message from Node-[%v], type %v, instance %v", content.Source, mtype, content.Instance)

	if mtype != message.BLITZ_RECONSTRUCT && !IsBlitzInstanceActive(content.Instance) {
		blitzTracef("[Blitz] drop non-active instance message: type=%v instance=%v source=%v", mtype, content.Instance, content.Source)
		return
	}

	switch mtype {
	case message.BLITZ_SEND:
		Handle_BLITZSend(content)
	case message.BLITZ_ECHO:
		Handle_BLITZEcho(content)
	case message.BLITZ_READY:
		Handle_BLITZReady(content)
	case message.BLITZ_RECONSTRUCT:
		Handle_BLITZReconstruct(content)
	default:
		log.Printf("[Blitz] message type %v not supported", mtype)
	}
}
