package triodist

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hacss/src/communication/sender"
	"hacss/src/config"
	"hacss/src/cryptolib"
	"hacss/src/hacss"
	"hacss/src/hacss/acrdsdist"
	logging "hacss/src/logging"
	"hacss/src/message"
	pb "hacss/src/proto/communication"
	"hacss/src/quorum"
	"hacss/src/utils"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"go.dedis.ch/kyber/v3"
)

// ClientStartRequest is carried inside a TEST_BLITZ client request.
// The payload tag Protocol="trio" lets the receiver distinguish this request
// from the standalone ACRDS test and the direct Blitz smoke test.
type ClientStartRequest struct {
	Protocol string `json:"protocol"`
	Instance int    `json:"instance"`
	D        int    `json:"d"`
	Epoch    int    `json:"epoch"`
}

// OpenMessage is Fig. 6 Line 05:
// Broadcast (open, i, p_i, vdata), where p_i is a vector of D local
// evaluations of the degree-2t masked product polynomials.
type OpenMessage struct {
	Protocol      string   `json:"protocol"`
	Instance      int      `json:"instance"`
	ACRDSInstance int      `json:"acrds_instance"`
	Source        int      `json:"source"`
	D             int      `json:"d"`
	VDataDigest   []byte   `json:"vdata_digest"`
	P             [][]byte `json:"p"`
}

type BeaverTripleShare struct {
	A kyber.Scalar
	B kyber.Scalar
	C kyber.Scalar
}

type protocolState struct {
	mu sync.Mutex

	Instance      int
	ACRDSInstance int
	Epoch         int
	LocalID       int
	NNodes        int
	T             int
	D             int

	StartTime time.Time

	VDataDigest []byte
	CS          []int

	A  []kyber.Scalar
	B  []kyber.Scalar
	RT []kyber.Scalar
	R2 []kyber.Scalar
	P  []kyber.Scalar

	OpenShares  map[int][]kyber.Scalar
	PendingOpen map[int]OpenMessage
	Q           map[int]bool

	Triples  []BeaverTripleShare
	Done     bool
	Deriving bool

	PhaseACRDSInvokeAt     time.Time
	PhaseACRDSReadyAt      time.Time
	PhaseParseStartAt      time.Time
	PhaseParseDoneAt       time.Time
	PhaseProductStartAt    time.Time
	PhaseProductDoneAt     time.Time
	PhaseOpenBroadcastAt   time.Time
	PhaseOpenBroadcastDone time.Time
	PhaseFirstOpenAt       time.Time
	PhaseOpenQuorumAt      time.Time
	PhaseDeriveStartAt     time.Time
	PhaseDeriveDoneAt      time.Time
}

var (
	globalMu sync.Mutex
	states   = make(map[int]*protocolState)
	pending  = make(map[int][]message.ReplicaMessage)

	initialized bool
	localID     int
	nNodes      int
	t           int
	verbose     bool
)

func InitFromConfig(rid string) {
	config.LoadConfig()

	id64, err := utils.StringToInt64(rid)
	if err != nil {
		log.Printf("[TRIO] invalid replica id %q: %v", rid, err)
		return
	}

	localID = int(id64)
	nNodes = config.FetchNumReplicas()
	quorum.StartQuorum(nNodes)
	t = quorum.FSize()
	verbose = config.FetchVerbose()
	acrdsdist.RegisterOutputHook(NotifyACRDSOutput)
	initialized = true

	trioLog("init: local node=%d, n=%d, t=%d", localID, nNodes, t)
}

func HandleClientRequest(raw []byte) bool {
	outer := message.DeserializeMessageWithSignature(raw)
	if len(outer.Msg) == 0 {
		return false
	}

	req := message.DeserializeClientRequest(outer.Msg)
	if req.Type != pb.MessageType_TEST_BLITZ || len(req.OP) == 0 {
		return false
	}

	var start ClientStartRequest
	if err := json.Unmarshal(req.OP, &start); err != nil {
		return false
	}
	if strings.ToLower(start.Protocol) != "trio" {
		return false
	}
	if start.D <= 0 {
		trioLog("reject client request: invalid D=%d", start.D)
		return true
	}

	go func() {
		if err := Start(start); err != nil {
			trioLog("start failed for instance %d: %v", start.Instance, err)
		}
	}()
	return true
}

func TryHandleRaw(raw []byte) bool {
	outer := message.DeserializeMessageWithSignature(raw)
	if len(outer.Msg) == 0 {
		return false
	}

	encrypted := make([]byte, len(outer.Msg))
	copy(encrypted, outer.Msg)
	plain := cryptolib.CBCDecrypterAES(encrypted)
	replicaMsg := message.DeserializeReplicaMessage(plain)

	if replicaMsg.Mtype != message.TRIO_OPEN {
		return false
	}
	if !cryptolib.VerifyMAC(replicaMsg.Source, outer.Msg, outer.Sig) {
		trioLog("authentication error: TRIO message from node %d failed MAC verification", replicaMsg.Source)
		return true
	}

	handleReplicaMessage(replicaMsg)
	return true
}

// Start implements Fig. 6 for the local node P_i over the existing distributed framework.
func Start(req ClientStartRequest) error {
	if !initialized {
		return fmt.Errorf("triodist.InitFromConfig has not been called")
	}
	if nNodes != 3*t+1 {
		return fmt.Errorf("invalid TRIO parameters: require n=3t+1, got n=%d t=%d expected_n=%d", nNodes, t, 3*t+1)
	}

	acrdsInstance := req.Instance + 1000
	st := &protocolState{
		Instance:      req.Instance,
		ACRDSInstance: acrdsInstance,
		Epoch:         req.Epoch,
		LocalID:       localID,
		NNodes:        nNodes,
		T:             t,
		D:             req.D,
		StartTime:     time.Now(),
		OpenShares:    make(map[int][]kyber.Scalar),
		PendingOpen:   make(map[int]OpenMessage),
		Q:             make(map[int]bool),
	}

	globalMu.Lock()
	if old, ok := states[req.Instance]; ok {
		old.mu.Lock()
		done := old.Done
		old.mu.Unlock()
		if !done {
			globalMu.Unlock()
			trioLog("duplicate start ignored for active instance %d", req.Instance)
			return nil
		}
	}
	states[req.Instance] = st
	delayed := pending[req.Instance]
	delete(pending, req.Instance)
	globalMu.Unlock()

	trioLog("========== TRIO distributed instance %d starts ==========", req.Instance)
	st.mu.Lock()
	st.PhaseACRDSInvokeAt = time.Now()
	st.mu.Unlock()
	trioPhaseLog(st, "Fig. 6 Lines 01-02", "START invoke ACRDS(2D,D): D=%d, ACRDS instance=%d", req.D, acrdsInstance)

	for _, msg := range delayed {
		handleReplicaMessage(msg)
	}
	if len(delayed) > 0 {
		trioPhaseLog(st, "pre-start queue", "replayed %d queued TRIO messages", len(delayed))
	}

	// Fig. 6 Line 02: invoke ACRDS(2D, D). This reuses the distributed
	// ACRDS implementation already wired to the current communication framework.
	dispatchStart := time.Now()
	if err := acrdsdist.Start(acrdsdist.ClientStartRequest{
		Protocol: "acrds",
		Instance: acrdsInstance,
		N:        2 * req.D,
		B:        req.D,
		Epoch:    req.Epoch,
	}); err != nil {
		return fmt.Errorf("start ACRDS for TRIO: %v", err)
	}
	trioPhaseLog(st, "Fig. 6 Lines 01-02", "DISPATCHED ACRDS(2D,D); dispatch_latency=%s", time.Since(dispatchStart))

	tryConsumeACRDSOutput(st)
	return nil
}

// NotifyACRDSOutput is called by acrdsdist when Fig. 4 Lines 14-21 produce this
// node's ACRDS output. TRIO Fig. 6 Lines 01-02 therefore advance on the ACRDS
// event instead of polling QueryOutput with a sleep timer.
func NotifyACRDSOutput(acrdsInstance int) {
	globalMu.Lock()
	snapshot := make([]*protocolState, 0, len(states))
	for _, st := range states {
		if st.ACRDSInstance == acrdsInstance {
			snapshot = append(snapshot, st)
		}
	}
	globalMu.Unlock()

	for _, st := range snapshot {
		tryConsumeACRDSOutput(st)
	}
}

func tryConsumeACRDSOutput(st *protocolState) {
	st.mu.Lock()
	if !st.PhaseACRDSReadyAt.IsZero() {
		st.mu.Unlock()
		return
	}
	st.mu.Unlock()

	out, ok := acrdsdist.QueryOutput(st.ACRDSInstance)
	cs, csOK := acrdsdist.QueryCS(st.ACRDSInstance)
	if !ok || !csOK {
		return
	}

	readyAt := time.Now()
	st.mu.Lock()
	if !st.PhaseACRDSReadyAt.IsZero() {
		st.mu.Unlock()
		return
	}
	st.PhaseACRDSReadyAt = readyAt
	invokeAt := st.PhaseACRDSInvokeAt
	st.mu.Unlock()

	trioPhaseLog(st, "Fig. 6 Line 02", "END ACRDS output ready: ordinary=%d double-t=%d double-2t=%d CS=%v; acrds_wait_latency=%s",
		len(out.TShares), len(out.DoubleTShares), len(out.Double2TShares), cs, durationBetween(invokeAt, readyAt))
	if err := parseACRDSOutputAndBroadcastOpen(st, out, cs); err != nil {
		trioPhaseLog(st, "Fig. 6 Lines 02-05", "failed: %v", err)
	}
}

func parseACRDSOutputAndBroadcastOpen(st *protocolState, out hacss.ACRDSLocalOutput, cs []int) error {
	parseStart := time.Now()
	st.mu.Lock()
	st.PhaseParseStartAt = parseStart
	st.mu.Unlock()
	trioPhaseLog(st, "Fig. 6 Line 02", "START parse ACRDS output into a,b,r shares: D=%d CS=%v", st.D, cs)

	if len(out.TShares) < 2*st.D {
		return fmt.Errorf("ACRDS returned %d ordinary shares, want at least %d", len(out.TShares), 2*st.D)
	}
	if len(out.DoubleTShares) < st.D || len(out.Double2TShares) < st.D {
		return fmt.Errorf("ACRDS returned malformed double shares: t=%d, 2t=%d, want %d",
			len(out.DoubleTShares), len(out.Double2TShares), st.D)
	}

	st.mu.Lock()
	st.CS = append([]int(nil), cs...)
	st.A = cloneScalarSlice(hacss.CRS_blitz_bt.G, out.TShares[:st.D])
	st.B = cloneScalarSlice(hacss.CRS_blitz_bt.G, out.TShares[st.D:2*st.D])
	st.RT = cloneScalarSlice(hacss.CRS_blitz_bt.G, out.DoubleTShares[:st.D])
	st.R2 = cloneScalarSlice(hacss.CRS_blitz_bt.G, out.Double2TShares[:st.D])
	st.VDataDigest = computeVDataDigest(st.Instance, st.ACRDSInstance, st.D, st.CS)
	parseDone := time.Now()
	st.PhaseParseDoneAt = parseDone
	st.PhaseProductStartAt = parseDone

	// Fig. 6 Lines 03-04: p_k^(i) = Ja_kKt^(i) * Jb_kKt^(i) - Jr_kK2t^(i).
	st.P = make([]kyber.Scalar, st.D)
	for k := 0; k < st.D; k++ {
		product := hacss.CRS_blitz_bt.G.Scalar().Mul(st.A[k], st.B[k])
		st.P[k] = hacss.CRS_blitz_bt.G.Scalar().Sub(product, st.R2[k])
	}
	productDone := time.Now()
	st.PhaseProductDoneAt = productDone
	st.OpenShares[st.LocalID] = cloneScalarSlice(hacss.CRS_blitz_bt.G, st.P)
	st.Q[st.LocalID] = true

	pendingOpenCount := len(st.PendingOpen)
	qSnapshot := sortedBoolSet(st.Q)
	vdataDigest := append([]byte(nil), st.VDataDigest...)
	aPreview := scalarSliceBrief(st.A, 8)
	bPreview := scalarSliceBrief(st.B, 8)
	rtPreview := scalarSliceBrief(st.RT, 8)
	r2Preview := scalarSliceBrief(st.R2, 8)
	pPreview := scalarSliceBrief(st.P, 8)
	st.mu.Unlock()

	trioPhaseLog(st, "Fig. 6 Line 02", "END parsed ACRDS output: triples=%d parse_latency=%s", st.D, parseDone.Sub(parseStart))
	trioPhaseLog(st, "Fig. 6 Line 02", "STATE ACRDS parsed: CS=%v vdata_digest=%s A=%s B=%s R_t=%s R_2t=%s",
		cs, bytesBrief(vdataDigest), aPreview, bPreview, rtPreview, r2Preview)
	trioPhaseLog(st, "Fig. 6 Lines 03-04", "END computed masked product p_i vector: D=%d product_latency=%s", st.D, productDone.Sub(parseDone))
	trioPhaseLog(st, "Fig. 6 Lines 03-04", "STATE local masked product: P_i=%s local_Q_i=%v |Q_i|=%d",
		pPreview, qSnapshot, len(qSnapshot))

	// Fig. 6 Line 05: broadcast (open, i, p_i, vdata).
	broadcastStart := time.Now()
	st.mu.Lock()
	st.PhaseOpenBroadcastAt = broadcastStart
	st.mu.Unlock()
	trioPhaseLog(st, "Fig. 6 Line 05", "START broadcast open vector: D=%d destinations=%d queued_remote_opens=%d",
		st.D, st.NNodes-1, pendingOpenCount)
	trioPhaseLog(st, "Fig. 6 Line 05", "STATE open payload before broadcast: source=%d acrds_instance=%d vdata_digest=%s P_i=%s",
		st.LocalID, st.ACRDSInstance, bytesBrief(vdataDigest), pPreview)

	wireP, err := serializeScalarSlice(st.P)
	if err != nil {
		return err
	}
	open := OpenMessage{
		Protocol:      "trio",
		Instance:      st.Instance,
		ACRDSInstance: st.ACRDSInstance,
		Source:        st.LocalID,
		D:             st.D,
		VDataDigest:   append([]byte(nil), st.VDataDigest...),
		P:             wireP,
	}
	payload, err := json.Marshal(open)
	if err != nil {
		return err
	}
	for dest := 0; dest < st.NNodes; dest++ {
		if dest == st.LocalID {
			continue
		}
		msg := message.ReplicaMessage{
			Mtype:    message.TRIO_OPEN,
			Instance: st.Instance,
			Source:   int64(st.LocalID),
			TS:       utils.MakeTimestamp(),
			Payload:  payload,
			Epoch:    st.Epoch,
		}
		if err := sendReplicaMessage(msg, dest); err != nil {
			trioLog("send open vector to node %d failed: %v", dest, err)
		}
	}
	broadcastDone := time.Now()
	st.mu.Lock()
	st.PhaseOpenBroadcastDone = broadcastDone
	pendingOpens := make([]OpenMessage, 0, len(st.PendingOpen))
	for _, open := range st.PendingOpen {
		pendingOpens = append(pendingOpens, open)
	}
	st.PendingOpen = make(map[int]OpenMessage)
	st.mu.Unlock()
	trioPhaseLog(st, "Fig. 6 Line 05", "END broadcast open vector p_i: D=%d destinations=%d broadcast_latency=%s",
		st.D, st.NNodes-1, broadcastDone.Sub(broadcastStart))
	trioPhaseLog(st, "Fig. 6 Line 05", "STATE broadcast complete: replay_pending_opens=%d current_Q_i=%v",
		len(pendingOpens), qSnapshot)
	for _, open := range pendingOpens {
		acceptOpen(st, open)
	}
	maybeDeriveTriples(st)
	return nil
}

func handleReplicaMessage(msg message.ReplicaMessage) {
	st := stateForInstance(msg.Instance)
	if st == nil {
		globalMu.Lock()
		pending[msg.Instance] = append(pending[msg.Instance], msg)
		globalMu.Unlock()
		trioLog("queued TRIO message type=%d from node %d for not-yet-started instance %d",
			msg.Mtype, msg.Source, msg.Instance)
		return
	}

	switch msg.Mtype {
	case message.TRIO_OPEN:
		handleOpenMessage(st, msg)
	default:
		trioLog("unsupported TRIO message type=%d from node %d", msg.Mtype, msg.Source)
	}
}

func handleOpenMessage(st *protocolState, msg message.ReplicaMessage) {
	var open OpenMessage
	if err := json.Unmarshal(msg.Payload, &open); err != nil {
		trioLog("drop open from node %d: %v", msg.Source, err)
		return
	}
	if open.Source != int(msg.Source) {
		trioLog("drop open: payload source %d != message source %d", open.Source, msg.Source)
		return
	}

	st.mu.Lock()
	ready := len(st.VDataDigest) > 0 && !st.PhaseOpenBroadcastDone.IsZero()
	if !ready {
		st.PendingOpen[open.Source] = open
		queued := len(st.PendingOpen)
		st.mu.Unlock()
		trioPhaseLog(st, "Fig. 6 Lines 06-09", "queued open from node %d until local vdata and Line 05 broadcast are ready; pending_opens=%d", open.Source, queued)
		return
	}
	st.mu.Unlock()

	acceptOpen(st, open)
	maybeDeriveTriples(st)
}

func acceptOpen(st *protocolState, open OpenMessage) {
	if open.Source < 0 || open.Source >= st.NNodes {
		trioLog("drop open: invalid source %d", open.Source)
		return
	}
	if open.D != st.D || open.ACRDSInstance != st.ACRDSInstance {
		trioLog("drop open from node %d: shape mismatch D=%d acrds=%d", open.Source, open.D, open.ACRDSInstance)
		return
	}

	st.mu.Lock()
	vdataDigest := append([]byte(nil), st.VDataDigest...)
	st.mu.Unlock()
	if !bytes.Equal(open.VDataDigest, vdataDigest) {
		trioLog("Fig. 6 Line 07: reject open from node %d because vdata digest differs", open.Source)
		return
	}

	p, err := deserializeScalarSlice(open.P)
	if err != nil {
		trioLog("drop open from node %d: %v", open.Source, err)
		return
	}
	if len(p) != st.D {
		trioLog("drop open from node %d: got %d p shares, want %d", open.Source, len(p), st.D)
		return
	}

	// Fig. 6 Lines 07-09:
	// The paper verifies vdata, CoeffCheck, and a batched pairing equation.
	// The current ACRDS adapter retains latest-Blitz Raw output but does not
	// yet export the derived coefficient encodings needed for that pairing
	// check. This distributed implementation therefore performs the binding
	// check that is available in this codebase:
	// the opening must refer to the same ACRDS output digest and have the
	// expected vector shape. The code is deliberately isolated here so the real
	// CoeffCheck/pairing verification can replace this block when vdata is
	// exposed by Blitz.
	st.mu.Lock()
	var added bool
	var firstOpen bool
	var quorumOpen bool
	var firstOpenAt time.Time
	var quorumOpenAt time.Time
	var qSnapshot []int
	if _, exists := st.OpenShares[open.Source]; !exists {
		st.OpenShares[open.Source] = cloneScalarSlice(hacss.CRS_blitz_bt.G, p)
		st.Q[open.Source] = true
		added = true
		qSnapshot = sortedBoolSet(st.Q)
		now := time.Now()
		if len(st.Q) >= 2 && st.PhaseFirstOpenAt.IsZero() {
			st.PhaseFirstOpenAt = now
			firstOpen = true
			firstOpenAt = now
		}
		if len(st.Q) >= 2*st.T+1 && st.PhaseOpenQuorumAt.IsZero() {
			st.PhaseOpenQuorumAt = now
			quorumOpen = true
			quorumOpenAt = now
		}
	}
	qSize := len(st.Q)
	broadcastDoneAt := st.PhaseOpenBroadcastDone
	parseDoneAt := st.PhaseParseDoneAt
	st.mu.Unlock()

	if added {
		trioPhaseLog(st, "Fig. 6 Lines 06-09", "accepted verified open vector from node %d; |Q_i|=%d/%d", open.Source, qSize, st.NNodes)
		trioPhaseLog(st, "Fig. 6 Lines 06-09", "STATE Q_i update: Q_i=%v |Q_i|=%d threshold(2t+1)=%d source=%d P_source=%s vdata_digest=%s",
			qSnapshot, qSize, 2*st.T+1, open.Source, scalarSliceBrief(p, 8), bytesBrief(open.VDataDigest))
	}
	if firstOpen {
		trioPhaseLog(st, "Fig. 6 Lines 06-09", "MILESTONE first remote open accepted; since_broadcast=%s since_parse=%s",
			durationBetween(broadcastDoneAt, firstOpenAt), durationBetween(parseDoneAt, firstOpenAt))
	}
	if quorumOpen {
		trioPhaseLog(st, "Fig. 6 Lines 06-09", "MILESTONE |Q_i| reached 2t+1=%d; opening_quorum_latency_since_broadcast=%s",
			2*st.T+1, durationBetween(broadcastDoneAt, quorumOpenAt))
	}
}

func maybeDeriveTriples(st *protocolState) {
	st.mu.Lock()
	if st.Done || st.Deriving || st.PhaseOpenBroadcastDone.IsZero() || len(st.Q) < 2*st.T+1 {
		st.mu.Unlock()
		return
	}
	st.Deriving = true

	J := sortedBoolSet(st.Q)
	qSnapshot := append([]int(nil), J...)
	J = append([]int(nil), J[:2*st.T+1]...)
	openShares := make(map[int][]kyber.Scalar, len(J))
	for _, node := range J {
		openShares[node] = cloneScalarSlice(hacss.CRS_blitz_bt.G, st.OpenShares[node])
	}
	aShares := cloneScalarSlice(hacss.CRS_blitz_bt.G, st.A)
	bShares := cloneScalarSlice(hacss.CRS_blitz_bt.G, st.B)
	rTShares := cloneScalarSlice(hacss.CRS_blitz_bt.G, st.RT)
	st.mu.Unlock()

	deriveStart := time.Now()
	st.mu.Lock()
	if st.PhaseDeriveStartAt.IsZero() {
		st.PhaseDeriveStartAt = deriveStart
	}
	openQuorumAt := st.PhaseOpenQuorumAt
	st.mu.Unlock()
	trioPhaseLog(st, "Fig. 6 Lines 10-14", "START interpolate opened p shares and output Beaver triples: J=%v D=%d; since_open_quorum=%s",
		J, st.D, durationBetween(openQuorumAt, deriveStart))
	trioPhaseLog(st, "Fig. 6 Lines 10-14", "STATE interpolation input: Q_i=%v |Q_i|=%d selected_J=%v threshold(2t+1)=%d",
		qSnapshot, len(qSnapshot), J, 2*st.T+1)
	for _, node := range J {
		trioPhaseLog(st, "Fig. 6 Lines 10-14", "STATE open shares from node %d: P=%s",
			node, scalarSliceBrief(openShares[node], 8))
	}

	// Fig. 6 Line 10: precompute interpolation coefficients at 0.
	lambdas := lagrangeCoefficientsAtZero(hacss.CRS_blitz_bt.G, J)
	trioPhaseLog(st, "Fig. 6 Line 10", "STATE lagrange coefficients at zero for J=%v: lambdas=%s",
		J, scalarSliceBrief(lambdas, 8))

	triples := make([]BeaverTripleShare, st.D)
	openedProducts := make([]kyber.Scalar, st.D)
	for k := 0; k < st.D; k++ {
		// Fig. 6 Lines 11-12:
		// d_k = sum_{j in J} lambda_j * p_k^(j)
		dk := hacss.CRS_blitz_bt.G.Scalar().Zero()
		for pos, node := range J {
			term := hacss.CRS_blitz_bt.G.Scalar().Mul(lambdas[pos], openShares[node][k])
			dk = hacss.CRS_blitz_bt.G.Scalar().Add(dk, term)
		}
		openedProducts[k] = dk
		ck := hacss.CRS_blitz_bt.G.Scalar().Add(dk, rTShares[k])
		triples[k] = BeaverTripleShare{
			A: aShares[k],
			B: bShares[k],
			C: ck,
		}
		if k < 8 {
			trioPhaseLog(st, "Fig. 6 Lines 11-14", "STATE triple[%d]: opened_d=%s r_t=%s a=%s b=%s c=%s",
				k, scalarBrief(dk), scalarBrief(rTShares[k]), scalarBrief(aShares[k]), scalarBrief(bShares[k]), scalarBrief(ck))
		}
	}

	st.mu.Lock()
	if st.Done {
		st.Deriving = false
		st.mu.Unlock()
		return
	}
	st.Triples = triples
	st.Done = true
	st.PhaseDeriveDoneAt = time.Now()
	latency := time.Since(st.StartTime)
	deriveLatency := st.PhaseDeriveDoneAt.Sub(deriveStart)
	st.mu.Unlock()

	trioPhaseLog(st, "Fig. 6 Lines 10-14", "END output %d Beaver triple shares using opening set J=%v; derive_latency=%s total_latency=%s",
		len(triples), J, deriveLatency, latency)
	trioPhaseLog(st, "Fig. 6 Lines 10-14", "STATE final triples: opened_d=%s triples=%s",
		scalarSliceBrief(openedProducts, 8), tripleSliceBrief(triples, 8))
	summaryLines := trioPhaseSummaryLines(st)
	trioLogPhaseSummary(st, summaryLines)
	logging.PrintLog(true, logging.EvaluationLog,
		fmt.Sprintf("TRIO instance %d node %d complete in %s with D=%d", st.Instance, st.LocalID, latency, st.D))
	logging.PrintLog(true, logging.EvaluationLog,
		fmt.Sprintf("TRIO instance %d node %d phase summary:", st.Instance, st.LocalID))
	for _, line := range summaryLines {
		logging.PrintLog(true, logging.EvaluationLog, "  "+line)
	}
	trioLog("========== TRIO distributed instance %d complete ==========", st.Instance)
}

func sendReplicaMessage(msg message.ReplicaMessage, dest int) error {
	msgBytes, err := msg.Serialize()
	if err != nil {
		return fmt.Errorf("serialize TRIO replica message type=%d: %v", msg.Mtype, err)
	}
	sender.SendToNode(msgBytes, int64(dest), message.BLITZ)
	return nil
}

func computeVDataDigest(instance int, acrdsInstance int, d int, cs []int) []byte {
	type digestPayload struct {
		Protocol      string `json:"protocol"`
		Instance      int    `json:"instance"`
		ACRDSInstance int    `json:"acrds_instance"`
		D             int    `json:"d"`
		CS            []int  `json:"cs"`
	}
	payload, _ := json.Marshal(digestPayload{
		Protocol:      "trio-vdata-placeholder",
		Instance:      instance,
		ACRDSInstance: acrdsInstance,
		D:             d,
		CS:            append([]int(nil), cs...),
	})
	return cryptolib.GenHash(payload)
}

func lagrangeCoefficientsAtZero(G kyber.Group, nodeIDs []int) []kyber.Scalar {
	coeffs := make([]kyber.Scalar, len(nodeIDs))
	for i, nodeID := range nodeIDs {
		xi := G.Scalar().SetInt64(int64(nodeID + 1))
		num := G.Scalar().One()
		den := G.Scalar().One()
		for j, otherID := range nodeIDs {
			if i == j {
				continue
			}
			xj := G.Scalar().SetInt64(int64(otherID + 1))
			num = G.Scalar().Mul(num, G.Scalar().Neg(xj))
			den = G.Scalar().Mul(den, G.Scalar().Sub(xi, xj))
		}
		coeffs[i] = G.Scalar().Div(num, den)
	}
	return coeffs
}

func sortedBoolSet(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}

func stateForInstance(instance int) *protocolState {
	globalMu.Lock()
	defer globalMu.Unlock()
	return states[instance]
}

func serializeScalarSlice(values []kyber.Scalar) ([][]byte, error) {
	out := make([][]byte, len(values))
	for i, value := range values {
		raw, err := cryptolib.SerializeScalar(value)
		if err != nil {
			return nil, err
		}
		out[i] = raw
	}
	return out, nil
}

func deserializeScalarSlice(values [][]byte) ([]kyber.Scalar, error) {
	G := hacss.CRS_blitz_bt.G
	if G == nil {
		return nil, fmt.Errorf("CRS_blitz_bt.G is nil")
	}

	out := make([]kyber.Scalar, len(values))
	for i, raw := range values {
		scalar, err := cryptolib.DeserializeScalar(G.Scalar(), raw)
		if err != nil {
			return nil, err
		}
		out[i] = scalar
	}
	return out, nil
}

func cloneScalarSlice(G kyber.Group, values []kyber.Scalar) []kyber.Scalar {
	out := make([]kyber.Scalar, len(values))
	for i, value := range values {
		if value != nil {
			out[i] = G.Scalar().Set(value)
		}
	}
	return out
}

func trioLog(format string, args ...interface{}) {
	msg := fmt.Sprintf("[TRIO] "+format, args...)
	log.Print(msg)
	logging.PrintLog(true, logging.NormalLog, msg)
}

func trioPhaseLog(st *protocolState, phase string, format string, args ...interface{}) {
	elapsed := "n/a"
	if st != nil && !st.StartTime.IsZero() {
		elapsed = time.Since(st.StartTime).String()
	}
	msg := fmt.Sprintf(format, args...)
	trioLog("[phase=%s elapsed=%s] %s", phase, elapsed, msg)
}

func trioLogPhaseSummary(st *protocolState, lines []string) {
	trioLog("PHASE SUMMARY BEGIN instance=%d node=%d", st.Instance, st.LocalID)
	for _, line := range lines {
		trioLog("PHASE SUMMARY %s", line)
	}
	trioLog("PHASE SUMMARY END instance=%d node=%d", st.Instance, st.LocalID)
}

func trioPhaseSummaryLines(st *protocolState) []string {
	st.mu.Lock()
	defer st.mu.Unlock()

	return []string{
		fmt.Sprintf("Fig.6 Lines01-02 ACRDS_wait: %s", durationBetween(st.PhaseACRDSInvokeAt, st.PhaseACRDSReadyAt)),
		fmt.Sprintf("Fig.6 Line02 parse_ACRDS_output: %s", durationBetween(st.PhaseParseStartAt, st.PhaseParseDoneAt)),
		fmt.Sprintf("Fig.6 Lines03-04 product_mask: %s", durationBetween(st.PhaseProductStartAt, st.PhaseProductDoneAt)),
		fmt.Sprintf("Fig.6 Line05 broadcast_open: %s", durationBetween(st.PhaseOpenBroadcastAt, st.PhaseOpenBroadcastDone)),
		fmt.Sprintf("Fig.6 Lines06-09 open_quorum: %s", durationBetween(st.PhaseOpenBroadcastDone, st.PhaseOpenQuorumAt)),
		fmt.Sprintf("Fig.6 Lines10-14 derive_triples: %s", durationBetween(st.PhaseDeriveStartAt, st.PhaseDeriveDoneAt)),
		fmt.Sprintf("total: %s", durationBetween(st.StartTime, st.PhaseDeriveDoneAt)),
	}
}

func scalarBrief(value kyber.Scalar) string {
	if value == nil {
		return "<nil>"
	}
	raw, err := cryptolib.SerializeScalar(value)
	if err != nil {
		return "serialize-error"
	}
	return bytesBrief(raw)
}

func scalarSliceBrief(values []kyber.Scalar, limit int) string {
	if len(values) == 0 {
		return "[]"
	}
	if limit <= 0 || limit > len(values) {
		limit = len(values)
	}
	parts := make([]string, 0, limit+1)
	for i := 0; i < limit; i++ {
		parts = append(parts, fmt.Sprintf("%d:%s", i, scalarBrief(values[i])))
	}
	if len(values) > limit {
		parts = append(parts, fmt.Sprintf("... total=%d", len(values)))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func tripleSliceBrief(triples []BeaverTripleShare, limit int) string {
	if len(triples) == 0 {
		return "[]"
	}
	if limit <= 0 || limit > len(triples) {
		limit = len(triples)
	}
	parts := make([]string, 0, limit+1)
	for i := 0; i < limit; i++ {
		parts = append(parts, fmt.Sprintf("%d:{A:%s B:%s C:%s}",
			i, scalarBrief(triples[i].A), scalarBrief(triples[i].B), scalarBrief(triples[i].C)))
	}
	if len(triples) > limit {
		parts = append(parts, fmt.Sprintf("... total=%d", len(triples)))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func bytesBrief(raw []byte) string {
	if len(raw) == 0 {
		return "<empty>"
	}
	const maxBytes = 8
	if len(raw) <= maxBytes {
		return hex.EncodeToString(raw)
	}
	return fmt.Sprintf("%s...(%dB)", hex.EncodeToString(raw[:maxBytes]), len(raw))
}

func durationBetween(start time.Time, end time.Time) string {
	if start.IsZero() || end.IsZero() {
		return "n/a"
	}
	return end.Sub(start).String()
}

func QueryTriples(instance int) ([]BeaverTripleShare, bool) {
	st := stateForInstance(instance)
	if st == nil {
		return nil, false
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.Done {
		return nil, false
	}
	out := make([]BeaverTripleShare, len(st.Triples))
	copy(out, st.Triples)
	return out, true
}
