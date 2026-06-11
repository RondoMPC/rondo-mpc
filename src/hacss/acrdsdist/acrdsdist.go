package acrdsdist

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hacss/src/config"
	"hacss/src/cryptolib"
	"hacss/src/hacss"
	"hacss/src/hacss/iacsmvba"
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
//
// The repo's proto already has a TEST_BLITZ client request and a BLITZ replica
// channel. The distributed ACRDS test reuses those endpoints and tags the
// payload with Protocol="acrds" so old Blitz tests still keep their behavior.
type ClientStartRequest struct {
	Protocol string `json:"protocol"`
	Instance int    `json:"instance"`
	N        int    `json:"n"`
	B        int    `json:"b"`
	Epoch    int    `json:"epoch"`
}

// MVBAInputMessage is the legacy payload used by the first standalone adapter.
// The current distributed path no longer broadcasts this message: Fig. 4
// Lines 11-13 now go through hacss/iacsmvba, which wraps archived Reti constmvba.
// Keeping the type makes older queued test messages harmless to decode while
// the protocol body follows the paper's MVBA black-box boundary.
type MVBAInputMessage struct {
	Instance  int    `json:"instance"`
	DealerSet []int  `json:"dealer_set"`
	Protocol  string `json:"protocol"`
}

type protocolState struct {
	mu sync.Mutex

	Instance int
	Epoch    int
	LocalID  int
	NNodes   int
	T        int

	RequestN int
	RequestB int
	SourceN  int
	SourceB  int

	StartTime time.Time
	M         [][]kyber.Scalar

	// Commitment phase local state:
	//   BlitzOutputs[d] = latest-Blitz local output for dealer d, adapted so
	//   TwoTShares[k] already equals Fig. 4 Line 09:
	//     [s_k]_{2t} = [s_{eN+k}]_t + [0_k]_{2t}.
	//   S[d] = true iff this node has completed dealer d, as Fig. 4 Lines 06-07.
	BlitzOutputs map[int]hacss.BlitzLocalOutput
	S            map[int]bool

	// Agreement phase local state:
	//   MVBAStarted records that Fig. 4 Line 11 has invoked archived Reti constmvba.
	//   CS is the ordered common set returned by Fig. 4 Line 13.
	MVBAStarted bool
	CS          []int

	Output *hacss.ACRDSLocalOutput
	Done   bool

	progressCh chan struct{}

	PhaseInitDoneAt         time.Time
	PhaseBlitzStartAt       time.Time
	PhaseFirstDealerDoneAt  time.Time
	PhaseQuorumDealerDoneAt time.Time
	PhaseAllDealerDoneAt    time.Time
	PhaseMVBAStartAt        time.Time
	PhaseMVBADoneAt         time.Time
	PhaseDeriveStartAt      time.Time
	PhaseDeriveDoneAt       time.Time
	PhaseSummaryPrinted     bool
	lastWaitLog             time.Time
}

var (
	globalMu sync.Mutex
	states   = make(map[int]*protocolState)

	hookMu      sync.Mutex
	outputHooks []func(instance int)

	initialized bool
	localID     int
	nNodes      int
	t           int
	verbose     bool
)

// InitFromConfig is called by the receiver once the replica id and config are known.
func InitFromConfig(rid string) {
	config.LoadConfig()

	id64, err := utils.StringToInt64(rid)
	if err != nil {
		log.Printf("[ACRDS] invalid replica id %q: %v", rid, err)
		return
	}

	localID = int(id64)
	nNodes = config.FetchNumReplicas()
	quorum.StartQuorum(nNodes)
	t = quorum.FSize()
	verbose = config.FetchVerbose()
	initialized = true
	iacsmvba.SetProgressHook(NotifyAgreementProgress)

	acrdsLog("init: local node=%d, n=%d, t=%d", localID, nNodes, t)
}

// HandleClientRequest intercepts TEST_BLITZ client requests carrying
// {"protocol":"acrds", ...}. It returns false for old Blitz test requests.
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
	if strings.ToLower(start.Protocol) != "acrds" {
		return false
	}
	if start.N < 0 || start.B < 0 {
		acrdsLog("reject client request: invalid output counts N=%d B=%d", start.N, start.B)
		return true
	}

	go func() {
		if err := Start(start); err != nil {
			acrdsLog("start failed for instance %d: %v", start.Instance, err)
		}
	}()
	return true
}

// TryHandleRaw intercepts ACRDS control messages sent over the BLITZ gRPC endpoint.
// It returns false when the message is a normal Blitz message and should be
// forwarded to hacss.HandleBlitzMsg.
func TryHandleRaw(raw []byte) bool {
	return false
}

// RegisterOutputHook lets protocols layered above ACRDS, such as TRIO Fig. 6
// Lines 01-02, consume the ACRDS output as an event instead of polling.
func RegisterOutputHook(hook func(instance int)) {
	if hook == nil {
		return
	}
	hookMu.Lock()
	outputHooks = append(outputHooks, hook)
	hookMu.Unlock()
}

func notifyOutputReady(instance int) {
	hookMu.Lock()
	hooks := append([]func(int){}, outputHooks...)
	hookMu.Unlock()
	for _, hook := range hooks {
		go hook(instance)
	}
}

// NotifyBlitzProgress wakes active ACRDS instances after a BLITZ message changes
// local sharing state. This replaces the old sleepTimer-based monitor loop.
func NotifyBlitzProgress() {
	notifyAllProgress()
}

// NotifyAgreementProgress wakes the ACRDS instance whose Reti constMVBA black box
// may have advanced Fig. 4 Lines 11-13.
func NotifyAgreementProgress(instance int) {
	if st := stateForInstance(instance); st != nil {
		signalProgress(st)
		return
	}
	notifyAllProgress()
}

func notifyAllProgress() {
	globalMu.Lock()
	snapshot := make([]*protocolState, 0, len(states))
	for _, st := range states {
		snapshot = append(snapshot, st)
	}
	globalMu.Unlock()

	for _, st := range snapshot {
		signalProgress(st)
	}
}

func signalProgress(st *protocolState) {
	if st == nil || st.progressCh == nil {
		return
	}
	select {
	case st.progressCh <- struct{}{}:
	default:
	}
}

// Start runs the complete local process for this node in the distributed test.
//
// This follows Fig. 4:
//
//	Lines 01-03: initialize padded source sizes, local S_i, CS and vdata state.
//	Lines 04-10: run this node's Blitz dealer instance and collect all dealers.
//	Lines 11-13: invoke archived Reti constmvba on S_i and read the decided CS.
//	Lines 14-21: apply the precomputed Vandermonde matrix and trim padding.
func Start(req ClientStartRequest) error {
	initStart := time.Now()
	if !initialized {
		return fmt.Errorf("acrdsdist.InitFromConfig has not been called")
	}
	if nNodes != 3*t+1 {
		return fmt.Errorf("invalid ACRDS parameters: require n=3t+1, got n=%d t=%d expected_n=%d", nNodes, t, 3*t+1)
	}

	globalMu.Lock()
	if old, ok := states[req.Instance]; ok {
		old.mu.Lock()
		done := old.Done
		old.mu.Unlock()
		if !done {
			globalMu.Unlock()
			acrdsLog("duplicate start ignored for active instance %d", req.Instance)
			return nil
		}
	}
	globalMu.Unlock()

	sourceN, sourceB := hacss.ACRDSSourceCounts(req.N, req.B, t)
	blitzRegularSlots := sourceN + sourceB
	blitzZero2TSlots := sourceB
	hacss.InitBlitz(int64(localID), nNodes, blitzRegularSlots, blitzZero2TSlots, verbose)
	hacss.ClearBlitzActiveInstanceFilter()
	hacss.SetEpoch(req.Epoch)

	M := hacss.GenerateVandermondeMatrix(hacss.CRS_blitz_bt.G, t+1, 2*t+1)
	now := time.Now()
	st := &protocolState{
		Instance:        req.Instance,
		Epoch:           req.Epoch,
		LocalID:         localID,
		NNodes:          nNodes,
		T:               t,
		RequestN:        req.N,
		RequestB:        req.B,
		SourceN:         sourceN,
		SourceB:         sourceB,
		StartTime:       initStart,
		M:               M,
		BlitzOutputs:    make(map[int]hacss.BlitzLocalOutput),
		S:               make(map[int]bool),
		progressCh:      make(chan struct{}, 1),
		PhaseInitDoneAt: now,
		lastWaitLog:     now,
	}

	globalMu.Lock()
	states[req.Instance] = st
	globalMu.Unlock()

	acrdsLog("========== ACRDS distributed instance %d starts ==========", req.Instance)
	acrdsPhaseLog(st, "Fig. 4 Lines 01-03", "END init/padding/vdata skeleton: requested N=%d B=%d; eN=%d eB=%d; |CS|=%d; Vandermonde=%dx%d; phase_latency=%s",
		req.N, req.B, sourceN, sourceB, 2*t+1, len(M), len(M[0]), st.PhaseInitDoneAt.Sub(st.StartTime))
	acrdsPhaseLog(st, "Fig. 4 Lines 01-03", "STATE init: S_i=%v CS=%v n=%d t=%d threshold(2t+1)=%d quorum(n-t)=%d Vandermonde_preview=%s",
		sortedBoolSet(st.S), st.CS, st.NNodes, st.T, 2*st.T+1, st.NNodes-st.T, scalarMatrixBrief(st.M, 2, 4))

	// Fig. 4 Lines 11-13 use MVBA as a black box, but in an asynchronous
	// distributed run other nodes may reach Line 11 before this node does. We
	// prepare the archived Reti MVBA epoch here so future Line-11 WRBC messages
	// are cached until this node's S_i reaches the Line-11 threshold.
	if err := iacsmvba.PrepareSetAgreement(st.Instance, st.Epoch); err != nil {
		return err
	}

	go monitor(st)
	signalProgress(st)

	// Fig. 4, Line 05:
	// Query this node's local B1itz_i.Share(in, share, s_i; N, bB) by invoking
	// the latest Blitz dealer entry point. Participation in other B1itz_j
	// instances happens asynchronously through receiver.BlitzSendByteMsg, which
	// forwards normal BLITZ messages to hacss.HandleBlitzMsg.
	//
	// Implementation note:
	// This node acts as dealer P_i and starts B1itz_i.Share using the latest Blitz
	// instance id equal to the dealer id. The latest Blitz directly includes
	// the Fig. 4 Line 09 high-threshold zero slots, so ACRDS sends no extra
	// zero-share compatibility messages.
	blitzDispatchStart := time.Now()
	st.mu.Lock()
	st.PhaseBlitzStartAt = blitzDispatchStart
	st.mu.Unlock()
	acrdsPhaseLog(st, "Fig. 4 Lines 04-05", "START local latest-Blitz.share dealer invocation: dealer=%d eN=%d eB=%d blitzRegular=%d blitzZero2T=%d",
		st.LocalID, st.SourceN, st.SourceB, blitzRegularSlots, blitzZero2TSlots)
	hacss.Start_Blitz(localID, nil)
	acrdsPhaseLog(st, "Fig. 4 Lines 04-05", "DISPATCHED local Blitz.share messages: dispatch_latency=%s", time.Since(blitzDispatchStart))
	signalProgress(st)
	return nil
}

func monitor(st *protocolState) {
	for {
		// Fig. 4, Lines 06-10 are driven by checking the latest Blitz output
		// map only when a protocol event wakes this monitor. Once B1itz_j
		// completes, collectCompletedBlitz adds j into S_i and adapts the
		// built-in zero-2t slots into [s_k]_{2t}. There is no artificial timer
		// in this path: BLITZ/MVBA message handlers call Notify*Progress.
		collectCompletedBlitz(st)
		maybeStartRetiConstMVBA(st)
		maybeDecideCS(st)
		maybeDeriveOutput(st)

		st.mu.Lock()
		done := st.Done
		st.mu.Unlock()
		if done {
			return
		}

		<-st.progressCh
	}
}

func collectCompletedBlitz(st *protocolState) {
	for dealer := 0; dealer < st.NNodes; dealer++ {
		st.mu.Lock()
		_, haveOutput := st.BlitzOutputs[dealer]
		st.mu.Unlock()

		if haveOutput {
			continue
		}

		// Fig. 4, Line 06:
		// "Upon completing the sharing stage of B1itz_j" is observed here by
		// asking the latest Blitz module whether dealer j has a completed local
		// output for this node. The adapter below also performs Line 09.
		outs, ok := hacss.CollectBlitzOutputsForCS([]int{dealer})
		if !ok || len(outs) != 1 {
			continue
		}

		base := outs[0]
		if len(base.TShares) < st.SourceN+st.SourceB {
			acrdsLog("dealer %d Blitz output malformed: got %d t-shares, want at least %d",
				dealer, len(base.TShares), st.SourceN+st.SourceB)
			continue
		}
		if len(base.Zero2TShares) < st.SourceB || len(base.TwoTShares) < st.SourceB {
			acrdsLog("dealer %d Blitz high-threshold output malformed: zero2t=%d two2t=%d want %d",
				dealer, len(base.Zero2TShares), len(base.TwoTShares), st.SourceB)
			continue
		}

		// Fig. 4, Lines 08-10:
		// The latest Blitz already sampled the B high-threshold zero slots.
		// hacss.CollectBlitzOutputsForCS returns:
		//   base.Zero2TShares[k] = [0_k]_{2t}
		//   base.TwoTShares[k]   = [s_{eN+k}]_t + [0_k]_{2t}
		// so ACRDS no longer sends a separate zero-share compatibility message.
		corrected := hacss.BlitzLocalOutput{
			DealerID:     dealer,
			Completed:    true,
			TShares:      cloneScalarSlice(hacss.CRS_blitz_bt.G, base.TShares[:st.SourceN+st.SourceB]),
			Zero2TShares: cloneScalarSlice(hacss.CRS_blitz_bt.G, base.Zero2TShares[:st.SourceB]),
			TwoTShares:   cloneScalarSlice(hacss.CRS_blitz_bt.G, base.TwoTShares[:st.SourceB]),
			Raw:          base.Raw,
		}

		st.mu.Lock()
		var sSize int
		var siSnapshot []int
		var firstDealer, quorumDealers, allDealers bool
		var mvbaAlreadyStarted bool
		var firstAt, quorumAt, allAt time.Time
		if _, exists := st.BlitzOutputs[dealer]; !exists {
			st.BlitzOutputs[dealer] = corrected
			// Fig. 4, Line 07:
			// S_i <- S_i union {j}. Here "dealer" is j, the index of B1itz_j.
			st.S[dealer] = true
			sSize = len(st.S)
			siSnapshot = sortedBoolSet(st.S)
			mvbaAlreadyStarted = st.MVBAStarted
			now := time.Now()
			if st.PhaseFirstDealerDoneAt.IsZero() {
				st.PhaseFirstDealerDoneAt = now
				firstDealer = true
				firstAt = now
			}
			if sSize >= 2*st.T+1 && st.PhaseQuorumDealerDoneAt.IsZero() {
				st.PhaseQuorumDealerDoneAt = now
				quorumDealers = true
				quorumAt = now
			}
			if sSize == st.NNodes && st.PhaseAllDealerDoneAt.IsZero() {
				st.PhaseAllDealerDoneAt = now
				allDealers = true
				allAt = now
			}
		}
		st.mu.Unlock()
		if sSize > 0 {
			acrdsPhaseLog(st, "Fig. 4 Lines 06-10", "dealer %d completed locally after latest Blitz output; |S_i|=%d/%d",
				dealer, sSize, st.NNodes)
			acrdsPhaseLog(st, "Fig. 4 Lines 06-10", "STATE S_i update after B1itz_%d complete: S_i=%v |S_i|=%d threshold(2t+1)=%d quorum(n-t)=%d source_t_double_slots=%s blitz_zero_2t=%s line09_two_2t=%s",
				dealer, siSnapshot, sSize, 2*st.T+1, st.NNodes-st.T,
				scalarSliceBrief(base.TShares[st.SourceN:st.SourceN+st.SourceB], 4),
				scalarSliceBrief(base.Zero2TShares[:st.SourceB], 4),
				scalarSliceBrief(base.TwoTShares[:st.SourceB], 4))
			if mvbaAlreadyStarted && iacsmvba.UpdateSetPredicate(st.Instance, siSnapshot) {
				// Fig. 4 Lines 06-07 continue to grow S_i after Line 11 starts
				// MVBA. Reti constmvba treats WRBC admission as an external
				// predicate, so we keep that predicate monotone with S_i without
				// changing the already-broadcast MVBA input value.
				acrdsPhaseLog(st, "Fig. 4 Lines 06-13", "STATE widened Reti WRBC predicate after B1itz_%d complete: S_i=%v |S_i|=%d",
					dealer, siSnapshot, sSize)
			}
		}
		if firstDealer {
			acrdsPhaseLog(st, "Fig. 4 Lines 06-10", "MILESTONE first dealer completed; since_blitz_start=%s",
				durationSince(firstAt, st.PhaseBlitzStartAt))
		}
		if quorumDealers {
			acrdsPhaseLog(st, "Fig. 4 Lines 06-10", "MILESTONE |S_i| reached 2t+1=%d; commitment_quorum_latency=%s",
				2*st.T+1, durationSince(quorumAt, st.PhaseBlitzStartAt))
		}
		if allDealers {
			acrdsPhaseLog(st, "Fig. 4 Lines 06-10", "MILESTONE all dealers completed; all_dealers_latency=%s",
				durationSince(allAt, st.PhaseBlitzStartAt))
		}
	}
}

func maybeStartRetiConstMVBA(st *protocolState) {
	st.mu.Lock()
	if st.MVBAStarted || len(st.S) < 2*st.T+1 {
		st.mu.Unlock()
		return
	}

	si := sortedBoolSet(st.S)
	st.MVBAStarted = true
	st.PhaseMVBAStartAt = time.Now()
	mvbaStart := st.PhaseMVBAStartAt
	commitmentLatency := durationSince(mvbaStart, st.PhaseBlitzStartAt)
	st.mu.Unlock()

	acrdsPhaseLog(st, "Fig. 4 Lines 11-12", "START invoke archived Reti constmvba with |S_i|=%d S_i=%v; commitment_latency=%s",
		len(si), si, commitmentLatency)
	acrdsPhaseLog(st, "Fig. 4 Lines 11-12", "STATE MVBA input: S_i=%v |S_i|=%d threshold(2t+1)=%d quorum(n-t)=%d n=%d t=%d",
		si, len(si), 2*st.T+1, st.NNodes-st.T, st.NNodes, st.T)
	dispatchStart := time.Now()
	if err := iacsmvba.StartSetAgreement(st.Instance, st.Epoch, si); err != nil {
		acrdsPhaseLog(st, "Fig. 4 Lines 11-12", "archived Reti constmvba start failed for instance %d: %v", st.Instance, err)
		return
	}
	acrdsPhaseLog(st, "Fig. 4 Lines 11-12", "DISPATCHED archived Reti constmvba input; dispatch_latency=%s", time.Since(dispatchStart))
}

func maybeDecideCS(st *protocolState) {
	st.mu.Lock()
	if len(st.CS) > 0 || !st.MVBAStarted {
		st.mu.Unlock()
		return
	}
	st.mu.Unlock()

	result, ok, err := iacsmvba.QuerySetAgreementDetail(st.Instance)
	if err != nil {
		acrdsLog("archived Reti constmvba output is not usable yet: %v", err)
		return
	}
	if !ok {
		return
	}
	cs := result.CS

	st.mu.Lock()
	if len(st.CS) == 0 {
		st.CS = cs
		st.PhaseMVBADoneAt = time.Now()
	}
	hacss.SetBlitzActiveInstances(st.CS)
	mvbaDoneAt := st.PhaseMVBADoneAt
	mvbaStartAt := st.PhaseMVBAStartAt
	st.mu.Unlock()

	acrdsPhaseLog(st, "Fig. 4 Line 13", "END archived Reti constmvba decided CS=%v; mvba_latency=%s",
		cs, durationSince(mvbaDoneAt, mvbaStartAt))
	acrdsPhaseLog(st, "Fig. 4 Line 13", "STATE MVBA output: epoch=%d raw_vector=%v raw_index_set=%v |raw|=%d quorum(n-t)=%d raw_meets_quorum=%v selected_CS=%v |CS|=%d required_CS(2t+1)=%d",
		result.MVBAEpoch, result.RawVector, result.RawSet, len(result.RawSet), result.Quorum,
		len(result.RawSet) >= result.Quorum, result.CS, len(result.CS), result.Required)
}

func maybeDeriveOutput(st *protocolState) {
	st.mu.Lock()
	if st.Done || len(st.CS) == 0 {
		st.mu.Unlock()
		return
	}

	cs := append([]int(nil), st.CS...)
	outputs := make(map[int]hacss.BlitzLocalOutput, len(cs))
	var missing []int
	for _, dealer := range cs {
		out, ok := st.BlitzOutputs[dealer]
		if !ok || !out.Completed {
			missing = append(missing, dealer)
			continue
		}
		outputs[dealer] = out
	}
	shouldLogWait := time.Since(st.lastWaitLog) > time.Second
	if shouldLogWait {
		st.lastWaitLog = time.Now()
	}
	st.mu.Unlock()

	if len(missing) > 0 {
		if shouldLogWait {
			acrdsPhaseLog(st, "after Fig. 4 Line 13", "wait for selected Blitz outputs from dealers %v", missing)
		}
		return
	}

	deriveStart := time.Now()
	st.mu.Lock()
	if st.PhaseDeriveStartAt.IsZero() {
		st.PhaseDeriveStartAt = deriveStart
	}
	st.mu.Unlock()
	acrdsPhaseLog(st, "Fig. 4 Lines 14-21", "START Vandermonde derivation over CS=%v; requested ordinary=%d double=%d",
		cs, st.RequestN, st.RequestB)
	acrdsPhaseLog(st, "Fig. 4 Lines 14-21", "STATE Vandermonde input: matrix=%dx%d preview=%s selected_dealers=%v",
		len(st.M), matrixColCount(st.M), scalarMatrixBrief(st.M, 3, 4), cs)
	for _, dealer := range cs {
		out := outputs[dealer]
		acrdsPhaseLog(st, "Fig. 4 Lines 14-21", "STATE dealer %d contribution: t_shares=%s zero_2t_from_blitz=%s two_t_shares(line09)=%s",
			dealer, scalarSliceBrief(out.TShares, 6), scalarSliceBrief(out.Zero2TShares, 4), scalarSliceBrief(out.TwoTShares, 4))
	}

	out, err := hacss.DeriveFromCS(
		hacss.CRS_blitz_bt.G,
		cs,
		outputs,
		st.T,
		st.RequestN,
		st.RequestB,
		st.SourceN,
		st.SourceB,
		st.M,
	)
	if err != nil {
		acrdsPhaseLog(st, "Fig. 4 Lines 14-21", "derivation failed: %v", err)
		return
	}

	st.mu.Lock()
	if !st.Done {
		st.Output = &out
		st.Done = true
	}
	st.PhaseDeriveDoneAt = time.Now()
	latency := time.Since(st.StartTime)
	deriveLatency := st.PhaseDeriveDoneAt.Sub(deriveStart)
	st.mu.Unlock()

	acrdsPhaseLog(st, "Fig. 4 Lines 14-21", "END derived output for node %d: ordinary=%d double-t=%d double-2t=%d phase_latency=%s total_latency=%s",
		st.LocalID, len(out.TShares), len(out.DoubleTShares), len(out.Double2TShares), deriveLatency, latency)
	acrdsPhaseLog(st, "Fig. 4 Lines 14-21", "STATE Vandermonde output: T=%s DoubleT=%s Double2T=%s",
		scalarSliceBrief(out.TShares, 8), scalarSliceBrief(out.DoubleTShares, 8), scalarSliceBrief(out.Double2TShares, 8))
	summaryLines := acrdsPhaseSummaryLines(st)
	acrdsLogPhaseSummary(st, summaryLines)
	logging.PrintLog(true, logging.EvaluationLog,
		fmt.Sprintf("ACRDS instance %d node %d complete in %s", st.Instance, st.LocalID, latency))
	logging.PrintLog(true, logging.EvaluationLog,
		fmt.Sprintf("ACRDS instance %d node %d phase summary:", st.Instance, st.LocalID))
	for _, line := range summaryLines {
		logging.PrintLog(true, logging.EvaluationLog, "  "+line)
	}
	acrdsLog("========== ACRDS distributed instance %d complete ==========", st.Instance)
	notifyOutputReady(st.Instance)
}

func decideCommonSet(inputs map[int][]int, n int, t int) ([]int, error) {
	seenBy := make(map[int]int)
	for _, si := range inputs {
		for _, dealer := range normalizeDealerSet(si, n) {
			seenBy[dealer]++
		}
	}

	threshold := n - t
	var candidates []int
	for dealer, count := range seenBy {
		if count >= threshold {
			candidates = append(candidates, dealer)
		}
	}
	sort.Ints(candidates)

	csSize := 2*t + 1
	if len(candidates) < csSize {
		union := make(map[int]bool)
		for _, si := range inputs {
			for _, dealer := range normalizeDealerSet(si, n) {
				union[dealer] = true
			}
		}
		candidates = sortedBoolSet(union)
		if len(candidates) < csSize {
			return nil, fmt.Errorf("only %d dealers appear in MVBA inputs, need %d", len(candidates), csSize)
		}
	}

	return append([]int(nil), candidates[:csSize]...), nil
}

func stateForInstance(instance int) *protocolState {
	globalMu.Lock()
	defer globalMu.Unlock()
	return states[instance]
}

func cloneScalarSlice(G kyber.Group, values []kyber.Scalar) []kyber.Scalar {
	out := make([]kyber.Scalar, len(values))
	for i, value := range values {
		out[i] = cloneScalar(G, value)
	}
	return out
}

func cloneScalar(G kyber.Group, value kyber.Scalar) kyber.Scalar {
	if value == nil {
		return nil
	}
	return G.Scalar().Set(value)
}

func sortedBoolSet(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}

func normalizeDealerSet(input []int, n int) []int {
	seen := make(map[int]bool)
	for _, value := range input {
		if value >= 0 && value < n {
			seen[value] = true
		}
	}
	return sortedBoolSet(seen)
}

func acrdsLog(format string, args ...interface{}) {
	msg := fmt.Sprintf("[ACRDS] "+format, args...)
	log.Print(msg)
	logging.PrintLog(true, logging.NormalLog, msg)
}

func acrdsPhaseLog(st *protocolState, phase string, format string, args ...interface{}) {
	elapsed := "n/a"
	if st != nil && !st.StartTime.IsZero() {
		elapsed = time.Since(st.StartTime).String()
	}
	msg := fmt.Sprintf(format, args...)
	acrdsLog("[phase=%s elapsed=%s] %s", phase, elapsed, msg)
}

func acrdsLogPhaseSummary(st *protocolState, lines []string) {
	acrdsLog("PHASE SUMMARY BEGIN instance=%d node=%d", st.Instance, st.LocalID)
	for _, line := range lines {
		acrdsLog("PHASE SUMMARY %s", line)
	}
	acrdsLog("PHASE SUMMARY END instance=%d node=%d", st.Instance, st.LocalID)
}

func acrdsPhaseSummaryLines(st *protocolState) []string {
	st.mu.Lock()
	defer st.mu.Unlock()

	return []string{
		fmt.Sprintf("Fig.4 Lines01-03 init_pad_vandermonde: %s", durationBetween(st.StartTime, st.PhaseInitDoneAt)),
		fmt.Sprintf("Fig.4 Lines04-05 latest_Blitz_share_dispatch: %s", durationBetween(st.PhaseBlitzStartAt, st.PhaseFirstDealerDoneAt)),
		fmt.Sprintf("Fig.4 Lines06-10 commitment_quorum_and_line09: %s", durationBetween(st.PhaseBlitzStartAt, st.PhaseQuorumDealerDoneAt)),
		fmt.Sprintf("Fig.4 Lines06-10 all_dealers_and_line09: %s", durationBetween(st.PhaseBlitzStartAt, st.PhaseAllDealerDoneAt)),
		fmt.Sprintf("Fig.4 Lines11-13 Reti_ConstMVBA: %s", durationBetween(st.PhaseMVBAStartAt, st.PhaseMVBADoneAt)),
		fmt.Sprintf("Fig.4 Lines14-21 derive_output: %s", durationBetween(st.PhaseDeriveStartAt, st.PhaseDeriveDoneAt)),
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

func scalarMatrixBrief(matrix [][]kyber.Scalar, maxRows int, maxCols int) string {
	if len(matrix) == 0 {
		return "[]"
	}
	if maxRows <= 0 || maxRows > len(matrix) {
		maxRows = len(matrix)
	}
	rows := make([]string, 0, maxRows+1)
	for r := 0; r < maxRows; r++ {
		rows = append(rows, fmt.Sprintf("r%d=%s", r, scalarSliceBrief(matrix[r], maxCols)))
	}
	if len(matrix) > maxRows {
		rows = append(rows, fmt.Sprintf("... rows=%d", len(matrix)))
	}
	return "{" + strings.Join(rows, "; ") + "}"
}

func matrixColCount(matrix [][]kyber.Scalar) int {
	if len(matrix) == 0 {
		return 0
	}
	return len(matrix[0])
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

func durationSince(end time.Time, start time.Time) string {
	return durationBetween(start, end)
}

func durationBetween(start time.Time, end time.Time) string {
	if start.IsZero() || end.IsZero() {
		return "n/a"
	}
	return end.Sub(start).String()
}

// QueryOutput is useful for focused tests and for future integration points.
func QueryOutput(instance int) (hacss.ACRDSLocalOutput, bool) {
	st := stateForInstance(instance)
	if st == nil {
		return hacss.ACRDSLocalOutput{}, false
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.Output == nil {
		return hacss.ACRDSLocalOutput{}, false
	}
	return *st.Output, true
}

// QueryCS returns the decided common set once archived Reti constmvba has completed.
func QueryCS(instance int) ([]int, bool) {
	st := stateForInstance(instance)
	if st == nil {
		return nil, false
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.CS) == 0 {
		return nil, false
	}
	return append([]int(nil), st.CS...), true
}
