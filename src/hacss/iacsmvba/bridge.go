package iacsmvba

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"hacss/src/config"
	logging "hacss/src/logging"
	"hacss/src/quorum"
	"hacss/src/utils"
	reticoin "reti/src/aba/coin"
	retiaba "reti/src/aba/pisa"
	retiwrbc "reti/src/broadcast/wrbc"
	retisender "reti/src/communication/sender"
	reticonfig "reti/src/config"
	retiprf "reti/src/cryptolib/threshprf"
	retilogging "reti/src/logging"
	retimvba "reti/src/mvba/constmvba"
)

const (
	mvbaEpochBase      = 50000
	mvbaWRBCIDBase     = 900000
	keygenLockFileName = "thresprf_key.lock"
)

type runState struct {
	Instance  int
	Epoch     int
	MVBAEpoch int
	AllIDs    []int
	StartTime time.Time
	Started   bool
	Done      bool
	Output    []int
}

type SetAgreementResult struct {
	MVBAEpoch int
	RawVector []int
	RawSet    []int
	CS        []int
	Required  int
	Quorum    int
	Latency   time.Duration
}

var (
	mu         sync.Mutex
	progressMu sync.Mutex

	initialized bool
	localID     int
	nNodes      int
	t           int
	verbose     bool
	sleepTimer  int

	runs = make(map[int]*runState)

	progressHook func(instance int)
)

// SetProgressHook lets ACRDS advance Fig. 4 Lines 11-13 when the archived Reti
// MVBA stack makes progress. The bridge stays generic: it only reports the
// ACRDS instance id whose black-box MVBA may have changed state.
func SetProgressHook(hook func(instance int)) {
	progressMu.Lock()
	progressHook = hook
	progressMu.Unlock()
}

// InitFromConfig prepares the archived Reti constmvba stack inside the current
// Rondo-MPC server process.
//
// The paper treats MVBA as a black box. This bridge keeps that boundary:
// ACRDS passes only its Fig. 4 Line 11 local set S_i, and receives the
// Fig. 4 Line 13 common set CS. Internally, the black box is
// third_party/reti/src/mvba/constmvba, including WRBC, PISA ABA and threshold coin.
func InitFromConfig(rid string) error {
	mu.Lock()
	defer mu.Unlock()

	if initialized {
		return nil
	}

	config.LoadConfig()
	id64, err := utils.StringToInt64(rid)
	if err != nil {
		return fmt.Errorf("invalid replica id %q: %v", rid, err)
	}
	localID = int(id64)
	nNodes = config.FetchNumReplicas()
	quorum.StartQuorum(nNodes)
	t = quorum.FSize()
	verbose = config.FetchVerbose()
	sleepTimer = config.FetchSleepTimer()

	if err := ensureRetiRuntimeFiles(nNodes, quorum.SQuorumSize()); err != nil {
		return err
	}

	// Reti has its own config/sender/logging globals. The runtime file shim
	// above points those globals at the same replica addresses as this project.
	retilogging.SetID(rid)
	retilogging.SetLogOpt(config.FetchLogOpt())
	reticonfig.LoadConfig()
	retisender.StartSender(rid)

	members := make([]int, 0, nNodes)
	for _, nid := range config.FetchNodes() {
		value, err := utils.StringToInt(nid)
		if err != nil {
			return fmt.Errorf("invalid member id %q: %v", nid, err)
		}
		members = append(members, value)
	}

	retimvba.InitMVBA(id64, nNodes, verbose, members, sleepTimer)
	retimvba.SetDecisionCallback(func(mvbaEpoch int) {
		notifyProgressByMVBAEpoch(mvbaEpoch)
	})

	initialized = true
	bridgeLog("init: local node=%d, n=%d, t=%d, archived Reti constmvba ready", localID, nNodes, t)
	return nil
}

// PrepareSetAgreement arms the archived Reti WRBC epoch before ACRDS reaches
// Fig. 4 Lines 11-12.
//
// Paper view:
//   - MVBA is still invoked only later with this node's S_i.
//
// Distributed implementation view:
//   - Other nodes may reach Line 11 earlier and send WRBC messages for the MVBA
//     epoch while this node is still in Fig. 4 Lines 06-10.
//   - Archived Reti WRBC drops messages for an unknown future epoch instead of
//     caching them. Preparing the epoch lets those early messages be cached
//     behind the external predicate until S_i grows enough to start MVBA.
func PrepareSetAgreement(instance int, epoch int) error {
	mu.Lock()
	defer mu.Unlock()

	if !initialized {
		return fmt.Errorf("iacsmvba.InitFromConfig has not been called")
	}
	if existing, ok := runs[instance]; ok {
		if existing.Started || existing.MVBAEpoch == mvbaEpochFor(instance, epoch) {
			return nil
		}
	}

	mvbaEpoch := mvbaEpochFor(instance, epoch)
	allIDs := wrbcIDsForInstance(instance, nNodes)
	retimvba.InitParametersForEpoch(mvbaEpoch, allIDs)
	retiwrbc.SetEpoch(mvbaEpoch)
	runs[instance] = &runState{
		Instance:  instance,
		Epoch:     epoch,
		MVBAEpoch: mvbaEpoch,
		AllIDs:    append([]int(nil), allIDs...),
	}

	bridgeLog("Fig. 4 Lines 01-10: prepared archived Reti constmvba epoch for early WRBC caching, ACRDS instance=%d, mvba epoch=%d, WRBC instances=%v",
		instance, mvbaEpoch, allIDs)
	notifyProgress(instance)
	return nil
}

// StartSetAgreement replaces the previous local MVBA adapter in ACRDS Fig. 4
// Lines 11-12.
//
// Paper view:
//   - input:  S_i, the set of dealer ids whose Blitz instances completed
//   - output: later, QuerySetAgreement returns CS from Fig. 4 Line 13
//
// Reti constmvba view:
//   - input:  []int bit-vector over dealer ids
//   - output: []int bit-vector over dealer ids
//
// The conversion is intentionally kept here so ACRDS and TRIO remain written
// in the notation of the Rando-MPC paper.
func StartSetAgreement(instance int, epoch int, dealerSet []int) error {
	mu.Lock()
	defer mu.Unlock()

	if !initialized {
		return fmt.Errorf("iacsmvba.InitFromConfig has not been called")
	}
	if existing, ok := runs[instance]; ok {
		if existing.Started && !existing.Done {
			return nil
		}
	}

	bits := setToBitVector(dealerSet, nNodes)
	if countOnes(bits) < 2*t+1 {
		return fmt.Errorf("MVBA input |S_i|=%d < 2t+1=%d", countOnes(bits), 2*t+1)
	}

	mvbaEpoch := mvbaEpochFor(instance, epoch)
	allIDs := wrbcIDsForInstance(instance, nNodes)

	retimvba.InitParametersForEpoch(mvbaEpoch, allIDs)
	retimvba.UpdateList(bits)

	localWRBCID := allIDs[localID]
	run, ok := runs[instance]
	if !ok || run.Done {
		run = &runState{
			Instance:  instance,
			Epoch:     epoch,
			MVBAEpoch: mvbaEpoch,
			AllIDs:    append([]int(nil), allIDs...),
		}
		runs[instance] = run
	}
	run.Epoch = epoch
	run.MVBAEpoch = mvbaEpoch
	run.AllIDs = append([]int(nil), allIDs...)
	run.StartTime = time.Now()
	run.Started = true

	bridgeLog("Fig. 4 Lines 11-12: start archived Reti constmvba, ACRDS instance=%d, mvba epoch=%d, local WRBC instance=%d, all WRBC instances=%v, local S_i=%v, bits=%v",
		instance, mvbaEpoch, localWRBCID, allIDs, normalizeSet(dealerSet, nNodes), bits)
	retimvba.StartMVBA(localWRBCID, mvbaEpoch, bits)
	retiwrbc.HandleCachedMsg(mvbaEpoch)
	retimvba.ProcessWRBCStatus(mvbaEpoch)
	notifyProgress(instance)
	return nil
}

// UpdateSetPredicate widens Reti WRBC's external predicate after ACRDS has
// already invoked MVBA.
//
// Paper view:
//   - Fig. 4 Line 11 fixes this node's MVBA input S_i at the time MVBA starts.
//   - Fig. 4 Lines 06-07 can still complete more B1itz_j instances locally.
//
// Reti constmvba view:
//   - WRBC uses UpdateList as an external predicate for which WRBC instances
//     are allowed to leave the cache.
//
// Therefore this function does not restart MVBA and does not change the value
// broadcast by StartMVBA. It only makes the WRBC predicate monotone with the
// local ACRDS S_i so cached WRBC messages for later-completed dealers can be
// processed.
func UpdateSetPredicate(instance int, dealerSet []int) bool {
	mu.Lock()
	run, ok := runs[instance]
	if !ok || run.Done {
		mu.Unlock()
		return false
	}
	bits := setToBitVector(dealerSet, nNodes)
	mvbaEpoch := run.MVBAEpoch
	mu.Unlock()

	retimvba.UpdateList(bits)
	retiwrbc.HandleCachedMsg(mvbaEpoch)
	retimvba.ProcessWRBCStatus(mvbaEpoch)
	bridgeLog("Fig. 4 Lines 06-13: widened archived Reti WRBC predicate, ACRDS instance=%d, mvba epoch=%d, current S_i=%v, bits=%v",
		instance, mvbaEpoch, normalizeSet(dealerSet, nNodes), bits)
	notifyProgress(instance)
	return true
}

// QuerySetAgreement reads Reti constmvba output and converts its 0/1
// vector back into the dealer set CS used by ACRDS Fig. 4 Line 13.
func QuerySetAgreement(instance int) ([]int, bool, error) {
	result, ok, err := QuerySetAgreementDetail(instance)
	if !ok || err != nil {
		return nil, ok, err
	}
	return append([]int(nil), result.CS...), true, nil
}

// QuerySetAgreementDetail returns both the raw Reti constmvba vector and the
// selected CS used by ACRDS. ACRDS uses this for state logging around Fig. 4
// Line 13 without exposing MVBA internals elsewhere.
func QuerySetAgreementDetail(instance int) (SetAgreementResult, bool, error) {
	mu.Lock()
	run, ok := runs[instance]
	mu.Unlock()
	if !ok {
		return SetAgreementResult{}, false, nil
	}

	if !retimvba.QueryStatus(run.MVBAEpoch) {
		return SetAgreementResult{}, false, nil
	}

	value := retimvba.QueryValue(run.MVBAEpoch)
	if err := validateBitVector(value); err != nil {
		return SetAgreementResult{}, false, fmt.Errorf("decode archived Reti constmvba output: %v", err)
	}
	rawVector := append([]int(nil), value...)
	rawSet := bitVectorToSet(value, nNodes)
	if len(rawSet) < 2*t+1 {
		return SetAgreementResult{}, false, fmt.Errorf("archived Reti constmvba output has only %d dealers, need %d: %v", len(rawSet), 2*t+1, value)
	}
	cs := append([]int(nil), rawSet...)
	if len(cs) > 2*t+1 {
		cs = append([]int(nil), cs[:2*t+1]...)
	}
	latency := time.Since(run.StartTime)

	mu.Lock()
	if !run.Done {
		run.Done = true
		run.Output = append([]int(nil), cs...)
		bridgeLog("Fig. 4 Line 13: archived Reti constmvba raw_vector=%v raw_index_set=%v |raw|=%d quorum(n-t)=%d selected_CS=%v |CS|=%d for ACRDS instance=%d latency=%s",
			rawVector, rawSet, len(rawSet), nNodes-t, cs, len(cs), instance, latency)
	}
	mu.Unlock()

	return SetAgreementResult{
		MVBAEpoch: run.MVBAEpoch,
		RawVector: rawVector,
		RawSet:    rawSet,
		CS:        append([]int(nil), cs...),
		Required:  2*t + 1,
		Quorum:    nNodes - t,
		Latency:   latency,
	}, true, nil
}

func HandleWRBC(raw []byte) bool {
	if !isInitialized() {
		return false
	}
	go func() {
		retiwrbc.HandleRBCMsg(raw)
		processAllActiveRuns()
	}()
	return true
}

func HandleABA(raw []byte) bool {
	if !isInitialized() {
		return false
	}
	go func() {
		retiaba.HandleABAMsg(raw)
		processAllActiveRuns()
	}()
	return true
}

func HandleCoin(raw []byte) bool {
	if !isInitialized() {
		return false
	}
	go func() {
		reticoin.HandleCoinMsg(raw)
		processAllActiveRuns()
	}()
	return true
}

func HandleMVBADistribute(raw []byte) bool {
	if !isInitialized() {
		return false
	}
	go func() {
		retimvba.HandleDistributeMsg(raw)
		processAllActiveRuns()
	}()
	return true
}

func HandleRA(raw []byte) bool {
	return false
}

func HandleAPID(raw []byte) bool {
	return false
}

func isInitialized() bool {
	mu.Lock()
	defer mu.Unlock()
	return initialized
}

func notifyProgress(instance int) {
	progressMu.Lock()
	hook := progressHook
	progressMu.Unlock()
	if hook != nil {
		go hook(instance)
	}
}

func notifyProgressByMVBAEpoch(mvbaEpoch int) {
	mu.Lock()
	var instances []int
	for _, run := range runs {
		if run.MVBAEpoch == mvbaEpoch {
			instances = append(instances, run.Instance)
		}
	}
	mu.Unlock()

	for _, instance := range instances {
		notifyProgress(instance)
	}
}

func processAllActiveRuns() {
	mu.Lock()
	snapshot := make([]runState, 0, len(runs))
	for _, run := range runs {
		if !run.Done {
			snapshot = append(snapshot, *run)
		}
	}
	mu.Unlock()

	for _, run := range snapshot {
		retimvba.ProcessWRBCStatus(run.MVBAEpoch)
		notifyProgress(run.Instance)
	}
}

func ensureRetiRuntimeFiles(numNodes int, threshold int) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable for Reti runtime files: %v", err)
	}
	exeDir := filepath.Dir(exe)
	etcDir := filepath.Join(exeDir, "etc")
	if err := os.MkdirAll(etcDir, 0755); err != nil {
		return fmt.Errorf("create Reti runtime etc directory: %v", err)
	}
	if err := writeRetiConfig(filepath.Join(etcDir, "conf.json")); err != nil {
		return err
	}
	if err := ensureThresholdPRFKeys(etcDir, numNodes, threshold); err != nil {
		return err
	}
	return nil
}

func writeRetiConfig(path string) error {
	type replica struct {
		ID   string `json:"id"`
		Host string `json:"host"`
		Port string `json:"port"`
	}
	type system struct {
		MaxBatchSize   int       `json:"maxBatchSize"`
		SleepTimer     int       `json:"sleepTimer"`
		ClientTimer    int       `json:"clientTimer"`
		BroadcastTimer int       `json:"broadcastTimer"`
		Verbose        bool      `json:"verbose"`
		EvalMode       int       `json:"evalMode"`
		EvalInterval   int       `json:"evalInterval"`
		CryptoOpt      int       `json:"cryptoOpt"`
		LogOpt         int       `json:"logOpt"`
		Local          bool      `json:"local"`
		MaliciousNode  bool      `json:"maliciousNode"`
		MaliciousMode  int       `json:"maliciousMode"`
		MaliciousNID   string    `json:"maliciousNID"`
		SplitPorts     bool      `json:"splitPorts"`
		Consensus      int       `json:"consensus"`
		RBCType        int       `json:"RBCType"`
		Replicas       []replica `json:"replicas"`
	}

	replicas := make([]replica, 0, len(config.FetchNodes()))
	for _, nid := range config.FetchNodes() {
		host, port, err := splitHostPort(config.FetchAddress(nid))
		if err != nil {
			return err
		}
		replicas = append(replicas, replica{ID: nid, Host: host, Port: port})
	}

	payload, err := json.MarshalIndent(system{
		MaxBatchSize:   config.MaxBatchSize(),
		SleepTimer:     config.FetchSleepTimer(),
		ClientTimer:    config.FetchClientTimer(),
		BroadcastTimer: config.FetchBroadcastTimer(),
		Verbose:        config.FetchVerbose(),
		EvalMode:       config.EvalMode(),
		EvalInterval:   config.EvalInterval(),
		CryptoOpt:      0,
		LogOpt:         config.FetchLogOpt(),
		Local:          config.Local(),
		MaliciousNode:  false,
		MaliciousMode:  0,
		MaliciousNID:   "",
		SplitPorts:     false,
		Consensus:      17,
		RBCType:        1,
		Replicas:       replicas,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal Reti runtime config: %v", err)
	}
	if err := os.WriteFile(path, payload, 0644); err != nil {
		return fmt.Errorf("write Reti runtime config %s: %v", path, err)
	}
	return nil
}

func splitHostPort(address string) (string, string, error) {
	host, port, err := net.SplitHostPort(address)
	if err == nil {
		return host, port, nil
	}
	parts := strings.Split(address, ":")
	if len(parts) == 2 {
		return parts[0], parts[1], nil
	}
	return "", "", fmt.Errorf("invalid replica address %q", address)
}

func ensureThresholdPRFKeys(etcDir string, numNodes int, threshold int) error {
	if thresholdKeysExist(etcDir, numNodes) {
		return nil
	}

	lockPath := filepath.Join(etcDir, keygenLockFileName)
	for {
		lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			lock.Close()
			defer os.Remove(lockPath)
			if thresholdKeysExist(etcDir, numNodes) {
				return nil
			}
			bridgeLog("generating Reti threshold-coin keys under %s for n=%d, k=%d", etcDir, numNodes, threshold)
			retiprf.SetHomeDir()
			retiprf.Init_key_dealer(int64(numNodes), int64(threshold))
			return nil
		}
		if !os.IsExist(err) {
			return fmt.Errorf("create threshold keygen lock: %v", err)
		}
		runtime.Gosched()
		if thresholdKeysExist(etcDir, numNodes) {
			return nil
		}
	}
}

func thresholdKeysExist(etcDir string, numNodes int) bool {
	for id := 0; id < numNodes; id++ {
		base := filepath.Join(etcDir, "thresprf_key", fmt.Sprintf("%d", id))
		if _, err := os.Stat(filepath.Join(base, "sec.key")); err != nil {
			return false
		}
		if _, err := os.Stat(filepath.Join(base, "ver.key")); err != nil {
			return false
		}
	}
	return true
}

func setToBitVector(values []int, size int) []int {
	out := make([]int, size)
	for _, value := range values {
		if value >= 0 && value < size {
			out[value] = 1
		}
	}
	return out
}

func bitVectorToSet(values []int, size int) []int {
	limit := size
	if len(values) < limit {
		limit = len(values)
	}
	out := make([]int, 0, limit)
	for i := 0; i < limit; i++ {
		if values[i] == 1 {
			out = append(out, i)
		}
	}
	sort.Ints(out)
	return out
}

func normalizeSet(values []int, size int) []int {
	return bitVectorToSet(setToBitVector(values, size), size)
}

func countOnes(values []int) int {
	count := 0
	for _, value := range values {
		if value == 1 {
			count++
		}
	}
	return count
}

func validateBitVector(values []int) error {
	if len(values) < nNodes {
		return fmt.Errorf("MVBA vector length=%d < n=%d", len(values), nNodes)
	}
	for i, value := range values {
		if value != 0 && value != 1 {
			return fmt.Errorf("MVBA vector[%d]=%d is not a bit", i, value)
		}
	}
	return nil
}

func mvbaEpochFor(instance int, epoch int) int {
	return mvbaEpochBase + epoch*100000 + instance
}

func wrbcIDsForInstance(instance int, size int) []int {
	out := make([]int, size)
	for i := 0; i < size; i++ {
		out[i] = mvbaWRBCIDBase + instance*size + i
	}
	return out
}

func bridgeLog(format string, args ...interface{}) {
	msg := fmt.Sprintf("[Reti-ConstMVBA] "+format, args...)
	log.Print(msg)
	logging.PrintLog(true, logging.NormalLog, msg)
}
