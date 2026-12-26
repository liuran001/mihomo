package outboundgroup

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// sweepTracker is the smallest thing statistic.Manager will index and the
// group's sweeps will act on.
type sweepTracker struct {
	id     string
	info   *statistic.TrackerInfo
	chain  C.Chain
	closed bool
}

func newSweepTracker(id, target, node, group string) *sweepTracker {
	return &sweepTracker{
		id:    id,
		chain: C.Chain{node, group},
		info: &statistic.TrackerInfo{
			Metadata: &C.Metadata{UUID: id, SmartTarget: target, SmartBlock: "normal"},
		},
	}
}

func (t *sweepTracker) ID() string                    { return t.id }
func (t *sweepTracker) Close() error                  { t.closed = true; return nil }
func (t *sweepTracker) Info() *statistic.TrackerInfo  { return t.info }
func (t *sweepTracker) Chains() C.Chain               { return t.chain }
func (t *sweepTracker) ProviderChains() C.Chain       { return nil }
func (t *sweepTracker) AppendToChains(C.ProxyAdapter) {}
func (t *sweepTracker) RemoteDestination() string     { return "" }
func (t *sweepTracker) block() string                 { return t.info.Metadata.SmartBlock }

// traffic stamps when the tracker last sent and last received, relative to now;
// a zero duration leaves that direction never having carried anything.
func (t *sweepTracker) traffic(now time.Time, sentAgo, receivedAgo time.Duration) *sweepTracker {
	if sentAgo > 0 {
		t.info.LastUpload.Store(now.Add(-sentAgo).UnixNano())
	}
	if receivedAgo > 0 {
		t.info.LastDownload.Store(now.Add(-receivedAgo).UnixNano())
	}
	return t
}

// stuck stamps the tracker as having sent something long enough ago, with
// nothing back since, to count as stalled.
func (t *sweepTracker) stuck(now time.Time) *sweepTracker {
	return t.traffic(now, 2*stalledReplyAfter, 3*stalledReplyAfter)
}

var _ statistic.Tracker = (*sweepTracker)(nil)

func sweepGroup(name string) *Smart {
	return &Smart{
		GroupBase: &GroupBase{Base: outbound.NewBase(outbound.BaseOption{Name: name})},
		exitWatch: smart.NewExitWatcher(smart.ExitWatcherOptions{Name: name}),
	}
}

func joinSweepTrackers(t *testing.T, trackers ...*sweepTracker) {
	t.Helper()
	for _, tracker := range trackers {
		statistic.DefaultManager.Join(tracker)
		t.Cleanup(func() { statistic.DefaultManager.Leave(tracker) })
	}
}

// In a sticky group a degrade closes what its node left stuck, and nothing that
// is still working: not a connection on another node, not one that is idle, not
// one whose last send was answered, and not one whose send is still within the
// wait. It used to close the whole bucket on every node, so one degraded
// connection killed all the rule's working traffic and the reconnect storm fed
// the next degrade.
func TestDegradeClosesOnlyTheStuckConnectionsOnTheDegradedNode(t *testing.T) {
	const target = "RuleSet [Proxy]"
	const group = "smart-group"
	s := sweepGroup(group)
	now := time.Now()

	stuck := newSweepTracker("stuck", target, "node-a", group).stuck(now)
	answered := newSweepTracker("answered", target, "node-a", group).traffic(now, 2*stalledReplyAfter, stalledReplyAfter)
	waiting := newSweepTracker("still-waiting", target, "node-a", group).traffic(now, stalledReplyAfter/2, 3*stalledReplyAfter)
	idle := newSweepTracker("idle", target, "node-a", group)
	otherNode := newSweepTracker("other-node", target, "node-b", group).stuck(now)
	joinSweepTrackers(t, stuck, answered, waiting, idle, otherNode)

	dialer := &C.Metadata{UUID: "dialer", SmartTarget: target}
	s.closeDegradedConnections(dialer, "node-a", target, true)

	if !stuck.closed {
		t.Fatal("a connection stuck on the degraded node was left open")
	}
	if stuck.block() != "degraded" {
		t.Fatalf("a connection the group closed itself is marked %q, so its close is read as the node's fault", stuck.block())
	}
	for _, tracker := range []*sweepTracker{answered, waiting, idle, otherNode} {
		if tracker.closed {
			t.Errorf("the degrade closed %q, which was not stuck on the degraded node", tracker.id)
		}
		if tracker.block() != "normal" {
			t.Errorf("an untouched connection %q was marked %q", tracker.id, tracker.block())
		}
	}
}

// stallSweepGroup is a group with a member in each state the periodic sweep
// distinguishes: healthy, failing its health check, blocked outright, and
// blocked for one destination only.
func stallSweepGroup(t *testing.T, group, blockedHost string) *Smart {
	t.Helper()
	const config = "config"
	smart.InitCache()
	smart.InitQueue()

	s := sweepGroup(group)
	s.configName = config
	s.store = &smart.Store{}
	s.maxFailedTimes = 1
	s.hostFailLimit.Store(1_000)
	s.providerProxies = []C.Proxy{
		strategyTestProxy{name: "healthy", alive: true},
		strategyTestProxy{name: "dead", alive: false},
		strategyTestProxy{name: "blocked", alive: true},
		strategyTestProxy{name: "host-blocked", alive: true},
	}
	s.providerVersions = []uint32{}
	s.store.UpdateBlockedNodesCache(group, config, map[string]*smart.NodeState{
		"blocked": {Name: "blocked", BlockedUntil: time.Now().Add(time.Hour).Unix()},
	})
	s.store.UpdateHostStatus(group, config, blockedHost, &C.Metadata{WildcardTarget: blockedHost},
		"host-blocked", 1, 1_000, true, true, smart.BlockNoResponse, 0)
	return s
}

func (t *sweepTracker) to(wildcardTarget string) *sweepTracker {
	t.info.Metadata.WildcardTarget = wildcardTarget
	return t
}

// A degrade sweeps once, and from then on nothing dials the member it degraded,
// so nothing degrades it again. A connection idle at that moment that sends
// into the dead relay later was never looked at and hung until a keep-alive
// gave up. The periodic sweep closes exactly those: stuck, on a member the
// group now avoids -- and nothing that is idle, still answered, on a member
// still in use, or somebody else's.
func TestStalledSweepClosesOnlyWhatIsStuckOnAnAvoidedMember(t *testing.T) {
	const (
		target      = "RuleSet [TelegramIP]"
		group       = "stall-sweep-group"
		blockedHost = "149.154.167.41"
		otherHost   = "91.108.56.194"
	)
	s := stallSweepGroup(t, group, blockedHost)
	now := time.Now()

	nested := newSweepTracker("stuck-nested", target, "dead", group).stuck(now).to(otherHost)
	nested.chain = C.Chain{"dead", group, "outer-select"}
	closes := []*sweepTracker{
		newSweepTracker("stuck-on-dead", target, "dead", group).stuck(now).to(otherHost),
		newSweepTracker("stuck-on-blocked", target, "blocked", group).stuck(now).to(otherHost),
		newSweepTracker("stuck-on-host-block", target, "host-blocked", group).stuck(now).to(blockedHost),
		nested,
	}
	keeps := []*sweepTracker{
		newSweepTracker("stuck-on-healthy", target, "healthy", group).stuck(now).to(otherHost),
		newSweepTracker("stuck-host-block-elsewhere", target, "host-blocked", group).stuck(now).to(otherHost),
		newSweepTracker("answered-on-dead", target, "dead", group).traffic(now, 2*stalledReplyAfter, stalledReplyAfter).to(otherHost),
		newSweepTracker("idle-on-dead", target, "dead", group).to(otherHost),
		newSweepTracker("stuck-on-non-member", target, "gone", group).stuck(now).to(otherHost),
		newSweepTracker("stuck-in-other-group", target, "dead", "another-group").stuck(now).to(otherHost),
	}
	joinSweepTrackers(t, append(append([]*sweepTracker{}, closes...), keeps...)...)

	run := newSmartGlobalTaskRun(s.store)
	run.add(s)
	run.closeStalledConnections()

	for _, tracker := range closes {
		if !tracker.closed {
			t.Errorf("%q was stuck on a member the group avoids and was left open", tracker.id)
		} else if tracker.block() != "degraded" {
			t.Errorf("%q was closed unmarked, so its close is read as the node's fault", tracker.id)
		}
	}
	for _, tracker := range keeps {
		if tracker.closed {
			t.Errorf("the sweep closed %q", tracker.id)
		}
	}

	// Every group the sweep admitted as background work was released again;
	// otherwise closing the group would wait on the sweep forever.
	s.disableBackgroundWork()
	released := make(chan struct{})
	go func() { s.waitBackgroundWork(); close(released) }()
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("the sweep left the group's background work admitted")
	}
}

// A group that is closing has stopped admitting background work, and the sweep
// must not act for it.
func TestStalledSweepSkipsAClosingGroup(t *testing.T) {
	const (
		target = "RuleSet [TelegramIP]"
		group  = "stall-sweep-closing-group"
	)
	s := stallSweepGroup(t, group, "149.154.167.41")
	s.disableBackgroundWork()
	stuck := newSweepTracker("stuck-on-dead", target, "dead", group).stuck(time.Now()).to("91.108.56.194")
	joinSweepTrackers(t, stuck)

	run := newSmartGlobalTaskRun(s.store)
	run.add(s)
	run.closeStalledConnections()

	if stuck.closed {
		t.Fatal("the sweep acted for a group that is closing")
	}
}

// A connection belonging to another group shares the bucket but not the blame.
func TestDegradeIgnoresConnectionsOutsideTheGroup(t *testing.T) {
	const target = "RuleSet [Proxy]"
	s := sweepGroup("smart-group")
	now := time.Now()

	foreign := newSweepTracker("foreign", target, "node-a", "another-group").stuck(now)
	joinSweepTrackers(t, foreign)

	dialer := &C.Metadata{UUID: "dialer", SmartTarget: target}
	s.closeDegradedConnections(dialer, "node-a", target, false)

	if foreign.closed {
		t.Fatal("the degrade closed a connection that is not in this group's chain")
	}
	if foreign.block() != "normal" {
		t.Fatalf("the degrade marked a connection outside the group as %q", foreign.block())
	}
}

// The flood suppressor is the only bound on a disconnect storm. Counting a
// connection the group closed itself as a healthy close is what let the storm
// hold its own damper open: a swept victim reports no read or write error, so
// it arrived on the err == nil path and zeroed the counter.
func TestFloodSuppressorIsNotClearedByTheConnectionsItClosed(t *testing.T) {
	s := sweepGroup("smart-group")
	failure := errors.New("connection reset")
	var now int64 = 1000

	for range floodThreshold {
		s.admitConnectionStats(&C.Metadata{SmartBlock: "normal"}, failure, now)
	}
	if proceed, _ := s.admitConnectionStats(&C.Metadata{SmartBlock: "normal"}, failure, now); proceed {
		t.Fatal("the suppressor never engaged after a full flood")
	}

	victim := &C.Metadata{SmartBlock: "degraded"}
	if proceed, _ := s.admitConnectionStats(victim, nil, now); !proceed {
		t.Fatal("a self-closed connection was dropped instead of recorded")
	}
	if proceed, _ := s.admitConnectionStats(&C.Metadata{SmartBlock: "normal"}, failure, now); proceed {
		t.Fatal("a connection the group closed itself cleared the suppressor")
	}

	// Real traffic getting through is the signal that the flood is over.
	s.admitConnectionStats(&C.Metadata{SmartBlock: "normal"}, nil, now)
	if proceed, _ := s.admitConnectionStats(&C.Metadata{SmartBlock: "normal"}, failure, now); !proceed {
		t.Fatal("a genuine success did not clear the suppressor")
	}
}

// Arming the suppressor is what tells the caller to drop the group's queued
// flood records, and it must happen exactly once per engagement.
func TestFloodSuppressorArmsOnce(t *testing.T) {
	s := sweepGroup("smart-group")
	failure := errors.New("connection reset")
	var now int64 = 1000

	var arms int
	for range floodThreshold * 2 {
		if _, tripped := s.admitConnectionStats(&C.Metadata{SmartBlock: "normal"}, failure, now); tripped {
			arms++
		}
	}
	if arms != 1 {
		t.Fatalf("suppressor armed %d times across one flood, want 1", arms)
	}
}

// GetHostStatus unions the wildcard records with the SmartTarget ones, so a
// node is excluded while either scope still holds a block. Blocking wrote both
// scopes but clearing only ever wrote the first, which left the SmartTarget
// block standing and the node excluded anyway.
func TestHostStatusScopePropagationCoversClearsAsWellAsBlocks(t *testing.T) {
	for _, testCase := range []struct {
		name        string
		isDegraded  bool
		failedBlock bool
		checked     bool
		blockCode   smart.BlockCode
		want        bool
	}{
		{name: "degrade blocks both scopes", isDegraded: true, checked: true, blockCode: smart.BlockLowWeight, want: true},
		{name: "accumulated failures block both scopes", failedBlock: true, checked: true, blockCode: smart.BlockDialFailure, want: true},
		{name: "a clean close clears both scopes", checked: true, blockCode: smart.BlockNone, want: true},
		{name: "an unchecked close changes nothing", want: false},
		{name: "a checked non-blocking verdict is not a clear", checked: true, blockCode: smart.BlockAbnormalStatus, want: false},
		{name: "a site left unanswered stays with the site", isDegraded: true, checked: true, blockCode: smart.BlockNoResponse, want: false},
		{name: "a site's answer to a probe stays with the site", isDegraded: true, checked: true, blockCode: smart.BlockAbnormalStatus, want: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			got := hostStatusAppliesToEveryScope(testCase.isDegraded, testCase.failedBlock, testCase.checked, testCase.blockCode)
			if got != testCase.want {
				t.Fatalf("hostStatusAppliesToEveryScope = %v, want %v", got, testCase.want)
			}
		})
	}
}

// A blocked node that carries a connection through cleanly has just proved the
// block wrong. Reporting that close as unchecked meant UpdateHostStatus
// returned before its clearing branch, so nothing but the 24-hour TTL or a
// recovery probe could ever lift a block -- however well the node was working.
// Both exits matter: the safety valve above hostFailLimit is exactly the state
// where blocks most need to drain, because it is what lets blocked nodes carry
// traffic again in the first place.
func TestACleanCloseOnABlockedNodeIsReportedAsChecked(t *testing.T) {
	const (
		config         = "config"
		wildcardTarget = "example.com"
		node           = "node-a"
	)
	for _, testCase := range []struct {
		name          string
		hostFailLimit int32
	}{
		{name: "below the safety valve", hostFailLimit: 1_000},
		{name: "safety valve open", hostFailLimit: 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			smart.InitCache()
			smart.InitQueue()
			group := "smart-group-" + testCase.name

			s := sweepGroup(group)
			s.configName = config
			s.store = &smart.Store{}
			s.maxFailedTimes = 1
			s.hostFailLimit.Store(testCase.hostFailLimit)

			blocking := &C.Metadata{Host: "probe.example.com", WildcardTarget: wildcardTarget}
			s.store.UpdateHostStatus(group, config, wildcardTarget, blocking, node, 1, 1_000, true, true, smart.BlockNoResponse, 0)
			if failNodes, _, _, _ := s.store.GetHostStatus(group, config, wildcardTarget, 1_000); failNodes[node] == 0 {
				t.Fatal("fixture did not block the node")
			}

			metadata := &C.Metadata{
				Host: "probe.example.com", WildcardTarget: wildcardTarget,
				SmartBlock: "normal", NetWork: C.TCP,
			}
			_, isDegraded, checked, blockCode := s.checkNodeQuality(s.readTargetState(metadata, node), metadata, blameTestProxy{name: node}, connQuality{err: nil, address: "probe.example.com:443", weight: 0.9, oldWeight: 0.9, duration: 1_000, uploadMB: 1.0, downloadMB: 1.0})

			if isDegraded || blockCode != smart.BlockNone {
				t.Fatalf("a clean close was judged degraded=%v code=%d", isDegraded, blockCode)
			}
			if !checked {
				t.Fatal("a clean close on a blocked node is reported unchecked, so the block can never be lifted by success")
			}
		})
	}
}

// The valve is there to stop new blocks piling up while most of the pool is
// already out. A failing close must not be turned into a clear by the change
// above.
func TestTheSafetyValveStillRefusesToRecordAFailure(t *testing.T) {
	const (
		group          = "valve-group"
		config         = "config"
		wildcardTarget = "example.com"
		node           = "node-a"
	)
	smart.InitCache()
	smart.InitQueue()

	s := sweepGroup(group)
	s.configName = config
	s.store = &smart.Store{}
	s.maxFailedTimes = 1
	s.hostFailLimit.Store(0)

	blocking := &C.Metadata{Host: "probe.example.com", WildcardTarget: wildcardTarget}
	s.store.UpdateHostStatus(group, config, wildcardTarget, blocking, node, 1, 1_000, true, true, smart.BlockNoResponse, 0)

	metadata := &C.Metadata{
		Host: "probe.example.com", WildcardTarget: wildcardTarget,
		SmartBlock: "normal", NetWork: C.TCP,
	}
	_, isDegraded, checked, blockCode := s.checkNodeQuality(s.readTargetState(metadata, node), metadata, blameTestProxy{name: node}, connQuality{err: errors.New("connection reset"), address: "probe.example.com:443", weight: 0.9, oldWeight: 0.9, duration: 1_000, uploadMB: 1.0, downloadMB: 1.0})

	if isDegraded || blockCode != smart.BlockNone {
		t.Fatalf("the valve recorded a blocking verdict: degraded=%v code=%d", isDegraded, blockCode)
	}
	if checked {
		t.Fatal("a failed close was reported as checked, which clears the very blocks the valve is waiting out")
	}
}

// The safety valve reports a clean close as checked so blocks can drain, but
// only for a node that is itself blocked. Reporting every clean close as
// checked would send a second, pointless UpdateHostStatus write down the
// SmartTarget scope for every healthy connection while the valve is open.
func TestTheSafetyValveOnlyReportsClosesOnBlockedNodes(t *testing.T) {
	const (
		group          = "valve-scope-group"
		config         = "config"
		wildcardTarget = "example.com"
		blocked        = "node-blocked"
		healthy        = "node-healthy"
	)
	smart.InitCache()
	smart.InitQueue()

	s := sweepGroup(group)
	s.configName = config
	s.store = &smart.Store{}
	s.maxFailedTimes = 1
	s.hostFailLimit.Store(0)

	blocking := &C.Metadata{Host: "probe.example.com", WildcardTarget: wildcardTarget}
	s.store.UpdateHostStatus(group, config, wildcardTarget, blocking, blocked, 1, 1_000, true, true, smart.BlockNoResponse, 0)

	metadata := &C.Metadata{
		Host: "probe.example.com", WildcardTarget: wildcardTarget,
		SmartBlock: "normal", NetWork: C.TCP,
	}
	_, _, checked, _ := s.checkNodeQuality(s.readTargetState(metadata, healthy), metadata, blameTestProxy{name: healthy}, connQuality{err: nil, address: "probe.example.com:443", weight: 0.9, oldWeight: 0.9, duration: 1_000, uploadMB: 1.0, downloadMB: 1.0})
	if checked {
		t.Fatal("a clean close on an unblocked node was reported as checked, which writes a host-status update with nothing to clear")
	}
}

// liuran001/mihomo#2. Every Telegram DC matches one rule, so they share one
// bucket, while the node a dial lands on depends on per-destination blocks. With
// node-b excluded for one DC and node-a for another, their dials alternate the
// bucket's winner between the two, and adopting a winner used to close every
// connection in the bucket not on it: each DC's dial killed the other DC's
// working connections, the client redialled, and the pair looped every few
// seconds. In a sticky group a new winner steers later dials and leaves live
// traffic alone, whatever the destinations exclude.
func TestAStickyGroupLeavesExistingConnectionsAloneWhenTheWinnerMoves(t *testing.T) {
	const (
		target = "RuleSet [TelegramIP]"
		group  = "adopt-group"
		config = "config"
	)
	smart.InitCache()
	smart.InitQueue()

	s := sweepGroup(group)
	s.configName = config
	s.store = &smart.Store{}
	s.sticky = true
	now := time.Now()

	nodeA, nodeB := &proxyNamed{name: "node-a"}, &proxyNamed{name: "node-b"}
	toDCOne := &C.Metadata{UUID: "dial-dc-1", SmartTarget: target, WildcardTarget: "149.154.167.41"}
	toDCTwo := &C.Metadata{UUID: "dial-dc-2", SmartTarget: target, WildcardTarget: "91.108.56.194"}

	// Live traffic on both nodes, including a connection that looks stuck:
	// winning a dial is no verdict on the node it is on either way.
	onA := newSweepTracker("dc-1-on-a", target, "node-a", group).traffic(now, time.Second, time.Second/2)
	onB := newSweepTracker("dc-2-on-b", target, "node-b", group).stuck(now)
	joinSweepTrackers(t, onA, onB)

	for round := range 4 {
		s.adoptUnwrapWinner(toDCOne, nodeA, s.store.UnwrapEpoch())
		s.adoptUnwrapWinner(toDCTwo, nodeB, s.store.UnwrapEpoch())
		if onA.closed || onB.closed {
			t.Fatalf("round %d: adopting a winner closed a live connection (dc-1 closed=%v, dc-2 closed=%v)",
				round, onA.closed, onB.closed)
		}
	}

	// The winner still moves: the next dial for the rule is steered to it.
	if names, _ := s.store.GetUnwrapResult(group, config, target); len(names) == 0 || names[0] != "node-b" {
		t.Fatalf("the bucket's winner is %v, want the most recent winner node-b", names)
	}
}

// migrateGroup is a group that is not sticky, with the store a migration reads
// host verdicts from.
func migrateGroup(t *testing.T, group string) *Smart {
	t.Helper()
	smart.InitCache()
	smart.InitQueue()

	s := sweepGroup(group)
	s.configName = "config"
	s.store = &smart.Store{}
	s.maxFailedTimes = 1
	s.hostFailLimit.Store(1_000)
	return s
}

func (s *Smart) excludeForHost(host, node string) {
	s.store.UpdateHostStatus(s.Name(), s.configName, host, &C.Metadata{WildcardTarget: host},
		node, 1, 1_000, true, true, smart.BlockNoResponse, 0)
}

// The default group follows its winner: when a target's dials settle on another
// node, the connections the old node still carries are closed so the client
// redials onto the new one. Without that a video stream stays on a node the
// group already knows a better one than until the stream ends by itself. What
// is not the target's traffic on this network through this group stays put, and
// a dial that lands where the target already is closes nothing.
func TestANewWinnerMovesTheTargetsConnectionsOntoIt(t *testing.T) {
	const (
		target = "RuleSet [Netflix]"
		group  = "migrate-group"
	)
	s := migrateGroup(t, group)
	now := time.Now()

	nodeA, nodeB := &proxyNamed{name: "node-a"}, &proxyNamed{name: "node-b"}
	dial := &C.Metadata{UUID: "dial", SmartTarget: target, WildcardTarget: "netflix.com"}
	s.adoptUnwrapWinner(dial, nodeA, s.store.UnwrapEpoch())

	streaming := newSweepTracker("streaming-on-a", target, "node-a", group).traffic(now, time.Second, time.Second/2)
	idle := newSweepTracker("idle-on-a", target, "node-a", group)
	onWinner := newSweepTracker("on-b", target, "node-b", group)
	udp := newSweepTracker("udp-on-a", target, "node-a", group)
	udp.info.Metadata.NetWork = C.UDP
	foreign := newSweepTracker("other-group-on-a", target, "node-a", "another-group")
	joinSweepTrackers(t, streaming, idle, onWinner, udp, foreign)

	s.adoptUnwrapWinner(dial, nodeA, s.store.UnwrapEpoch())
	for _, tracker := range []*sweepTracker{streaming, idle, onWinner, udp, foreign} {
		if tracker.closed {
			t.Fatalf("a dial onto the node the target is already settled on closed %q", tracker.id)
		}
	}

	s.adoptUnwrapWinner(dial, nodeB, s.store.UnwrapEpoch())
	for _, tracker := range []*sweepTracker{streaming, idle} {
		if !tracker.closed {
			t.Errorf("%q was left on the node the target moved off", tracker.id)
		} else if tracker.block() != "degraded" {
			t.Errorf("%q was closed unmarked, so its close is read as the node's fault", tracker.id)
		}
	}
	for _, tracker := range []*sweepTracker{onWinner, udp, foreign} {
		if tracker.closed {
			t.Errorf("the move closed %q", tracker.id)
		}
	}
}

// A refresh rewrites the pin from the ranking without dialing anything, so the
// node at its head is only a candidate. The first dial that succeeds on it is
// what moves the target -- also when the ranking holds that one node, which a
// plain comparison of the pin's head with the dialed node cannot tell from a
// pin that never changed. The rest of a confirmed ranking stays behind its head
// as the order to dial in.
func TestARefreshedPinMovesConnectionsOnceADialConfirmsIt(t *testing.T) {
	const (
		target = "RuleSet [Netflix]"
		group  = "refresh-group"
	)
	s := migrateGroup(t, group)

	nodeA, nodeB, nodeC := &proxyNamed{name: "node-a"}, &proxyNamed{name: "node-b"}, &proxyNamed{name: "node-c"}
	dial := &C.Metadata{UUID: "dial", SmartTarget: target, WildcardTarget: "netflix.com"}
	refresh := func(ranking ...C.Proxy) {
		s.store.DeleteUnwrapResult(group, s.configName, target)
		s.store.StoreUnwrapResult(group, s.configName, target, ranking)
	}

	s.adoptUnwrapWinner(dial, nodeA, s.store.UnwrapEpoch())
	onA := newSweepTracker("on-a", target, "node-a", group)
	joinSweepTrackers(t, onA)

	refresh(nodeB)
	if onA.closed {
		t.Fatal("a refreshed ranking closed a connection before any dial succeeded on its head")
	}
	s.adoptUnwrapWinner(dial, nodeB, s.store.UnwrapEpoch())
	if !onA.closed {
		t.Fatal("a dial confirmed the refreshed pin and the connection on the old node was left there")
	}

	refresh(nodeC, nodeB)
	s.adoptUnwrapWinner(dial, nodeC, s.store.UnwrapEpoch())
	if names, _ := s.store.GetUnwrapResult(group, s.configName, target); !slices.Equal(names, []string{"node-c", "node-b"}) {
		t.Fatalf("the confirmed pin is %v, want the refreshed ranking [node-c node-b] kept as the dial order", names)
	}
}

// liuran001/mihomo#2 again, for the group that does move connections. Two DCs
// of one rule each exclude the other's node, so their dials keep trading the
// bucket's winner. A connection is only moved when its own redial would land on
// the winner: each DC's connections stay through every round, while a
// connection of the same rule that the winner can serve does move.
func TestAMoveLeavesConnectionsTheWinnerCannotServe(t *testing.T) {
	const (
		target = "RuleSet [TelegramIP]"
		group  = "migrate-excluded-group"
		dcOne  = "149.154.167.41"
		dcTwo  = "91.108.56.194"
	)
	s := migrateGroup(t, group)
	s.excludeForHost(dcOne, "node-b")
	s.excludeForHost(dcTwo, "node-a")

	nodeA, nodeB := &proxyNamed{name: "node-a"}, &proxyNamed{name: "node-b"}
	toDCOne := &C.Metadata{UUID: "dial-dc-1", SmartTarget: target, WildcardTarget: dcOne}
	toDCTwo := &C.Metadata{UUID: "dial-dc-2", SmartTarget: target, WildcardTarget: dcTwo}

	onA := newSweepTracker("dc-1-on-a", target, "node-a", group).to(dcOne)
	onB := newSweepTracker("dc-2-on-b", target, "node-b", group).to(dcTwo)
	free := newSweepTracker("dc-3-on-a", target, "node-a", group).to("149.154.175.50")
	joinSweepTrackers(t, onA, onB, free)

	for round := range 4 {
		s.adoptUnwrapWinner(toDCOne, nodeA, s.store.UnwrapEpoch())
		s.adoptUnwrapWinner(toDCTwo, nodeB, s.store.UnwrapEpoch())
		if onA.closed || onB.closed {
			t.Fatalf("round %d: a move closed a connection the winner is excluded for (dc-1 closed=%v, dc-2 closed=%v)",
				round, onA.closed, onB.closed)
		}
	}
	if !free.closed {
		t.Fatal("a connection the winner can serve was left on the old node")
	}
}

// Outside a sticky group a degrade takes the target's traffic off the degraded
// node, working connections included: the node was just ruled out for the
// target, and a slow connection left on it never gets to a better node. Other
// nodes' connections are not the degraded node's and stay.
func TestDegradeMovesEveryConnectionOffTheDegradedNode(t *testing.T) {
	const target = "RuleSet [Netflix]"
	const group = "degrade-move-group"
	s := sweepGroup(group)
	now := time.Now()

	answered := newSweepTracker("answered", target, "node-a", group).traffic(now, 2*stalledReplyAfter, stalledReplyAfter)
	idle := newSweepTracker("idle", target, "node-a", group)
	otherNode := newSweepTracker("other-node", target, "node-b", group).stuck(now)
	joinSweepTrackers(t, answered, idle, otherNode)

	dialer := &C.Metadata{UUID: "dialer", SmartTarget: target}
	s.closeDegradedConnections(dialer, "node-a", target, false)

	for _, tracker := range []*sweepTracker{answered, idle} {
		if !tracker.closed {
			t.Errorf("%q was left on the degraded node", tracker.id)
		} else if tracker.block() != "degraded" {
			t.Errorf("%q was closed unmarked, so its close is read as the node's fault", tracker.id)
		}
	}
	if otherNode.closed {
		t.Fatal("the degrade closed a connection on another node")
	}
}

// A sticky group's refresh keeps the node the target is on at the head of the
// ranking while it is close to the best, and gives it up once another node is
// clearly better. The ranking it was given is shared and must come back intact.
func TestHoldCurrentNode(t *testing.T) {
	names := []string{"best", "second", "third"}
	for _, testCase := range []struct {
		name    string
		weights []float64
		current string
		want    []string
	}{
		{"close to the best", []float64{1.0, 0.95, 0.85}, "third", []string{"third", "best", "second"}},
		{"clearly worse", []float64{1.0, 0.95, 0.7}, "third", names},
		{"already the best", []float64{1.0, 0.95, 0.85}, "best", names},
		{"no longer ranked", []float64{1.0, 0.95, 0.85}, "gone", names},
		{"ranked without a weight", []float64{1.0, 0.95}, "third", names},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if got := holdCurrentNode(names, testCase.weights, testCase.current); !slices.Equal(got, testCase.want) {
				t.Fatalf("got %v, want %v", got, testCase.want)
			}
			if !slices.Equal(names, []string{"best", "second", "third"}) {
				t.Fatalf("the shared ranking was reordered to %v", names)
			}
		})
	}
}

// liuran001/mihomo#5. A browser opens a page with many connections at once, so
// when a target moves there are dials already on their way to the node it left.
// Each of them used to take the pin back as it landed and close what had
// followed the move, those redials landed and took it again, and two healthy
// nodes traded the target, and killed each other's connections, twenty times in
// three seconds. A dial that picked its node before the move is not a winner.
func TestADialThatLandsAfterTheMoveDoesNotTakeTheTargetBack(t *testing.T) {
	const (
		target = "RuleSet [Proxy]"
		group  = "late-dial-group"
	)
	s := migrateGroup(t, group)

	nodeA, nodeB := &proxyNamed{name: "node-a"}, &proxyNamed{name: "node-b"}
	dial := &C.Metadata{UUID: "dial", SmartTarget: target, WildcardTarget: "example.com"}
	s.adoptUnwrapWinner(dial, nodeA, s.store.UnwrapEpoch())

	// Picked node-a while the target was still on it, and has not landed yet.
	inFlight := s.store.UnwrapEpoch()
	s.adoptUnwrapWinner(dial, nodeB, s.store.UnwrapEpoch())

	followed := newSweepTracker("followed-to-b", target, "node-b", group)
	joinSweepTrackers(t, followed)
	late := &C.Metadata{UUID: "late", SmartTarget: target, WildcardTarget: "example.com"}
	s.adoptUnwrapWinner(late, nodeA, inFlight)

	if followed.closed {
		t.Fatal("a dial that landed late closed a connection that had followed the move")
	}
	if names, _ := s.store.GetUnwrapResult(group, s.configName, target); !slices.Equal(names, []string{"node-b"}) {
		t.Fatalf("the target is pinned to %v, want it left on node-b", names)
	}
	if moves := len(s.Decisions()); moves != 1 {
		t.Fatalf("recorded %d moves, want the one onto node-b", moves)
	}

	// A dial that picks node-a now is a decision made after the move.
	s.adoptUnwrapWinner(late, nodeA, s.store.UnwrapEpoch())
	if !followed.closed {
		t.Fatal("a dial that picked another node after the move did not move the target")
	}
}

// The same for a pin a refresh rewrote: the dials still on their way to the old
// node must not settle the target back on it before the new head is tried.
func TestADialThatLandsAfterARefreshDoesNotOverruleIt(t *testing.T) {
	const (
		target = "RuleSet [Proxy]"
		group  = "late-refresh-group"
	)
	s := migrateGroup(t, group)

	nodeA, nodeB := &proxyNamed{name: "node-a"}, &proxyNamed{name: "node-b"}
	dial := &C.Metadata{UUID: "dial", SmartTarget: target, WildcardTarget: "example.com"}
	s.adoptUnwrapWinner(dial, nodeA, s.store.UnwrapEpoch())

	inFlight := s.store.UnwrapEpoch()
	s.store.DeleteUnwrapResult(group, s.configName, target)
	s.store.StoreUnwrapResult(group, s.configName, target, []C.Proxy{nodeB, nodeA})

	s.adoptUnwrapWinner(dial, nodeA, inFlight)
	if names, _ := s.store.GetUnwrapResult(group, s.configName, target); !slices.Equal(names, []string{"node-b", "node-a"}) {
		t.Fatalf("the refreshed pin is %v, want [node-b node-a] left for a dial to confirm", names)
	}
}

// And for a pin that was dropped because its node failed the target: the dial
// that was still on its way to that node must not pin it again. The dials that
// picked after the drop pass the node over, and with the pin back on it none of
// them could move the target off it.
func TestADialThatLandsAfterItsPinWasDroppedDoesNotPinItAgain(t *testing.T) {
	const (
		target = "RuleSet [Proxy]"
		group  = "late-drop-group"
	)
	s := migrateGroup(t, group)

	nodeA, nodeB := &proxyNamed{name: "node-a"}, &proxyNamed{name: "node-b"}
	dial := &C.Metadata{UUID: "dial", SmartTarget: target, WildcardTarget: "example.com"}
	s.adoptUnwrapWinner(dial, nodeA, s.store.UnwrapEpoch())

	inFlight := s.store.UnwrapEpoch()
	s.store.DeleteUnwrapResult(group, s.configName, target)
	afterDrop := s.store.UnwrapEpoch()

	s.adoptUnwrapWinner(dial, nodeA, inFlight)
	if names, _ := s.store.GetUnwrapResult(group, s.configName, target); len(names) != 0 {
		t.Fatalf("the dropped pin is back as %v", names)
	}
	s.adoptUnwrapWinner(dial, nodeB, afterDrop)
	if names, _ := s.store.GetUnwrapResult(group, s.configName, target); !slices.Equal(names, []string{"node-b"}) {
		t.Fatalf("the target is pinned to %v, want node-b, where a dial that picked after the drop landed", names)
	}
}

type proxyNamed struct {
	C.Proxy
	name string
}

func (p *proxyNamed) Name() string { return p.name }

// A swept victim usually reports no error, but one whose first read had already
// failed before the sweep reached it arrives with both an error and the marker.
// Counting that toward the suppressor is not the safe direction: tripping runs
// ClearFloodRecordsByGroup, which throws away the group's queued stat and
// host-status writes.
func TestFloodSuppressorIgnoresSelfClosedConnectionsThatAlsoErrored(t *testing.T) {
	s := sweepGroup("flood-both-ways")
	failure := errors.New("connection reset")
	var now int64 = 1000

	for range floodThreshold * 2 {
		if _, tripped := s.admitConnectionStats(&C.Metadata{SmartBlock: "degraded"}, failure, now); tripped {
			t.Fatal("connections this group closed armed the suppressor and discarded the group's queued writes")
		}
	}
	if proceed, _ := s.admitConnectionStats(&C.Metadata{SmartBlock: "normal"}, failure, now); !proceed {
		t.Fatal("the suppressor engaged on evidence that was entirely self-inflicted")
	}
}
