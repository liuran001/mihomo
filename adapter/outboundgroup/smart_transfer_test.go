package outboundgroup

import (
	"testing"
	"time"

	"github.com/metacubex/bbolt"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"
)

const (
	transferTarget = "RuleSet [YouTube]"
	transferSite   = "googlevideo.com"
	megabyteFast   = 400 * time.Millisecond
	megabyteSlow   = 12 * time.Second
)

// transferGroup is a group with two members, which is what gives a slow one
// somewhere to lose a site to.
func transferGroup(t *testing.T, name string, sticky bool) (*Smart, *smartGlobalTaskRun) {
	t.Helper()
	s := sweepGroup(name)
	s.sticky = sticky
	s.providerProxies = []C.Proxy{
		strategyTestProxy{name: "node-a", alive: true},
		strategyTestProxy{name: "node-b", alive: true},
	}
	s.providerVersions = []uint32{}
	run := newSmartGlobalTaskRun(nil)
	run.add(s)
	return s, run
}

// settle waits for what the group started in the background and stops it from
// starting more.
func (s *Smart) settle(t *testing.T) {
	t.Helper()
	s.disableBackgroundWork()
	done := make(chan struct{})
	go func() { s.waitBackgroundWork(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the group's background work never finished")
	}
}

// reportSlowNodeA is the tracker hook firing for the site's connections: a fast
// megabyte on node-b for the site to have been fast, then the consecutive slow
// ones on node-a that rule it out. It returns the connection that reported them.
func reportSlowNodeA(t *testing.T, run *smartGlobalTaskRun, group string) *sweepTracker {
	t.Helper()
	onB := newSweepTracker("fast-on-b", transferTarget, "node-b", group).to(transferSite)
	reporter := newSweepTracker("slow-on-a", transferTarget, "node-a", group).to(transferSite)
	joinSweepTrackers(t, onB, reporter)

	run.noteFirstMegabyte(onB, megabyteFast)
	for range 3 {
		run.noteFirstMegabyte(reporter, megabyteSlow)
	}
	return reporter
}

// A node that keeps delivering a site several times slower than the site has
// been loses the site. In the default group that takes the site's connections
// off the node at once, the slow stream that reported it included -- they
// redial and the node is passed over for them -- and nothing else: not another
// site the node carries well, not another node, not UDP.
func TestASlowNodeLosesTheSiteAndItsConnections(t *testing.T) {
	const group = "transfer-group"
	s, run := transferGroup(t, group, false)

	otherSite := newSweepTracker("other-site-on-a", transferTarget, "node-a", group).to("youtube.com")
	sibling := newSweepTracker("sibling-on-a", transferTarget, "node-a", group).to(transferSite)
	udp := newSweepTracker("udp-on-a", transferTarget, "node-a", group).to(transferSite)
	udp.info.Metadata.NetWork = C.UDP
	foreign := newSweepTracker("other-group-on-a", transferTarget, "node-a", "another-group").to(transferSite)
	joinSweepTrackers(t, otherSite, sibling, udp, foreign)

	reporter := reportSlowNodeA(t, run, group)
	s.settle(t)

	for _, tracker := range []*sweepTracker{reporter, sibling} {
		if !tracker.closed {
			t.Errorf("%q was left on the node ruled out for its site", tracker.id)
		} else if tracker.block() != "degraded" {
			t.Errorf("%q was closed unmarked, so its close is read as the node's fault", tracker.id)
		}
	}
	for _, tracker := range []*sweepTracker{otherSite, udp, foreign} {
		if tracker.closed {
			t.Errorf("the ruling closed %q", tracker.id)
		}
	}

	if !s.excludedForConnection("node-a", reporter.info.Metadata) {
		t.Fatal("a redial for the site would still land on the node ruled out for it")
	}
	decisions := s.Decisions()
	if len(decisions) != 1 || decisions[0].Kind != smart.DecisionSlowTransfer || decisions[0].From != "node-a" ||
		decisions[0].Target != transferSite || decisions[0].Closed != 2 {
		t.Fatalf("recorded decisions %+v, want one slow-transfer ruling against node-a for the site that closed 2", decisions)
	}
}

// A sticky group makes the same ruling and leaves the open connections alone:
// only the dials that come after it avoid the node.
func TestASlowNodeLosesOnlyNewDialsInAStickyGroup(t *testing.T) {
	const group = "sticky-transfer-group"
	s, run := transferGroup(t, group, true)

	reporter := reportSlowNodeA(t, run, group)
	s.settle(t)

	if reporter.closed {
		t.Fatal("a sticky group closed a working connection for being slow")
	}
	if !s.transfers.Slow(transferSite, "node-a", time.Now()) {
		t.Fatal("the node was not ruled out for the site")
	}
	if decisions := s.Decisions(); len(decisions) != 1 || decisions[0].Closed != 0 {
		t.Fatalf("recorded decisions %+v, want one ruling that closed nothing", decisions)
	}
}

// When the site is as slow through the node it moved to, the site is slow. The
// first node is dialed for it again and nothing is closed for it.
func TestASiteSlowThroughASecondNodeReleasesTheFirst(t *testing.T) {
	const group = "site-slow-group"
	s, run := transferGroup(t, group, false)
	reportSlowNodeA(t, run, group)

	onB := newSweepTracker("slow-on-b", transferTarget, "node-b", group).to(transferSite)
	joinSweepTrackers(t, onB)
	run.noteFirstMegabyte(onB, megabyteSlow)
	s.settle(t)

	if onB.closed {
		t.Fatal("a connection was closed for a site that is slow by itself")
	}
	if s.transfers.SlowNodes(transferSite, time.Now()) != nil {
		t.Fatal("a node is still ruled out for a site that is slow by itself")
	}
	kinds := map[string]int{}
	for _, decision := range s.Decisions() {
		kinds[decision.Kind]++
	}
	if len(kinds) != 2 || kinds[smart.DecisionSlowTransfer] != 1 || kinds[smart.DecisionSiteSlow] != 1 {
		t.Fatalf("recorded decisions %v, want the ruling and the site-slow finding that undid it", kinds)
	}
}

// A group with one member has nowhere to move a site to, and a group pinned by
// hand is not choosing. Neither rules anything out.
func TestNoRulingWithoutAnAlternativeOrAChoice(t *testing.T) {
	single, singleRun := transferGroup(t, "single-member-group", false)
	single.providerProxies = single.providerProxies[:1]
	pinned, pinnedRun := transferGroup(t, "pinned-group", false)
	pinned.selected = "node-a"

	for _, testCase := range []struct {
		s   *Smart
		run *smartGlobalTaskRun
	}{{single, singleRun}, {pinned, pinnedRun}} {
		reporter := reportSlowNodeA(t, testCase.run, testCase.s.Name())
		testCase.s.settle(t)
		if reporter.closed || testCase.s.transfers.Slow(transferSite, "node-a", time.Now()) {
			t.Errorf("group %q ruled its node out", testCase.s.Name())
		}
	}
}

// New dials for the site pass over the node ruled out for it, as they do over a
// host block, and still fall back to it when it is all there is. Dials for
// another site are not affected.
func TestFilterProxiesPassesOverANodeRuledSlowForTheSite(t *testing.T) {
	db, err := bbolt.Open(t.TempDir()+"/smart.db", 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	all := []C.Proxy{
		&filterOrderProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "node-a"},
		&filterOrderProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "node-b"},
	}
	s := &Smart{
		GroupBase:  NewGroupBase(GroupBaseOption{Name: "transfer-filter-test"}),
		store:      smart.NewStore(db),
		exitWatch:  smart.NewExitWatcher(smart.ExitWatcherOptions{Name: "transfer-filter-test", Config: "test"}),
		testUrl:    testUrl,
		configName: "test",
	}
	now := time.Now()
	s.transfers.Note(transferSite, "node-b", megabyteFast, now)
	for range 3 {
		s.transfers.Note(transferSite, "node-a", megabyteSlow, now)
	}
	names := func(proxies []C.Proxy) []string {
		result := make([]string, len(proxies))
		for i, proxy := range proxies {
			result[i] = proxy.Name()
		}
		return result
	}

	pinned := []string{"node-a"}
	selected, softSkipped := s.filterProxies(request("user", transferSite), transferSite, pinned, nil, all, 10, false)
	if got := names(selected); len(got) != 1 || got[0] != "node-b" {
		t.Fatalf("a dial for the site was given %v, want only the node not ruled out", got)
	}
	if !softSkipped {
		t.Fatal("passing over the pinned node was not reported, so this site's dial would move the whole target's pin")
	}

	selected, _ = s.filterProxies(request("user", "youtube.com"), "youtube.com", pinned, nil, all, 10, false)
	if got := names(selected); len(got) != 1 || got[0] != "node-a" {
		t.Fatalf("a dial for another site was given %v, want the pinned node", got)
	}

	selected, _ = s.filterProxies(request("user", transferSite), transferSite, pinned, nil, all[:1], 10, false)
	if got := names(selected); len(got) != 1 || got[0] != "node-a" {
		t.Fatalf("with no other node the dial was given %v, want the ruled out node as the last resort", got)
	}
}
