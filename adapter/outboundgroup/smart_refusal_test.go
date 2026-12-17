package outboundgroup

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
)

const (
	refusalRule  = "RuleSet [Games]"
	refusalSite  = "steamdb.info"
	refusalOther = "epicgames.com"
)

// refusalTestProxy answers a status probe with what its site would: a firewall
// challenge, or the status the site serves that node.
type refusalTestProxy struct {
	strategyTestProxy
	delay      uint16
	challenged bool
	serves     int
	asked      *int
}

func (p refusalTestProxy) LastDelayForTestUrl(string) uint16 { return p.delay }

func (p refusalTestProxy) StatusProbe(context.Context, string) (*smart.ProbeResult, error) {
	*p.asked++
	if p.challenged {
		return &smart.ProbeResult{StatusCode: http.StatusForbidden, Header: http.Header{"Cf-Mitigated": {"challenge"}}}, nil
	}
	return &smart.ProbeResult{StatusCode: p.serves, Header: http.Header{}}, nil
}

// refusalGroup is a group of four members, nearest first, whose rule is pinned
// to node-a, with the site's connection and another site's both on that node.
//
// What a host was seen to refuse is kept per group for the process, so every
// group gets a name of its own. The probes themselves draw on the process's
// burst of ten, which the tests of this file stay within together: eight.
func refusalGroup(t *testing.T, sticky bool, challenged ...string) (s *Smart, asked map[string]*int, onSite, onOther *sweepTracker) {
	t.Helper()
	group := fmt.Sprintf("refusal-group-%d", capabilityTestSequence.Add(1))
	s = migrateGroup(t, group)
	s.sticky = sticky
	asked = make(map[string]*int)
	for i, name := range []string{"node-a", "node-b", "node-c", "node-d"} {
		asked[name] = new(int)
		s.providerProxies = append(s.providerProxies, refusalTestProxy{
			strategyTestProxy: strategyTestProxy{name: name, alive: true},
			delay:             uint16(100 + i),
			challenged:        slices.Contains(challenged, name),
			serves:            http.StatusNotFound,
			asked:             asked[name],
		})
	}
	s.providerVersions = []uint32{}

	s.adoptUnwrapWinner(&C.Metadata{UUID: "pin", SmartTarget: refusalRule, WildcardTarget: refusalSite}, s.providerProxies[0], s.store.UnwrapEpoch())
	onSite = newSweepTracker("site-on-a", refusalRule, "node-a", group).to(refusalSite)
	onOther = newSweepTracker("other-site-on-a", refusalRule, "node-a", group).to(refusalOther)
	joinSweepTrackers(t, onSite, onOther)
	return s, asked, onSite, onOther
}

func refusalClose() *C.Metadata {
	return &C.Metadata{UUID: "closed", Host: refusalSite, DstPort: 443, SmartTarget: refusalRule, WildcardTarget: refusalSite}
}

// probeClosed is what probeAfterClose does once the probe of the node that
// carried a short connection to the site has been answered with a refusal.
func (s *Smart) probeClosed(t *testing.T) {
	t.Helper()
	metadata := refusalClose()
	verdict := s.probeVerdict(s.providerProxies[0], metadata.Host)
	if verdict.Action != smart.VerdictRecord || verdict.Reason != smart.ReasonChallenge {
		t.Fatalf("the probe was read as %+v, want a challenge to record", verdict)
	}
	s.settleRefusal(s.providerProxies[0], metadata, verdict)
}

func (s *Smart) excludedFor(site, node string) bool {
	return s.excludedForConnection(node, &C.Metadata{SmartTarget: refusalRule, WildcardTarget: site})
}

// liuran001/mihomo#5. A site behind a firewall challenges a bare request
// whichever node carries it. Read as the node's fault, that ruled the node out
// for the whole rule and closed the rule's connections on it; the next node was
// challenged the same, and nine nodes went in two minutes with every other
// site's connections along with them -- and with the exit a browser had just
// passed the challenge on. Asked first, the other nodes show the refusal to be
// the site's: it is held back and nothing else changes.
func TestASiteThatChallengesEveryNodeRulesNoneOut(t *testing.T) {
	s, asked, onSite, onOther := refusalGroup(t, false, "node-a", "node-b", "node-c", "node-d")
	// the whole way, from the close of a connection that downloaded next to nothing
	s.probeAfterClose(refusalClose(), s.providerProxies[0], true)
	s.settle(t)

	if *asked["node-a"] != 1 {
		t.Fatalf("the node that carried the connection was probed %d times, want once", *asked["node-a"])
	}
	if onSite.closed || onOther.closed {
		t.Fatalf("connections were closed for a site that challenges every node (site=%v, other=%v)", onSite.closed, onOther.closed)
	}
	for name := range asked {
		if s.excludedFor(refusalSite, name) {
			t.Fatalf("%s is ruled out for a site that challenges every node", name)
		}
	}
	if names, _ := s.store.GetUnwrapResult(s.Name(), s.configName, refusalRule); !slices.Equal(names, []string{"node-a"}) {
		t.Fatalf("the rule is pinned to %v, want it left on node-a", names)
	}
	if !smart.HostBackedOff(s.configName, s.Name(), refusalSite) {
		t.Fatal("the site is not held back, so the next short connection asks all over again")
	}
	if *asked["node-b"] != 1 || *asked["node-c"] != 1 || *asked["node-d"] != 0 {
		t.Fatalf("asked node-b %d, node-c %d, node-d %d times, want the two nearest once each",
			*asked["node-b"], *asked["node-c"], *asked["node-d"])
	}
	if decisions := s.Decisions(); len(decisions) != 1 || decisions[0].Kind != smart.DecisionSiteRefusal || decisions[0].Target != refusalSite || decisions[0].Closed != 0 {
		t.Fatalf("recorded decisions %+v, want the one finding about the site", decisions)
	}
}

// A node the site refuses while it answers another one is at fault, for that
// site. The site's connections leave it, unless the group is sticky; the rule's
// other sites were not asked, so they keep the node, their connections and the
// rule's pin.
func TestANodeRefusedAloneLosesTheSiteAndNothingElse(t *testing.T) {
	s, asked, onSite, onOther := refusalGroup(t, false, "node-a")
	s.probeClosed(t)

	if !s.excludedFor(refusalSite, "node-a") {
		t.Fatal("the refused node is still dialed for the site")
	}
	if s.excludedFor(refusalOther, "node-a") || s.ruleExcluded(refusalRule, "node-a") {
		t.Fatal("one site's refusal ruled the node out for the rule's other sites")
	}
	if !onSite.closed {
		t.Fatal("the site's connection was left on the node the site refuses")
	}
	if onOther.closed {
		t.Fatal("another site's connection was closed for this site's refusal")
	}
	if names, _ := s.store.GetUnwrapResult(s.Name(), s.configName, refusalRule); !slices.Equal(names, []string{"node-a"}) {
		t.Fatalf("the rule is pinned to %v, want it left on node-a", names)
	}
	if smart.HostBackedOff(s.configName, s.Name(), refusalSite) {
		t.Fatal("a site that answers is held back")
	}
	if *asked["node-b"] != 1 || *asked["node-c"] != 0 {
		t.Fatalf("asked node-b %d and node-c %d times, want to stop at the first answer", *asked["node-b"], *asked["node-c"])
	}
	if decisions := s.Decisions(); len(decisions) != 1 || decisions[0].Kind != smart.DecisionDegraded ||
		decisions[0].Target != refusalSite || decisions[0].From != "node-a" || decisions[0].Closed != 1 {
		t.Fatalf("recorded decisions %+v, want node-a ruled out for the site with its one connection closed", decisions)
	}
}

// A node that was asked on the way and refused like the first is ruled out with
// it: it is where the site's dials would have gone next. A redirect is no page,
// but the site serves it to the node it does not refuse, which is the contrast.
// A sticky group rules out the same and closes nothing for it.
func TestANodeRefusedOnTheWayToAnAnswerIsRuledOutToo(t *testing.T) {
	s, asked, onSite, _ := refusalGroup(t, true, "node-a", "node-b")
	redirected := s.providerProxies[2].(refusalTestProxy)
	redirected.serves = http.StatusMovedPermanently
	s.providerProxies[2] = redirected
	s.probeClosed(t)

	if !s.excludedFor(refusalSite, "node-a") || !s.excludedFor(refusalSite, "node-b") {
		t.Fatalf("ruled out for the site: node-a=%v node-b=%v, want both, the site serves node-c",
			s.excludedFor(refusalSite, "node-a"), s.excludedFor(refusalSite, "node-b"))
	}
	if s.excludedFor(refusalSite, "node-c") || *asked["node-c"] != 1 {
		t.Fatalf("node-c was served and is ruled out=%v after being asked %d times", s.excludedFor(refusalSite, "node-c"), *asked["node-c"])
	}
	if smart.HostBackedOff(s.configName, s.Name(), refusalSite) {
		t.Fatal("a site that serves a node is held back")
	}
	if onSite.closed {
		t.Fatal("a sticky group closed the site's connection for a refusal")
	}
}

// Two refusals with nobody left to ask settle nothing either way: not enough to
// hold the site back, and no answer to blame the node by. The node keeps the
// site until there is one.
func TestARefusalWithNoAnswerToCompareLeavesTheNode(t *testing.T) {
	s, _, onSite, _ := refusalGroup(t, false, "node-a", "node-b")
	dead := s.providerProxies[2].(refusalTestProxy)
	dead.alive = false
	s.providerProxies = append(s.providerProxies[:2], dead)
	s.probeClosed(t)

	if onSite.closed || s.excludedFor(refusalSite, "node-a") || s.excludedFor(refusalSite, "node-b") {
		t.Fatal("a node was ruled out for the site with no node answered to compare it with")
	}
	if smart.HostBackedOff(s.configName, s.Name(), refusalSite) {
		t.Fatalf("the site is held back on fewer than %d refusals with a member left unasked", smart.HostRefusalWitnesses)
	}
}

// A group of two has nobody else to ask. Refused through both, the site would
// never reach the usual number of refusals and both nodes would be asked again
// on every short connection; every member there is settles it.
func TestAGroupRefusedThroughEveryMemberHoldsTheSiteBack(t *testing.T) {
	s, _, onSite, _ := refusalGroup(t, false, "node-a", "node-b")
	s.providerProxies = s.providerProxies[:2]
	s.probeClosed(t)

	if !smart.HostBackedOff(s.configName, s.Name(), refusalSite) {
		t.Fatal("the site is not held back after refusing every member of the group")
	}
	if onSite.closed || s.excludedFor(refusalSite, "node-a") || s.excludedFor(refusalSite, "node-b") {
		t.Fatal("a node was ruled out for a site that refuses every member")
	}
}
