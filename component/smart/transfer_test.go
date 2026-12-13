package smart

import (
	"fmt"
	"testing"
	"time"
)

const (
	transferTestSite = "googlevideo.com"
	transferFast     = 500 * time.Millisecond
	transferSlow     = 10 * time.Second
)

// ruleOut gives site a fast baseline through fastNode and then enough slow
// samples through slowNode to have it ruled out, returning the time after.
func ruleOut(t *testing.T, w *TransferWatch, slowNode, fastNode string, now time.Time) time.Time {
	t.Helper()
	w.Note(transferTestSite, fastNode, transferFast, now)
	for strike := 1; strike <= transferSlowStrikes; strike++ {
		now = now.Add(time.Minute)
		verdict, best := w.Note(transferTestSite, slowNode, transferSlow, now)
		if best != transferFast {
			t.Fatalf("strike %d was measured against %v, want the site's best %v", strike, best, transferFast)
		}
		if want := strike == transferSlowStrikes; (verdict == TransferNodeSlow) != want {
			t.Fatalf("strike %d of %d returned verdict %d", strike, transferSlowStrikes, verdict)
		}
	}
	return now
}

// A node that keeps taking several times longer than the site has been is ruled
// out for that site, and for that site alone.
func TestTransferWatchRulesOutANodeThatKeepsDeliveringSlowly(t *testing.T) {
	var w TransferWatch
	now := ruleOut(t, &w, "slow", "fast", time.Now())

	if !w.Slow(transferTestSite, "slow", now) {
		t.Fatal("the node was not ruled out after its last strike")
	}
	if slow := w.SlowNodes(transferTestSite, now); len(slow) != 1 || !slow["slow"] {
		t.Fatalf("the site's ruled out nodes are %v, want only the slow one", slow)
	}
	if w.Slow(transferTestSite, "fast", now) || w.Slow("example.com", "slow", now) {
		t.Fatal("the ruling reached a node or a site it was not made for")
	}
	if w.SlowNodes("example.com", now) != nil {
		t.Fatal("a site with nothing ruled out did not return nil")
	}
}

// Slowness is only ever relative to what the site has shown it can do: without
// an earlier sample there is nothing to be slow against, a sample under the
// floor is fast enough whatever the best was, and one within a few times the
// best is the site's own pace.
func TestTransferWatchNeedsAFasterSampleToCallANodeSlow(t *testing.T) {
	for _, testCase := range []struct {
		name string
		best time.Duration
		took time.Duration
	}{
		{"no earlier sample", 0, transferSlow},
		{"under the floor", 100 * time.Millisecond, transferSlowFloor - time.Millisecond},
		{"within the site's pace", 5 * time.Second, 19 * time.Second},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var w TransferWatch
			now := time.Now()
			if testCase.best > 0 {
				w.Note(transferTestSite, "fast", testCase.best, now)
			}
			for range transferSlowStrikes * 2 {
				now = now.Add(time.Minute)
				if verdict, _ := w.Note(transferTestSite, "node", testCase.took, now); verdict != TransferFine {
					t.Fatalf("verdict %d for a sample that is not slow", verdict)
				}
			}
			if w.Slow(transferTestSite, "node", now) {
				t.Fatal("the node was ruled out")
			}
		})
	}
}

// Strikes have to be consecutive. A megabyte delivered at the site's pace in
// between shows the node can still do it.
func TestTransferWatchAFastSampleClearsTheStrikes(t *testing.T) {
	var w TransferWatch
	now := time.Now()
	w.Note(transferTestSite, "fast", transferFast, now)

	for range transferSlowStrikes * 2 {
		for range transferSlowStrikes - 1 {
			now = now.Add(time.Minute)
			if verdict, _ := w.Note(transferTestSite, "node", transferSlow, now); verdict != TransferFine {
				t.Fatalf("verdict %d before the strikes were consecutive", verdict)
			}
		}
		now = now.Add(time.Minute)
		w.Note(transferTestSite, "node", transferFast*2, now)
	}
}

// When the site is as slow through the node it moved to, the site is slow: the
// first node is released, and the slow pace becomes what later samples are
// measured against, so neither node is ruled out for it again.
func TestTransferWatchBlamesTheSiteWhenASecondNodeIsAsSlow(t *testing.T) {
	var w TransferWatch
	now := ruleOut(t, &w, "first", "second", time.Now())

	now = now.Add(time.Minute)
	if verdict, _ := w.Note(transferTestSite, "second", transferSlow, now); verdict != TransferSiteSlow {
		t.Fatalf("verdict %d for a second node as slow as the one ruled out, want the site", verdict)
	}
	if w.SlowNodes(transferTestSite, now) != nil {
		t.Fatal("a node is still ruled out for a site that is slow by itself")
	}
	for _, node := range []string{"first", "second", "first", "second", "first", "second"} {
		now = now.Add(time.Minute)
		if verdict, best := w.Note(transferTestSite, node, transferSlow, now); verdict != TransferFine || best != transferSlow {
			t.Fatalf("node %q got verdict %d against a best of %v, want the site's slow pace to be the measure", node, verdict, best)
		}
	}
}

// A ruling lapses, and the node comes back on probation: it is dialed again,
// but one more slow megabyte rules it out without the site sitting through
// three. Left alone for longer, it starts from nothing.
func TestTransferWatchRulingLapsesIntoProbation(t *testing.T) {
	var w TransferWatch
	ruled := ruleOut(t, &w, "slow", "fast", time.Now())

	lapsed := ruled.Add(transferNodeTTL + time.Minute)
	if w.Slow(transferTestSite, "slow", lapsed) {
		t.Fatal("the ruling outlived its TTL")
	}
	if verdict, _ := w.Note(transferTestSite, "slow", transferSlow, lapsed); verdict != TransferNodeSlow {
		t.Fatalf("verdict %d for a slow sample on probation, want the node ruled out again", verdict)
	}

	forgotten := lapsed.Add(transferStrikeTTL + time.Minute)
	if verdict, _ := w.Note(transferTestSite, "slow", transferSlow, forgotten); verdict != TransferFine {
		t.Fatalf("verdict %d for the first slow sample after the strikes were forgotten", verdict)
	}
}

// A connection opened before the ruling can still report after it. That is
// neither a second ruling nor the second node the site is measured through.
func TestTransferWatchIgnoresLateSamplesFromTheRuledOutNode(t *testing.T) {
	var w TransferWatch
	now := ruleOut(t, &w, "slow", "fast", time.Now())

	now = now.Add(time.Minute)
	if verdict, _ := w.Note(transferTestSite, "slow", transferSlow, now); verdict != TransferFine {
		t.Fatalf("verdict %d for a late sample from the node already ruled out", verdict)
	}
	if !w.Slow(transferTestSite, "slow", now) {
		t.Fatal("a late sample released the node")
	}
}

// The best is the fastest of the last day. Older than that, it no longer says
// what the site can do, and the next sample starts over.
func TestTransferWatchForgetsABestOlderThanADay(t *testing.T) {
	var w TransferWatch
	now := time.Now()
	w.Note(transferTestSite, "fast", transferFast, now)

	now = now.Add(transferBestTTL + time.Minute)
	for range transferSlowStrikes {
		verdict, _ := w.Note(transferTestSite, "node", transferSlow, now)
		if verdict != TransferFine {
			t.Fatalf("verdict %d against a best that had expired", verdict)
		}
		now = now.Add(time.Minute)
	}
}

func TestTransferWatchBoundsTheSitesItRemembers(t *testing.T) {
	var w TransferWatch
	now := time.Now()
	for i := range transferSiteLimit + 64 {
		w.Note(fmt.Sprintf("site-%d.example", i), "node", transferFast, now.Add(time.Duration(i)*time.Second))
	}
	if len(w.sites) > transferSiteLimit {
		t.Fatalf("%d sites remembered, limit is %d", len(w.sites), transferSiteLimit)
	}
	if _, kept := w.sites[fmt.Sprintf("site-%d.example", transferSiteLimit+63)]; !kept {
		t.Fatal("the most recent site was evicted")
	}
}

func TestDecisionLogKeepsTheNewestDecisionsNewestFirst(t *testing.T) {
	var l DecisionLog
	if len(l.Recent()) != 0 {
		t.Fatal("an empty log returned decisions")
	}
	for i := range decisionLogSize + 3 {
		l.Record(Decision{Closed: i})
		// A repeat that closed nothing says nothing new and takes no slot.
		l.Record(Decision{})
	}
	recent := l.Recent()
	if len(recent) != decisionLogSize {
		t.Fatalf("%d decisions kept, want %d", len(recent), decisionLogSize)
	}
	for i, decision := range recent {
		if want := decisionLogSize + 2 - i; decision.Closed != want {
			t.Fatalf("position %d holds decision %d, want %d", i, decision.Closed, want)
		}
	}
}
