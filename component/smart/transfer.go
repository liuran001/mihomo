package smart

import (
	"sync"
	"sync/atomic"
	"time"
)

// A node can answer quickly and still deliver slowly, for example when its
// server limits its rate at busy hours. Latency and connect time do not see
// that, and a weight is only updated when a connection ends, so a stream that
// never ends is never held against the node carrying it.
//
// TransferWatch judges the delivery itself: how long a node takes over the
// first megabyte of a download from a site, against the fastest the same site
// has been within the last day. It needs that earlier, faster sample, so a node
// that has always been slow for a site is not found this way.
const (
	// A sample this many times the site's best is slow.
	transferSlowFactor = 4
	// Under this a megabyte arrives fast enough whatever the best was. It also
	// keeps the ramp of a fresh connection over a long path from counting as a
	// slow node: seven round trips of 300ms are already two seconds.
	transferSlowFloor = 3 * time.Second
	// Consecutive slow samples before the node is ruled out for the site. One
	// slow megabyte is one slow megabyte.
	transferSlowStrikes = 3
	// How long a ruling keeps the node off the site.
	transferNodeTTL = time.Hour
	// How long strikes are remembered. It outlasts the ruling, which leaves the
	// node on probation once the ruling lapses: one more slow sample rules it
	// out again instead of the site sitting through three.
	transferStrikeTTL = 2 * transferNodeTTL
	transferBestTTL   = 24 * time.Hour
	transferSiteLimit = 2048
)

// TransferVerdict is what one sample changed.
type TransferVerdict int

const (
	// TransferFine changed nothing a dial would notice.
	TransferFine TransferVerdict = iota
	// TransferNodeSlow ruled the node out for the site.
	TransferNodeSlow
	// TransferSiteSlow found the site as slow through a second node, so the
	// site is slow and the node ruled out for it is released.
	TransferSiteSlow
)

// TransferWatch is ready to use as its zero value.
type TransferWatch struct {
	// ruledUntil is when the latest ruling lapses, in Unix nanoseconds. Every
	// dial asks for the ruled out nodes and nearly none has any, so the answer
	// to that costs one load instead of the lock.
	ruledUntil atomic.Int64

	mu    sync.RWMutex
	sites map[string]*transferSite
}

type transferSite struct {
	best   time.Duration
	bestAt time.Time
	used   time.Time
	nodes  map[string]*transferNode
}

type transferNode struct {
	strikes  int
	struckAt time.Time
	until    time.Time
}

// Note records that node took took to deliver the first megabyte of a download
// from site, and returns what that changed together with the site's best before
// this sample, zero when there was none.
func (w *TransferWatch) Note(site, node string, took time.Duration, now time.Time) (TransferVerdict, time.Duration) {
	if site == "" || node == "" || took <= 0 {
		return TransferFine, 0
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	st := w.site(site, now)
	best := st.best
	if now.Sub(st.bestAt) > transferBestTTL {
		best = 0
	}
	if best == 0 || took < best {
		st.best, st.bestAt = took, now
	}

	if best == 0 || took < transferSlowFloor || took < transferSlowFactor*best {
		// Delivered at the site's pace: whatever was held against the node is over.
		delete(st.nodes, node)
		return TransferFine, best
	}

	for other, state := range st.nodes {
		if other != node && state.until.After(now) {
			// The site moved off other for being slow and is as slow here. That
			// is the site, and its pace now is the pace to measure against.
			clear(st.nodes)
			st.best, st.bestAt = took, now
			return TransferSiteSlow, best
		}
	}

	state := st.nodes[node]
	if state == nil {
		if st.nodes == nil {
			st.nodes = make(map[string]*transferNode)
		}
		state = &transferNode{}
		st.nodes[node] = state
	}
	if state.until.After(now) {
		// Already ruled out; a connection opened before the ruling is still reporting.
		return TransferFine, best
	}
	if now.Sub(state.struckAt) > transferStrikeTTL {
		state.strikes = 0
	}
	state.strikes++
	state.struckAt = now
	if state.strikes < transferSlowStrikes {
		return TransferFine, best
	}
	state.strikes = transferSlowStrikes - 1
	state.until = now.Add(transferNodeTTL)
	w.ruledUntil.Store(state.until.UnixNano())
	return TransferNodeSlow, best
}

// SlowNodes returns the nodes ruled out for site, nil when there are none,
// which is nearly always.
func (w *TransferWatch) SlowNodes(site string, now time.Time) map[string]bool {
	if w.ruledUntil.Load() <= now.UnixNano() {
		return nil
	}
	w.mu.RLock()
	defer w.mu.RUnlock()

	var slow map[string]bool
	if st := w.sites[site]; st != nil {
		for node, state := range st.nodes {
			if state.until.After(now) {
				if slow == nil {
					slow = make(map[string]bool)
				}
				slow[node] = true
			}
		}
	}
	return slow
}

// Slow reports whether node is ruled out for site.
func (w *TransferWatch) Slow(site, node string, now time.Time) bool {
	if w.ruledUntil.Load() <= now.UnixNano() {
		return false
	}
	w.mu.RLock()
	defer w.mu.RUnlock()

	if st := w.sites[site]; st != nil {
		if state := st.nodes[node]; state != nil {
			return state.until.After(now)
		}
	}
	return false
}

func (w *TransferWatch) site(site string, now time.Time) *transferSite {
	if st := w.sites[site]; st != nil {
		st.used = now
		return st
	}
	if w.sites == nil {
		w.sites = make(map[string]*transferSite)
	}
	if len(w.sites) >= transferSiteLimit {
		// Drops the least recently used eighth by age rather than the single
		// oldest, so a full table is scanned once for many inserts, not on
		// every one of them: this runs on a connection's read path.
		oldest := now
		for _, st := range w.sites {
			if st.used.Before(oldest) {
				oldest = st.used
			}
		}
		cutoff := oldest.Add(now.Sub(oldest) / 8)
		for name, st := range w.sites {
			if !st.used.After(cutoff) {
				delete(w.sites, name)
			}
		}
	}
	st := &transferSite{used: now}
	w.sites[site] = st
	return st
}
