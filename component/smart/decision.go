package smart

import (
	"sync"
	"time"
)

// What a Decision records.
const (
	// DecisionMoved: the target settled on another node.
	DecisionMoved = "moved"
	// DecisionDegraded: a node was ruled out for the target by a failure.
	DecisionDegraded = "degraded"
	// DecisionSlowTransfer: a node was ruled out for a site for delivering it slowly.
	DecisionSlowTransfer = "slow-transfer"
	// DecisionSiteSlow: a site turned out as slow through a second node, and
	// the node ruled out for it was released.
	DecisionSiteSlow = "site-slow"
	// DecisionSiteRefusal: a site refused node after node, so the refusal is
	// its own and no node was ruled out for it.
	DecisionSiteRefusal = "site-refusal"
)

const decisionLogSize = 128

// Decision is one time a group changed where a target's traffic goes, and why.
type Decision struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Target string    `json:"target"`
	From   string    `json:"from,omitempty"`
	To     string    `json:"to,omitempty"`
	// Closed counts the live connections the group closed so they would redial.
	Closed int    `json:"closed"`
	Detail string `json:"detail,omitempty"`
}

// DecisionLog keeps a group's most recent decisions. It is ready to use as its
// zero value.
type DecisionLog struct {
	mu      sync.Mutex
	entries [decisionLogSize]Decision
	next    int
	count   int
}

// Record keeps decision, unless it only repeats the one before it and closed
// nothing: a node that keeps failing a target it is already ruled out for would
// otherwise fill the log with one line and push everything else out of it.
func (l *DecisionLog) Record(decision Decision) {
	l.mu.Lock()
	if l.count > 0 && decision.Closed == 0 {
		last := &l.entries[(l.next-1+decisionLogSize)%decisionLogSize]
		if last.Kind == decision.Kind && last.Target == decision.Target && last.From == decision.From && last.To == decision.To {
			l.mu.Unlock()
			return
		}
	}
	l.entries[l.next] = decision
	l.next = (l.next + 1) % decisionLogSize
	if l.count < decisionLogSize {
		l.count++
	}
	l.mu.Unlock()
}

// Recent returns the kept decisions, newest first.
func (l *DecisionLog) Recent() []Decision {
	l.mu.Lock()
	defer l.mu.Unlock()

	recent := make([]Decision, l.count)
	for i := range recent {
		recent[i] = l.entries[(l.next-1-i+decisionLogSize)%decisionLogSize]
	}
	return recent
}
