package smart

import (
	"sync"
	"time"
)

// A node can accept a connection and then close it without passing on a single
// byte, for example when its provider blocks the destination port. The dial
// succeeded and an EOF is no transfer error, so nothing else sees a failure.
//
// UnansweredWatch counts such closes in a row, per node, site and port. The
// port is part of the key because that is what gets blocked: a node that serves
// a site's web pages says nothing about its mail port.
const (
	// One unanswered close is as likely the destination's own doing.
	unansweredStrikes = 3
	// How long strikes are remembered, long enough for a client that retries
	// only every few minutes.
	unansweredStrikeTTL = time.Hour
	unansweredLimit     = 2048

	// UnansweredTTL is how long a ruling keeps the node off the site.
	UnansweredTTL = time.Hour
)

type unansweredKey struct {
	site, node string
	port       uint16
}

type unansweredState struct {
	strikes  int
	struckAt time.Time
}

// UnansweredWatch is ready to use as its zero value.
type UnansweredWatch struct {
	mu     sync.Mutex
	states map[unansweredKey]unansweredState
}

// NoteUnanswered records a connection node closed without an answer and reports
// whether that rules the node out for the site. The count starts over then.
func (w *UnansweredWatch) NoteUnanswered(site, node string, port uint16, now time.Time) bool {
	if site == "" || node == "" {
		return false
	}
	key := unansweredKey{site: site, node: node, port: port}

	w.mu.Lock()
	defer w.mu.Unlock()

	state := w.states[key]
	if now.Sub(state.struckAt) > unansweredStrikeTTL {
		state.strikes = 0
	}
	state.strikes++
	state.struckAt = now
	if state.strikes >= unansweredStrikes {
		delete(w.states, key)
		return true
	}
	if w.states == nil {
		w.states = make(map[unansweredKey]unansweredState)
	}
	if _, known := w.states[key]; !known && len(w.states) >= unansweredLimit {
		w.evictLocked(now)
	}
	w.states[key] = state
	return false
}

// NoteAnswered forgets the strikes against node: the destination answered.
func (w *UnansweredWatch) NoteAnswered(site, node string, port uint16) {
	w.mu.Lock()
	delete(w.states, unansweredKey{site: site, node: node, port: port})
	w.mu.Unlock()
}

// evictLocked makes room by dropping what has expired, or the oldest entry when
// nothing has.
func (w *UnansweredWatch) evictLocked(now time.Time) {
	var oldest unansweredKey
	var oldestAt time.Time
	for key, state := range w.states {
		if now.Sub(state.struckAt) > unansweredStrikeTTL {
			delete(w.states, key)
			continue
		}
		if oldestAt.IsZero() || state.struckAt.Before(oldestAt) {
			oldest, oldestAt = key, state.struckAt
		}
	}
	if len(w.states) >= unansweredLimit {
		delete(w.states, oldest)
	}
}
