package statistic

import (
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

// The megabyte is timed from the first byte of the run that completes it, and
// reported once.
func TestMegabyteTimerTimesOneRun(t *testing.T) {
	var timer megabyteTimer
	start := time.Now().UnixNano()
	step := int64(100 * time.Millisecond)

	for i := range int64(3) {
		if _, ok := timer.note(megabyteSize/4, start+i*step); ok {
			t.Fatalf("reported after %d quarters of a megabyte", i+1)
		}
	}
	took, ok := timer.note(megabyteSize/4, start+3*step)
	if !ok || took != time.Duration(3*step) {
		t.Fatalf("got %v, %v for a megabyte that took %v", took, ok, time.Duration(3*step))
	}
	if _, ok := timer.note(megabyteSize, start+4*step); ok {
		t.Fatal("a second megabyte was reported")
	}
}

// A pause ends the run. A connection that carries small answers minutes apart
// has not taken minutes over a megabyte, and what it downloads after the pause
// is timed from there.
func TestMegabyteTimerRestartsAfterAPause(t *testing.T) {
	var timer megabyteTimer
	start := time.Now().UnixNano()

	timer.note(megabyteSize-1, start)
	resumed := start + int64(megabyteRunGap)
	if _, ok := timer.note(megabyteSize/2, resumed); ok {
		t.Fatal("bytes from before a pause were counted into the megabyte after it")
	}
	took, ok := timer.note(megabyteSize/2, resumed+int64(200*time.Millisecond))
	if !ok || took != 200*time.Millisecond {
		t.Fatalf("got %v, %v, want the megabyte timed from the end of the pause", took, ok)
	}
}

// megabyteNetConn fills every read, so a megabyte takes a handful of them.
type megabyteNetConn struct{ trackerTestNetConn }

func (megabyteNetConn) Read(b []byte) (int, error) { return len(b), nil }

func downloadMegabytes(t *testing.T, manager *Manager, metadata *C.Metadata, megabytes int) {
	t.Helper()
	conn := &trackerTestConn{ExtendedConn: N.NewExtendedConn(megabyteNetConn{}), chain: C.Chain{uniqueTrackerTestName(t)}}
	tracker := NewTCPTracker(conn, manager, metadata, nil, 0, 0, false)
	defer tracker.Close()

	buffer := make([]byte, megabyteSize/8)
	for range megabytes * 8 {
		if _, err := tracker.Read(buffer); err != nil {
			t.Fatalf("read tracker: %v", err)
		}
	}
}

// The hook hears of a connection a smart group dialed once, when its megabyte
// is in, and of no other connection: nothing else has a site to measure it for.
func TestFirstMegabyteHookIsToldOncePerSmartConnection(t *testing.T) {
	manager := &Manager{}
	var told []Tracker
	manager.SetFirstMegabyteHook(func(tracker Tracker, took time.Duration) {
		if took <= 0 {
			t.Errorf("the megabyte took %v", took)
		}
		told = append(told, tracker)
	})

	downloadMegabytes(t, manager, &C.Metadata{}, 3)
	if len(told) != 0 {
		t.Fatal("the hook was told about a connection no smart group dialed")
	}

	smartDialed := &C.Metadata{WildcardTarget: "example.com"}
	downloadMegabytes(t, manager, smartDialed, 3)
	if len(told) != 1 {
		t.Fatalf("the hook was told %d times about one connection", len(told))
	}
	if told[0].Info().Metadata != smartDialed {
		t.Fatal("the hook was given another connection's tracker")
	}

	manager.SetFirstMegabyteHook(nil)
	downloadMegabytes(t, manager, &C.Metadata{WildcardTarget: "example.com"}, 3)
	if len(told) != 1 {
		t.Fatal("the hook was called after it was removed")
	}
}
