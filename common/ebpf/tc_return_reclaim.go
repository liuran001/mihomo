//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// tcReturnReleaseGrace is how long a released route normally stays. The
	// socket may still be retransmitting to a client that stopped answering,
	// and those segments are the only traffic that keeps the route in use, so
	// it has to outlast the first few retransmission timeouts.
	tcReturnReleaseGrace = 30 * time.Second
	// tcReturnPressureGrace applies once released routes hold a quarter of the
	// map. It still covers the FIN/ACK exchange; past that, room for new flows
	// is worth more than the tail of closed ones.
	tcReturnPressureGrace = 2 * time.Second
	tcReturnReclaimBudget = 8192
)

// returnReclaimPressureLocked reports whether released routes hold so much of
// the map that they have to leave early. The map does not evict: once it is
// full the programs drop the first packet of every new flow.
func (b *TCBackend) returnReclaimPressureLocked() bool {
	return uint64(len(b.returnReleased))*4 >= uint64(max(b.assignmentCapacity, 4))
}

func (b *TCBackend) signalReturnReclaimLocked() {
	if !b.returnReclaimPressureLocked() {
		return
	}
	select {
	case b.returnReclaimWake <- struct{}{}:
	default:
	}
}

// ReturnReclaimWake is signalled when released return routes should be
// reclaimed now rather than at the next regular pass.
func (b *TCBackend) ReturnReclaimWake() <-chan struct{} {
	if b == nil {
		return nil
	}
	return b.returnReclaimWake
}

// ReclaimReturnRoutes deletes the return routes whose last consumer released
// them and that no packet has used since for the release grace. SweepAssignments
// would find them too, but only after a whole idle timeout, in which short
// connections can fill the map. It reports whether another pass is needed soon.
func (b *TCBackend) ReclaimReturnRoutes() (removed uint32, pending bool, reclaimErr error) {
	if b == nil {
		return 0, false, errBackendClosed
	}
	b.access.RLock()
	defer b.access.RUnlock()
	if b.runtime == nil {
		return 0, false, errBackendClosed
	}
	if !b.isolation {
		return 0, false, nil
	}
	grace := uint64(tcReturnReleaseGrace)
	b.returnAccess.Lock()
	if b.returnReclaimPressureLocked() {
		grace = uint64(tcReturnPressureGrace)
	}
	now := monotonicNowNS()
	var expired []tcReturnReference
	for ref, released := range b.returnReleased {
		if len(expired) == tcReturnReclaimBudget {
			pending = true
			break
		}
		if quietFor(now, released) >= grace {
			expired = append(expired, ref)
		}
	}
	b.returnAccess.Unlock()
	for _, ref := range expired {
		deleted, err := b.reclaimReturnRoute(ref, grace)
		if err != nil {
			return removed, false, err
		}
		if deleted {
			removed++
		}
	}
	b.returnAccess.Lock()
	pending = pending || b.returnReclaimPressureLocked()
	b.returnAccess.Unlock()
	return removed, pending, nil
}

func (b *TCBackend) reclaimReturnRoute(ref tcReturnReference, grace uint64) (bool, error) {
	// The reference lock is taken per route, so that a pass over a full map does
	// not hold up connections acquiring theirs.
	b.returnAccess.Lock()
	defer b.returnAccess.Unlock()
	if b.returnReferences[ref] != 0 {
		// Someone uses it again and will release it again.
		delete(b.returnReleased, ref)
		return false, nil
	}
	returnMap := b.runtime.maps["tc_return"]
	if returnMap == nil {
		return false, errBackendClosed
	}
	var current tcReturnValue
	if err := returnMap.Lookup(&ref.key, &current); err != nil && !errors.Is(err, unix.ENOENT) {
		return false, err
	} else if err != nil || current.Generation != ref.generation {
		delete(b.returnReleased, ref)
		return false, nil
	}
	if quietFor(monotonicNowNS(), current.LastSeenNS) < grace {
		b.returnReleased[ref] = current.LastSeenNS
		return false, nil
	}
	if err := returnMap.Delete(&ref.key); err != nil && !errors.Is(err, unix.ENOENT) {
		return false, err
	}
	delete(b.returnReleased, ref)
	return true, nil
}

// quietFor is the time since a kernel timestamp, which another CPU may have
// taken a moment after now.
func quietFor(now, since uint64) uint64 { return now - min(now, since) }
