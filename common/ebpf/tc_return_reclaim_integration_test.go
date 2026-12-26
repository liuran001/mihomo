//go:build with_ebpf && linux && ebpf_integration

package ebpf

import (
	"errors"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestTCReturnRouteReclaimIntegration(t *testing.T) {
	requireEBPFIntegration(t, "reclaim released TC return routes before the idle timeout")
	const capacity = 16
	b := newTestAssignmentBackend(t)
	returnMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.Hash, KeySize: 44, ValueSize: uint32(unsafe.Sizeof(tcReturnValue{})), MaxEntries: capacity})
	if err != nil {
		t.Fatal(err)
	}
	defer returnMap.Close()
	b.runtime.maps["tc_return"] = returnMap
	b.assignmentCapacity = capacity
	b.isolation = true
	b.returnReclaimWake = make(chan struct{}, 1)

	source, destination := netip.MustParseAddrPort("192.0.2.2:41000"), netip.MustParseAddrPort("203.0.113.10:443")
	acquire := func(index int, lastSeen uint64) (tcAssignKey, TCReturnHandle) {
		t.Helper()
		client := netip.AddrPortFrom(source.Addr(), source.Port()+uint16(index))
		key, err := makeTCAssignKey(ProtocolTCP, destination, client, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err = returnMap.Put(key, tcReturnValue{LastSeenNS: lastSeen, Generation: uint64(100 + index), InterfaceIndex: 7}); err != nil {
			t.Fatal(err)
		}
		handle, err := b.AcquireReturnRoute(ProtocolTCP, client, destination)
		if err != nil {
			t.Fatal(err)
		}
		return key, handle
	}
	present := func(key tcAssignKey) bool {
		t.Helper()
		var value tcReturnValue
		err := returnMap.Lookup(key, &value)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			t.Fatal(err)
		}
		return err == nil
	}
	reclaim := func(wantRemoved uint32, wantPending bool) {
		t.Helper()
		removed, pending, err := b.ReclaimReturnRoutes()
		if err != nil || removed != wantRemoved || pending != wantPending {
			t.Fatalf("reclaim: removed=%d pending=%v err=%v, want %d %v", removed, pending, err, wantRemoved, wantPending)
		}
	}
	released := func(handle TCReturnHandle, ago time.Duration) {
		b.returnReleased[handle.reference] = monotonicNowNS() - uint64(ago)
	}
	quiet := monotonicNowNS() - uint64(5*time.Second)

	// Without pressure a route outlasts the short grace, and only it.
	firstKey, first := acquire(0, quiet)
	first.Release()
	select {
	case <-b.ReturnReclaimWake():
		t.Fatal("one released route woke the janitor")
	default:
	}
	released(first, 5*time.Second)
	reclaim(0, false)
	if !present(firstKey) {
		t.Fatal("route reclaimed within its grace")
	}

	// A quarter of the map waiting for release shortens the grace.
	heldKey, held := acquire(1, quiet)
	usedKey, used := acquire(2, monotonicNowNS())
	replacedKey, replaced := acquire(3, quiet)
	used.Release()
	released(used, 5*time.Second)
	replaced.Release()
	released(replaced, 5*time.Second)
	if err = returnMap.Put(replacedKey, tcReturnValue{LastSeenNS: quiet, Generation: 999, InterfaceIndex: 7}); err != nil {
		t.Fatal(err)
	}
	lastKey, last := acquire(4, quiet)
	last.Release()
	select {
	case <-b.ReturnReclaimWake():
	default:
		t.Fatal("released routes at a quarter of the map did not wake the janitor")
	}
	// first goes, last is within the short grace, used still sees packets, and
	// the replaced route belongs to a newer flow.
	reclaim(1, false)
	if present(firstKey) || !present(heldKey) || !present(usedKey) || !present(replacedKey) || !present(lastKey) {
		t.Fatal("reclaimed the wrong routes")
	}
	if _, waiting := b.returnReleased[replaced.reference]; waiting || len(b.returnReleased) != 2 {
		t.Fatalf("released routes left to reclaim: %d", len(b.returnReleased))
	}
	held.Release()
}
