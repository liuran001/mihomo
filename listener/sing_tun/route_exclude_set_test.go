package sing_tun

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	P "github.com/metacubex/mihomo/constant/provider"

	tun "github.com/metacubex/sing-tun"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

type fakeCIDRStrategy struct{ set *netipx.IPSet }

func (s fakeCIDRStrategy) ToIpCidr() *netipx.IPSet { return s.set }

type fakeRuleSet struct {
	P.RuleProvider
	name     string
	strategy any
}

func (s fakeRuleSet) Name() string  { return s.name }
func (s fakeRuleSet) Strategy() any { return s.strategy }

func cidrRuleSet(t *testing.T, name string, prefixes ...string) fakeRuleSet {
	t.Helper()
	var builder netipx.IPSetBuilder
	for _, prefix := range prefixes {
		builder.AddPrefix(netip.MustParsePrefix(prefix))
	}
	set, err := builder.IPSet()
	require.NoError(t, err)
	return fakeRuleSet{name: name, strategy: fakeCIDRStrategy{set}}
}

// fakeRouteTable holds the routes of the device. After every single change it
// checks that the addresses in always are still routed to the device.
type fakeRouteTable struct {
	t       *testing.T
	routes  map[netip.Prefix]struct{}
	always  []string
	changes int
	failAdd int // fail the n-th Add from now, 0 never
	onAdd   func()
}

var errAddRoute = errors.New("add failed")

func (r *fakeRouteTable) Add(prefix netip.Prefix) error {
	if r.onAdd != nil {
		r.onAdd()
	}
	if r.failAdd > 0 {
		if r.failAdd--; r.failAdd == 0 {
			return errAddRoute
		}
	}
	require.NotContains(r.t, r.routes, prefix)
	r.routes[prefix] = struct{}{}
	r.check()
	return nil
}

func (r *fakeRouteTable) Delete(prefix netip.Prefix) error {
	require.Contains(r.t, r.routes, prefix)
	delete(r.routes, prefix)
	r.check()
	return nil
}

func (r *fakeRouteTable) check() {
	r.changes++
	for _, addr := range r.always {
		require.True(r.t, r.routed(addr), "%s left the device after change %d", addr, r.changes)
	}
}

func (r *fakeRouteTable) routed(addr string) bool {
	for prefix := range r.routes {
		if prefix.Contains(netip.MustParseAddr(addr)) {
			return true
		}
	}
	return false
}

func newTestExcluder(t *testing.T, options tun.Options) (*routeExcluder, *fakeRouteTable) {
	t.Helper()
	options.AutoRoute = true
	options.Inet4Address = []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}
	options.Inet6Address = []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")}
	ranges, err := options.BuildAutoRouteRanges(false)
	require.NoError(t, err)
	table := &fakeRouteTable{t: t, routes: make(map[netip.Prefix]struct{})}
	for _, prefix := range ranges {
		table.routes[prefix.Masked()] = struct{}{}
	}
	excluder, err := newRouteExcluder(options, table)
	require.NoError(t, err)
	return excluder, table
}

func TestRouteExcluderFollowsRuleSets(t *testing.T) {
	excluder, table := newTestExcluder(t, tun.Options{
		Inet4RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	})
	table.always = []string{"8.8.8.8", "2606:4700::1", "1.0.3.255"}

	excluder.Set(cidrRuleSet(t, "a", "1.0.1.0/24", "2400:3200::/32"))
	excluder.Set(cidrRuleSet(t, "b", "1.0.2.0/24"))
	require.NoError(t, excluder.Apply())
	for _, addr := range []string{"1.0.1.1", "1.0.2.1", "2400:3200::1", "203.0.113.1"} {
		require.False(t, table.routed(addr), addr)
	}

	// Only the set that changed is replaced; the static exclusion stays.
	excluder.Set(cidrRuleSet(t, "a", "1.0.8.0/24"))
	require.NoError(t, excluder.Apply())
	for _, addr := range []string{"1.0.8.1", "1.0.2.1", "203.0.113.1"} {
		require.False(t, table.routed(addr), addr)
	}
	for _, addr := range []string{"1.0.1.1", "2400:3200::1"} {
		require.True(t, table.routed(addr), addr)
	}

	// Nothing to do when a set is reloaded without a change.
	changes := table.changes
	excluder.Set(cidrRuleSet(t, "a", "1.0.8.0/24"))
	require.NoError(t, excluder.Apply())
	require.Equal(t, changes, table.changes)

	excluder.Set(cidrRuleSet(t, "a"))
	excluder.Set(fakeRuleSet{name: "b", strategy: fakeCIDRStrategy{nil}})
	require.NoError(t, excluder.Apply())
	require.True(t, table.routed("1.0.2.1"))
	require.False(t, table.routed("203.0.113.1"))
}

func TestRouteExcluderIgnoresRuleSetWithoutCIDR(t *testing.T) {
	excluder, table := newTestExcluder(t, tun.Options{})
	excluder.Set(fakeRuleSet{name: "domain", strategy: struct{}{}})
	require.NoError(t, excluder.Apply())
	require.Zero(t, table.changes)
}

func TestRouteExcluderKeepsDeviceAddresses(t *testing.T) {
	previous4, previous6 := resolver.FakeIPRanges()
	t.Cleanup(func() { resolver.StoreFakeIPRanges(previous4, previous6) })
	resolver.StoreFakeIPRanges(netip.MustParsePrefix("198.19.0.0/16"), netip.Prefix{})

	excluder, table := newTestExcluder(t, tun.Options{})
	table.always = []string{"198.18.0.2", "198.19.200.1", "fdfe:dcba:9876::2"}
	excluder.Set(cidrRuleSet(t, "private", "198.18.0.0/15", "10.0.0.0/8", "fc00::/7"))
	require.NoError(t, excluder.Apply())
	for _, addr := range []string{"10.0.0.1", "198.18.1.1", "fc00::1"} {
		require.False(t, table.routed(addr), addr)
	}
}

func TestRouteExcluderFailureKeepsPreviousRoutes(t *testing.T) {
	excluder, table := newTestExcluder(t, tun.Options{})
	table.always = []string{"1.0.1.1", "8.8.8.8", "2606:4700::1"}
	before := make(map[netip.Prefix]struct{})
	for prefix := range table.routes {
		before[prefix] = struct{}{}
	}

	excluder.Set(cidrRuleSet(t, "a", "1.0.1.0/24"))
	table.failAdd = 5
	require.ErrorIs(t, excluder.Apply(), errAddRoute)
	require.Equal(t, before, table.routes)

	// The same content is applied by the next attempt.
	table.always = table.always[1:]
	require.NoError(t, excluder.Apply())
	require.False(t, table.routed("1.0.1.1"))
}

func TestRouteExcluderCloseStopsChange(t *testing.T) {
	excluder, table := newTestExcluder(t, tun.Options{})
	closed := make(chan struct{})
	var adds int
	table.onAdd = func() {
		if adds++; adds == 3 {
			go func() {
				_ = excluder.Close()
				close(closed)
			}()
			<-excluder.ctx.Done()
			select {
			case <-closed:
				t.Error("Close returned while a route was being added")
			default:
			}
		}
	}
	excluder.Set(cidrRuleSet(t, "a", "1.0.1.0/24"))
	require.NoError(t, excluder.Apply())
	<-closed
	require.Equal(t, 3, adds)

	excluder.Set(cidrRuleSet(t, "a", "1.0.2.0/24"))
	require.NoError(t, excluder.Apply())
	require.Equal(t, 3, adds)
}
