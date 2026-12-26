package sing_tun

import (
	"context"
	"net/netip"
	"sync"

	"github.com/metacubex/mihomo/component/resolver"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	tun "github.com/metacubex/sing-tun"
	E "github.com/metacubex/sing/common/exceptions"

	"go4.org/netipx"
)

// routeTable edits the routes that point at one TUN device.
type routeTable interface {
	Add(prefix netip.Prefix) error
	Delete(prefix netip.Prefix) error
}

// routeExcluder keeps the addresses of route-exclude-address-set off the auto
// routes of a running device, on the platforms where auto-redirect cannot do it
// in the firewall.
//
// Rule sets load after the device is up and change while it runs, so the
// exclusion cannot be part of the options the device is created with. The
// device starts with its ordinary routes, and each change of a rule set turns
// them into the ranges sing-tun itself would have installed had the addresses
// been listed in route-exclude-address. Only routes of the TUN device are ever
// touched: nothing has to follow the physical gateway around, and the system
// removes them together with the device even when the process is killed.
type routeExcluder struct {
	ctx         context.Context
	cancel      context.CancelFunc
	routes      routeTable
	routeRanges func(exclude []netip.Prefix) ([]netip.Prefix, error)
	// tunAddress must stay on the routes whatever the rule sets say.
	tunAddress []netip.Prefix

	setAccess sync.Mutex
	sets      map[string]*netipx.IPSet
	version   uint64

	// applyAccess is held while routes are changed. It is separate from
	// setAccess so that rule sets loading together are folded into one change.
	applyAccess    sync.Mutex
	appliedVersion uint64
	installed      map[netip.Prefix]struct{}
}

func newRouteExcluder(options tun.Options, routes routeTable) (*routeExcluder, error) {
	e := &routeExcluder{
		routes: routes,
		routeRanges: func(exclude []netip.Prefix) ([]netip.Prefix, error) {
			// options is a copy, but its slices still share memory with the
			// options the device was created with.
			options := options
			inet4 := append([]netip.Prefix(nil), options.Inet4RouteExcludeAddress...)
			inet6 := append([]netip.Prefix(nil), options.Inet6RouteExcludeAddress...)
			for _, prefix := range exclude {
				if prefix.Addr().Is4() {
					inet4 = append(inet4, prefix)
				} else {
					inet6 = append(inet6, prefix)
				}
			}
			options.Inet4RouteExcludeAddress = inet4
			options.Inet6RouteExcludeAddress = inet6
			return options.BuildAutoRouteRanges(false)
		},
		sets:      make(map[string]*netipx.IPSet),
		installed: make(map[netip.Prefix]struct{}),
	}
	e.tunAddress = append(e.tunAddress, options.Inet4Address...)
	e.tunAddress = append(e.tunAddress, options.Inet6Address...)
	ranges, err := e.routeRanges(nil)
	if err != nil {
		return nil, err
	}
	for _, prefix := range ranges {
		e.installed[prefix.Masked()] = struct{}{}
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	return e, nil
}

// Set records the current content of a rule set. Call Apply to act on it.
func (e *routeExcluder) Set(ruleProvider P.RuleProvider) {
	rp, ok := ruleProvider.Strategy().(toIpCidr)
	if !ok {
		log.Warnln("[TUN] route-exclude-address-set: rule-set %s has no IP CIDR and is ignored", ruleProvider.Name())
		return
	}
	e.setAccess.Lock()
	defer e.setAccess.Unlock()
	e.sets[ruleProvider.Name()] = rp.ToIpCidr()
	e.version++
}

func (e *routeExcluder) excluded() (prefixes []netip.Prefix, version uint64, err error) {
	e.setAccess.Lock()
	defer e.setAccess.Unlock()
	var builder netipx.IPSetBuilder
	for _, set := range e.sets {
		if set != nil {
			builder.AddSet(set)
		}
	}
	// Lists of reserved addresses usually contain the fake-ip range. Those
	// addresses only mean something to this device.
	fakeIPv4, fakeIPv6 := resolver.FakeIPRanges()
	removePrefix(&builder, fakeIPv4, fakeIPv6)
	removePrefix(&builder, e.tunAddress...)
	set, err := builder.IPSet()
	if err != nil {
		return nil, 0, err
	}
	return set.Prefixes(), e.version, nil
}

// Apply brings the routes in line with the recorded rule sets.
func (e *routeExcluder) Apply() error {
	e.applyAccess.Lock()
	defer e.applyAccess.Unlock()
	if e.ctx.Err() != nil {
		return nil
	}
	exclude, version, err := e.excluded()
	if err != nil {
		return E.Cause(err, "merge rule sets")
	}
	if version == e.appliedVersion {
		return nil
	}
	ranges, err := e.routeRanges(exclude)
	if err != nil {
		return err
	}
	wanted := make(map[netip.Prefix]struct{}, len(ranges))
	var added []netip.Prefix
	for _, prefix := range ranges {
		prefix = prefix.Masked()
		if _, duplicate := wanted[prefix]; duplicate {
			continue
		}
		wanted[prefix] = struct{}{}
		if _, loaded := e.installed[prefix]; loaded {
			continue
		}
		if e.ctx.Err() != nil {
			return nil
		}
		// The routes being replaced are removed only once every new one is in
		// place. Until then the device still receives everything it should, and
		// a failure leaves the previous routes working instead of letting
		// traffic that belongs to the device out unproxied.
		if err = e.routes.Add(prefix); err != nil {
			for _, prefix := range added {
				if deleteErr := e.routes.Delete(prefix); deleteErr != nil {
					e.installed[prefix] = struct{}{} // remove it on the next change
				}
			}
			return E.Cause(err, "add route ", prefix)
		}
		added = append(added, prefix)
	}
	for _, prefix := range added {
		e.installed[prefix] = struct{}{}
	}
	removed := 0
	var removeErr error
	for prefix := range e.installed {
		if _, loaded := wanted[prefix]; loaded {
			continue
		}
		if e.ctx.Err() != nil {
			return nil
		}
		if err = e.routes.Delete(prefix); err != nil {
			removeErr = E.Cause(err, "delete route ", prefix)
			continue
		}
		delete(e.installed, prefix)
		removed++
	}
	if removeErr != nil {
		return removeErr
	}
	e.appliedVersion = version
	if len(added) > 0 || removed > 0 {
		log.Infoln("[TUN] route-exclude-address-set: %d CIDRs excluded, %d routes in use (%d added, %d removed)",
			len(exclude), len(e.installed), len(added), removed)
	}
	return nil
}

func (e *routeExcluder) applyAndLog() {
	if err := e.Apply(); err != nil {
		log.Warnln("[TUN] route-exclude-address-set: %s", err)
	}
}

// Close waits for a change in progress to stop, so that no route is added to a
// later device that took over the same interface index. The routes themselves
// go away with the device.
func (e *routeExcluder) Close() error {
	e.cancel()
	e.applyAccess.Lock()
	defer e.applyAccess.Unlock()
	return nil
}
