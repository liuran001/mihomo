package sing_tun

import (
	"net/netip"
	"os"
	"testing"
	"unsafe"

	tun "github.com/metacubex/sing-tun"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsRouteRowLayout(t *testing.T) {
	require.EqualValues(t, 104, unsafe.Sizeof(windows.MibIpForwardRow2{}))
}

func systemRoutes(t *testing.T, interfaceIndex uint32, within netip.Prefix) map[netip.Prefix]netip.Addr {
	t.Helper()
	address := func(sockaddr *windows.RawSockaddrInet) netip.Addr {
		if sockaddr.Family == windows.AF_INET {
			return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(sockaddr)).Addr)
		}
		return netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(sockaddr)).Addr)
	}
	var table *windows.MibIpForwardTable2
	require.NoError(t, windows.GetIpForwardTable2(windows.AF_UNSPEC, &table))
	defer windows.FreeMibTable(unsafe.Pointer(table))
	routes := make(map[netip.Prefix]netip.Addr)
	for i := range table.Rows() {
		row := &table.Rows()[i]
		prefix := netip.PrefixFrom(address(&row.DestinationPrefix.Prefix), int(row.DestinationPrefix.PrefixLength))
		if row.InterfaceIndex == interfaceIndex && prefix.IsValid() && within.Overlaps(prefix) {
			routes[prefix] = address(&row.NextHop)
		}
	}
	return routes
}

// TestWindowsRouteExcluder edits the routes of a real device. It only claims
// documentation addresses, but still creates an adapter, so it has to be asked
// for and needs an elevated process.
func TestWindowsRouteExcluder(t *testing.T) {
	if os.Getenv("MIHOMO_TUN_TEST") == "" {
		t.Skip("set MIHOMO_TUN_TEST=1 and run elevated to create a TUN device")
	}
	range4 := netip.MustParsePrefix("198.51.100.0/24")
	range6 := netip.MustParsePrefix("2001:db8::/32")
	options := tun.Options{
		Name:              "mihomo-test",
		MTU:               1500,
		AutoRoute:         true,
		Inet4Address:      []netip.Prefix{netip.MustParsePrefix("192.0.2.1/30")},
		Inet6Address:      []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9877::1/126")},
		Inet4RouteAddress: []netip.Prefix{range4},
		Inet6RouteAddress: []netip.Prefix{range6},
	}
	device, err := tunNew(options)
	require.NoError(t, err)
	defer device.Close()

	routes, err := newRouteTable(options)
	require.NoError(t, err)
	index := routes.(*windowsRouteTable).interfaceIndex
	initial4, initial6 := systemRoutes(t, index, range4), systemRoutes(t, index, range6)
	require.Equal(t, map[netip.Prefix]netip.Addr{range4: options.Inet4GatewayAddr()}, initial4)
	require.Equal(t, map[netip.Prefix]netip.Addr{range6: options.Inet6GatewayAddr()}, initial6)

	excluder, err := newRouteExcluder(options, routes)
	require.NoError(t, err)
	defer excluder.Close()
	excluder.Set(cidrRuleSet(t, "a", "198.51.100.0/25", "2001:db8::/33"))
	require.NoError(t, excluder.Apply())
	require.Equal(t, map[netip.Prefix]netip.Addr{
		netip.MustParsePrefix("198.51.100.128/25"): options.Inet4GatewayAddr(),
	}, systemRoutes(t, index, range4))
	require.Equal(t, map[netip.Prefix]netip.Addr{
		netip.MustParsePrefix("2001:db8:8000::/33"): options.Inet6GatewayAddr(),
	}, systemRoutes(t, index, range6))

	excluder.Set(cidrRuleSet(t, "a"))
	require.NoError(t, excluder.Apply())
	require.Equal(t, initial4, systemRoutes(t, index, range4))
	require.Equal(t, initial6, systemRoutes(t, index, range6))
}
