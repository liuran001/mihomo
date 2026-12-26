package sing_tun

import (
	"net"
	"net/netip"
	"os"
	"unsafe"

	tun "github.com/metacubex/sing-tun"

	"golang.org/x/sys/windows"
)

const supportRouteExcluder = true

var (
	modiphlpapi                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeIpForwardEntry = modiphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2    = modiphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2    = modiphlpapi.NewProc("DeleteIpForwardEntry2")
)

type windowsRouteTable struct {
	interfaceIndex uint32
	gateway4       netip.Addr
	gateway6       netip.Addr
}

func newRouteTable(options tun.Options) (routeTable, error) {
	netInterface, err := net.InterfaceByName(options.Name)
	if err != nil {
		return nil, err
	}
	return &windowsRouteTable{
		interfaceIndex: uint32(netInterface.Index),
		gateway4:       options.Inet4GatewayAddr(),
		gateway6:       options.Inet6GatewayAddr(),
	}, nil
}

// row describes the same route sing-tun adds for an auto route range.
func (t *windowsRouteTable) row(prefix netip.Prefix) *windows.MibIpForwardRow2 {
	row := new(windows.MibIpForwardRow2)
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(row)))
	row.InterfaceIndex = t.interfaceIndex
	row.Metric = 0
	row.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
	setSockaddrInet(&row.DestinationPrefix.Prefix, prefix.Addr())
	if prefix.Addr().Is4() {
		setSockaddrInet(&row.NextHop, t.gateway4)
	} else {
		setSockaddrInet(&row.NextHop, t.gateway6)
	}
	return row
}

// The functions below return their status instead of setting the last error.

func (t *windowsRouteTable) Add(prefix netip.Prefix) error {
	status, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(t.row(prefix))))
	if status == 0 || windows.Errno(status) == windows.ERROR_OBJECT_ALREADY_EXISTS {
		return nil
	}
	return os.NewSyscallError("CreateIpForwardEntry2", windows.Errno(status))
}

func (t *windowsRouteTable) Delete(prefix netip.Prefix) error {
	status, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(t.row(prefix))))
	if status == 0 || windows.Errno(status) == windows.ERROR_NOT_FOUND {
		return nil
	}
	return os.NewSyscallError("DeleteIpForwardEntry2", windows.Errno(status))
}

func setSockaddrInet(sockaddr *windows.RawSockaddrInet, addr netip.Addr) {
	if addr.Is4() {
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(sockaddr)) = windows.RawSockaddrInet4{
			Family: windows.AF_INET,
			Addr:   addr.As4(),
		}
		return
	}
	*(*windows.RawSockaddrInet6)(unsafe.Pointer(sockaddr)) = windows.RawSockaddrInet6{
		Family: windows.AF_INET6,
		Addr:   addr.As16(),
	}
}
