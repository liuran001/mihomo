//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"errors"
	"net"

	E "github.com/metacubex/sing/common/exceptions"
	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	"golang.org/x/sys/unix"
)

// The host end of the delivery pair only carries frames that programs redirect.
// It has no addresses and takes no part in routing, but to the rest of the
// system it looks like an Ethernet port that was just plugged in. The kernel
// gives it an IPv6 link-local address with the fe80::/64 and ff00::/8 routes,
// and a DHCP client that manages every interface (dhcpcd by default, ConnMan)
// finds no server on it, falls back to a 169.254.0.0/16 address and adds a
// default route through it. The host then sends its traffic into a namespace
// that answers nothing.
//
// So the link is kept dormant (RFC 2863): up, but declared not ready for
// traffic. The kernel never sets IFF_RUNNING, IPv6 configuration does not
// start, and network managers keep waiting for a carrier. Redirecting to it
// does not look at that state. A kernel or policy may refuse, and dormancy is
// only a convention, so addresses found on the link are removed as well; the
// routes that came with them go too.

const (
	tcLinkModeDormant         = 1
	tcOperationalStateDormant = 5
)

func setTCDeliveryHostLinkDormant(link netlink.Link) error {
	request := nl.NewNetlinkRequest(unix.RTM_SETLINK, unix.NLM_F_ACK)
	message := nl.NewIfInfomsg(unix.AF_UNSPEC)
	message.Index = int32(link.Attrs().Index)
	request.AddData(message)
	// The mode decides which state the link takes from now on. A link that is
	// up already also needs its present state changed.
	request.AddData(nl.NewRtAttr(unix.IFLA_LINKMODE, []byte{tcLinkModeDormant}))
	request.AddData(nl.NewRtAttr(unix.IFLA_OPERSTATE, []byte{tcOperationalStateDormant}))
	_, err := request.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// hostLinkClean reports whether nothing has configured the host end. A link
// that refused to become dormant is not held against it: the state cannot be
// repaired, and reporting it would repeat the attempt on every check.
func (d *tcDeliveryLink) hostLinkClean() (bool, error) {
	if !d.hostRunning && d.redirect.Attrs().RawFlags&unix.IFF_RUNNING != 0 {
		return false, nil
	}
	addresses, err := netlink.AddrList(d.redirect, netlink.FAMILY_ALL)
	if err != nil {
		return false, err
	}
	return len(addresses) == 0, nil
}

// cleanHostLink takes the host end out of the system's network configuration
// again and reports whether something had put it there.
func (d *tcDeliveryLink) cleanHostLink() (bool, error) {
	changed := false
	if !d.hostRunning && d.redirect.Attrs().RawFlags&unix.IFF_RUNNING != 0 {
		if err := setTCDeliveryHostLinkDormant(d.redirect); err != nil {
			d.hostRunning = true
		} else {
			changed = true
		}
	}
	addresses, err := netlink.AddrList(d.redirect, netlink.FAMILY_ALL)
	if err != nil {
		return changed, err
	}
	var errs []error
	for _, address := range addresses {
		// Only the prefix identifies the address; a peer or label read back
		// with it would have to match too.
		target := &netlink.Addr{IPNet: &net.IPNet{IP: address.IP, Mask: address.Mask}}
		switch err = netlink.AddrDel(d.redirect, target); {
		case err == nil:
			changed = true
		case errors.Is(err, unix.EADDRNOTAVAIL):
		default:
			errs = append(errs, E.Cause(err, "remove foreign address from TC eBPF redirect link"))
		}
	}
	return changed, errors.Join(errs...)
}
