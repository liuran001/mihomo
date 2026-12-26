//go:build !windows

package sing_tun

import (
	"os"

	tun "github.com/metacubex/sing-tun"
)

const supportRouteExcluder = false

func newRouteTable(tun.Options) (routeTable, error) {
	return nil, os.ErrInvalid
}
