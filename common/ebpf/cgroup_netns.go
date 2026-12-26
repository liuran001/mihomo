//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"

	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	E "github.com/metacubex/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// The programs redirect to a loopback address, which means something else in
// every network namespace, but a cgroup spans namespaces: attached to the
// cgroup root, they also see the sockets of every container on the host. A
// container's connection sent to the listener's address reaches the container's
// own loopback, where nothing listens. Interception is therefore limited to the
// namespace the listener lives in.

// cgroupNetnsCookie returns the cookie of the caller's network namespace, or
// zero when this kernel cannot tell namespaces apart from a socket-address
// program (bpf_get_netns_cookie is Linux 5.7, SO_NETNS_COOKIE 5.14). The
// programs then cover every namespace, as they always did on such a kernel.
func cgroupNetnsCookie() uint64 {
	if features.HaveProgramHelper(CiliumEBPF.CGroupSockAddr, asm.FnGetNetnsCookie) != nil {
		return 0
	}
	cookie, err := currentNetnsCookie()
	if err != nil {
		return 0
	}
	return cookie
}

// currentNetnsCookie asks a socket of the calling thread's namespace. The
// helper called with a nil context names the initial namespace instead, which
// is the wrong one for a mihomo that runs in a container itself.
func currentNetnsCookie() (uint64, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT) {
		fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	}
	if err != nil {
		return 0, E.Cause(err, "create netns cookie socket")
	}
	defer unix.Close(fd)
	return unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
}

// withCgroupNetnsFilter makes every socket-address program let a socket of
// another network namespace through untouched. The guard is added while loading
// instead of in the C source, so the same object still loads on kernels that
// lack the helper.
func withCgroupNetnsFilter(load func() (*CiliumEBPF.CollectionSpec, error), cookie uint64) func() (*CiliumEBPF.CollectionSpec, error) {
	if cookie == 0 {
		return load
	}
	return func() (*CiliumEBPF.CollectionSpec, error) {
		spec, err := load()
		if err != nil {
			return nil, err
		}
		for _, program := range spec.Programs {
			// Socket release only cleans up state and has to keep running.
			if program.Type != CiliumEBPF.CGroupSockAddr || len(program.Instructions) == 0 {
				continue
			}
			guard := asm.Instructions{
				asm.Mov.Reg(asm.R6, asm.R1),
				asm.FnGetNetnsCookie.Call(),
				asm.LoadImm(asm.R1, int64(cookie), asm.DWord),
				asm.JEq.Reg(asm.R0, asm.R1, "cgroup_netns_match"),
				asm.Mov.Imm(asm.R0, 1),
				asm.Return(),
				asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("cgroup_netns_match"),
			}
			// The verifier wants the first BTF function and line records at
			// offset zero, so they move to the instruction that is first now.
			first := program.Instructions[0]
			if function := btf.FuncMetadata(&first); function != nil {
				guard[0] = btf.WithFuncMetadata(guard[0], function)
				first = btf.WithFuncMetadata(first, nil)
			}
			if source := first.Source(); source != nil {
				guard[0] = guard[0].WithSource(source)
				first = first.WithSource(nil)
			}
			if symbol := first.Symbol(); symbol != "" {
				guard[0] = guard[0].WithSymbol(symbol)
				first = first.WithSymbol("")
			}
			instructions := append(guard, first)
			program.Instructions = append(instructions, program.Instructions[1:]...)
		}
		return spec, nil
	}
}
