//go:build with_ebpf && linux && ebpf_integration

package ebpf

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const cgroupNetnsHelperEnv = "SB_EBPF_CGROUP_NETNS_HELPER"

// Containers share the host's cgroup hierarchy but not its network namespace.
// Their sockets must keep the destination they asked for, while the same calls
// from the listener's namespace are redirected.
func TestCgroupLeavesForeignNetworkNamespacesAloneIntegration(t *testing.T) {
	requireEBPFIntegration(t, "connect through the cgroup programs from two network namespaces")
	if cgroupNetnsCookie() == 0 {
		t.Skip("kernel cannot tell network namespaces apart from a cgroup program")
	}
	root, err := DetectCgroup2Root()
	if err != nil {
		t.Skipf("cgroup v2 is unavailable: %v", err)
	}
	for index, coarse := range []bool{true, false} {
		t.Run(fmt.Sprintf("coarse=%v", coarse), func(t *testing.T) {
			path, dedicated := createIntegrationCgroup(t, root, 930+index)
			if !dedicated {
				t.Skip("no dedicated cgroup to run the helper in")
			}
			policy, err := CompilePolicy(PolicyConfig{EnableTCP: true, EnableUDP: true})
			if err != nil {
				t.Fatal(err)
			}
			selfBypassMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{Type: CiliumEBPF.LRUHash, KeySize: 8, ValueSize: 4, MaxEntries: 8})
			if err != nil {
				t.Fatal(err)
			}
			backend, err := PrepareCgroup(CgroupConfig{
				Path: path, EnableTCP: true, EnableUDP: true, EnableIPv6: true,
				RedirectIPv4:  netip.MustParsePrefix("127.128.0.0/9"),
				RedirectIPv6:  netip.MustParsePrefix("fd00:5342::/64"),
				MapCapacity:   CgroupMapCapacity{TCPRedirect: 64, UDPRedirect: 64, UDPPeer: 64, UDPFlow: 64, SocketBypass: 8},
				UDPTimeout:    time.Minute,
				Policy:        policy,
				SelfBypassMap: selfBypassMap,
			})
			_ = selfBypassMap.Close()
			if err != nil {
				if cgroupIntegrationUnavailable(err) {
					t.Skipf("cgroup eBPF is unavailable: %v", err)
				}
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = backend.Close() })
			if coarse && !backend.runtime.coarse_time_supported {
				t.Skip("kernel lacks the coarse clock helper")
			}
			backend.runtime.coarse_time_supported = coarse
			if err = backend.LoadPrograms(9); err != nil {
				t.Fatal(err)
			}
			if backend.netnsCookie == 0 {
				t.Fatal("the kernel refused the namespace guard")
			}
			if err = backend.Attach(); err != nil {
				t.Fatal(err)
			}
			if peer := runCgroupNetnsHelper(t, path, 0); !strings.HasPrefix(peer, "127.") {
				t.Fatalf("socket of the listener's namespace went to %s, want a redirect", peer)
			}
			if peer := runCgroupNetnsHelper(t, path, syscall.CLONE_NEWNET); peer != cgroupUIDPolicyTarget.String() {
				t.Fatalf("socket of another namespace went to %s, want %s", peer, cgroupUIDPolicyTarget)
			}
		})
	}
}

func runCgroupNetnsHelper(t *testing.T, path string, cloneflags uintptr) string {
	t.Helper()
	cgroupDir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cgroupDir.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestCgroupNetnsHelperProcess$", "-test.v")
	command.Env = append(os.Environ(), cgroupNetnsHelperEnv+"=1")
	command.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroupDir.Fd()), Cloneflags: cloneflags}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, output)
	}
	for _, line := range strings.Split(string(output), "\n") {
		if _, peer, found := strings.Cut(line, "peer="); found {
			return strings.TrimSpace(peer)
		}
	}
	t.Fatalf("helper reported no peer:\n%s", output)
	return ""
}

// TestCgroupNetnsHelperProcess connects a UDP socket, which sends nothing, and
// prints the peer the kernel recorded for it.
func TestCgroupNetnsHelperProcess(t *testing.T) {
	if os.Getenv(cgroupNetnsHelperEnv) == "" {
		t.Skip("helper process")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	// A new namespace has no routes; a device-less target needs lo up and a
	// route, so make every address local.
	if err = prepareCgroupNetnsHelperRoutes(); err != nil {
		t.Fatal(err)
	}
	if err = unix.Connect(fd, &unix.SockaddrInet4{Port: int(cgroupUIDPolicyTarget.Port()), Addr: cgroupUIDPolicyTarget.Addr().As4()}); err != nil {
		t.Fatal(err)
	}
	peer, err := unix.Getpeername(fd)
	if err != nil {
		t.Fatal(err)
	}
	address := peer.(*unix.SockaddrInet4)
	fmt.Printf("peer=%s\n", net.JoinHostPort(netip.AddrFrom4(address.Addr).String(), fmt.Sprint(address.Port)))
}

func prepareCgroupNetnsHelperRoutes() error {
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 {
		return err
	}
	for _, arguments := range [][]string{{"link", "set", "lo", "up"}, {"route", "add", "local", "default", "dev", "lo"}} {
		if output, err := exec.Command("ip", arguments...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %v: %w: %s", arguments, err, output)
		}
	}
	return nil
}
