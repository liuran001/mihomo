package outboundgroup

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/stretchr/testify/require"
)

const (
	unansweredGroup  = "unanswered-group"
	unansweredTarget = "RuleSet [Mail]"
	unansweredSite   = "example.com"
)

func unansweredTestGroup(t *testing.T) *Smart {
	t.Helper()
	smart.InitCache()
	smart.InitQueue()
	s := sweepGroup(unansweredGroup)
	// the store's cache is global and outlives a test, a repeated run included
	s.configName = fmt.Sprintf("%s-%d", t.Name(), time.Now().UnixNano())
	s.store = &smart.Store{}
	s.maxFailedTimes = 3
	s.hostFailLimit.Store(1_000)
	return s
}

func unansweredMetadata() *C.Metadata {
	return &C.Metadata{
		NetWork: C.TCP, Type: C.TUN, Host: "smtp.example.com", DstPort: 465,
		SmartTarget: unansweredTarget, WildcardTarget: unansweredSite, SmartBlock: "normal",
	}
}

func unansweredBlocks(s *Smart, target string) map[string]smart.BlockCode {
	failNodes, _, _, _ := s.store.GetHostStatus(s.Name(), s.configName, target, 1_000)
	return failNodes
}

type unansweredTestConn struct {
	N.ExtendedConn
	chain C.Chain
}

func (c *unansweredTestConn) Chains() C.Chain                 { return c.chain }
func (c *unansweredTestConn) ProviderChains() C.Chain         { return nil }
func (c *unansweredTestConn) AppendToChains(a C.ProxyAdapter) { c.chain = append(c.chain, a.Name()) }
func (c *unansweredTestConn) RemoteDestination() string       { return "" }

// relayOnce carries one connection through the group's wrappers and the real
// relay, with node and client playing the two ends.
func relayOnce(t *testing.T, s *Smart, metadata *C.Metadata, node, client func(net.Conn)) {
	t.Helper()
	tcpPair := func() (net.Conn, net.Conn) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()
		dialed, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(t, err)
		accepted, err := listener.Accept()
		require.NoError(t, err)
		deadline := time.Now().Add(5 * time.Second)
		_ = dialed.SetDeadline(deadline)
		_ = accepted.SetDeadline(deadline)
		return dialed, accepted
	}
	inbound, clientEnd := tcpPair()
	outbound, nodeEnd := tcpPair()

	proxy := strategyTestProxy{name: "node-a", alive: true}
	conn := s.WrapConnWithMetric(&unansweredTestConn{ExtendedConn: N.NewExtendedConn(outbound), chain: C.Chain{proxy.name}}, proxy, metadata, 1)
	tracker := statistic.NewTCPTracker(conn, statistic.DefaultManager, metadata, nil, 0, 0, true)

	done := make(chan struct{})
	go func() { defer close(done); defer nodeEnd.Close(); node(nodeEnd) }()
	go func() { defer clientEnd.Close(); client(clientEnd) }()
	N.Relay(inbound, tracker)
	_ = tracker.Close()
	<-done
	s.workWG.Wait()
}

func readSome(c net.Conn) { _, _ = c.Read(make([]byte, 1024)) }

// The node takes the ClientHello and hangs up: the client waits for an answer.
func hangUp(c net.Conn) { readSome(c) }

func sendAndWait(c net.Conn) {
	_, _ = c.Write([]byte("client hello"))
	_, _ = io.Copy(io.Discard, c)
}

func TestANodeThatClosesUnansweredLosesTheSiteOnly(t *testing.T) {
	s := unansweredTestGroup(t)

	for range 2 {
		relayOnce(t, s, unansweredMetadata(), hangUp, sendAndWait)
		require.Empty(t, unansweredBlocks(s, unansweredSite), "ruled out before the closes piled up")
	}
	relayOnce(t, s, unansweredMetadata(), hangUp, sendAndWait)

	require.Equal(t, smart.BlockNoResponse, unansweredBlocks(s, unansweredSite)["node-a"])
	require.True(t, s.excludedForConnection("node-a", unansweredMetadata()))
	require.Empty(t, unansweredBlocks(s, unansweredTarget), "one site took the node from the whole rule")

	decisions := s.Decisions()
	require.Len(t, decisions, 1)
	require.Equal(t, smart.DecisionDegraded, decisions[0].Kind)
	require.Equal(t, unansweredSite, decisions[0].Target)
	require.Equal(t, "node-a", decisions[0].From)
	require.Equal(t, "no-response", decisions[0].Detail)
}

func TestAnUnansweredCloseIsNotANodeSuccess(t *testing.T) {
	s := unansweredTestGroup(t)
	relayOnce(t, s, unansweredMetadata(), hangUp, sendAndWait)

	key := smart.FormatDBKey(smart.KeyTypeStats, s.configName, s.Name(), unansweredTarget, "node-a")
	record := s.store.GetOrCreateAtomicRecord(key, s.Name(), s.configName, unansweredTarget, "node-a")
	snapshot := record.CreateStatsSnapshot(key)
	require.Zero(t, snapshot.Success)
	require.Zero(t, snapshot.Failure)
}

func TestWhatDoesNotCountAsAnUnansweredClose(t *testing.T) {
	answer := func(c net.Conn) { readSome(c); _, _ = c.Write([]byte("220 ready\r\n")) }

	for _, testCase := range []struct {
		name         string
		node, client func(net.Conn)
		change       func(*Smart, *C.Metadata)
	}{
		{name: "the node answered", node: answer, client: sendAndWait},
		{name: "the client sent nothing", node: func(net.Conn) {}, client: func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }},
		{
			name: "the client finished first",
			node: func(c net.Conn) { _, _ = io.Copy(io.Discard, c) },
			client: func(c net.Conn) {
				_, _ = c.Write([]byte("one-way upload"))
				_ = c.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, c)
			},
		},
		{name: "the node is pinned by hand", node: hangUp, client: sendAndWait, change: func(s *Smart, _ *C.Metadata) { s.selected = "node-a" }},
		{name: "the group closed it", node: hangUp, client: sendAndWait, change: func(_ *Smart, m *C.Metadata) { m.SmartBlock = "degraded" }},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			s := unansweredTestGroup(t)
			for range 4 {
				metadata := unansweredMetadata()
				if testCase.change != nil {
					testCase.change(s, metadata)
				}
				relayOnce(t, s, metadata, testCase.node, testCase.client)
			}
			require.Empty(t, unansweredBlocks(s, unansweredSite))
		})
	}
}

func TestAnAnswerInBetweenKeepsTheNode(t *testing.T) {
	s := unansweredTestGroup(t)
	for range 3 {
		relayOnce(t, s, unansweredMetadata(), hangUp, sendAndWait)
		relayOnce(t, s, unansweredMetadata(), hangUp, sendAndWait)
		relayOnce(t, s, unansweredMetadata(), func(c net.Conn) { readSome(c); _, _ = c.Write([]byte("220 ready\r\n")) }, sendAndWait)
	}
	require.Empty(t, unansweredBlocks(s, unansweredSite))
}

// Port 443 is asked again by a probe and a bare IP that hung is a stall; both
// have their own judgement in checkNodeQuality.
func TestUnansweredClosesLeaveProbesAndStallsAlone(t *testing.T) {
	s := unansweredTestGroup(t)
	proxy := strategyTestProxy{name: "node-a", alive: true}
	stalled := stalledConnectionGrace.Milliseconds() + 1

	for _, testCase := range []struct {
		name     string
		host     string
		port     uint16
		duration int64
		want     bool
	}{
		{name: "a site on another port", host: "smtp.example.com", port: 465, duration: 50, want: true},
		{name: "a site on another port that hung", host: "smtp.example.com", port: 465, duration: stalled, want: true},
		{name: "a bare IP", port: 465, duration: 50, want: true},
		{name: "a bare IP that hung", port: 465, duration: stalled, want: false},
		{name: "a site on 443", host: "www.example.com", port: 443, duration: 50, want: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			metadata := unansweredMetadata()
			metadata.Host, metadata.DstPort = testCase.host, testCase.port
			require.Equal(t, testCase.want, s.judgesUnanswered(metadata, proxy, testCase.duration))
		})
	}
	require.False(t, s.judgesUnanswered(unansweredMetadata(), blameTestProxy{name: "REJECT"}, 50), "a reject is no node")
}
