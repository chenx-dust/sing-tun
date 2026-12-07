package tun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	tcpip "github.com/metacubex/sing-tun/internal/gtcpip"
	"github.com/metacubex/sing-tun/internal/gtcpip/checksum"
	"github.com/metacubex/sing-tun/internal/gtcpip/header"
	"github.com/metacubex/sing/common/buf"
	E "github.com/metacubex/sing/common/exceptions"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"

	"github.com/stretchr/testify/require"
)

type goMockInbound struct {
	data []byte
	meta ForwardFrameMeta
}

// goMockIO is an in-memory, cross-platform goPlatformIO implementation injected
// via Go.queueFactory so tests run on Windows, Linux, and macOS without admin
// privileges or real TUN devices.
type goMockIO struct {
	linkMTU int

	inMu        sync.Mutex
	inbound     []goMockInbound
	readEnabled bool
	closed      bool
	heldBuffers []*buf.Buffer
	wakeCh      chan struct{}

	outMu     sync.Mutex
	outbound  [][]byte
	outNotify chan struct{}
}

func newGoMockIO(mtu int) *goMockIO {
	if mtu == 0 {
		mtu = 1500
	}
	return &goMockIO{
		linkMTU:     mtu,
		readEnabled: true,
		wakeCh:      make(chan struct{}, 1),
		outNotify:   make(chan struct{}, 1),
	}
}

func (m *goMockIO) signalWake() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *goMockIO) signalOut() {
	select {
	case m.outNotify <- struct{}{}:
	default:
	}
}

func (m *goMockIO) push(packet []byte) {
	m.pushWithMeta(packet, ForwardFrameMeta{})
}

func (m *goMockIO) pushWithMeta(packet []byte, meta ForwardFrameMeta) {
	copied := append([]byte(nil), packet...)
	m.inMu.Lock()
	if m.closed {
		m.inMu.Unlock()
		return
	}
	m.inbound = append(m.inbound, goMockInbound{data: copied, meta: meta})
	enabled := m.readEnabled
	m.inMu.Unlock()
	if enabled {
		m.signalWake()
	}
}

func (m *goMockIO) popOut(timeout time.Duration) ([]byte, bool) {
	deadline := time.Now().Add(timeout)
	for {
		m.outMu.Lock()
		if len(m.outbound) > 0 {
			pkt := m.outbound[0]
			m.outbound[0] = nil
			m.outbound = m.outbound[1:]
			m.outMu.Unlock()
			return pkt, true
		}
		m.outMu.Unlock()

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, false
		}
		timer := time.NewTimer(remaining)
		select {
		case <-m.outNotify:
			timer.Stop()
		case <-timer.C:
			m.outMu.Lock()
			if len(m.outbound) > 0 {
				pkt := m.outbound[0]
				m.outbound[0] = nil
				m.outbound = m.outbound[1:]
				m.outMu.Unlock()
				return pkt, true
			}
			m.outMu.Unlock()
			return nil, false
		}
	}
}

func (m *goMockIO) readPacket(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	pkt, ok := m.popOut(timeout)
	require.True(t, ok, "timed out waiting for outbound packet from go stack")
	return pkt
}

func (m *goMockIO) readTCP(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		require.Greater(t, remaining, time.Duration(0), "timed out waiting for TCP segment")
		pkt, ok := m.popOut(remaining)
		require.True(t, ok, "timed out waiting for TCP segment")
		if len(pkt) >= 40 && pkt[0]>>4 == 4 && pkt[9] == 6 {
			return pkt
		}
	}
}

func (m *goMockIO) expectNoPacket(t *testing.T, duration time.Duration) {
	t.Helper()
	pkt, ok := m.popOut(duration)
	if ok {
		t.Fatalf("expected no packet, but received %d bytes: %x", len(pkt), pkt)
	}
}

func (m *goMockIO) start() error { return nil }

func (m *goMockIO) wait(timeout time.Duration, _ []goSocketEvent) (bool, int, error) {
	m.inMu.Lock()
	if m.closed {
		m.inMu.Unlock()
		return false, 0, os.ErrClosed
	}
	if m.readEnabled && len(m.inbound) > 0 {
		m.inMu.Unlock()
		return true, 0, nil
	}
	m.inMu.Unlock()

	if timeout == 0 {
		return false, 0, nil
	}
	if timeout < 0 {
		<-m.wakeCh
	} else {
		timer := time.NewTimer(timeout)
		select {
		case <-m.wakeCh:
			timer.Stop()
		case <-timer.C:
		}
	}

	m.inMu.Lock()
	if m.closed {
		m.inMu.Unlock()
		return false, 0, os.ErrClosed
	}
	readable := m.readEnabled && len(m.inbound) > 0
	m.inMu.Unlock()
	return readable, 0, nil
}

func (m *goMockIO) setDeviceReadEnabled(enabled bool) error {
	m.inMu.Lock()
	m.readEnabled = enabled
	shouldWake := enabled && len(m.inbound) > 0
	m.inMu.Unlock()
	if shouldWake {
		m.signalWake()
	}
	return nil
}

func (m *goMockIO) registerSocket(*goSocket, uint32, uint8) error { return nil }
func (m *goMockIO) updateSocket(*goSocket, uint8) error           { return nil }
func (m *goMockIO) unregisterSocket(*goSocket)                    {}

func (m *goMockIO) releaseHeldLocked() {
	for i, b := range m.heldBuffers {
		if b != nil {
			b.Release()
			m.heldBuffers[i] = nil
		}
	}
	m.heldBuffers = m.heldBuffers[:0]
}

func (m *goMockIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	m.inMu.Lock()
	defer m.inMu.Unlock()
	if m.closed {
		return 0, false, os.ErrClosed
	}
	m.releaseHeldLocked()
	if !m.readEnabled || len(m.inbound) == 0 {
		return 0, true, nil
	}
	count := len(m.inbound)
	if count > len(frames) {
		count = len(frames)
	}
	for i := 0; i < count; i++ {
		item := m.inbound[i]
		b := buf.NewSize(options.FrontHeadroom + len(item.data) + options.RearHeadroom)
		b.Resize(options.FrontHeadroom, 0)
		_, _ = b.Write(item.data)
		options.PostReturn(b)
		m.heldBuffers = append(m.heldBuffers, b)
		frames[i] = goFrame{buffer: b, meta: item.meta}
		m.inbound[i] = goMockInbound{}
	}
	m.inbound = m.inbound[count:]
	return count, len(m.inbound) == 0, nil
}

func (m *goMockIO) writeFrame(frame [][]byte, _ ForwardFrameMeta) error {
	m.inMu.Lock()
	closed := m.closed
	m.inMu.Unlock()
	if closed {
		return os.ErrClosed
	}
	total := 0
	for _, seg := range frame {
		total += len(seg)
	}
	out := make([]byte, total)
	pos := 0
	for _, seg := range frame {
		pos += copy(out[pos:], seg)
	}
	m.outMu.Lock()
	m.outbound = append(m.outbound, out)
	m.outMu.Unlock()
	m.signalOut()
	return nil
}

func (m *goMockIO) writePacket(packet []byte, meta ForwardFrameMeta) error {
	frame := [1][]byte{packet}
	return m.writeFrame(frame[:], meta)
}

func (m *goMockIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {
	return m.writePacket(packet, meta)
}

func (m *goMockIO) writeData(frame [][]byte, meta ForwardFrameMeta, _ *GoConn, _ uint64) error {
	return m.writeFrame(frame, meta)
}

func (m *goMockIO) transmitBacklogBelowBatch(*GoConn) bool { return true }

func (m *goMockIO) releaseReadBuffers() {
	m.inMu.Lock()
	m.releaseHeldLocked()
	m.inMu.Unlock()
}

func (m *goMockIO) flush()                                                         {}
func (m *goMockIO) mtu() int                                                       { return m.linkMTU }
func (m *goMockIO) supportsSockets() bool                                          { return false }
func (m *goMockIO) transmitPrefix() int                                            { return 0 }
func (m *goMockIO) transmitChecksumOffload() bool                                  { return false }
func (m *goMockIO) transmitSegmentOffload() bool                                   { return false }
func (m *goMockIO) armTransmitWritable(*GoConn) (*goBlockedWriters, error)         { return nil, nil }
func (m *goMockIO) takeTransmitWritable(w []*goBlockedWriters) []*goBlockedWriters { return w }
func (m *goMockIO) wake()                                                          { m.signalWake() }

func (m *goMockIO) close() error {
	m.inMu.Lock()
	m.closed = true
	m.releaseHeldLocked()
	m.inMu.Unlock()
	m.signalWake()
	m.signalOut()
	return nil
}

func newGoMockStack(t *testing.T, handler *testHandler, modify func(*StackOptions)) (*Go, *goMockIO) {
	t.Helper()
	options := StackOptions{
		Context:     context.Background(),
		Handler:     handler,
		Logger:      logger.NOP(),
		ICMPTimeout: 50 * time.Millisecond,
		TunOptions: Options{
			MTU:          1500,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
			Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd00::1/126")},
		},
	}
	if modify != nil {
		modify(&options)
	}
	v, err := NewGo(options)
	require.NoError(t, err)
	stack := v.(*Go)
	mockIO := newGoMockIO(int(options.TunOptions.MTU))
	stack.queueFactory = func(*Go) ([]goPlatformIO, error) {
		return []goPlatformIO{mockIO}, nil
	}
	require.NoError(t, stack.Start())
	t.Cleanup(func() {
		require.NoError(t, stack.Close())
	})
	return stack, mockIO
}

func buildTCPSegment(source, target netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags header.TCPFlags, window uint16, options []byte, payload []byte) []byte {
	hdrLen := 20 + len(options)
	seg := make([]byte, hdrLen+len(payload))
	binary.BigEndian.PutUint16(seg[0:2], srcPort)
	binary.BigEndian.PutUint16(seg[2:4], dstPort)
	binary.BigEndian.PutUint32(seg[4:8], seq)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12] = byte(hdrLen/4) << 4
	seg[13] = byte(flags)
	binary.BigEndian.PutUint16(seg[14:16], window)
	copy(seg[20:], options)
	copy(seg[hdrLen:], payload)
	return transportPacket(source, target, 6, seg)
}

func parseTCPv4(t *testing.T, pkt []byte) (srcPort, dstPort uint16, seq, ack uint32, flags header.TCPFlags, window uint16, opts []byte, payload []byte) {
	t.Helper()
	require.GreaterOrEqual(t, len(pkt), 40)
	require.Equal(t, byte(4), pkt[0]>>4)
	ihl := int(pkt[0]&0x0f) * 4
	require.Equal(t, byte(6), pkt[9])
	ipHdr := header.IPv4(pkt[:ihl])
	require.True(t, ipHdr.IsChecksumValid(), "invalid IPv4 header checksum")
	totalLen := int(ipHdr.TotalLength())
	require.LessOrEqual(t, totalLen, len(pkt))
	tcpBytes := pkt[ihl:totalLen]
	require.GreaterOrEqual(t, len(tcpBytes), 20)
	// Verify TCP checksum
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice(), uint16(len(tcpBytes)))
	require.Equal(t, uint16(0xffff), checksum.Checksum(tcpBytes, pseudo), "invalid TCP checksum")
	srcPort = binary.BigEndian.Uint16(tcpBytes[0:2])
	dstPort = binary.BigEndian.Uint16(tcpBytes[2:4])
	seq = binary.BigEndian.Uint32(tcpBytes[4:8])
	ack = binary.BigEndian.Uint32(tcpBytes[8:12])
	dataOff := int(tcpBytes[12]>>4) * 4
	require.GreaterOrEqual(t, dataOff, 20)
	require.LessOrEqual(t, dataOff, len(tcpBytes))
	flags = header.TCPFlags(tcpBytes[13])
	window = binary.BigEndian.Uint16(tcpBytes[14:16])
	opts = tcpBytes[20:dataOff]
	payload = tcpBytes[dataOff:]
	return
}

// -----------------------------------------------------------------------------
// 1. TCP Full Lifecycle, Deferred SYN-ACK, Bulk Echo under CUBIC / BBR / Reno
// -----------------------------------------------------------------------------

func TestGoStackCongestionControlInvalid(t *testing.T) {
	_, err := NewGo(StackOptions{
		Handler:              &testHandler{},
		Logger:               logger.NOP(),
		TCPCongestionControl: "unknown-cc-algo",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown congestion control")
}

func TestGoStackTCPBulkEcho(t *testing.T) {
	cases := []struct {
		name    string
		cc      string
		profile BufferProfile
	}{
		{name: "default_cubic", cc: "", profile: BufferProfileDefault},
		{name: "cubic_compact", cc: "cubic", profile: BufferProfileCompact},
		{name: "bbr_full", cc: "bbr", profile: BufferProfileFull},
		{name: "reno_compact", cc: "reno", profile: BufferProfileCompact},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allowHandshake := make(chan struct{})
			handlerDone := make(chan error, 1)

			handler := &testHandler{
				tcp: func(_ context.Context, conn net.Conn, meta M.Metadata) error {
					defer conn.Close()
					if meta.Destination.String() != "1.1.1.1:443" {
						handlerDone <- fmt.Errorf("unexpected destination: %s", meta.Destination)
						return nil
					}
					<-allowHandshake
					_, err := io.Copy(conn, conn)
					if cw, ok := conn.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					handlerDone <- err
					return nil
				},
			}

			_, mockIO := newGoMockStack(t, handler, func(opts *StackOptions) {
				opts.TCPCongestionControl = tc.cc
				opts.BufferProfile = tc.profile
			})

			client := netip.MustParseAddr("198.18.0.2")
			server := netip.MustParseAddr("1.1.1.1")
			const clientPort uint16 = 41000
			const serverPort uint16 = 443
			const clientISN uint32 = 100000

			// MSS 1460 + SACK Permitted + Window Scale 4
			synOpts := []byte{
				2, 4, 0x05, 0xb4, // MSS = 1460
				4, 2, // SACK Permitted
				3, 3, 4, // Window Scale = 4 (shift 4 -> 65535 << 4 = ~1 MiB)
				1, 1, 1, // NOP padding to 12 bytes
			}
			mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN, 0, header.TCPFlagSyn, 65535, synOpts, nil))

			// Verify SYN-ACK is deferred until handler starts reading/handshaking.
			mockIO.expectNoPacket(t, 40*time.Millisecond)
			close(allowHandshake)

			synAck := mockIO.readTCP(t, 3*time.Second)
			_, _, serverISN, ackNum, flags, synAckWin, synAckOpts, _ := parseTCPv4(t, synAck)
			require.Equal(t, header.TCPFlagSyn|header.TCPFlagAck, flags&(header.TCPFlagSyn|header.TCPFlagAck))
			require.Equal(t, clientISN+1, ackNum)
			parsedSynAck := header.ParseSynOptions(synAckOpts, true)
			serverWinScale := uint8(0)
			if parsedSynAck.WS > 0 {
				serverWinScale = uint8(parsedSynAck.WS)
			}
			// Per RFC 7323, SYN-ACK window is unscaled.
			serverEdge := clientISN + 1 + uint32(synAckWin)

			// Complete 3-way handshake
			mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN+1, serverISN+1, header.TCPFlagAck, 65535, nil, nil))

			// Prepare 256 KiB deterministic payload
			const totalBytes = 256 << 10
			payload := make([]byte, totalBytes)
			for i := range payload {
				payload[i] = byte((i*31 + 17) & 0xff)
			}

			// Send payload respecting server's advertised receive window while receiving echoed segments and ACKing them.
			var received []byte
			expectedServerSeq := serverISN + 1
			serverFIN := false
			sentOffset := 0
			const chunkSize = 1400
			clientFIN := false
			clientAcked := clientISN + 1

			deadline := time.Now().Add(15 * time.Second)
			for !serverFIN {
				require.True(t, time.Now().Before(deadline), "bulk echo timed out (sent=%d, received=%d, clientAcked=%d, serverEdge=%d)", sentOffset, len(received), clientAcked-clientISN-1, serverEdge-clientISN-1)

				// Send new data only within the server's advertised receive window.
				for sentOffset < totalBytes {
					nextSeq := clientISN + 1 + uint32(sentOffset)
					avail := int(int32(serverEdge - nextSeq))
					if avail <= 0 {
						break
					}
					n := chunkSize
					if n > avail {
						n = avail
					}
					if sentOffset+n > totalBytes {
						n = totalBytes - sentOffset
					}
					mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, nextSeq, expectedServerSeq, header.TCPFlagAck|header.TCPFlagPsh, 65535, nil, payload[sentOffset:sentOffset+n]))
					sentOffset += n
				}
				if sentOffset == totalBytes && !clientFIN {
					mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN+1+uint32(totalBytes), expectedServerSeq, header.TCPFlagAck|header.TCPFlagFin, 65535, nil, nil))
					clientFIN = true
				}

				pkt, ok := mockIO.popOut(50 * time.Millisecond)
				if !ok {
					continue
				}
				if len(pkt) < 40 || pkt[0]>>4 != 4 || pkt[9] != 6 {
					continue
				}
				_, _, segSeq, segAck, segFlags, segWin, _, segPayload := parseTCPv4(t, pkt)
				if int32(segAck-clientAcked) > 0 {
					clientAcked = segAck
				}
				edge := segAck + (uint32(segWin) << serverWinScale)
				if int32(edge-serverEdge) > 0 {
					serverEdge = edge
				}
				if len(segPayload) > 0 && segSeq == expectedServerSeq {
					received = append(received, segPayload...)
					expectedServerSeq += uint32(len(segPayload))
				}
				if segFlags&header.TCPFlagFin != 0 && segSeq+uint32(len(segPayload)) == expectedServerSeq {
					expectedServerSeq++
					serverFIN = true
				}
				// Send ACK for received data / FIN
				if len(segPayload) > 0 || segFlags&header.TCPFlagFin != 0 {
					nextClientSeq := clientISN + 1 + uint32(sentOffset)
					if clientFIN {
						nextClientSeq++
					}
					mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, nextClientSeq, expectedServerSeq, header.TCPFlagAck, 65535, nil, nil))
				}
			}

			require.Equal(t, totalBytes, len(received))
			require.Equal(t, sha256.Sum256(payload), sha256.Sum256(received))

			select {
			case err := <-handlerDone:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("handler did not finish")
			}
		})
	}
}

// -----------------------------------------------------------------------------
// 2. TCP Handler Error -> RST, GoConn Concurrency under -race, Socket Options
// -----------------------------------------------------------------------------

func TestGoTCPHandlerErrorResets(t *testing.T) {
	handler := &testHandler{
		tcp: func(context.Context, net.Conn, M.Metadata) error {
			return errors.New("rejected by policy")
		},
	}
	_, mockIO := newGoMockStack(t, handler, nil)

	client, server := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("1.1.1.1")
	mockIO.push(buildTCPSegment(client, server, 42001, 443, 500, 0, header.TCPFlagSyn, 65535, nil, nil))

	seg := mockIO.readTCP(t, 3*time.Second)
	_, _, _, _, flags, _, _, _ := parseTCPv4(t, seg)
	require.NotZero(t, flags&header.TCPFlagRst, "expected RST on handler error")
}

func TestGoStackTCPConnConcurrencyAndOptions(t *testing.T) {
	connCh := make(chan *GoConn, 1)
	handler := &testHandler{
		tcp: func(_ context.Context, conn net.Conn, _ M.Metadata) error {
			gc := conn.(*GoConn)
			connCh <- gc
			// Hold until test completes
			buf := make([]byte, 128)
			_, _ = gc.Read(buf)
			return nil
		},
	}
	_, mockIO := newGoMockStack(t, handler, nil)

	client, server := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("1.1.1.1")
	const clientISN uint32 = 2000
	mockIO.push(buildTCPSegment(client, server, 42002, 443, clientISN, 0, header.TCPFlagSyn, 65535, nil, nil))

	var gc *GoConn
	select {
	case gc = <-connCh:
	case <-time.After(3 * time.Second):
		t.Fatal("did not receive GoConn")
	}

	synAck := mockIO.readTCP(t, 3*time.Second)
	_, _, serverISN, _, _, _, _, _ := parseTCPv4(t, synAck)
	mockIO.push(buildTCPSegment(client, server, 42002, 443, clientISN+1, serverISN+1, header.TCPFlagAck, 65535, nil, nil))

	// Exercise socket options
	require.NoError(t, gc.SetNoDelay(true))
	require.NoError(t, gc.SetNoDelay(false))
	require.NoError(t, gc.SetKeepAlive(true))
	require.NoError(t, gc.SetKeepAlivePeriod(30*time.Second))
	require.NoError(t, gc.SetKeepAlivePeriod(0))
	require.NoError(t, gc.SetKeepAlive(false))
	require.NoError(t, gc.SetLinger(5))
	require.NoError(t, gc.SetLinger(0))
	require.NoError(t, gc.SetReadBuffer(128<<10))
	require.NoError(t, gc.SetWriteBuffer(128<<10))

	// Concurrent Read / Write / CloseRead / CloseWrite / Close / option toggles under -race
	var wg sync.WaitGroup
	wg.Add(6)
	go func() {
		defer wg.Done()
		p := make([]byte, 64)
		for i := 0; i < 10; i++ {
			_, err := gc.Read(p)
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		data := bytes.Repeat([]byte("a"), 512)
		for i := 0; i < 10; i++ {
			_, err := gc.Write(data)
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(5 * time.Millisecond)
		_ = gc.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		time.Sleep(8 * time.Millisecond)
		_ = gc.CloseRead()
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			_ = gc.SetNoDelay(i%2 == 0)
			_ = gc.SetKeepAlive(i%2 == 1)
			_ = gc.SetReadBuffer((64 + i*16) << 10)
			_ = gc.SetWriteBuffer((64 + i*16) << 10)
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(12 * time.Millisecond)
		_ = gc.Close()
	}()

	// Feed a few inbound packets concurrently
	seq := clientISN + 1
	for i := 0; i < 4; i++ {
		msg := []byte("concurrent-chunk")
		mockIO.push(buildTCPSegment(client, server, 42002, 443, seq, serverISN+1, header.TCPFlagAck|header.TCPFlagPsh, 65535, nil, msg))
		seq += uint32(len(msg))
		time.Sleep(2 * time.Millisecond)
	}

	wg.Wait()
}

// -----------------------------------------------------------------------------
// 3. TCP Protocol Edge Cases: OOO Reassembly, OOO FIN, Post-FIN, localMSS, Persist
// -----------------------------------------------------------------------------

func TestGoStackTCPOOOAndPostFIN(t *testing.T) {
	readResult := make(chan string, 1)
	readErrCh := make(chan error, 1)
	handler := &testHandler{
		tcp: func(_ context.Context, conn net.Conn, _ M.Metadata) error {
			defer conn.Close()
			data, err := io.ReadAll(conn)
			readResult <- string(data)
			readErrCh <- err
			return nil
		},
	}
	_, mockIO := newGoMockStack(t, handler, nil)

	client, server := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("1.1.1.1")
	const clientPort uint16 = 43001
	const serverPort uint16 = 443
	const clientISN uint32 = 50000

	synOpts := []byte{2, 4, 0x05, 0xb4, 4, 2, 1, 1} // MSS 1460 + SACK permitted
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN, 0, header.TCPFlagSyn, 65535, synOpts, nil))

	synAck := mockIO.readTCP(t, 3*time.Second)
	_, _, serverISN, _, _, _, _, _ := parseTCPv4(t, synAck)
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN+1, serverISN+1, header.TCPFlagAck, 65535, nil, nil))

	base := clientISN + 1
	// 1. Send OOO segment 3 ("ccc") WITH FIN before segments 1 and 2
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, base+10, serverISN+1, header.TCPFlagAck|header.TCPFlagFin, 65535, nil, []byte("ccc")))
	// Server should send immediate ACK still at base (gap unfilled)
	ackPkt := mockIO.readTCP(t, 3*time.Second)
	_, _, _, ackNum, _, _, _, _ := parseTCPv4(t, ackPkt)
	require.Equal(t, base, ackNum, "ACK must remain at gap start while OOO FIN awaits gap fill")

	// 2. Send OOO segment 2 ("bbbbb")
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, base+5, serverISN+1, header.TCPFlagAck, 65535, nil, []byte("bbbbb")))
	ackPkt = mockIO.readTCP(t, 3*time.Second)
	_, _, _, ackNum, _, _, _, _ = parseTCPv4(t, ackPkt)
	require.Equal(t, base, ackNum)

	// Handler must NOT have seen EOF yet (OOO FIN is preserved, not delivered early)
	select {
	case got := <-readResult:
		t.Fatalf("handler finished early before gap was filled: %q", got)
	case <-time.After(30 * time.Millisecond):
	}

	// 3. Fill the gap with segment 1 ("aaaaa") -> reassembles "aaaaabbbbbccc" + FIN!
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, base, serverISN+1, header.TCPFlagAck, 65535, nil, []byte("aaaaa")))

	// Wait until ACK covers all 13 bytes + FIN (base + 14)
	deadline := time.Now().Add(3 * time.Second)
	gotFinAck := false
	for time.Now().Before(deadline) {
		pkt, ok := mockIO.popOut(200 * time.Millisecond)
		if !ok {
			continue
		}
		if len(pkt) < 40 || pkt[9] != 6 {
			continue
		}
		_, _, _, a, _, _, _, _ := parseTCPv4(t, pkt)
		if a == base+14 {
			gotFinAck = true
			break
		}
	}
	require.True(t, gotFinAck, "expected ACK covering reassembled payload + OOO FIN")

	// 4. Post-FIN payload injection (f0eaee5): send data AFTER FIN sequence; must be rejected!
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, base+14, serverISN+1, header.TCPFlagAck|header.TCPFlagPsh, 65535, nil, []byte("ILLEGAL-POST-FIN")))

	select {
	case got := <-readResult:
		require.Equal(t, "aaaaabbbbbccc", got, "OOO reassembly mismatch or post-FIN payload leaked")
		require.NoError(t, <-readErrCh)
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not complete after OOO FIN merged")
	}
}

func TestGoStackTCPLocalMSSClamp(t *testing.T) {
	handler := &testHandler{
		tcp: func(_ context.Context, conn net.Conn, _ M.Metadata) error {
			defer conn.Close()
			buf := make([]byte, 16)
			_, _ = conn.Read(buf)
			return nil
		},
	}

	// Tiny MTU = 40 (40 - 20 IPv4 - 20 TCP = 0 < TCPMinimumSendMSS) -> must clamp to TCPMinimumSendMSS (68), not underflow!
	stack, mockIO := newGoMockStack(t, handler, func(opts *StackOptions) {
		opts.TunOptions.MTU = 40
	})

	// Direct check on engine.localMSS for tiny and huge MTUs
	require.Equal(t, uint16(header.TCPMinimumSendMSS), stack.engines[0].localMSS(4))
	require.Equal(t, uint16(header.TCPMinimumSendMSS), stack.engines[0].localMSS(6))

	hugeEngine := &goEngine{platformIO: newGoMockIO(100000)}
	require.Equal(t, uint16(header.TCPMaximumMSS), hugeEngine.localMSS(4))
	require.Equal(t, uint16(header.TCPMaximumMSS), hugeEngine.localMSS(6))

	// Wire check: SYN-ACK MSS option must be TCPMinimumSendMSS
	client, server := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("1.1.1.1")
	mockIO.push(buildTCPSegment(client, server, 43002, 443, 100, 0, header.TCPFlagSyn, 65535, nil, nil))

	synAck := mockIO.readTCP(t, 3*time.Second)
	_, _, _, _, flags, _, opts, _ := parseTCPv4(t, synAck)
	require.Equal(t, header.TCPFlagSyn|header.TCPFlagAck, flags&(header.TCPFlagSyn|header.TCPFlagAck))
	parsedOpts := header.ParseSynOptions(opts, true)
	require.Equal(t, uint16(header.TCPMinimumSendMSS), parsedOpts.MSS)
}

func TestGoStackTCPZeroWindowPersistProbe(t *testing.T) {
	writeDone := make(chan error, 1)
	const payloadText = "persist-probe-payload-1234567890"
	handler := &testHandler{
		tcp: func(_ context.Context, conn net.Conn, _ M.Metadata) error {
			defer conn.Close()
			_, err := conn.Write([]byte(payloadText))
			writeDone <- err
			// Wait briefly for peer to ack
			time.Sleep(300 * time.Millisecond)
			return nil
		},
	}
	_, mockIO := newGoMockStack(t, handler, nil)

	client, server := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("1.1.1.1")
	const clientPort uint16 = 43003
	const serverPort uint16 = 443
	const clientISN uint32 = 70000

	// SYN with window = 0
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN, 0, header.TCPFlagSyn, 0, nil, nil))
	synAck := mockIO.readTCP(t, 3*time.Second)
	_, _, serverISN, _, _, _, _, _ := parseTCPv4(t, synAck)

	// Handshake ACK still advertising zero window
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN+1, serverISN+1, header.TCPFlagAck, 0, nil, nil))

	// Wait for persist probe (server has buffered data, peer window == 0 -> must send persist probe!)
	probeDeadline := time.Now().Add(4 * time.Second)
	gotProbe := false
	for time.Now().Before(probeDeadline) {
		pkt, ok := mockIO.popOut(200 * time.Millisecond)
		if !ok {
			continue
		}
		if len(pkt) < 40 || pkt[9] != 6 {
			continue
		}
		_, _, seq, _, _, _, _, data := parseTCPv4(t, pkt)
		// Persist probe is either 0-byte probe at serverISN (snd.una - 1) or 1-byte probe at serverISN+1.
		require.LessOrEqual(t, len(data), 1, "must not send full payload while peer window is 0")
		if (len(data) == 0 && seq == serverISN) || (len(data) == 1 && seq == serverISN+1) {
			gotProbe = true
			break
		}
	}
	require.True(t, gotProbe, "expected zero-window persist probe")

	// Open the peer receive window -> server should immediately transmit full payload!
	mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN+1, serverISN+1, header.TCPFlagAck, 65535, nil, nil))

	var received []byte
	expectedSeq := serverISN + 1
	dataDeadline := time.Now().Add(3 * time.Second)
	for len(received) < len(payloadText) && time.Now().Before(dataDeadline) {
		pkt, ok := mockIO.popOut(200 * time.Millisecond)
		if !ok {
			continue
		}
		if len(pkt) < 40 || pkt[9] != 6 {
			continue
		}
		_, _, seq, _, _, _, _, data := parseTCPv4(t, pkt)
		if len(data) > 0 && seq == expectedSeq {
			received = append(received, data...)
			expectedSeq += uint32(len(data))
			mockIO.push(buildTCPSegment(client, server, clientPort, serverPort, clientISN+1, expectedSeq, header.TCPFlagAck, 65535, nil, nil))
		}
	}
	require.Equal(t, payloadText, string(received))
	require.NoError(t, <-writeDone)
}

// -----------------------------------------------------------------------------
// 4. UDP: Incrementing IPv4 IDs, Header Validation & Padding Trim, Frag, GSO
// -----------------------------------------------------------------------------

func TestGoStackUDPReplyIDsAndValidation(t *testing.T) {
	type udpMsg struct {
		payload string
		writer  N.PacketWriter
	}
	gotCh := make(chan udpMsg, 8)
	handler := &testHandler{
		udp: func(_ context.Context, _ netip.AddrPort, b *buf.Buffer, _ M.Metadata, init func(N.PacketConn) N.PacketWriter) {
			gotCh <- udpMsg{payload: string(b.Bytes()), writer: init(nil)}
			b.Release()
		},
	}
	_, mockIO := newGoMockStack(t, handler, nil)

	client, server := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("8.8.8.8")

	// 1. Valid UDP datagram + 3 replies -> verify unique incrementing IPv4 IDs (aad70fc)
	mockIO.push(udpPacket(client, server, 53, []byte("ping")))
	var msg udpMsg
	select {
	case msg = <-gotCh:
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not receive valid UDP datagram")
	}
	require.Equal(t, "ping", msg.payload)

	var ids [3]uint16
	for i := 0; i < 3; i++ {
		var reply *buf.Buffer
		if i < 2 {
			reply = buf.NewSize(64)
			reply.Resize(N.CalculateFrontHeadroom(msg.writer), 0)
			_, _ = reply.WriteString(fmt.Sprintf("reply-%d", i))
		} else {
			// Exercise no-headroom fallback path
			reply = buf.As([]byte(fmt.Sprintf("reply-%d", i))).ToOwned()
		}
		require.NoError(t, msg.writer.WritePacket(reply, M.SocksaddrFrom(server, 53)))
		pkt := mockIO.readPacket(t, 3*time.Second)
		ipHdr := header.IPv4(pkt[:20])
		require.True(t, ipHdr.IsChecksumValid())
		ids[i] = ipHdr.ID()
		udpHdr := header.UDP(pkt[20:])
		require.Equal(t, fmt.Sprintf("reply-%d", i), string(udpHdr.Payload()))
		pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice(), udpHdr.Length())
		require.Equal(t, uint16(0xffff), checksum.Checksum(pkt[20:], pseudo))
	}
	require.NotZero(t, ids[0], "IPv4 ID must not be 0")
	require.Equal(t, ids[0]+1, ids[1], "IPv4 IDs must increment uniquely")
	require.Equal(t, ids[1]+1, ids[2], "IPv4 IDs must increment uniquely")

	// 2. Trailing IP padding beyond udpHdr.Length() must be trimmed (616db1c)
	paddedUDP := make([]byte, 8+len("exact")+12)
	binary.BigEndian.PutUint16(paddedUDP[0:2], 12345)
	binary.BigEndian.PutUint16(paddedUDP[2:4], 53)
	binary.BigEndian.PutUint16(paddedUDP[4:6], uint16(8+len("exact")))
	copy(paddedUDP[8:], "exact")
	copy(paddedUDP[8+len("exact"):], "TRAILING_PAD")
	mockIO.push(ipPacket(client, server, 17, paddedUDP))
	select {
	case msg = <-gotCh:
		require.Equal(t, "exact", msg.payload, "trailing IP padding must be trimmed")
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not receive padded UDP datagram")
	}

	// 3. Invalid UDP header lengths (< 8 and > len(transport)) must be dropped (616db1c)
	shortLenUDP := make([]byte, 12)
	binary.BigEndian.PutUint16(shortLenUDP[0:2], 12345)
	binary.BigEndian.PutUint16(shortLenUDP[2:4], 53)
	binary.BigEndian.PutUint16(shortLenUDP[4:6], 4) // < 8
	mockIO.push(ipPacket(client, server, 17, shortLenUDP))

	overLenUDP := make([]byte, 12)
	binary.BigEndian.PutUint16(overLenUDP[0:2], 12345)
	binary.BigEndian.PutUint16(overLenUDP[2:4], 53)
	binary.BigEndian.PutUint16(overLenUDP[4:6], 100) // > 12
	mockIO.push(ipPacket(client, server, 17, overLenUDP))

	select {
	case bad := <-gotCh:
		t.Fatalf("expected invalid UDP datagrams to be dropped, got %q", bad.payload)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestGoStackUDPFragmentation(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		writerCh := make(chan N.PacketWriter, 1)
		handler := &testHandler{
			udp: func(_ context.Context, _ netip.AddrPort, b *buf.Buffer, _ M.Metadata, init func(N.PacketConn) N.PacketWriter) {
				writerCh <- init(nil)
				b.Release()
			},
		}
		_, mockIO := newGoMockStack(t, handler, nil)

		client, server := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("8.8.8.8")
		mockIO.push(udpPacket(client, server, 53, []byte("init")))
		writer := <-writerCh

		large := bytes.Repeat([]byte("V4FRAG!"), 500) // 3500 bytes > 1500 MTU
		b := buf.NewSize(N.CalculateFrontHeadroom(writer) + len(large))
		b.Resize(N.CalculateFrontHeadroom(writer), 0)
		_, _ = b.Write(large)
		require.NoError(t, writer.WritePacket(b, M.SocksaddrFrom(server, 53)))

		var frags [][]byte
		for {
			pkt := mockIO.readPacket(t, 3*time.Second)
			ipHdr := header.IPv4(pkt[:20])
			require.True(t, ipHdr.IsChecksumValid())
			require.LessOrEqual(t, len(pkt), 1500)
			frags = append(frags, pkt)
			if ipHdr.Flags()&header.IPv4FlagMoreFragments == 0 {
				break
			}
		}
		require.GreaterOrEqual(t, len(frags), 3)

		// Reassemble IPv4 fragments and verify payload + UDP checksum
		firstID := header.IPv4(frags[0][:20]).ID()
		reassembled := make([]byte, 8+len(large))
		for _, f := range frags {
			ipHdr := header.IPv4(f[:20])
			require.Equal(t, firstID, ipHdr.ID())
			off := int(ipHdr.FragmentOffset())
			copy(reassembled[off:], f[20:ipHdr.TotalLength()])
		}
		udpHdr := header.UDP(reassembled)
		require.Equal(t, large, udpHdr.Payload())
		pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, server.AsSlice(), client.AsSlice(), udpHdr.Length())
		require.Equal(t, uint16(0xffff), checksum.Checksum(reassembled, pseudo))
	})

	t.Run("ipv6", func(t *testing.T) {
		writerCh := make(chan N.PacketWriter, 1)
		handler := &testHandler{
			udp: func(_ context.Context, _ netip.AddrPort, b *buf.Buffer, _ M.Metadata, init func(N.PacketConn) N.PacketWriter) {
				writerCh <- init(nil)
				b.Release()
			},
		}
		_, mockIO := newGoMockStack(t, handler, nil)

		client, server := netip.MustParseAddr("fd00::2"), netip.MustParseAddr("2001:4860:4860::8888")
		mockIO.push(udpPacket(client, server, 53, []byte("init6")))
		writer := <-writerCh

		large := bytes.Repeat([]byte("V6FRAG!"), 500) // 3500 bytes > 1500 MTU
		b := buf.NewSize(N.CalculateFrontHeadroom(writer) + len(large))
		b.Resize(N.CalculateFrontHeadroom(writer), 0)
		_, _ = b.Write(large)
		require.NoError(t, writer.WritePacket(b, M.SocksaddrFrom(server, 53)))

		var frags [][]byte
		for {
			pkt := mockIO.readPacket(t, 3*time.Second)
			require.Equal(t, byte(6), pkt[0]>>4)
			require.LessOrEqual(t, len(pkt), 1500)
			require.Equal(t, byte(header.IPv6FragmentHeader), pkt[6])
			frags = append(frags, pkt)
			fragOffFlags := binary.BigEndian.Uint16(pkt[42:44])
			if fragOffFlags&1 == 0 { // M flag == 0
				break
			}
		}
		require.GreaterOrEqual(t, len(frags), 3)

		firstID := binary.BigEndian.Uint32(frags[0][44:48])
		reassembled := make([]byte, 8+len(large))
		for _, f := range frags {
			require.Equal(t, firstID, binary.BigEndian.Uint32(f[44:48]))
			off := int(binary.BigEndian.Uint16(f[42:44]) & 0xfff8)
			payLen := int(binary.BigEndian.Uint16(f[4:6])) - 8
			copy(reassembled[off:], f[48:48+payLen])
		}
		udpHdr := header.UDP(reassembled)
		require.Equal(t, large, udpHdr.Payload())
		pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, server.AsSlice(), client.AsSlice(), udpHdr.Length())
		require.Equal(t, uint16(0xffff), checksum.Checksum(reassembled, pseudo))
	})
}

func TestGoStackUDPGSOBoundsCheck(t *testing.T) {
	received := make(chan []byte, 16)
	handler := &testHandler{
		udp: func(_ context.Context, _ netip.AddrPort, b *buf.Buffer, _ M.Metadata, _ func(N.PacketConn) N.PacketWriter) {
			received <- append([]byte(nil), b.Bytes()...)
			b.Release()
		},
	}
	_, mockIO := newGoMockStack(t, handler, nil)

	client, server := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("8.8.8.8")

	// 1. count == 129 > goGSOMaxSegments (128) must be rejected without panic or allocation storm
	tooManyPayload := bytes.Repeat([]byte("x"), 129*10)
	tooManyPkt := udpPacket(client, server, 53, tooManyPayload)
	mockIO.pushWithMeta(tooManyPkt, ForwardFrameMeta{
		gsoType:        goUDPGSOType,
		gsoSize:        10,
		checksumStart:  20,
		checksumOffset: goUDPChecksumOffset,
		needsChecksum:  true,
	})

	// 2. headerLength + gsoSize > mtu must be rejected
	oversizePkt := udpPacket(client, server, 53, bytes.Repeat([]byte("y"), 2000))
	mockIO.pushWithMeta(oversizePkt, ForwardFrameMeta{
		gsoType:        goUDPGSOType,
		gsoSize:        1500, // 28 + 1500 > 1500 MTU
		checksumStart:  20,
		checksumOffset: goUDPChecksumOffset,
		needsChecksum:  true,
	})

	select {
	case got := <-received:
		t.Fatalf("expected oversized/excessive GSO frames to be rejected, got %d bytes", len(got))
	case <-time.After(50 * time.Millisecond):
	}

	// 3. Valid UDP GSO aggregate (3 segments: 100, 100, 50 bytes) must split & deliver all 3
	validPayload := append(append(bytes.Repeat([]byte("A"), 100), bytes.Repeat([]byte("B"), 100)...), bytes.Repeat([]byte("C"), 50)...)
	validPkt := udpPacket(client, server, 53, validPayload)
	mockIO.pushWithMeta(validPkt, ForwardFrameMeta{
		gsoType:        goUDPGSOType,
		gsoSize:        100,
		checksumStart:  20,
		checksumOffset: goUDPChecksumOffset,
		needsChecksum:  true,
	})

	var segments [][]byte
	for i := 0; i < 3; i++ {
		select {
		case seg := <-received:
			segments = append(segments, seg)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for GSO segment %d", i)
		}
	}
	require.Equal(t, bytes.Repeat([]byte("A"), 100), segments[0])
	require.Equal(t, bytes.Repeat([]byte("B"), 100), segments[1])
	require.Equal(t, bytes.Repeat([]byte("C"), 50), segments[2])
}

func TestGoStackUDPForwardMulticast(t *testing.T) {
	type udpMsg struct {
		destination M.Socksaddr
		payload     string
	}

	t.Run("disabled_by_default", func(t *testing.T) {
		received := make(chan udpMsg, 4)
		handler := &testHandler{
			udp: func(_ context.Context, _ netip.AddrPort, b *buf.Buffer, meta M.Metadata, _ func(N.PacketConn) N.PacketWriter) {
				received <- udpMsg{destination: meta.Destination, payload: string(b.Bytes())}
				b.Release()
			},
		}
		_, mockIO := newGoMockStack(t, handler, nil)

		mockIO.push(udpPacket(netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("224.0.0.251"), 5353, []byte("mdns4")))
		mockIO.push(udpPacket(netip.MustParseAddr("fd00::2"), netip.MustParseAddr("ff02::fb"), 5353, []byte("mdns6")))

		select {
		case got := <-received:
			t.Fatalf("expected multicast UDP to be dropped when disabled, got %s %q", got.destination, got.payload)
		case <-time.After(50 * time.Millisecond):
		}
	})

	t.Run("enabled", func(t *testing.T) {
		receivedUDP := make(chan udpMsg, 4)
		receivedTCP := make(chan M.Socksaddr, 2)
		handler := &testHandler{
			tcp: func(_ context.Context, conn net.Conn, meta M.Metadata) error {
				_ = conn.Close()
				receivedTCP <- meta.Destination
				return nil
			},
			udp: func(_ context.Context, _ netip.AddrPort, b *buf.Buffer, meta M.Metadata, _ func(N.PacketConn) N.PacketWriter) {
				receivedUDP <- udpMsg{destination: meta.Destination, payload: string(b.Bytes())}
				b.Release()
			},
		}
		_, mockIO := newGoMockStack(t, handler, func(options *StackOptions) {
			options.ForwardMulticast = true
		})

		mockIO.push(udpPacket(netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("224.0.0.251"), 5353, []byte("mdns4")))
		mockIO.push(udpPacket(netip.MustParseAddr("fd00::2"), netip.MustParseAddr("ff02::fb"), 5353, []byte("mdns6")))

		got := make(map[string]string, 2)
		for i := 0; i < 2; i++ {
			select {
			case msg := <-receivedUDP:
				got[msg.destination.String()] = msg.payload
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for forwarded multicast UDP packet")
			}
		}
		require.Equal(t, map[string]string{
			"224.0.0.251:5353": "mdns4",
			"[ff02::fb]:5353":  "mdns6",
		}, got)

		// Subnet broadcast UDP and multicast TCP must still be dropped.
		mockIO.push(udpPacket(netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("198.18.0.3"), 5353, []byte("bcast")))
		mockIO.push(buildTCPSegment(netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("224.0.0.251"), 42001, 443, 100, 0, header.TCPFlagSyn, 65535, nil, nil))

		select {
		case msg := <-receivedUDP:
			t.Fatalf("expected broadcast UDP to be dropped, got %s %q", msg.destination, msg.payload)
		case dst := <-receivedTCP:
			t.Fatalf("expected multicast TCP to be dropped, got %s", dst)
		case <-time.After(50 * time.Millisecond):
		}
	})
}

// -----------------------------------------------------------------------------
// 5. ICMP: Local Echo, Remote ErrReset, ErrDrop, Generic Error (No Fake Echo!), (nil, nil)
// -----------------------------------------------------------------------------

func TestGoStackICMP(t *testing.T) {
	t.Run("local_echo_v4_and_v6", func(t *testing.T) {
		_, mockIO := newGoMockStack(t, &testHandler{}, nil)

		// IPv4 echo to TUN's own IP (198.18.0.1)
		client4, local4 := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("198.18.0.1")
		echo4 := []byte{8, 0, 0, 0, 0, 7, 0, 1, 'p', 'i', 'n', 'g'}
		mockIO.push(transportPacket(client4, local4, 1, echo4))
		reply4 := mockIO.readPacket(t, 3*time.Second)
		require.Equal(t, byte(1), reply4[9])
		require.Equal(t, byte(0), reply4[20], "expected ICMPv4 echo reply")
		require.Equal(t, local4, netip.AddrFrom4([4]byte(reply4[12:16])))
		require.Equal(t, "ping", string(reply4[28:]))
		require.True(t, header.IPv4(reply4[:20]).IsChecksumValid())
		require.Equal(t, uint16(0xffff), checksum.Checksum(reply4[20:], 0))

		// IPv6 echo to TUN's own IP (fd00::1)
		client6, local6 := netip.MustParseAddr("fd00::2"), netip.MustParseAddr("fd00::1")
		echo6 := []byte{byte(header.ICMPv6EchoRequest), 0, 0, 0, 0, 9, 0, 2, 'v', '6'}
		mockIO.push(transportPacket(client6, local6, byte(header.ICMPv6ProtocolNumber), echo6))
		reply6 := mockIO.readPacket(t, 3*time.Second)
		require.Equal(t, byte(header.ICMPv6ProtocolNumber), reply6[6])
		require.Equal(t, byte(header.ICMPv6EchoReply), reply6[40], "expected ICMPv6 echo reply")
		require.Equal(t, "v6", string(reply6[48:]))
	})

	t.Run("remote_err_reset", func(t *testing.T) {
		handler := &testHandler{
			prepare: func(DirectRouteContext) (DirectRouteDestination, error) {
				return nil, ErrReset
			},
		}
		_, mockIO := newGoMockStack(t, handler, nil)

		client, remote := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("9.9.9.9")
		echo := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'r', 's', 't'}
		mockIO.push(transportPacket(client, remote, 1, echo))

		reply := mockIO.readPacket(t, 3*time.Second)
		require.Equal(t, byte(1), reply[9])
		require.Equal(t, byte(header.ICMPv4DstUnreachable), reply[20], "expected ICMP Destination Unreachable")
	})

	t.Run("remote_err_drop", func(t *testing.T) {
		var called atomic.Int32
		handler := &testHandler{
			prepare: func(DirectRouteContext) (DirectRouteDestination, error) {
				called.Add(1)
				return nil, ErrDrop
			},
		}
		_, mockIO := newGoMockStack(t, handler, nil)

		client, remote := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("9.9.9.9")
		echo := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'd', 'r', 'p'}
		mockIO.push(transportPacket(client, remote, 1, echo))

		mockIO.expectNoPacket(t, 80*time.Millisecond)
		require.Equal(t, int32(1), called.Load())
	})

	t.Run("remote_generic_error_no_fake_echo", func(t *testing.T) {
		var called atomic.Int32
		handler := &testHandler{
			prepare: func(DirectRouteContext) (DirectRouteDestination, error) {
				called.Add(1)
				return nil, errors.New("upstream unreachable / dial failed")
			},
		}
		_, mockIO := newGoMockStack(t, handler, nil)

		client, remote := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("9.9.9.9")
		echo := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'e', 'r', 'r'}
		mockIO.push(transportPacket(client, remote, 1, echo))

		// Fork-specific bug fix: non-ErrReset / non-ErrDrop error must NOT fall through to goAnswerEcho!
		mockIO.expectNoPacket(t, 80*time.Millisecond)
		require.Equal(t, int32(1), called.Load())
	})

	t.Run("remote_nil_nil_local_echo", func(t *testing.T) {
		handler := &testHandler{
			prepare: func(DirectRouteContext) (DirectRouteDestination, error) {
				return nil, nil
			},
		}
		_, mockIO := newGoMockStack(t, handler, nil)

		client, remote := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("9.9.9.9")
		echo := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'l', 'o', 'c'}
		mockIO.push(transportPacket(client, remote, 1, echo))

		reply := mockIO.readPacket(t, 3*time.Second)
		require.Equal(t, byte(1), reply[9])
		require.Equal(t, byte(0), reply[20], "expected local echo reply when PrepareConnection returns (nil, nil)")
		require.Equal(t, remote, netip.AddrFrom4([4]byte(reply[12:16])))
		require.Equal(t, "loc", string(reply[28:]))
	})
}

// -----------------------------------------------------------------------------
// 6. Core Data Structures & Helpers
// -----------------------------------------------------------------------------

func TestGoWheelSkipAdvanceAndOverflow(t *testing.T) {
	var wheel goWheel

	// Empty wheel reports no deadline and skips huge jumps in O(1)
	_, ok := wheel.nextDeadline()
	require.False(t, ok)
	wheel.advance(int64(time.Hour))
	require.Equal(t, int64(time.Hour)/goWheelTick, wheel.currentTick)

	base := wheel.currentTick * goWheelTick
	var fired []string

	n0 := &goWheelNode{expire: func(int64) { fired = append(fired, "level0") }}
	n1 := &goWheelNode{expire: func(int64) { fired = append(fired, "level1") }}
	nOver1 := &goWheelNode{expire: func(int64) { fired = append(fired, "overflow-30s") }}
	nOver2 := &goWheelNode{expire: func(int64) { fired = append(fired, "overflow-5m") }}
	nCancel := &goWheelNode{expire: func(int64) { fired = append(fired, "cancelled") }}

	wheel.schedule(n0, base+int64(50*time.Millisecond))
	wheel.schedule(n1, base+int64(500*time.Millisecond))
	wheel.schedule(nOver1, base+int64(30*time.Second))
	wheel.schedule(nOver2, base+int64(5*time.Minute))
	wheel.schedule(nCancel, base+int64(100*time.Millisecond))
	wheel.cancel(nCancel)

	// Next deadline should be level0 (~50ms)
	dl, ok := wheel.nextDeadline()
	require.True(t, ok)
	require.Equal(t, base+int64(50*time.Millisecond), dl)

	wheel.advance(base + int64(60*time.Millisecond))
	require.Equal(t, []string{"level0"}, fired)

	// Advance past level1
	wheel.advance(base + int64(600*time.Millisecond))
	require.Equal(t, []string{"level0", "level1"}, fired)

	// Now ONLY overflow timers remain: nextDeadline must point at overflowMin's rotation landing
	// (~24.576s, i.e., >= 3 rotations of 8.192s), NOT just the immediate next 8.192s rotation!
	dl, ok = wheel.nextDeadline()
	require.True(t, ok)
	require.Greater(t, dl-wheel.currentTick*goWheelTick, int64(15*time.Second), "overflowMin should skip empty 8.192s rotations")
	require.LessOrEqual(t, dl, base+int64(30*time.Second))

	// Jump straight across 30s
	wheel.advance(base + int64(31*time.Second))
	require.Equal(t, []string{"level0", "level1", "overflow-30s"}, fired)

	// Jump straight across 5 minutes
	wheel.advance(base + int64(6*time.Minute))
	require.Equal(t, []string{"level0", "level1", "overflow-30s", "overflow-5m"}, fired)

	_, ok = wheel.nextDeadline()
	require.False(t, ok)
}

func TestGoDescriptorRingAndScoreboard(t *testing.T) {
	var pool goDescriptorPool
	ring := goDescriptorRing{
		blockMask: 1, // 2 blocks -> capacity 128
		capacity:  2 * goDescriptorBlockCapacity,
		pool:      &pool,
	}

	// Push more than capacity to trigger overflow slice + amend coalescing
	const totalEntries = 200
	for i := 1; i <= totalEntries; i++ {
		ring.push(goSentDescriptor{
			endOffset: uint64(i * 1000),
			sentAt:    int32(i),
		})
	}
	require.True(t, ring.overflowed.Load())

	// Push two identical amend descriptors in overflow -> should coalesce flags
	ring.push(goSentDescriptor{
		endOffset: 50000,
		sentAt:    10000, // range [40000, 50000]
		flags:     goDescriptorAmend | goDescriptorDropped,
	})
	ring.push(goSentDescriptor{
		endOffset: 50000,
		sentAt:    10000,
		flags:     goDescriptorAmend | goDescriptorRetransmitted,
	})

	var sb goScoreboard
	sb.drain(&ring, 0)
	require.False(t, ring.overflowed.Load())
	require.Len(t, sb.entries, totalEntries)

	// Verify amend marked [40000, 50000] (entries with endOffset 41000..50000) with both flags
	for _, entry := range sb.entries {
		if entry.endOffset > 40000 && entry.endOffset <= 50000 {
			require.NotZero(t, entry.flags&goDescriptorDropped)
			require.NotZero(t, entry.flags&goDescriptorRetransmitted)
		} else {
			require.Zero(t, entry.flags&(goDescriptorDropped|goDescriptorRetransmitted))
		}
	}

	// Split entry 0 (endOffset=1000) at 400
	sb.split(0, 400)
	require.Len(t, sb.entries, totalEntries+1)
	require.Equal(t, uint64(400), sb.entries[0].endOffset)
	require.Equal(t, uint64(1000), sb.entries[1].endOffset)

	// Advance past all entries and trim
	sb.advance(uint64(totalEntries * 1000))
	require.Empty(t, sb.entries)
	sb.trim()
	require.Nil(t, sb.entries)

	ring.release()
}

func TestGoSlabPoolAndReadSlots(t *testing.T) {
	pressure := MemoryPressureNone
	pool := newGoSlabPool(func() MemoryPressure { return pressure }, 4)
	defer pool.close()

	var holder goSlabHolder
	chain := goSlabChain{pool: pool, holder: &holder, maxSlots: 8}
	chain.reserve(0, goSlabSize*2)
	require.Equal(t, int32(2), pool.inUse.Load())
	require.Equal(t, int32(1), pool.holders.Load())

	data := bytes.Repeat([]byte{0x5a}, goSlabSize+123)
	chain.writeAt(0, data)
	got := make([]byte, len(data))
	chain.readAt(0, got)
	require.Equal(t, data, got)

	// Share bytes under pressure levels
	require.Equal(t, uint64(0), pool.shareBytes())
	pressure = MemoryPressureWarning
	require.GreaterOrEqual(t, pool.shareBytes(), uint64(goSlabShareMin))
	pressure = MemoryPressureCritical
	require.Equal(t, uint64(goSlabShareMin), pool.shareBytes())
	pressure = MemoryPressureNone

	chain.releaseAll()
	require.Equal(t, int32(0), pool.inUse.Load())
	require.Equal(t, int32(0), pool.holders.Load())
	pool.purge()

	// Test goReadSlots configure / wake / slot / sleep / reconfigure / release
	var slots goReadSlots
	slots.configure(4, 2048)
	slots.wake(2)
	b0 := slots.slot(0)
	require.NotNil(t, b0)
	_, err := b0.Write([]byte("slot-zero"))
	require.NoError(t, err)
	require.Equal(t, "slot-zero", string(b0.Bytes()))

	b3 := slots.slot(3)
	require.NotNil(t, b3)
	slots.sleep()
	// Re-acquire after sleep must work cleanly
	b0Again := slots.slot(0)
	require.NotNil(t, b0Again)
	// Reconfigure with different dimensions
	slots.configure(2, 4096)
	require.NotNil(t, slots.slot(1))
	slots.release()
}

func TestGoReadErrorAndRetry(t *testing.T) {
	for _, recoverable := range []error{
		syscall.EAGAIN,
		syscall.EINTR,
		syscall.ENOMEM,
		syscall.ENOBUFS,
		E.Cause(syscall.EAGAIN, "wrapped"),
	} {
		require.True(t, IsRecoverableReadError(recoverable), "expected recoverable: %v", recoverable)
	}
	for _, fatal := range []error{
		syscall.EIO,
		syscall.EBADF,
		syscall.EINVAL,
		os.ErrClosed,
		errors.New("unrecoverable"),
	} {
		require.False(t, IsRecoverableReadError(fatal), "expected non-recoverable: %v", fatal)
	}

	var retry ReadRetry
	expected := []time.Duration{
		5 * time.Millisecond,
		10 * time.Millisecond,
		20 * time.Millisecond,
		40 * time.Millisecond,
		80 * time.Millisecond,
		160 * time.Millisecond,
		320 * time.Millisecond,
		640 * time.Millisecond,
		time.Second,
		time.Second,
	}
	for _, want := range expected {
		require.Equal(t, want, retry.NextDelay())
	}
	retry.Reset()
	require.Equal(t, 5*time.Millisecond, retry.NextDelay())
}

func TestChecksumEquivalence(t *testing.T) {
	// 1. checksum.Fold equivalence
	foldCases := []uint64{0, 1, 0xffff, 0x10000, 0x1ffff, 0xdeadbeefcafebabe, ^uint64(0)}
	for _, acc := range foldCases {
		ref := acc
		for ref>>16 != 0 {
			ref = (ref & 0xffff) + (ref >> 16)
		}
		require.Equal(t, uint16(ref), checksum.Fold(acc), "Fold mismatch for 0x%x", acc)
	}

	// 2. header.PseudoHeaderChecksum equivalence (IPv4 & IPv6)
	v4Src := []byte{198, 18, 0, 2}
	v4Dst := []byte{1, 1, 1, 1}
	for _, proto := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber} {
		for _, length := range []uint16{0, 8, 20, 1460, 65535} {
			var pseudo [12]byte
			copy(pseudo[0:4], v4Src)
			copy(pseudo[4:8], v4Dst)
			pseudo[9] = byte(proto)
			binary.BigEndian.PutUint16(pseudo[10:12], length)
			want := checksum.Checksum(pseudo[:], 0)
			got := header.PseudoHeaderChecksum(proto, v4Src, v4Dst, length)
			require.Equal(t, want, got, "IPv4 PseudoHeaderChecksum proto=%d len=%d", proto, length)
		}
	}

	v6Src := netip.MustParseAddr("fd00:1234:5678::2").AsSlice()
	v6Dst := netip.MustParseAddr("2001:4860:4860::8888").AsSlice()
	for _, proto := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber, header.ICMPv6ProtocolNumber} {
		for _, length := range []uint16{0, 8, 40, 1440, 65535} {
			var pseudo [40]byte
			copy(pseudo[0:16], v6Src)
			copy(pseudo[16:32], v6Dst)
			binary.BigEndian.PutUint32(pseudo[32:36], uint32(length))
			pseudo[39] = byte(proto)
			want := checksum.Checksum(pseudo[:], 0)
			got := header.PseudoHeaderChecksum(proto, v6Src, v6Dst, length)
			require.Equal(t, want, got, "IPv6 PseudoHeaderChecksum proto=%d len=%d", proto, length)
		}
	}

	// 3. header.IPv4.CalculateChecksum & IsChecksumValid (20-byte & with IP options)
	for _, hdrLen := range []int{20, 24, 32, 60} {
		raw := make([]byte, hdrLen)
		raw[0] = byte(0x40 | (hdrLen / 4))
		raw[1] = 0x10
		binary.BigEndian.PutUint16(raw[2:4], uint16(hdrLen+100))
		binary.BigEndian.PutUint16(raw[4:6], 0xabcd)
		raw[8] = 64
		raw[9] = 6
		copy(raw[12:16], v4Src)
		copy(raw[16:20], v4Dst)
		for i := 20; i < hdrLen; i++ {
			raw[i] = byte(i*7 + 3)
		}
		// Put non-zero garbage in the header checksum field (bytes 10..12) to verify CalculateChecksum ignores it.
		raw[10] = 0xde
		raw[11] = 0xad
		ipHdr := header.IPv4(raw)
		ref := append([]byte(nil), raw...)
		ref[10], ref[11] = 0, 0
		want := checksum.Checksum(ref, 0)
		got := ipHdr.CalculateChecksum()
		require.Equal(t, want, got, "IPv4 CalculateChecksum hdrLen=%d", hdrLen)

		ipHdr.SetChecksum(^got)
		require.True(t, ipHdr.IsChecksumValid(), "IPv4 IsChecksumValid hdrLen=%d", hdrLen)
		raw[8] ^= 1
		require.False(t, ipHdr.IsChecksumValid(), "corrupted IPv4 must fail IsChecksumValid")
	}

	// 4. header.UDP.CalculateChecksum equivalence (skips checksum field bytes 6..8)
	for _, partial := range []uint16{0, 0x1234, 0xffff} {
		raw := make([]byte, 8)
		binary.BigEndian.PutUint16(raw[0:2], 54321)
		binary.BigEndian.PutUint16(raw[2:4], 443)
		binary.BigEndian.PutUint16(raw[4:6], 1280)
		binary.BigEndian.PutUint16(raw[6:8], 0xbeef) // must be ignored by CalculateChecksum
		want := checksum.Checksum(raw[:6], partial)
		got := header.UDP(raw).CalculateChecksum(partial)
		require.Equal(t, want, got, "UDP CalculateChecksum partial=0x%x", partial)
	}
}
