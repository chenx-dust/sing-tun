package tun

import (
	"io"
	"net"
	"syscall"

	"github.com/metacubex/sing/common"
	E "github.com/metacubex/sing/common/exceptions"
	N "github.com/metacubex/sing/common/network"
)

const (
	goSocketEventBatch = 64
	goSpliceTokenShift = 8
	goSpliceReadChunk  = 2 * goSlabSize
)

type SpliceSocket interface {
	syscall.Conn
	io.Closer
	Attach(closer io.Closer) (io.Closer, bool)
	Detach()
}

type SpliceOptions struct {
	ReadCounters  []N.CountFunc
	WriteCounters []N.CountFunc
	OnClose       func(error)
}

type goSpliceSlot struct {
	stream     *GoConn
	generation uint32
}

func (e *goEngine) allocateSpliceToken(stream *GoConn) uint32 {
	var index uint32
	if free := len(e.spliceFree); free > 0 {
		index = e.spliceFree[free-1]
		e.spliceFree = e.spliceFree[:free-1]
	} else {
		index = uint32(len(e.spliceSlots))
		e.spliceSlots = append(e.spliceSlots, goSpliceSlot{})
	}
	slot := &e.spliceSlots[index]
	slot.generation = (slot.generation + 1) & (1<<goSpliceTokenShift - 1)
	if slot.generation == 0 {
		slot.generation = 1
	}
	slot.stream = stream
	return index<<goSpliceTokenShift | slot.generation
}

func (e *goEngine) releaseSpliceToken(token uint32) {
	index := token >> goSpliceTokenShift
	slot := &e.spliceSlots[index]
	slot.stream = nil
	e.spliceFree = append(e.spliceFree, index)
}

func (e *goEngine) spliceSlot(token uint32) *goSpliceSlot {
	index := token >> goSpliceTokenShift
	if index >= uint32(len(e.spliceSlots)) {
		return nil
	}
	slot := &e.spliceSlots[index]
	if slot.generation != token&(1<<goSpliceTokenShift-1) {
		return nil
	}
	return slot
}

func (e *goEngine) dispatchSocketEvents(count int) {
	for index := 0; index < count; index++ {
		event := e.socketEvents[index]
		slot := e.spliceSlot(event.token)
		if slot == nil {
			continue
		}
		if slot.stream != nil {
			e.handleStreamEvent(slot.stream, event)
		}
	}
}

func goCount(counters []N.CountFunc, n int) {
	for _, counter := range counters {
		counter(int64(n))
	}
}

type goSpliceStream struct {
	conn           *GoConn
	owner          SpliceSocket
	original       io.Closer
	socket         goSocket
	token          uint32
	interest       uint8
	options        SpliceOptions
	dirtyNext      *GoConn
	dirty          bool
	blocked        bool
	readStalled    bool
	uploadClosed   bool
	downloadClosed bool
}

func (c *GoConn) Splice(owner SpliceSocket, options SpliceOptions) bool {
	if !c.engine.platformIO.supportsSockets() {
		return false
	}
	c.access.Lock()
	eligible := !c.dead && c.phase == goPhaseEstablished && !c.spliced && c.splicePending == nil
	c.access.Unlock()
	if !eligible {
		return false
	}
	splice := &goSpliceStream{conn: c, owner: owner, options: options}
	original, attached := owner.Attach(splice)
	if !attached {
		return false
	}
	splice.original = original
	socket, err := goSpliceSocket(owner)
	if err != nil {
		owner.Detach()
		c.engine.stack.logger.Debug(E.Cause(err, "go: splice ", c.local))
		return false
	}
	splice.socket = socket
	c.access.Lock()
	installed := !c.dead && !c.spliced && c.splicePending == nil
	if installed {
		c.splicePending = splice
	}
	c.access.Unlock()
	if !installed {
		socket.close()
		owner.Detach()
		return false
	}
	c.engine.postMessage(&c.spliceMessage)
	return true
}

func (s *goSpliceStream) Close() error {
	s.conn.fail(net.ErrClosed)
	return nil
}

func (e *goEngine) handleSpliceEngage(conn *GoConn) {
	conn.access.Lock()
	splice := conn.splicePending
	conn.splicePending = nil
	conn.access.Unlock()
	if splice == nil {
		return
	}
	if conn.splice != nil {
		e.spliceRelease(splice, net.ErrClosed)
		return
	}
	if conn.dead {
		e.spliceRelease(splice, conn.closeError())
		return
	}
	splice.token = e.allocateSpliceToken(conn)
	var err error
	if goSpliceDuplicatesSocket {
		err = splice.original.Close()
	}
	if err == nil {
		err = e.platformIO.registerSocket(&splice.socket, splice.token, goInterestRead)
	}
	if err != nil {
		e.releaseSpliceToken(splice.token)
		e.spliceRelease(splice, err)
		e.abortConn(conn, err)
		return
	}
	splice.interest = goInterestRead
	conn.splice = splice
	conn.access.Lock()
	conn.spliced = true
	conn.access.Unlock()
	e.spliceFlushUpload(conn)
}

func (e *goEngine) spliceRelease(splice *goSpliceStream, err error) {
	splice.socket.close()
	splice.owner.Detach()
	splice.owner.Close()
	if splice.options.OnClose != nil {
		splice.options.OnClose(err)
	}
}

func (e *goEngine) spliceDetach(conn *GoConn, err error) {
	conn.access.Lock()
	pending := conn.splicePending
	conn.splicePending = nil
	conn.spliced = false
	conn.access.Unlock()
	if pending != nil {
		e.spliceRelease(pending, err)
	}
	splice := conn.splice
	if splice == nil {
		return
	}
	if splice.dirty {
		e.spliceUnlinkDirty(conn)
	}
	conn.splice = nil
	e.platformIO.unregisterSocket(&splice.socket)
	e.releaseSpliceToken(splice.token)
	e.spliceRelease(splice, err)
}

func (e *goEngine) spliceUnlinkDirty(conn *GoConn) {
	splice := conn.splice
	splice.dirty = false
	if e.spliceDirtyList == conn {
		e.spliceDirtyList = splice.dirtyNext
		splice.dirtyNext = nil
		return
	}
	for previous := e.spliceDirtyList; previous != nil; previous = previous.splice.dirtyNext {
		if previous.splice.dirtyNext == conn {
			previous.splice.dirtyNext = splice.dirtyNext
			splice.dirtyNext = nil
			return
		}
	}
}

func (e *goEngine) abortConn(conn *GoConn, err error) {
	if conn.dead {
		conn.access.Lock()
		if conn.err == nil {
			conn.err = err
		}
		conn.drainable = false
		conn.access.Unlock()
		e.spliceDetach(conn, err)
		return
	}
	e.sendReset(conn)
	e.detachConn(conn, err, goDeathAbortLinger)
}

func (e *goEngine) spliceSetInterest(conn *GoConn, interest uint8) {
	splice := conn.splice
	if splice.interest == interest {
		return
	}
	splice.interest = interest
	err := e.platformIO.updateSocket(&splice.socket, interest)
	if err != nil {
		e.abortConn(conn, err)
	}
}

func (e *goEngine) handleStreamEvent(conn *GoConn, event goSocketEvent) {
	if event.writable && conn.splice != nil {
		conn.splice.blocked = false
		e.spliceFlushUpload(conn)
	}
	if event.readable && conn.splice != nil {
		e.spliceReadPeer(conn)
	}
}

func (e *goEngine) spliceDeliver(conn *GoConn, data []byte) {
	conn.receiveChain.reserve(conn.receiveNext, len(data))
	conn.receiveChain.writeAt(conn.receiveNext, data)
	conn.receiveNext += uint64(len(data))
	conn.receiveNextAck.Store(conn.receiveNext)
	conn.receiveAvailable.Store(conn.receiveNext)
	conn.publishReceiveWindow()
	e.spliceMarkDirty(conn)
}

func (e *goEngine) spliceMarkDirty(conn *GoConn) {
	splice := conn.splice
	if splice.dirty {
		return
	}
	splice.dirty = true
	splice.dirtyNext = e.spliceDirtyList
	e.spliceDirtyList = conn
}

func (e *goEngine) flushSpliceDirty() {
	for conn := e.spliceDirtyList; conn != nil; {
		splice := conn.splice
		next := splice.dirtyNext
		splice.dirtyNext = nil
		splice.dirty = false
		e.spliceFlushUpload(conn)
		conn = next
	}
	e.spliceDirtyList = nil
}

func (e *goEngine) spliceFlushUpload(conn *GoConn) {
	splice := conn.splice
	for !splice.blocked {
		consumed := conn.consumedTail.Load()
		available := conn.receiveAvailable.Load()
		if consumed >= available {
			break
		}
		e.spliceSegments = conn.receiveChain.appendRuns(e.spliceSegments[:0], consumed, int(available-consumed))
		e.spliceIovecs = goIovecsFromSegments(e.spliceIovecs, e.spliceSegments)
		n, errno := splice.socket.writeVector(e.spliceIovecs)
		common.ClearArray(e.spliceSegments)
		common.ClearArray(e.spliceIovecs)
		switch {
		case errno == 0:
			consumed = conn.consumedTail.Add(uint64(n))
			goCount(splice.options.ReadCounters, n)
			if consumed < available {
				splice.blocked = true
			}
			if consumed >= conn.windowUpdateAt.Load() {
				e.handleWindowUpdate(conn)
			}
		case goSocketWouldBlock(errno):
			splice.blocked = true
		default:
			e.abortConn(conn, E.Cause(errno, "go: write peer"))
			return
		}
	}
	consumed := conn.consumedTail.Load()
	conn.receiveChain.releaseBelow(consumed)
	if consumed == conn.receiveAvailable.Load() && (conn.oooRanges == nil || conn.oooRanges.count == 0) {
		conn.receiveChain.releaseDrained(consumed)
	}
	interest := splice.interest &^ goInterestWrite
	if splice.blocked {
		interest |= goInterestWrite
	}
	e.spliceSetInterest(conn, interest)
	if conn.splice != nil {
		e.spliceCheckUpload(conn)
	}
}

func (e *goEngine) spliceCheckUpload(conn *GoConn) {
	splice := conn.splice
	if splice.uploadClosed || !conn.finReceived || conn.receiveAvailable.Load() > conn.consumedTail.Load() {
		return
	}
	splice.socket.shutdownWrite()
	splice.uploadClosed = true
	e.spliceMaybeFinish(conn)
}

func (e *goEngine) spliceAfterInput(conn *GoConn) {
	splice := conn.splice
	if splice == nil {
		return
	}
	if conn.receiveAvailable.Load() > conn.consumedTail.Load() || (conn.finReceived && !splice.uploadClosed) {
		e.spliceMarkDirty(conn)
		return
	}
	e.spliceMaybeFinish(conn)
}

func (e *goEngine) spliceReadPeer(conn *GoConn) {
	// Empty speculative reads must not keep the partial tail slab while the
	// socket is waiting. Unacknowledged and out-of-order data remain retained.
	defer conn.releaseDrainedSlabs()
	splice := conn.splice
	capacity := conn.loadTransmitCapacity()
	for !splice.downloadClosed {
		budget := conn.writeBudget(0, capacity)
		if budget <= 0 {
			splice.readStalled = true
			e.spliceSetInterest(conn, splice.interest&^goInterestRead)
			return
		}
		budget = common.Min(budget, goSpliceReadChunk)
		buffered := conn.bufferedTail.Load()
		conn.transmitStore.reserve(buffered, budget)
		e.spliceSegments = conn.transmitStore.chain.appendRuns(e.spliceSegments[:0], buffered, budget)
		e.spliceIovecs = goIovecsFromSegments(e.spliceIovecs, e.spliceSegments)
		n, errno := splice.socket.readVector(e.spliceIovecs)
		common.ClearArray(e.spliceSegments)
		common.ClearArray(e.spliceIovecs)
		if errno != 0 || n < 0 {
			n = 0
		}
		if n < budget {
			conn.transmitStore.shrinkReserve(buffered + uint64(n))
		}
		switch {
		case errno == 0 && n == 0:
			splice.downloadClosed = true
			e.spliceSetInterest(conn, splice.interest&^goInterestRead)
			if conn.splice == nil {
				return
			}
			conn.finPending = true
		case errno == 0:
			conn.bufferedTail.Store(buffered + uint64(n))
			goCount(splice.options.WriteCounters, n)
			if !e.spliceTransmit(conn) {
				return
			}
		case goSocketWouldBlock(errno):
			e.spliceMaybeFinish(conn)
			return
		default:
			e.abortConn(conn, E.Cause(errno, "go: read peer"))
			return
		}
	}
	e.maybeSendFin(conn)
	e.spliceMaybeFinish(conn)
}

func (e *goEngine) spliceTransmit(conn *GoConn) bool {
	if !conn.transmitAccess.TryLock() {
		return true
	}
	if conn.blockedValid {
		conn.transmitAccess.Unlock()
		return true
	}
	_, result, armed := conn.transmitLoop(false, 0)
	conn.transmitAccess.Unlock()
	if conn.retransmitDeadline == 0 && (armed || conn.hasOutstanding()) {
		e.rearmRetransmit(conn)
	}
	if conn.dead {
		return false
	}
	if result == goTransmitBlocked {
		e.handleTransmitBlocked(conn)
	}
	return true
}

func (e *goEngine) spliceResume(conn *GoConn) {
	if !e.spliceTransmit(conn) {
		return
	}
	splice := conn.splice
	if splice == nil || !splice.readStalled || splice.downloadClosed || conn.writeBudget(0, conn.loadTransmitCapacity()) <= 0 {
		return
	}
	splice.readStalled = false
	e.spliceSetInterest(conn, splice.interest|goInterestRead)
}

func (e *goEngine) spliceMaybeFinish(conn *GoConn) {
	splice := conn.splice
	if splice == nil || !splice.uploadClosed || !splice.downloadClosed || !conn.finSent {
		return
	}
	e.spliceDetach(conn, nil)
}

func (e *goEngine) releasePending(message *goMessage) {
	switch message.kind {
	case goMessageConnSplice:
		conn := message.conn
		conn.access.Lock()
		pending := conn.splicePending
		conn.splicePending = nil
		conn.access.Unlock()
		if pending != nil {
			e.spliceRelease(pending, net.ErrClosed)
		}
	case goMessageInject:
		e.releaseInjected()
	}
}
