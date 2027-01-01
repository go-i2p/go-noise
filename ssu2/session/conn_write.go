package session

import (
	"encoding/binary"
	"net"
	"time"

	"github.com/go-i2p/crypto/rand"

	"github.com/go-i2p/go-noise/ssu2/wire"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// Write implements net.Conn.Write.
// Writes data to the connection. If the data exceeds the per-packet payload
// capacity (determined by MTU), it is automatically split into FirstFragment
// and FollowOnFragment blocks per ssu2.rst "First Fragment"/"Follow-on Fragment".
//
// For unfragmented messages, b is sent as-is in a BlockTypeI2NPMessage block.
// i2npBlockBudget returns the data-phase payload budget in bytes for the peer's
// address family, per ssu2.md §"MTU" -> §"Max I2NP Message Size": MTU - 60 for
// IPv4 and MTU - 80 for IPv6. An unknown or dual-stack-wildcard peer falls back
// to the smaller IPv6 budget, so the conservative case is never exceeded.
//
// The MTU used is the smaller of the local MTU and the MTU the peer published
// in its RouterInfo (§"MTU": "Routers must publish a non-default MTU in each
// SSU or SSU2 router address"), so a peer that published mtu=1280 never
// receives a 1500-byte datagram.
func (h *SSU2Conn) i2npBlockBudget() int {
	mtu := h.effectiveMTU()
	if h.peerIsIPv4() {
		return mtu - 60
	}
	return mtu - 80
}

// effectiveMTU returns the session MTU bounded by the peer's published MTU.
func (h *SSU2Conn) effectiveMTU() int {
	h.remoteAddrLock.RLock()
	peer := h.peerMTU
	h.remoteAddrLock.RUnlock()

	mtu := h.config.MTU
	if peer > 0 && peer < mtu {
		return peer
	}
	return mtu
}

// setPeerMTU records the MTU published by the peer in its RouterInfo.
func (h *SSU2Conn) setPeerMTU(mtu int) {
	h.remoteAddrLock.Lock()
	h.peerMTU = mtu
	h.remoteAddrLock.Unlock()
}

// peerIsIPv4 reports whether the session's remote address is an IPv4 (or
// IPv4-mapped) address.
func (h *SSU2Conn) peerIsIPv4() bool {
	h.remoteAddrLock.RLock()
	remote := h.remoteAddr
	h.remoteAddrLock.RUnlock()
	if remote == nil || remote.IP == nil {
		return false
	}
	return remote.IP.To4() != nil
}

// Per the SSU2 spec, block type 3 (I2NP) data must already contain the 9-byte
// I2NP short header: [I2NPType:1][MessageID:4][ShortExpiry:4] followed by the
// message body. The caller is responsible for prepending this header.
//
// For fragmented messages, the implementation generates its own MessageID and
// ShortExpiry for the FirstFragment/FollowOnFragment blocks, treating b[0] as
// the I2NP type byte and the rest as body data.
func (h *SSU2Conn) Write(b []byte) (int, error) {
	flog("Write", logger.Fields{"dataLen": len(b)}).Debug("sending data")
	if err := h.validateReadyForIO(); err != nil {
		return 0, err
	}

	// Maximum block data that fits in a single Data packet.
	//
	// ssu2.md §"MTU" -> §"Max I2NP Message Size" gives a per-family budget:
	//   "IPv4: ... Max message size is MTU - 28. Data phase header is 16 bytes
	//    and MAC is 16 bytes, totaling 32 bytes. Payload size is MTU - 60.
	//    Max data phase payload is 1440 for a max 1500 MTU. Max data phase
	//    payload is 1220 for a min 1280 MTU."
	//   "IPv6: ... Max message size is MTU - 48. ... Payload size is MTU - 80.
	//    Max data phase payload is 1420 for a max 1500 MTU. Max data phase
	//    payload is 1200 for a min 1280 MTU."
	//
	// The block TLV header is then subtracted from that payload budget. Using the
	// IPv6 figure for IPv4 peers under-sizes every IPv4 message by 20 bytes.
	const blockHdrSize = 3 // wire.minBlockHeaderSize: Type(1)+Length(2)
	maxBlockData := h.i2npBlockBudget() - blockHdrSize

	if len(b) <= maxBlockData {
		// Fits in a single I2NP message block
		block := &SSU2Block{
			Type: BlockTypeI2NPMessage,
			Data: append([]byte(nil), b...),
		}
		if err := h.writeBlock(block); err != nil {
			return 0, err
		}
		return len(b), nil
	}

	// Fragment the message using FirstFragment + FollowOnFragment blocks.
	blocks, err := h.buildI2NPFragmentBlocks(b, maxBlockData)
	if err != nil {
		return 0, oops.Wrapf(err, "failed to build I2NP fragment blocks")
	}

	if err := h.WriteBlocks(blocks); err != nil {
		return 0, err
	}
	return len(b), nil
}

// buildI2NPFragmentBlocks splits a large I2NP message into FirstFragment and
// FollowOnFragment blocks per SSU2 spec.
//
// FirstFragment (type 4): I2NPType(1) + MessageID(4) + ShortExpiry(4) + data
// FollowOnFragment (type 5): FragInfo(1) + MessageID(4) + data
//
// The follow-on fragment number is a 7-bit field, allowing at most 127 follow-on
// fragments. Combined with the first fragment (number 0), the maximum total is 128.
func (h *SSU2Conn) buildI2NPFragmentBlocks(data []byte, maxBlockData int) ([]*SSU2Block, error) {
	flog("buildI2NPFragmentBlocks", logger.Fields{"dataLen": len(data), "maxBlockData": maxBlockData}).Debug("fragmenting I2NP message")
	const (
		firstFragHeaderSize       = 9   // type(1) + msgID(4) + shortExpiry(4)
		followOnFragHeaderSize    = 5   // fragInfo(1) + msgID(4)
		maxFollowOnFragmentNumber = 127 // 7-bit field: 0-127, but first fragment is 0, so max follow-on is 127
	)

	// Generate a random message ID for fragment correlation.
	var msgIDBuf [4]byte
	if _, err := rand.Read(msgIDBuf[:]); err != nil {
		return nil, oops.Wrapf(err, "failed to generate fragment message ID")
	}
	messageID := binary.BigEndian.Uint32(msgIDBuf[:])

	// I2NP type: use first byte if present, else 0.
	var i2npType uint8
	if len(data) > 0 {
		i2npType = data[0]
	}
	// Short expiration: current time + 120 seconds, in seconds since epoch.
	shortExpiry := uint32(time.Now().Unix()) + 120

	maxFirstData := maxBlockData - firstFragHeaderSize
	if maxFirstData <= 0 {
		return nil, oops.Errorf("MTU too small for fragmentation")
	}

	end := maxFirstData
	if end > len(data) {
		end = len(data)
	}

	// Build FirstFragment block.
	firstData := make([]byte, firstFragHeaderSize+end)
	firstData[0] = i2npType
	binary.BigEndian.PutUint32(firstData[1:5], messageID)
	binary.BigEndian.PutUint32(firstData[5:9], shortExpiry)
	copy(firstData[9:], data[:end])

	blocks := []*SSU2Block{{Type: BlockTypeFirstFragment, Data: firstData}}
	offset := end

	maxFollowData := maxBlockData - followOnFragHeaderSize

	// Validate fragment count: calculate total fragments needed and check against maximum
	remainingData := len(data) - offset
	followOnFragmentsNeeded := (remainingData + maxFollowData - 1) / maxFollowData // ceiling division
	if followOnFragmentsNeeded > int(maxFollowOnFragmentNumber) {
		return nil, oops.Errorf("message requires %d follow-on fragments, exceeds maximum of %d; use a smaller MTU or smaller message", followOnFragmentsNeeded, maxFollowOnFragmentNumber)
	}

	fragNum := uint8(1)
	for offset < len(data) {
		fEnd := offset + maxFollowData
		if fEnd > len(data) {
			fEnd = len(data)
		}
		isLast := fEnd == len(data)
		fragInfo := fragNum << 1
		if isLast {
			fragInfo |= 0x01
		}

		followData := make([]byte, followOnFragHeaderSize+(fEnd-offset))
		followData[0] = fragInfo
		binary.BigEndian.PutUint32(followData[1:5], messageID)
		copy(followData[5:], data[offset:fEnd])

		blocks = append(blocks, &SSU2Block{Type: BlockTypeFollowOnFragment, Data: followData})
		offset = fEnd
		fragNum++
	}

	return blocks, nil
}

// WriteBlocks sends the provided SSU2 blocks as individual Data packets (one
// packet per block). Unlike Write, this bypasses the BlockTypeI2NPMessage
// wrapper and sends pre-built blocks directly. Use this to send fragment
// blocks (BlockTypeFirstFragment / BlockTypeFollowOnFragment) for large I2NP
// messages.
//
// To obtain the assigned packet numbers for ACK correlation, use
// WriteBlocksWithNumbers instead.
func (h *SSU2Conn) WriteBlocks(blocks []*SSU2Block) error {
	_, err := h.WriteBlocksWithNumbers(blocks)
	return err
}

// WriteBlocksWithNumbers sends the provided SSU2 blocks as individual Data
// packets (one packet per block) and returns the packet number assigned to
// each block in the same order. The returned slice has the same length as
// blocks; element i is the packet number of the packet carrying blocks[i].
//
// Packet numbers are allocated at enqueue time, before the packet reaches the
// wire. Callers can use the returned numbers to deterministically correlate
// explicit ACK blocks received from the peer to the exact packets they sent,
// enabling spec-correct delivery confirmation without heuristic retirement.
//
// On the first error the function stops and returns the packet numbers
// allocated so far (which may be fewer than len(blocks)) together with the
// error. Numbers already allocated to enqueued packets remain in flight.
func (h *SSU2Conn) WriteBlocksWithNumbers(blocks []*SSU2Block) ([]uint32, error) {
	flog("WriteBlocksWithNumbers", logger.Fields{"blockCount": len(blocks)}).Debug("sending blocks with packet-number tracking")
	if err := h.validateReadyForIO(); err != nil {
		return nil, err
	}
	nums := make([]uint32, 0, len(blocks))
	for _, block := range blocks {
		pktNum, err := h.writeBlockWithNumber(block)
		if err != nil {
			return nums, err
		}
		nums = append(nums, pktNum)
	}
	return nums, nil
}

// newDataPacket allocates a fresh SSU2 Data packet with the next sequence
// number and a populated short header (connID + pktNum).
func (h *SSU2Conn) newDataPacket() *SSU2Packet {
	flog("newDataPacket").Debug("allocating data packet")
	pktNum := h.nextSendSequence()
	hdr := make([]byte, ShortHeaderSize)
	binary.BigEndian.PutUint64(hdr[0:8], h.remoteConnectionID.Load())
	binary.BigEndian.PutUint32(hdr[8:12], pktNum)
	return &SSU2Packet{
		MessageType:  MessageTypeData,
		PacketNumber: pktNum,
		Header:       hdr,
		MAC:          make([]byte, MACSize),
	}
}

// writeBlock sends a single SSU2Block as a Data packet.
// It is a convenience wrapper around writeBlockWithNumber that discards the
// assigned packet number.
func (h *SSU2Conn) writeBlock(block *SSU2Block) error {
	_, err := h.writeBlockWithNumber(block)
	return err
}

// writeBlockWithNumber sends a single SSU2Block as a Data packet and returns
// the packet number assigned to that packet.  The number is allocated before
// the packet is enqueued so that callers receive a stable identifier even
// before the packet reaches the wire.
func (h *SSU2Conn) writeBlockWithNumber(block *SSU2Block) (uint32, error) {
	flog("writeBlockWithNumber", logger.Fields{"blockType": block.Type}).Debug("sending block")

	// Check write deadline BEFORE consuming sequence number to avoid
	// wasting sequence numbers on writes that will be rejected by deadline anyway.
	// This prevents sequence number gaps that cause unnecessary peer retransmissions.
	select {
	case <-h.getWriteDeadline():
		return 0, oops.Errorf("write deadline exceeded")
	case <-h.closeChan:
		return 0, oops.Errorf("connection closed")
	default:
		// Deadline not yet expired, safe to proceed
	}

	packet := h.newDataPacket()

	// Serialize block into payload
	payload, err := SerializeBlocks([]*SSU2Block{block})
	if err != nil {
		return 0, oops.Wrapf(err, "failed to serialize block")
	}
	packet.Payload = payload

	// Enqueue for sending
	pktNum := packet.PacketNumber // the send loop may change it
	select {
	case h.sendQueue <- packet:
		return pktNum, nil
	case <-h.closeChan:
		return 0, oops.Errorf("connection closed")
	case <-h.getWriteDeadline():
		return 0, oops.Errorf("write deadline exceeded")
	}
}

// windowWaitInterval is how long a blocked sender sleeps before re-checking the
// congestion window when no ACK arrives to wake it.
const windowWaitInterval = 5 * time.Millisecond

// sendLoop handles outbound packet transmission.
func (h *SSU2Conn) sendLoop() {
	flog("sendLoop").Debug("starting outbound packet transmission loop")
	defer h.wg.Done()

	for {
		// Lost packets go first.
		queue := h.sendQueue
		if len(h.resendQueue) > 0 {
			queue = h.resendQueue
		}
		select {
		case packet := <-h.resendQueue:
			h.sendQueued(packet)
		case packet := <-queue:
			h.sendQueued(packet)
		case <-h.closeChan:
			return
		}
	}
}

// sendQueued sends one queued packet once the congestion window allows it.
func (h *SSU2Conn) sendQueued(packet *SSU2Packet) {
	// I2P-004: sendLoop runs on its own goroutine with no upstream recover
	// seam, and the packet it transmits carries state derived from remote
	// input (the congestion window, the packet the peer is acking). A panic
	// here would otherwise kill the whole router process. recoverTick keeps
	// the loop alive; a panic costs one dropped packet, not the process.
	recoverTick("sendLoop", func() {
		// Congestion/pacing gate. ssu2.md §"Congestion Control" points at
		// RFC 9002, whose §7.2 requires a sender to respect the congestion
		// window before releasing a packet. Without this check the controller
		// computes a cwnd that nothing obeys, and the immediate-ACK heuristic
		// that reads AvailableWindow() can never see a full window.
		//
		// ACK-only packets are explicitly exempt — §"Congestion Control":
		// "ACK-only data packets … are not congestion-controlled" — so
		// blocking on the window can never deadlock the peer's loss recovery.
		if err := h.waitForWindow(packet); err != nil {
			flog("sendLoop", logger.Fields{"pktNum": packet.PacketNumber, "error": err.Error()}).
				Debug("dropping packet")
			return
		}

		h.renumberStalePacket(packet)
		if err := h.sendPacketDirect(packet); err != nil {
			h.writeErrors.Add(1)
			flog("sendLoop", logger.Fields{"pktNum": packet.PacketNumber, "error": err}).Error("UDP write failed")
			return
		}
	})
}

// maxPacketNumberLag is how far a packet number may be behind the newest one when
// the packet is sent. Receivers drop packets as too old after about 256 numbers.
const maxPacketNumberLag = 128

// renumberStalePacket gives a packet a new number if it waited so long for the
// congestion window that the peer would drop it as too old. ACKs don't wait, and
// each of them takes a number.
func (h *SSU2Conn) renumberStalePacket(packet *SSU2Packet) {
	if packet.MessageType != MessageTypeData || len(packet.Header) < ShortHeaderSize {
		return
	}
	h.sendSeqMutex.Lock()
	lag := h.sendSequence - packet.PacketNumber
	h.sendSeqMutex.Unlock()
	if lag <= maxPacketNumberLag {
		return
	}

	old := packet.PacketNumber
	packet.PacketNumber = h.nextSendSequence()
	binary.BigEndian.PutUint32(packet.Header[8:12], packet.PacketNumber)

	h.migrationMutex.Lock()
	migration := h.migration
	h.migrationMutex.Unlock()
	migration.rekey(old, packet.PacketNumber)
}

// retransmitLoop periodically scans pendingPackets for RTO expiry and
// re-enqueues expired packets. Packets exceeding maxPacketRetries are dropped.
func (h *SSU2Conn) retransmitLoop() {
	flog("retransmitLoop").Debug("starting retransmit loop")
	defer h.wg.Done()

	ticker := time.NewTicker(retransmitInterval)
	defer ticker.Stop()

	for {
		// Without pending packets, sleep until trackPendingPacket adds one.
		var tick <-chan time.Time
		if h.hasPendingPackets() {
			tick = ticker.C
		}
		select {
		case <-h.pendingAdded:
		case <-tick:
			// I2P-004: retransmitExpired walks pendingPackets, whose contents derive
			// from remote input; a panic in this unrecovered goroutine would kill the
			// router. recoverTick skips one tick instead.
			recoverTick("retransmitLoop", h.retransmitExpired)
		case <-h.closeChan:
			return
		}
	}
}

// hasPendingPackets reports whether any sent packet is unacknowledged.
func (h *SSU2Conn) hasPendingPackets() bool {
	h.pendingMutex.RLock()
	defer h.pendingMutex.RUnlock()
	return len(h.pendingPackets) > 0
}

func (h *SSU2Conn) wakeRetransmitLoop() {
	select {
	case h.pendingAdded <- struct{}{}:
	default: // a wake-up is already on its way
	}
}

// retransmitExpired checks all pending packets and retransmits those that
// have exceeded their NextRetry deadline.
func (h *SSU2Conn) retransmitExpired() {
	flog("retransmitExpired").Debug("checking pending packets for retransmission")
	now := time.Now()
	rto := h.rttEstimator.GetRTO()

	// decisions, requeued and rekeys are built under pendingMutex in the closure
	// below and consumed after the lock is released, so they are declared outside it.
	type pending struct {
		entry *PendingPacket
		alive bool
	}
	var decisions []pending
	var requeued []*SSU2Packet

	// rekeys pairs each retransmission with the number it replaced, so the
	// migration tracker can follow the contents onto the fresh number instead of
	// recording them a second time.
	type rekey struct {
		from, to uint32
	}
	var rekeys []rekey

	// I2P-004 / REC-001: the loop below calls newDataPacket() and walks
	// pendingPackets, whose contents derive from remote input, so a panic here is
	// reachable. retransmitExpired runs under recoverTick, which recovers in its own
	// frame; a plain Unlock at the end of the section would be skipped by the
	// unwinding panic and leak pendingMutex, wedging every other pendingMutex holder
	// (trackPendingPacket, notePacketLosses, retireAckedPackets, and the next
	// retransmit tick) for the life of the connection — turning a recoverable crash
	// into a permanent send-side hang. The section therefore runs in a closure whose
	// Unlock is deferred: it still releases before the slow migration/congestion
	// work below, and it releases on the panic path too.
	func() {
		h.pendingMutex.Lock()
		defer h.pendingMutex.Unlock()

		decisions = make([]pending, 0, len(h.pendingPackets))
		requeued = make([]*SSU2Packet, 0, len(h.pendingPackets))
		rekeys = make([]rekey, 0, len(h.pendingPackets))

		for pn, pp := range h.pendingPackets {
			if now.Before(pp.NextRetry) {
				continue
			}

			if pp.Retries >= maxPacketRetries {
				// The packet is abandoned: its bytes leave the in-flight total and
				// the loss is reported (§"Congestion Control", RFC 9002 §7).
				delete(h.pendingPackets, pn)
				decisions = append(decisions, pending{entry: pp, alive: false})
				continue
			}

			pp.Retries++
			// Exponential backoff: double the RTO for each retry
			backoff := rto * time.Duration(1<<pp.Retries)
			pp.NextRetry = now.Add(backoff)

			// Per spec: retransmissions must use a fresh packet number.
			//
			// The retry count belongs to the contents, not to the number: ssu2.md
			// §"Packet Numbering" requires a new number per resend, and this is the
			// only place a packet's contents are re-sent, so the count has to ride
			// with them. Re-tracking the new packet at zero made maxPacketRetries
			// unreachable — contents that no peer ever acknowledged were retransmitted
			// forever, each hop consuming a fresh packet number and a fresh RTO
			// deadline (finding 012).
			newPacket := h.newDataPacket()
			newPacket.ResendCount = pp.Retries
			newPacket.Payload = make([]byte, len(pp.PlaintextPayload))
			copy(newPacket.Payload, pp.PlaintextPayload)

			// The contents move to a new number, so the migration record must move with
			// them; otherwise note() records the same I2NP again under newPacket's
			// number and a superseded session replays it once per resend.
			rekeys = append(rekeys, rekey{from: pn, to: newPacket.PacketNumber})

			// Remove the old entry and hand its bytes back: sendPacketDirect
			// re-adds them for the new packet number, so leaving the old entry
			// counted would double the in-flight total on every retransmit.
			delete(h.pendingPackets, pn)
			decisions = append(decisions, pending{entry: pp, alive: true})
			requeued = append(requeued, newPacket)
		}
	}()

	// Move each retransmitted packet's migration record onto its new number before
	// the resend reaches the send loop: trackPendingPacket calls note() under the
	// new number, and rekeying first makes that note() a no-op instead of a second
	// copy of the same I2NP message.
	h.migrationMutex.Lock()
	migration := h.migration
	h.migrationMutex.Unlock()
	for _, rk := range rekeys {
		migration.rekey(rk.from, rk.to)
	}

	for _, d := range decisions {
		h.releaseInFlight(d.entry)
		if !d.alive {
			h.reportAbandonedLoss(d.entry)
		}
	}

	for _, packet := range requeued {
		// Best-effort re-enqueue; drop if resendQueue is full
		select {
		case h.resendQueue <- packet:
		default:
		}
	}
}

// releaseInFlight removes one outstanding entry's bytes from the congestion
// controller. ACK-only entries were never added (see trackPendingPacket).
func (h *SSU2Conn) releaseInFlight(entry *PendingPacket) {
	if entry == nil || entry.AckOnly || h.congestionController == nil {
		return
	}
	h.congestionController.ReleaseBytes(entry.WireSize)
	h.signalWindowOpen()
}

// reportAbandonedLoss treats a packet that ran out of retries as lost.
func (h *SSU2Conn) reportAbandonedLoss(entry *PendingPacket) {
	if entry == nil || h.congestionController == nil || entry.LossReported {
		return
	}
	entry.LossReported = true
	h.congestionController.OnPacketLoss()
}

// congestionBlocked reports whether the congestion window currently forbids
// sending this packet.
func (h *SSU2Conn) congestionBlocked(packet *SSU2Packet) bool {
	cc := h.congestionController
	if cc == nil || !ccEnabledForOutbound(packet) {
		return false
	}

	// RFC 9002 §7.2, which ssu2.md §"Congestion Control" points at: "A sender
	// can send a packet larger than the congestion window if it has no
	// outstanding packets." Without that exemption, a window reduced to the
	// 1280-byte minimum by a loss event could never admit a full-MTU packet
	// again, and the sender would stall rather than probe.
	if cc.GetBytesInFlight() == 0 {
		return false
	}
	return !cc.CanSend(wirePacketSize(packet))
}

// ccEnabledForOutbound reports whether an outbound packet is subject to the
// congestion window. ACK-only and other non-data packets are exempt
// (ssu2.md §"Congestion Control"), so they always go out.
func ccEnabledForOutbound(packet *SSU2Packet) bool {
	if packet == nil || packet.MessageType != MessageTypeData {
		return false
	}
	return !isCongestionExemptPayload(packet.Payload)
}

// wirePacketSize estimates the datagram size a packet will occupy on the wire:
// header + ephemeral key (handshake only) + payload + MAC.
func wirePacketSize(packet *SSU2Packet) int {
	n := len(packet.Header) + len(packet.Payload) + len(packet.MAC)
	if len(packet.EphemeralKey) > 0 {
		n += len(packet.EphemeralKey)
	}
	return n
}

// waitForWindow pauses until this packet fits inside the congestion window or the
// connection closes.
//
// Holding the packet here (rather than re-queueing it) keeps outbound ordering
// intact, which is what a congestion gate means: RFC 9002 §7.2 paces the
// packets already in flight and sends no new ones while the window is full.
//
// The window can't stay closed forever: retransmitExpired gives up on packets that
// the peer doesn't acknowledge, which takes them out of the in-flight total.
func (h *SSU2Conn) waitForWindow(packet *SSU2Packet) error {
	if !h.congestionBlocked(packet) {
		return nil
	}

	for h.congestionBlocked(packet) {
		timer := time.NewTimer(windowWaitInterval)
		select {
		case <-h.windowOpen():
		case <-h.closeChan:
			timer.Stop()
			return oops.Errorf("connection closed")
		case <-timer.C:
		}
		timer.Stop()
	}
	return nil
}

// windowOpen returns the channel signalled whenever the congestion window gains
// room, so a waiting sender wakes on the ACK that frees it.
func (h *SSU2Conn) windowOpen() chan struct{} {
	h.windowMutex.Lock()
	defer h.windowMutex.Unlock()
	if h.windowSignal == nil {
		h.windowSignal = make(chan struct{}, 1)
	}
	return h.windowSignal
}

// signalWindowOpen nudges a sender blocked in waitForWindow. Non-blocking: a
// pending signal already schedules exactly one re-check.
func (h *SSU2Conn) signalWindowOpen() {
	h.windowMutex.Lock()
	signal := h.windowSignal
	h.windowMutex.Unlock()
	if signal == nil {
		return
	}
	select {
	case signal <- struct{}{}:
	default:
	}
}

// sendPacketDirect sends a packet directly to the peer.
// For data packets in the established state, the payload is encrypted with AEAD.
func (h *SSU2Conn) sendPacketDirect(packet *SSU2Packet) error {
	_, err := h.sendPacketDirectAndCapture(packet)
	return err
}

// sendPacketDirectAndCapture sends a packet and returns the datagram bytes that
// went on the wire, header protection included.
//
// The captured bytes are what a handshake retransmission must reuse: ssu2.md
// §"Handshake Retransmission" requires the retransmitted message to keep the
// "same source and connection IDs, ephemeral key, and packet number", so it is
// the identical datagram that is resent, never a re-sealed one.
func (h *SSU2Conn) sendPacketDirectAndCapture(packet *SSU2Packet) ([]byte, error) {
	flog("sendPacketDirect", logger.Fields{"pktNum": packet.PacketNumber, "msgType": packet.MessageType}).Debug("sending packet")

	h.remoteAddrLock.RLock()
	addr := h.remoteAddr
	h.remoteAddrLock.RUnlock()

	datagram, plaintextPayload, err := h.sealPacket(packet, addr)
	if err != nil {
		return nil, err
	}

	if packet.MessageType == MessageTypeData {
		h.validDataPacketsSent.Add(1)
	}
	// A retransmission is not activity. Refreshing the idle timer on every resend
	// made the timer unreachable for exactly the sessions that most need it: the
	// peer answers nothing, we resend forever, and each resend resets the clock
	// that was supposed to notice (finding 012).
	//
	// This does not put live-but-quiet sessions at risk, because the keepalive is
	// an ACK-only packet: with nothing received it has nothing to acknowledge,
	// GenerateACK returns nil, and sendImmediateACK writes nothing at all. So the
	// clock here is refreshed by inbound traffic (parseInboundPacket) and by our
	// own fresh sends, and a session that hears nothing and has nothing new to
	// send is reaped by the idle timeout as intended.
	//
	// Residual, not addressed by this finding: a session with a continuous stream
	// of *fresh* outbound packets to a peer that answers nothing still refreshes
	// the clock from its own sends, so the idle timer cannot reap it. Recovery for
	// that shape is the retry cap (contents are abandoned once maxPacketRetries is
	// hit, the loss is reported to congestion control, and the caller is told the
	// delivery is unconfirmed) plus the data-phase deadline in conn_data_phase.go.
	// Turning the timer into a pure inbound-activity clock would require the
	// keepalive to become an ack-eliciting probe, which is a wider change than
	// this finding.
	if packet.ResendCount == 0 {
		h.updateActivity()
	}
	h.trackPendingPacket(packet, plaintextPayload, len(datagram))

	return datagram, nil
}

// sealPacket applies the full outbound protection pipeline to a packet and
// writes the resulting datagram to addr:
//
//  1. AEAD-seal the payload (data-phase keys, nonce = packet number,
//     associated data = the cleartext header)
//  2. zero the header's unused moreflags field
//  3. serialize header || payload || MAC
//  4. apply header protection (ChaCha20 masks/extension)
//  5. write the datagram to the underlying socket
//
// Returns the wire bytes and the plaintext payload (needed for retransmission
// tracking). A packet whose payload cannot be sealed is never written: an
// unencrypted Data packet is not a valid SSU2 message and would be dropped by
// any conformant peer, so sealPacket fails closed instead.
func (h *SSU2Conn) sealPacket(packet *SSU2Packet, addr *net.UDPAddr) ([]byte, []byte, error) {
	plaintextPayload, err := h.encryptDataPayload(packet)
	if err != nil {
		return nil, nil, err
	}

	h.applyDataHeaderMoreFlags(packet)

	// The destination family selects the outbound datagram budget: ssu2.md
	// §"Max I2NP Message Size" allows MTU - 28 on IPv4 but only MTU - 48 on
	// IPv6, so a 1453-1472 byte packet is legal over IPv4 and must not be
	// refused.
	packet.IsIPv4 = IsIPv4Addr(addr)

	data, err := packet.Serialize()
	if err != nil {
		return nil, nil, oops.Wrapf(err, "failed to serialize packet")
	}

	if err := h.applyOutboundHeaderProtection(data, packet.MessageType); err != nil {
		return nil, nil, err
	}

	if addr == nil {
		return nil, nil, oops.Errorf("no destination address for packet")
	}
	if _, err := h.underlying.WriteTo(data, addr); err != nil {
		return nil, nil, oops.Wrapf(err, "failed to write to UDP")
	}
	return data, plaintextPayload, nil
}

// encryptDataPayload encrypts the payload for data packets using AEAD.
// Returns a copy of the plaintext payload for potential retransmit.
func (h *SSU2Conn) encryptDataPayload(packet *SSU2Packet) ([]byte, error) {
	flog("encryptDataPayload", logger.Fields{"pktNum": packet.PacketNumber, "payloadLen": len(packet.Payload)}).Debug("encrypting payload")
	var plaintextPayload []byte

	h.cipherMutex.Lock()
	defer h.cipherMutex.Unlock()

	cipher := h.sendCipher
	if cipher == nil || packet.MessageType != MessageTypeData || len(packet.Payload) == 0 {
		return nil, nil
	}

	// ssu2.rst (Messages): "The minimum payload size is 8 bytes ... If the
	// requirement is not met, a Padding block must be included." The floor is on
	// the plaintext blocks, so it must be enforced here, before the AEAD tag is
	// added (ciphertext always clears 16 bytes) and before the padded plaintext
	// is stored for retransmission.
	if len(packet.Payload) < MinPayloadSize {
		padded, err := PadPayloadToMin(packet.Payload)
		if err != nil {
			return nil, oops.Wrapf(err, "failed to pad payload to minimum size")
		}
		packet.Payload = padded
	}

	plaintextPayload = make([]byte, len(packet.Payload))
	copy(plaintextPayload, packet.Payload)

	// ssu2.md §"Congestion Control" -> §"Immediate ACK Flag": the sender sets
	// the data-header flag byte bit 0 (header[13] & 0x01) to request that the
	// peer ACK within min(rtt/16, 5) ms instead of the normal delayed ACK.
	// The flag must be applied before sealing because the cleartext header is
	// the AEAD associated data.
	//
	// Strategy (per the strategies the spec lists, matching Java
	// PeerState2.getFlags()/PeerState.shouldRequestImmediateAck(), which sets
	// 0x01 when the send window is over 2/3 full): set it when the congestion
	// window is more than two-thirds consumed, and only on packets carrying
	// I2NP messages or fragments, since the spec says "Immediate ACK flags
	// should only be necessary on data packets containing I2NP messages or
	// message fragments."
	if wire.ContainsI2NPBlocks(plaintextPayload) && h.shouldRequestImmediateAck() {
		packet.Header[13] |= 0x01
	}

	packet.Header[12] = packet.MessageType
	cipher.SetNonce(uint64(packet.PacketNumber))
	encrypted, err := cipher.Encrypt(nil, packet.Header[:ShortHeaderSize], packet.Payload)
	if err != nil {
		return nil, oops.Wrapf(err, "failed to encrypt payload")
	}
	// The Noise CipherState returns ciphertext || Poly1305 tag as one buffer.
	// SSU2's wire format (and the SSU2Packet struct convention the handshake
	// path uses) keeps them in separate fields: Payload holds the ciphertext
	// WITHOUT the tag, MAC holds the 16-byte tag, and Serialize emits
	// header || Payload || MAC. Splitting here is what makes the datagram
	// readable by a conformant peer (i2pd / Java I2P); leaving the tag inside
	// Payload and emitting a zero MAC instead buries the real tag and appends
	// 16 zero bytes, so the peer reads the zeros as the tag and the AEAD check
	// fails ("Data AEAD verification failed").
	if len(encrypted) < MACSize {
		return nil, oops.Errorf("encrypted payload shorter than MAC size: %d", len(encrypted))
	}
	packet.Payload = encrypted[:len(encrypted)-MACSize]
	packet.MAC = encrypted[len(encrypted)-MACSize:]
	return plaintextPayload, nil
}

// shouldRequestImmediateAck reports whether outbound I2NP data packets
// should request an immediate ACK from the peer.
//
// ssu2.md §"Congestion Control" -> §"Immediate ACK Flag" lists several valid
// sender strategies; Java I2P (PeerState.shouldRequestImmediateAck(), used by
// PeerState2.getFlags()) sets the flag when the send window is over 2/3 full,
// i.e. remaining < window/3. We mirror that: remaining = CWND - bytesInFlight.
// A zero window (slow-start edge) never requests.
func (h *SSU2Conn) shouldRequestImmediateAck() bool {
	cc := h.congestionController
	if cc == nil {
		return false
	}
	cwnd := cc.GetCWND()
	if cwnd <= 0 {
		return false
	}
	return cc.AvailableWindow() < cwnd/3
}

// applyDataHeaderMoreFlags sets the data-phase short-header "moreflags" field
// (bytes 14-15) to zero, as mandated by the SSU2 spec (§Messages, Data Message
// Type 6: "moreflags :: 2 bytes, unused, set to 0 for future compatibility").
//
// SSU2 has no data-phase length-obfuscation field. Each UDP datagram contains
// exactly one message and "the length of the datagram ... is the length of the
// message"; header confidentiality is provided solely by ChaCha20 header
// protection over bytes 0-15. The moreflags field is therefore kept at the
// spec-mandated zero.
func (h *SSU2Conn) applyDataHeaderMoreFlags(packet *SSU2Packet) {
	flog("applyDataHeaderMoreFlags", logger.Fields{"msgType": packet.MessageType}).Debug("zeroing data header moreflags per SSU2 spec")
	if packet.MessageType == MessageTypeData && len(packet.Header) >= ShortHeaderSize {
		binary.BigEndian.PutUint16(packet.Header[14:16], 0)
	}
}

// applyOutboundHeaderProtection encrypts the outbound header if protection is enabled.
func (h *SSU2Conn) applyOutboundHeaderProtection(data []byte, messageType uint8) error {
	flog("applyOutboundHeaderProtection", logger.Fields{"msgType": messageType}).Debug("encrypting header")
	if h.headerProtector == nil {
		return nil
	}
	hType := messageTypeToHeaderType(messageType)
	if err := h.headerProtector.EncryptOutboundHeader(data, hType); err != nil {
		return oops.Wrapf(err, "failed to encrypt header")
	}
	return nil
}

// trackPendingPacket records a sent data packet for potential retransmission.
//
// Every Data packet number is tracked, including 0: ssu2.rst §"Packet Numbering"
// gives the responder packet 0 for its first Data packet, so 0 is a legitimate
// data-phase number and must not be treated as "not yet in the data phase".
func (h *SSU2Conn) trackPendingPacket(packet *SSU2Packet, plaintext []byte, wireSize int) {
	flog("trackPendingPacket", logger.Fields{"pktNum": packet.PacketNumber}).Debug("recording packet for retransmission")
	if packet.MessageType != MessageTypeData {
		return
	}

	// ssu2.md §"Congestion Control": "ACK-only data packets should not count for
	// bytes or packets in-flight and are not congestion-controlled." Classify
	// from the payload blocks, which is the only place that information exists.
	// plaintext is the pre-seal payload; it is nil on the unsealed path (no
	// cipher installed), where packet.Payload is still the block list.
	blocks := plaintext
	if len(blocks) == 0 {
		blocks = packet.Payload
	}
	if !isAckElicitingPayload(blocks) {
		return
	}
	ackOnly := isCongestionExemptPayload(blocks)

	entry := &PendingPacket{
		Packet:           packet,
		PlaintextPayload: plaintext,
		SentTime:         time.Now(),
		// Carried from the packet so a retransmission under a new number keeps
		// the retry budget of the contents. Zero on a freshly built packet.
		Retries:   packet.ResendCount,
		NextRetry: time.Now().Add(h.rttEstimator.GetRTO()),
		WireSize:  wireSize,
		AckOnly:   ackOnly,
	}

	h.pendingMutex.Lock()
	h.pendingPackets[packet.PacketNumber] = entry
	first := len(h.pendingPackets) == 1
	h.pendingMutex.Unlock()
	if first {
		defer h.wakeRetransmitLoop() // after the bytes are counted as in flight
	}

	// ssu2.md §"Multiple Sessions": an unacknowledged outbound I2NP message must
	// survive the session it was queued on when that session is superseded by a
	// new one with the same peer, so record it for migration until acknowledged.
	h.migrationMutex.Lock()
	tracker := h.migration
	h.migrationMutex.Unlock()
	tracker.note(packet.PacketNumber, blocks)

	if !ackOnly && h.congestionController != nil {
		h.congestionController.OnPacketSent(wireSize)
	}
}

// isAckElicitingPayload reports whether the peer acknowledges a packet with this
// payload. Others are not sent again: an ACK gets no ACK.
func isAckElicitingPayload(plaintext []byte) bool {
	blocks, err := DeserializeBlocks(plaintext)
	if err != nil || len(blocks) == 0 {
		return true
	}
	types := make([]uint8, len(blocks))
	for i, block := range blocks {
		types[i] = block.Type
	}
	return IsAckEliciting(types)
}

// isCongestionExemptPayload reports whether a data payload carries only blocks
// that ssu2.md §"Congestion Control" excludes from congestion control: "ACK-only
// data packets should not count for bytes or packets in-flight and are not
// congestion-controlled. … Packets containing some other non-data blocks may
// also be excluded from congestion control if desired, implementation-dependent.
// For example: Peer Test / Relay request/intro/response / Path
// challenge/response".
//
// I2NP, fragment and Termination blocks are the data-bearing ones and make a
// packet congestion-controlled. A payload that cannot be parsed is treated as
// data-bearing, so accounting errs on the side of counting.
func isCongestionExemptPayload(plaintext []byte) bool {
	if len(plaintext) == 0 {
		return false
	}
	blocks, err := DeserializeBlocks(plaintext)
	if err != nil || len(blocks) == 0 {
		return false
	}
	for _, block := range blocks {
		if block == nil {
			continue
		}
		switch block.Type {
		case BlockTypeI2NPMessage, BlockTypeFirstFragment, BlockTypeFollowOnFragment,
			BlockTypeTermination, BlockTypeNewToken, BlockTypeFirstPacketNumber,
			BlockTypeNextNonce, BlockTypeRelayTagRequest, BlockTypeRelayTag:
			return false
		}
	}
	return true
}

// notePacketLosses reports the given outstanding packets as lost to the
// congestion controller, at most once per packet.
//
// ssu2.md §"Congestion Control" points at RFC 9002 for the loss response; a
// retransmitted packet that is NACKed again must not repeatedly cut the window.
func (h *SSU2Conn) notePacketLosses(numbers []uint32) {
	if h.congestionController == nil || len(numbers) == 0 {
		return
	}

	h.pendingMutex.Lock()
	fresh := 0
	for _, num := range numbers {
		entry, ok := h.pendingPackets[num]
		if !ok || entry.LossReported {
			continue
		}
		// It may still be on its way (RFC 9002 §6.1.2). Packets don't leave in the
		// order of their numbers: ACKs overtake those that wait for the window.
		if rtt := h.rttEstimator.GetSmoothedRTT(); rtt == 0 || time.Since(entry.SentTime) < rtt*9/8 {
			continue
		}
		entry.LossReported = true
		entry.NextRetry = time.Now()
		fresh++
	}
	h.pendingMutex.Unlock()

	if fresh > 0 {
		h.congestionController.OnPacketLoss()
	}
}

// retireAckedPackets removes acknowledged packets from the outstanding set and
// credits their bytes to the congestion controller.
//
// §"Congestion Control" recommends byte-count accounting, so the wire sizes are
// summed rather than the packet count used; ACK-only packets were never added to
// bytes in flight (see trackPendingPacket) and must not be subtracted either.
func (h *SSU2Conn) retireAckedPackets(numbers []uint32) {
	if len(numbers) == 0 {
		return
	}

	h.pendingMutex.Lock()
	ackedBytes := 0
	var newest time.Time
	for _, num := range numbers {
		entry, ok := h.pendingPackets[num]
		if !ok {
			continue
		}
		if !entry.AckOnly {
			ackedBytes += entry.WireSize
		}
		if entry.SentTime.After(newest) {
			newest = entry.SentTime
		}
		delete(h.pendingPackets, num)
	}
	h.pendingMutex.Unlock()

	if !newest.IsZero() {
		h.rttEstimator.Update(time.Since(newest))
	}

	if ackedBytes > 0 && h.congestionController != nil {
		h.congestionController.OnAck(ackedBytes)
		// Room in the window: release a sender parked in waitForWindow.
		h.signalWindowOpen()
	}

	// Delivered, so it must not be replayed on a replacement session.
	h.migrationMutex.Lock()
	tracker := h.migration
	h.migrationMutex.Unlock()
	tracker.retire(numbers)
}

// sendImmediateACK generates and sends an ACK packet without delay, honoring
// the immediate-ack flag (header byte 13 bit 0) from the peer.
func (h *SSU2Conn) sendImmediateACK() {
	h.sendACKWithExtraBlocks(nil)
}

// sendACKWithExtraBlocks sends an ACK-only Data message with extra blocks
// appended after the ACK, or drops the extras (and logs) if the resulting
// payload would not fit this session's MTU.
//
// ssu2.md §"Tokens" describes exactly this shape for Bob's first data packet:
// a New Token block "may be sent with the ACK 0 and Router Info after the
// Session Confirmed is received and validated".
func (h *SSU2Conn) sendACKWithExtraBlocks(extra []*SSU2Block) {
	flog("sendImmediateACK").Debug("generating and sending immediate ACK")
	ack, err := h.ackHandler.GenerateACK()
	if err != nil || ack == nil {
		return
	}

	blocks := make([]*SSU2Block, 0, 1+len(extra))
	blocks = append(blocks, ack)
	if len(extra) > 0 {
		if fits, payload := h.serializeIfFits(append([]*SSU2Block{ack}, extra...)); fits {
			// Serializing twice is cheap here and keeps the size check honest:
			// the payload actually sent must be the one that was measured.
			h.sendACKPayload(payload)
			return
		}
		flog("sendACKWithExtraBlocks", logger.Fields{"extra_blocks": len(extra)}).
			Debug("dropping extra blocks: ACK plus extras exceeds the session MTU")
	}
	blocks = blocks[:1]

	payload, err := SerializeBlocks(blocks)
	if err != nil {
		flog("sendImmediateACK", logger.Fields{"error": err}).Warn("failed to serialize ACK block")
		return
	}
	h.sendACKPayload(payload)
}

// sendACKPayload seals and sends one ACK Data packet with the given payload.
func (h *SSU2Conn) sendACKPayload(payload []byte) {
	pktNum := h.nextSendSequence()
	hdr := make([]byte, ShortHeaderSize)
	binary.BigEndian.PutUint64(hdr[0:8], h.remoteConnectionID.Load())
	binary.BigEndian.PutUint32(hdr[8:12], pktNum)
	packet := &SSU2Packet{
		MessageType:  MessageTypeData,
		PacketNumber: pktNum,
		Header:       hdr,
		MAC:          make([]byte, MACSize),
		Payload:      payload,
	}
	if err := h.sendPacketDirect(packet); err != nil {
		flog("sendImmediateACK", logger.Fields{"error": err}).Warn("failed to send immediate ACK packet")
	}
}

// serializeIfFits reports whether blocks fit in one data-phase packet for this
// session's address family, along with the serialized payload when they do.
//
// ssu2.md §"Max I2NP Message Size" / §"MTU": the data payload budget is
// MTU - 60 (IPv4) or MTU - 80 (IPv6).
func (h *SSU2Conn) serializeIfFits(blocks []*SSU2Block) (bool, []byte) {
	payload, err := SerializeBlocks(blocks)
	if err != nil {
		return false, nil
	}
	return len(payload) <= h.i2npBlockBudget(), payload
}

// handleCongestionBlock processes a received Congestion block.
// If the RequestACK flag (bit 0) is set, triggers an immediate ACK per spec.
// If the ECN flag (bit 1) is set, signals the congestion controller.
func (h *SSU2Conn) handleCongestionBlock(flags uint8) error {
	flog("handleCongestionBlock", logger.Fields{"flags": flags}).Debug("processing congestion block")
	if flags&CongestionFlagRequestACK != 0 {
		h.sendImmediateACK()
	}
	if flags&CongestionFlagECN != 0 && h.congestionController != nil {
		h.congestionController.OnECN()
	}
	return nil
}

// handlePathChallengeData wraps PathValidator.HandlePathChallenge for the DataHandler callback.
func (h *SSU2Conn) handlePathChallengeData(data []byte) error {
	flog("handlePathChallengeData", logger.Fields{"dataLen": len(data)}).Debug("processing path challenge")
	block := &SSU2Block{Type: BlockTypePathChallenge, Data: data}
	h.remoteAddrLock.RLock()
	addr := h.remoteAddr
	h.remoteAddrLock.RUnlock()
	return h.pathValidator.HandlePathChallenge(block, addr)
}

// handlePathResponseData wraps PathValidator.HandlePathResponse for the DataHandler callback.
func (h *SSU2Conn) handlePathResponseData(data []byte) error {
	flog("handlePathResponseData", logger.Fields{"dataLen": len(data)}).Debug("processing path response")
	block := &SSU2Block{Type: BlockTypePathResponse, Data: data}
	h.remoteAddrLock.RLock()
	addr := h.remoteAddr
	h.remoteAddrLock.RUnlock()
	return h.pathValidator.HandlePathResponse(block, addr)
}

// handleAddressBlock processes an Address block (Type 13) for passive NAT
// detection. The block contains the sender's view of our IP and port.
//
// Wire format per ssu2.rst "Address": port (2 bytes, big endian) followed by
// the IP address (4 bytes IPv4 or 16 bytes IPv6, network byte order). Parsing
// is delegated to wire.DecodeAddressBlock so there is exactly one decoder for
// this block.
func (h *SSU2Conn) handleAddressBlock(data []byte) error {
	blk, err := wire.DecodeAddressBlock(wire.NewSSU2Block(wire.BlockTypeAddress, data))
	if err != nil {
		return oops.Wrapf(err, "failed to decode Address block")
	}
	ip := blk.IP
	port := blk.Port

	localAddr := h.LocalAddr()
	if udp, ok := localAddr.(*net.UDPAddr); ok {
		if !udp.IP.Equal(ip) || udp.Port != int(port) {
			flog("handleAddressBlock", logger.Fields{"reportedIP": ip.String(), "reportedPort": port, "localIP": udp.IP.String(), "localPort": udp.Port}).Info("Address block reports different address (possible NAT)")
		}
	}
	return nil
}

// nextSendSequence returns the next packet sequence number.
// When the sequence crosses rekeyThreshold, it fires a one-shot
// NextNonce rekey so the cipher is refreshed before the 32-bit
// counter wraps. Per SSU2 spec, the packet number must not wrap
// around to zero; if the counter reaches 0xFFFFFFFF the
// connection is closed.
//
// NOTE: The SSU2 spec marks NextNonce (block type 11) as "TODO only if we
// rotate keys" with size "TBD". This rekey mechanism is based on an
// unfinalized spec area and may need revision when the spec is updated.
func (h *SSU2Conn) nextSendSequence() uint32 {
	h.sendSeqMutex.Lock()
	defer h.sendSeqMutex.Unlock()

	// Hard reject: do not wrap past 0xFFFFFFFF.
	if h.sendSequence == 0xFFFFFFFF {
		flog("nextSendSequence").Error("packet number exhausted (0xFFFFFFFF): closing connection per SSU2 spec")
		// I2P-004: safeGo contains a panic in Close so it can't kill the router.
		safeGo("seqExhaustedClose", func() { _ = h.Close() })
		return 0xFFFFFFFF
	}

	seq := h.sendSequence
	h.sendSequence++

	// Trigger rekey exactly once when we cross the threshold,
	// but only if NextNonce is enabled via config.
	if !h.config.EnableNextNonce || seq < rekeyThreshold || h.rekeyInFlight.Load() {
		return seq
	}

	if h.rekeyInFlight.CompareAndSwap(false, true) {
		// I2P-004: safeGo contains a panic in the rekey so it can't kill the
		// router. initiateRekey's own defers (rekeyInFlight re-arm, cipherMutex
		// unlock) run during unwinding, so the mechanism stays consistent.
		safeGo("initiateRekey", h.initiateRekey)
	}
	return seq
}

// initiateRekey sends a NextNonce block to the peer, then rekeys the local
// send cipher and resets the send sequence counter.
//
// The NextNonce block MUST be encrypted with the OLD key so the receiver can
// decrypt it and learn about the rekey. Only after the NextNonce packet is
// fully encrypted and transmitted do we switch to the new key.
//
// This function bypasses the normal sendQueue path and sends inline under
// cipherMutex to guarantee atomic key transition: no packet can be encrypted
// between NextNonce send and the key switch.
func (h *SSU2Conn) initiateRekey() {
	// Always re-arm rekeyInFlight when this attempt finishes, whether it
	// succeeds or fails, so a transient failure doesn't permanently disable
	// all future rekeys for the life of the connection, and a success
	// correctly re-arms the mechanism for a later rekey in a long-lived
	// connection.
	defer h.rekeyInFlight.Store(false)

	h.cipherMutex.Lock()
	defer h.cipherMutex.Unlock()

	if h.sendCipher == nil {
		return
	}

	flog("initiateRekey").Warn("initiating NextNonce rekey (unfinalized spec area — interoperability not guaranteed)")

	// Derive new send cipher key: newKey = HKDF(currentKey, ZEROLEN, "WrapCipherKey", 32).
	// The ssu2.rst "NextNonce" section is "TODO" with contents "TBD", so this
	// derivation follows the i2pd reference implementation, not the spec text.
	newKey, err := deriveRekeyKey(h.sendCipher)
	if err != nil {
		flog("initiateRekey", logger.Fields{"error": err}).Error("failed to derive rekey for send cipher")
		return
	}

	// Send NextNonce block encrypted with the OLD key before rekeying.
	if err := h.sendNextNonceInline(); err != nil {
		flog("initiateRekey", logger.Fields{"error": err}).Error("failed to send NextNonce block")
		return
	}

	// NOW rekey the cipher to the new key.
	h.sendCipher.UnsafeSetKey(newKey)
	h.sendCipher.SetNonce(0)

	// Reset send sequence so new packets start at 0.
	h.sendSeqMutex.Lock()
	h.sendSequence = 0
	h.sendSeqMutex.Unlock()
}

// sendNextNonceInline builds, encrypts, and sends a NextNonce block directly,
// bypassing the sendQueue. Must be called while holding cipherMutex so the
// packet is encrypted with the current (old) key atomically.
func (h *SSU2Conn) sendNextNonceInline() error {
	flog("sendNextNonceInline").Debug("building and sending NextNonce block")
	// Allocate packet number from the current sequence counter.
	h.sendSeqMutex.Lock()
	pktNum := h.sendSequence
	h.sendSequence++
	h.sendSeqMutex.Unlock()

	// Build NextNonce block with new starting nonce (0).
	var nonceBuf [8]byte
	block := &SSU2Block{Type: BlockTypeNextNonce, Data: nonceBuf[:]}

	payload, err := SerializeBlocks([]*SSU2Block{block})
	if err != nil {
		return oops.Wrapf(err, "serialize NextNonce block")
	}

	hdr := make([]byte, ShortHeaderSize)
	binary.BigEndian.PutUint64(hdr[0:8], h.remoteConnectionID.Load())
	binary.BigEndian.PutUint32(hdr[8:12], pktNum)
	hdr[12] = MessageTypeData

	// Meet the 8-byte minimum payload rule (ssu2.rst Messages). This path
	// encrypts inline instead of going through encryptDataPayload.
	payload, err = PadPayloadToMin(payload)
	if err != nil {
		return oops.Wrapf(err, "pad NextNonce payload")
	}

	// Encrypt with the current (OLD) key.
	h.sendCipher.SetNonce(uint64(pktNum))
	encrypted, err := h.sendCipher.Encrypt(nil, hdr[:ShortHeaderSize], payload)
	if err != nil {
		return oops.Wrapf(err, "encrypt NextNonce block")
	}
	// Split ciphertext and tag into the SSU2 wire fields (see
	// encryptDataPayload): Payload = ciphertext without tag, MAC = tag.
	if len(encrypted) < MACSize {
		return oops.Errorf("encrypted NextNonce payload shorter than MAC size: %d", len(encrypted))
	}

	packet := &SSU2Packet{
		MessageType:  MessageTypeData,
		PacketNumber: pktNum,
		Header:       hdr,
		Payload:      encrypted[:len(encrypted)-MACSize],
		MAC:          encrypted[len(encrypted)-MACSize:],
	}

	// Data-phase moreflags (header bytes 14-15) are set to 0 per SSU2 spec.
	// SSU2 has no length-obfuscation field; see applyDataHeaderMoreFlags.
	binary.BigEndian.PutUint16(packet.Header[14:16], 0)

	h.remoteAddrLock.RLock()
	packet.IsIPv4 = IsIPv4Addr(h.remoteAddr)
	h.remoteAddrLock.RUnlock()

	data, err := packet.Serialize()
	if err != nil {
		return oops.Wrapf(err, "serialize NextNonce packet")
	}

	if err := h.applyOutboundHeaderProtection(data, packet.MessageType); err != nil {
		return oops.Wrapf(err, "encrypt NextNonce header")
	}

	h.remoteAddrLock.RLock()
	_, err = h.underlying.WriteTo(data, h.remoteAddr)
	h.remoteAddrLock.RUnlock()
	if err != nil {
		return oops.Wrapf(err, "send NextNonce packet")
	}

	h.updateActivity()
	return nil
}

// updateActivity updates the last activity timestamp.
func (h *SSU2Conn) updateActivity() {
	h.lastActivityLock.Lock()
	defer h.lastActivityLock.Unlock()
	h.lastActivity = time.Now()
}

// getWriteDeadline returns a channel that closes at write deadline.
func (h *SSU2Conn) getWriteDeadline() <-chan time.Time {
	h.deadlineMutex.RLock()
	defer h.deadlineMutex.RUnlock()
	if h.writeDeadline.IsZero() {
		return nil
	}
	return time.After(time.Until(h.writeDeadline))
}
