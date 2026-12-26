package session

import (
	"encoding/binary"
	"net"
	"runtime/debug"
	"time"

	"github.com/go-i2p/go-noise/internal/iobuf"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// recoverPacket processes one inbound packet with panic recovery, dropping the
// packet if the handler panics. I2P-004: every inbound packet is untrusted
// remote input, and the handlers it reaches — the DataHandler callbacks
// (Path Challenge/Response, Relay, PeerTest), the receive window, the
// reliability layer — run inline with no upstream recover seam on this
// goroutine. A panic anywhere in that chain would otherwise kill the whole
// router process, making any callback bug remotely triggerable process death.
//
// This is the session-side seam, placed at ProcessInboundPacket because it is
// the single funnel every inbound packet passes through: the own-socket read
// path (recvLoop → readOnePacket), the handshake-replay path
// (finalizeHandshake → flushPendingHandshakeDatagrams), and the listener-routed
// path (PacketRouter.RoutePacket) all converge here. Recovering here protects
// all three goroutines at once. The listener worker has its own seam at
// handleIncomingPacket, which additionally covers listener-level parsing and
// routing.
//
// The panic is logged with a stack and the packet dropped; the goroutine
// survives to process the next packet. This is a last-resort seam: a panic
// still means this packet was lost, but the session and process stay alive.
func recoverPacket(fn func()) {
	defer func() {
		if r := recover(); r != nil {
			flog("recoverPacket", logger.Fields{
				"panic": r,
				"stack": string(debug.Stack()),
			}).Error("recovered from panic processing inbound packet; dropping packet")
		}
	}()
	fn()
}

// recoverTick runs a periodic maintenance function (a cleanup tick) and
// recovers from any panic it raises. I2P-004: background cleanup goroutines
// run with no upstream recover seam, and the state they walk is built from
// remote input, so a panic there is remotely triggerable process death. The
// panic is logged with the tick's name; the goroutine survives to the next
// tick, so a bad tick costs one skipped cleanup interval, not the process.
func recoverTick(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			flog("recoverTick", logger.Fields{
				"tick":  name,
				"panic": r,
				"stack": string(debug.Stack()),
			}).Error("recovered from panic in cleanup tick; skipping this interval")
		}
	}()
	fn()
}

// validateReadyForIO checks that the connection is in the Established state
// and ready for read/write operations.
func (h *SSU2Conn) validateReadyForIO() error {
	h.stateMutex.RLock()
	state := h.state
	h.stateMutex.RUnlock()
	flog("validateReadyForIO", logger.Fields{"state": state}).Debug("checking connection state")

	if state != StateEstablished {
		return oops.Errorf("connection not established: %s", state)
	}
	return nil
}

// Read implements net.Conn.Read.
// Reads data from the connection, reassembling I2NP messages from Data packets.
// Blocks until data is available, the read deadline expires, or the connection closes.
//
// If a previous Read call did not consume a complete message (because the caller's
// buffer was too small), this Read returns the remainder of that message first
// before fetching a new one from the DataHandler.
func (h *SSU2Conn) Read(b []byte) (int, error) {
	flog("Read", logger.Fields{"buf_len": len(b)}).Debug("waiting for inbound data")
	if err := h.validateReadyForIO(); err != nil {
		return 0, err
	}

	h.readMutex.Lock()
	defer h.readMutex.Unlock()

	// Enforce mutual exclusivity of Read and MessageChan delivery paths.
	// Use a single atomic CompareAndSwap on readDeliveryMode to atomically check that
	// the mode is Unset and set it to Read in one operation. This prevents TOCTOU races
	// where both Read and MessageChan could observe the mode as unset concurrently.
	if !h.readDeliveryMode.CompareAndSwap(int32(ReadDeliveryModeUnset), int32(ReadDeliveryModeRead)) {
		// Mode is already set to something (either Read or Chan).
		// If it's Read, allow it (concurrent Read calls are OK).
		// If it's Chan, return an error.
		mode := h.readDeliveryMode.Load()
		if mode != int32(ReadDeliveryModeRead) {
			return 0, oops.Errorf("Read() called after MessageChan(); these delivery paths are mutually exclusive")
		}
	}

	if n, drained := h.readFromPendingMessage(b); drained || n > 0 {
		return n, nil
	}

	msg, err := h.waitForInboundMessage()
	if err != nil {
		return 0, err
	}

	return h.copyInboundMessageToBuffer(b, msg)
}

func (h *SSU2Conn) readFromPendingMessage(b []byte) (int, bool) {
	// Check if we have a pending message from a previous truncated Read.
	// This mirrors the buffering in conn.Conn.pendingPlaintext.
	n, drained := iobuf.DrainPendingBuffer(&h.pendingMessage, b, true)
	if drained || n > 0 {
		flog("Read", logger.Fields{"copied_len": n, "remaining": len(h.pendingMessage)}).Debug("Data read from pending message buffer")
	}
	return n, drained
}

func (h *SSU2Conn) waitForInboundMessage() ([]byte, error) {
	// Block until a message arrives, the connection closes, or the deadline expires.
	// Use a stoppable timer (rather than time.After) so the timer is released
	// promptly instead of lingering until it fires.
	var deadlineCh <-chan time.Time
	if timer := h.getReadDeadlineTimer(); timer != nil {
		defer timer.Stop()
		deadlineCh = timer.C
	}
	select {
	case msg := <-h.dataHandler.MessageChan():
		return msg, nil
	case <-h.closeChan:
		return nil, oops.Errorf("connection closed")
	case <-deadlineCh:
		return nil, oops.Errorf("read deadline exceeded")
	}
}

func (h *SSU2Conn) copyInboundMessageToBuffer(b, msg []byte) (int, error) {
	// Copy message to buffer
	n := copy(b, msg)
	if n < len(msg) {
		// Buffer was too small. Store the unread remainder for the next Read call
		// instead of silently dropping it.
		h.pendingMessage = make([]byte, len(msg)-n)
		copy(h.pendingMessage, msg[n:])
		flog("Read", logger.Fields{"needed": len(msg), "got": len(b), "buffered": len(h.pendingMessage)}).Debug("Buffer too small; buffering message remainder")
		// The remainder is preserved in h.pendingMessage and will be returned on
		// the next Read, so this is a successful partial read, not an error.
		// Returning a non-nil error here would violate the io.Reader/net.Conn
		// contract and cause io.Copy/bufio.Reader/io.ReadFull to abort despite
		// no data loss. Mirrors conn.Conn.Read.
		return n, nil
	}

	return n, nil
}

// readOnePacket attempts to parse and process a single inbound packet from the given buffer and address.
// Returns true if the packet was valid (parsed) or false if it should be dropped.
func (h *SSU2Conn) readOnePacket(buf []byte, addr net.Addr) bool {
	// Header deobfuscation rewrites the datagram in place and carries no
	// integrity check of its own — the payload AEAD is what authenticates — so a
	// parse attempt leaves buf holding a header unmasked under whatever key the
	// current state implies. Take the wire copy before trying, because the only
	// sound retry after a new key is installed starts from the bytes as they
	// arrived. Copying only for a handshaking initiator keeps this off the hot path.
	var raw []byte
	if h.awaitingDataPhaseKeys() {
		raw = make([]byte, len(buf))
		copy(raw, buf)
	}

	packet := h.parseInboundPacket(buf, addr)
	if packet != nil {
		flog("readOnePacket", logger.Fields{"type": packet.MessageType, "pktnum": packet.PacketNumber}).Debug("Parsed inbound packet")
		h.ProcessInboundPacket(packet)
		return true
	}
	// Nothing parsed. A handshaking initiator keeps the datagram so it can try
	// again once finalizeHandshake installs the data-phase keys; every other
	// session drops it, as before. See [SSU2Conn.retainHandshakeDatagram].
	if !h.retainHandshakeDatagram(raw, addr) {
		flog("readOnePacket").Debug("Inbound packet dropped (parse returned nil)")
	}
	return false
}

// recvLoop handles inbound packet reception.
func (h *SSU2Conn) recvLoop() {
	defer h.wg.Done()

	// Buffer must hold any valid SSU2 packet; use MaxPacketSizeIPv4 so we
	// never truncate legitimate packets regardless of the configured MTU.
	buf := make([]byte, MaxPacketSizeIPv4)

	// Exponential backoff on persistent ReadFrom errors (own-socket path) to
	// avoid a CPU-spin busy loop when the socket enters a persistent error
	// state (e.g. transient network-down conditions). Mirrors the backoff
	// strategy used by SSU2Listener.receiveLoop (ssu2/server/accept_loop.go).
	const (
		backoffMin = 5 * time.Millisecond
		backoffMax = time.Second
	)
	backoff := backoffMin

	for {
		n, addr, stop, err := h.readInboundDatagram(buf)
		if stop {
			return
		}
		if err != nil {
			flog("recvLoop", logger.Fields{"error": err}).Warn("recvLoop: ReadFrom error; backing off")
			select {
			case <-h.closeChan:
				return
			case <-time.After(backoff):
			}
			if backoff < backoffMax {
				backoff *= 2
				if backoff > backoffMax {
					backoff = backoffMax
				}
			}
			continue
		}
		backoff = backoffMin
		flog("recvLoop", logger.Fields{"bytes": n, "from": addr}).Debug("Received UDP packet")
		h.readOnePacket(buf[:n], addr)
	}
}

func (h *SSU2Conn) readInboundDatagram(buf []byte) (int, net.Addr, bool, error) {
	if h.ownsUnderlying {
		// BUG-TO-1: For sessions that own the underlying socket (DialSSU2),
		// block directly on ReadFrom. CloseWithReason closes the socket after
		// signalling closeChan, which unblocks ReadFrom. This eliminates the
		// 100 ms CPU wakeup cycle for dial sessions.
		n, addr, err := h.underlying.ReadFrom(buf)
		if err != nil {
			select {
			case <-h.closeChan:
				return 0, nil, true, nil
			default:
			}
			h.readErrors.Add(1)
			return 0, nil, false, err
		}
		return n, addr, false, nil
	}

	// Shared socket path: this connection does not own the PacketConn but
	// is its sole reader (DialSSU2WithConn contract). We cannot block
	// indefinitely on ReadFrom because that would prevent closeChan from
	// being checked. Use a 100 ms read deadline on this socket to achieve
	// periodic wakeup.
	//
	// NOTE: SetReadDeadline here is safe because the DialSSU2WithConn API
	// contract guarantees this connection is the SOLE reader of the socket.
	// Listener-accepted connections never enter this branch because
	// readsOwnSocket is false for them, so recvLoop is never started.
	// If a future use case shares this socket with other readers, this
	// branch must be revisited (RACE-4).
	select {
	case <-h.closeChan:
		return 0, nil, true, nil
	default:
	}
	_ = h.underlying.SetReadDeadline(time.Now().Add(100 * time.Millisecond))

	n, addr, err := h.underlying.ReadFrom(buf)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return 0, nil, false, nil
		}
		// Non-timeout error: check if we're closing before counting it.
		select {
		case <-h.closeChan:
			return 0, nil, true, nil
		default:
		}
		h.readErrors.Add(1)
		return 0, nil, false, err
	}

	return n, addr, false, nil
}

// parseInboundPacket validates the source address, deserializes, and decrypts an
// inbound UDP datagram. Returns nil if the packet should be dropped.
// Supports connection migration: if a packet from a new address passes AEAD
// verification, the remote address is updated (per spec §Connection Migration).
func (h *SSU2Conn) parseInboundPacket(data []byte, addr net.Addr) *SSU2Packet {
	flog("parseInboundPacket", logger.Fields{"data_len": len(data), "from": addr}).Debug("parsing inbound UDP datagram")
	udpAddr := h.asUDPAddr(addr)
	if udpAddr == nil {
		return nil
	}

	// The peer's address family selects the legal datagram budget
	// (ssu2.md §"Max I2NP Message Size": IPv4 allows MTU - 28, IPv6 MTU - 48).
	incomingIsIPv4 := IsIPv4Addr(udpAddr)

	// Decrypt header protection before parsing
	if h.headerProtector != nil {
		if !h.decryptInboundHeader(data) {
			return nil
		}
	}

	// SSU2 has no data-phase length-obfuscation field. Header bytes
	// 14-15 are the spec's "moreflags" (unused, set to 0), already covered by
	// ChaCha20 header protection above. The datagram length is the message
	// length (parsed by Deserialize from the UDP payload size), so there is
	// nothing to deobfuscate here. The bytes are zeroed before AEAD below.

	packet := &SSU2Packet{IsIPv4: incomingIsIPv4}
	if !h.deserializeInboundPacket(packet, data) {
		return nil
	}

	// Carry the source address on the packet. Connection migration is NOT
	// triggered here: ssu2.md §"Connection Migration" -> §"Initiating Path
	// Validation" requires the packet to also "not [be] a duplicate packet
	// number", which is only known after the receive-window dedup in
	// processDataPackets. The trigger therefore happens in handleReadyDataPacket
	// (post-dedup, post-decrypt). Handshake packets ignore Source: migration is
	// "defined only for the data phase" and the handshake address is pinned.
	//
	// The Noise-AEAD payload decryption is NOT done here either. It lives in
	// ProcessInboundPacket, the single funnel every inbound packet passes
	// through, so that the listener-routed path (which parses the datagram in
	// ssu2/server and delivers an already-deserialized packet) decrypts the
	// payload exactly like this own-socket path does. Doing it here instead
	// would leave listener-delivered Data packets encrypted.
	packet.Source = udpAddr

	h.updateActivity()
	return packet
}

func (h *SSU2Conn) asUDPAddr(addr net.Addr) *net.UDPAddr {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return nil
	}
	return udpAddr
}

func (h *SSU2Conn) decryptInboundHeader(data []byte) bool {
	hType := h.expectedInboundHeaderType()
	// During handshake an initiator cannot know whether the inbound packet is a
	// SessionCreated (k_header_2 = sessCreateHeader2) or a Retry
	// (k_header_2 = remoteIntroKey); both share k_header_1 = remoteIntroKey, so
	// bytes 0-7 unmask correctly under either key but bytes 8-15 — including the
	// type byte at offset 12 — only unmask correctly under the right k_header_2.
	// expectedInboundHeaderType() can only guess SessionCreated. If that guess
	// leaves a type byte that is not SessionCreated, retry from the raw bytes with
	// the Retry protector, mirroring the listener's
	// pendingOutbound.TrialDeobfuscate disambiguation-by-type-byte. Without this,
	// a Retry arriving on the own-socket dial path (DialSSU2, the default Dialer)
	// is deobfuscated with the wrong k_header_2, its type byte unmasks to garbage,
	// and handleRetryResponse never runs — the handshake times out.
	if hType == HeaderTypeSessionCreated {
		return h.decryptInboundHandshakeInitiator(data)
	}
	if err := h.headerProtector.DecryptInboundHeader(data, hType); err != nil {
		h.parseErrors.Add(1)
		return false
	}
	return true
}

// decryptInboundHandshakeInitiator deobfuscates an inbound handshake-phase header
// for an initiator, which may be either a SessionCreated or a Retry. It tries the
// SessionCreated protector first (the expected fast-path reply); if the resulting
// type byte is not SessionCreated it retries the original bytes with the Retry
// protector. On success the chosen deobfuscation is committed to data in place and
// it returns true; if neither protector yields a valid handshake type byte it
// leaves data untouched and returns false.
//
// Each attempt operates on a scratch copy because header deobfuscation is not a
// clean undo across two different k_header_2 keys: the XOR masks are self-inverse
// but the long-header-extension ChaCha20 transform covers a different span per
// type (16-63 for SessionCreated, 16-31 for Retry), so chaining attempts on one
// buffer would corrupt it.
func (h *SSU2Conn) decryptInboundHandshakeInitiator(data []byte) bool {
	// Attempt 1: SessionCreated (k_header_2 = sessCreateHeader2).
	sc := make([]byte, len(data))
	copy(sc, data)
	if err := h.headerProtector.DecryptInboundHeader(sc, HeaderTypeSessionCreated); err == nil &&
		len(sc) >= 13 && sc[12] == MessageTypeSessionCreated {
		copy(data, sc)
		return true
	}

	// Attempt 2: Retry (k_header_1 = k_header_2 = remoteIntroKey).
	retryProtector, err := h.headerProtector.GetProtectorForType(HeaderTypeRetry)
	if err == nil {
		rt := make([]byte, len(data))
		copy(rt, data)
		if err := retryProtector.DecryptHeader(rt); err == nil &&
			len(rt) >= 13 && rt[12] == MessageTypeRetry {
			copy(data, rt)
			return true
		}
	}

	h.parseErrors.Add(1)
	return false
}

func (h *SSU2Conn) deserializeInboundPacket(packet *SSU2Packet, data []byte) bool {
	if err := packet.Deserialize(data); err != nil {
		h.parseErrors.Add(1)
		return false
	}
	return true
}

func (h *SSU2Conn) decryptInboundPayload(packet *SSU2Packet) bool {
	h.cipherMutex.Lock()
	defer h.cipherMutex.Unlock()

	cipher := h.recvCipher
	if cipher == nil || packet.MessageType != MessageTypeData || len(packet.Payload) == 0 {
		return true
	}

	// The AEAD nonce is the packet number and the associated data is the
	// 16-byte short header. Bytes 14-15 are the "moreflags" field, which
	// ssu2.rst (Messages, data message) defines as "2 bytes, unused, set to 0
	// for future compatibility" -- SSU2 has no data-phase length-obfuscation
	// field, so both peers use zero here. Zero them defensively so the AD
	// matches what the sender encrypted.
	binary.BigEndian.PutUint16(packet.Header[14:16], 0)
	// parsePacketSections split the datagram into Payload (ciphertext WITHOUT
	// the tag) and MAC (the 16-byte Poly1305 tag), matching the SSU2 wire
	// format and the handshake path's convention. The Noise CipherState's
	// Decrypt expects ciphertext WITH the tag appended, so rejoin them before
	// opening. Passing only Payload (no tag) makes every open fail with
	// "message authentication failed".
	ciphertext := make([]byte, 0, len(packet.Payload)+len(packet.MAC))
	ciphertext = append(ciphertext, packet.Payload...)
	ciphertext = append(ciphertext, packet.MAC...)
	cipher.SetNonce(uint64(packet.PacketNumber))
	decrypted, err := cipher.Decrypt(nil, packet.Header[:ShortHeaderSize], ciphertext)
	if err != nil {
		h.decryptErrors.Add(1)
		return false
	}
	packet.Payload = decrypted

	// ssu2.rst (Messages): "The minimum payload size is 8 bytes ... If the
	// requirement is not met, a Padding block must be included." Now that the
	// AEAD tag is stripped, the plaintext blocks must clear the floor; a peer
	// that sends less is not following the spec.
	if len(packet.Payload) < MinPayloadSize {
		flog("decryptInboundPayload", logger.Fields{
			"pktNum":     packet.PacketNumber,
			"payloadLen": len(packet.Payload),
			"minimum":    MinPayloadSize,
		}).Warn("inbound payload below the SSU2 minimum payload size")
		return false
	}
	return true
}

func (h *SSU2Conn) shouldValidateMigratedAddress(udpAddr *net.UDPAddr) bool {
	h.remoteAddrLock.RLock()
	addrChanged := !udpAddr.IP.Equal(h.remoteAddr.IP) || udpAddr.Port != h.remoteAddr.Port
	h.remoteAddrLock.RUnlock()
	return addrChanged && h.pathValidator != nil
}

// initiatePathValidation starts validating udpAddr unless a validation is already
// running. Every packet from the new address gets here until it is validated, and
// a challenge for each would make the peer answer each.
func (h *SSU2Conn) initiatePathValidation(udpAddr *net.UDPAddr) {
	h.pathChallengeMutex.Lock()
	defer h.pathChallengeMutex.Unlock()
	if _, pending := h.pathValidator.GetChallenge(h.pathChallenge); pending {
		return
	}
	challenge, err := h.pathValidator.InitiatePathValidation(udpAddr)
	h.pathChallenge = challenge
	if err != nil {
		// Do not silently swallow: a failure to start validation means
		// the address migration is not being verified.
		flog("parseInboundPacket", logger.Fields{"new_addr": udpAddr.String()}).WithError(err).Warn("failed to initiate path validation for migrated address")
	}
}

// keepaliveLoop manages connection keepalive.
func (h *SSU2Conn) keepaliveLoop() {
	defer h.wg.Done()

	ticker := time.NewTicker(h.config.KeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// I2P-004: keepaliveLoop runs unrecovered; a panic in the tick would
			// kill the router. keepaliveTick recovers and reports whether to stop.
			if h.keepaliveTick() {
				return
			}
		case <-h.closeChan:
			return
		}
	}
}

// keepaliveTick runs one keepalive/timeout check with panic recovery. It
// returns true when the connection should be closed for idle timeout. A panic
// is logged and the tick is skipped (returns false), so the loop survives.
func (h *SSU2Conn) keepaliveTick() (stop bool) {
	defer func() {
		if r := recover(); r != nil {
			flog("keepaliveLoop", logger.Fields{
				"panic": r,
				"stack": string(debug.Stack()),
			}).Error("recovered from panic in keepalive tick; skipping this interval")
			stop = false
		}
	}()

	h.lastActivityLock.RLock()
	timeSinceActivity := time.Since(h.lastActivity)
	h.lastActivityLock.RUnlock()

	// Check if we need to send keepalive
	if timeSinceActivity >= h.config.KeepaliveInterval {
		// Send an ACK-only packet as keepalive. ssu2.rst has no
		// dedicated keepalive section; ACKs are described under
		// "Congestion Control".
		h.sendImmediateACK()
	}

	// Check for timeout (configurable idle timeout).
	idleTimeout := h.config.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 5 * time.Minute
	}
	if timeSinceActivity >= idleTimeout {
		h.closeMutex.Lock()
		h.closeErr = oops.Errorf("idle timeout")
		h.closeMutex.Unlock()
		// Run close in a separate goroutine to avoid deadlock.
		// keepaliveLoop is counted in h.wg, so if we call h.Close() directly,
		// it will call h.wg.Wait() and deadlock waiting for this goroutine to finish.
		// I2P-004: safeGo contains a panic in Close so it can't kill the router.
		safeGo("keepaliveClose", func() { _ = h.Close() })
		return true
	}
	return false
}

// ProcessInboundPacket processes a received packet by routing it to the appropriate
// handler based on message type. Handshake packets are enqueued to the receive queue
// for the initiator/responder handshake logic to consume. Data packets pass through
// the packet-number filter for duplicate detection and are then processed in arrival
// order; SSU2 does not reorder them.
//
// This method is exported to support cross-package delivery of packets from
// the listener to pending outbound sessions during handshake demultiplexing,
// preserving the single-reader invariant and the pending outbound registry.
//
// It is the single funnel every inbound packet passes through -- both the
// own-socket read path (readOnePacket) and the listener-routed path
// (ssu2/server accept_loop -> PacketRouter.RoutePacket) -- so the Noise-AEAD
// payload decryption for Data packets happens here, not in the caller. A
// listener-routed packet arrives with its header deobfuscated but its payload
// still ciphertext; decrypting here is what lets a router running one shared
// listener socket (the normal SSU2 deployment) read inbound data at all.
//
// Parameters:
//   - packet: The parsed SSU2Packet to process
func (h *SSU2Conn) ProcessInboundPacket(packet *SSU2Packet) {
	// I2P-004: this is the single funnel every inbound packet passes through,
	// so the recover-and-drop seam lives here and protects every goroutine
	// that delivers a packet (own-socket recvLoop, handshake replay, listener
	// router). See recoverPacket.
	recoverPacket(func() { h.processInboundPacket(packet) })
}

// processInboundPacket is the panic-recovered body of ProcessInboundPacket.
func (h *SSU2Conn) processInboundPacket(packet *SSU2Packet) {
	// ssu2.md §"Session Termination" -> §"Data phase": "After sending or receiving
	// a Termination block, the session should enter the closing phase … A session
	// in the closing state sends a packet containing a Termination block in
	// response to any incoming packet that it attributes to the session. A session
	// should limit the rate at which it generates packets in the closing state."
	//
	// Without this branch, a lost termination packet leaves the peer half-open: it
	// keeps sending into a session we have already decided to close and receives
	// nothing back, so it can only time out. The closing state exists precisely to
	// cover that loss.
	if h.resendClosingTermination(packet) {
		return
	}

	switch packet.MessageType {
	case MessageTypeData:
		if !h.decryptInboundPayload(packet) {
			return
		}
		h.processDataPackets(packet)
	case MessageTypeSessionRequest, MessageTypeSessionCreated, MessageTypeSessionConfirmed:
		h.processHandshakePacket(packet)
	// A Retry is a handshake reply to our Session Request. The listener
	// deobfuscates it with the responder's intro key (retryProtector) and
	// delivers it here; without this case it falls through the switch and is
	// silently dropped, so awaitSessionCreated never sees it, retransmits the
	// initial token=0 SessionRequest, and the peer loops on "token mismatch"
	// until the handshake times out. Route it to the handshake queue like the
	// other handshake messages so handleRetryResponse can extract the token.
	case MessageTypeRetry:
		h.processHandshakePacket(packet)
	}
}

// closingPhaseResponseLimit is how many closing-phase retransmissions one session
// emits in total. §"Session Termination" requires the response but also tells the
// session to "limit the rate at which it generates packets in the closing state",
// and §"Handshake Retransmission" gives 11 s (the maximum RTO) as the destroy
// window; a small fixed budget bounds an attacker that floods a closing session
// with packets we would otherwise answer one-for-one.
const closingPhaseResponseLimit = 4

// resendClosingTermination re-sends this session's Termination datagram to a
// packet attributed to a closing session, and reports whether the packet was
// consumed.
//
// §"Session Termination" -> §"Data phase" permits the cheapest form of this:
// "To minimize the state that a router maintains for a closing session, sessions
// may, but are not required to, send the exact same packet with the same packet
// number as-is in response to any received packet. Note: Allowing retransmission
// of a termination packet is an exception to the requirement that a new packet
// number be used for each packet."
//
// Rate limiting is by count rather than by time, which the same paragraph allows
// ("an session could wait for a progressively increasing number of received
// packets or amount of time before responding"), and doubles the gap between
// responses so a flood costs us logarithmically many packets.
func (h *SSU2Conn) resendClosingTermination(packet *SSU2Packet) bool {
	h.stateMutex.RLock()
	state := h.state
	h.stateMutex.RUnlock()
	if state != StateClosing {
		return false
	}

	// A peer that has answered with "Termination Received" has acknowledged us, so
	// the closing exchange is complete and no further replies are warranted:
	// §"Session Termination": "After receiving a Termination block with the reason
	// \"Termination Received\", the session may exit the closing phase." The
	// packet is still consumed — "While in the closing phase, there is no
	// requirement to process any additional received packets."
	if h.closingPeerAcknowledged() {
		return true
	}

	h.closingMutex.Lock()
	defer h.closingMutex.Unlock()

	if h.closingResponses >= closingPhaseResponseLimit {
		return true // still consume: nothing else may act on a closing session
	}
	h.closingSeen++
	// Skip 1, then 2, then 4 … received packets before each further response.
	if h.closingSeen < closingPhaseBackoff(h.closingResponses) {
		return true
	}
	h.closingSeen = 0
	h.closingResponses++

	datagram := h.closingDatagram
	if len(datagram) == 0 {
		return true
	}

	h.remoteAddrLock.RLock()
	addr := h.remoteAddr
	h.remoteAddrLock.RUnlock()
	if addr == nil {
		return true
	}
	if _, err := h.underlying.WriteTo(datagram, addr); err != nil {
		flog("resendClosingTermination", logger.Fields{"error": err.Error()}).
			Debug("failed to re-send the closing Termination packet")
	}
	return true
}

// closingPeerAcknowledged reports whether the peer has completed the closing
// exchange by sending "Termination Received".
func (h *SSU2Conn) closingPeerAcknowledged() bool {
	return h.closingPeerAcked.Load()
}

// closingPhaseBackoff returns how many received packets must arrive before
// response number n is emitted.
func closingPhaseBackoff(n int) uint32 {
	if n <= 0 {
		return 1
	}
	if n >= 16 {
		return 1 << 16
	}
	return uint32(1) << uint(n)
}

func (h *SSU2Conn) processDataPackets(packet *SSU2Packet) {
	// Filter duplicate and too-old packet numbers. SSU2 provides no in-order
	// delivery (ssu2.rst §"Delivery Guarantees"), so an accepted packet goes
	// straight to the data path in arrival order rather than to a reordering
	// buffer.
	readyPackets := h.collectReadyDataPackets(packet)
	for _, readyPacket := range readyPackets {
		h.handleReadyDataPacket(readyPacket)
	}
}

func (h *SSU2Conn) collectReadyDataPackets(packet *SSU2Packet) []*SSU2Packet {
	if h.recvWindow == nil {
		// No receive window; treat this packet as immediately ready
		return []*SSU2Packet{packet}
	}
	readyPackets, err := h.recvWindow.Insert(packet)
	if err != nil {
		return nil // silently drop
	}
	return readyPackets
}

func (h *SSU2Conn) handleReadyDataPacket(readyPacket *SSU2Packet) {
	h.validDataPacketsReceived.Add(1)

	// ssu2.md §"Handshake Retransmission" -> §"Session Confirmed" option 2:
	// retransmit Session Confirmed "until a data message is received". A packet
	// that reaches this point has decrypted and passed the duplicate filter, so
	// it is genuinely the peer's data message. This is also the moment the
	// handshake becomes bilateral, which is what the data-phase deadline waits
	// for (finding 012).
	h.notePeerDataPacket()

	// Connection migration: this packet has now successfully decrypted
	// (decryptInboundPayload) and passed the receive-window duplicate filter
	// (collectReadyDataPackets), satisfying both spec preconditions in
	// ssu2.md §"Connection Migration" -> §"Initiating Path Validation". Only
	// then do we check for a changed source address and start validation.
	if udpAddr := h.asUDPAddr(readyPacket.Source); udpAddr != nil &&
		h.shouldValidateMigratedAddress(udpAddr) {
		h.initiatePathValidation(udpAddr)
	}

	// Process the packet first, then decide about the ACK. ssu2.md §"ACK
	// Frequency" allows exactly this: "A receiver may process multiple available
	// packets before determining whether to send an ACK block in response."
	// Processing also yields the block list, which the ack-eliciting
	// classification below needs.
	blocks := h.processDataPacket(readyPacket)

	// Record for ACK only after window acceptance, and only for ack-eliciting
	// packets.
	//
	// ssu2.md §"Generating ACKs": "In-session data packets containing any block
	// EXCEPT for the following are ack-eliciting: ACK block / Address block /
	// DateTime block / Padding block / Termination block", and "Routers
	// acknowledge all packets they receive and process. However, only
	// ack-eliciting packets cause an ACK block to be sent within the maximum ack
	// delay. Packets that are not ack-eliciting are only acknowledged when an ACK
	// block is sent for other reasons."
	//
	// Non-ack-eliciting packets are therefore still carried by any ACK that goes
	// out for another reason (GenerateACK acks the whole received set), but they
	// do not by themselves push the receiver over the two-packet threshold.
	//
	// Every data-phase packet number is meaningful and must be ackable, including
	// 0: §"Packet Numbering" gives Bob packet 0 for the Session Confirmed ACK.
	var types []uint8
	for _, b := range blocks {
		if b != nil {
			types = append(types, b.Type)
		}
	}
	if len(blocks) == 0 || IsAckEliciting(types) {
		h.ackHandler.RecordReceived(readyPacket.PacketNumber)
	} else {
		h.ackHandler.RecordNotEliciting(readyPacket.PacketNumber)
	}

	// Check if a delayed ACK should be sent immediately.
	// If ShouldSendACK returns true (threshold met or delay elapsed), send ACK.
	// Otherwise, rely on the timer or the next batch of packets.
	rtt := h.rttEstimator.GetSmoothedRTT()
	if rtt == 0 {
		rtt = 50 * time.Millisecond // Default if not yet measured
	}
	if h.ackHandler.ShouldSendACK(rtt) {
		h.sendImmediateACK()
	} else if len(blocks) == 0 || IsAckEliciting(types) {
		h.scheduleACK(rtt)
	}

	// Check immediate-ack flag: header byte 13, bit 0. This is also
	// checked via CongestionFlagRequestACK in the Congestion block handler,
	// providing redundant but harmless ACK triggering.
	if len(readyPacket.Header) > 13 && readyPacket.Header[13]&0x01 != 0 {
		h.sendImmediateACK()
	}
}

// scheduleACK sends an ACK after the ACK delay, max(10, min(rtt/6, 150)) ms, unless
// one goes out before. Without it, the last packets of a burst are only
// acknowledged when another packet arrives.
func (h *SSU2Conn) scheduleACK(rtt time.Duration) {
	if !h.ackScheduled.CompareAndSwap(false, true) {
		return
	}
	delay := min(max(rtt/6, 10*time.Millisecond), 150*time.Millisecond)
	time.AfterFunc(delay, func() {
		h.ackScheduled.Store(false)
		select {
		case <-h.closeChan:
		default:
			recoverTick("scheduleACK", h.sendImmediateACK)
		}
	})
}

func (h *SSU2Conn) processHandshakePacket(packet *SSU2Packet) {
	// ssu2.md §"Duplicates and Error Handling": "Duplicates of the three Noise
	// handshake messages Session Request, Session Created, and Session Confirmed
	// must be detected before MixHash() of the header." Once this side has
	// completed the handshake, any further handshake packet is by definition one
	// of those duplicates (or a stray), and the Noise state can no longer accept
	// it — so drop it here instead of queueing it.
	//
	// This matters now that Alice retransmits Session Confirmed (§"Handshake
	// Retransmission" option 2): without the drop, each retransmit would occupy a
	// recvQueue slot that nothing drains after the handshake returns.
	if h.handshakeHandler.IsHandshakeComplete() {
		flog("processHandshakePacket", logger.Fields{
			"msg_type": packet.MessageType,
			"pkt_num":  packet.PacketNumber,
		}).Debug("dropping duplicate handshake packet after handshake completion")
		return
	}

	// Handshake packets bypass receive window.
	//
	// ssu2.rst §"Packet Numbering": Session Request, Session Created, Token
	// Request, Retry, Peer Test and Hole Punch carry a *random* packet number
	// that is ignored, so recording those would pollute the ACK set with
	// numbers the peer never assigned. Session Confirmed is the exception: for
	// Alice "outbound packet numbering starts at 0 with Session Confirmed",
	// and Bob must acknowledge that packet 0.
	if packet.MessageType == MessageTypeSessionConfirmed {
		h.ackHandler.RecordReceived(packet.PacketNumber)
	}
	// Handshake packets are scarce and progress the state machine; dropping
	// one forces reliance on the (slow) retransmit schedule and inflates
	// handshake latency. Briefly block to enqueue rather than dropping on a
	// transiently-full queue, but bound the wait so a stalled handshake
	// reader cannot pin this worker indefinitely.
	select {
	case h.recvQueue <- packet:
	case <-h.closeChan:
	default:
		timer := time.NewTimer(handshakeEnqueueTimeout)
		select {
		case h.recvQueue <- packet:
		case <-h.closeChan:
		case <-timer.C:
			flog("ProcessInboundPacket", logger.Fields{"msg_type": packet.MessageType}).Warn("recvQueue full; dropped handshake packet after enqueue timeout")
		}
		timer.Stop()
	}
}

// processDataPacket handles a data-phase packet: parses blocks and retires ACKed
// packets. It returns the parsed blocks (nil on failure) so the caller can apply
// the ack-eliciting classification from ssu2.md §"Generating ACKs".
func (h *SSU2Conn) processDataPacket(packet *SSU2Packet) []*SSU2Block {
	flog("processDataPacket", logger.Fields{"pkt_num": packet.PacketNumber, "payload_len": len(packet.Payload)}).Debug("processing")
	blocks, err := h.dataHandler.ProcessDataPacket(packet)
	if err != nil {
		flog("processDataPacket", logger.Fields{"error": err.Error()}).Debug("ProcessDataPacket error")
		return nil
	}
	flog("processDataPacket", logger.Fields{"num_blocks": len(blocks)}).Debug("processed blocks")

	// Process ACK blocks.
	for _, block := range blocks {
		if block.Type != BlockTypeACK {
			continue
		}
		ackedNums, nackedNums, err := h.ackHandler.ProcessACKWithNacks(block)
		if err != nil {
			flog("processDataPacket", logger.Fields{"error": err.Error()}).
				Debug("malformed ACK block ignored")
			continue
		}

		// Acknowledged packets leave the outstanding set and their bytes are
		// credited to the congestion controller (§"Congestion Control": byte
		// count, and ACK-only packets counted for neither).
		h.retireAckedPackets(ackedNums)

		// §"Congestion Control" -> §"Packet Numbers": "When a packet is ACKed or
		// NACKed, the transmitter must determine what I2NP messages and fragments
		// were in that packet, to decide what to retransmit." A NACK is also the
		// spec's loss signal, so it drives the congestion response.
		h.notePacketLosses(nackedNums)
	}
	return blocks
}

// handlePeerNextNonce is the OnNextNonce callback wired in installCipherStates.
// When the peer sends us a NextNonce, we rekey the *receive* cipher to match.
func (h *SSU2Conn) handlePeerNextNonce(newNonce uint64) error {
	h.cipherMutex.Lock()
	defer h.cipherMutex.Unlock()

	if h.recvCipher == nil {
		return oops.Errorf("receive cipher not initialized")
	}

	// Derive new recv cipher key: newKey = HKDF(currentKey, ZEROLEN, "WrapCipherKey", 32).
	// The ssu2.rst "NextNonce" section is "TODO" with contents "TBD", so this
	// derivation follows the i2pd reference implementation, not the spec text.
	newKey, err := deriveRekeyKey(h.recvCipher)
	if err != nil {
		return oops.Wrapf(err, "failed to derive rekey for recv cipher")
	}
	h.recvCipher.UnsafeSetKey(newKey)
	h.recvCipher.SetNonce(newNonce)

	flog("handlePeerNextNonce", logger.Fields{"newNonce": newNonce}).Info("Applied peer NextNonce rekey on receive cipher")
	return nil
}

// getReadDeadlineTimer returns a *time.Timer that fires at the read deadline,
// or nil if no deadline is set. Callers MUST Stop() the returned timer when
// done to release it promptly; a previous implementation used time.After,
// which leaks an unstoppable timer on every Read until it fires.
func (h *SSU2Conn) getReadDeadlineTimer() *time.Timer {
	h.deadlineMutex.RLock()
	defer h.deadlineMutex.RUnlock()
	if h.readDeadline.IsZero() {
		return nil
	}
	return time.NewTimer(time.Until(h.readDeadline))
}

// MessageChan returns a receive-only channel of complete I2NP messages.
// This is an alternative delivery path to Read(); both paths consume from
// the same underlying channel, so they are mutually exclusive. Using both
// concurrently will cause messages to race to whichever receiver is ready,
// resulting in silent message loss.
//
// IMPORTANT: Do not use MessageChan() and Read() concurrently on the same
// connection. This method returns a closed channel (panic-free sentinel) if
// Read() has already been called, enforcing mutual exclusivity.
func (h *SSU2Conn) MessageChan() <-chan []byte {
	// Enforce mutual exclusivity of MessageChan and Read delivery paths.
	// Use a single atomic CompareAndSwap on readDeliveryMode to atomically check that
	// the mode is Unset and set it to Chan in one operation. This prevents TOCTOU races
	// where both Read and MessageChan could observe the mode as unset concurrently.
	if !h.readDeliveryMode.CompareAndSwap(int32(ReadDeliveryModeUnset), int32(ReadDeliveryModeChan)) {
		// Mode is already set to something (either Read or Chan).
		// If it's Chan, allow it (concurrent MessageChan calls are OK).
		// If it's Read, return a closed channel as a panic-free sentinel.
		mode := h.readDeliveryMode.Load()
		if mode != int32(ReadDeliveryModeChan) {
			flog("MessageChan").Error(
				"MessageChan called after Read; returning closed channel - these delivery paths are mutually exclusive",
			)
			return h.closedMessageChan
		}
	}
	return h.dataHandler.MessageChan()
}
