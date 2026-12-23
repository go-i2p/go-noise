package session

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/go-i2p/go-noise/internal/securemem"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

func (h *SSU2Conn) Close() error {
	return h.CloseWithReason(TerminationNormalClose, nil)
}

// CloseImmediate closes the connection without waiting the DestroyTimeout
// Termination period. It is intended for sessions that are being abandoned
// before they were ever established (e.g. when the accept queue is full or a
// duplicate connection ID is detected), where waiting to drain a Termination
// handshake is pointless and would block the caller.
func (h *SSU2Conn) CloseImmediate() error {
	h.destroySkip.Store(true)
	return h.CloseWithReason(TerminationNormalClose, nil)
}

// CloseWithReason sends a Termination block with the given reason code
// and optional additional data, then closes the connection.
// Per spec §Termination, the data is: validDataPacketsReceived (8 bytes)
// + reason (1 byte) + additional data (optional).
func (h *SSU2Conn) CloseWithReason(reason TerminationReason, additionalData []byte) error {
	h.closeOnce.Do(func() {
		flog("CloseWithReason", logger.Fields{"reason": reason}).Debug("Closing SSU2 connection")
		h.closeReason.Store(uint32(reason))
		h.closeReasonSet.Store(true)
		// The state transition happens AFTER the Termination packet is sent and its
		// bytes captured, below. ssu2.md §"Session Termination" -> §"Data phase"
		// orders it that way anyway ("After sending or receiving a Termination block,
		// the session should enter the closing phase"), and the closing-phase answer
		// depends on it: resendClosingTermination only runs once the state reads
		// StateClosing, and it can only re-send bytes that were already captured.
		// Transitioning first opened a window in which a session was in the closing
		// phase with nothing to re-send.

		// Send Termination block (best effort)
		// Spec §Termination: validDataPacketsReceived(8 bytes, big-endian) + reason(1 byte) + additionalData
		termData := make([]byte, 9+len(additionalData))
		binary.BigEndian.PutUint64(termData[0:8], h.validDataPacketsReceived.Load())
		termData[8] = byte(reason)
		if len(additionalData) > 0 {
			copy(termData[9:], additionalData)
		}
		termBlock := &SSU2Block{
			Type: BlockTypeTermination,
			Data: termData,
		}

		// ssu2.md §"Session Termination" -> §"Data phase": the termination
		// message "should also include an ACK block" (and §"#### Termination"
		// notes "It is recommended that an ACK block be included with the
		// Termination block"). Include one when there is anything to acknowledge,
		// so the peer loses nothing by our session going away.
		//
		// Ordering follows §"Block Ordering Rules": "Termination, if present,
		// must be the last block except for Padding", so the ACK precedes it.
		blocks := make([]*SSU2Block, 0, 2)
		if ackBlock, ackErr := h.ackHandler.GenerateACK(); ackErr == nil && ackBlock != nil {
			blocks = append(blocks, ackBlock)
		}
		blocks = append(blocks, termBlock)

		// Create Data packet with termination block
		packet := h.newDataPacket()
		payload, err := SerializeBlocks(blocks)
		socketDead := false // Track if socket is dead
		if err == nil {
			packet.Payload = payload
			// Capture send error into debug log instead of discarding.
			// If socket is dead, short-circuit the destroy wait.
			if datagram, err := h.sendPacketDirectAndCapture(packet); err == nil {
				// ssu2.md §"Session Termination" -> §"Data phase": a closing
				// session "sends a packet containing a Termination block in
				// response to any incoming packet that it attributes to the
				// session", and may "send the exact same packet with the same
				// packet number as-is". Retain those bytes for ProcessInboundPacket.
				h.closingMutex.Lock()
				h.closingDatagram = datagram
				h.closingMutex.Unlock()
			} else {
				flog("CloseWithReason", logger.Fields{"error": err.Error()}).Warn("failed to send Termination block (best effort)")
				// Check if error indicates socket is already dead (e.g., broken pipe, connection refused)
				// This lets us skip the destroy wait since there's no peer to respond anyway.
				socketDead = isSocketDeadError(err)
			}
		}

		// Enter the closing phase only now that the retransmission bytes above are
		// captured, so the state change implies a closing-phase answer is possible.
		// This holds whether or not the send succeeded: a session whose Termination
		// could not be written still spends the destroy window in the closing phase,
		// exactly as before.
		h.stateMutex.Lock()
		h.state = StateClosing
		h.stateMutex.Unlock()

		// Per spec §Termination: wait briefly for the peer's Termination
		// response before tearing down the session. This avoids lingering
		// half-open state on the remote side. Use a timer instead of
		// time.Sleep so future callers could cancel via a context or
		// additional signal channel.
		// Also listen on forceDestroy channel so listener.Close()
		// can cancel all pending destroys in parallel rather than serially.
		// Skip the destroy wait if the socket is already dead.
		if h.config.DestroyTimeout > 0 && !h.destroySkip.Load() && !socketDead {
			timeout := h.config.DestroyTimeout
			const maxDestroyTimeout = 30 * time.Second
			if timeout > maxDestroyTimeout {
				timeout = maxDestroyTimeout
			}
			timer := time.NewTimer(timeout)
			select {
			case <-timer.C:
				// Timeout expired, proceed with teardown
			case <-h.forceDestroy:
				// Listener is shutting down, cancel wait
				timer.Stop()
			}
			// BUG-RC-1: removed dead `case <-h.closeChan` arm — closeChan is
			// closed after this select, so it could never fire here.
		}

		// Stop keepalive timer
		if h.keepaliveTimer != nil {
			h.keepaliveTimer.Stop()
		}

		// Stop fragment reaper
		if h.dataHandler != nil {
			h.dataHandler.Close()
		}

		// Stop replay cache cleanup goroutine
		if h.handshakeHandler != nil {
			h.handshakeHandler.Close()
		}

		if h.pathValidator != nil {
			h.pathValidator.Stop()
		}

		// Zero pending message buffer to avoid lingering data in memory.
		if len(h.pendingMessage) > 0 {
			securemem.SecureZero(h.pendingMessage)
			h.pendingMessage = nil
		}

		// Close channels to signal goroutines to exit
		close(h.closeChan)

		// Close the underlying socket immediately to unblock ReadFrom
		// in recvLoop, rather than waiting up to 100ms for the polling deadline.
		// This must happen BEFORE waiting for recvLoop to exit so that ReadFrom
		// returns with an error promptly. We only close if this connection owns
		// the socket (created via DialSSU2). Shared sockets are closed by the
		// listener/router, not the connection.
		if h.ownsUnderlying && h.underlying != nil {
			h.closeErr = h.underlying.Close()
		}

		// Wait for background goroutines to complete
		h.wg.Wait()

		// If socket was not owned by this connection, it may still be open.
		// Do not close it again to avoid double-close or fd-reuse bugs.
		// The listener or router is responsible for closing shared sockets.

		// Update final state
		h.stateMutex.Lock()
		h.state = StateClosed
		h.stateMutex.Unlock()

		// Deregister from any external routing maps (listener/router). Run
		// after teardown so no inbound packet can be routed to a half-torn-down
		// session.
		h.closeHookMu.Lock()
		hook := h.closeHook
		h.closeHookMu.Unlock()
		if hook != nil {
			hook()
		}
	})

	h.closeMutex.Lock()
	defer h.closeMutex.Unlock()
	return h.closeErr
}

// LocalAddr implements net.Conn.LocalAddr.
func (h *SSU2Conn) LocalAddr() net.Addr {
	if localUDPAddr, ok := h.underlying.LocalAddr().(*net.UDPAddr); ok {
		role := "initiator"
		if !h.initiator {
			role = "responder"
		}
		addr, err := NewSSU2Addr(localUDPAddr, h.config.RouterHash, h.responderEchoConnID(), role)
		if err == nil {
			return addr
		}
	}
	return h.underlying.LocalAddr()
}

// RemoteAddr implements net.Conn.RemoteAddr.
func (h *SSU2Conn) RemoteAddr() net.Addr {
	return h.ssu2Addr
}

// SendToAddress sends one or more blocks in a single Data packet to a specific
// UDP address (implements PathValidationConn).
//
// ssu2.rst §"Initiating Path Validation" requires the Path Challenge sent to a
// new IP/port to be "a data packet ... [that] uses the same connection ID and
// encryption keys as the current session", and §"Data Message (Type 6)" states
// that from Session Confirmed onward "all messages are inside an authenticated
// and encrypted ChaChaPoly payload". Sending the blocks in a cleartext 16-byte
// Data header would be rejected by every conformant peer (and could not be
// decrypted by the intended recipient, which holds only session keys), so this
// runs the packet through the normal seal-and-send pipeline, addressed to the
// peer's new path instead of the session's current one.
//
// wantACK tells this method to append an ACK block for anything received but
// not yet acknowledged. ssu2.rst §"Initiating Path Validation" says the packet
// carries "a Path Challenge block, an Address block (containing the new
// IP/port), and, typically, an ACK block", and §"Message Contents" lists an ACK
// among the blocks these messages should carry. The ACK content is derived from
// this connection's receive state, which ssu2path cannot see, so assembling it
// belongs here. When there is nothing to acknowledge, or wantACK is false (PMTU
// probes, whose datagram size must be exact), no ACK is added; omitting it
// remains conformant.
//
// SerializeBlocks enforces §"Block Ordering Rules", so the ACK cannot end up
// after Padding.
//
// The packet consumes a real send-sequence number and is tracked for
// retransmission exactly like any other Data packet: Path Challenge/Response
// blocks are ack-eliciting per the spec.
func (h *SSU2Conn) SendToAddress(blocks []*SSU2Block, addr *net.UDPAddr, wantACK bool) error {
	if len(blocks) == 0 {
		return oops.Errorf("SendToAddress: no blocks to send")
	}
	for _, b := range blocks {
		if b == nil {
			return oops.Errorf("SendToAddress: block is nil")
		}
	}
	if addr == nil {
		return oops.Errorf("SendToAddress: address is nil")
	}
	if err := h.validateReadyForIO(); err != nil {
		return oops.Wrapf(err, "SendToAddress")
	}

	outgoing := make([]*SSU2Block, 0, len(blocks)+1)
	outgoing = append(outgoing, blocks...)
	if wantACK {
		if ackBlock, ackErr := h.ackHandler.GenerateACK(); ackErr == nil && ackBlock != nil {
			outgoing = append(outgoing, ackBlock)
		}
	}

	packet := h.newDataPacket()
	payload, err := SerializeBlocks(outgoing)
	if err != nil {
		return oops.Wrapf(err, "failed to serialize blocks for path validation")
	}
	packet.Payload = payload

	datagram, plaintextPayload, err := h.sealPacket(packet, addr)
	if err != nil {
		return err
	}

	h.validDataPacketsSent.Add(1)
	h.updateActivity()
	h.trackPendingPacket(packet, plaintextPayload, len(datagram))
	return nil
}

// GetRemoteAddr returns the current remote UDP address (implements PathValidationConn).
func (h *SSU2Conn) GetRemoteAddr() *net.UDPAddr {
	h.remoteAddrLock.RLock()
	defer h.remoteAddrLock.RUnlock()
	return h.remoteAddr
}

// SetRemoteAddr updates the remote address after successful path validation (implements PathValidationConn).
func (h *SSU2Conn) SetRemoteAddr(addr *net.UDPAddr) error {
	if addr == nil {
		return oops.Errorf("address is nil")
	}
	h.remoteAddrLock.Lock()
	defer h.remoteAddrLock.Unlock()
	h.remoteAddr = addr
	return nil
}

// SetDeadline implements net.Conn.SetDeadline.
// SetDeadline implements net.Conn.SetDeadline.
func (h *SSU2Conn) SetDeadline(t time.Time) error {
	h.deadlineMutex.Lock()
	defer h.deadlineMutex.Unlock()
	h.readDeadline = t
	h.writeDeadline = t
	return nil
}

// SetReadDeadline implements net.Conn.SetReadDeadline.
// SetReadDeadline implements net.Conn.SetReadDeadline.
func (h *SSU2Conn) SetReadDeadline(t time.Time) error {
	h.deadlineMutex.Lock()
	defer h.deadlineMutex.Unlock()
	h.readDeadline = t
	return nil
}

// SetWriteDeadline implements net.Conn.SetWriteDeadline.
// SetWriteDeadline implements net.Conn.SetWriteDeadline.
func (h *SSU2Conn) SetWriteDeadline(t time.Time) error {
	h.deadlineMutex.Lock()
	defer h.deadlineMutex.Unlock()
	h.writeDeadline = t
	return nil
}

// GetState returns the current connection state.
// GetState returns the current connection state.
func (h *SSU2Conn) GetState() ConnState {
	h.stateMutex.RLock()
	defer h.stateMutex.RUnlock()
	return h.state
}

// RecvStats returns error counters from the receive loop for observability.
// Keys: "read_errors", "parse_errors", "decrypt_errors".
// RecvStats returns error counters from the receive loop for observability.
// Keys: "read_errors", "parse_errors", "decrypt_errors".
func (h *SSU2Conn) RecvStats() map[string]uint64 {
	return map[string]uint64{
		"read_errors":        h.readErrors.Load(),
		"parse_errors":       h.parseErrors.Load(),
		"decrypt_errors":     h.decryptErrors.Load(),
		"handshake_retained": h.handshakeRetained.Load(),
	}
}

// SendStats returns error counters from the send loop for observability.
// Keys: "write_errors".
// Exposes the sendLoop write failure counter.
func (h *SSU2Conn) SendStats() map[string]uint64 {
	return map[string]uint64{
		"write_errors": h.writeErrors.Load(),
	}
}

// SetDataHandlerCallbacks wires application-level callbacks for SSU2 block types
// received during the data phase. Call before Handshake() completes to ensure
// callbacks are active from the first data packet. Safe to call concurrently
// with an active connection; updates take effect on the next inbound packet.
// SetDataHandlerCallbacks wires application-level callbacks for SSU2 block types
// received during the data phase. Call before Handshake() completes to ensure
// callbacks are active from the first data packet. Safe to call concurrently
// with an active connection; updates take effect on the next inbound packet.
func (h *SSU2Conn) SetDataHandlerCallbacks(cbs DataHandlerCallbacks) {
	h.dataHandler.SetCallbacks(cbs)
}

// SetOwnsUnderlying marks whether this connection owns the underlying
// PacketConn. When true, CloseWithReason will close the PacketConn.
// When false (shared socket scenarios), the PacketConn is left open.
func (h *SSU2Conn) SetOwnsUnderlying(v bool) {
	h.ownsUnderlying = v
}

// SetReadsOwnSocket marks whether this connection is responsible for reading
// from the underlying PacketConn. When true (default for DialSSU2), the connection
// starts recvLoop during Handshake() to read packets. When false (listener-accepted
// connections), recvLoop is not started and packets are fed via RoutePacket from
// the listener's receiveLoop into recvQueue.
// This flag gates recvLoop startup so that only one goroutine ever reads from
// a given socket, preventing multiple readers on the same socket.
func (h *SSU2Conn) SetReadsOwnSocket(v bool) {
	h.readsOwnSocket = v
}

// SetCloseHook registers a callback invoked once during CloseWithReason,
// after the connection's goroutines are torn down. The listener uses this
// to deregister the session from its routing maps when the connection
// closes, preventing unbounded session accumulation. The hook
// must not call CloseWithReason on this connection.
//
// This method chains hooks rather than replacing them, so multiple
// callers (e.g. the listener and an external router layer) can each register
// their own hook without overwriting each other.
func (h *SSU2Conn) SetCloseHook(hook func()) {
	h.closeHookMu.Lock()
	prev := h.closeHook
	if prev == nil {
		h.closeHook = hook
	} else {
		h.closeHook = func() {
			prev()
			hook()
		}
	}
	h.closeHookMu.Unlock()
}

// GetSSU2Addr returns the SSU2 address associated with this connection.
// It exposes the otherwise-unexported ssu2Addr field for use by outer
// packages such as ssu2/server tests.
func (h *SSU2Conn) GetSSU2Addr() *SSU2Addr {
	return h.ssu2Addr
}

// IsInitiator reports whether this connection was created as the initiating side
// of the SSU2 handshake.
// CloseReason returns the Termination reason this session was closed with, or nil
// if it is still open. A router uses it to tell a session it superseded with a new
// one (reason 22, ssu2.md §"Multiple Sessions") from one that timed out or was
// closed normally.
func (h *SSU2Conn) CloseReason() *TerminationReason {
	if !h.closeReasonSet.Load() {
		return nil
	}
	reason := TerminationReason(h.closeReason.Load())
	return &reason
}

func (h *SSU2Conn) IsInitiator() bool {
	return h.initiator
}

// GetPeerEphemeralKey returns the initiator ephemeral key from the validated
// inbound SessionRequest. Returns nil for initiator-side connections or before
// the responder validates SessionRequest.
func (h *SSU2Conn) GetPeerEphemeralKey() []byte {
	h.handshakeMaterialMutex.RLock()
	defer h.handshakeMaterialMutex.RUnlock()
	if len(h.peerEphemeralKey) == 0 {
		return nil
	}
	out := make([]byte, len(h.peerEphemeralKey))
	copy(out, h.peerEphemeralKey)
	return out
}

// GetReplayToken returns a deterministic replay token derived from the
// validated inbound SessionRequest. Returns nil for initiator-side
// connections or before the responder validates SessionRequest.
func (h *SSU2Conn) GetReplayToken() []byte {
	h.handshakeMaterialMutex.RLock()
	defer h.handshakeMaterialMutex.RUnlock()
	if len(h.replayToken) == 0 {
		return nil
	}
	out := make([]byte, len(h.replayToken))
	copy(out, h.replayToken)
	return out
}

func (h *SSU2Conn) setInboundReplayMaterial(ephemeralKey, replayToken []byte) {
	h.handshakeMaterialMutex.Lock()
	h.peerEphemeralKey = append([]byte(nil), ephemeralKey...)
	h.replayToken = append([]byte(nil), replayToken...)
	h.handshakeMaterialMutex.Unlock()
}

// isSocketDeadError checks whether an error indicates the underlying socket
// is dead or unreachable (e.g., broken pipe, connection refused, no such host).
// It is used to short-circuit the destroy wait when sending Termination
// fails because the socket is already dead.
// Covered cases include common platform variants such as EPIPE, ECONNREFUSED,
// ECONNRESET, and closed-network-connection errors.
func isSocketDeadError(err error) bool {
	if err == nil {
		return false
	}

	// Check for common socket-dead error conditions
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		// Broken pipe, connection refused, no such host, etc.
		switch opErr.Op {
		case "write", "WriteTo", "sendto":
			// These operations indicate socket-level failures
			return true
		}
		// Also check the underlying error
		if opErr.Err != nil {
			errStr := strings.ToLower(opErr.Err.Error())
			switch {
			case strings.Contains(errStr, "connection refused"),
				strings.Contains(errStr, "broken pipe"),
				strings.Contains(errStr, "connection reset by peer"),
				strings.Contains(errStr, "no such host"),
				strings.Contains(errStr, "connection timed out"):
				return true
			}
		}
	}

	// Check for simple string patterns in error message (fallback)
	errStr := strings.ToLower(err.Error())
	deadPatterns := []string{
		"broken pipe",
		"connection refused",
		"connection reset",
		"no such host",
		"connection timed out",
		"use of closed network connection",
	}
	for _, pattern := range deadPatterns {
		if strings.Contains(errStr, pattern) {
			return true
		}
	}

	return false
}

// NewMockSSU2Conn creates a minimal SSU2Conn with the given connectionID in
// StateEstablished. The connection has no underlying PacketConn and must not
// be used for actual I/O. Intended for unit tests that need to inject mock
// sessions (e.g. testing SessionCount or graceful shutdown).
