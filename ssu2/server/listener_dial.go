package server

import (
	"context"
	"net"

	"github.com/go-i2p/go-noise/ssu2/wire"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// DialSSU2ViaListener initiates an outbound SSU2 session that shares this
// listener's bound socket. The listener demultiplexes handshake replies
// (SessionCreated / Retry) and all subsequent data packets back to the
// returned connection. The caller does NOT run a read loop; the listener
// remains the sole socket reader (single-reader invariant preserved).
//
// Design rationale:
//   - Outbound sessions use the listener's socket to reach same advertised port
//   - Replies are demuxed by the listener using the handshake's header protector
//   - Connection remains in pending registry during handshake, then migrates to
//     normal router on success
//   - Preserves single-reader invariant: no second goroutine reads the fd
//
// Key derivation and registry update flow:
//  1. A Retry protector (keyed on config.RemoteIntroKey) is installed at
//     registration time — before the handshake starts and before a Retry
//     packet can arrive — so the listener can route Retry packets immediately.
//  2. SessCreateHeaderKey is derived inside sendSessionRequest.  The conn
//     signals it via sessCreateKeyNotifyCh.  DialSSU2ViaListener waits for that
//     signal and calls SetProtector before the responder can send SessionCreated
//     (the responder can only reply after receiving the SessionRequest, which we
//     send after signalling the key).
//  3. Handshake runs in a background goroutine.  DialSSU2ViaListener drains the
//     key channel continuously until the handshake goroutine finishes, so a
//     post-Retry SessCreateHeaderKey (which changes when ResetForRetry rotates
//     the ephemeral key) re-installs the SessionCreated protector. Stopping the
//     drain after the first key would leave the registry with a stale protector
//     and silently drop the responder's post-Retry SessionCreated.
//
// Parameters:
//   - ctx: Context for cancellation and timeout
//   - remoteAddr: Remote UDP address to connect to
//   - config: SSU2 configuration for the connection
//
// Returns an established SSU2Conn, or an error if creation or handshake fails.
func (l *SSU2Listener) DialSSU2ViaListener(ctx context.Context, remoteAddr *net.UDPAddr, config *SSU2Config) (*SSU2Conn, error) {
	flog("DialSSU2ViaListener", logger.Fields{"remote_addr": remoteAddr.String()}).Debug("Initiating outbound SSU2 dial via listener")

	if err := validateParam(remoteAddr, "remote address", "INVALID_REMOTE_ADDR", "ssu2_listener"); err != nil {
		return nil, err
	}
	if err := validateParam(config, "configuration", "INVALID_CONFIG", "ssu2_listener"); err != nil {
		return nil, err
	}

	// Check if listener is still running
	l.closeMutex.Lock()
	if l.closed {
		l.closeMutex.Unlock()
		return nil, oops.
			Code("LISTENER_CLOSED").
			In("ssu2_listener").
			Errorf("listener is closed")
	}
	l.closeMutex.Unlock()

	// Create outbound connection using the listener's underlying socket.
	// readsOwnSocket=false: the listener owns the read loop; the conn must
	// not spawn a second goroutine reading the same fd.
	// Share the socket-wide outbound token store so a token received on any
	// session to this peer is available to the next Session Request
	// (ssu2.md §"Tokens": "A token sent in a New Token block in an established
	// session may be used in a subsequent connection").
	config.SessionTokens = l.sessionTokens

	conn, err := NewSSU2Conn(
		l.underlying,
		remoteAddr,
		config,
		true, // initiator
		config.StaticKey,
		config.RemoteStaticKey,
	)
	if err != nil {
		return nil, oops.Wrapf(err, "failed to create outbound SSU2 connection")
	}
	conn.SetReadsOwnSocket(false)

	sourceConnID := conn.GetSSU2Addr().ConnectionID()

	// Build a Retry protector immediately: Retry uses the responder's intro key
	// for both k_header_1 and k_header_2, which is known before the handshake.
	// This lets the listener deobfuscate a Retry reply before SessCreateHeaderKey
	// is derived.
	var retryProtector *HeaderProtector
	if len(config.RemoteIntroKey) == wire.HeaderKeySize {
		retryProtector, err = wire.NewHeaderProtector(
			config.RemoteIntroKey, config.RemoteIntroKey,
			wire.HeaderTypeRetry,
		)
		if err != nil {
			conn.Close()
			return nil, oops.Wrapf(err, "failed to build Retry header protector")
		}
	}

	// Register with the Retry protector (SessionCreated protector will follow
	// via SetProtector once SessCreateHeaderKey is derived in sendSessionRequest).
	if err := l.pendingOutbound.Register(sourceConnID, conn, retryProtector); err != nil {
		conn.Close()
		return nil, oops.Wrapf(err, "failed to register pending outbound session")
	}

	// Register in AcceptedSessionRegistry so inbound Data packets (which use a
	// per-session KDF-derived recvDataHeader2 that the intro-key protector cannot
	// decode) can be trial-deobfuscated and routed to this connection after the
	// handshake completes.  The data-phase protector is installed synchronously by
	// the hook below, from the handshake goroutine that derives it, so there is no
	// window in which the registry holds no protector for this session.
	// Failures are non-fatal (the handshake still works; only data-phase receive
	// is degraded if capacity is exceeded).
	if regErr := l.acceptedSessions.Register(sourceConnID, conn); regErr != nil {
		flog("DialSSU2ViaListener", logger.Fields{"source_conn_id": sourceConnID}).WithError(regErr).Warn("failed to register outbound session in AcceptedSessionRegistry; inbound Data will not be decodable")
	} else {
		conn.SetDataPhaseProtectorHook(func(p *HeaderProtector) {
			if err := l.acceptedSessions.SetDataPhaseProtector(sourceConnID, p); err != nil {
				flog("dataPhaseProtectorHook", logger.Fields{"source_conn_id": sourceConnID}).WithError(err).Warn("failed to install data-phase protector in AcceptedSessionRegistry")
			}
		})
		conn.SetCloseHook(func() { l.acceptedSessions.Remove(sourceConnID) })
	}

	// Arm the key notification channel so the handshake goroutine can signal
	// when SessCreateHeaderKey is ready. The buffer is wider than one because a
	// Retry rotates the ephemeral key and processRetryAndResend re-signals a new
	// protector; a capacity-1 channel could drop the post-Retry protector if the
	// initial one had not been drained yet. The dial drains continuously and
	// installs each protector in order, so the last one installed (the latest
	// SessCreateHeaderKey) always wins.
	keyCh := make(chan *wire.HeaderProtector, 4)
	conn.SetListenerKeyNotify(keyCh)

	// Run the handshake concurrently.  We must not block here: we need to
	// receive the SessCreate key from keyCh and install it in the registry
	// before Handshake returns (and before the responder's SessionCreated
	// arrives, though in practice the responder cannot send it until it has
	// received our SessionRequest, which is sent only after notifySessCreateKey
	// fires, so the ordering is guaranteed on a non-adversarial link).
	hsErrCh := make(chan error, 1)
	go func() {
		// I2P-004: Handshake parses untrusted SessionCreated bytes on this
		// goroutine with no upstream recover seam; a panic would otherwise kill
		// the router. Recover and report it as a handshake error so the select
		// below (which always drains hsErrCh) cannot deadlock.
		defer func() {
			if r := recover(); r != nil {
				flog("DialSSU2ViaListener", logger.Fields{"panic": r}).
					Error("recovered from panic in outbound handshake goroutine")
				hsErrCh <- oops.Errorf("panic in outbound handshake: %v", r)
			}
		}()
		hsErrCh <- conn.Handshake(ctx)
	}()

	// Wait for the SessCreate protector to become available, then install it.
	select {
	case p := <-keyCh:
		if err := l.pendingOutbound.SetProtector(sourceConnID, p); err != nil {
			// SetProtector failing means the session was cleaned up concurrently
			// (e.g. listener closed).  Abort and drain the handshake goroutine.
			l.pendingOutbound.Remove(sourceConnID)
			conn.Close()
			<-hsErrCh
			return nil, oops.Wrapf(err, "failed to install SessionCreated header protector")
		}
	case <-ctx.Done():
		// Context cancelled before SessCreateHeaderKey was derived.
		l.pendingOutbound.Remove(sourceConnID)
		// The handshake ends with ctx too. Closing erases the keys it works with,
		// so wait for it first.
		<-hsErrCh
		conn.Close()
		return nil, oops.Wrapf(ctx.Err(), "context cancelled before SessCreateHeaderKey was available")
	case hsErr := <-hsErrCh:
		// Handshake finished (failed) before we got the key signal.
		l.pendingOutbound.Remove(sourceConnID)
		conn.Close()
		if hsErr != nil {
			return nil, oops.Wrapf(hsErr, "outbound SSU2 handshake via listener failed (early)")
		}
		// Handshake succeeded without signalling the key — should not happen
		// for a spec-compliant flow, but handle gracefully.
		if err := l.addDialedSession(conn, sourceConnID); err != nil {
			return nil, err
		}
		return conn, nil
	}

	// Key installed.  Now wait for the full handshake to complete, while
	// CONTINUING to drain keyCh and re-installing the SessionCreated protector.
	//
	// This drain is essential, not a nicety. When the responder answers our
	// initial token=0 Session Request with a Retry, processRetryAndResend calls
	// ResetForRetry, which recreates the Noise state with a FRESH ephemeral key.
	// SessCreateHeaderKey is derived from the chaining key after message 1, which
	// depends on that ephemeral, so the post-Retry tokened Session Request
	// carries a DIFFERENT SessCreateHeaderKey than the initial one. The responder
	// derives the same new key and header-protects its SessionCreated with it.
	// processRetryAndResend re-signals the new protector via keyCh; if we stopped
	// reading keyCh here (the previous single-read-then-block-on-hsErrCh shape),
	// the updated protector would sit unread in the buffered channel and the
	// registry would keep the stale pre-Retry SessionCreated protector. The
	// responder's SessionCreated — obfuscated with the post-Retry k_header_2 —
	// would then fail TrialDeobfuscate's message-type check (a wrong k_header_2
	// unmasks byte 12 to garbage) and be silently dropped, stalling the handshake
	// into "failed to receive SessionCreated after Retry: handshake timeout" even
	// though the responder had accepted our token and replied correctly. That is
	// the live i2pd failure: "Echoing Retry token" followed by silence, with
	// handleRetryResponse's re-echo loop never iterating a second time.
	//
	// A residual race — the responder's SessionCreated arriving before this loop
	// installs the refreshed protector — is self-healing: the responder
	// retransmits SessionCreated on its own ladder, by which point the protector
	// is installed.
	for {
		select {
		case p := <-keyCh:
			// Refresh the protector after a Retry rotated the ephemeral key. A
			// SetProtector failure means the registry entry is already gone
			// (handshake completed and migrated, or was cleaned up); hsErrCh
			// resolves the outcome on the next iteration, so just continue.
			if err := l.pendingOutbound.SetProtector(sourceConnID, p); err != nil {
				flog("DialSSU2ViaListener", logger.Fields{"source_conn_id": sourceConnID}).
					WithError(err).Debug("SessionCreated protector refresh skipped; registry entry already gone")
			}
		case err := <-hsErrCh:
			if err != nil {
				l.pendingOutbound.Remove(sourceConnID)
				conn.Close()
				return nil, oops.Wrapf(err, "outbound SSU2 handshake via listener failed")
			}
			// Handshake succeeded. Move from pending to normal router registry.
			l.pendingOutbound.Remove(sourceConnID)
			if err := l.addDialedSession(conn, sourceConnID); err != nil {
				return nil, err
			}
			return conn, nil
		case <-ctx.Done():
			// Context cancelled mid-handshake (after the first key install).
			l.pendingOutbound.Remove(sourceConnID)
			<-hsErrCh
			conn.Close()
			return nil, oops.Wrapf(ctx.Err(), "context cancelled during outbound SSU2 handshake")
		}
	}
}

// addDialedSession registers an established outbound connection in the router
// and removes it again when it closes. Entries count towards MaxSessions.
func (l *SSU2Listener) addDialedSession(conn *SSU2Conn, connID uint64) error {
	if err := l.router.AddSession(conn); err != nil {
		conn.Close()
		return oops.Wrapf(err, "failed to register established session in router")
	}
	conn.SetCloseHook(func() { l.router.RemoveSession(connID) })
	return nil
}

// Single-reader invariant enforcement:
// DialSSU2ViaListener ensures the single-reader invariant is maintained:
// - The listener's receiveLoop is the only goroutine reading from l.underlying
// - Outbound connections created via this method do NOT spawn a read loop
// - SetReadsOwnSocket(false) prevents outbound conns from attempting reads
// - The pending outbound registry is consulted during parseInboundPacket
// - Once handshake completes, outbound sessions use the normal router for
//   data-phase packets (still read by listener, routed to the appropriate conn)
//
// This design preserves the strict single-reader guarantee while enabling
// multiplexed outbound dials over the listener socket.
