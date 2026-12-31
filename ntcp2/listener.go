package ntcp2

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-i2p/common/data"
	noise "github.com/go-i2p/go-noise"
	"github.com/go-i2p/go-noise/internal/rotation"
	"github.com/go-i2p/logger"
	"github.com/samber/oops"
)

// Listener accepts incoming NTCP2 connections. It works like a
// net.Listener: call Accept to wait for the next connection.
//
// Each accepted TCP connection is wrapped in a Noise connection configured
// with the NTCP2 cipher suite and modifiers, and then in a Conn. Accepted
// connections act as the responder side of the handshake.
type Listener struct {
	// underlying is the raw TCP listener
	underlying net.Listener

	// config contains the NTCP2-specific configuration. Stored atomically
	// because Accept() and the handshake workers read it concurrently with
	// identity updates (UpdateIdentity); a plain pointer would be a data race.
	//
	// Deliberately holds the caller's pointer rather than a Clone(): callers
	// populate identity material on this config after the listener exists, and
	// createResponderConnConfig clones per Accept so new handshakes observe
	// updates. Callers that must change identity after construction use
	// UpdateIdentity, which republishes atomically.
	config atomic.Pointer[Config]

	// identity is a snapshot of the key material this listener last published.
	// It is taken so an update can be checked for rotation even when the caller
	// hands back the same aliased *Config it has been mutating in place.
	identity atomic.Pointer[rotation.Inputs]

	// addr is the NTCP2 address for this listener
	addr *Addr

	// logger for listener events (pointer so runtime log-level changes are visible)
	logger *logger.Logger

	// closed indicates if the listener has been closed (atomic for lock-free reads)
	closed atomic.Bool
}

// NewNTCP2Listener wraps an existing TCP listener so that accepted
// connections are NTCP2 connections. Each accepted connection is configured
// as a responder with the NTCP2 cipher suite and modifiers from config.
func NewNTCP2Listener(underlying net.Listener, config *Config) (*Listener, error) {
	if err := validateListenerInput(underlying, config); err != nil {
		return nil, err
	}

	ntcp2Addr, err := createNTCP2Address(underlying, config)
	if err != nil {
		return nil, err
	}

	return initializeListener(underlying, config, ntcp2Addr), nil
}

// validateListenerInput checks if the underlying listener and config parameters are valid
func validateListenerInput(underlying net.Listener, config *Config) error {
	if underlying == nil {
		return oops.
			Code("INVALID_UNDERLYING_LISTENER").
			In("ntcp2").
			Errorf("underlying listener cannot be nil")
	}

	if err := validateConfigPresence(config); err != nil {
		return err
	}

	if err := validateConfigValue(config); err != nil {
		return oops.
			Code("INVALID_CONFIG").
			In("ntcp2").
			With("listener_addr", underlying.Addr().String()).
			Wrapf(err, "invalid ntcp2 listener configuration")
	}

	return nil
}

// createNTCP2Address creates the NTCP2 address for the listener from the underlying address and config
func createNTCP2Address(underlying net.Listener, config *Config) (*Addr, error) {
	ntcp2Addr, err := NewNTCP2Addr(underlying.Addr(), config.BobRouterHash, "responder")
	if err != nil {
		return nil, oops.
			Code("ADDR_CREATION_FAILED").
			In("ntcp2").
			With("listener_addr", underlying.Addr().String()).
			Wrapf(err, "failed to create ntcp2 address")
	}

	return ntcp2Addr, nil
}

// initializeListener creates and configures the final NTCP2Listener with logging
func initializeListener(underlying net.Listener, config *Config, ntcp2Addr *Addr) *Listener {
	nl := &Listener{
		underlying: underlying,
		addr:       ntcp2Addr,
		logger:     log,
	}
	nl.config.Store(config)
	// Store a pointer to a fresh value each time: an atomic.Pointer must never
	// hand two readers the same address they could write through.
	inputs := identityInputs(config)
	nl.identity.Store(&inputs)

	nl.logger.Info("NTCP2 listener created",
		"pattern", config.Pattern,
		"listener_address", underlying.Addr().String(),
		"router_hash", formatRouterHash(config.BobRouterHash))

	return nl
}

// createResponderConnConfig creates a ConnConfig for an accepted (responder)
// connection via the full NTCP2Config.ToConnConfig() path, ensuring the
// CipherSuite, ProtocolName, and Modifiers are all correctly set.
// It also returns the per-connection NTCP2Config so the PostHandshakeHook's
// SipHash keys can be propagated to the NTCP2Conn after handshake.
func (nl *Listener) createResponderConnConfig() (*noise.ConnConfig, *Config, error) {
	// Clone the listener's config to get an independent per-connection config.
	// Clone() avoids copying the atomic.Pointer and is resilient to new fields.
	responderCfg := nl.config.Load().Clone()
	responderCfg.Initiator = false

	// Replay protection is mandatory, not opt-in (ntcp2.rst §"Session Request":
	// "Bob must maintain a local cache of previously-used handshake values and
	// reject duplicates"). Fill in a shared default when the operator supplied
	// no detector, so a replayed message 1 arriving on a *different* connection
	// is still rejected.
	if responderCfg.ReplayDetector == nil {
		responderCfg.ReplayDetector = fallbackReplayDetector(responderCfg.maxClockSkew())
	}

	connConfig, err := responderCfg.ToConnConfig()
	if err != nil {
		return nil, nil, oops.
			Code("CONN_CONFIG_FAILED").
			In("ntcp2").
			With("listener_addr", nl.addr.String()).
			Wrapf(err, "failed to create responder ConnConfig")
	}
	return connConfig, responderCfg, nil
}

// createRemoteNTCP2Addr creates the remote NTCP2 address for the accepted
// connection.
//
// Note: PeerStatic() returns the remote peer's Noise static public key
// (32 bytes). The NTCP2 spec defines the router hash as
// SHA-256(RouterIdentity), where the static key is only part of the full
// RouterIdentity. As a placeholder we use SHA-256(static_key), which is a
// deterministic 32-byte value derived from the peer's long-term identity
// material rather than the raw key bytes. The router transport layer should
// call PropagatePeerStaticKey() after handshake completion and ultimately
// replace this placeholder with the proper SHA-256(RouterIdentity) once the
// full RouterIdentity is available from msg3.
func (nl *Listener) createRemoteNTCP2Addr(noiseConn *noise.NoiseConn) (*Addr, error) {
	var remoteHash data.Hash
	// resolved is true only when remoteHash is the peer's real router identity
	// hash, not a stand-in derived from the static key.
	resolved := false
	remoteRouterHash := noiseConn.PeerStatic()
	if len(remoteRouterHash) >= 32 {
		// Hash the static key with SHA-256 rather than copying the raw bytes
		// directly into the Hash field. data.NewHashFromSlice stores the
		// 32-byte key verbatim which is not SHA-256(RouterIdentity).
		remoteHash = data.HashData(remoteRouterHash[:32])
	} else if cfg := nl.config.Load(); cfg != nil && cfg.RemoteRouterHash != nil {
		// Explicitly configured: this is the real router hash we expected.
		remoteHash = *cfg.RemoteRouterHash
		resolved = true
	}
	// else remoteHash stays zero value

	// The hash derived from the peer's static key is a placeholder, not RH_A:
	// the real router identity hash only becomes available once the transport
	// layer parses the RouterInfo from message 3.
	remoteAddr, err := NewNTCP2AddrResolved(noiseConn.RemoteAddr(), remoteHash, "initiator", resolved)
	if err != nil {
		return nil, oops.
			Code("REMOTE_ADDR_FAILED").
			In("ntcp2").
			With("listener_addr", nl.addr.String()).
			With("remote_addr", noiseConn.RemoteAddr().String()).
			Wrapf(err, "failed to create remote ntcp2 address")
	}
	return remoteAddr, nil
}

// wrapInNTCP2Conn wraps the noise connection in an NTCP2Conn.
// perConnConfig is the per-connection NTCP2Config whose PostHandshakeHook
// will store derived SipHash keys; it is saved on the conn so that
// PropagateSipHash() can copy them after the handshake completes.
func (nl *Listener) wrapInNTCP2Conn(noiseConn *noise.NoiseConn, remoteAddr *Addr, perConnConfig *Config) (*Conn, error) {
	ntcp2Conn, err := NewNTCP2Conn(noiseConn, nl.addr, remoteAddr)
	if err != nil {
		return nil, oops.
			Code("NTCP2_WRAP_FAILED").
			In("ntcp2").
			With("listener_addr", nl.addr.String()).
			With("remote_addr", noiseConn.RemoteAddr().String()).
			Wrapf(err, "failed to create ntcp2 connection")
	}

	// Store the per-connection config so PropagateSipHash can read derived keys.
	ntcp2Conn.SetNTCP2Config(perConnConfig)

	return ntcp2Conn, nil
}

// Accept waits for and returns the next connection. The returned connection
// is a Conn configured as a responder with the full NTCP2 cipher suite and
// modifiers.
//
// The returned connection has NOT yet performed the handshake. Its
// RemoteAddr().(*Addr).RouterHash is a zero value until Handshake(ctx) and
// PropagatePeerStaticKey() complete. Most callers should use
// AcceptWithHandshake, or call Handshake explicitly after Accept.
// Accept waits for and returns the next connection to the listener that is
// running NTCP version 2.
//
// With a [VersionDetector] configured, a connection detected as NTCP version 1
// does not produce an error here: it is dispatched to the detector and Accept
// keeps waiting, so an accept loop does not have to know that the two protocol
// versions share the port. Without one, Accept does not wait for the peer's first
// bytes, and the handshake refuses an NTCP version 1 peer.
func (nl *Listener) Accept() (net.Conn, error) {
	for {
		if err := nl.validateAcceptState(); err != nil {
			return nil, err
		}

		// Accept raw TCP connection from the underlying listener.
		// No mutex needed: isClosed() uses atomic.Bool, and
		// net.TCPListener.Accept() is concurrency-safe.
		underlying, err := nl.underlying.Accept()
		if err != nil {
			return nil, oops.
				Code("ACCEPT_FAILED").
				In("ntcp2").
				With("listener_addr", nl.addr.String()).
				Wrapf(err, "failed to accept connection")
		}

		// A source that has failed repeatedly is refused without being given another
		// handshake window. ntcp2.md §"AEAD Error Handling": "Bob should maintain a
		// blacklist of IPs with repeated failures"; §"1) SessionRequest" DoS
		// Mitigation: "Limit repeated or simultaneous connections from the same source.
		// Maintain blacklists for sources that repeatedly fail."
		//
		// Checked before version detection, because detection itself costs a socket and
		// a bounded read window — the resource the blacklist exists to stop exhausting.
		// Only enforced when a tracker is configured: the spec fixes no threshold or
		// ban duration, so refusing traffic is a policy the operator opts into.
		if tracker := nl.config.Load().FailureTracker; tracker != nil && tracker.IsBlacklisted(underlying.RemoteAddr()) {
			flog("Accept", logger.Fields{
				"remote_addr": underlying.RemoteAddr().String(),
			}).Debug("refusing a source blacklisted for repeated handshake failures")
			underlying.Close()
			continue
		}

		// Identify the protocol version before running any NTCP2 handshake, and
		// replay the bytes consumed for detection so the handshake sees the same
		// stream it would have seen without it. ntcp2.md §"Version Detection":
		// "When published as \"NTCP\", the router must automatically detect the
		// protocol version for incoming connections."
		cfg := nl.config.Load()
		if cfg.VersionDetector == nil {
			// Reading here would make every other peer wait for this one.
			return nl.acceptNTCP2Conn(underlying)
		}
		initial, proto := nl.detectProtocolVersion(cfg, underlying)
		if proto == protocolNTCP1 {
			flog("Accept", logger.Fields{
				"remote_addr":    underlying.RemoteAddr().String(),
				"detected_bytes": len(initial),
			}).Debug("inbound connection detected as NTCP version 1")
			// The detector takes ownership and must close the connection.
			cfg.VersionDetector.DetectNTCP1(underlying, initial)
			continue
		}

		return nl.acceptNTCP2Conn(newPrefetchConn(underlying, initial))
	}
}

// detectProtocolVersion classifies a freshly accepted connection, returning the
// bytes it read. Detection is capped by the handshake timeout so it can never
// widen the window an unverified peer holds open.
//
// A connection that cannot carry a read deadline (a custom [net.Listener] over a
// non-TCP transport) is assumed to be NTCP2 and left untouched: skipping the
// detection keeps such transports working, exactly as the post-message probe
// does, and an NTCP1 peer on one would fail the handshake anyway.
func (nl *Listener) detectProtocolVersion(cfg *Config, raw net.Conn) ([]byte, detectedProtocol) {
	deadline := time.Now().Add(cfg.versionDetectWindow())
	initial, proto, err := detectNTCPVersion(cfg, raw, deadline)
	if err != nil {
		flog("Accept", logger.Fields{"error": err}).
			Debug("protocol version detection unavailable, assuming NTCP2")
		return nil, protocolNTCP2
	}
	return initial, proto
}

// acceptNTCP2Conn wraps a connection already known to be NTCP2 in the Noise and
// NTCP2 layers and returns it ready for the handshake.
func (nl *Listener) acceptNTCP2Conn(underlying net.Conn) (*Conn, error) {
	// Create ConnConfig with full NTCP2 settings (CipherSuite, ProtocolName, Modifiers).
	connConfig, perConnConfig, err := nl.createResponderConnConfig()
	if err != nil {
		underlying.Close()
		return nil, err
	}

	// Wrap in NoiseConn using the properly configured ConnConfig.
	noiseConn, err := noise.NewNoiseConn(underlying, connConfig)
	if err != nil {
		underlying.Close()
		return nil, oops.
			Code("NOISE_CONN_FAILED").
			In("ntcp2").
			With("listener_addr", nl.addr.String()).
			With("remote_addr", underlying.RemoteAddr().String()).
			Wrapf(err, "failed to create noise connection")
	}

	// Compute the single authoritative handshake deadline from the moment
	// Accept() returns. Store it on the conn so Handshake() can use
	// min(derived, acceptDeadline) rather than resetting to time.Now()+timeout
	// (which would grant the peer an extra window if the caller delays).
	//
	// IMPORTANT — caller configuration note:
	// The effective handshake timeout is driven by connConfig.HandshakeTimeout,
	// which comes from the NTCP2Config passed to NewNTCP2Listener. To obtain a
	// longer timeout (e.g. 60 s) the caller MUST use
	//
	//   cfg = cfg.WithHandshakeTimeout(60 * time.Second)
	//
	// before constructing the listener. Passing a longer-deadline context to
	// Handshake() alone is NOT sufficient: this Accept() path sets the TCP
	// deadline immediately from the config value, and Handshake() uses
	// min(ctx_deadline, acceptDeadline) so the config value is the hard cap.
	handshakeTimeout := connConfig.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = DefaultHandshakeTimeoutSeconds * time.Second
	}
	acceptDeadline := time.Now().Add(handshakeTimeout)
	// Set the deadline immediately so the TCP stack enforces it even before
	// Handshake() is called.
	if tcpConn := asTCPConn(underlying); tcpConn != nil {
		if err := tcpConn.SetDeadline(acceptDeadline); err != nil {
			flog("Accept", logger.Fields{"error": err}).Warn("failed to set initial handshake deadline on accepted TCP conn")
		}
	}

	remoteAddr, err := nl.createRemoteNTCP2Addr(noiseConn)
	if err != nil {
		noiseConn.Close()
		return nil, err
	}

	ntcp2Conn, err := nl.wrapInNTCP2Conn(noiseConn, remoteAddr, perConnConfig)
	if err != nil {
		noiseConn.Close()
		return nil, err
	}
	// Record the accept-time deadline so Handshake() cannot extend it.
	ntcp2Conn.handshakeDeadline = acceptDeadline

	nl.logAcceptedConnection(ntcp2Conn)
	return ntcp2Conn, nil
}

// validateAcceptState checks if the listener is in a valid state for accepting connections.
func (nl *Listener) validateAcceptState() error {
	if nl.isClosed() {
		return oops.
			Code("LISTENER_CLOSED").
			In("ntcp2").
			With("listener_addr", nl.addr.String()).
			Errorf("ntcp2 listener is closed")
	}
	return nil
}

// logAcceptedConnection logs details about the newly accepted connection.
func (nl *Listener) logAcceptedConnection(ntcp2Conn *Conn) {
	nl.logger.Debug("accepted new NTCP2 connection",
		"listener_addr", nl.addr.String(),
		"remote_addr", ntcp2Conn.RemoteAddr().String())
}

// Close closes the listener and prevents new connections from being
// accepted. Any blocked Accept calls are unblocked and return errors.
func (nl *Listener) Close() error {
	if !nl.closed.CompareAndSwap(false, true) {
		return nil // Already closed
	}

	err := nl.underlying.Close()
	if err != nil {
		nl.logger.Error("error closing underlying listener",
			"listener_addr", nl.addr.String(),
			"error", err.Error())

		return oops.
			Code("CLOSE_FAILED").
			In("ntcp2").
			With("listener_addr", nl.addr.String()).
			Wrapf(err, "failed to close underlying listener")
	}

	nl.logger.Info("NTCP2 listener closed",
		"listener_addr", nl.addr.String())

	return nil
}

// Addr returns the listener's NTCP2 address, which wraps the underlying
// TCP listener's address.
func (nl *Listener) Addr() net.Addr {
	return nl.addr
}

// Underlying returns the raw TCP listener this NTCP2 listener wraps. Exposed so
// callers can assert that an identity update did not replace the socket.
func (nl *Listener) Underlying() net.Listener {
	return nl.underlying
}

// Config returns the configuration used for new inbound handshakes.
func (nl *Listener) Config() *Config {
	return nl.config.Load()
}

// UpdateIdentity replaces the configuration used for new inbound handshakes
// without touching the socket or any established session.
//
// An NTCP2 responder's identity is consumed per connection, not per socket:
// createResponderConnConfig clones the current config on every Accept, and
// attachLocalRouterInfo reads the transport's RouterInfo when building message
// 3. Updating the config in place is therefore enough for subsequent handshakes
// to use a new RouterInfo, and it preserves the live listener that recreating
// it would destroy. Rebinding the socket instead can never succeed: the old
// listener must stay open for the swap to be atomic, and a second bind to the
// same port fails with EADDRINUSE.
//
// The listener stores the caller's pointer, mirroring NewNTCP2Listener, so a
// caller that keeps mutating cfg continues to be observed. Use this method
// rather than mutating after the listener has started if you need the update
// published atomically together with the address hash.
func (nl *Listener) UpdateIdentity(cfg *Config) error {
	if cfg == nil {
		return oops.
			Code("INVALID_CONFIG").
			In("ntcp2_listener").
			Errorf("identity config cannot be nil")
	}
	if err := cfg.Validate(); err != nil {
		return oops.
			Code("INVALID_CONFIG").
			In("ntcp2_listener").
			Wrapf(err, "refusing to apply invalid identity config")
	}

	if err := nl.checkRotation(cfg); err != nil {
		return err
	}

	// The listener address carries the responder router hash and is guarded by
	// Addr's own RWMutex, so readers never observe a torn value.
	nl.addr.SetRouterHash(cfg.BobRouterHash)

	nl.config.Store(cfg)
	newInputs := identityInputs(cfg)
	nl.identity.Store(&newInputs)
	return nil
}

// identityInputs extracts the rotation-relevant material from a config.
func identityInputs(cfg *Config) rotation.Inputs {
	return rotation.Inputs{
		StaticKey:    cfg.StaticKey,
		IV:           cfg.ObfuscationIV,
		IdentityHash: cfg.BobRouterHash,
	}
}

// checkRotation rejects an identity update that rotates the static key or IV
// underneath an unchanged router identity.
//
// ntcp2.md §"Public Key and IV Rotation" is a must-not: "Due to caching of
// RouterInfos, routers must not rotate the static public key or IV while the
// router is up, whether in a published address or not." A live listener is exactly
// "while the router is up". Rotating either while the hash stays the same leaves
// the published address looking unchanged while every peer that cached the old
// RouterInfo fails to connect, and the spec names that consequence directly:
// "changing the static public key or IV will prohibit incoming NTCP2 connections
// from routers that have cached an older RouterInfo".
//
// Rotation is legitimate only at startup, after a downtime meeting the spec's
// thresholds ("for example one month" with a published NTCP2 address, "one day"
// SSU-only, "as short as two hours" unpublished) — and only the router, which
// stores the last-shutdown time, can evaluate them. So the listener permits what
// the spec itself prescribes for the one in-place case: §"Public Key and IV
// Rotation" — "If the router \"rekeys\" to a different Router Hash, it should
// generate a new noise key and IV as well." A change of [Config.BobRouterHash] is
// therefore accepted together with new key material; [AllowKeyRotation] opts out
// entirely for a caller that has checked the downtime itself.
//
// The first update that fills an empty field is not a rotation either: a listener
// is routinely constructed before its keys are loaded from the keystore, and
// go-i2p's transport publishes them once the listener is running.
func (nl *Listener) checkRotation(next *Config) error {
	current := nl.identity.Load()
	if current == nil {
		return nil // nothing published yet, so nothing can have been rotated
	}
	change := rotation.Compare(*current, identityInputs(next))
	forbidden := change.Forbidden()
	if len(forbidden) == 0 || next.AllowKeyRotation {
		return nil
	}

	return oops.
		Code("KEY_ROTATION_WHILE_UP").
		In("ntcp2_listener").
		With("rotated", forbidden).
		Errorf("refusing to rotate the %s while the listener is up without a change of router hash: "+
			"ntcp2.md §\"Public Key and IV Rotation\" requires peers that cached the old RouterInfo "+
			"to keep connecting. Rotate at startup after the required downtime (set AllowKeyRotation "+
			"once you have checked it), or rekey to a new router hash.",
			strings.Join(forbidden, " and "))
}

// isClosed returns true if the listener has been closed.
// Thread-safe: uses atomic.Bool.Load().
func (nl *Listener) isClosed() bool {
	return nl.closed.Load()
}

// formatRouterHash formats a router hash for logging (first 8 bytes as hex).
func formatRouterHash(hash data.Hash) string {
	return fmt.Sprintf("%x...", hash[:8])
}

// AcceptWithHandshake waits for the next connection and performs the NTCP2
// handshake on it automatically. It is the responder-side equivalent of
// DialNTCP2WithHandshakeContext.
//
// If the handshake fails, or the peer's static key cannot be recorded on the
// remote address, the connection is closed and an error is returned.
func (nl *Listener) AcceptWithHandshake(ctx context.Context) (ConnIface, error) {
	conn, err := nl.Accept()
	if err != nil {
		return nil, err
	}
	ntcp2Conn := conn.(*Conn)
	// Use the NTCP2-specific handshake which writes raw Noise messages without
	// 2-byte length prefixes. The standard NoiseConn.Handshake() adds length
	// framing that the NTCP2 spec explicitly forbids on messages 1, 2, and 3.
	if err := ntcp2Conn.Handshake(ctx); err != nil {
		ntcp2Conn.Close()
		return nil, oops.
			Code("HANDSHAKE_FAILED").
			In("ntcp2").
			With("listener_addr", nl.addr.String()).
			Wrapf(err, "NTCP2 handshake failed during accept")
	}
	// Propagate the peer's static key to the remote address so the router
	// hash is available for session deduplication on inbound connections.
	// Without the peer's static key the router transport layer cannot perform
	// session deduplication, which is a correctness (and potentially security)
	// requirement. Fail the accept so the caller is not handed a
	// half-initialised connection.
	if err := ntcp2Conn.PropagatePeerStaticKey(); err != nil {
		ntcp2Conn.Close()
		return nil, oops.
			Code("PEER_STATIC_KEY_FAILED").
			In("ntcp2").
			Wrapf(err, "failed to propagate peer static key after accept handshake")
	}
	return ntcp2Conn, nil
}
