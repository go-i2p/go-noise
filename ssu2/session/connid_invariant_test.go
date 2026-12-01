package session

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNewSSU2Conn_WritesBackResolvedConnectionID is the regression oracle for the
// SSU2 initiator Retry bug on the shared-socket listener dial path
// (DialSSU2ViaListener), the path go-i2p's router uses.
//
// go-i2p's SSU2 dial path leaves config.ConnectionID unset (0). NewSSU2Conn then
// resolves a RANDOM connection ID for the connection's SSU2Addr, which on the
// listener path is the key the pending-outbound registry is keyed on. But the
// SessionRequest advertises config.ConnectionID (still 0) as its source conn ID,
// so the responder echoes dest=0 in its Retry. PendingOutboundRegistry.
// TrialDeobfuscate requires the deobfuscated dest conn ID to equal the registry
// key (the random ID), so it never matches and the Retry is silently dropped:
// handleRetryResponse never runs and the handshake times out with
// "failed to receive SessionCreated".
//
// The fix makes NewSSU2Conn write the resolved ID back into config.ConnectionID,
// so the wire source conn ID and the registry key are always the same value.
// This test asserts that invariant directly: after NewSSU2Conn with an unset
// ConnectionID, config.ConnectionID must be non-zero and equal to the connection's
// own SSU2Addr connection ID (the registry key).
func TestNewSSU2Conn_WritesBackResolvedConnectionID(t *testing.T) {
	initConn, _, initPriv, _, _, respPub := setupConnPair(t)
	defer initConn.Close()

	remoteAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}
	config := createTestConfig(t)
	// The go-i2p scenario: caller does NOT set ConnectionID.
	config.ConnectionID = 0

	conn, err := NewSSU2Conn(initConn, remoteAddr, config, true, initPriv, respPub)
	require.NoError(t, err)
	require.NotNil(t, conn)
	defer conn.Close()

	// The connection's stored SSU2Addr connection ID is the value the listener's
	// pending-outbound registry keys on (DialSSU2ViaListener registers under
	// conn.GetSSU2Addr().ConnectionID()).
	registryKey := conn.GetSSU2Addr().ConnectionID()
	require.NotZero(t, registryKey, "resolved connection ID must be non-zero")

	// The wire source conn ID (what sendSessionRequest advertises and what the
	// responder echoes back in a Retry) must equal the registry key. Before the
	// fix this stayed 0 while registryKey was random, so a Retry's dest conn ID
	// (0) never matched the registry key and TrialDeobfuscate dropped it.
	require.Equal(t, registryKey, config.ConnectionID,
		"config.ConnectionID (wire source conn ID) must equal the resolved registry key so a Retry can be demuxed")
}
