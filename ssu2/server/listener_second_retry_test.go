package server

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/go-i2p/go-noise/ssu2/wire"
	"github.com/go-i2p/noise"
	"github.com/stretchr/testify/require"
)

// TestTrialDeobfuscate_SecondRetryAfterSetProtector is the regression oracle for
// the second-Retry delivery gap reported against i2pd (ssu2-rca.md, finding B).
//
// The live failure: go-i2p echoes the first Retry token in a tokened
// SessionRequest; i2pd has rotated its per-endpoint token (because go-i2p
// retransmitted the initial token=0 SessionRequest from a fixed source port),
// so i2pd answers "token mismatch. Retry" a SECOND time. handleRetryResponse's
// maxRetryRounds loop can only re-echo the rotated token if that second Retry
// reaches the connection. The RCA observed maxRetryRounds=0 — the second Retry
// never reached the conn.
//
// By the time the second Retry arrives, DialSSU2ViaListener has already read
// keyCh once and called SetProtector, swapping in the SessionCreated protector.
// The second Retry is still obfuscated with the responder intro key (the
// retryProtector's key), NOT the SessCreate key. This test drives exactly that
// state: a pending session registered with a retryProtector, then SetProtector
// installing the SessCreate protector, then a FAITHFUL captured i2pd Retry
// (real AEAD-sealed payload, non-trivial header-protection IVs) fed to
// TrialDeobfuscate. It must still route to the awaiting session via the
// retryProtector.
//
// The existing TestTrialDeobfuscate_PostRetrySetProtectorUpdate proves this only
// with buildMinimalPacketData (an all-zero buffer whose header-protection IVs
// are zero, so an encrypt/decrypt round-trip is trivially self-consistent and
// blind to interop defects). TestTrialDeobfuscate_CapturedI2pdRetry uses the
// faithful packet but never installs the SessCreate protector. This test is the
// intersection: faithful packet AND SessCreate protector installed.
func TestTrialDeobfuscate_SecondRetryAfterSetProtector(t *testing.T) {
	// Responder (i2pd) intro key: seals and header-protects the captured Retry.
	responderIntroKey := make([]byte, wire.HeaderKeySize)
	rk, err := noise.DH25519.GenerateKeypair(nil)
	require.NoError(t, err)
	copy(responderIntroKey, rk.Private)

	// Initiator (go-i2p) source conn ID: the pending-outbound registry key and
	// the value the Retry's dest conn ID must unmask to.
	const sourceConnID = uint64(0x0123456789ABCDEF)
	var srcBuf [8]byte
	binary.BigEndian.PutUint64(srcBuf[:], sourceConnID)
	destConnID := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x01}

	remoteAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}

	// Register the pending outbound session with a retryProtector, exactly as
	// DialSSU2ViaListener does at registration time.
	receiverRetryProtector, err := wire.NewHeaderProtector(
		responderIntroKey, responderIntroKey, wire.HeaderTypeRetry,
	)
	require.NoError(t, err)

	reg := NewPendingOutboundRegistry(0, 0)
	conn := NewMockSSU2Conn(sourceConnID)
	require.NoError(t, reg.Register(sourceConnID, conn, receiverRetryProtector))

	// Simulate DialSSU2ViaListener reading keyCh and installing the SessionCreated
	// protector. Use a SessCreate key distinct from the intro key so the
	// SessionCreated protector cannot deobfuscate a Retry (different k_header_2).
	sessCreateKey := make([]byte, wire.HeaderKeySize)
	sk, err := noise.DH25519.GenerateKeypair(nil)
	require.NoError(t, err)
	copy(sessCreateKey, sk.Private)
	sessCreatedProtector, err := wire.NewHeaderProtector(
		responderIntroKey, sessCreateKey, wire.HeaderTypeSessionCreated,
	)
	require.NoError(t, err)
	require.NoError(t, reg.SetProtector(sourceConnID, sessCreatedProtector))

	// Now build a FAITHFUL captured i2pd Retry (the second Retry, carrying a
	// rotated token) and feed it to TrialDeobfuscate.
	rotatedToken := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02}
	secondRetry, issuedToken := buildCapturedI2pdRetryServer(
		t, responderIntroKey, srcBuf[:], destConnID, rotatedToken,
		remoteAddr.IP, uint16(remoteAddr.Port),
	)
	require.Equal(t, rotatedToken, issuedToken)

	// The raw datagram's dest conn ID must be masked, so a naive raw-bytes
	// lookup could never have matched it.
	rawDestID := binary.BigEndian.Uint64(secondRetry[0:8])
	require.NotEqual(t, sourceConnID, rawDestID, "Retry header protection must mask bytes 0-7")

	// The core assertion: even with the SessionCreated protector installed, the
	// faithful captured Retry must still route to the awaiting session via the
	// retryProtector. If this fails, the second Retry is dropped at the demux and
	// handleRetryResponse's maxRetryRounds loop can never run.
	gotConn, gotData, err := reg.TrialDeobfuscate(secondRetry)
	require.NoError(t, err)
	require.NotNil(t, gotConn, "listener must route a faithful captured second Retry to the pending session even after SetProtector installed the SessionCreated protector")
	require.NotNil(t, gotData)

	packet := &wire.SSU2Packet{}
	require.NoError(t, packet.Deserialize(gotData), "deobfuscated second Retry must deserialize")
	require.Equal(t, wire.MessageTypeRetry, packet.MessageType, "deobfuscated packet must be a Retry")
	require.GreaterOrEqual(t, len(packet.Header), 32)
	require.Equal(t, rotatedToken, packet.Header[24:32], "deobfuscated second Retry must carry the rotated token in header bytes 24-31")
}
