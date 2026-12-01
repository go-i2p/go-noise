package server

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/go-i2p/go-noise/ssu2/wire"
	"github.com/go-i2p/noise"
	"github.com/stretchr/testify/require"
)

// buildCapturedI2pdRetryServer constructs a spec-compliant Retry datagram exactly
// as i2pd emits it in response to a tokenless SessionRequest, and returns the
// obfuscated wire bytes together with the 8-byte token it carries.
//
// Unlike buildMinimalPacketData (an all-zero 56-byte buffer whose header-
// protection IVs are zero, so an encrypt/decrypt round-trip through the same
// protector is trivially self-consistent), this builder produces a real AEAD-
// sealed payload with non-trivial tail bytes. Those tail bytes are the IVs the
// header masks are drawn from, so this is the faithful reproduction of what
// i2pd actually puts on the wire, and the only way to catch a header-protection
// interop defect that the synthetic packet hides.
func buildCapturedI2pdRetryServer(t *testing.T, responderIntroKey, initiatorSrcConnID, initiatorDestConnID []byte, token []byte, remoteIP net.IP, remotePort uint16) (wireDatagram []byte, issuedToken []byte) {
	t.Helper()

	issuedToken = make([]byte, 8)
	copy(issuedToken, token)

	header := make([]byte, wire.LongHeaderSize)
	// Retry dest = initiator's source conn ID; Retry src = initiator's dest conn ID.
	copy(header[0:8], initiatorSrcConnID)
	copy(header[16:24], initiatorDestConnID)
	packetNumber := uint32(0x0badf00d)
	header[8] = byte(packetNumber >> 24)
	header[9] = byte(packetNumber >> 16)
	header[10] = byte(packetNumber >> 8)
	header[11] = byte(packetNumber)
	header[12] = wire.MessageTypeRetry
	header[13] = wire.SSU2ProtocolVersion
	header[14] = wire.MainNetworkID
	header[15] = 0
	copy(header[24:32], issuedToken)

	// Required Retry payload blocks: DateTime (now) + Address.
	dateTimeData := make([]byte, 4)
	binary.BigEndian.PutUint32(dateTimeData, uint32(time.Now().Unix()))
	blocks := []*wire.SSU2Block{
		wire.NewSSU2Block(wire.BlockTypeDateTime, dateTimeData),
		wire.EncodeAddressBlock(remoteIP, remotePort),
	}
	payload, err := wire.SerializeBlocks(blocks)
	require.NoError(t, err)

	// AEAD-seal the payload with the responder intro key, cleartext header as AD.
	ciphertext, mac, err := wire.EncryptIntroKeyAEAD(responderIntroKey, header, payload, packetNumber)
	require.NoError(t, err)

	pkt := wire.NewSSU2Packet(wire.MessageTypeRetry, packetNumber)
	pkt.Header = header
	pkt.Payload = ciphertext
	pkt.MAC = mac

	datagram, err := pkt.Serialize()
	require.NoError(t, err)

	// Header protection last (AEAD already committed to the cleartext header).
	protector, err := wire.NewHeaderProtectorFromIntroKey(responderIntroKey, wire.HeaderTypeRetry)
	require.NoError(t, err)
	require.NoError(t, protector.EncryptHeader(datagram))

	return datagram, issuedToken
}

// TestTrialDeobfuscate_CapturedI2pdRetry is the regression oracle for the SSU2
// initiator Retry bug on the SHARED-SOCKET listener dial path
// (DialSSU2ViaListener), the path go-i2p's router actually uses.
//
// The existing TestTrialDeobfuscate_RetryPacket proves the demux logic only
// against buildMinimalPacketData, an all-zero buffer whose header-protection IVs
// are zero. That makes the encrypt/decrypt round-trip trivially self-consistent
// and blind to any real interop defect. This test feeds the listener's
// TrialDeobfuscate a FAITHFUL captured i2pd Retry, a real AEAD-sealed datagram
// with non-trivial tail bytes (the real mask IVs), exactly as i2pd emits it,
// and asserts the listener routes it to the awaiting pending session via the
// retryProtector.
//
// This is the precise point where the live go-i2p <-> i2pd SSU2 handshake failed:
// i2pd replied "SessionRequest token mismatch. Retry", go-i2p's listener received
// the Retry (TrialDeobfuscate fired) but never matched it to the pending session,
// so handleRetryResponse never ran and the handshake timed out. If this test
// fails, the listener cannot recognize a real Retry and the token-retry handshake
// can never complete over the shared socket.
func TestTrialDeobfuscate_CapturedI2pdRetry(t *testing.T) {
	// Responder (i2pd) intro key: seals and header-protects the captured Retry.
	responderIntroKey := make([]byte, wire.HeaderKeySize)
	rk, err := noise.DH25519.GenerateKeypair(nil)
	require.NoError(t, err)
	copy(responderIntroKey, rk.Private)

	// Initiator (go-i2p) source conn ID: the routing key the pending-outbound
	// registry is keyed on, and the value the Retry's dest conn ID must unmask to.
	const sourceConnID = uint64(0x0123456789ABCDEF)
	var srcBuf [8]byte
	binary.BigEndian.PutUint64(srcBuf[:], sourceConnID)
	// Initiator dest conn ID (the conn ID go-i2p addressed to i2pd); echoed by
	// i2pd as the Retry's source conn ID.
	destConnID := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x01}

	remoteAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}
	tokenT := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

	retryDatagram, issuedToken := buildCapturedI2pdRetryServer(
		t, responderIntroKey, srcBuf[:], destConnID, tokenT,
		remoteAddr.IP, uint16(remoteAddr.Port),
	)
	require.Equal(t, tokenT, issuedToken)

	// The raw datagram's dest conn ID must be masked (header protection active),
	// so a naive raw-bytes lookup could never have matched it.
	rawDestID := binary.BigEndian.Uint64(retryDatagram[0:8])
	require.NotEqual(t, sourceConnID, rawDestID, "Retry header protection must mask bytes 0-7")

	// Register the pending outbound session exactly as DialSSU2ViaListener does:
	// a retryProtector built from the responder intro key for both k_header_1 and
	// k_header_2, with NO SessionCreated protector (the SessCreate key is not yet
	// derived when a Retry arrives).
	receiverRetryProtector, err := wire.NewHeaderProtector(
		responderIntroKey, responderIntroKey, wire.HeaderTypeRetry,
	)
	require.NoError(t, err)

	reg := NewPendingOutboundRegistry(0, 0)
	conn := NewMockSSU2Conn(sourceConnID)
	require.NoError(t, reg.Register(sourceConnID, conn, receiverRetryProtector))

	// The core assertion: TrialDeobfuscate must recognize the faithful captured
	// Retry and route it to the awaiting session.
	gotConn, gotData, err := reg.TrialDeobfuscate(retryDatagram)
	require.NoError(t, err)
	require.NotNil(t, gotConn, "listener TrialDeobfuscate must route a faithful captured i2pd Retry to the pending session")
	require.NotNil(t, gotData)

	// The deobfuscated bytes must parse as a Retry carrying the token, proving the
	// full header de-protection (masks + extension) succeeded under the retryProtector.
	packet := &wire.SSU2Packet{}
	require.NoError(t, packet.Deserialize(gotData), "deobfuscated Retry must deserialize")
	require.Equal(t, wire.MessageTypeRetry, packet.MessageType, "deobfuscated packet must be a Retry")
	require.GreaterOrEqual(t, len(packet.Header), 32)
	require.Equal(t, tokenT, packet.Header[24:32], "deobfuscated Retry must carry the token in header bytes 24-31")
}
