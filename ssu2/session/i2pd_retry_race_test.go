package session

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-i2p/go-noise/ssu2/wire"
	"github.com/go-i2p/noise"
	"github.com/stretchr/testify/require"
)

// i2pdTokenCache models libi2pd's per-endpoint Retry-token cache
// (SSU2Server::GetIncomingToken(endpoint), SSU2_TOKEN_EXPIRATION_TIMEOUT=9s).
//
// libi2pd keys the Retry token by the peer's IP:port, NOT by connection. When it
// receives a token=0 SessionRequest it issues a FRESH token and overwrites the
// per-endpoint entry. When it receives a token-bearing SessionRequest whose token
// does not equal the current per-endpoint entry, it answers "token mismatch.
// Retry" re-sending the CURRENT token.
//
// go-i2p dials from a single shared socket with a fixed source port, so all its
// dials to one i2pd share a single endpoint key. Retransmitting the initial
// token=0 SessionRequest therefore rotates i2pd's token out from under the token
// go-i2p is about to echo. This model reproduces that rotation so the initiator's
// maxRetryRounds loop is exercised against a responder that rotates.
type i2pdTokenCache struct {
	current []byte // the token i2pd's per-endpoint cache currently holds
}

func newI2pdTokenCache(initial []byte) *i2pdTokenCache {
	c := make([]byte, 8)
	copy(c, initial)
	return &i2pdTokenCache{current: c}
}

// onSessionRequest mirrors libi2pd SSU2Session::ProcessSessionRequest. Given the
// token an inbound SessionRequest carries (nil/zero for the initial request), it
// returns the token to echo back in a Retry, or nil to signal "accept" (the
// caller then sends SessionCreated).
//
//   - token == 0: issue a fresh token, store it, request a Retry with it.
//   - token == current: accept (caller sends SessionCreated).
//   - token != current (stale, rotated): re-Retry with the CURRENT token.
func (c *i2pdTokenCache) onSessionRequest(token []byte) (retryToken []byte, accept bool) {
	if len(token) < 8 || isZeroToken(token) {
		// Fresh token=0 request: rotate the per-endpoint token.
		next := make([]byte, 8)
		for i := range next {
			next[i] = c.current[i] ^ 0x5A // deterministic rotation
		}
		c.current = next
		return next, false
	}
	if bytesEqual(token[:8], c.current) {
		return nil, true
	}
	// Stale token: re-Retry with the current per-endpoint token.
	return c.current, false
}

func isZeroToken(t []byte) bool {
	for _, b := range t {
		if b != 0 {
			return false
		}
	}
	return true
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestInitiatorRetryLoop_ConvergesAgainstRotatingI2pd is the end-to-end
// regression oracle for the Retry-token rotation race reported against i2pd
// (ssu2-rca.md, finding A). It drives the initiator's handleRetryResponse loop
// against a model i2pd responder whose per-endpoint token has ALREADY rotated
// past the token the initiator first echoes.
//
// The race: go-i2p receives Retry(T1) and echoes T1 in a tokened SessionRequest.
// But i2pd retransmitted-initial-SR handling rotated its per-endpoint token to
// T2, so T1 is stale and i2pd answers "token mismatch. Retry" with T2. The
// initiator MUST catch that second Retry and re-echo T2; only then does i2pd
// accept. The RCA observed maxRetryRounds=0 live — the loop never re-echoed, so
// the handshake timed out.
//
// This test asserts the loop converges: the initiator's SECOND tokened
// SessionRequest carries i2pd's CURRENT token (T2), which is exactly the token
// i2pd's cache holds and therefore the token i2pd accepts. The model responder
// delivers the second Retry through ProcessInboundPacket (the same funnel the
// listener demux uses — see TestTrialDeobfuscate_SecondRetryAfterSetProtector in
// the server package, which proves the demux routes that Retry to the conn).
func TestInitiatorRetryLoop_ConvergesAgainstRotatingI2pd(t *testing.T) {
	initConn, _, initPriv, _, _, respPub := setupConnPair(t)

	responderIntroKey := make([]byte, wire.HeaderKeySize)
	rk, err := noise.DH25519.GenerateKeypair(nil)
	require.NoError(t, err)
	copy(responderIntroKey, rk.Private)

	config := createTestConfig(t)
	config.IntroKey = make([]byte, wire.HeaderKeySize)
	ik, err := noise.DH25519.GenerateKeypair(nil)
	require.NoError(t, err)
	copy(config.IntroKey, ik.Private)
	config.RemoteIntroKey = make([]byte, wire.HeaderKeySize)
	copy(config.RemoteIntroKey, responderIntroKey)
	config.RemoteStaticKey = respPub

	remoteAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}
	conn, err := NewSSU2Conn(initConn, remoteAddr, config, true, initPriv, respPub)
	require.NoError(t, err)
	defer conn.Close()

	// Initial SessionRequest (token=0); capture conn IDs from its header.
	initial, err := conn.sendSessionRequest()
	require.NoError(t, err)
	select {
	case <-initConn.writeChan:
	case <-time.After(time.Second):
		t.Fatal("initial SessionRequest was not sent")
	}
	initDestConnID := initial.Header[0:8]
	initSrcConnID := initial.Header[16:24]

	// Model i2pd: its per-endpoint token has rotated to T2. The initiator will be
	// handed Retry(T1) (issued before the rotation), so its first echo is stale.
	t1 := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	t2 := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02}
	cache := newI2pdTokenCache(t2)

	// First Retry (T1) — the one the initiator received before i2pd rotated.
	retry1Wire, _ := buildCapturedI2pdRetry(t, responderIntroKey, initSrcConnID, initDestConnID, t1, remoteAddr.IP, uint16(remoteAddr.Port))
	retry1 := deobfuscateRetry(t, responderIntroKey, retry1Wire)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// Drive the retry loop.
	done := make(chan *SSU2Packet, 1)
	go func() {
		reply, _ := conn.handleRetryResponse(ctx, retry1)
		done <- reply
	}()

	// Model i2pd responder: read each tokened SessionRequest the initiator sends,
	// apply the per-endpoint token policy, and reply (Retry on mismatch,
	// SessionCreated on match).
	sessReqProtector, err := wire.NewHeaderProtectorFromIntroKey(responderIntroKey, wire.HeaderTypeSessionRequest)
	require.NoError(t, err)

	var secondToken []byte
	for round := 0; round < 4; round++ {
		var reqWire []byte
		select {
		case wp := <-initConn.writeChan:
			reqWire = wp.data
		case <-time.After(3 * time.Second):
			t.Fatal("initiator sent no tokened SessionRequest")
		}
		require.NoError(t, sessReqProtector.DecryptHeaderForPacket(reqWire))
		p := &SSU2Packet{}
		require.NoError(t, p.Deserialize(reqWire))
		require.Equal(t, MessageTypeSessionRequest, p.MessageType)
		require.GreaterOrEqual(t, len(p.Header), 32)
		echoed := p.Header[24:32]

		retryToken, accept := cache.onSessionRequest(echoed)
		if accept {
			// i2pd accepts: send a SessionCreated-typed packet to end the loop.
			conn.ProcessInboundPacket(&SSU2Packet{MessageType: MessageTypeSessionCreated})
			if round == 1 {
				secondToken = echoed
			}
			break
		}
		if round == 1 {
			secondToken = echoed
		}
		// Mismatch: i2pd re-Retries with its CURRENT token, delivered through the
		// same funnel the listener demux uses.
		retryWire, _ := buildCapturedI2pdRetry(t, responderIntroKey, initSrcConnID, initDestConnID, retryToken, remoteAddr.IP, uint16(remoteAddr.Port))
		conn.ProcessInboundPacket(deobfuscateRetry(t, responderIntroKey, retryWire))
	}

	// The loop must terminate with a SessionCreated (not a timeout).
	var reply *SSU2Packet
	select {
	case reply = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleRetryResponse did not converge against rotating i2pd")
	}
	require.NotNil(t, reply, "handleRetryResponse must return a reply, not nil (timeout)")
	require.Equal(t, MessageTypeSessionCreated, reply.MessageType, "loop must end on SessionCreated, not Retry/timeout")

	// The crux: the initiator's second tokened SessionRequest must carry i2pd's
	// CURRENT token (T2) — the token i2pd's per-endpoint cache holds and accepts.
	require.NotNil(t, secondToken, "initiator must have sent a second tokened SessionRequest")
	require.Equal(t, t2, secondToken, "second tokened SessionRequest must echo i2pd's rotated per-endpoint token (T2), not the stale first token (T1)")
}

// deobfuscateRetry deobfuscates a captured i2pd Retry datagram exactly as the
// listener's retryProtector does, and returns the parsed packet.
func deobfuscateRetry(t *testing.T, responderIntroKey, datagram []byte) *SSU2Packet {
	t.Helper()
	deob := make([]byte, len(datagram))
	copy(deob, datagram)
	rp, err := wire.NewHeaderProtectorFromIntroKey(responderIntroKey, wire.HeaderTypeRetry)
	require.NoError(t, err)
	require.NoError(t, rp.DecryptHeaderForPacket(deob))
	pkt := &SSU2Packet{}
	require.NoError(t, pkt.Deserialize(deob))
	require.Equal(t, MessageTypeRetry, pkt.MessageType)
	return pkt
}
