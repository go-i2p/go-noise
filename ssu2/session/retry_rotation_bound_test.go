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

// TestInitiatorRetryLoop_SurvivesRepeatedTokenRotation is the regression oracle
// for the raised maxRetryRounds bound (ssu2-rca.md, finding A).
//
// i2pd keys its Retry-token cache per endpoint (IP:port) with a 9s TTL and issues
// a fresh token on every token=0 Session Request. go-i2p dials many sessions from
// one shared source port, so a single per-endpoint token entry is contended by
// every concurrent dial and every retransmit of an initial request. The token we
// echo can therefore be rotated out from under us several times in a row before
// one of our tokened requests happens to land while our echoed token is still
// current.
//
// This test drives handleRetryResponse against a responder that rotates its token
// `rotations` times (each tokened Session Request is answered with a Retry
// carrying a brand-new token) and only accepts once the initiator echoes the
// final token. With rotations > 3 the old maxRetryRounds=3 bound gave up with
// "responder returned Retry 3 times (max 3)" — the live "handshake timeout"
// symptom. The raised bound lets the loop keep re-echoing the freshest token
// until it matches.
func TestInitiatorRetryLoop_SurvivesRepeatedTokenRotation(t *testing.T) {
	const rotations = 5 // > old maxRetryRounds=3, < new maxRetryRounds=10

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

	initial, err := conn.sendSessionRequest()
	require.NoError(t, err)
	select {
	case <-initConn.writeChan:
	case <-time.After(time.Second):
		t.Fatal("initial SessionRequest was not sent")
	}
	initDestConnID := initial.Header[0:8]
	initSrcConnID := initial.Header[16:24]

	// The token i2pd will finally hold and accept. Each intermediate Retry
	// carries a distinct rotating token.
	finalToken := []byte{0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F}
	rotatedToken := func(i int) []byte {
		tk := make([]byte, 8)
		for j := range tk {
			tk[j] = byte(i*7 + j + 1)
		}
		return tk
	}

	// First Retry carries rotatedToken(0).
	retryWire, _ := buildCapturedI2pdRetry(t, responderIntroKey, initSrcConnID, initDestConnID, rotatedToken(0), remoteAddr.IP, uint16(remoteAddr.Port))
	retry1 := deobfuscateRetry(t, responderIntroKey, retryWire)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	done := make(chan *SSU2Packet, 1)
	go func() {
		reply, _ := conn.handleRetryResponse(ctx, retry1)
		done <- reply
	}()

	sessReqProtector, err := wire.NewHeaderProtectorFromIntroKey(responderIntroKey, wire.HeaderTypeSessionRequest)
	require.NoError(t, err)

	// Responder: rotate the token on each of the first `rotations` tokened
	// requests, then accept the request that echoes finalToken.
	for round := 0; round <= rotations; round++ {
		var reqWire []byte
		select {
		case wp := <-initConn.writeChan:
			reqWire = wp.data
		case <-time.After(4 * time.Second):
			t.Fatal("initiator sent no tokened SessionRequest")
		}
		require.NoError(t, sessReqProtector.DecryptHeaderForPacket(reqWire))
		p := &SSU2Packet{}
		require.NoError(t, p.Deserialize(reqWire))
		require.Equal(t, MessageTypeSessionRequest, p.MessageType)

		echoed := p.Header[24:32]
		if round == rotations || bytesEq8(echoed, finalToken) {
			conn.ProcessInboundPacket(&SSU2Packet{MessageType: MessageTypeSessionCreated})
			break
		}
		// Rotate: answer with a Retry carrying a fresh token (the next one, or the
		// final token on the last rotation so the next echo matches).
		next := rotatedToken(round + 1)
		if round == rotations-1 {
			next = finalToken
		}
		rw, _ := buildCapturedI2pdRetry(t, responderIntroKey, initSrcConnID, initDestConnID, next, remoteAddr.IP, uint16(remoteAddr.Port))
		conn.ProcessInboundPacket(deobfuscateRetry(t, responderIntroKey, rw))
	}

	var reply *SSU2Packet
	select {
	case reply = <-done:
	case <-time.After(4 * time.Second):
		t.Fatalf("handleRetryResponse did not converge after %d token rotations (maxRetryRounds too low?)", rotations)
	}
	require.NotNil(t, reply, "loop must return a reply, not nil (timeout)")
	require.Equal(t, MessageTypeSessionCreated, reply.MessageType, "loop must end on SessionCreated after surviving repeated token rotation")
}

func bytesEq8(a, b []byte) bool {
	if len(a) != 8 || len(b) != 8 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
