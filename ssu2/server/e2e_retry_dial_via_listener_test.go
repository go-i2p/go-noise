package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/go-noise/internal/testri"
	"github.com/stretchr/testify/require"
)

// TestE2EHandshake_DialViaListener_RetryCompletesHandshake is the regression
// oracle for the post-Retry SessionCreated delivery gap reported against i2pd
// (ssu2-rca.md, finding B). Unlike TestE2EHandshake_DialViaListener_CompletesHandshake,
// which drives a tokenless handshake that never sees a Retry, this test forces a
// Retry round-trip by configuring the responder with RequireRetry=true.
//
// The sequence this exercises:
//  1. Initiator sends a token=0 Session Request over its reused listener socket.
//  2. Responder (RequireRetry) answers with a Retry carrying a fresh token.
//  3. Initiator's handleRetryResponse calls ResetForRetry, which rotates the
//     ephemeral key. SessCreateHeaderKey is derived from the chaining key after
//     message 1, so it CHANGES: the tokened Session Request is answered by a
//     SessionCreated header-protected with the NEW SessCreateHeaderKey.
//  4. processRetryAndResend re-signals the new SessionCreated protector via
//     keyCh. DialSSU2ViaListener must keep draining keyCh and re-install the
//     protector, or the registry keeps the stale pre-Retry protector and the
//     responder's post-Retry SessionCreated fails TrialDeobfuscate's message-type
//     check and is silently dropped.
//
// Before the continuous-drain fix, step 4 left the registry with the stale
// protector, so the handshake timed out with "failed to receive SessionCreated
// after Retry" — exactly the live i2pd failure ("Echoing Retry token" then
// silence). This test completes only if the post-Retry SessionCreated is routed,
// so it fails on the old single-read dial and passes on the fixed one.
func TestE2EHandshake_DialViaListener_RetryCompletesHandshake(t *testing.T) {
	// --- Responder (Bob) identity + keys ---
	serverHash := generateRandomHash()
	serverStaticPriv := randomKey(t)
	serverStaticPub := mustDerivePublic(t, serverStaticPriv)
	serverIntroKey := randomKey(t)

	// --- Initiator (Alice) identity + keys ---
	clientHash := generateRandomHash()
	clientStaticPriv := randomKey(t)
	clientStaticPub := mustDerivePublic(t, clientStaticPriv)
	clientIntroKey := randomKey(t)

	// --- Responder listener config: REQUIRE a token, so the first tokenless
	// Session Request is answered with a Retry. FirstSightRequired=false so the
	// token is issued on the first request rather than deferred one round. ---
	serverConfig, err := NewSSU2Config(serverHash, false) // responder
	require.NoError(t, err)
	serverConfig.WithStaticKey(serverStaticPriv)
	serverConfig.IntroKey = serverIntroKey
	serverConfig.RequireRetry = true
	serverConfig.FirstSightRequired = false
	serverConfig.WithHandshakeTimeout(5 * time.Second)

	responderListener, err := ListenSSU2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, serverConfig)
	require.NoError(t, err)
	defer responderListener.Close()

	respAddr := responderListener.Addr().(*SSU2Addr).UnderlyingAddr().(*net.UDPAddr)

	// Responder accepts in the background. With RequireRetry, Accept fires only
	// once the tokened Session Request passes token validation (the tokenless one
	// is answered with a Retry and creates no session), so this goroutine drives
	// the responder side of the post-Retry handshake.
	type acceptResult struct {
		conn *SSU2Conn
		err  error
	}
	acceptCh := make(chan acceptResult, 1)
	go func() {
		c, aerr := responderListener.Accept()
		if aerr != nil {
			acceptCh <- acceptResult{err: aerr}
			return
		}
		sc, ok := c.(*SSU2Conn)
		if !ok {
			acceptCh <- acceptResult{err: fmt.Errorf("accepted conn is not *SSU2Conn: %T", c)}
			return
		}
		hctx, hcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer hcancel()
		if herr := sc.Handshake(hctx); herr != nil {
			acceptCh <- acceptResult{conn: sc, err: herr}
			return
		}
		acceptCh <- acceptResult{conn: sc}
	}()

	// --- Initiator's own bound listener (provides the reused socket) ---
	clientListenerConfig, err := NewSSU2Config(clientHash, false)
	require.NoError(t, err)
	clientListenerConfig.WithStaticKey(clientStaticPriv)
	clientListenerConfig.IntroKey = clientIntroKey
	clientListenerConfig.WithHandshakeTimeout(5 * time.Second)

	initiatorListener, err := ListenSSU2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, clientListenerConfig)
	require.NoError(t, err)
	defer initiatorListener.Close()

	// --- Per-dial initiator config targeting the responder ---
	dialConfig, err := NewSSU2Config(clientHash, true) // initiator
	require.NoError(t, err)
	dialConfig.WithStaticKey(clientStaticPriv)
	dialConfig.WithRemoteRouterHash(serverHash)
	dialConfig.WithRemoteStaticKey(serverStaticPub)
	dialConfig.IntroKey = clientIntroKey
	dialConfig.RemoteIntroKey = serverIntroKey
	var idBuf [8]byte
	_, err = rand.Read(idBuf[:])
	require.NoError(t, err)
	dialConfig.ConnectionID = binary.BigEndian.Uint64(idBuf[:]) | 1
	dialConfig.WithHandshakeTimeout(5 * time.Second)
	aliceRI := testri.New(t, &testri.Options{
		StaticKey: clientStaticPub,
		IntroKey:  clientIntroKey,
		Host:      "127.0.0.1",
	})
	dialConfig.WithLocalRouterInfo(aliceRI.Bytes)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The core assertion: the initiator completes a Retry round-trip over its
	// reused listener socket. Completion requires the responder's post-Retry
	// SessionCreated — header-protected with the SessCreateHeaderKey that changed
	// when ResetForRetry rotated the ephemeral — to be demultiplexed back to the
	// pending outbound connection. On the old single-read dial the registry held
	// the stale pre-Retry protector and this call timed out.
	conn, err := initiatorListener.DialSSU2ViaListener(ctx, respAddr, dialConfig)
	require.NoError(t, err, "initiator Retry handshake via listener must complete")
	require.NotNil(t, conn, "established connection must be non-nil")
	defer conn.Close()
	require.True(t, conn.IsInitiator(), "completed connection must be the initiator side")

	// The responder must also reach Established, confirming the full post-Retry
	// exchange (SessionCreated + SessionConfirmed) completed on both sides.
	result := <-acceptCh
	require.NoError(t, result.err, "responder handshake must complete without error")
	require.NotNil(t, result.conn, "responder established connection must be non-nil")
}
