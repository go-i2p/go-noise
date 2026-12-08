package server

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/go-noise/internal/testri"
	"github.com/stretchr/testify/require"
)

// TestReproACK0_InitiatorReceivesPeerData is a focused reproduction of the
// SSU2 data-phase deadlock: after the initiator's Handshake() returns, the
// responder's packet-0 ACK (its first Data message) must reach the initiator
// and flip PeerDataReceived() to true. If it never does, the initiator's
// dataPhaseDeadline watchdog fires and closes an otherwise-healthy session.
func TestReproACK0_InitiatorReceivesPeerData(t *testing.T) {
	serverHash := generateRandomHash()
	serverStaticPriv := randomKey(t)
	serverStaticPub := mustDerivePublic(t, serverStaticPriv)
	serverIntroKey := randomKey(t)

	clientHash := generateRandomHash()
	clientStaticPriv := randomKey(t)
	clientStaticPub := mustDerivePublic(t, clientStaticPriv)
	clientIntroKey := randomKey(t)

	serverConfig, err := NewSSU2Config(serverHash, false)
	require.NoError(t, err)
	serverConfig.WithStaticKey(serverStaticPriv)
	serverConfig.IntroKey = serverIntroKey
	serverConfig.WithHandshakeTimeout(5 * time.Second)

	responderListener, err := ListenSSU2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, serverConfig)
	require.NoError(t, err)
	defer responderListener.Close()
	respAddr := responderListener.Addr().(*SSU2Addr).UnderlyingAddr().(*net.UDPAddr)

	acceptCh := make(chan *SSU2Conn, 1)
	go func() {
		c, aerr := responderListener.Accept()
		if aerr != nil {
			return
		}
		sc, ok := c.(*SSU2Conn)
		if !ok {
			return
		}
		hctx, hcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer hcancel()
		if herr := sc.Handshake(hctx); herr != nil {
			return
		}
		acceptCh <- sc
	}()

	clientListenerConfig, err := NewSSU2Config(clientHash, false)
	require.NoError(t, err)
	clientListenerConfig.WithStaticKey(clientStaticPriv)
	clientListenerConfig.IntroKey = clientIntroKey
	clientListenerConfig.WithHandshakeTimeout(5 * time.Second)

	initiatorListener, err := ListenSSU2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, clientListenerConfig)
	require.NoError(t, err)
	defer initiatorListener.Close()

	dialConfig, err := NewSSU2Config(clientHash, true)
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

	start := time.Now()
	conn, err := initiatorListener.DialSSU2ViaListener(ctx, respAddr, dialConfig)
	require.NoError(t, err)
	defer conn.Close()
	t.Logf("handshake completed in %s", time.Since(start))

	require.Eventually(t, func() bool { return conn.PeerDataReceived() },
		3*time.Second, 20*time.Millisecond,
		"initiator must receive the responder's packet-0 ACK (PeerDataReceived)")

	select {
	case resp := <-acceptCh:
		require.NotNil(t, resp)
		t.Logf("responder established; responder PeerDataReceived=%v", resp.PeerDataReceived())
	case <-time.After(2 * time.Second):
		t.Fatal("responder never established")
	}
}
