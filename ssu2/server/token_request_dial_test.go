package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDialSSU2ViaListener_StartsWithTokenRequest verifies that a dial without a
// saved token opens with a Token Request. Java I2P drops a Session Request
// whose token is zero.
func TestDialSSU2ViaListener_StartsWithTokenRequest(t *testing.T) {
	peerIntroKey := randomKey(t)
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer peer.Close()

	hash := generateRandomHash()
	staticKey := randomKey(t)
	listenerConfig, err := NewSSU2Config(hash, false)
	require.NoError(t, err)
	listenerConfig.WithStaticKey(staticKey)
	listenerConfig.IntroKey = randomKey(t)
	listener, err := ListenSSU2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, listenerConfig)
	require.NoError(t, err)
	defer listener.Close()

	dialConfig, err := NewSSU2Config(hash, true)
	require.NoError(t, err)
	dialConfig.WithStaticKey(staticKey)
	dialConfig.WithRemoteRouterHash(generateRandomHash())
	dialConfig.WithRemoteStaticKey(mustDerivePublic(t, randomKey(t)))
	dialConfig.IntroKey = listenerConfig.IntroKey
	dialConfig.RemoteIntroKey = peerIntroKey
	dialConfig.DestroyTimeout = 0

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = listener.DialSSU2ViaListener(ctx, peer.LocalAddr().(*net.UDPAddr), dialConfig)
	}()
	defer func() { cancel(); <-done }()

	require.NoError(t, peer.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 1500)
	n, err := peer.Read(buf)
	require.NoError(t, err)

	packet, blocks, err := OpenIntroKeyMessage(peerIntroKey, buf[:n])
	require.NoError(t, err, "the first message must be sealed with the peer's intro key")
	assert.Equal(t, MessageTypeTokenRequest, packet.MessageType)
	assert.Equal(t, make([]byte, TokenSize), packet.Header[24:32])
	assert.NotNil(t, FindBlockByType(blocks, BlockTypeDateTime))
}
