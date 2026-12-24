package server

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestListener_AnswersTokenRequestWithRetry verifies that a peer's first Token
// Request gets a Retry with a token and does not start a session.
func TestListener_AnswersTokenRequestWithRetry(t *testing.T) {
	introKey := randomKey(t)
	config, err := NewSSU2Config(generateRandomHash(), false)
	require.NoError(t, err)
	config.WithStaticKey(randomKey(t))
	config.IntroKey = introKey

	listener, err := ListenSSU2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, config)
	require.NoError(t, err)
	defer listener.Close()

	client, err := net.DialUDP("udp", nil, listener.Addr().(*SSU2Addr).UnderlyingAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer client.Close()

	spec := tokenRequestSpec(time.Now())
	request, _, err := BuildIntroKeyMessage(introKey, spec)
	require.NoError(t, err)
	_, err = client.Write(request)
	require.NoError(t, err)

	require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 1500)
	n, err := client.Read(buf)
	require.NoError(t, err, "a Token Request must be answered")

	retry, _, err := OpenIntroKeyMessage(introKey, buf[:n])
	require.NoError(t, err)
	assert.Equal(t, MessageTypeRetry, retry.MessageType)
	assert.NotEqual(t, make([]byte, TokenSize), retry.Header[24:32])
	assert.Zero(t, listener.SessionCount())
}
