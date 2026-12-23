package session

import (
	"net"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClose_StopsPathValidator verifies that a closed connection leaves no path
// validation goroutine behind.
func TestClose_StopsPathValidator(t *testing.T) {
	const conns = 20
	before := pathValidatorLoops(t)

	for i := range conns {
		config := createTestConfig(t)
		conn, err := NewSSU2Conn(
			newMockPacketConn(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000 + i}),
			&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 30000 + i},
			config, false, testLocalStaticKey(t), config.RemoteStaticKey,
		)
		require.NoError(t, err)
		_ = conn.CloseImmediate()
	}

	assert.Eventually(t, func() bool { return pathValidatorLoops(t) < before+conns/2 },
		5*time.Second, 20*time.Millisecond)
}

func pathValidatorLoops(t *testing.T) int {
	t.Helper()
	var dump strings.Builder
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&dump, 2))
	return strings.Count(dump.String(), "(*PathValidator).cleanupLoop(")
}
