package session

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRetransmitLoop_WakesAfterIdle verifies that a connection without pending
// packets still sends the next lost packet again, every time it was idle.
func TestRetransmitLoop_WakesAfterIdle(t *testing.T) {
	conn, underlying := initiatorFixture(t, 9412, 9411, 0)
	conn.wg.Add(1)
	go conn.retransmitLoop()

	for round := 0; round < 3; round++ {
		time.Sleep(2 * retransmitInterval) // idle
		sendDataPacket(t, conn, underlying, NewSSU2Block(BlockTypeI2NPMessage, make([]byte, 40)))
		conn.pendingMutex.Lock()
		require.Len(t, conn.pendingPackets, 1)
		for _, entry := range conn.pendingPackets {
			entry.NextRetry = time.Now()
		}
		conn.pendingMutex.Unlock()

		select {
		case <-conn.resendQueue:
		case <-time.After(8 * retransmitInterval):
			t.Fatalf("round %d: the lost packet was not sent again", round)
		}
	}
}

// TestTrackPendingPacket_WakesAfterAccounting verifies that the retransmit loop is
// woken only once the bytes are in flight. An ACK handled before that releases
// nothing, and the window stays smaller for good.
func TestTrackPendingPacket_WakesAfterAccounting(t *testing.T) {
	conn, underlying := initiatorFixture(t, 9414, 9413, 0)
	conn.migrationMutex.Lock() // holds trackPendingPacket just before the accounting
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		sendDataPacket(t, conn, underlying, NewSSU2Block(BlockTypeI2NPMessage, make([]byte, 40)))
	}()
	pending := assert.Eventually(t, conn.hasPendingPackets, 2*time.Second, time.Millisecond)
	early := len(conn.pendingAdded)
	conn.migrationMutex.Unlock()
	<-sent

	require.True(t, pending)
	assert.Zero(t, early, "woken before the packet was counted")
	assert.Positive(t, conn.congestionController.GetBytesInFlight())
	assert.Len(t, conn.pendingAdded, 1)
}
