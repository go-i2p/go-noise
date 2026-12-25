package server

import (
	"crypto/rand"
	"testing"

	"github.com/go-i2p/go-noise/ssu2/wire"
	"github.com/stretchr/testify/require"
)

// TestAcceptedSessionTrialDeobfuscate_DataIsNeverSessionConfirmed verifies that no
// Data packet is taken for a SessionConfirmed by chance.
func TestAcceptedSessionTrialDeobfuscate_DataIsNeverSessionConfirmed(t *testing.T) {
	const connID = uint64(0xFEEDFACECAFEBABE)

	introKey := makeTestKey(0x11)
	confirmed, err := wire.NewHeaderProtector(introKey, makeTestKey(0x22), wire.HeaderTypeSessionConfirmed)
	require.NoError(t, err)
	data, err := wire.NewHeaderProtector(introKey, makeTestKey(0x33), wire.HeaderTypeData)
	require.NoError(t, err)

	reg := NewAcceptedSessionRegistry(0)
	conn := NewMockSSU2Conn(0)
	require.NoError(t, reg.Register(connID, conn))
	require.NoError(t, reg.SetSessionConfirmedProtector(connID, confirmed))
	require.NoError(t, reg.SetDataPhaseProtector(connID, data))

	for range 5000 {
		// The last 24 bytes of a packet, random on the wire, set the header masks.
		pkt := buildMinimalPacketData(connID, MessageTypeData)
		_, err := rand.Read(pkt[len(pkt)-24:])
		require.NoError(t, err)
		require.NoError(t, data.EncryptHeader(pkt))

		gotConn, got, err := reg.TrialDeobfuscate(pkt)
		require.NoError(t, err)
		require.Same(t, conn, gotConn)
		require.Equal(t, uint8(MessageTypeData), got[12])
	}
}
