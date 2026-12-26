package server

import (
	"crypto/rand"
	"testing"

	"github.com/go-i2p/go-noise/ssu2/session"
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

// TestAcceptedSessionTrialDeobfuscate_ManySessions verifies that each packet goes to
// its own session, also for sessions from before our intro key was replaced.
func TestAcceptedSessionTrialDeobfuscate_ManySessions(t *testing.T) {
	reg := NewAcceptedSessionRegistry(0)
	conns := make([]*session.SSU2Conn, 100)
	protectors := make([]*HeaderProtector, len(conns))
	for i := range conns {
		introKey := makeTestKey(0x11)
		if i >= len(conns)/2 {
			introKey = makeTestKey(0x12)
		}
		var err error
		protectors[i], err = wire.NewHeaderProtector(introKey, makeTestKey(byte(i)), wire.HeaderTypeData)
		require.NoError(t, err)
		conns[i] = NewMockSSU2Conn(0)
		require.NoError(t, reg.Register(uint64(i+1), conns[i]))
		require.NoError(t, reg.SetDataPhaseProtector(uint64(i+1), protectors[i]))
	}
	require.Len(t, reg.connIDProtectors, 2)

	for i, protector := range protectors {
		pkt := buildMinimalPacketData(uint64(i+1), MessageTypeData)
		require.NoError(t, protector.EncryptHeader(pkt))
		conn, _, err := reg.TrialDeobfuscate(pkt)
		require.NoError(t, err)
		require.Same(t, conns[i], conn)
	}
}

// BenchmarkAcceptedSessionTrialDeobfuscate measures finding the session of a packet
// among 500.
func BenchmarkAcceptedSessionTrialDeobfuscate(b *testing.B) {
	reg := NewAcceptedSessionRegistry(0)
	var last *HeaderProtector
	for i := uint64(1); i <= 500; i++ {
		var err error
		last, err = wire.NewHeaderProtector(makeTestKey(0x11), makeTestKey(byte(i)), wire.HeaderTypeData)
		require.NoError(b, err)
		require.NoError(b, reg.Register(i, NewMockSSU2Conn(0)))
		require.NoError(b, reg.SetDataPhaseProtector(i, last))
	}
	pkt := buildMinimalPacketData(500, MessageTypeData)
	require.NoError(b, last.EncryptHeader(pkt))
	b.ReportAllocs()
	for b.Loop() {
		if conn, _, _ := reg.TrialDeobfuscate(pkt); conn == nil {
			b.Fatal("session not found")
		}
	}
}
