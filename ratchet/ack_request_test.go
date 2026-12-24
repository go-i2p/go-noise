package ratchet

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEncryptGarlicMessageWithAck_ReportsReceivedMessages covers ecies.md
// §"Ack Request" and §"Ack": only messages that arrived are acknowledged.
func TestEncryptGarlicMessageWithAck_ReportsReceivedMessages(t *testing.T) {
	sender, receiver := createLinkedManagers(t)
	destHash, senderHash := mustBootstrapSessionWithHash(t, sender, receiver)
	receiverPub, senderPub := receiver.GetPublicKey(), sender.GetPublicKey()
	payload := mustBuildNSReplyPayload(t, []byte("hello"))

	acked := make([]int, 3)
	messages := make([][]byte, 3)
	for i := range messages {
		msg, requested, err := sender.EncryptGarlicMessageWithAck(destHash, receiverPub, payload, func() { acked[i]++ })
		require.NoError(t, err)
		require.True(t, requested)
		messages[i] = msg
	}

	// The second message is lost, and the others arrive out of order.
	for _, i := range []int{2, 0} {
		_, _, _, err := receiver.DecryptGarlicMessage(messages[i])
		require.NoError(t, err)
	}
	assert.Equal(t, []int{0, 0, 0}, acked)

	reply, err := receiver.EncryptGarlicMessage(senderHash, senderPub, payload)
	require.NoError(t, err)
	_, _, _, err = sender.DecryptGarlicMessage(reply)
	require.NoError(t, err)
	assert.Equal(t, []int{1, 0, 1}, acked)
}

func TestEncryptGarlicMessageWithAck_NewSessionCannotRequest(t *testing.T) {
	sender, receiver := createLinkedManagers(t)
	payload := mustBuildNSPayload(t, []byte("hello"))

	msg, requested, err := sender.EncryptGarlicMessageWithAck([32]byte{1}, receiver.GetPublicKey(), payload, func() {})
	require.NoError(t, err)
	assert.False(t, requested)
	_, _, _, err = receiver.DecryptGarlicMessage(msg)
	require.NoError(t, err)
}

func TestExpectAck_IsBounded(t *testing.T) {
	session := &Session{}
	for range maxExpectedAcks + 10 {
		session.expectAck(func() {})
		session.MessageCounter++
	}
	assert.Len(t, session.expectedAcks, maxExpectedAcks)
}
