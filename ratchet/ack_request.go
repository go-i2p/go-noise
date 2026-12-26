package ratchet

import (
	"time"

	"github.com/samber/oops"
)

const (
	// expectedAckTTL is how long an acknowledgement we asked for is waited for.
	expectedAckTTL = 2 * time.Minute
	// maxExpectedAcks bounds the acknowledgements a session waits for.
	maxExpectedAcks = 64
)

// expectedAck is a message we asked the peer to acknowledge.
type expectedAck struct {
	onAck   func()
	expires time.Time
}

// prependAckRequest puts an Ack Request block before the payload.
func prependAckRequest(payload []byte) ([]byte, error) {
	block := NewAckRequestBlock(0)
	combined := make([]byte, block.SerializeSize()+len(payload))
	n, err := block.Serialize(combined)
	if err != nil {
		return nil, oops.Wrapf(err, "failed to serialize Ack Request block")
	}
	copy(combined[n:], payload)
	return combined, nil
}

// expectAck registers onAck for the message being sent. Beyond maxExpectedAcks
// the acknowledgement is not reported.
//
// Must be called with session.mu held, before MessageCounter advances.
func (s *Session) expectAck(onAck func()) {
	now := time.Now()
	for entry, expected := range s.expectedAcks {
		if now.After(expected.expires) {
			delete(s.expectedAcks, entry)
		}
	}
	if len(s.expectedAcks) >= maxExpectedAcks {
		return
	}
	if s.expectedAcks == nil {
		s.expectedAcks = make(map[AckEntry]expectedAck)
	}
	entry := AckEntry{TagSetID: s.sendTagSetID, N: uint16(s.MessageCounter)}
	s.expectedAcks[entry] = expectedAck{onAck: onAck, expires: now.Add(expectedAckTTL)}
}

// takeExpectedAcks removes and returns the callbacks of the acknowledged
// messages.
//
// Must be called with session.mu held.
func (s *Session) takeExpectedAcks(acks []AckEntry) []func() {
	var callbacks []func()
	for _, ack := range acks {
		if expected, ok := s.expectedAcks[ack]; ok {
			delete(s.expectedAcks, ack)
			callbacks = append(callbacks, expected.onAck)
		}
	}
	return callbacks
}
