package server

import (
	"context"
	"sync"
	"testing"
	"time"
)

// TestDialSSU2ViaListener_CancelDuringHandshake verifies that a cancelled dial
// does not erase keys its handshake still works with. Run it with -race.
func TestDialSSU2ViaListener_CancelDuringHandshake(t *testing.T) {
	p := newSavedTokenPair(t)
	var wg sync.WaitGroup
	for i := range 200 {
		cfg := p.newDialConfig()
		cfg.DestroyTimeout = 0
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i)*100*time.Microsecond)
			defer cancel()
			if conn, err := p.initiator.DialSSU2ViaListener(ctx, p.peer, cfg); err == nil {
				_ = conn.CloseImmediate()
			}
		})
	}
	wg.Wait()
}
