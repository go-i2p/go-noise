package session

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-i2p/go-noise/ssu2/wire"
	"github.com/go-i2p/noise"
	"github.com/stretchr/testify/require"
)

// TestConcurrentDialsAgainstSharedI2pdTokenCache reproduces the live go-i2p <->
// i2pd SSU2 failure mode described in ssu2-rca.md: go-i2p opens MANY outbound
// sessions to one i2pd from a SINGLE shared source port, and i2pd keys its
// Retry-token cache PER ENDPOINT (IP:port), not per connection.
//
// With N parallel handshakes on one endpoint, i2pd holds ONE token entry that
// every handshake contends for. Each token=0 SessionRequest (including a
// retransmit, and including a concurrent sibling dial) overwrites that entry
// with a fresh token. A handshake that echoes the token from ITS Retry finds it
// no longer current (a sibling rotated it) and gets "token mismatch. Retry"
// carrying the sibling's token. The initiator must keep re-echoing the latest
// token until it matches.
//
// This test drives several initiator retry loops concurrently against ONE shared
// i2pd per-endpoint token cache and asserts every handshake converges (each
// eventually echoes the token i2pd currently holds and is accepted). If the
// retry loop cannot recover from cross-dial token rotation, this test fails —
// which is exactly the live symptom (handshake timeout after 3 retransmits).
func TestConcurrentDialsAgainstSharedI2pdTokenCache(t *testing.T) {
	responderIntroKey := make([]byte, wire.HeaderKeySize)
	rk, err := noise.DH25519.GenerateKeypair(nil)
	require.NoError(t, err)
	copy(responderIntroKey, rk.Private)

	respDH, err := noise.DH25519.GenerateKeypair(nil)
	require.NoError(t, err)

	const numDials = 4
	remoteAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}

	// Shared per-endpoint token cache: one entry contended by all dials.
	// Guarded by a mutex because all dials hit it concurrently.
	type sharedCache struct {
		mu      sync.Mutex
		current []byte
		seq     int
	}
	cache := &sharedCache{current: []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}}

	// onSessionRequest mirrors i2pd's per-endpoint policy under contention.
	onSessionRequest := func(token []byte) (retryToken []byte, accept bool) {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if len(token) < 8 || isZeroToken(token) {
			cache.seq++
			next := make([]byte, 8)
			next[7] = byte(cache.seq) // fresh token per token=0 request
			copy(next, cache.current)
			next[7] = byte(cache.seq)
			cache.current = next
			return next, false
		}
		if bytesEqual(token[:8], cache.current) {
			return nil, true
		}
		// Stale (a sibling rotated it): re-Retry with the CURRENT token.
		cur := make([]byte, 8)
		copy(cur, cache.current)
		return cur, false
	}

	var wg sync.WaitGroup
	failures := make(chan string, numDials)

	for d := 0; d < numDials; d++ {
		wg.Add(1)
		go func(dial int) {
			defer wg.Done()

			initConn, _, initPriv, _, _, respPub := setupConnPair(t)
			_ = respPub

			config := createTestConfig(t)
			config.IntroKey = make([]byte, wire.HeaderKeySize)
			ik, err := noise.DH25519.GenerateKeypair(nil)
			if err != nil {
				failures <- "intro key"
				return
			}
			copy(config.IntroKey, ik.Private)
			config.RemoteIntroKey = make([]byte, wire.HeaderKeySize)
			copy(config.RemoteIntroKey, responderIntroKey)
			config.RemoteStaticKey = respDH.Public
			config.ConnectionID = uint64(1000 + dial) // distinct source conn ID per dial

			conn, err := NewSSU2Conn(initConn, remoteAddr, config, true, initPriv, respDH.Public)
			if err != nil {
				failures <- "new conn"
				return
			}
			defer conn.Close()

			initial, err := conn.sendSessionRequest()
			if err != nil {
				failures <- "send SR"
				return
			}
			select {
			case <-initConn.writeChan:
			case <-time.After(2 * time.Second):
				failures <- "no initial SR"
				return
			}
			initDestConnID := initial.Header[0:8]
			initSrcConnID := initial.Header[16:24]

			// This dial's first Retry: ask the shared cache (it rotates).
			firstToken, _ := onSessionRequest(nil)
			retryWire, _ := buildCapturedI2pdRetry(t, responderIntroKey, initSrcConnID, initDestConnID, firstToken, remoteAddr.IP, uint16(remoteAddr.Port))
			retry1 := deobfuscateRetry(t, responderIntroKey, retryWire)

			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()

			done := make(chan *SSU2Packet, 1)
			go func() {
				reply, _ := conn.handleRetryResponse(ctx, retry1)
				done <- reply
			}()

			sessReqProtector, err := wire.NewHeaderProtectorFromIntroKey(responderIntroKey, wire.HeaderTypeSessionRequest)
			if err != nil {
				failures <- "protector"
				return
			}

			// Responder loop for this dial: read tokened SRs, apply the shared
			// per-endpoint policy, reply Retry-on-mismatch / SessionCreated-on-match.
			for round := 0; round < 8; round++ {
				var reqWire []byte
				select {
				case wp := <-initConn.writeChan:
					reqWire = wp.data
				case <-time.After(4 * time.Second):
					failures <- "no tokened SR"
					return
				}
				if err := sessReqProtector.DecryptHeaderForPacket(reqWire); err != nil {
					failures <- "decrypt SR"
					return
				}
				p := &SSU2Packet{}
				if err := p.Deserialize(reqWire); err != nil {
					failures <- "deserialize SR"
					return
				}
				if p.MessageType != MessageTypeSessionRequest || len(p.Header) < 32 {
					continue
				}
				echoed := p.Header[24:32]
				retryToken, accept := onSessionRequest(echoed)
				if accept {
					conn.ProcessInboundPacket(&SSU2Packet{MessageType: MessageTypeSessionCreated})
					break
				}
				rw, _ := buildCapturedI2pdRetry(t, responderIntroKey, initSrcConnID, initDestConnID, retryToken, remoteAddr.IP, uint16(remoteAddr.Port))
				conn.ProcessInboundPacket(deobfuscateRetry(t, responderIntroKey, rw))
			}

			select {
			case reply := <-done:
				if reply == nil || reply.MessageType != MessageTypeSessionCreated {
					failures <- "dial did not converge"
				}
			case <-time.After(4 * time.Second):
				failures <- "handleRetryResponse timeout"
			}
		}(d)
	}

	wg.Wait()
	close(failures)
	for f := range failures {
		t.Fatalf("concurrent dial failure: %s", f)
	}
}
