package ratchet

import (
	"sync"
	"testing"
	"time"

	"github.com/go-i2p/crypto/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// panicProbeSession returns a session whose CleanupExpiredSessions snapshot is
// guaranteed to panic inside the session.mu-locked section. expireRecvTagsets
// walks s.retiredRecv and dereferences each entry's expiresAt; a nil entry in a
// non-empty list gives a deterministic nil-pointer dereference at exactly the
// point the I2P-004 / GN-009 seam must release session.mu. The session is kept
// fresh (LastUsed = now) so the panic, not the expiry path, is what unwinds the
// locked section.
func panicProbeSession() *Session {
	return &Session{
		LastUsed:     time.Now(),
		lastSent:     time.Now(),
		lastReceived: time.Now(),
		// Non-empty list with a nil element: expireRecvTagsets passes its
		// len==0 guard, then dereferences the nil entry.
		retiredRecv: altTagsetList{nil},
	}
}

// registerSession inserts a session into the manager under its own hash.
func registerSession(sm *SessionManager, hash [32]byte, session *Session) {
	sm.mu.Lock()
	sm.sessions[hash] = session
	sm.mu.Unlock()
}

// TestRecoverTickContainsPanic exercises the ratchet recoverTick helper that
// guards the cleanup loop (I2P-004): a panicking cleanup tick is contained and
// the goroutine survives, while a clean tick runs to completion.
func TestRecoverTickContainsPanic(t *testing.T) {
	var ran bool
	assert.NotPanics(t, func() {
		recoverTick("test.tick", func() {
			ran = true
			panic("simulated cleanup panic")
		})
	})
	assert.True(t, ran, "recoverTick must run fn before recovering")

	var cleanRan bool
	recoverTick("test.tick", func() { cleanRan = true })
	assert.True(t, cleanRan, "recoverTick must not interfere with a clean tick")
}

// TestCleanupExpiredSessions_PanicReleasesSessionMutex is the GN-009 regression
// test. CleanupExpiredSessions holds session.mu while it calls expireRecvTagsets
// and isSessionValid, both of which walk remote-input-derived session state, and
// it runs under recoverTick, which recovers the panic in its own frame. If the
// section's Unlock were a plain statement at the end (the pre-fix code), the
// unwinding panic would skip it and leak session.mu, wedging every other
// session.mu holder — the encrypt/decrypt paths, destroyKeyMaterial, and every
// later cleanup tick — for the life of the session, turning a recoverable crash
// into a permanently stuck garlic session. The fix defers the Unlock inside a
// closure, so the panic path releases the lock too.
func TestCleanupExpiredSessions_PanicReleasesSessionMutex(t *testing.T) {
	sm := createTestSessionManager(t)

	session := panicProbeSession()
	var hash [32]byte
	hash[0] = 0x09
	registerSession(sm, hash, session)

	// The panic must be reachable inside the locked section.
	require.Panics(t, func() { sm.CleanupExpiredSessions() },
		"a nil retired tagset entry must panic inside the session.mu-locked section")

	// The real caller (recoverTick) must contain that same panic.
	assert.NotPanics(t, func() {
		recoverTick("ratchet.CleanupLoop", func() { sm.CleanupExpiredSessions() })
	}, "recoverTick must recover a panic from CleanupExpiredSessions")

	// GN-009: after the panic unwinds past the locked section, session.mu must be
	// free. Under the pre-fix plain-Unlock code the mutex would still be held here
	// and TryLock would fail.
	require.True(t, session.mu.TryLock(),
		"session.mu must be released after a panic in CleanupExpiredSessions (GN-009)")
	session.mu.Unlock()
}

// TestCleanupLoopSurvivesPanic proves the cleanup seam keeps releasing
// session.mu across repeated recovered ticks, not just the first. A panicking
// tick wrapped in recoverTick must leave the lock free every time, so a later
// legitimate holder (e.g. destroyKeyMaterial on Close) is never wedged. This is
// the multi-tick counterpart to the single-tick regression test above; it drives
// the seam on a fast ticker rather than the real 2-minute StartCleanupLoop.
func TestCleanupLoopSurvivesPanic(t *testing.T) {
	sm := createTestSessionManager(t)

	session := panicProbeSession()
	var hash [32]byte
	hash[0] = 0x0A
	registerSession(sm, hash, session)

	var mu sync.Mutex
	ticks := 0
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				recoverTick("ratchet.CleanupLoop", func() {
					mu.Lock()
					ticks++
					mu.Unlock()
					sm.CleanupExpiredSessions()
				})
			}
		}
	}()

	// Let several ticks panic and be recovered.
	time.Sleep(120 * time.Millisecond)
	close(stop)
	<-done

	mu.Lock()
	observed := ticks
	mu.Unlock()
	require.Greater(t, observed, 1, "the loop must have ticked more than once")

	// Every recovered tick must have released session.mu.
	require.True(t, session.mu.TryLock(),
		"session.mu must be free after recovered cleanup ticks (GN-009)")
	session.mu.Unlock()
}

// TestSilentSessionRestarts verifies that a session on which the peer has gone
// silent is replaced by a new one that the peer accepts.
func TestSilentSessionRestarts(t *testing.T) {
	alice, bob := createLinkedManagers(t)
	hash := types.SHA256(bob.ourPublicKey[:])
	send := func(text string) *[32]byte {
		msg, err := alice.EncryptGarlicMessage(hash, bob.ourPublicKey, mustBuildNSPayload(t, []byte(text)))
		require.NoError(t, err)
		_, _, peer, err := bob.DecryptGarlicMessage(msg)
		require.NoError(t, err)
		return peer
	}

	peer := send("open")
	require.NotNil(t, peer)
	nsr, err := bob.EncryptNewSessionReply(*peer, []byte("reply"))
	require.NoError(t, err)
	_, _, _, err = alice.DecryptGarlicMessage(nsr)
	require.NoError(t, err)
	require.Nil(t, send("existing session"))

	old := alice.sessions[hash]
	old.lastReceived = time.Now().Add(-peerSilenceTimeout - time.Second)
	require.Nil(t, send("too young to restart"))

	old.Established = time.Now().Add(-sessionReplaceAge - time.Second)
	bob.sessions[*peer].Established = old.Established
	assert.NotNil(t, send("new session"))
	assert.NotSame(t, old, alice.sessions[hash])
	for tag, session := range alice.tagIndex {
		assert.NotSame(t, old, session, "tag %x of the old session is still registered", tag)
	}
}

// TestNewSession_LateReply verifies that the reply to a New Session is read no
// matter how many were sent before or after it.
func TestNewSession_LateReply(t *testing.T) {
	for name, answered := range map[string]int{"first": 0, "tenth": 9, "last": 299} {
		t.Run(name, func(t *testing.T) {
			alice, bob := createLinkedManagers(t)
			destHash := types.SHA256(bob.ourPublicKey[:])

			var arrived []byte
			for i := 0; i < 300; i++ {
				msg, err := alice.EncryptGarlicMessage(destHash, bob.ourPublicKey, mustBuildNSPayload(t, []byte("hello")))
				require.NoError(t, err)
				if i == answered {
					arrived = msg
				}
			}

			_, _, sessionHash, err := bob.DecryptGarlicMessage(arrived)
			require.NoError(t, err)
			reply, err := bob.EncryptNewSessionReply(*sessionHash, []byte("reply"))
			require.NoError(t, err)
			got, _, _, err := alice.DecryptGarlicMessage(reply)
			require.NoError(t, err)
			assert.Equal(t, []byte("reply"), got)
		})
	}
}

// TestNewSession_PendingLimits verifies that only recent unanswered New Sessions
// are kept.
func TestNewSession_PendingLimits(t *testing.T) {
	alice, bob := createLinkedManagers(t)
	destHash := types.SHA256(bob.ourPublicKey[:])
	send := func() {
		_, err := alice.EncryptGarlicMessage(destHash, bob.ourPublicKey, mustBuildNSPayload(t, []byte("hello")))
		require.NoError(t, err)
	}

	for i := 0; i < maxPendingNS+10; i++ {
		send()
	}
	session := firstSession(t, alice)
	assert.Len(t, session.pendingNS, maxPendingNS)
	assertNSRTagIndexLen(t, alice, maxPendingNS*nsrTagsetMin)

	for i := range session.pendingNS {
		session.pendingNS[i].sentAt = time.Now().Add(-nsrPendingTimeout - time.Second)
	}
	send()
	assert.Len(t, session.pendingNS, 1)
	assertNSRTagIndexLen(t, alice, nsrTagsetMin)
}

// TestNewSessionReply_AfterFirst verifies that the replies following the first
// one are read, to any New Session, and leave the session as it is.
func TestNewSessionReply_AfterFirst(t *testing.T) {
	alice, bob := createLinkedManagers(t)
	_, laterBob := createLinkedManagers(t)
	laterBob.ourPrivateKey, laterBob.ourPublicKey = bob.ourPrivateKey, bob.ourPublicKey
	destHash := types.SHA256(bob.ourPublicKey[:])

	reply := func(from *SessionManager, text string) []byte {
		ns, err := alice.EncryptGarlicMessage(destHash, bob.ourPublicKey, mustBuildNSPayload(t, []byte("hello")))
		require.NoError(t, err)
		_, _, peer, err := from.DecryptGarlicMessage(ns)
		require.NoError(t, err)
		msg, err := from.EncryptNewSessionReply(*peer, []byte(text))
		require.NoError(t, err)
		return msg
	}
	read := func(msg []byte, want string) {
		got, _, _, err := alice.DecryptGarlicMessage(msg)
		require.NoError(t, err)
		assert.Equal(t, []byte(want), got)
	}

	first, second := reply(bob, "first"), reply(laterBob, "second")
	read(first, "first")
	read(second, "second")

	es, err := alice.EncryptGarlicMessage(destHash, bob.ourPublicKey, mustBuildNSPayload(t, []byte("existing")))
	require.NoError(t, err)
	_, _, peer, err := bob.DecryptGarlicMessage(es)
	require.NoError(t, err)
	assert.Nil(t, peer)
}

// TestNewSessionReply_Window verifies that reply tags stay registered ahead of a
// peer that keeps replying, and are dropped once the New Session is too old.
func TestNewSessionReply_Window(t *testing.T) {
	alice, bob := createLinkedManagers(t)
	destHash := types.SHA256(bob.ourPublicKey[:])
	ns, err := alice.EncryptGarlicMessage(destHash, bob.ourPublicKey, mustBuildNSPayload(t, []byte("hello")))
	require.NoError(t, err)
	_, _, peer, err := bob.DecryptGarlicMessage(ns)
	require.NoError(t, err)

	hs := bob.sessions[*peer].handshakeState
	for i := 0; i < 5*nsrTagsetMax; i++ {
		if i > 0 && i%nsrTagsetMax == 0 {
			hs.nsrTags.generated = 0 // other routers keep replying
		}
		msg, err := bob.EncryptNewSessionReply(*peer, []byte("reply"))
		require.NoError(t, err)
		if i%3 == 1 {
			continue // lost
		}
		_, _, _, err = alice.DecryptGarlicMessage(msg)
		require.NoError(t, err, "reply %d", i)
	}

	session := firstSession(t, alice)
	require.Len(t, session.pendingNS, 1)
	session.pendingNS[0].sentAt = time.Now().Add(-nsrPendingTimeout - time.Second)
	assert.Zero(t, alice.CleanupExpiredSessions())
	assertNSRTagIndexLen(t, alice, 0)
	assert.Empty(t, session.pendingNSRs)
}

// TestUnconfirmedSession_SurvivesLostMessages verifies that a peer that missed
// everything we sent after its reply can still read what follows, and that we use
// the session again once it answers.
func TestUnconfirmedSession_SurvivesLostMessages(t *testing.T) {
	alice, bob := createLinkedManagers(t)
	destHash, sessionHash := mustBootstrapSessionWithHash(t, alice, bob)
	bobPub, alicePub := bob.GetPublicKey(), alice.GetPublicKey()
	payload := mustBuildNSPayload(t, []byte("hello"))
	session := requireSessionByHash(t, alice, destHash)

	for range 2 * tagWindowMin {
		_, err := alice.EncryptGarlicMessage(destHash, bobPub, payload)
		require.NoError(t, err)
	}
	require.Less(t, session.MessageCounter, uint32(tagWindowMin))

	msg, err := alice.EncryptGarlicMessage(destHash, bobPub, payload)
	require.NoError(t, err)
	got, _, _, err := bob.DecryptGarlicMessage(msg)
	require.NoError(t, err)
	require.Equal(t, payload, got)

	session.lastSent = time.Now().Add(-unconfirmedInterval)
	mustExchangeES(t, alice, bob, destHash, bobPub, payload)
	mustExchangeES(t, bob, alice, sessionHash, alicePub, mustBuildNSReplyPayload(t, []byte("reply")))
	require.Same(t, session, requireSessionByHash(t, alice, destHash))
	for range 2 * tagWindowMin {
		mustExchangeES(t, alice, bob, destHash, bobPub, payload)
	}
}
