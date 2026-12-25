package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-i2p/go-noise/internal/testri"
	"github.com/stretchr/testify/require"
)

// savedTokenPair is an initiator that dials a responder which requires tokens.
type savedTokenPair struct {
	initiator, responder *SSU2Listener
	peer                 *net.UDPAddr
	newDialConfig        func() *SSU2Config
}

func newSavedTokenPair(t *testing.T) *savedTokenPair {
	t.Helper()
	listen := func(static, intro []byte) *SSU2Listener {
		cfg, err := NewSSU2Config(generateRandomHash(), false)
		require.NoError(t, err)
		cfg.WithStaticKey(static)
		cfg.IntroKey = intro
		cfg.RequireRetry, cfg.FirstSightRequired = true, false
		l, err := ListenSSU2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, cfg)
		require.NoError(t, err)
		t.Cleanup(func() { l.Close() })
		return l
	}
	aliceStatic, aliceIntro := randomKey(t), randomKey(t)
	bobStatic, bobIntro := randomKey(t), randomKey(t)
	alice, bob := listen(aliceStatic, aliceIntro), listen(bobStatic, bobIntro)

	go func() {
		for {
			c, err := bob.Accept()
			if err != nil {
				return
			}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				c.(*SSU2Conn).Handshake(ctx)
			}()
		}
	}()

	ri := testri.New(t, &testri.Options{
		StaticKey: mustDerivePublic(t, aliceStatic), IntroKey: aliceIntro, Host: "127.0.0.1",
	})
	return &savedTokenPair{
		initiator: alice, responder: bob, peer: bob.localUDPAddress(),
		newDialConfig: func() *SSU2Config {
			cfg, err := NewSSU2Config(alice.config.Load().RouterHash, true)
			require.NoError(t, err)
			cfg.WithStaticKey(aliceStatic).WithRemoteStaticKey(mustDerivePublic(t, bobStatic))
			cfg.WithRemoteRouterHash(bob.config.Load().RouterHash)
			cfg.IntroKey, cfg.RemoteIntroKey = aliceIntro, bobIntro
			cfg.ConnectionID, err = GenerateConnectionID()
			require.NoError(t, err)
			return cfg.WithLocalRouterInfo(ri.Bytes)
		},
	}
}

func (p *savedTokenPair) dial(t *testing.T, cfg *SSU2Config) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := p.initiator.DialSSU2ViaListener(ctx, p.peer, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { conn.CloseImmediate() })
}

// TestDial_UnknownTokenCompletesHandshake verifies that a peer with a token we
// don't know, for example from before a restart, can still connect.
func TestDial_UnknownTokenCompletesHandshake(t *testing.T) {
	p := newSavedTokenPair(t)
	cfg := p.newDialConfig()
	cfg.SessionTokens = p.initiator.sessionTokens
	require.NoError(t, cfg.SessionTokens.Save(p.initiator.localUDPAddress(), p.peer, []byte("oldtoken"), time.Now().Add(time.Hour)))

	p.dial(t, cfg)
}

// TestDial_ReusesSavedToken verifies that a token from one connection is used for
// the next one, and only once.
func TestDial_ReusesSavedToken(t *testing.T) {
	p := newSavedTokenPair(t)
	saved := func() []byte {
		token, _ := p.initiator.sessionTokens.Get(p.initiator.localUDPAddress(), p.peer)
		return token
	}

	p.dial(t, p.newDialConfig())
	require.Eventually(t, func() bool { return saved() != nil }, 5*time.Second, 10*time.Millisecond)
	first := saved()
	require.True(t, p.responder.tokenCache.ValidateToken(first, p.initiator.localUDPAddress(), p.peer))

	p.dial(t, p.newDialConfig())
	require.False(t, p.responder.tokenCache.ValidateToken(first, p.initiator.localUDPAddress(), p.peer))
	require.Eventually(t, func() bool { return saved() != nil }, 5*time.Second, 10*time.Millisecond)
	require.NotEqual(t, first, saved())
}
