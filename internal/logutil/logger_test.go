package logutil

import (
	"io"
	"testing"

	"github.com/go-i2p/logger"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func flog(fn string, fields ...logger.Fields) *logger.Entry {
	return Entry("testpkg", fn, fields)
}

// capture sets the level of the shared logger and records what is logged.
func capture(t *testing.T, level logger.Level) *test.Hook {
	t.Helper()
	log := logger.GetGoI2PLogger()
	oldLevel, oldOut := log.GetLevel(), log.Out
	hook := &test.Hook{}
	oldHooks := log.ReplaceHooks(logrus.LevelHooks{})
	log.AddHook(hook)
	log.SetOutput(io.Discard)
	log.SetLevel(level)
	t.Cleanup(func() {
		log.SetLevel(oldLevel)
		log.SetOutput(oldOut)
		log.ReplaceHooks(oldHooks)
	})
	return hook
}

func TestEntry_Fields(t *testing.T) {
	tests := []struct {
		name  string
		entry func() *logger.Entry
		want  logrus.Fields
	}{
		{"no fields", func() *logger.Entry { return flog("Fn") }, logrus.Fields{"pkg": "testpkg", "func": "Fn"}},
		{"nil map", func() *logger.Entry { return flog("Fn", nil) }, logrus.Fields{"pkg": "testpkg", "func": "Fn"}},
		{
			"caller overrides names",
			func() *logger.Entry { return flog("Fn", logger.Fields{"n": 1, "pkg": "other"}) },
			logrus.Fields{"pkg": "other", "func": "Fn", "n": 1},
		},
		{
			"only the first map is used",
			func() *logger.Entry { return flog("Fn", logger.Fields{"first": "a"}, logger.Fields{"second": "b"}) },
			logrus.Fields{"pkg": "testpkg", "func": "Fn", "first": "a"},
		},
		{
			"chained",
			func() *logger.Entry { return flog("Fn", logger.Fields{"n": 1}).WithError(io.EOF).WithField("m", 2) },
			logrus.Fields{"pkg": "testpkg", "func": "Fn", "n": 1, "error": io.EOF, "m": 2},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hook := capture(t, logger.DebugLevel)
			tt.entry().Debug("message")
			require.Len(t, hook.AllEntries(), 1)
			assert.Equal(t, tt.want, hook.LastEntry().Data)
			assert.Equal(t, "message", hook.LastEntry().Message)
		})
	}
}

// TestEntry_LevelChange verifies that the level counts at the time of the call,
// so logging can be turned on and off while the router runs.
func TestEntry_LevelChange(t *testing.T) {
	hook := capture(t, logger.PanicLevel)
	log := logger.GetGoI2PLogger()
	logAll := func() {
		flog("Fn", logger.Fields{"n": 1}).Debug("debug")
		flog("Fn", logger.Fields{"n": 1}).Warn("warn")
		flog("Fn", logger.Fields{"n": 1}).Error("error")
	}
	for _, tt := range []struct {
		level logger.Level
		want  int
	}{
		{logger.PanicLevel, 0},
		{logger.DebugLevel, 3},
		{logger.FatalLevel, 0},
		{logger.ErrorLevel, 1},
		{logger.WarnLevel, 2},
	} {
		hook.Reset()
		log.SetLevel(tt.level)
		logAll()
		require.Len(t, hook.AllEntries(), tt.want, "level %v", tt.level)
		for _, e := range hook.AllEntries() {
			assert.Equal(t, logrus.Fields{"pkg": "testpkg", "func": "Fn", "n": 1}, e.Data)
		}
	}
}

func TestEntry_DisabledDoesNotAllocate(t *testing.T) {
	capture(t, logger.PanicLevel)
	assert.Zero(t, testing.AllocsPerRun(100, func() {
		flog("Fn", logger.Fields{"a": "x", "b": true}).Debug("message")
	}))
}

func TestEnabled(t *testing.T) {
	capture(t, logger.DebugLevel)
	assert.True(t, Enabled(logger.ErrorLevel))
	assert.True(t, Enabled(logger.DebugLevel))
	assert.False(t, Enabled(logger.TraceLevel))
}
