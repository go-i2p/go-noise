package ntcp2

import (
	"testing"

	"github.com/go-i2p/logger"
	"github.com/stretchr/testify/assert"
)

// TestFlog_DisabledDoesNotAllocate guards the per-packet log calls: their fields
// must stay on the stack while logging is off.
func TestFlog_DisabledDoesNotAllocate(t *testing.T) {
	log := logger.GetGoI2PLogger()
	old := log.GetLevel()
	log.SetLevel(logger.PanicLevel)
	defer log.SetLevel(old)
	assert.Zero(t, testing.AllocsPerRun(100, func() {
		flog("Fn", logger.Fields{"a": "x", "b": true}).Debug("message")
	}))
}
