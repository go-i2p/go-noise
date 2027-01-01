package noise

import (
	"github.com/go-i2p/go-noise/internal/logutil"
	"github.com/go-i2p/logger"
)

var log = logger.GetGoI2PLogger()

func flog(fn string, fields ...logger.Fields) *logger.Entry {
	return logutil.Entry("noise", fn, fields)
}
