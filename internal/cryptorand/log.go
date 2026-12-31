package cryptorand

import (
	"github.com/go-i2p/go-noise/internal/logutil"
	"github.com/go-i2p/logger"
)

func flog(fn string, fields ...logger.Fields) *logger.Entry {
	return logutil.Entry("internal/cryptorand", fn, fields)
}
