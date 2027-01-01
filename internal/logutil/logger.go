// Package logutil provides shared logger utilities for all go-noise packages.
package logutil

import "github.com/go-i2p/logger"

// disabled is the shared entry without fields that Entry returns while neither
// errors nor anything below them are logged.
var disabled = logger.GetGoI2PLogger().WithFields(logger.Fields{})

// Enabled reports whether messages of the given level are logged right now. Use
// it where the arguments of a log call are costly and the call runs per packet.
func Enabled(level logger.Level) bool {
	return logger.GetGoI2PLogger().GetLevel() >= level
}

// Entry returns a log entry with the package name, the function name and the
// first map of fields. Any additional maps are ignored. A caller's "pkg" or
// "func" field overrides the name.
//
// Wrap it in a function, not in a function variable: a map passed through a
// variable always goes to the heap, logged or not.
func Entry(pkgName, fn string, fields []logger.Fields) *logger.Entry {
	if !Enabled(logger.ErrorLevel) {
		return disabled
	}
	f := logger.Fields{"pkg": pkgName, "func": fn}
	if len(fields) > 0 {
		for k, v := range fields[0] {
			f[k] = v
		}
	}
	return logger.GetGoI2PLogger().WithFields(f)
}
