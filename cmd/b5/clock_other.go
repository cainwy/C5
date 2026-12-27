//go:build !windows

package main

import (
	"errors"
	"time"
)

var start = time.Now()

func now() int64 { return time.Since(start).Nanoseconds() }
func peak() (uint64, error) {
	return 0, errors.New("B5 measurement requires Windows PeakWorkingSetSize")
}
