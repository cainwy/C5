//go:build !windows

package main

import "time"

func nowNSB4() int64 { return time.Now().UnixNano() }
