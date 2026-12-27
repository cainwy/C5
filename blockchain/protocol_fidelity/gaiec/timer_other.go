//go:build !windows

package gaiec

import "time"

func nowNS() int64 { return time.Now().UnixNano() }
