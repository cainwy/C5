//go:build !windows

package sapaper

import "time"

func nowNSLocal() int64 { return time.Now().UnixNano() }
