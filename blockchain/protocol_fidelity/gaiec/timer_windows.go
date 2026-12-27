//go:build windows

package gaiec

import (
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	qpcOnce sync.Once
	qpcProc *syscall.Proc
	qpcFreq float64
)

func initQPC() {
	k32, err := syscall.LoadDLL("kernel32.dll")
	if err != nil {
		return
	}
	p, err := k32.FindProc("QueryPerformanceCounter")
	if err != nil {
		return
	}
	f, err := k32.FindProc("QueryPerformanceFrequency")
	if err != nil {
		return
	}
	var freq int64
	r1, _, _ := f.Call(uintptr(unsafe.Pointer(&freq)))
	if r1 == 0 || freq <= 0 {
		return
	}
	qpcProc = p
	qpcFreq = float64(freq)
}

// nowNS returns a monotonic nanosecond timestamp using QPC when available.
func nowNS() int64 {
	qpcOnce.Do(initQPC)
	if qpcProc == nil || qpcFreq <= 0 {
		return time.Now().UnixNano()
	}
	var c int64
	qpcProc.Call(uintptr(unsafe.Pointer(&c)))
	return int64(float64(c) / qpcFreq * 1e9)
}
