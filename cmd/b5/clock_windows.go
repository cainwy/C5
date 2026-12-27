package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var counter = kernel.NewProc("QueryPerformanceCounter")
var frequency = readCounter(kernel.NewProc("QueryPerformanceFrequency"))

func readCounter(p *syscall.LazyProc) int64 {
	var n int64
	if ok, _, err := p.Call(uintptr(unsafe.Pointer(&n))); ok == 0 {
		panic(err)
	}
	return n
}

func now() int64 {
	ticks := readCounter(counter)
	return ticks/frequency*1e9 + ticks%frequency*1e9/frequency
}

// PROCESS_MEMORY_COUNTERS uses SIZE_T after the first two DWORDs.
func peak() (uint64, error) {
	var c struct {
		Size, Faults       uint32
		PeakWorkingSetSize uintptr
		Other              [7]uintptr
	}
	c.Size = uint32(unsafe.Sizeof(c))
	h, _, _ := kernel.NewProc("GetCurrentProcess").Call()
	ok, _, err := syscall.NewLazyDLL("psapi.dll").NewProc("GetProcessMemoryInfo").Call(h, uintptr(unsafe.Pointer(&c)), uintptr(c.Size))
	if ok == 0 || c.PeakWorkingSetSize == 0 {
		return 0, fmt.Errorf("peak working set: %v", err)
	}
	return uint64(c.PeakWorkingSetSize), nil
}
