// Command b5 measures one isolated, serial C5 experiment per invocation.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

const (
	vector  = "Vector"
	scalar  = "PerCoordinate"
	maskLen = 507
)

type config struct {
	Stage, Mode, Seed, Params, Bundle, Out string
	L, Servers                             int
}

func (c config) width() int {
	if c.Mode == scalar {
		return 1
	}
	return c.L
}

type report struct {
	config
	Schema, Status, Error, GoVersion, StartedUTC                    string
	PID, GOMAXPROCS, CircuitL, MaskCtxBytes, Constraints            int
	CompileCalls, SetupCalls, ProofCount, VerifiedCount, ProofBytes int
	TotalConstraints                                                int64
	PeakWorkingSetBytes                                             uint64
	PeakWorkingSetMiB                                               float64
	LoadProvePeakBytes                                              uint64
	TimingNS                                                        map[string]int64
	ParameterInfo                                                   manifest
	ParentAlpha, ReceiverPK                                         string
	Proofs                                                          []measurement
	RecoveredHex                                                    []string
}

func (r *report) elapsed(name string, t int64) { r.TimingNS[name] += now() - t }

func save(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Close())
}

func main() {
	var c config
	flag.StringVar(&c.Stage, "stage", "", "compile | setup | prepare | load | witness | prove | verify | delivery")
	flag.StringVar(&c.Mode, "mode", vector, "Vector | PerCoordinate")
	flag.IntVar(&c.L, "l", 1, "logical vector dimension: 1,2,4,8")
	flag.IntVar(&c.Servers, "servers", 2, "1 for a single-server proof batch or 2 for recovery")
	flag.StringVar(&c.Seed, "seed", "b5-smoke", "paired synthetic output fixture ID")
	flag.StringVar(&c.Params, "params", "", "read-only input parameter directory")
	flag.StringVar(&c.Bundle, "bundle", "", "public bundle.json for verify")
	flag.StringVar(&c.Out, "out", "", "new result directory (must not exist)")
	child := flag.Bool("worker", false, "internal isolated worker")
	flag.Parse()
	if flag.NArg() != 0 || c.Out == "" || c.Stage == "" || (c.Mode != scalar && c.Mode != vector) ||
		(c.L != 1 && c.L != 2 && c.L != 4 && c.L != 8) || c.Servers < 1 || c.Servers > 2 ||
		(c.Stage == "delivery" && c.Servers != 2) || c.Seed == "" || runtime.GOOS != "windows" {
		flag.Usage()
		os.Exit(2)
	}
	if *child {
		runtime.GOMAXPROCS(4)
		r := report{config: c, Schema: "B5-v1", GoVersion: runtime.Version(), StartedUTC: time.Now().UTC().Format(time.RFC3339Nano),
			PID: os.Getpid(), GOMAXPROCS: runtime.GOMAXPROCS(0), CircuitL: c.width(), MaskCtxBytes: maskLen, TimingNS: map[string]int64{}}
		t := now()
		err := r.run()
		r.elapsed("worker", t)
		mem, e := peak()
		err = errors.Join(err, e)
		r.PeakWorkingSetBytes = mem
		r.PeakWorkingSetMiB = float64(mem) / (1 << 20)
		r.Status = "PASS"
		if err != nil {
			r.Status = "FAIL"
			r.Error = err.Error()
		}
		if e = save(filepath.Join(c.Out, "result.json"), r); e != nil {
			panic(e)
		}
		fmt.Printf("%s %s L=%d %s proofs=%d verified=%d peak=%.2f MiB %s\n", r.Status, c.Mode, c.L, c.Stage, r.ProofCount, r.VerifiedCount, r.PeakWorkingSetMiB, r.Error)
		if err != nil {
			os.Exit(1)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.Out), 0755); err != nil {
		panic(err)
	}
	if err := os.Mkdir(c.Out, 0755); err != nil {
		panic(err)
	}
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	cmd := exec.Command(exe, append([]string{"-worker"}, os.Args[1:]...)...)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=4")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	t := time.Now()
	err = cmd.Run()
	if cmd.ProcessState == nil {
		panic(err)
	}
	if e := save(filepath.Join(c.Out, "process.json"), map[string]any{
		"parent_pid": os.Getpid(), "worker_pid": cmd.ProcessState.Pid(), "exit_code": cmd.ProcessState.ExitCode(),
		"elapsed_ns": time.Since(t).Nanoseconds(), "args": os.Args[1:],
	}); e != nil {
		panic(e)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
