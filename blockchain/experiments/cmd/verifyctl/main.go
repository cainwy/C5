// Command verifyctl prepares C5 deliveries for the local verification experiments.
package main

import (
	"flag"
	"fmt"
	"math/big"
	"os"
	"time"

	"c5full/blockchain/bridge"
	"c5full/blockchain/tests/harness"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: verifyctl fixture-c5 [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "fixture-c5":
		cmdFixtureC5(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}

func cmdFixtureC5(args []string) {
	fs := flag.NewFlagSet("fixture-c5", flag.ExitOnError)
	artifacts := fs.String("artifacts", "./artifacts/c5_l1_507", "setup artifact directory (needs pk.bin)")
	out := fs.String("out", "./fixtures/c5_l1_507.json", "output fixture path")
	taskID := fs.String("task-id", "c5-canonical-1", "task id")
	n := fs.Int("n", 3, "server count")
	f := fs.Int("f", 1, "fault tolerance")
	l := fs.Int("l", 1, "output dimension")
	seed := fs.String("seed", "c5-canonical-v1", "deterministic fixture seed")
	_ = fs.Parse(args)

	t0 := time.Now()
	prover, m, err := bridge.LoadFullProverFromDir(*artifacts)
	if err != nil {
		fail("load prover (pk.bin is needed, prover host only): %v", err)
	}
	if m.Constraints != 891908 || m.L != 1 || m.MaskCtxLen != 507 {
		fail("canonical profile drift: L=%d maskctx=%d constraints=%d", m.L, m.MaskCtxLen, m.Constraints)
	}
	x := big.NewInt(0x1234567)
	y := big.NewInt(0x89abcde)
	fx, prov, err := harness.BuildC5FixtureFromBottomMPC(prover, *artifacts, *taskID, *n, *f, *l, x, y, *seed)
	if err != nil {
		fail("build fixture from MPC: %v", err)
	}
	if err := fx.Save(*out); err != nil {
		fail("save fixture: %v", err)
	}
	fmt.Printf("FIXTURE_C5_OK task=%s deliveries=%d payload_bytes=%d proof_bytes=%d vk_hash=%s out=%s\n",
		fx.TaskID, len(fx.Deliveries), fx.Deliveries[0].PayloadBytes, fx.Deliveries[0].ProofBytes, fx.VKHash, *out)
	fmt.Printf("maskctx_len=%d constraints=%d tau_len=%d alpha=%s build_ns=%d\n",
		fx.MaskCtxLen, fx.Constraints, prov.TauLen, prov.AlphaHex, time.Since(t0).Nanoseconds())
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "VERIFYCTL_FAILED: "+format+"\n", a...)
	os.Exit(1)
}
