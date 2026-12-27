# Delivery protocol — experiment artefact-R1

This source-only release is for research on dedicated test systems with synthetic inputs. Generate parameters, credentials and fixtures locally, then run the experiments. Keys, proof randomness and host load can affect byte counts and timings.

## Experiment map

Commands are under `blockchain/experiments/cmd/` except for `cmd/b5` at the repository root. The table uses the paper’s final figure numbers. Some command names predate the architecture figure.

| Paper | Command | Scope |
| --- | --- | --- |
| §6.1 | `b7fix` | Tampering, cross-task replay, resubmission with the same or a fresh proof, threshold subsets, 3 s delay and withholding |
| Fig. 2(a) | `local f2` | Local verification time for one C5 proof or eight chunk proofs |
| Fig. 2(b), Table 1 | `onchain -suite verification` | Per-transaction verification time at endorsing peers and total time for sequential submissions through confirmation |
| Fig. 3 | `local f3` | Scalar recovery time with three cooperating clients for each finite-field configuration |
| §6.2, group comparison | `groupbench` | Gai-3072 and Gai-EC with two cooperating clients, plus a separate C5 verification benchmark |
| Table 2 | `tab2` | Public verification and recovery bytes calculated from message fields |
| Fig. 4, Table 3 | `cmd/b5` | Constraint count, serialized proof size, setup time, proving time per server and peak process memory |
| Figs. 5 and 6 | `fig4`, `fig5` | Local recovery time and signed delivery bytes for up to 64 coordinates |
| §§6.2 and 6.5 | `onchain -suite traffic-ff`, `onchain -suite traffic-ec` | Paired bidirectional client–Gateway traffic with equal numbers of verification transactions |
| §6.5 | `onchain -suite complete` | Complete scalar tasks for C5 and EC-single, with measured stage times and estimated total latency |
| §6.2, Caliper | `onchain -suite caliper`, [workload](blockchain/caliper/benchmarks/benchmark-throughput-node22-headline.yaml) | Fixed-rate verification requests for registered tasks |

The core is in [internal/c5](internal/c5) and [internal/bottomc5](internal/bottomc5). The [bridge](blockchain/bridge), [registration and recovery flow](blockchain/fixflow), [Fabric code](blockchain/fabric) and [baselines](blockchain/protocol_fidelity) share a public task format where applicable. Keep both Go modules together. The `blockchain` module uses `replace c5full => ..`.

## Local experiments

The reference system used Windows 10 x64, an Intel Core i5-1035G1, 16 GB RAM, Go 1.25.7, gnark v0.15.0 and gnark-crypto v0.20.1. Groth16 runs over BLS12-381 with in-circuit secp256k1 emulation. Local timings use Windows high-resolution performance counters.

The experiments use `(n,f,t) = (3,1,2)`, `(5,2,3)` and `(9,4,5)`. Here `n` is the number of computation servers, `f` is the maximum number of corrupt servers, `t = f + 1` is the reconstruction threshold and `L` is the output dimension.

In PowerShell at the repository root, build both modules and compute the byte counts for Table 2 and Fig. 6. `-plan` previews the Fabric verification schedule without submitting transactions.

```powershell
$env:GOMAXPROCS = '4'
go build ./...
Set-Location blockchain
go build ./...
go run ./experiments/cmd/tab2
go run ./experiments/cmd/fig5
go run ./experiments/cmd/onchain -suite verification -plan
```

Stay in `blockchain/` and use fresh output directories. Run scalar setup once per parameter set. Keep the proving key and constraint system on the prover host. If parameters change, regenerate fixtures and rebuild the Fabric clients and chaincode.

```powershell
go run ./experiments/cmd/setupgen -L 1 -maskctx-len 507 -out artifacts/c5_l1_507
go run ./experiments/cmd/verifyctl fixture-c5 -task-id bc-c5-canonical-1 -out fixtures/c5_l1_507.json
New-Item -ItemType Directory -Path data/local
go run ./experiments/cmd/local f2 artifacts/c5_l1_507 fixtures/c5_l1_507.json data/local/proofs.json
go run ./experiments/cmd/local f3 data/local/scalar
go run ./experiments/cmd/groupbench -n 3 -f 1 -m 2 -sa-profile 3072 -seed fig2-sa-N-n3 -verify-reps 30 -recover-reps 5 -warmup 1 -recover-warmup 1
go run ./experiments/cmd/fig4 -reps 30
```

### Timing and statistics

- **Fig. 2(a).** For each scheme, run three warmups and 30 timed checks on the same fixture. Select formal `metric=proof` rows. Time commitment checks separately. Gai-1024 and Gai-3072 use the exponent range `P−1` and three clients. Both finite-field and elliptic-curve Gai implementations split each share into eight 32-bit chunks.
- **Fig. 3.** Recover from `t` deliveries, excluding lookup table preparation and network time. Both finite-field profiles use 256-bit subgroup orders. The driver checks modulus size before timing. At `n=9`, seed `fig2-sa-N-n9-candidate-003` gives the first valid 3072-bit profile. For each server count, pool the two sets of five C5 runs and report each finite-field profile’s five runs separately.
- **Group comparison.** Use three deliveries at `n=3`, two cooperating clients and a 256-bit subgroup order for Gai-3072. Keep these timings separate from Fig. 2(a). The Fabric tests cover EC-single with one receiver.
- **Table 2.** Count one auditor’s public verification bytes across `n` servers and the extra bytes to recover `t` shares. C5 uses `425n` and `69t` bytes, respectively, counting signatures and proofs only once. Gai recovery uses three clients.
- **Receiver costs.** Fig. 5 times local unmasking and reconstruction once deliveries are ready. Fig. 6 counts `t × (4 + 33 + 32L + 64)` bytes, including signatures and excluding proofs already fetched. Only these two tests cover the full range `L = 1, 2, 4, 8, 16, 32, 64`.

Figures 2, 3 and 5 show medians with min–max error bars. Repeated checks on one input measure timing variation.

## Per-coordinate and vector proofs

Run [cmd/b5](cmd/b5) from the repository root on Windows. B1 (`PerCoordinate`) reuses a scalar circuit for one proof per coordinate. B2 (`Vector`) produces one proof for the whole vector.

Both modes use the same **b5 scalar parameters** at `L=1`. B1 reuses them for all `L`. The b5 parameter manifest differs from the Fabric manifest.

```powershell
$env:GOMAXPROCS = '4'
go build -o bin/b5.exe ./cmd/b5
# Shared scalar setup. Repeat compile and setup in separate directories for Vector widths 2, 4 and 8.
./bin/b5.exe -stage compile -l 1 -mode Vector -out data/cc1
./bin/b5.exe -stage setup -l 1 -mode Vector -params data/cc1/params -out data/key1
./bin/b5.exe -stage delivery -l 1 -mode PerCoordinate -servers 2 -seed B52-L1-n2 -params data/key1/params -out data/L1-B1
./bin/b5.exe -stage verify -l 1 -mode PerCoordinate -servers 2 -seed B52-L1-n2 -params data/key1/params -bundle data/L1-B1/bundle.json -out data/L1-B1-check
```

| Output dimension L | Runs per mode and dimension | Pairing and memory |
| --- | --- | --- |
| 1, 2 | One two-server `delivery` and one single-server `prove` | Seeds `B52-L{L}-n2` and `B52-L{L}-n1`, respectively. Use Go’s default memory settings. |
| 4, 8 | Five paired two-server `delivery` trials | Both modes use `R261222231316-L{L}-P{i}` for pair `i` (1–5). Run B1 first in odd pairs and B2 first in even pairs. Set `$env:GOMEMLIMIT = '4096MiB'`. |

Set `-l` to the output dimension and use `-servers 1` for `prove`. B1 uses `data/key1/params` and B2 uses `data/key{L}/params`. Verify bundles in a separate process with the same seed, mode, parameters and dimension. Compare all recovered coordinates across modes.

Allow several GB of disk space per large setup. Go’s memory limit is soft. At `L=8`, setup began with at least 9,920 MiB each of free physical memory and system commit headroom.

### Resource measurements

- Count constraints and serialized proof bytes per server.
- Sum `ProveNS` across coordinates for each server, then take the median across samples.
- Record `LoadProvePeakBytes` once per process and divide by 1,048,576 for MiB. For each mode, collect 3 proving and 2 memory samples at each of `L=1` and `L=2`, and 10 and 5, respectively, at each of `L=4` and `L=8`.
- Report `TimingNS.setup` separately. For each local delivery estimate, replace the sequential generation time in the measured total with the longer of the two server generation times.

## Fabric experiments

Use a dedicated WSL2 environment with Fabric 2.5.7, a matching `fabric-samples` test network, peer and configuration tools, Docker with Compose, Bash, jq, OpenSSL, Go 1.25.7 and the Fabric Gateway Go client v1.8.0.

Before measuring, check that the network has two organizations with one peer each, an AND policy requiring both endorsements, one Raft orderer, LevelDB and a 2 s batch timeout.

Place a fresh checkout with `bin`, `config` and `test-network` in `blockchain/third_party/fabric-samples`. Use the scalar setup above. In WSL, run `-plan` from `blockchain/` first. Live runs submit transactions and need fresh output paths.

```bash
export GOMAXPROCS=4 GOMEMLIMIT=4900MiB
go run ./experiments/cmd/onchain -suite complete -plan
bash fabric/network/up.sh
../bin/b7fix -samples third_party/fabric-samples -artifacts artifacts/c5_l1_507 -tag "test-$(date +%s)"
../bin/onchain -suite verification -out data/verification
../bin/onchain -suite complete -out data/complete
```

The [deployment script](blockchain/fabric/network/up.sh) binds the verification key digest and a fresh 17-byte channel ID to the clients and chaincode at build time. Registration checks the pinned Org1 User1 certificate digest. The Docker build context contains only the chaincode executable, public verification key and manifest.

The driver runs the paper’s configurations and records new measurements. It omits process monitoring, parallel comparisons and packet capture. Use the matching binaries in `../bin` and a fresh network for each independent series.

### Functional checks

At `n=3` and `t=2`, check that the contract rejects tampering, cross-task replay and duplicate submissions by the same server, including those with a fresh proof.

Withhold the third delivery and delay the second by 3 s. Recovery should fail with one valid delivery and succeed with two. Then submit the third and confirm that different valid subsets recover the same output.

### Verification transactions

Select `job.Phase=formal` rows in `rows.jsonl`. C5 submits `t` verification transactions. Run Gai-3072 separately with `n` and `t` transactions, two cooperating clients and the exponent range `P−1`. Gai-1024 submits `n` transactions at `n=3`. Finite-field timings start with output-stage fixtures and exclude private-input computation.

- **Fig. 2(b).** For each valid transaction, match both successful endorsements by `tx_id` in the chaincode container logs and take the larger `verify_core_ns`. Use the `n`-transaction runs for Gai. At `n=3`, this yields 20 C5 observations and 30 per Gai profile.
- **Table 1.** `verification_ns` measures the time from the first verification submission to the last valid confirmation, including ordering, confirmation waits and gaps between calls. Take medians over 10, 5 and 5 trials at `n=3, 5, 9`, respectively.

### Complete tasks

Run five formal trials per scheme and server count. Both schemes use the first `t` servers, one receiver, `L=1` and `t` valid verification transactions. C5 adds three writes for identity enrolment, task registration and finalization. EC-single adds one registration write. The 30 tasks total 100 verification transactions and 60 other writes.

The driver generates deliveries sequentially on one host. **Total task latency is an estimate** based on the per-server generation times in `raw.timing_ns`.

`estimated_task_ns = full_response − proof_generation + max(generation_server_i)`

The model assumes simultaneous starts, dedicated resources equivalent to those of a single-server run and no added transmission delay. Report arithmetic means for each measured stage and the estimated total by scheme and server count.

Receiver time covers retrieval, local reverification and recovery. Use `receiver_all` for C5. For EC-single, sum `accepted_query`, `receiver_fetch`, `receiver_reverify` and `receiver_recovery`.

### Traffic measurements

```bash
../bin/onchain -suite traffic-ff -out data/traffic-ff
../bin/onchain -suite traffic-ec -out data/traffic-ec
```

Run each suite separately on a warmed Org1 Gateway connection, with one smoke-test pair per suite and one warmup pair per server count. A is C5. B is Gai-3072 for `traffic-ff` and EC-single for `traffic-ec`.

| Servers n | Formal pairs per suite | Execution order |
| --- | ---: | --- |
| 3 | 5 | AB, BA, AB, BA, AB |
| 5 | 2 | AB, BA |
| 9 | 3 | BA, AB, BA |

These trials measure traffic only. Each pair uses identical inputs, the first `t` servers and `t` verification transactions per scheme. A runs first in AB and B runs first in BA.

The driver pauses before each pair and logs per-call Unix timestamps in nanoseconds and response lengths. On the dedicated local network, capture only the warmed client–Gateway TCP connection in both directions with an external tool. Start before pressing Enter and stop after the pair finishes.

Use full frames, nanosecond timestamps and original frame lengths on loopback. Discard captures with drops, truncation, unrelated connections, incorrect results or failed commits. Keep raw captures local.

1. **Measurement windows.** Measure verification from the first verification call to the final valid confirmation and retrieval from the accepted-index query to the last accepted record. Include the C5 `ReadC5(final)` request and response in retrieval. Both windows use `[BeginNS, EndNS)` and include gaps between calls and protocol overhead.
2. **Traffic reduction.** For each window, sum uplink and downlink frame lengths for each scheme to get `bytes_A` and `bytes_B`. Compute `100 × (1 − bytes_A / bytes_B)` per pair, then take the median by server count. Table 2 field sizes and JSON lengths cannot substitute for frame lengths.
3. **Application responses.** At `n=3`, use `index_and_records_bytes` from formal `traffic-ff` rows. It counts the index response and two accepted record responses, excluding the extra final state read and transport headers.
