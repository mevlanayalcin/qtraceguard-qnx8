# From process creation to final exit

A clean 12-request burst can hide a slow launch or a long wait for a worker to exit. We started the recorder **before** launching the sensor and kept it running until **after** all four processes disappeared. The new `--resident lifecycle` mode finishes both bursts and checks the telemetry count before shutdown.

## Replay the experiment

Run `make verify-lifecycle` from a Linux checkout with a C11 compiler, Make and Python 3.10+. This uses the checked-in [kernel traces and measurements](../samples/lifecycle) and the [existing policy](../qemu/sla_policy.json). No QNX installation, VM, network access or idle helpers are needed for replay.

Each row reports the original run. A FAIL in the SLA column means the workload missed a limit. The replay command succeeds only when the captured outcomes and measurements match the manifest. To inspect an individual trace, run

```sh
build/qtraceguard check-sla samples/lifecycle/active/02-lifecycle.kev \
    --policy qemu/sla_policy.json --focus qtg --no-markers
```

## The cost of waiting for a recorder

The earlier split mode intentionally gave an external recorder time to attach and stop. It waited 5 ms after setup, 240 ms between bursts and 1,200 ms before stopping the workers. That last pause accounts for most of the apparent improvement in elapsed time. These are application measurements within a running guest. They exclude guest boot and the cost of starting a VM.

In the new mode, the launcher can use either CPU during fork and exec. It skips the synchronous startup banner on the serial console. After all three children register, the sensor joins the planner and actuator on CPU 0. Telemetry runs on CPU 1. The first synchronous request can queue while a worker validates the configuration. No artificial startup sleep is necessary.

After each group of up to 12 requests and at each burst boundary, telemetry reports how many pulses it has processed over its existing connection to the sensor. The sensor checks the kernel sender PID, both message lengths and the exact count. A missing, malformed or out-of-sequence notification fails the run. This bounds queued work even when `--iters` exceeds 12. The sensor still sends both stop requests, the actuator sends the final authenticated pulse and the parent checks every child exit. The original `--resident shared`, `--resident split` and seeded fault modes remain available.

## Results on QNX OS 8.0 x86_64 under KVM

We compared [the previous split workload](https://github.com/mevlanayalcin/qtraceguard-qnx8/tree/3b8b9ef9ec3896de2f3e042fa65ed0b031d36994) with the new lifecycle mode. Each boot used a fixed order of split, lifecycle, lifecycle, split, split, lifecycle. The table shows **medians of three** in milliseconds. Every run completed 24 requests.

| Host profile | Mode | Startup | Shutdown | Total | Full-policy passes |
| --- | --- | ---: | ---: | ---: | ---: |
| Active siblings | Split | 11.435 | 1201.976 | 1456.739 | 0/3 |
| Active siblings | Lifecycle | **5.016** | **5.046** | **16.524** | **3/3** |
| Default idle | Split | 19.369 | 1205.219 | 1468.057 | 0/3 |
| Default idle | Lifecycle | 11.211 | 5.213 | 22.893 | 2/3 |
| Preallocated RAM | Split | 18.411 | 1205.155 | 1467.352 | 0/3 |
| Preallocated RAM | Lifecycle | 11.795 | 5.281 | 23.723 | 2/3 |

**Elapsed time and scheduling latency answer different questions.** In the active profile, the largest lifecycle dispatch p99 was 48.53 µs, the longest ready-to-running wait was 127.03 µs and the longest measured IPC round trip was 970.09 µs. The corresponding limits remain 150, 250 and 2,000 µs. The slowest lifecycle capture with default idle reached 276.59 µs for maximum dispatch. Preallocating guest RAM still left one miss at 305.90 µs with a p99 of 153.65 µs.

All three profiles use the same Xeon 6767P host, QEMU 8.2.2, KVM, two vCPUs, the Skylake-Client CPU model and 1 GiB of guest RAM. We pinned the two vCPU threads and the QEMU main thread to three distinct physical cores on one NUMA node. Guest networking was off. The default profile uses ordinary host idling. The preallocated profile adds `-mem-prealloc`.

In the active profile only, we ran a low-priority Linux `SCHED_IDLE` loop executing the x86 PAUSE instruction on the SMT sibling of each of those three host threads. The loops ran during **both** versions and stopped after the six captures. This consumes extra host CPU and power and can affect scheduling. It is a controlled experiment on selected cores. No host power settings or guest timing rules changed. Three successes give limited evidence about that setup. They establish no bound for other hosts or physical QNX boards.

## Software emulation check

We repeated the same six-run order in a separate two-vCPU QEMU TCG guest on a different host. Use each host's own controls for comparisons. Median startup fell from 71.020 to 58.675 ms, shutdown from 1212.432 to 11.673 ms and full lifetime from 1531.885 to 80.257 ms. **Both modes missed the timing policy in all three TCG trials.** In an earlier two-run pilot, startup actually increased from 65.467 to 72.018 ms. The six-run set in `tcg/` is the fixed-order comparison. The pilot is outside it.

## Reading the boundaries

- Startup spans the sensor's kernel `PROCCREATE` event to the first request marker, including loading, registration and setup.
- Shutdown begins at the first kernel reply to the sensor after request marker 23 and ends at the sensor's `PROCDESTROY`. This includes draining telemetry, stopping workers, collecting exit statuses, cleanup and the final console output.
- Total spans sensor creation to destruction. It includes both bursts and the interval between them. These three columns describe wall time in the guest. The SLA applies to the entire recording with `--focus qtg`, including setup and exit.
- The replay requires the four distinct process IDs, their creation and destruction events, all 24 request markers in order, the interprocess message counts and 25 delivered telemetry pulses including the stop. It checks that the recording extends past the last exit and rejects dropped events or incomplete analysis. Markers locate the elapsed-time boundaries. The verifier also runs the SLA independently with `--no-markers`.

We checked the guest and host checksums. For all 24 files we compared the binary analysis with the QNX SDP 8.0 `traceprinter -n` text path. Verdicts, dispatch and IPC sample counts, dispatch p99, maximum dispatch and maximum IPC times matched in both modes. The SHA-256 values identify the binaries, policy and raw captures. The target binaries and OS image are not bundled.

In separate native checks we also ran 1, 13, 25 and 99 requests per burst. The sensor completed 2, 26, 50 and 198 calls respectively. In two temporary fault builds we sent the wrong count and suppressed the notification. Each run stopped after 12 of 24 calls with exit 1. No fault build is part of this release.

## Make a new recording

Build the workload with `make qnx-x86_64` in a QNX SDP 8.0 environment. Copy the target binary and `tracelogger` to a private executable directory on the running instrumented guest. Use an absolute directory name in `STAGE`. Run as a guest user with the required tracing and scheduling privileges. Give the executable its sensor alias so the same four process names enter the focus filter. Set `CAPTURE` to a fresh file path inside a private directory on guest shared memory.

```sh
cd "$STAGE" || exit 1
ln -s "$STAGE/qtg-resmgr-node" "$STAGE/qtg_sensor_rm" || exit 1
"$STAGE/tracelogger" -w -s 2 -n 96 -f "$CAPTURE" &
logger=$!
sleep 0.08
"$STAGE/qtg_sensor_rm" --scenario prio-inversion --iters 12 --resident lifecycle
status=$?
wait "$logger" || exit 1
test "$status" = 0 || exit 1
cksum "$CAPTURE"
```

Repeat in a second private directory with the previous binary and `--resident split` as the control. Verify the checksum after transfer. The recorder start delay and two-second duration are outside the measured application lifetime. On slower systems verify that all process boundaries were captured before comparing runs.
