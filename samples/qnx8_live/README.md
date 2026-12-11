# Bundled Live Multi-Process QNX OS 8.0 Kernel Trace Captures (Clean-Room Telemetry)

These **5 binary `.kev` files** were recorded directly from a live instrumented **QNX OS 8.0 kernel** (`QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc`, `procnto-smp-instr`, 4 vCPU KVM) using `tracelogger -w -s 1 -n 48` against our MIT-licensed multi-process `qtg-resmgr-node` workload (`qtg_sensor_rm`, `qtg_planner_rm`, `qtg_actuator_rm`, `qtg_telemetry_bg`, plus `/dev/qtg_sensor` `resmgr_attach`).

They contain **zero proprietary QNX SDK headers, binaries, or OS images** — only clean-room runtime kernel trace telemetry (0 dropped buffers, 0 trailing bytes, 0 incomplete combine records) so any reviewer or CI runner can verify QTraceGuard on genuine multi-process QNX OS 8.0 binary traces in seconds without needing QNX SDP installed.

## Verify the recordings

Run from the project root.

```bash
make replay
```

Open `out/replay/index.html` for the ten reports. The adjacent `evidence.json` records each command, SHA-256, byte count, exit status and finding. Run `make verify-repair-loop` to test the repair separately in simulation.

## Capture Inventory & SHA-256 Manifest (All 0 Dropped Buffers, 0 Parser Integrity Errors)

| File | Size | Events | Expected Exit (Normal / `--no-markers`) | Verified Live QNX OS 8.0 Finding |
| :--- | ---: | ---: | :---: | :--- |
| `qnx8_healthy.kev` | `542 KB` | `14,877` | **`0` / `0` (PASS)** | Dispatch `p50=7.60 µs`, `p99=111.30 µs`, `max=172.03 µs`; IPC `p50=11.48 µs`, `max=1237.00 µs`; `0` deadlocks, `0` inversions |
| `qnx8_deadlock.kev` | `461 KB` | `12,650` | **`2` / `2` (FAIL)** | Exact 3-PID cycle at `+101.454 ms`: `P4055062 -> P4063256 -> P4059159 -> P4055062` |
| `qnx8_prio-inversion.kev` | `700 KB` | `22,525` | **`2` / `2` (FAIL)** | **12** inversions (`max 435.78 µs`, `prio 50` client blocked on `obs_prio 12` server preempted by `prio 30`, `id_kind: "rcvid"`; `FIXED_PRIORITY_CHANNEL` with `OBSERVED_KERNEL_THRUNNING+CH_FLAG` when markers enabled / `NO_INHERITANCE_OBSERVED` with `OBSERVED_KERNEL_THRUNNING` under `--no-markers`) |
| `qnx8_aid-cap.kev` | `575 KB` | `15,317` | **`2` / `2` (FAIL)** | **12** reconstructed `PROCMGR_AID_PRIORITY_CAP` reception episodes (`OBSERVED_KERNEL_THRUNNING`, identical with `--no-markers`; `qtg_actuator_rm` `pid:4546584` observed across `20` raw `THRUNNING priority:63` dispatch records in official QNX `traceprinter`, `{10: 1, 12: 7, 63: 20, 80: 43}`, `0` at `120`; `97` total `priority:63` lines across all states/PIDs) |
| `qnx8_pulse-storm.kev` | `360 KB` | `9,815` | **`2` / `2` (FAIL)** | Kernel pulse queue backlog `40/40` (`sent=40, recv=4, pending=36 [SATURATED]`) |

The histogram covers the whole recording. It includes 43 dispatches at priority 80 outside the priority-63 count. The diagnosis concerns the 12 correlated IPC requests, not an absolute upper bound on every dispatch. The trace does not identify the cause of the priority-80 dispatches or establish process privileges.

```text
d0bfa60a4c43bb5f1de2349ac8281b8528da318e4c30e9c63ba757c67ba44d01  samples/qnx8_live/qnx8_healthy.kev
3a0550774156e8f5c87caa29781e2776864f64dcad1e12f6ab9c40e64cedf4c3  samples/qnx8_live/qnx8_deadlock.kev
e70f2bc64b5b3829b9e8c9a20217e18aade9ba729161f99f0fafa761571d180e  samples/qnx8_live/qnx8_prio-inversion.kev
6f0f296a52dac068d21aa94dc6c53eeb493c115e880fe877ea1b58be1d97c33f  samples/qnx8_live/qnx8_aid-cap.kev
34cd57b87c471fbb986495ac7716085631f86166f32ed94d6a3b992af7275313  samples/qnx8_live/qnx8_pulse-storm.kev
```
