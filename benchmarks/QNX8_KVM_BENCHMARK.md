# QTraceGuard — Live QNX OS 8.0 KVM Verification, Closed-Loop Repair & SMP Telemetry Report

All telemetry below was collected for **QTraceGuard host verifier calibration and real-time SLA gate validation** (not a competitive OS benchmark) on a live instrumented **QNX OS 8.0 kernel** (`QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc`, `procnto-smp-instr`) with binaries cross-compiled via QNX SDP 8.0 (`qcc -Vgcc_ntox86_64` and `-Vgcc_ntoaarch64le`, `-Wall -Wextra -Werror`).

## 1. Multi-Process Live QNX OS 8.0 Verification (5 Bundled `.kev` Captures, 4 vCPU KVM)

All five traces in [samples/qnx8_live/](../samples/qnx8_live/) were captured under QEMU/KVM (AMD-V / EPYC-Rome, `2.80 GHz` TSC) with `tracelogger -w -s 1 -n 48` (`0` dropped buffers, `0` trailing bytes, `0` incomplete combines) against our multi-process workload (`fork()`+`execv()` distinct PIDs `qtg_sensor_rm`, `qtg_planner_rm`, `qtg_actuator_rm`, `qtg_telemetry_bg`, plus `/dev/qtg_sensor` `resmgr_attach`). All five produce identical `check-sla` pass/fail verdicts **both normally and with `--no-markers` (ignoring all `QTG_CLASS_USER` markers)**:

| Scenario | File Size | Decoded Events | Exit (Normal / `--no-markers`) | Verified Real-Time Kernel Finding |
| :--- | ---: | ---: | :---: | :--- |
| `qnx8_healthy.kev` | `542 KB` | `14,877` | **`0` / `0` (PASS)** | 3 workload processes + `/dev/qtg_sensor` `iofunc_read`; Dispatch `p50=7.60 µs`, `p99=111.30 µs`, `max=172.03 µs`; IPC `p50=11.48 µs`, `max=1237.00 µs` (matching Procs/Threads/IPC-Edges and rounded Dispatch `n=240` & IPC `n=200` latency summaries via unmodified QNX `traceprinter -n` text import); `0` deadlocks, `0` inversions |
| `qnx8_deadlock.kev` | `461 KB` | `12,650` | **`2` / `2` (FAIL)** | Exact 3-PID cycle caught at `+101.454 ms`: `P4055062(qtg_sensor_rm) -> P4063256(qtg_planner_rm) -> P4059159(qtg_actuator_rm) -> P4055062` |
| `qnx8_prio-inversion.kev` | `700 KB` | `22,525` | **`2` / `2` (FAIL)** | **12** inversions (`max 435.78 µs`, `qtg_telemetry_bg` prio `30` preempting `qtg_actuator_rm` `obs_prio 12`, `id_kind: "rcvid"`; `FIXED_PRIORITY_CHANNEL` with `OBSERVED_KERNEL_THRUNNING+CH_FLAG` when markers enabled / `NO_INHERITANCE_OBSERVED` with `OBSERVED_KERNEL_THRUNNING` under `--no-markers`) |
| `qnx8_aid-cap.kev` | `575 KB` | `15,317` | **`2` / `2` (FAIL)** | **12** reconstructed `PROCMGR_AID_PRIORITY_CAP` reception episodes (`OBSERVED_KERNEL_THRUNNING`, identical with `--no-markers`): `qtg_actuator_rm` (`pid:4546584`) observed across `20` raw `THRUNNING priority:63` dispatch records in official QNX SDP 8.0 `traceprinter` (`{10: 1, 12: 7, 63: 20, 80: 43}`, `0` at `120`; `97` total `priority:63` lines across all states/PIDs) when serving `prio 120` `qtg_planner_rm` |
| `qnx8_pulse-storm.kev` | `360 KB` | `9,815` | **`2` / `2` (FAIL)** | Real kernel pulse queue saturation on `qtg_actuator_rm`: `sent=40, recv=4, max_backlog=40, pending=36 [SATURATED]` |

---

## 2. QTraceGuard SLA Gate Behavior Across 1 / 2 / 4 vCPU KVM Topologies

Each single-capture diagnostic run booted `procnto-smp-instr` with `-smp N -enable-kvm -cpu host`, ran `qtg-probe --json --iters 1000` (1,000 synchronous `MsgSend`/`MsgReply` round-trips) and `tracelogger -w -s 1 -n 16` around a single-process 24-iteration healthy workload, then evaluated the trace with `qtraceguard check-sla --focus qtg --policy qemu/sla_policy.json`:

| vCPUs | Kernel & Clock | `qtg-probe` `MsgSend` p50 / p99 (`1,000` iters) | Captured `.kev` Events (Threads) | Dispatch p50 / p99 / max (`READY→RUNNING`) | IPC RTT p50 / p99 (`Send→Reply`) | Deadlocks / Inv. | SLA Gate |
| ---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | QNX 8.0.0 (`2.80 GHz`) | `3.46 µs` / `4.40 µs` | `6,254` (`98` thr) | `1.42` / **`158.28`** / **`1185.38 µs`** | `23.31` / `80.70 µs` | `0` / `0` | **FAIL** (single-CPU contention) |
| **2** | QNX 8.0.0 (`2.80 GHz`) | `2.48 µs` / `15.09 µs` | `6,910` (`112` thr) | `2.03` / **`106.14`** / **`144.37 µs`** | `25.16` / `639.98 µs` | `0` / `0` | **PASS** (contention eliminated) |
| **4** | QNX 8.0.0 (`2.80 GHz`) | `2.48 µs` / `205.42 µs` | `9,181` (`139` thr) | `2.25` / **`136.63`** / **`218.65 µs`** | `23.92` / `593.10 µs` | `0` / `0` | **PASS** (full 4-core SMP) |

*(Note: Section 2 used a 24-iteration single-process workload with `-n 16` to isolate vCPU scheduling contention; Section 1 uses the upgraded 3–4 process `fork()`+`execv()` + `/dev/qtg_sensor` workload with `-n 48`.)*

Raw telemetry JSONs: [qnx8_kvm_smp_benchmark.json](qnx8_kvm_smp_benchmark.json), [probe_1cpu.json](probe_1cpu.json), [probe_2cpu.json](probe_2cpu.json), [probe_4cpu.json](probe_4cpu.json).

---

## 3. Native repair experiment

**Did the actuator inherit its caller’s priority again?** Yes, in this run. **Did the system meet the timing policy?** No.

We generated the fixed-priority repair from the bundled priority-inversion report, applied it in an isolated copy and linked both x86_64 targets with QNX SDP 8.0. The patch removes the fixed-priority flag on the actuator channel. The same QNX OS 8.0 guest ran both binaries sequentially under two-vCPU QEMU TCG, with 1 GiB of RAM. Each run used `--scenario prio-inversion --iters 12` and `tracelogger -w -s 2 -n 96`.

| Measurement | Original | Patched |
| --- | ---: | ---: |
| Completed synchronous requests | 12/12 | 12/12 |
| Decoded duration (ms) | 1997.742 | 1998.506 |
| Actuator inversion windows, with or without markers | 15 | 0 |
| All focused inversion windows | 16 | 0 |
| Actuator PID | 438294 | 540694 |
| Actuator THRUNNING records at priority 50 | 0 | 17 |
| Dispatch p99 (µs) | 1366.99 | 2083.30 |
| Dispatch max (µs) | 5757.05 | 10198.82 |
| IPC round trip max (µs) | 20524.31 | 18648.22 |
| SLA exit code | 2 | 2 |

The 15 actuator windows cover 12 distinct request timestamps. One request had three windows, one had two, and ten had one each. The sixteenth window involved PID 1 and is excluded from the actuator count. The priority-50 counts come from `traceprinter -n`, filtered by actuator PID. Several dispatches can belong to one request. Dispatch p99 got worse and the round-trip maximum fell. A single pair of software-emulated runs cannot establish a latency improvement or a hardware bound. The separate POSIX experiment (`make verify-repair-loop`) tests the complete exit 2 to exit 0 transition for deadlock and inversion.

[Measurement JSON](qnx8_closed_loop_repair.json) includes source hashes, target and trace checksums, both verdicts and the remaining policy violations. The earlier archived capture pair is separate. Its unequal recording windows (897 ms and 3979 ms) contained 15 and 0 focused inversions respectively. Both exited 2. Only the five captures in [samples](../samples/qnx8_live/) ship with the project.

### Control and parser checks

- In a separate native snapshot, the healthy pipeline completed 6/6 requests and the inversion stress run completed 65/65. Pulse storm, deadlock and priority cap completed with workload exit 0. The intentional deadlock timed out once. The sensor returned ENOSYS on offset reads and 14, 28 and 0 bytes on consecutive reads.
- The six-request ceiling control yielded six distinct request times with observed actuator priority 63 under `--no-markers`. Scheduling records alone do not establish which abilities a process holds.
- For each bundled capture, both native comparison runs, the ceiling control and the earlier pair, the binary reader and the official `traceprinter -n` text input agreed on dispatch and IPC summary metrics and exit codes. The text reader skips unrelated event classes. Event totals and decoded durations may differ.
- A fresh six-seed LibFuzzer run (`make fuzz FUZZ_TIME=45 FUZZ_MAX_LEN=1048576`) performed 2,287 executions in 46 seconds under ASan and UBSan, with no reported failure. The largest **bundled** seed is 716,315 bytes. The configured 1 MiB limit covers all five bundled captures. It excludes the earlier archived 2,088,556-byte BEFORE file.
