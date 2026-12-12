# QTraceGuard

[![QTraceGuard QNX 8.0 Determinism CI](https://github.com/mevlanayalcin/qtraceguard-qnx8/actions/workflows/qnx-ci.yml/badge.svg)](https://github.com/mevlanayalcin/qtraceguard-qnx8/actions/workflows/qnx-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![QNX OS 8.0 Verified](https://img.shields.io/badge/QNX_OS_8.0-Live_KVM_Verified-10b981.svg)](benchmarks/QNX8_KVM_BENCHMARK.md)
[![YouTube Demo (2:24 Live 1080p)](https://img.shields.io/badge/YouTube-Demo_Video_(2:24_Live)-ef4444.svg)](https://youtu.be/3rKQGzK3-J0)

**Find the IPC request that blocked a QNX OS 8.0 pipeline, see the scheduling evidence and test a repair.**

A planner calls an actuator. The actuator calls back into the waiting sensor. At **101.454 ms** the three processes form a deadlock. QTraceGuard reconstructs this cycle from a kernel capture, reports the thread IDs and produces a patch for the demo workload.

## Try it offline

On Linux with a C11 compiler, Make, Git and Python 3.10+, run from the repository root.

```bash
make replay
```

Open **`out/replay/index.html`** locally. Choose **prio-inversion** and compare the two reports. With markers, the channel flag is visible. With kernel events alone, the verifier reports the missing priority boost and leaves the cause open. Both show 12 inversions.

The command checks [five capture hashes](samples/qnx8_live/README.md) and ten expected outcomes. The four faulty workloads should fail their SLA. A parse error, wrong diagnosis or unexpected pass stops the replay. The HTML reports and [Codelab](codelab/index.md) work without the QNX SDK or an AI account.

[Watch the live QNX demo](https://youtu.be/3rKQGzK3-J0) · [Inspect the repair evidence](benchmarks/QNX8_KVM_BENCHMARK.md) · [CI runs](https://github.com/mevlanayalcin/qtraceguard-qnx8/actions)

## Does the fix hold from launch to exit?

Run `make verify-lifecycle` to replay **24 complete QNX OS 8.0 recordings**. The new `--resident lifecycle` mode waits for telemetry to confirm completed work and skips the fixed pauses for an external recorder. All four processes start and exit inside the trace. Each run completes 24 requests.

| KVM with active SMT siblings | Median startup | Median shutdown | Full-policy passes |
| --- | ---: | ---: | ---: |
| Previous split mode | 11.435 ms | 1201.976 ms | 0/3 |
| Lifecycle mode | **5.016 ms** | **5.046 ms** | **3/3** |

Most of the shutdown saving comes from removing the recorder's 1,200 ms wait. The active profile uses extra host CPU. With ordinary host idling or preallocated guest RAM, 2/3 lifecycle runs passed in each profile. Under software emulation, 0/3 passed. The limits and the four-worker scope stayed fixed.

[Inspect the timing boundaries, host settings and all outcomes](benchmarks/LIFECYCLE.md) · [Replay data](samples/lifecycle/measurements.json)

## How moving telemetry let all four workers meet the burst limits

Run `make verify-latency` to replay six additional QNX OS 8.0 recordings. With the control path on CPU 0 and telemetry on CPU 1, **3/3 warmed bursts passed** the original policy. All three shared-layout bursts failed because telemetry waited too long to run. The sensor, planner and actuator met the burst limits in both layouts. The highest split-layout dispatch p99 was 134.16 µs against a 150 µs limit. Both original TCG lifecycle controls missed deadlines when we included process startup and teardown.

[Compare the captures and lifecycle controls](benchmarks/RESIDENT_LATENCY.md) · [Measurement data](samples/resident/measurements.json)

## Live QNX OS 8.0 Interactive Trace Studio

| 3-Process Live QNX 8.0 Deadlock (`qnx8_deadlock.kev`) | Live Non-Root `PROCMGR_AID_PRIORITY` Cap at `63` (`qnx8_aid-cap.kev`) |
| :---: | :---: |
| ![Live QNX 8.0 3-Process Deadlock Dashboard](docs/dashboard_live_deadlock.png) | ![Live QNX 8.0 PROCMGR_AID_PRIORITY Cap Dashboard](docs/dashboard_live_aid_cap.png) |

---

## Test a repair in the POSIX simulation

Verify the complete **detect → generate real `unified_diff` → `git apply` → rebuild → re-verify PASS (`exit 2 → exit 0`)** loop in a disposable workspace using the host POSIX simulation:

```bash
make verify-repair-loop
```

The experiment verifies the emitted source changes in a temporary directory. For a manual walkthrough, see [Lab 3](codelab/03-deadlock-lab.md). On external workloads the default output is advisory. The explicit `--allow-demo-diff` option is for this repository’s workload only.

*(Note on GitHub Code Scanning alerts: when GitHub Code Scanning is enabled, `QTG001` / `QTG004` SARIF alerts emitted by CI from `samples/qnx8_live/qnx8_deadlock.kev` are intentional demonstration output.)*

---

## Why QTraceGuard?

Safety-critical QNX OS 8.0 systems (automotive ADAS/cockpit, medical robotics, industrial control) rely on synchronous microkernel message passing (`MsgSend`/`MsgReceive`/`MsgReply`), Resource Managers (`iofunc_*`), priority inheritance, and deterministic scheduling. Five real QNX OS 8.0 failure modes routinely slip past unit tests into integration:

1. **Synchronous Multi-Process IPC Deadlock Cycles:** An upstream callback (`qtg_sensor_rm -> qtg_planner_rm -> qtg_actuator_rm -> qtg_sensor_rm`) deadlocks all processes in `STATE_SEND`/`STATE_REPLY` (detected cleanly with explicit `ch:` vs `rcvid:` provenance and truncated-chain guards).
2. **`_NTO_CHF_FIXED_PRIORITY` Priority-Inversion Traps:** Disables QNX message-driven priority inheritance on a channel, letting mid-priority tasks preempt safety servers (`12` inversions caught live in `qnx8_prio-inversion.kev`, `max 435.78 µs` preemption; classified as `FIXED_PRIORITY_CHANNEL` with markers and honestly as `NO_INHERITANCE_OBSERVED` under `--no-markers`).
3. **Priority ceiling.** In the recorded workload, the client runs at 120 and the actuator reaches 63. QTraceGuard can observe a ceiling without inferring ability ownership from a trace.
4. **Pulse Queue Saturation & Fail-Closed CI Safety:** Detects undrained `MsgSendPulse()` queues (`40 sent / 4 recv` in `qnx8_pulse-storm.kev`), fails with **`exit 1`** on truncated `.kev` bytes, orphan/unclosed combines, invalid clock metadata, malformed/misspelled SLA policy JSON, or unknown/malformed CLI flags, and fails closed with **`exit 2`** on SLA breaches, empty traces, explicit buffer-drop events (text mode does not infer losses from gaps in BUFFER sequence numbers), internal table overflow, zero-sample unobserved traces, or unmatched `--focus` filters (plus defensive fail-closed checks on `rep->alloc_failures` if dynamic sample allocation fails).
5. **QNX 7.1 APS → QNX OS 8.0 `SCHED_SPORADIC` Migration:** QNX OS 8.0 omits legacy `[module=aps]` (`<sys/sched_aps.h>` removed; live `SchedCtl()` returns **`errno = 89 ENOSYS`** verified by `qtg-probe`). `qtraceguard migrate-aps` and `tools/qtg_ai_patch.py` emit an advisory QNX 8.0 `SCHED_SPORADIC` + `procmgr_ability()` C template (syntax-checked under `-Werror`, with an initial `+20%` heuristic bankruptcy headroom and caller-supplied `worker_tids[]` for admission analysis).

---

## Architecture

```mermaid
flowchart TB
    subgraph Target["Target Layer (Live Multi-Process QNX OS 8.0 KVM/QEMU OR Portable POSIX Simulation)"]
        S["qtg_sensor_rm\n(/dev/qtg_sensor iofunc_* ResMgr)"] -->|"MsgSend (ch:1)"| P["qtg_planner_rm\n(Trajectory ResMgr)"]
        P -->|"MsgSend (ch:1)"| A["qtg_actuator_rm\n(Brake/Torque ResMgr)"]
        PR["qtg-probe\n(Live SchedCtl ENOSYS / prio_64 / IPC Bench)"]
        K["procnto-smp-instr + tracelogger -w\n(or POSIX Binary .kev Emitter)"]
    end

    K -->|"16-byte traceevent_t .kev\n(or traceprinter .txt)"| CLI["qtraceguard (Zero-Dep Host C11 CLI)"]

    subgraph Engine["Fail-Closed Deterministic Verification Engine (src/host/)"]
        KEV["qtg_kev.c\nStrict TRACE_HEADER_BEGIN..END + syspage\nPer-CPU 64-bit CONTROL_TIME & CB/CC/CE Integrity\nBig/Little Endian + traceprinter"]
        ANA["qtg_analyzer.c\nDFS Multi-Process Deadlock Cycles\nObserved-Kernel THRUNNING PI / AID-63 (--no-markers)\nFail-Closed Overflow/Drop/Policy/Unobserved Gates\nPulse Backlog & APS -> SCHED_SPORADIC"]
    end

    CLI --> KEV --> ANA
    ANA --> O1["Fail-Closed SLA Gate (Exit 0 / 2) & PR Relative diff"]
    ANA --> O2["SARIF 2.1.0 (GitHub Code Scanning)"]
    ANA --> O3["tools/qtg_report.py\n(Interactive HTML5/SVG Trace Studio)"]
    ANA --> O4["tools/qtg_ai_patch.py\n(git apply + qcc/gcc -Werror Source-Diff\n& Advisory Snippet Copilot)"]
    O4 -.->|"Inline Unverified Previews"| O3
```

---

## What we measured

| Check | Result |
| --- | --- |
| Replay | Five QNX OS 8.0 recordings, each checked with and without user markers |
| Cross-build | QNX SDP 8.0 `qcc -Werror` for x86_64 and AArch64 |
| Native execution | QNX OS 8.0 x86_64 in QEMU TCG. All five workloads completed, including the expected deadlock timeout. |
| Repair | POSIX deadlock and inversion scenarios changed from exit 2 to exit 0. The native QNX experiment went from 15 actuator inversion windows to zero with 12/12 requests completed in both runs. Both exceeded latency limits. |
| Tests | 55 C tests, 46 end-to-end tests, the same 55 C tests under ASan/UBSan |
| Fuzzing | 2,287 executions from six seeds with a 1 MiB input limit. No crash in this run. |

See [measurements and limitations](benchmarks/QNX8_KVM_BENCHMARK.md) and [machine-readable evidence](benchmarks/qnx8_closed_loop_repair.json).

## Check your own application

On a QNX OS 8.0 target with an instrumented kernel, record a short trace.

```sh
tracelogger -w -s 1 -n 48 -f /dev/shmem/my_app.kev
```

Transfer the recording to the Linux host as `my_app.kev`. Replace `my_app` with the process name. Exit 2 can also mean insufficient evidence. Inspect the violation list before changing source.

```bash
(
  set -eu
  make host
  rm -f out/my_app.{json,sarif,html} out/my_app_patch.md
  rc=0
  ./build/qtraceguard check-sla my_app.kev --policy qemu/sla_policy.json --focus my_app \
      --no-markers --json out/my_app.json --sarif out/my_app.sarif || rc=$?
  case "$rc" in 0|2) ;; *) exit "$rc" ;; esac
  test -s out/my_app.json && test -s out/my_app.sarif || exit 1
  python3 tools/qtg_report.py out/my_app.json out/my_app.html
  python3 tools/qtg_ai_patch.py out/my_app.json --out-md out/my_app_patch.md --verify-cc
  exit "$rc"
)
```

*(For third-party traces, `tools/qtg_ai_patch.py` emits grounded `patch_kind: "advisory_snippet"` C remedies checked under `-Wall -Wextra -Werror` instead of inventing fake file paths. Optional Compiler-in-the-Loop LLM mode: set `OPENAI_API_KEY` for `https://api.openai.com/v1` or explicit `QTG_LLM_API_KEY` with an `https://` `QTG_LLM_BASE_URL` / `QTG_LLM_MODEL` and pass `--llm --verify-cc`, which fails closed if unconfigured; without `--llm`, offline runs remain 100% air-gapped deterministic.)*

---

## Full Build, Test & Native QEMU Commands

```bash
# Local host build, full test suite (55 C11 + 46 E2E + 3 QNX stub checks), closed-loop repair, sanitizers & 1 MiB fuzzing
make host
make test
make verify-repair-loop
make asan
make fuzz FUZZ_TIME=45 FUZZ_MAX_LEN=1048576
./qemu/qnx800_harness.sh --sim-ci

# Native QNX OS 8.0 KVM/QEMU workflow (requires free myQNX QNX Everywhere SDP 8.0 + /dev/kvm; set QTG_ALLOW_TCG=1 for serial-console TCG)
source ~/qnx800/qnxsdp-env.sh
make qnx-x86_64 qnx-aarch64
./qemu/qnx800_harness.sh --boot-qemu              # Terminal 1: builds & boots KVM QNX 8.0 VM (QTG_ALLOW_TCG=1 for TCG)
./qemu/qnx800_harness.sh --qnx-qemu deadlock      # Terminal 2: deploys 3-proc workload, captures .kev & verifies SLA
```

---

## Hands-On 7-Module Codelab

Start the complete hands-on tutorial: [**codelab/index.md**](codelab/index.md)

1. [Module 1: QNX OS 8.0 Setup, `myQNX` License & KVM QEMU Bring-Up](codelab/01-qnx8-setup-qemu.md)
2. [Module 2: Microkernel IPC & `iofunc_*` Resource Managers](codelab/02-ipc-and-resmgr.md)
3. [Module 3: Lab — Injecting, Catching & Fixing a 3-Process IPC Deadlock](codelab/03-deadlock-lab.md)
4. [Module 4: Lab — Priority Inversion, `_NTO_CHF_FIXED_PRIORITY` & `PROCMGR_AID_PRIORITY`](codelab/04-priority-inversion-lab.md)
5. [Module 5: Lab — QNX 7.1 APS Removal (`ENOSYS`) → QNX 8.0 `SCHED_SPORADIC`](codelab/05-aps-to-sporadic-qnx8.md)
6. [Module 6: Fail-Closed SLA Gates, AI Patch Copilot, LibFuzzer & SARIF in CI](codelab/06-ci-sla-gates.md)
7. [Module 7: QNX 8.0 Real-Time Cheatsheet & 8-Question Quiz](codelab/07-cheatsheet-and-quiz.md)

---

## Project Layout

| Path | Description |
| :--- | :--- |
| `include/` | Clean-room C11 headers (`qtg_kev.h`, `qtg_analyzer.h`, `qtg_rtos_shim.h`, `qtg_resmgr_demo.h`) |
| `src/host/` | Fail-closed binary `.kev` & `traceprinter` codec (`qtg_kev.c`), raw-kernel verifier (`qtg_analyzer.c`), strict CLI (`main.c`) |
| `src/target/` | Dual-target QNX 8.0 / POSIX shim (`qtg_rtos_shim.c`), multi-process `iofunc_*` workload (`qtg_resmgr_node.c`), live probe (`qtg_probe.c`) |
| `tools/qtg_replay.py` | Hash-checked capture comparison with failure-specific SLA checks and links to ten trace views |
| `tools/qtg_report.py` | Zero-dependency interactive HTML5/SVG Trace Studio (clickable nodes, CPU lane toggles, sortable tables, evidence badges, diff copy) |
| `tools/qtg_ai_patch.py` | Neuro-symbolic AI Root-Cause & `git apply` + `qcc`/`gcc -Werror` Patch Copilot (`applicable_source_diff` & `advisory_snippet`) |
| `samples/qnx8_live/` | **5 clean-room live multi-process QNX OS 8.0 KVM `.kev` traces** (with SHA-256 manifest) for instant zero-SDP verification |
| `benchmarks/` | Live 1/2/4 vCPU KVM SMP telemetry, live QNX OS 8.0 closed-loop repair JSON & full report (`QNX8_KVM_BENCHMARK.md`) |
| `qemu/` | Reproducible QNX 8.0 `mkqnximage` KVM/TCG CI harness (`qnx800_harness.sh`), `mkifs` buildfile (`qtg_qnx8.build`), `sla_policy.json` |
| `cmake/` | Clean-room QNX SDP 8.0 CMake cross-compilation toolchain (`qnx800-toolchain.cmake`) |
| `tests/` | 55 C11 unit tests (`test_runner.c`), 46 Python E2E tests (`test_e2e.py`), 1 MiB LibFuzzer harness (`fuzz_kev.c`) + text seed (`fuzz_seeds/`), clean-room `#ifdef __QNX__` compile stubs |
| `.github/workflows/` | Automated CI (`qnx-ci.yml`): build, `qnx-compile-check`, tests, closed-loop repair, ASan/UBSan, CMake/CTest, 1 MiB LibFuzzer, AI patch verify & SARIF upload |
| `codelab/` | Complete 7-module QNX OS 8.0 hands-on tutorial + coding exercises + quiz |
| `docs/` | Rendered high-DPI screenshots of live QNX OS 8.0 interactive dashboards |
| `demo/` | `< 3 min` live YouTube demo runsheet (`DEMO_SCRIPT_3MIN.md`) & optional offline slide-deck script (`render_demo_video.py`) |

---

## License

MIT License — see [LICENSE](LICENSE). Contains **zero** proprietary QNX SDP binaries, libraries, or headers.
