# Module 4: Lab — Priority Inversion, `_NTO_CHF_FIXED_PRIORITY` & QNX 8.0 `PROCMGR_AID_PRIORITY`

**Estimated Time:** 10 minutes  
**Objective:** Reproduce QNX OS 8.0's two subtlest priority-inheritance traps — **both on bundled live multi-process QNX OS 8.0 kernel traces and in local simulation** — verify empirically how `procnto-smp-instr` caps non-root inheritance at priority `63`, and fix both traps cleanly.

---

## 4.1 Why QNX Priority Inheritance Can Still Fail Silently

Normally, when high-priority `qtg_sensor_rm` (prio `50`) sends a message through `qtg_planner_rm` (prio `45 -> 50`) to low-priority `qtg_actuator_rm` (base prio `12`), the QNX OS 8.0 microkernel automatically boosts `qtg_actuator_rm` to effective priority `50`. Background `qtg_telemetry_bg` (prio `30`) cannot preempt the brake command.

**Two QNX-specific configurations break this guarantee:**

### Trap A: `_NTO_CHF_FIXED_PRIORITY` on a Resource Manager Channel
If `qtg_actuator_rm` creates its channel with `_NTO_CHF_FIXED_PRIORITY`:
- The microkernel **disables message-driven priority inheritance** on that channel.
- `qtg_actuator_rm` remains at priority `12` while serving the priority `50` safety request.
- `qtg_telemetry_bg` (prio `30`) preempts `qtg_actuator_rm` on the same CPU for **`up to 435.78 µs in the bundled trace`**, stalling the priority `50` braking loop!

### Trap B: QNX OS 8.0 `PROCMGR_AID_PRIORITY` Unprivileged Ceiling (`63`)
QNX OS 8.0 enforces least-privilege security via `procmgr_ability()` and `secpol`:
- Unprivileged (`setuid(1000)`) processes without **`PROCMGR_AID_PRIORITY`** are capped at priority **`63`**.
- The demo requests priority 120. The recording shows the actuator running at 63 during service.
- Any task running at priority **`64..119`** (e.g., `qtg_telemetry_bg` at prio `80`) can now preempt your priority-120 safety pipeline!

*(With **`--no-markers`**, `QTraceGuard` ignores all custom user markers and flags both missing priority inheritance (`NO_INHERITANCE_OBSERVED`, `OBSERVED_KERNEL_THRUNNING`) and server priority-63 ceiling behavior (`PROCMGR_AID_PRIORITY_CAP`, `OBSERVED_KERNEL_THRUNNING`) purely from raw kernel `THRUNNING` priority words emitted by `procnto-smp-instr` while a higher-priority client is `THREPLY`-blocked — without claiming unverified channel flags or `PROCMGR_AID_PRIORITY` ability ownership on third-party traces. When optional single-channel `QTG_CLASS_USER` markers are enabled on our demo workload, QTraceGuard links the server's sole `_NTO_CHF_FIXED_PRIORITY` channel marker to the native `rcvid` inversion and emits `FIXED_PRIORITY_CHANNEL` with `OBSERVED_KERNEL_THRUNNING+CH_FLAG`.)*

---

## 4.2 Lab 4A: Catching `_NTO_CHF_FIXED_PRIORITY` Inversion

Four workload processes are part of a 30-process recording. Replay it twice and compare the evidence that supports the diagnosis.

```bash
(
  set -eu
  make host
  rc=0
  ./build/qtraceguard check-sla samples/qnx8_live/qnx8_prio-inversion.kev --focus qtg --policy qemu/sla_policy.json --no-color || rc=$?
  if [ "$rc" -ne 2 ]; then echo "Expected SLA exit 2, got $rc" >&2; exit 1; fi
  rc=0
  ./build/qtraceguard check-sla samples/qnx8_live/qnx8_prio-inversion.kev --focus qtg --policy qemu/sla_policy.json --no-color --no-markers || rc=$?
  if [ "$rc" -ne 2 ]; then echo "Expected SLA exit 2, got $rc" >&2; exit 1; fi
)
```

With markers the channel configuration is available. Selected lines from the recording

```text
Trace      : 22525 events | Duration: 999.994 ms | Procs: 30 | Threads: 155 | IPC Edges: 61
[3] Priority Inversions & QNX 8.0 Priority-Inheritance Diagnostics (12 detected)
  [FIXED_PRIORITY_CHANNEL] High P4309017:T1(tmp/qtg_planner_rm, prio 50) blocked on Server P4304920:T1(tmp/qtg_actuator_rm, obs_prio 12, rcvid:1) [OBSERVED_KERNEL_THRUNNING+CH_FLAG] preempted by P4300823:T1(tmp/qtg_telemetry_bg, prio 30) for 431.39 us
[SLA VERDICT] FAIL (5 violation(s))
```

Without markers the scheduler still shows an inversion. The verifier leaves its cause open.

```text
  [NO_INHERITANCE_OBSERVED] High P4309017:T1(tmp/qtg_planner_rm, prio 50) blocked on Server P4304920:T1(tmp/qtg_actuator_rm, obs_prio 12, rcvid:1) [OBSERVED_KERNEL_THRUNNING] preempted by P4300823:T1(tmp/qtg_telemetry_bg, prio 30) for 431.39 us
```

## 4.3 Lab 4B. Observe the priority ceiling

```bash
(
  set -eu
  make host
  rm -f out/lab4.{json,html} out/lab4_patch.md
  rc=0
  ./build/qtraceguard check-sla samples/qnx8_live/qnx8_aid-cap.kev --focus qtg --policy qemu/sla_policy.json --no-color --no-markers --json out/lab4.json || rc=$?
  if [ "$rc" -ne 2 ]; then echo "Expected SLA exit 2, got $rc" >&2; exit 1; fi
  test -s out/lab4.json
  python3 tools/qtg_report.py out/lab4.json out/lab4.html
  python3 tools/qtg_ai_patch.py out/lab4.json --out-md out/lab4_patch.md --allow-demo-diff --require-source-diff --verify-cc
)
```

```text
[3] Priority Inversions & QNX 8.0 Priority-Inheritance Diagnostics (12 detected)
  [PROCMGR_AID_PRIORITY_CAP] High P4550681:T1(tmp/qtg_planner_rm, prio 120) blocked on Server P4546584:T1(tmp/qtg_actuator_rm, obs_prio 63, rcvid:1) [OBSERVED_KERNEL_THRUNNING] [req @+103.912 ms]
[SLA VERDICT] FAIL (4 violation(s))
  - QNX 8.0 PROCMGR_AID_PRIORITY CAP: 12 server inheritance cap event(s) observed at kernel priority 63
```

The trace records 12 requests, with multiple scheduling events possible per request. Compare these with the raw dispatch histogram in the [sample inventory](../samples/qnx8_live/README.md). Which count represents distinct requests?

## 4.4 Choose a fix

Read `qtg_shim_drop_privileges_keep_priority` in [the shim](../src/target/qtg_rtos_shim.c). The demo controls the non-root priority ability before dropping privileges. A scheduler trace by itself cannot establish the process’s UID or effective abilities. Review the system policy before changing them.

Run `make verify-repair-loop` to test removal of the fixed-priority channel flag in simulation. Compare the [native QEMU experiment](../benchmarks/QNX8_KVM_BENCHMARK.md). Restoring inheritance can eliminate the inversions while other latency limits still fail.

---

**Next:** [Module 5: Why APS Was Removed in QNX 8.0 & Migrating to `SCHED_SPORADIC` →](05-aps-to-sporadic-qnx8.md)
