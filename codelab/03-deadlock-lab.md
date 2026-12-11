# Module 3: Lab — Injecting & Catching a 3-Process Cyclic IPC Deadlock

**Estimated Time:** 10 minutes  
**Objective:** Trigger a real 3-process synchronous `MsgSend` deadlock across three QNX OS 8.0 processes (`qtg_sensor_rm`, `qtg_planner_rm`, `qtg_actuator_rm`), pinpoint the exact cycle with `QTraceGuard`, generate a compiler-verified C remediation patch with `qtg_ai_patch.py`, and eliminate the cycle.

---

## 3.1 The Classic Microkernel Deadlock Anti-Pattern

Because `MsgSend()` blocks the calling thread in `STATE_SEND` / `STATE_REPLY` until the server calls `MsgReply()`, **thread-level** synchronous IPC wait-for graphs must remain acyclic. (A multi-threaded server with dedicated free worker threads can safely service unrelated channels, but when single-threaded servers or an exhausted worker pool call back synchronously into an upstream caller, every thread in the ring blocks.)

Watch what happens when an engineer adds a seemingly innocent "quick status check" from `qtg_actuator_rm` back to `qtg_sensor_rm` while handling a brake command:

```mermaid
flowchart LR
    S["qtg_sensor_rm\n(STATE_REPLY)"] -->|"MsgSend"| P["qtg_planner_rm\n(STATE_REPLY)"]
    P -->|"MsgSend"| A["qtg_actuator_rm\n(STATE_SEND)"]
    A -->|"MsgSend (BUG!)"| S
    style S fill:#450a0a,stroke:#ef4444,color:#fff
    style P fill:#450a0a,stroke:#ef4444,color:#fff
    style A fill:#450a0a,stroke:#ef4444,color:#fff
```

All three QNX processes are now simultaneously blocked waiting for a reply from the next node in the ring!

---

## 3.2 Reproducing the 3-Process Deadlock

### Inspect the recorded cycle

Run from the repository root. The command below deletes only this lab’s generated files. It stops on a parse error, a missing report or an unexpected verdict.

```bash
(
  set -eu
  make host
  rm -f out/lab3.{json,sarif,html} out/lab3_patch.{md,json}
  rc=0
  ./build/qtraceguard check-sla samples/qnx8_live/qnx8_deadlock.kev --focus qtg --policy qemu/sla_policy.json --no-color --json out/lab3.json --sarif out/lab3.sarif || rc=$?
  if [ "$rc" -ne 2 ]; then echo "Expected SLA exit 2, got $rc" >&2; exit 1; fi
  test -s out/lab3.json
  test -s out/lab3.sarif
  python3 tools/qtg_report.py out/lab3.json out/lab3.html
  python3 tools/qtg_ai_patch.py out/lab3.json --out-md out/lab3_patch.md --out-json out/lab3_patch.json --allow-demo-diff --require-source-diff --verify-cc
)
```

Selected lines from the bundled capture

```text
  CYCLE #1 (at 101.454 ms): P4055062:T1(tmp/qtg_sensor_rm) --[rcvid:1]--> P4063256:T1(tmp/qtg_planner_rm) --[rcvid:1]--> P4059159:T1(tmp/qtg_actuator_rm) --[rcvid:1]--> P4055062:T1(tmp/qtg_sensor_rm)
[SLA VERDICT] FAIL (2 violation(s))
  - IPC DEADLOCK: detected 1 wait-for cycle(s) (limit: 0)
  - IPC RTT MAX: 3674.32 us exceeds limit 2000 us
```

## 3.3 Find the edge to remove

Open `out/lab3.html`. Click the actuator and follow its outbound edge back to the sensor. The sensor is already waiting on the planner. Why would a longer timeout fail to resolve the dependency?

Inspect `out/lab3_patch.md`. Compare the non-blocking notification with the original synchronous callback in [the workload](../src/target/qtg_resmgr_node.c). Check the listed compiler backends. A host build with stub headers alone cannot establish a native target link.

## 3.4 Verify the repair

```bash
make verify-repair-loop
```

The test runs the original simulation, applies the generated changes in a disposable directory and builds again. It checks that both forward hops receive replies and the cycle disappears. A workload that simply stopped sending requests would fail the test.

To record a new native trace after [setting up QEMU](01-qnx8-setup-qemu.md), run the unpatched demo. The harness should return exactly 2.

```bash
(
  set -eu
  rc=0
  ./qemu/qnx800_harness.sh --qnx-qemu deadlock || rc=$?
  if [ "$rc" -ne 2 ]; then echo "Expected SLA exit 2, got $rc" >&2; exit 1; fi
)
```

### Three Canonical QNX OS 8.0 Deadlock Prevention Rules
1. **Acyclic Thread-Level Send Hierarchy:** Push telemetry downstream in the request struct; forbid synchronous upstream `MsgSend()` callbacks into threads already waiting on your reply.
2. **Asynchronous Pulses (`MsgSendPulse`):** For upstream notifications, send a non-blocking pulse — and monitor pulse queue depth (`qtraceguard` also catches pulse saturation in `samples/qnx8_live/qnx8_pulse-storm.kev`!).
3. **Dedicated Responder Channels + `_NTO_CHF_UNBLOCK`:** Pair multi-client servers with dedicated worker threads (note that a shared thread pool can still deadlock if all workers block simultaneously on the same cycle) and handle `_PULSE_CODE_UNBLOCK` explicitly by confirming `MsgInfo(urcv, &uinfo) == 0 && (uinfo.flags & _NTO_MI_UNBLOCK_REQ)` before `MsgError(urcv, EINTR)` where `urcv = (rcvid_t)(intptr_t)pulse.value.sival_ptr`.

---

**Next:** [Module 4: Priority Inversion, `_NTO_CHF_FIXED_PRIORITY` & QNX 8.0 `PROCMGR_AID_PRIORITY` Ceilings →](04-priority-inversion-lab.md)
