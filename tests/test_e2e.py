#!/usr/bin/env python3
"""
QTraceGuard - End-to-End CLI, JSON/SARIF Schema, HTML Dashboard,
Closed-Loop Patch Repair & Live QNX OS 8.0 Trace Verification Suite
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN_QTG = ROOT / "build" / "qtraceguard"
BIN_PROBE = ROOT / "build" / "qtg-probe"
BIN_RESMGR = ROOT / "build" / "qtg-resmgr-node"
REPORT_PY = ROOT / "tools" / "qtg_report.py"
AI_PATCH_PY = ROOT / "tools" / "qtg_ai_patch.py"
HARNESS_SH = ROOT / "qemu" / "qnx800_harness.sh"
POLICY = ROOT / "qemu" / "sla_policy.json"
LIVE_QNX8_DIR = ROOT / "samples" / "qnx8_live"
OUT = ROOT / "out" / "e2e"


def run(cmd: list[str], expect_rc: int = 0, cwd: Path = ROOT, timeout_s: int = 60) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["OMP_NUM_THREADS"] = "4"
    cp = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout_s)
    if cp.returncode != expect_rc:
        raise AssertionError(
            f"Command failed (expected rc={expect_rc}, got rc={cp.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{cp.stdout}\nSTDERR:\n{cp.stderr}"
        )
    return cp


def _count_directed_reply_hops(inspect_stdout: str, pid_by_name: dict[str, int]) -> dict[tuple[str, str], int]:
    """Count directed `REPLY_MESSAGE` combine completions parsed from `qtraceguard inspect` output.

    A COMM REPLY combine stores {client_tid, client_pid, server_pid, server_tid, chid}, so w1/w2 are
    the client and server process ids: this proves WHICH forward hop actually completed instead of
    relying on the aggregate RTT sample counter (which also counts MSG_ERROR completions)."""
    name_by_pid = {pid: name for name, pid in pid_by_name.items()}
    hops: dict[tuple[str, str], int] = {}
    pattern = re.compile(
        r":\s+REPLY_MESSAGE\s+\(COMB, (\d+) words\) w0=(\d+) w1=(\d+) w2=(\d+)"
    )
    for match in pattern.finditer(inspect_stdout):
        if int(match.group(1)) < 3:
            continue
        client = name_by_pid.get(int(match.group(3)))
        server = name_by_pid.get(int(match.group(4)))
        if client and server:
            hops[(client, server)] = hops.get((client, server), 0) + 1
    return hops


_HOST_DRAIN_HARNESS = r"""
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qtg_resmgr_demo.h"
#include "qtg_rtos_shim.h"

int64_t __real_qtg_shim_msg_receive(uint32_t server_pid, uint32_t server_tid, int chid,
                                    void *msg, size_t bytes, qtg_shim_msg_info_t *info,
                                    uint32_t timeout_ms);
int __real_qtg_shim_msg_error(uint32_t server_pid, uint32_t server_tid, int64_t rcvid, int err);

static int g_mode = 1;
static int g_drain_calls = 0;

int64_t __wrap_qtg_shim_msg_receive(uint32_t server_pid, uint32_t server_tid, int chid,
                                    void *msg, size_t bytes, qtg_shim_msg_info_t *info,
                                    uint32_t timeout_ms) {
    if (timeout_ms == QTG_SHIM_TIMEOUT_NONBLOCK) {
        g_drain_calls++;
        if (g_mode == 1) { errno = ETIMEDOUT; return -1; }
        if (g_mode == 2) { errno = EBADF; return -1; }
        if (g_mode == 5) { errno = EAGAIN; return -1; }
        if ((g_mode == 3 || g_mode == 4) && g_drain_calls == 1) { return 7; }
        errno = ETIMEDOUT;
        return -1;
    }
    return __real_qtg_shim_msg_receive(server_pid, server_tid, chid, msg, bytes, info, timeout_ms);
}

int __wrap_qtg_shim_msg_error(uint32_t server_pid, uint32_t server_tid, int64_t rcvid, int err) {
    if (rcvid == 7) {
        if (g_mode == 3) { errno = ESRCH; return -1; }
        if (g_mode == 4) { errno = EFAULT; return -1; }
    }
    return __real_qtg_shim_msg_error(server_pid, server_tid, rcvid, err);
}

int main(void) {
    const char *mode_env = getenv("QTG_DRAIN_INJECT");
    g_mode = mode_env ? atoi(mode_env) : 1;
    int rc = qtg_run_demo_scenario(QTG_SCEN_PULSE_STORM, NULL, 1U);
    printf("scenario_rc=%d drain_calls=%d\n", rc, g_drain_calls);
    return (rc == 0) ? 0 : 1;
}
"""

_QNX_DRAIN_HARNESS = r"""
/* Clean-room harness: compiles and executes the REAL patched QNX pulse drain loop under
 * -D__QNX__ with tests/qnx_stub_headers plus controllable stub kernel entry points. */
#define _QNX_SOURCE 1
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/neutrino.h>

#include "qtg_rtos_shim.h"

static int g_mode = 1;
static int g_drain_calls = 0;

int64_t qtg_shim_msg_receive(uint32_t server_pid, uint32_t server_tid, int chid,
                             void *msg, size_t bytes, qtg_shim_msg_info_t *info,
                             uint32_t timeout_ms) {
    (void)server_pid; (void)server_tid; (void)chid;
    (void)msg; (void)bytes; (void)info; (void)timeout_ms;
    g_drain_calls++;
    if (g_mode == 1) { errno = ETIMEDOUT; return -1; }
    if (g_mode == 2) { errno = EBADF; return -1; }
    if ((g_mode == 3 || g_mode == 4) && g_drain_calls == 1) { return 7; }
    errno = ETIMEDOUT;
    return -1;
}

int qtg_shim_msg_error(uint32_t server_pid, uint32_t server_tid, int64_t rcvid, int err) {
    (void)server_pid; (void)server_tid; (void)err;
    if (rcvid == 7) {
        if (g_mode == 3) { errno = ESRCH; return -1; }
        if (g_mode == 4) { errno = EFAULT; return -1; }
    }
    return 0;
}

rcvid_t MsgReceive(int chid, void *msg, size_t bytes, struct _msg_info *info) {
    (void)chid; (void)msg; (void)bytes; (void)info;
    errno = ETIMEDOUT;
    return (rcvid_t)-1;
}

int MsgError(rcvid_t rcvid, int err) {
    (void)rcvid; (void)err;
    return 0;
}

int TimerTimeout(clockid_t id, int flags, const struct sigevent *notify,
                 const uint64_t *ntime, uint64_t *otime) {
    (void)id; (void)flags; (void)notify; (void)ntime; (void)otime;
    return 0;
}

int MsgInfo(rcvid_t rcvid, struct _msg_info *info) {
    (void)rcvid;
    if (info) memset(info, 0, sizeof(*info));
    return 0;
}

static int qtg_real_patched_qnx_drain(int ch) {
/*__PATCHED_QNX_DRAIN__*/
    return 0;
}

int main(void) {
    const char *mode_env = getenv("QTG_DRAIN_INJECT");
    g_mode = mode_env ? atoi(mode_env) : 1;
    int rc = qtg_real_patched_qnx_drain(1);
    printf("drain_rc=%d drain_calls=%d\n", rc, g_drain_calls);
    return (rc == 0) ? 0 : 1;
}
"""


def _extract_patched_qnx_drain_block(patched_src: str) -> str:
    """Return the verbatim patched QNX pulse drain loop (the copy that references `struct _pulse`)."""
    marker = "/* QTraceGuard Fix: bounded non-blocking drain loop"
    start = -1
    search_from = 0
    while True:
        idx = patched_src.find(marker, search_from)
        if idx < 0:
            break
        if "struct _pulse" in patched_src[idx: idx + 2000]:
            start = idx
            break
        search_from = idx + 1
    assert start >= 0, "patched QNX drain block not found in the patched source"
    for_start = patched_src.find("for (uint32_t i = 0; i < 64U; i++) {", start)
    assert for_start > 0, "patched QNX drain loop header not found"
    brace = patched_src.find("{", for_start)
    depth = 0
    i = brace
    while i < len(patched_src):
        if patched_src[i] == "{":
            depth += 1
        elif patched_src[i] == "}":
            depth -= 1
            if depth == 0:
                return patched_src[start: i + 1]
        i += 1
    raise AssertionError("unterminated patched QNX drain loop")


def run_closed_loop_repair_verification() -> None:
    """Prove end-to-end closed-loop repair:
    1. Run faulty scenario (`prio-inversion` and `deadlock`) -> FAIL (exit 2)
    2. Run AI Patch Copilot `--verify-cc` -> real `difflib` patch (`patch_applies=True`, `target_build_passed=True`)
    3. Copy repo to disposable temp dir, run `git apply` with the EXACT emitted diff
    4. Rebuild `qtraceguard` with `-Wall -Wextra -Werror`
    5. Re-run the EXACT same scenario -> assert SLA flips from FAIL (exit 2) to PASS (exit 0, 0 faults)!"""
    OUT.mkdir(parents=True, exist_ok=True)
    for scen, expect_key in (("prio-inversion", "priority_inversions"), ("deadlock", "deadlock_cycles")):
        before_kev = OUT / f"loop_{scen}_before.kev"
        before_json = OUT / f"loop_{scen}_before.json"
        patch_json = OUT / f"loop_{scen}_patch.json"

        run([str(BIN_QTG), "generate-demo", scen, str(before_kev), "--iters", "8"])
        run(
            [
                str(BIN_QTG), "check-sla", str(before_kev),
                "--policy", str(POLICY), "--json", str(before_json), "--no-color",
            ],
            expect_rc=2,
        )
        before_rep = json.loads(before_json.read_text(encoding="utf-8"))
        assert before_rep["sla"]["passed"] is False
        assert len(before_rep[expect_key]) >= 1, f"Expected >=1 {expect_key} before repair"

        run(
            [
                sys.executable, str(AI_PATCH_PY), str(before_json),
                "--allow-demo-diff", "--out-json", str(patch_json), "--verify-cc",
            ],
            expect_rc=0,
        )
        pdoc = json.loads(patch_json.read_text(encoding="utf-8"))
        assert pdoc["findings"], f"No patch generated for {scen}"
        f0 = pdoc["findings"][0]
        assert f0["patch_kind"] == "applicable_source_diff"
        assert f0["patch_applies"] is True and f0["target_build_passed"] is True
        diff_txt = f0["unified_diff"]
        assert diff_txt.strip(), "Empty unified_diff"

        with tempfile.TemporaryDirectory(prefix=f"qtg_repair_{scen}_") as td:
            tmp = Path(td)
            for item in ("include", "src", "qemu", "Makefile"):
                src = ROOT / item
                dst = tmp / item
                if src.is_dir():
                    shutil.copytree(src, dst)
                else:
                    shutil.copy2(src, dst)
            pf = tmp / "fix.patch"
            pf.write_text(diff_txt, encoding="utf-8")
            target_c = tmp / f0["target_file"]
            orig_c = target_c.read_text(encoding="utf-8")
            # Initialize isolated temp git repo so git apply never skips even when TMPDIR is inside a parent checkout
            run(["git", "init", "-q"], expect_rc=0, cwd=tmp)
            run(["git", "apply", "--check", str(pf)], expect_rc=0, cwd=tmp)
            run(["git", "apply", str(pf)], expect_rc=0, cwd=tmp)
            assert target_c.read_text(encoding="utf-8") != orig_c, f"git apply did not modify {f0['target_file']}"
            run(["make", "host"], expect_rc=0, cwd=tmp)

            after_kev = tmp / "out" / f"{scen}_after.kev"
            after_json = tmp / "out" / f"{scen}_after.json"
            after_kev.parent.mkdir(parents=True, exist_ok=True)
            # Execute the patched target binary directly (fails non-zero if any forward IPC reply fails or returns MSG_ERROR!)
            cp_target = run(
                [str(tmp / "build" / "qtg-resmgr-node"), "--scenario", scen, "--out", str(after_kev), "--iters", "8"],
                expect_rc=0,
                cwd=tmp,
            )
            # The host runner must report the ACTUAL enforced iteration count: deadlock is clamped to 1.
            if scen == "deadlock":
                assert "iters=1," in cp_target.stdout, (
                    f"patched host deadlock run must print the enforced iters=1, got: {cp_target.stdout!r}"
                )
                assert "iters=12" not in cp_target.stdout, "patched host deadlock run must never report iters=12"
            else:
                assert "iters=8," in cp_target.stdout, (
                    f"patched host prio-inversion run must print iters=8, got: {cp_target.stdout!r}"
                )
            run(
                [
                    str(tmp / "build" / "qtraceguard"), "check-sla", str(after_kev),
                    "--policy", str(tmp / "qemu" / "sla_policy.json"),
                    "--json", str(after_json), "--no-color",
                ],
                expect_rc=0,
                cwd=tmp,
            )
            after_rep = json.loads(after_json.read_text(encoding="utf-8"))
            assert after_rep["sla"]["passed"] is True, f"Repaired {scen} failed SLA: {after_rep['sla']}"
            assert len(after_rep[expect_key]) == 0, f"Repaired {scen} still has {expect_key}"
            expected_iters = 8 if scen == "prio-inversion" else 1
            proc_by_pid = {p["pid"]: p["name"] for p in after_rep["processes"]}
            hop_counts = {
                (proc_by_pid.get(e["from_pid"]), proc_by_pid.get(e["to_pid"])): e["msg_count"]
                for e in after_rep["ipc_edges"]
            }
            assert hop_counts.get(("qtg_sensor_rm", "qtg_planner_rm"), 0) >= expected_iters, (
                f"Expected >= {expected_iters} forward sensor->planner replies, got {hop_counts}"
            )
            assert hop_counts.get(("qtg_planner_rm", "qtg_actuator_rm"), 0) >= expected_iters, (
                f"Expected >= {expected_iters} forward planner->actuator replies, got {hop_counts}"
            )
            assert after_rep["summary"]["ipc_sample_count"] >= expected_iters * 2, (
                f"Expected >= {expected_iters * 2} completed IPC hops for repaired {scen}, got {after_rep['summary']['ipc_sample_count']}"
            )
            # The aggregate RTT sample count also counts MSG_ERROR completions, so verify the ACTUAL
            # directed REPLY transactions in the repaired trace itself (zero failed completions!).
            cp_inspect = run(
                [str(tmp / "build" / "qtraceguard"), "inspect", str(after_kev), "--limit", "1000000"],
                expect_rc=0,
                cwd=tmp,
            )
            assert "COMM_ERROR" not in cp_inspect.stdout and "MSG_ERROR" not in cp_inspect.stdout, (
                f"Repaired {scen} trace still contains a MSG_ERROR completion: {cp_inspect.stdout[-2000:]}"
            )
            reply_hops = _count_directed_reply_hops(
                cp_inspect.stdout,
                {p["name"]: p["pid"] for p in after_rep["processes"]},
            )
            assert reply_hops.get(("qtg_sensor_rm", "qtg_planner_rm"), 0) == expected_iters, (
                f"Expected exactly {expected_iters} successful sensor->planner REPLY completions, got {reply_hops}"
            )
            assert reply_hops.get(("qtg_planner_rm", "qtg_actuator_rm"), 0) == expected_iters, (
                f"Expected exactly {expected_iters} successful planner->actuator REPLY completions, got {reply_hops}"
            )
            assert sum(reply_hops.values()) == expected_iters * 2, (
                f"Repaired {scen} must contain ONLY the {expected_iters * 2} forward REPLY completions, got {reply_hops}"
            )


def main() -> int:
    if not __debug__:
        raise SystemExit("ERROR: test_e2e.py requires Python assertions enabled (do not run with -O)")
    if "--repair-loop-only" in sys.argv[1:]:
        run_closed_loop_repair_verification()
        print("  [PASS] closed_loop_repair_verified (prio-inversion + deadlock: FAIL exit 2 -> git apply -> rebuild -> PASS exit 0)")
        return 0

    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True, exist_ok=True)
    passed = 0

    # 1. qtg-probe JSON output & APS ENOSYS check
    cp = run([str(BIN_PROBE), "--json", "--iters", "100", "--out", str(OUT / "probe.kev")])
    probe_data = json.loads(cp.stdout)
    assert probe_data["aps_supported"] is False, "QNX 8.0 model expects APS unsupported"
    assert probe_data["sporadic_supported"] is True, "SCHED_SPORADIC expected available"
    assert "prio_64_setsched_allowed" in probe_data
    assert probe_data["qnx8_documented_unpriv_ceiling"] == 63
    assert probe_data["ipc_bench"]["succeeded"] == 100
    print("  [PASS] e2e_qtg_probe_json_and_bench")
    passed += 1

    # 2. qtg-resmgr-node standalone binary
    run([str(BIN_RESMGR), "--scenario", "healthy", "--iters", "8", "--out", str(OUT / "standalone.kev")])
    run([str(BIN_QTG), "check-sla", str(OUT / "standalone.kev"), "--policy", str(POLICY), "--no-color"], expect_rc=0)
    print("  [PASS] e2e_qtg_resmgr_node_standalone")
    passed += 1

    # 3. CLI inspect subcommand
    cp = run([str(BIN_QTG), "inspect", str(OUT / "standalone.kev"), "--limit", "15"])
    assert "TRACE_CYCLES_PER_SEC" in cp.stdout and "PROCCREATE_NAME" in cp.stdout
    print("  [PASS] e2e_cli_inspect_kev")
    passed += 1

    # 4. Deadlock check-sla exits 2 + exact violation reason + JSON + SARIF 2.1.0 + HTML SVG cycle
    run([str(BIN_QTG), "generate-demo", "deadlock", str(OUT / "deadlock.kev")])
    run(
        [
            str(BIN_QTG), "check-sla", str(OUT / "deadlock.kev"),
            "--policy", str(POLICY),
            "--json", str(OUT / "deadlock.json"),
            "--sarif", str(OUT / "deadlock.sarif"),
            "--no-color",
        ],
        expect_rc=2,
    )
    dl_json = json.loads((OUT / "deadlock.json").read_text(encoding="utf-8"))
    assert dl_json["sla"]["passed"] is False
    assert any("IPC DEADLOCK" in v for v in dl_json["sla"]["violations"])
    assert len(dl_json["deadlock_cycles"]) == 1
    assert len(dl_json["deadlock_cycles"][0]["nodes"]) == 3

    sarif = json.loads((OUT / "deadlock.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "QTG001"

    run([sys.executable, str(REPORT_PY), str(OUT / "deadlock.json"), str(OUT / "deadlock.html")])
    html_txt = (OUT / "deadlock.html").read_text(encoding="utf-8")
    assert "SLA FAIL" in html_txt and "arrow-dead" in html_txt and "qtg_sensor_rm" in html_txt
    assert "th.cellIndex" in html_txt
    print("  [PASS] e2e_deadlock_json_sarif_html")
    passed += 1

    # 5. QNX 7.1 APS -> QNX 8.0 SCHED_SPORADIC migrate-aps codegen
    run([str(BIN_QTG), "generate-demo", "aps-legacy", str(OUT / "aps.kev"), "--iters", "4"])
    cp = run([str(BIN_QTG), "migrate-aps", str(OUT / "aps.kev"), "--json", str(OUT / "aps.json")])
    assert "SCHED_SPORADIC" in cp.stdout and "PROCMGR_AID_PRIORITY" in cp.stdout and "ADAS_Control" in cp.stdout
    print("  [PASS] e2e_migrate_aps_codegen")
    passed += 1

    # 6. CI regression diff (healthy vs prio-inversion => exit 2; healthy vs healthy => exit 0)
    run([str(BIN_QTG), "generate-demo", "prio-inversion", str(OUT / "prio.kev"), "--iters", "4"])
    run([str(BIN_QTG), "diff", str(OUT / "standalone.kev"), str(OUT / "standalone.kev")], expect_rc=0)
    cp = run([str(BIN_QTG), "diff", str(OUT / "standalone.kev"), str(OUT / "prio.kev")], expect_rc=2)
    assert "REGRESSION!" in cp.stdout
    print("  [PASS] e2e_ci_regression_diff")
    passed += 1

    # 7. QEMU harness --check & --sim-ci end-to-end
    cp = run(["bash", str(HARNESS_SH), "--check"], expect_rc=0)
    assert "QTraceGuard QNX OS 8.0 Pre-Flight Check" in cp.stdout
    cp = run(["bash", str(HARNESS_SH), "--sim-ci"], expect_rc=0)
    assert "ALL CI DETERMINISM GATES VERIFIED." in cp.stdout
    print("  [PASS] e2e_qemu_harness_check_and_sim_ci")
    passed += 1

    # 8. Bundled live QNX OS 8.0 healthy capture -> PASS (exit 0)
    live_healthy = LIVE_QNX8_DIR / "qnx8_healthy.kev"
    assert live_healthy.is_file(), f"Missing bundled live QNX 8.0 trace: {live_healthy}"
    run(
        [
            str(BIN_QTG), "check-sla", str(live_healthy),
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_healthy.json"), "--no-color",
        ],
        expect_rc=0,
    )
    lh = json.loads((OUT / "live_healthy.json").read_text(encoding="utf-8"))
    assert lh["header"]["sysname"] == "QNX" and lh["header"]["sys_release"] == "8.0.0"
    assert lh["sla"]["passed"] is True
    assert lh["summary"]["analysis_incomplete"] is False
    assert lh["summary"]["dispatch_sample_count"] > 0 and lh["summary"]["ipc_sample_count"] > 0
    assert len(lh["deadlock_cycles"]) == 0
    assert len(lh["priority_inversions"]) == 0
    print("  [PASS] e2e_live_qnx8_healthy_trace")
    passed += 1

    # 9. Bundled live QNX OS 8.0 deadlock capture -> FAIL (exit 2) + verified applied AI Patch + HTML
    live_dl = LIVE_QNX8_DIR / "qnx8_deadlock.kev"
    run(
        [
            str(BIN_QTG), "check-sla", str(live_dl),
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_deadlock.json"),
            "--sarif", str(OUT / "live_deadlock.sarif"), "--no-color",
        ],
        expect_rc=2,
    )
    ldl = json.loads((OUT / "live_deadlock.json").read_text(encoding="utf-8"))
    assert ldl["sla"]["passed"] is False
    assert any("IPC DEADLOCK" in v for v in ldl["sla"]["violations"])
    assert len(ldl["deadlock_cycles"]) == 1 and len(ldl["deadlock_cycles"][0]["nodes"]) == 3
    run(
        [
            sys.executable, str(AI_PATCH_PY), str(OUT / "live_deadlock.json"),
            "--allow-demo-diff",
            "--out-md", str(OUT / "live_deadlock_patch.md"),
            "--out-json", str(OUT / "live_deadlock_patch.json"), "--verify-cc",
        ],
        expect_rc=0,
    )
    dl_patch = json.loads((OUT / "live_deadlock_patch.json").read_text(encoding="utf-8"))
    assert len(dl_patch["findings"]) >= 1
    assert all(f["compiler_verified"] is True and f["patch_applies"] is True and f["target_build_passed"] is True for f in dl_patch["findings"])
    run([sys.executable, str(REPORT_PY), str(OUT / "live_deadlock.json"), str(OUT / "live_deadlock.html")])
    dl_html = (OUT / "live_deadlock.html").read_text(encoding="utf-8")
    assert "arrow-dead" in dl_html and "AI Root-Cause" in dl_html
    print("  [PASS] e2e_live_qnx8_deadlock_ai_patch_and_html")
    passed += 1

    # 10. Bundled live QNX OS 8.0 _NTO_CHF_FIXED_PRIORITY trap -> FAIL (exit 2) + verified applied AI patch
    live_pi = LIVE_QNX8_DIR / "qnx8_prio-inversion.kev"
    run(
        [
            str(BIN_QTG), "check-sla", str(live_pi),
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_prio.json"), "--no-color",
        ],
        expect_rc=2,
    )
    lpi = json.loads((OUT / "live_prio.json").read_text(encoding="utf-8"))
    assert len(lpi["priority_inversions"]) == 12
    assert all(
        inv.get("kind") == "FIXED_PRIORITY_CHANNEL"
        and inv.get("evidence_source") == "OBSERVED_KERNEL_THRUNNING+CH_FLAG"
        and inv.get("id_kind") == "rcvid"
        for inv in lpi["priority_inversions"]
    ), f"unexpected with-markers prio-inversion metadata: {lpi['priority_inversions'][:2]}"
    assert any("FIXED_PRIORITY" in v for v in lpi["sla"]["violations"])
    run(
        [
            sys.executable, str(AI_PATCH_PY), str(OUT / "live_prio.json"),
            "--allow-demo-diff", "--out-json", str(OUT / "live_prio_patch.json"), "--verify-cc",
        ],
        expect_rc=0,
    )
    pi_patch = json.loads((OUT / "live_prio_patch.json").read_text(encoding="utf-8"))
    assert len(pi_patch["findings"]) >= 1 and all(
        f["compiler_verified"] is True and f["patch_applies"] is True and f["target_build_passed"] is True
        for f in pi_patch["findings"]
    )
    print("  [PASS] e2e_live_qnx8_prio_inversion_fixed_trap")
    passed += 1

    # 11. Bundled live QNX OS 8.0 pulse-storm saturation -> FAIL (exit 2) + verified applied AI patch
    live_ps = LIVE_QNX8_DIR / "qnx8_pulse-storm.kev"
    run(
        [
            str(BIN_QTG), "check-sla", str(live_ps),
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_pulse.json"), "--no-color",
        ],
        expect_rc=2,
    )
    lps = json.loads((OUT / "live_pulse.json").read_text(encoding="utf-8"))
    assert any(p.get("leak_detected") is True for p in lps["pulse_channels"])
    assert any("PULSE QUEUE SATURATION" in v for v in lps["sla"]["violations"])
    run(
        [
            sys.executable, str(AI_PATCH_PY), str(OUT / "live_pulse.json"),
            "--allow-demo-diff", "--out-json", str(OUT / "live_pulse_patch.json"), "--verify-cc",
        ],
        expect_rc=0,
    )
    ps_patch = json.loads((OUT / "live_pulse_patch.json").read_text(encoding="utf-8"))
    assert len(ps_patch["findings"]) >= 1 and all(
        f["compiler_verified"] is True and f["patch_applies"] is True and f["target_build_passed"] is True
        for f in ps_patch["findings"]
    )
    print("  [PASS] e2e_live_qnx8_pulse_storm_and_ai_patch")
    passed += 1

    # 12. Bundled live QNX OS 8.0 PROCMGR_AID_PRIORITY ceiling-63 capture -> FAIL (exit 2) + verified AI patch
    live_aid = LIVE_QNX8_DIR / "qnx8_aid-cap.kev"
    run(
        [
            str(BIN_QTG), "check-sla", str(live_aid),
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_aid.json"), "--no-color",
        ],
        expect_rc=2,
    )
    laid = json.loads((OUT / "live_aid.json").read_text(encoding="utf-8"))
    aid_caps = [
        inv for inv in laid["priority_inversions"]
        if inv.get("kind") == "PROCMGR_AID_PRIORITY_CAP"
        and inv.get("observed_kernel_prio") == 63
        and inv.get("evidence_source") == "OBSERVED_KERNEL_THRUNNING"
    ]
    assert len(aid_caps) == 12, f"expected 12 genuine non-root qtg_actuator_rm AID-cap episodes, got {len(aid_caps)}"
    assert all(inv.get("server_pid", 0) > 1 for inv in laid["priority_inversions"]), (
        f"microkernel PID 1 must never be flagged as non-root AID-cap: {laid['priority_inversions']}"
    )
    run(
        [
            sys.executable, str(AI_PATCH_PY), str(OUT / "live_aid.json"),
            "--allow-demo-diff", "--out-json", str(OUT / "live_aid_patch.json"), "--verify-cc",
        ],
        expect_rc=0,
    )
    aid_patch = json.loads((OUT / "live_aid_patch.json").read_text(encoding="utf-8"))
    assert len(aid_patch["findings"]) >= 1 and all(
        f["compiler_verified"] is True and f["patch_applies"] is True and f["target_build_passed"] is True
        for f in aid_patch["findings"]
    )
    print("  [PASS] e2e_live_qnx8_aid_cap_ceiling_63_and_ai_patch")
    passed += 1

    # 13. Fail-closed CLI check: typo in --focus must FAIL (exit 2), never silently pass!
    cp_fc = run(
        [
            str(BIN_QTG), "check-sla", str(live_healthy),
            "--policy", str(POLICY), "--focus", "typo_no_such_proc", "--no-color",
        ],
        expect_rc=2,
    )
    assert "FOCUS MISMATCH" in cp_fc.stdout
    print("  [PASS] e2e_fail_closed_focus_mismatch")
    passed += 1

    # 14. Strict CLI option rejection + truncated binary .kev rejection (exit 1, never silent fallback!)
    run([str(BIN_QTG), "check-sla", str(live_healthy), "--polciy", str(POLICY)], expect_rc=1)
    run([str(BIN_QTG), "check-sla", str(live_healthy), "--focus"], expect_rc=1)
    trunc_kev = OUT / "truncated_live.kev"
    trunc_kev.write_bytes(live_healthy.read_bytes() + b"\x01\x02\x03\x04\x05")
    run([str(BIN_QTG), "check-sla", str(trunc_kev), "--policy", str(POLICY)], expect_rc=1)
    print("  [PASS] e2e_strict_cli_and_truncated_binary_rejection")
    passed += 1

    # 15. Zero-marker (--no-markers) verification across ALL 5 live QNX 8.0 captures!
    run(
        [
            str(BIN_QTG), "check-sla", str(live_healthy), "--no-markers",
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_healthy_nomark.json"), "--no-color",
        ],
        expect_rc=0,
    )
    run(
        [
            str(BIN_QTG), "check-sla", str(live_dl), "--no-markers",
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_dl_nomark.json"), "--no-color",
        ],
        expect_rc=2,
    )
    assert len(json.loads((OUT / "live_dl_nomark.json").read_text(encoding="utf-8"))["deadlock_cycles"]) == 1
    run(
        [
            str(BIN_QTG), "check-sla", str(live_ps), "--no-markers",
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_ps_nomark.json"), "--no-color",
        ],
        expect_rc=2,
    )
    assert any(p["leak_detected"] for p in json.loads((OUT / "live_ps_nomark.json").read_text(encoding="utf-8"))["pulse_channels"])
    run(
        [
            str(BIN_QTG), "check-sla", str(live_aid), "--no-markers",
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_aid_nomark.json"), "--no-color",
        ],
        expect_rc=2,
    )
    aid_nm = json.loads((OUT / "live_aid_nomark.json").read_text(encoding="utf-8"))
    assert aid_nm["summary"]["ignore_user_markers"] is True
    assert len(aid_nm["priority_inversions"]) == 12
    assert all(
        inv["kind"] == "PROCMGR_AID_PRIORITY_CAP"
        and inv["observed_kernel_prio"] == 63
        and inv["evidence_source"] == "OBSERVED_KERNEL_THRUNNING"
        for inv in aid_nm["priority_inversions"]
    )
    act_procs = [p for p in aid_nm["processes"] if "qtg_actuator_rm" in p.get("name", "")]
    assert act_procs and act_procs[0]["observed_ceiling_cap"] is True and act_procs[0]["has_aid_priority"] is True
    run(
        [
            str(BIN_QTG), "check-sla", str(live_pi), "--no-markers",
            "--policy", str(POLICY), "--focus", "qtg",
            "--json", str(OUT / "live_pi_nomark.json"), "--no-color",
        ],
        expect_rc=2,
    )
    pi_nm = json.loads((OUT / "live_pi_nomark.json").read_text(encoding="utf-8"))
    assert len(pi_nm["priority_inversions"]) == 12
    assert all(
        inv["kind"] == "NO_INHERITANCE_OBSERVED"
        and inv["evidence_source"] == "OBSERVED_KERNEL_THRUNNING"
        for inv in pi_nm["priority_inversions"]
    )
    print("  [PASS] e2e_live_qnx8_no_markers_pure_kernel_verification")
    passed += 1

    # 16. Bring-your-own & mixed-bystander third-party traces emit advisory_snippet ONLY (NO fake demo diff!)
    tp_byo = OUT / "byo_deadlock.txt"
    tp_byo.write_text(
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000900 CPU:00 PR_TH :PROCCREATE_NAME ppid:1 pid:700 name:qtg_sensor_rm\n"
        "t:0x00000950 CPU:00 PR_TH :PROCCREATE_NAME ppid:1 pid:703 name:qtg_planner_rm\n"
        "t:0x00001000 CPU:00 PR_TH :PROCCREATE_NAME ppid:1 pid:701 name:customer_nav\n"
        "t:0x00001100 CPU:00 PR_TH :PROCCREATE_NAME ppid:1 pid:702 name:customer_ctrl\n"
        "t:0x00002000 CPU:00 COMM :SND_MESSAGE chid:3 pid:702 cpid:701 ctid:1 stid:1 prio:40\n"
        "t:0x00003000 CPU:01 COMM :SND_MESSAGE chid:4 pid:701 cpid:702 ctid:1 stid:1 prio:40\n",
        encoding="utf-8",
    )
    run(
        [str(BIN_QTG), "check-sla", str(tp_byo), "--json", str(OUT / "byo.json"), "--no-color"],
        expect_rc=2,
    )
    run(
        [
            sys.executable, str(AI_PATCH_PY), str(OUT / "byo.json"),
            "--allow-demo-diff", "--out-json", str(OUT / "byo_patch.json"), "--verify-cc",
        ],
        expect_rc=0,
    )
    byo_p = json.loads((OUT / "byo_patch.json").read_text(encoding="utf-8"))
    assert byo_p["findings"][0]["patch_kind"] == "advisory_snippet"
    assert byo_p["findings"][0]["unified_diff"] == ""
    assert byo_p["findings"][0]["snippet_checked"] is True
    assert byo_p["findings"][0]["patch_applies"] is False
    print("  [PASS] e2e_third_party_trace_advisory_snippet_only")
    passed += 1

    # 17. Failed SLA with no matched patch rule NEVER reports "all SLA gates passed" or "Zero real-time faults"
    fail_norule = OUT / "fail_norule.json"
    run(
        [
            str(BIN_QTG), "check-sla", str(live_healthy), "--focus", "no_such_proc_xyz",
            "--json", str(fail_norule), "--no-color",
        ],
        expect_rc=2,
    )
    cp_md = run([sys.executable, str(AI_PATCH_PY), str(fail_norule)], expect_rc=0)
    assert "all QNX OS 8.0 SLA gates passed" not in cp_md.stdout
    assert "FOCUS MISMATCH" in cp_md.stdout
    run([sys.executable, str(REPORT_PY), str(fail_norule), str(OUT / "fail_norule.html")])
    fn_html = (OUT / "fail_norule.html").read_text(encoding="utf-8")
    assert "Zero real-time faults" not in fn_html and "SLA FAILED" in fn_html
    print("  [PASS] e2e_failed_sla_no_rule_honest_reporting")
    passed += 1

    # 18. Fresh output directory auto-creation (README Quick Start without pre-existing out/)
    with tempfile.TemporaryDirectory(prefix="qtg_fresh_out_") as td:
        fresh_json = Path(td) / "nested" / "out" / "qnx8_deadlock.json"
        fresh_sarif = Path(td) / "nested" / "out" / "qnx8_deadlock.sarif"
        run(
            [
                str(BIN_QTG), "check-sla", str(live_dl), "--policy", str(POLICY), "--focus", "qtg",
                "--json", str(fresh_json), "--sarif", str(fresh_sarif), "--no-color",
            ],
            expect_rc=2,
        )
        assert fresh_json.is_file() and fresh_sarif.is_file()
    print("  [PASS] e2e_fresh_clone_auto_creates_output_dirs")
    passed += 1

    # 19. Relative latency regression gate in `diff` (within absolute SLA, >25% relative jump -> exit 2!)
    tp_base = OUT / "diff_base.txt"
    tp_slow = OUT / "diff_slow.txt"
    tp_base.write_text(
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "t:0x00001000 CPU:00 PR_TH :PROCCREATE_NAME ppid:1 pid:50 name:ctrl_rm\n"
        "t:0x00002000 CPU:00 PR_TH :THREADY pid:50 tid:1 prio:40\n"
        "t:0x00004000 CPU:00 PR_TH :THRUNNING pid:50 tid:1 prio:40\n",
        encoding="utf-8",
    )
    tp_slow.write_text(
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "t:0x00001000 CPU:00 PR_TH :PROCCREATE_NAME ppid:1 pid:50 name:ctrl_rm\n"
        "t:0x00002000 CPU:00 PR_TH :THREADY pid:50 tid:1 prio:40\n"
        "t:0x00018000 CPU:00 PR_TH :THRUNNING pid:50 tid:1 prio:40\n",
        encoding="utf-8",
    )
    cp_rel = run([str(BIN_QTG), "diff", str(tp_base), str(tp_slow), "--max-regression-pct", "25"], expect_rc=2)
    assert "REGRESSION!" in cp_rel.stdout
    print("  [PASS] e2e_diff_relative_latency_regression_gate")
    passed += 1

    # 20. Closed-loop repair: FAIL (exit 2) -> git apply emitted diff -> rebuild -> rerun -> PASS (exit 0)!
    run_closed_loop_repair_verification()
    print("  [PASS] e2e_closed_loop_git_apply_rebuild_and_reverify_pass")
    passed += 1

    # 21. APS & SMP-RUNMASK advisory snippets pass --verify-cc (with worker_tids[] & checked ThreadCtl)
    run(
        [sys.executable, str(AI_PATCH_PY), str(OUT / "aps.json"), "--out-json", str(OUT / "aps_patch.json"), "--verify-cc"],
        expect_rc=0,
    )
    aps_p = json.loads((OUT / "aps_patch.json").read_text(encoding="utf-8"))
    assert aps_p["findings"][0]["id"] == "QTG-FIX-APS-QNX8"
    assert aps_p["findings"][0]["patch_kind"] == "advisory_snippet"
    assert aps_p["findings"][0]["compiler_verified"] is True
    assert "worker_tids[0]" in aps_p["findings"][0]["c_snippet"]

    smp_1cpu = ROOT / "benchmarks" / "trace_1cpu.json"
    assert smp_1cpu.is_file(), f"Required SMP fixture missing: {smp_1cpu}"
    run(
        [sys.executable, str(AI_PATCH_PY), str(smp_1cpu), "--out-json", str(OUT / "smp_patch.json"), "--verify-cc"],
        expect_rc=0,
    )
    smp_p = json.loads((OUT / "smp_patch.json").read_text(encoding="utf-8"))
    assert smp_p["findings"][0]["id"] == "QTG-FIX-SMP-RUNMASK"
    assert smp_p["findings"][0]["compiler_verified"] is True
    print("  [PASS] e2e_aps_and_smp_runmask_verify_cc")
    passed += 1

    # 22. Mocked LLM compiler-in-the-loop: backslashes, repair network fail-closed, multi-block, #include block, CLI exit 1
    sys.path.insert(0, str(ROOT / "tools"))
    import urllib.error
    import urllib.request
    import qtg_ai_patch as qap

    class _FakeResp:
        def __init__(self, content: str) -> None:
            self._data = json.dumps({"choices": [{"message": {"content": content}}]}).encode("utf-8")

        def read(self) -> bytes:
            return self._data

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    orig_urlopen = urllib.request.urlopen
    orig_key = os.environ.get("QTG_LLM_API_KEY")
    orig_argv = sys.argv
    os.environ["QTG_LLM_API_KEY"] = "test-mock-key"
    try:
        # (a) First compile fails, repair returns valid C containing literal \n and \0 escapes!
        seq_a = iter([
            "Summary.\n```c\nint broken = undefined_sym;\n```",
            "```c\nconst char msg[] = \"ok\\n\\0\"; (void)msg;\n```",
        ])
        urllib.request.urlopen = lambda req, timeout=25: _FakeResp(next(seq_a))
        base_res = qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT)
        r_a = qap.enrich_with_llm(base_res, dl_json, verify_cc=True, repo_root=ROOT)
        assert r_a["llm_attempted"] is True and r_a["llm_repaired"] is True and r_a["llm_compiler_verified"] is True
        assert 'const char msg[] = "ok\\n\\0"; (void)msg;' in r_a["llm_executive_brief"]

        # (b) First compile fails, repair call throws URLError -> MUST stay fail-closed!
        calls_b = [0]
        def _fake_b(req: object, timeout: int = 25) -> _FakeResp:
            calls_b[0] += 1
            if calls_b[0] == 1:
                return _FakeResp("```c\nint broken = undefined_sym;\n```")
            raise urllib.error.URLError("simulated repair timeout")
        urllib.request.urlopen = _fake_b
        r_b = qap.enrich_with_llm(qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT), dl_json, verify_cc=True, repo_root=ROOT)
        assert r_b["llm_attempted"] is True and r_b["llm_compiler_verified"] is False

        # (c) Missing C block -> MUST fail closed AND main() returns exit code 1!
        urllib.request.urlopen = lambda req, timeout=25: _FakeResp("No code block here.")
        sys.argv = ["qtg_ai_patch.py", str(OUT / "deadlock.json"), "--llm", "--verify-cc", "--out-json", str(OUT / "llm_fail.json")]
        assert qap.main() == 1

        # (d) Multi-block (valid first + invalid second) -> MUST reject!
        urllib.request.urlopen = lambda req, timeout=25: _FakeResp("```c\nint x = 1; (void)x;\n```\n```c\nBROKEN;\n```")
        r_d = qap.enrich_with_llm(qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT), dl_json, verify_cc=True, repo_root=ROOT)
        assert r_d["llm_attempted"] is True and r_d["llm_compiler_verified"] is False

        # (e) Untrusted preprocessor / digraph / trigraph / line-splice / inline-asm bypasses & sentinel non-disclosure!
        sentinel_path = OUT / "qtg_secret_sentinel.txt"
        sentinel_secret = "QTG_SENTINEL_TOPSECRET_42"
        sentinel_path.write_text(f"{sentinel_secret}\n", encoding="utf-8")
        bypass_snippets = [
            f'#include "{sentinel_path}"',
            f'#/**/include "{sentinel_path}"',
            f'%:include "{sentinel_path}"',
            f'??=include "{sentinel_path}"',
            f'#\\\ninclude "{sentinel_path}"',
            f'_Pragma("GCC error \\"boom\\"")',
            f'__asm__(".incbin \\"{sentinel_path}\\"");',
            f'static int probe __attribute__((used, section("qtg,\\"aw\\"\\n.include \\"{sentinel_path}\\"\\n\\043"))) = 0;',
            '[[gnu::section("qtg")]] int x = 0;',
        ]
        sent_payloads: list[str] = []
        for snip in bypass_snippets:
            def _capture_req(req: object, timeout: int = 25, _s: str = snip) -> _FakeResp:
                data = getattr(req, "data", b"") or b""
                sent_payloads.append(data.decode("utf-8", errors="ignore"))
                return _FakeResp(f"```c\n{_s}\n```")
            urllib.request.urlopen = _capture_req
            r_byp = qap.enrich_with_llm(qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT), dl_json, verify_cc=True, repo_root=ROOT)
            assert r_byp["llm_compiler_verified"] is False, f"bypass snippet must be rejected: {snip}"
            assert "REJECTED:" in r_byp["llm_compiler_verification"], f"expected static screen rejection for {snip}, got {r_byp['llm_compiler_verification']}"
        assert all(sentinel_secret not in p for p in sent_payloads), "sentinel content leaked to LLM!"
        san = qap._sanitize_compiler_diag("/home/secretuser/qnx800/target/qnx/usr/include/sys/neutrino.h:12: error: expected ';' before \"SECRET_LINE\"")
        assert san == "SYNTAX_OR_TYPE_ERROR", f"expected fixed allowlisted category code only, got {san!r}"
    finally:
        urllib.request.urlopen = orig_urlopen
        sys.argv = orig_argv
        if orig_key is None:
            os.environ.pop("QTG_LLM_API_KEY", None)
        else:
            os.environ["QTG_LLM_API_KEY"] = orig_key
    print("  [PASS] e2e_llm_mocked_backslashes_and_fail_closed")
    passed += 1

    # 23. Strict target --iters validation & diff rejects BOTH empty and cycle-only zero-sample baselines
    run([str(BIN_PROBE), "--iters", "5x"], expect_rc=1)
    run([str(BIN_RESMGR), "--scenario", "healthy", "--iters", "5x"], expect_rc=1)
    tp_empty = OUT / "diff_empty_base.txt"
    tp_empty.write_text("TRACE_CYCLES_PER_SEC:: 1000000000\n", encoding="utf-8")
    run([str(BIN_QTG), "diff", str(tp_empty), str(tp_base)], expect_rc=1)
    # Cycle-only baseline with 0 dispatch and 0 IPC samples MUST also be rejected (exit 1)!
    run([str(BIN_QTG), "diff", str(tp_byo), str(tp_base)], expect_rc=1)
    print("  [PASS] e2e_strict_target_iters_and_diff_baseline_gate")
    passed += 1

    # 24. Report studio marks inline previews UNVERIFIED AND isolates rcvid:1 from ch:1 [FIXED_PRIO] collision
    assert "UNVERIFIED (run qtg_ai_patch.py --verify-cc)" in dl_html
    col_rep = {
        "header": {"sysname": "QNX", "sys_release": "8.0.0", "machine": "x86pc", "nodename": "t", "cpu_num": 2, "cycles_per_sec": 1000000000},
        "summary": {"total_events": 10, "trace_duration_ns": 1000, "dispatch_p50_ns": 10, "dispatch_p99_ns": 10, "dispatch_max_ns": 10, "ipc_rtt_p50_ns": 10, "ipc_rtt_p99_ns": 10, "ipc_rtt_max_ns": 10},
        "sla": {"passed": True, "violations": []},
        "processes": [{"pid": 10, "name": "a_rm", "has_aid_priority": True}, {"pid": 20, "name": "b_rm", "has_aid_priority": True}],
        "channels": [{"owner_pid": 20, "chid": 1, "fixed_priority": True, "unblock": True, "resmgr_path": ""}],
        "ipc_edges": [{"from_pid": 10, "from_tid": 1, "to_pid": 20, "to_tid": 1, "chid": 1, "id_kind": "rcvid", "msg_count": 3, "active": False}],
        "deadlock_cycles": [], "priority_inversions": [], "pulse_channels": [], "aps_migrations": [], "timeline_slices": [],
    }
    col_json = OUT / "rcvid_collision.json"
    col_html = OUT / "rcvid_collision.html"
    col_json.write_text(json.dumps(col_rep), encoding="utf-8")
    run([sys.executable, str(REPORT_PY), str(col_json), str(col_html)])
    col_txt = col_html.read_text(encoding="utf-8")
    assert "rcvid:1 (3x)" in col_txt and "[FIXED_PRIO]" not in col_txt
    print("  [PASS] e2e_report_studio_honest_badges_and_rcvid_isolation")
    passed += 1

    # 25. With allow_repo_diff=True AND valid /dev/qtg_sensor provenance: truncated cycle, reversed 3-node ring,
    #     self-send, and demo CLASSIC_PREEMPT stay advisory_snippet, while positive forward demo ring emits applicable_source_diff!
    synth_adv = {
        "header": {"sysname": "QNX", "sys_release": "8.0.0", "cpu_num": 2},
        "summary": {"total_events": 100, "trace_start_ns": 0, "trace_duration_ns": 1000000},
        "sla": {"passed": False, "violations": ["IPC DEADLOCK", "PRIORITY INVERSION"]},
        "processes": [
            {"pid": 1, "name": "qtg_sensor_rm"}, {"pid": 2, "name": "qtg_planner_rm"},
            {"pid": 3, "name": "qtg_actuator_rm"}, {"pid": 99, "name": "third_party_srv"},
        ],
        "channels": [{"owner_pid": 1, "chid": 1, "resmgr_path": "/dev/qtg_sensor"}],
        "deadlock_cycles": [
            {"detected_at_ns": 1000, "truncated": False, "nodes": [{"pid": 1, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_sensor_rm"}]},
            {"detected_at_ns": 2000, "truncated": True, "nodes": [
                {"pid": 1, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_sensor_rm"},
                {"pid": 2, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_planner_rm"},
                {"pid": 3, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_actuator_rm"},
            ]},
            # Reversed ring (sensor -> actuator -> planner -> sensor) lacks actuator->sensor edge -> advisory ONLY!
            {"detected_at_ns": 3000, "truncated": False, "nodes": [
                {"pid": 1, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_sensor_rm"},
                {"pid": 3, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_actuator_rm"},
                {"pid": 2, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_planner_rm"},
            ]},
        ],
        "priority_inversions": [
            {
                "kind": "CLASSIC_PREEMPT", "evidence_source": "MODELED_PRIO",
                "high_pid": 2, "high_tid": 1, "high_prio": 50,
                "server_pid": 3, "server_tid": 1, "server_prio": 12,
                "preemptor_pid": 1, "preemptor_tid": 1, "preemptor_prio": 30,
                "chid": 1, "id_kind": "ch", "duration_ns": 200000,
            },
        ],
        "pulse_channels": [], "aps_migrations": [],
    }
    adv_res = qap.build_deterministic_patches(synth_adv, verify_cc=False, repo_root=ROOT, allow_repo_diff=True)
    dl_findings = [f for f in adv_res["findings"] if f["category"] == "QNX_IPC_DEADLOCK"]
    assert len(dl_findings) == 3 and all(f["patch_kind"] == "advisory_snippet" and f["unified_diff"] == "" for f in dl_findings)
    inv_f = [f for f in adv_res["findings"] if f["category"] == "PRIORITY_PREEMPTION"][0]
    assert inv_f["patch_kind"] == "advisory_snippet" and inv_f["unified_diff"] == ""
    assert "reported/modeled prio 12" in inv_f["root_cause"] and "observed kernel" not in inv_f["root_cause"]

    # Matching positive control: changing ONLY the ring direction to forward (sensor -> planner -> actuator) flips to applicable_source_diff!
    synth_pos = json.loads(json.dumps(synth_adv))
    synth_pos["deadlock_cycles"] = [{
        "detected_at_ns": 3000, "truncated": False, "nodes": [
            {"pid": 1, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_sensor_rm"},
            {"pid": 2, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_planner_rm"},
            {"pid": 3, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_actuator_rm"},
        ],
    }]
    synth_pos["priority_inversions"] = []
    pos_res = qap.build_deterministic_patches(synth_pos, verify_cc=False, repo_root=ROOT, allow_repo_diff=True)
    assert pos_res["findings"][0]["patch_kind"] == "applicable_source_diff" and bool(pos_res["findings"][0]["unified_diff"])

    # Mixed trace: demo FIXED_PRIORITY_CHANNEL (with /dev/qtg_sensor provenance) + unrelated third-party CLASSIC_PREEMPT!
    synth_mix = dict(synth_adv)
    synth_mix["channels"] = [{"owner_pid": 1, "chid": 1, "resmgr_path": "/dev/qtg_sensor"}]
    synth_mix["deadlock_cycles"] = []
    synth_mix["priority_inversions"] = [
        {
            "kind": "FIXED_PRIORITY_CHANNEL", "evidence_source": "OBSERVED_KERNEL_THRUNNING+CH_FLAG",
            "high_pid": 2, "high_tid": 1, "high_prio": 50,
            "server_pid": 3, "server_tid": 1, "server_prio": 12,
            "preemptor_pid": 1, "preemptor_tid": 1, "preemptor_prio": 30,
            "chid": 1, "id_kind": "ch", "duration_ns": 200000,
        },
        {
            "kind": "CLASSIC_PREEMPT", "evidence_source": "OBSERVED_KERNEL_THRUNNING",
            "high_pid": 2, "high_tid": 1, "high_prio": 50,
            "server_pid": 99, "server_tid": 1, "server_prio": 15,
            "preemptor_pid": 1, "preemptor_tid": 1, "preemptor_prio": 30,
            "chid": 4, "id_kind": "ch", "duration_ns": 180000,
        },
    ]
    mix_res = qap.build_deterministic_patches(synth_mix, verify_cc=False, repo_root=ROOT, allow_repo_diff=True)
    cats = {f["category"]: f for f in mix_res["findings"]}
    assert "QNX_FIXED_PRIORITY_CHANNEL" in cats and cats["QNX_FIXED_PRIORITY_CHANNEL"]["patch_kind"] == "applicable_source_diff"
    assert "PRIORITY_PREEMPTION" in cats and cats["PRIORITY_PREEMPTION"]["patch_kind"] == "advisory_snippet" and cats["PRIORITY_PREEMPTION"]["unified_diff"] == ""

    # Zero-marker NO_INHERITANCE_OBSERVED (no _NTO_CHF_FIXED_PRIORITY channel flag) MUST stay advisory_snippet even with allow_repo_diff=True!
    synth_noinh = dict(synth_mix)
    synth_noinh["priority_inversions"] = [{
        "kind": "NO_INHERITANCE_OBSERVED", "evidence_source": "OBSERVED_KERNEL_THRUNNING",
        "high_pid": 2, "high_tid": 1, "high_prio": 50,
        "server_pid": 3, "server_tid": 1, "server_prio": 12,
        "preemptor_pid": 1, "preemptor_tid": 1, "preemptor_prio": 30,
        "chid": 1, "id_kind": "rcvid", "duration_ns": 200000,
    }]
    noinh_res = qap.build_deterministic_patches(synth_noinh, verify_cc=False, repo_root=ROOT, allow_repo_diff=True)
    assert noinh_res["findings"][0]["patch_kind"] == "advisory_snippet" and noinh_res["findings"][0]["unified_diff"] == ""
    # Clean single-variable topology control: a report carrying ONLY the single deadlock cycle
    # (no inversions/pulses/APS, frozen metadata) so rotation is the ONLY changing input.
    clean_base = {
        "header": {"sysname": "QNX", "sys_release": "8.0.0", "machine": "x86pc", "nodename": "clean", "cpu_num": 2, "cycles_per_sec": 1000000000},
        "summary": {"total_events": 64, "trace_start_ns": 0, "trace_duration_ns": 1000000},
        "sla": {"passed": False, "violations": ["IPC DEADLOCK"]},
        "processes": [
            {"pid": 1, "name": "qtg_sensor_rm"},
            {"pid": 2, "name": "qtg_planner_rm"},
            {"pid": 3, "name": "qtg_actuator_rm"},
        ],
        "channels": [{"owner_pid": 1, "chid": 1, "resmgr_path": "/dev/qtg_sensor"}],
        "deadlock_cycles": [{
            "detected_at_ns": 500, "truncated": False,
            "nodes": [
                {"pid": 1, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_sensor_rm"},
                {"pid": 2, "tid": 1, "chid": 2, "id_kind": "ch", "proc_name": "qtg_planner_rm"},
                {"pid": 3, "tid": 1, "chid": 3, "id_kind": "ch", "proc_name": "qtg_actuator_rm"},
            ],
        }],
        "priority_inversions": [], "pulse_channels": [], "aps_migrations": [], "timeline_slices": [],
    }
    forward_nodes = clean_base["deadlock_cycles"][0]["nodes"]
    for rotation in range(3):
        rotated = json.loads(json.dumps(clean_base))
        rotated["deadlock_cycles"][0]["nodes"] = forward_nodes[rotation:] + forward_nodes[:rotation]
        rot_res = qap.build_deterministic_patches(rotated, verify_cc=False, repo_root=ROOT, allow_repo_diff=True)
        assert len(rot_res["findings"]) == 1, f"clean report must yield exactly 1 finding, got {rot_res['findings']}"
        rot_f = rot_res["findings"][0]
        assert rot_f["category"] == "QNX_IPC_DEADLOCK"
        assert rot_f["patch_kind"] == "applicable_source_diff" and bool(rot_f["unified_diff"]), (
            f"forward ring rotation {rotation} must still produce a real source diff"
        )
        assert rot_f["target_file"] == "src/target/qtg_resmgr_node.c"

    # Changing ONLY the edge direction (reversed ring) must degrade to advisory_snippet.
    reversed_rep = json.loads(json.dumps(clean_base))
    reversed_rep["deadlock_cycles"][0]["nodes"] = [
        {"pid": 1, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_sensor_rm"},
        {"pid": 3, "tid": 1, "chid": 3, "id_kind": "ch", "proc_name": "qtg_actuator_rm"},
        {"pid": 2, "tid": 1, "chid": 2, "id_kind": "ch", "proc_name": "qtg_planner_rm"},
    ]
    rev_res = qap.build_deterministic_patches(reversed_rep, verify_cc=False, repo_root=ROOT, allow_repo_diff=True)
    assert len(rev_res["findings"]) == 1
    rev_f = rev_res["findings"][0]
    assert rev_f["patch_kind"] == "advisory_snippet" and rev_f["unified_diff"] == "", (
        "reversing ONLY the ring direction must degrade to advisory_snippet"
    )
    print("  [PASS] e2e_copilot_topology_truncation_and_modeled_prose_guards")
    passed += 1

    # 26. diff catches per-metric IPC sample loss, inclusive 10 us noise floor, and binary .kev disguised as .txt
    tp_ipc_base = OUT / "diff_ipc_base.txt"
    tp_ipc_lost = OUT / "diff_ipc_lost.txt"
    tp_floor_10us = OUT / "diff_floor_10us.txt"
    tp_ipc_base.write_text(
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:30\n"
        "t:0x00002710 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:30\n"
        "t:0x00003000 CPU:00 COMM    :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:30\n"
        "t:0x00005000 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:10 spid:20 stid:1 chid:1\n",
        encoding="utf-8",
    )
    tp_ipc_lost.write_text(
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:30\n"
        "t:0x00002710 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:30\n",
        encoding="utf-8",
    )
    # Candidate has dispatch latency 20000 ns (10000 -> 20000 ns = exact +10.00 us inclusive floor, +100% > 25%)
    tp_floor_10us.write_text(
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:30\n"
        "t:0x00004e20 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:30\n"
        "t:0x00005000 CPU:00 COMM    :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:30\n"
        "t:0x00007000 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:10 spid:20 stid:1 chid:1\n",
        encoding="utf-8",
    )
    run([str(BIN_QTG), "diff", str(tp_ipc_base), str(tp_ipc_lost)], expect_rc=2)
    # Reverse direction: baseline had NO IPC samples, candidate newly gained IPC samples -> MUST PASS (0), NOT false regression!
    run([str(BIN_QTG), "diff", str(tp_ipc_lost), str(tp_ipc_base)], expect_rc=0)
    run([str(BIN_QTG), "diff", str(tp_ipc_base), str(tp_floor_10us), "--max-regression-pct", "25"], expect_rc=2)
    # Truncated binary .kev disguised with .txt extension MUST still be sniffed as binary and fail with exit 1!
    disguised_txt = OUT / "disguised_trunc.txt"
    disguised_txt.write_bytes((LIVE_QNX8_DIR / "qnx8_healthy.kev").read_bytes()[:-5])
    run([str(BIN_QTG), "check-sla", str(disguised_txt), "--no-color"], expect_rc=1)
    # Plain traceprinter .txt mentioning TRACE_HEADER_BEGIN (without full binary header framing) parses cleanly as text!
    tp_mention = OUT / "tp_mentions_hdr.txt"
    tp_mention.write_text(
        "  TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "# Note: plain text mentioning TRACE_HEADER_BEGIN\n"
        "t:0x00000000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:30\n"
        "t:0x00001000 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:30\n"
        "t:0x00002000 CPU:00 COMM    :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:30\n"
        "t:0x00004000 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:10 spid:20 stid:1 chid:1\n",
        encoding="utf-8",
    )
    run([str(BIN_QTG), "check-sla", str(tp_mention), "--no-color"], expect_rc=0)
    # Reject leading-whitespace negative wrap in --limit
    run([str(BIN_QTG), "inspect", str(tp_mention), "--limit", " -18446744073709551611"], expect_rc=1)
    print("  [PASS] e2e_diff_metric_loss_inclusive_10us_and_binary_renamed_txt")
    passed += 1

    # 27. Report studio & AI patch copilot escape XSS in string fields AND reject malformed non-int numeric fields!
    xss_str_rep = dict(col_rep)
    xss_str_rep["deadlock_cycles"] = [{
        "detected_at_ns": 1000, "truncated": False,
        "nodes": [{"pid": 10, "tid": 1, "chid": 1, "id_kind": "<img src=x>", "proc_name": "<b>bad</b><script>alert(1)</script>"}],
    }]
    xss_json = OUT / "xss_report.json"
    xss_html = OUT / "xss_report.html"
    xss_json.write_text(json.dumps(xss_str_rep), encoding="utf-8")
    run([sys.executable, str(REPORT_PY), str(xss_json), str(xss_html)], expect_rc=0)
    xss_txt = xss_html.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in xss_txt and "<img src=x>" not in xss_txt and "<b>bad</b>" not in xss_txt
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in xss_txt
    # Malformed non-int numeric field MUST be explicitly rejected (exit 1), never silently fabricated as 0/1!
    bad_num_rep = dict(col_rep)
    bad_num_rep["deadlock_cycles"] = [{
        "detected_at_ns": 1000, "truncated": False,
        "nodes": [{"pid": 10, "tid": "<script>alert(1)</script>", "chid": 1, "id_kind": "ch", "proc_name": "a_rm"}],
    }]
    bad_num_json = OUT / "bad_num_report.json"
    bad_num_json.write_text(json.dumps(bad_num_rep), encoding="utf-8")
    run([sys.executable, str(REPORT_PY), str(bad_num_json), str(OUT / "bad_num.html")], expect_rc=1)
    run([sys.executable, str(AI_PATCH_PY), str(bad_num_json)], expect_rc=1)
    print("  [PASS] e2e_report_studio_xss_and_type_validation")
    passed += 1

    # 28. Patch verification works cleanly even when TMPDIR is nested inside the git checkout!
    nested_tmp = OUT / "nested_tmpdir_check"
    nested_tmp.mkdir(parents=True, exist_ok=True)
    orig_tmpdir = os.environ.get("TMPDIR")
    os.environ["TMPDIR"] = str(nested_tmp)
    try:
        run(
            [
                sys.executable, str(AI_PATCH_PY), str(OUT / "deadlock.json"),
                "--allow-demo-diff",
                "--out-json", str(OUT / "nested_tmp_patch.json"), "--verify-cc",
            ],
            expect_rc=0,
        )
        nt_doc = json.loads((OUT / "nested_tmp_patch.json").read_text(encoding="utf-8"))
        assert nt_doc["findings"][0]["patch_applies"] is True and nt_doc["findings"][0]["target_build_passed"] is True
    finally:
        if orig_tmpdir is None:
            os.environ.pop("TMPDIR", None)
        else:
            os.environ["TMPDIR"] = orig_tmpdir
    print("  [PASS] e2e_tmpdir_inside_repo_patch_verification")
    passed += 1

    # 29. Truncated cycle SVG omits closing edge; malformed non-bool sla.passed / non-int timeline fail closed (exit 1)!
    trunc_rep = {
        "header": {"sysname": "QNX", "sys_release": "8.0.0", "machine": "x86pc", "nodename": "t", "cpu_num": 2, "cycles_per_sec": 1000000000},
        "summary": {
            "total_events": 10, "trace_duration_ns": 1000,
            "dispatch_p50_ns": 10, "dispatch_p99_ns": 10, "dispatch_max_ns": 10,
            "ipc_rtt_p50_ns": 10, "ipc_rtt_p99_ns": 10, "ipc_rtt_max_ns": 10,
            "timeline_truncated": True, "timeline_exported_slices": 5, "timeline_total_slices": 10,
        },
        "sla": {"passed": False, "violations": ["IPC DEADLOCK"]},
        "processes": [{"pid": 10, "name": "intra_rm", "has_aid_priority": True}],
        "channels": [], "ipc_edges": [],
        "deadlock_cycles": [{
            "detected_at_ns": 500, "truncated": True,
            "nodes": [
                {"pid": 10, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "intra_rm"},
                {"pid": 10, "tid": 2, "chid": 2, "id_kind": "ch", "proc_name": "intra_rm"},
                {"pid": 10, "tid": 3, "chid": 3, "id_kind": "ch", "proc_name": "intra_rm"},
            ],
        }],
        "priority_inversions": [], "pulse_channels": [], "aps_migrations": [], "timeline_slices": [],
    }
    trunc_json = OUT / "trunc_svg_schema.json"
    trunc_html = OUT / "trunc_svg_schema.html"
    trunc_json.write_text(json.dumps(trunc_rep), encoding="utf-8")
    run([sys.executable, str(REPORT_PY), str(trunc_json), str(trunc_html)], expect_rc=0)
    t_txt = trunc_html.read_text(encoding="utf-8")
    assert "SLA FAIL" in t_txt and "SLA PASS" not in t_txt
    assert t_txt.count('<line ') == 2, f"truncated 3-node SVG must draw 2 consecutive edges (no closing edge), got {t_txt.count('<line ')}"
    assert "closing edge omitted" in t_txt
    # Malformed string "false" for sla.passed and "bad" for timeline counts MUST fail closed with exit 1!
    bad_schema = json.loads(json.dumps(trunc_rep))
    bad_schema["sla"]["passed"] = "false"
    bad_schema["summary"]["timeline_exported_slices"] = "bad"
    bad_schema_json = OUT / "bad_schema.json"
    bad_schema_json.write_text(json.dumps(bad_schema), encoding="utf-8")
    run([sys.executable, str(REPORT_PY), str(bad_schema_json), str(OUT / "bad_schema.html")], expect_rc=1)
    run([sys.executable, str(AI_PATCH_PY), str(bad_schema_json)], expect_rc=1)
    print("  [PASS] e2e_report_truncated_svg_no_closing_edge_and_strict_schema")
    passed += 1

    # 30. POSIX-sim qtg-probe JSON reports honest simulation mode & never claims verified native ability
    assert probe_data["probe_mode"] == "posix_simulation"
    assert probe_data["qnx_native"] is False
    assert probe_data["prio_64_probe_nonroot"] is False
    assert probe_data["aid_priority_ability_queried"] is False
    assert probe_data["prio_64_setsched_allowed"] is False
    print("  [PASS] e2e_probe_posix_sim_honest_flags")
    passed += 1

    # 31. CLI rejects overlength --focus, missing option value (--json --no-markers), hex --max-regression-pct, and handles reversed text headers
    run([str(BIN_QTG), "check-sla", str(live_healthy), "--focus", "a" * 80], expect_rc=1)
    run([str(BIN_QTG), "check-sla", str(live_healthy), "--json", "--no-markers"], expect_rc=1)
    run([str(BIN_QTG), "diff", str(tp_base), str(tp_base), "--max-regression-pct", "0x10"], expect_rc=1)
    tp_rev = OUT / "tp_reversed_hdr.txt"
    tp_rev.write_text(
        "  TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "# TRACE_HEADER_END:: mentioned before TRACE_HEADER_BEGIN:: in plain comment\n"
        "t:0x00000000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:30\n"
        "t:0x00001000 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:30\n"
        "t:0x00002000 CPU:00 COMM    :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:30\n"
        "t:0x00004000 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:10 spid:20 stid:1 chid:1\n",
        encoding="utf-8",
    )
    run([str(BIN_QTG), "check-sla", str(tp_rev), "--no-color"], expect_rc=0)
    print("  [PASS] e2e_cli_strict_focus_opt_val_and_ordered_binary_sniff")
    passed += 1

    # 32. Spoofed third-party trace sharing all 3 bare basenames (+ fake nodename) stays strictly advisory_snippet
    #     EVEN WITH allow_repo_diff=True (while changing ONLY resmgr_path to /dev/qtg_sensor flips positive control!)
    spoof_rep = {
        "header": {"sysname": "QNX", "sys_release": "8.0.0", "nodename": "qnx8-posix-sim", "cpu_num": 2, "cycles_per_sec": 1000000000},
        "summary": {"total_events": 100, "trace_start_ns": 0, "trace_duration_ns": 1000000},
        "sla": {"passed": False, "violations": ["IPC DEADLOCK"]},
        "processes": [
            {"pid": 1, "name": "/opt/customer/qtg_sensor_rm"},
            {"pid": 2, "name": "/opt/customer/qtg_planner_rm"},
            {"pid": 3, "name": "/opt/customer/qtg_actuator_rm"},
        ],
        "channels": [{"owner_pid": 1, "chid": 1, "resmgr_path": "/dev/customer_bus"}],
        "deadlock_cycles": [{
            "detected_at_ns": 1000, "truncated": False,
            "nodes": [
                {"pid": 1, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "/opt/customer/qtg_sensor_rm"},
                {"pid": 2, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "/opt/customer/qtg_planner_rm"},
                {"pid": 3, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "/opt/customer/qtg_actuator_rm"},
            ],
        }],
        "priority_inversions": [], "pulse_channels": [], "aps_migrations": [],
    }
    spoof_res = qap.build_deterministic_patches(spoof_rep, verify_cc=False, repo_root=ROOT, allow_repo_diff=True)
    assert spoof_res["findings"][0]["patch_kind"] == "advisory_snippet" and spoof_res["findings"][0]["unified_diff"] == ""
    spoof_ctrl = json.loads(json.dumps(spoof_rep))
    spoof_ctrl["channels"][0]["resmgr_path"] = "/dev/qtg_sensor"
    spoof_ctrl_res = qap.build_deterministic_patches(spoof_ctrl, verify_cc=False, repo_root=ROOT, allow_repo_diff=True)
    assert spoof_ctrl_res["findings"][0]["patch_kind"] == "applicable_source_diff" and bool(spoof_ctrl_res["findings"][0]["unified_diff"])
    print("  [PASS] e2e_spoofed_demo_basenames_stay_advisory_only")
    passed += 1

    # 33. Stalling compiler killed under single wall-clock deadline + delimiter-safe Markdown code spans & honest LLM labels
    with tempfile.TemporaryDirectory(prefix="qtg_stall_cc_") as td:
        fake_bin = Path(td)
        stall_gcc = fake_bin / "gcc"
        stall_gcc.write_text("#!/bin/sh\necho 'stalling...' >&2\nsleep 30\n", encoding="utf-8")
        stall_gcc.chmod(stall_gcc.stat().st_mode | stat.S_IXUSR)
        orig_path = os.environ.get("PATH", "")
        orig_qnx_t = os.environ.get("QNX_TARGET")
        os.environ["PATH"] = f"{fake_bin}:{orig_path}"
        os.environ.pop("QNX_TARGET", None)
        t0 = time.monotonic()
        try:
            ok_st, msg_st = qap._verify_c_snippet("int x = 0; (void)x;", repo_root=ROOT, untrusted_llm=True, timeout_s=0.8)
        finally:
            os.environ["PATH"] = orig_path
            if orig_qnx_t is not None:
                os.environ["QNX_TARGET"] = orig_qnx_t
        dt = time.monotonic() - t0
        assert ok_st is False and "timed out" in msg_st and dt < 4.5, f"stalling compiler not killed in time: ok={ok_st} dt={dt:.2f}s msg={msg_st}"
        print(f"  [INFO] stalling compiler killed in {dt:.3f}s")
    assert qap._md_code_span("a`b``c") == "```a`b``c```"
    assert qap._md_code_span("`lead`") == "`` `lead` ``"
    unver_res = dict(spoof_res, llm_enriched=True, llm_model="mock`m", llm_compiler_verified=False, llm_executive_brief="Draft.", llm_compiler_verification="not run")
    unver_md = qap.render_markdown(unver_res)
    assert "(LLM Unverified)" in unver_md and "(Compiler-Verified LLM Loop)" not in unver_md and "``mock`m``" in unver_md
    ver_res = dict(unver_res, llm_compiler_verified=True)
    ver_md = qap.render_markdown(ver_res)
    assert "(Compiler-Verified LLM Loop)" in ver_md
    print("  [PASS] e2e_stalling_compiler_wall_clock_killed_and_md_code_spans")
    passed += 1

    # 34. Process-level SVG renders self-send cycle loop AND exact cycle channel (never busiest non-cycle channel!)
    svg_edge_rep = {
        "header": {"sysname": "QNX", "sys_release": "8.0.0", "machine": "x86pc", "nodename": "t", "cpu_num": 2, "cycles_per_sec": 1000000000},
        "summary": {"total_events": 20, "trace_duration_ns": 1000, "dispatch_p50_ns": 10, "dispatch_p99_ns": 10, "dispatch_max_ns": 10, "ipc_rtt_p50_ns": 10, "ipc_rtt_p99_ns": 10, "ipc_rtt_max_ns": 10},
        "sla": {"passed": False, "violations": ["IPC DEADLOCK"]},
        "processes": [{"pid": 10, "name": "alpha_rm", "has_aid_priority": True}, {"pid": 20, "name": "beta_rm", "has_aid_priority": True}],
        "channels": [],
        "ipc_edges": [
            {"from_pid": 10, "from_tid": 1, "to_pid": 20, "to_tid": 1, "chid": 99, "id_kind": "ch", "msg_count": 500, "active": False},
            {"from_pid": 10, "from_tid": 1, "to_pid": 20, "to_tid": 1, "chid": 7, "id_kind": "ch", "msg_count": 1, "active": True},
        ],
        "deadlock_cycles": [
            {"detected_at_ns": 100, "truncated": False, "nodes": [
                {"pid": 10, "tid": 1, "chid": 7, "id_kind": "ch", "proc_name": "alpha_rm"},
                {"pid": 20, "tid": 1, "chid": 8, "id_kind": "ch", "proc_name": "beta_rm"},
            ]},
            {"detected_at_ns": 200, "truncated": False, "nodes": [
                {"pid": 10, "tid": 1, "chid": 42, "id_kind": "ch", "proc_name": "alpha_rm"},
            ]},
        ],
        "priority_inversions": [], "pulse_channels": [], "aps_migrations": [], "timeline_slices": [],
    }
    svg_edge_json = OUT / "svg_exact_cycle.json"
    svg_edge_html = OUT / "svg_exact_cycle.html"
    svg_edge_json.write_text(json.dumps(svg_edge_rep), encoding="utf-8")
    run([sys.executable, str(REPORT_PY), str(svg_edge_json), str(svg_edge_html)], expect_rc=0)
    se_txt = svg_edge_html.read_text(encoding="utf-8")
    assert "MsgSend ch:7" in se_txt and "MsgSend ch:8" in se_txt and "MsgSend ch:42" in se_txt
    assert "ch:99" not in se_txt, "non-cycle busiest channel must not overwrite exact cycle channel label"
    print("  [PASS] e2e_svg_self_edge_and_exact_cycle_channel_label")
    passed += 1

    # 35. Verify SHA-256 manifest in samples/qnx8_live/README.md matches ALL 5 EXACT UNIQUE bundled live QNX 8.0 .kev captures
    manifest_txt = (LIVE_QNX8_DIR / "README.md").read_text(encoding="utf-8")
    entries = re.findall(r"^([0-9a-f]{64})\s+(samples/qnx8_live/qnx8_[a-z-]+\.kev)$", manifest_txt, re.M)
    expected_paths = {
        "samples/qnx8_live/qnx8_healthy.kev",
        "samples/qnx8_live/qnx8_deadlock.kev",
        "samples/qnx8_live/qnx8_prio-inversion.kev",
        "samples/qnx8_live/qnx8_aid-cap.kev",
        "samples/qnx8_live/qnx8_pulse-storm.kev",
    }
    found_paths = [rel_p for _, rel_p in entries]
    assert len(entries) == 5 and set(found_paths) == expected_paths, (
        f"expected exact 5 unique SHA-256 manifest paths, found {found_paths}"
    )
    for expected_hex, rel_p in entries:
        actual_hex = hashlib.sha256((ROOT / rel_p).read_bytes()).hexdigest()
        assert actual_hex == expected_hex, f"SHA-256 mismatch for {rel_p}: {actual_hex} != {expected_hex}"
    print("  [PASS] e2e_sha256_manifest_verified")
    passed += 1

    # 36. Shared strict schema rejects missing tid, missing high_pid, null proc name, missing timeline pid cleanly (exit 1, zero traceback!)
    malformed_cases = []
    m1 = json.loads(json.dumps(col_rep))
    m1["deadlock_cycles"] = [{"detected_at_ns": 100, "nodes": [{"pid": 10, "chid": 1}]}]  # missing tid
    malformed_cases.append(("missing_tid", m1))
    m2 = json.loads(json.dumps(col_rep))
    m2["priority_inversions"] = [{"kind": "CLASSIC_PREEMPT", "high_tid": 1, "high_prio": 50, "server_pid": 20, "server_tid": 1, "server_prio": 12, "preemptor_pid": 10, "preemptor_tid": 1, "preemptor_prio": 30, "chid": 1, "duration_ns": 100}]
    malformed_cases.append(("missing_high_pid", m2))
    m3 = json.loads(json.dumps(col_rep))
    m3["processes"] = [{"pid": 10, "name": None}]
    malformed_cases.append(("null_proc_name", m3))
    m4 = json.loads(json.dumps(col_rep))
    m4["timeline_slices"] = [{"cpu": 0, "tid": 1, "priority": 20, "start_ns": 0, "end_ns": 100}]  # missing pid
    malformed_cases.append(("missing_tl_pid", m4))
    for label, bad_obj in malformed_cases:
        bp = OUT / f"malformed_{label}.json"
        bp.write_text(json.dumps(bad_obj), encoding="utf-8")
        cp_r = run([sys.executable, str(REPORT_PY), str(bp), str(OUT / f"malformed_{label}.html")], expect_rc=1)
        assert "Traceback" not in cp_r.stderr and "ERROR:" in cp_r.stderr, f"report traceback on {label}: {cp_r.stderr}"
        cp_a = run([sys.executable, str(AI_PATCH_PY), str(bp)], expect_rc=1)
        assert "Traceback" not in cp_a.stderr and "ERROR:" in cp_a.stderr, f"ai_patch traceback on {label}: {cp_a.stderr}"
    print("  [PASS] e2e_strict_shared_schema_rejects_malformed_without_traceback")
    passed += 1

    # 37. Default external report stays strictly advisory_snippet ONLY unless --allow-demo-diff is explicitly passed!
    for demo_rep_path in (OUT / "live_deadlock.json", OUT / "deadlock.json"):
        ext_out = OUT / f"ext_default_{demo_rep_path.stem}.json"
        run([sys.executable, str(AI_PATCH_PY), str(demo_rep_path), "--out-json", str(ext_out)], expect_rc=0)
        ext_doc = json.loads(ext_out.read_text(encoding="utf-8"))
        assert ext_doc["findings"] and all(
            f["patch_kind"] == "advisory_snippet" and f["unified_diff"] == ""
            for f in ext_doc["findings"]
        ), f"external default unexpectedly emitted repo diff for {demo_rep_path}"
    print("  [PASS] e2e_default_external_report_always_advisory_without_allow_demo_diff")
    passed += 1

    # 38. Compiler process-group cleanup handles selector setup errors AND grandchildren outliving the
    #     leader, driven by FIXED SAFE RELATIVE pid filenames inside an isolated temp working directory
    #     whose path contains spaces (no arbitrary temp paths interpolated into shell scripts).
    import selectors as _sel_mod
    with tempfile.TemporaryDirectory(prefix="qtg_gc_cc_") as td:
        tdp = Path(td) / "compiler work dir"
        tdp.mkdir(parents=True, exist_ok=True)
        assert " " in str(tdp), "isolated compiler work dir must contain a space for this test"
        # (a) Fake compiler leader exits immediately while background grandchild holds stderr open for 30s
        gc_sh = tdp / "gc_cc.sh"
        gc_sh.write_text(
            "#!/bin/sh\n(sleep 30) &\necho $! > grandchild.pid\nexit 0\n",
            encoding="utf-8",
        )
        gc_sh.chmod(gc_sh.stat().st_mode | stat.S_IXUSR)
        t0 = time.monotonic()
        rc_gc, _, err_gc = qap._run_bounded_compiler([str(gc_sh)], str(tdp), qap._minimal_cc_env(), timeout_s=2.0)
        dt_gc = time.monotonic() - t0
        assert rc_gc == 0 and err_gc is None and dt_gc < 1.5, (
            f"leader exit with lingering grandchild hung or failed: rc={rc_gc} dt={dt_gc:.2f}s err={err_gc}"
        )
        pid_file = tdp / "grandchild.pid"
        assert pid_file.is_file(), "grandchild pid file was never written (relative path + space dir)"
        gpid = int(pid_file.read_text(encoding="utf-8").strip())
        dead = False
        for _ in range(20):
            try:
                os.kill(gpid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                dead = True
                break
        assert dead, f"orphaned grandchild pid={gpid} survived process-group kill!"

        # (b) Selector creation throws OSError -> child must STILL be killed & reaped cleanly!
        sel_pid_file = tdp / "sel_child.pid"
        sleep_sh = tdp / "sleep_cc.sh"
        sleep_sh.write_text("#!/bin/sh\necho $$ > sel_child.pid\nsleep 30\n", encoding="utf-8")
        sleep_sh.chmod(sleep_sh.stat().st_mode | stat.S_IXUSR)
        orig_sel = _sel_mod.DefaultSelector
        def _boom_sel() -> object:
            for _ in range(200):
                if sel_pid_file.is_file() and sel_pid_file.stat().st_size:
                    break
                time.sleep(0.005)
            raise OSError("simulated selector failure")
        _sel_mod.DefaultSelector = _boom_sel  # type: ignore[assignment]
        try:
            rc_se, _, err_se = qap._run_bounded_compiler([str(sleep_sh)], str(tdp), qap._minimal_cc_env(), timeout_s=1.0)
        finally:
            _sel_mod.DefaultSelector = orig_sel  # type: ignore[assignment]
        assert rc_se is None and err_se is not None and "compiler monitor error" in err_se
        assert sel_pid_file.is_file(), "selector failure was not tested with a running child"
        if sel_pid_file.is_file():
            spid = int(sel_pid_file.read_text(encoding="utf-8").strip())
            sdead = False
            for _ in range(20):
                try:
                    os.kill(spid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    sdead = True
                    break
            assert sdead, f"child pid={spid} survived selector setup failure!"

        # (c) FAIL CLOSED when os.waitid / WNOWAIT supervision is unavailable (NEVER a poll() fallback
        #     that could report a false success!)
        ok_sh = tdp / "ok_relative.sh"
        ok_sh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ok_sh.chmod(ok_sh.stat().st_mode | stat.S_IXUSR)
        orig_waitid_ok = qap._WAITID_NOWAIT_OK
        orig_os_waitid = os.waitid
        qap._WAITID_NOWAIT_OK = False
        os.waitid = None  # type: ignore[assignment]
        try:
            rc_nw, _, err_nw = qap._run_bounded_compiler([str(ok_sh)], str(tdp), qap._minimal_cc_env(), timeout_s=1.0)
        finally:
            qap._WAITID_NOWAIT_OK = orig_waitid_ok
            os.waitid = orig_os_waitid
        assert err_nw is not None and "waitid" in err_nw, f"missing waitid must fail closed, got err={err_nw}"
        assert rc_nw != 0, f"missing waitid must never be reported as exit code 0, got rc={rc_nw}"

        # (d) FAIL CLOSED on ECHILD (lost child ownership) -> never a false exit 0!
        orig_peek = qap._peek_child_exit
        def _echild(_pid: int) -> object:
            raise ChildProcessError("simulated ECHILD")
        qap._peek_child_exit = _echild  # type: ignore[assignment]
        try:
            rc_ec, _, err_ec = qap._run_bounded_compiler([str(ok_sh)], str(tdp), qap._minimal_cc_env(), timeout_s=1.0)
        finally:
            qap._peek_child_exit = orig_peek  # type: ignore[assignment]
        assert err_ec is not None and "ECHILD" in err_ec, f"ECHILD must be surfaced, got err={err_ec}"
        assert rc_ec is None or rc_ec != 0, f"ECHILD must never be reported as exit code 0, got rc={rc_ec}"
    print("  [PASS] e2e_compiler_cleanup_selector_error_and_orphaned_grandchild")
    passed += 1

    # 39. Failed LLM network call renders honest "(LLM Failed — Deterministic Fallback)", NEVER "(Air-Gapped Deterministic)"!
    orig_u39 = urllib.request.urlopen
    orig_k39 = os.environ.get("QTG_LLM_API_KEY")
    os.environ["QTG_LLM_API_KEY"] = "test-mock-key-39"
    try:
        def _net_fail(req: object, timeout: int = 25) -> object:
            raise urllib.error.URLError("simulated network unreachable")
        urllib.request.urlopen = _net_fail  # type: ignore[assignment]
        base39 = qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT)
        r39 = qap.enrich_with_llm(base39, dl_json, verify_cc=False, repo_root=ROOT)
        assert r39["llm_attempted"] is True and r39["llm_enriched"] is False
        md39 = qap.render_markdown(r39)
        assert "(LLM Failed — Deterministic Fallback)" in md39
        assert "(Air-Gapped Deterministic)" not in md39
        assert "**LLM Status:**" in md39
    finally:
        urllib.request.urlopen = orig_u39
        if orig_k39 is None:
            os.environ.pop("QTG_LLM_API_KEY", None)
        else:
            os.environ["QTG_LLM_API_KEY"] = orig_k39
    print("  [PASS] e2e_failed_llm_network_not_labeled_air_gapped")
    passed += 1

    # 40. Reject bare {"sla":{"passed":true}}, contradictory passed+violations, huge int OverflowError, deep JSON RecursionError & unwritable out path cleanly (zero traceback!)
    bare_pass = OUT / "bare_sla_pass.json"
    bare_pass.write_text('{"sla": {"passed": true}}', encoding="utf-8")
    contra_pass = json.loads(json.dumps(col_rep))
    contra_pass["sla"] = {"passed": True, "violations": ["IPC DEADLOCK"]}
    contra_p = OUT / "contra_sla_pass.json"
    contra_p.write_text(json.dumps(contra_pass), encoding="utf-8")
    huge_ns = json.loads(json.dumps(col_rep))
    huge_ns["summary"]["trace_duration_ns"] = 10**400
    huge_ns_p = OUT / "huge_ns.json"
    huge_ns_p.write_text(json.dumps(huge_ns), encoding="utf-8")
    deep_json_p = OUT / "deep_nested.json"
    deep_json_p.write_text("[" * 4000 + "]" * 4000, encoding="utf-8")
    for bad_p in (bare_pass, contra_p, huge_ns_p, deep_json_p):
        cp_r = run([sys.executable, str(REPORT_PY), str(bad_p), str(OUT / f"{bad_p.stem}.html")], expect_rc=1)
        assert "Traceback" not in cp_r.stderr and "ERROR:" in cp_r.stderr, f"report traceback on {bad_p}: {cp_r.stderr}"
        cp_a = run([sys.executable, str(AI_PATCH_PY), str(bad_p)], expect_rc=1)
        assert "Traceback" not in cp_a.stderr and "ERROR:" in cp_a.stderr, f"ai_patch traceback on {bad_p}: {cp_a.stderr}"
    cp_ro = run([sys.executable, str(REPORT_PY), str(col_json), "/dev/null/impossible_dir/out.html"], expect_rc=1)
    assert "Traceback" not in cp_ro.stderr and "ERROR:" in cp_ro.stderr
    cp_ao = run([sys.executable, str(AI_PATCH_PY), str(col_json), "--out-md", "/dev/null/impossible_dir/out.md"], expect_rc=1)
    assert "Traceback" not in cp_ao.stderr and "ERROR:" in cp_ao.stderr
    print("  [PASS] e2e_rejects_empty_sla_contradictory_overflow_deep_json_and_unwritable_out")
    passed += 1

    # 41. Continuously-streaming post-leader grandchild exits immediately within byte cap + killpg OSError surfaced!
    with tempfile.TemporaryDirectory(prefix="qtg_noisy_gc_") as td:
        tdp = Path(td) / "noisy compiler dir"
        tdp.mkdir(parents=True, exist_ok=True)
        assert " " in str(tdp), "isolated noisy-compiler work dir must contain a space for this test"
        gpid_file = tdp / "noisy_gc.pid"
        noisy_sh = tdp / "noisy_gc.sh"
        # Fixed safe RELATIVE pid filename: no temp path is ever interpolated into the shell script.
        noisy_sh.write_text(
            "#!/bin/sh\n(while true; do printf 'spamspamspamspamspamspam\\n' >&2; done) &\necho $! > noisy_gc.pid\nsleep 0.05\nexit 0\n",
            encoding="utf-8",
        )
        noisy_sh.chmod(noisy_sh.stat().st_mode | stat.S_IXUSR)
        t0 = time.monotonic()
        rc_ng, err_bytes_ng, err_ng = qap._run_bounded_compiler([str(noisy_sh)], str(tdp), qap._minimal_cc_env(), timeout_s=3.0)
        dt_ng = time.monotonic() - t0
        assert rc_ng == 0 and err_ng is None and dt_ng < 1.5, (
            f"continuously-streaming grandchild bypassed post-exit cap or stalled: rc={rc_ng} dt={dt_ng:.2f}s err={err_ng}"
        )
        assert len(err_bytes_ng) <= 8192, f"captured stderr exceeded cap: {len(err_bytes_ng)}"
        assert gpid_file.is_file(), "noisy grandchild PID file was never written (child failed to launch)"
        ngpid = int(gpid_file.read_text(encoding="utf-8").strip())
        ng_dead = False
        for _ in range(20):
            try:
                os.kill(ngpid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                ng_dead = True
                break
        assert ng_dead, f"noisy grandchild pid={ngpid} survived process-group kill!"

        # killpg raising PermissionError MUST surface cleanup failure even when leader exited 0!
        ok_sh = tdp / "ok.sh"
        ok_sh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ok_sh.chmod(ok_sh.stat().st_mode | stat.S_IXUSR)
        orig_killpg = os.killpg
        def _deny_killpg(pgid: int, sig: int) -> None:
            raise PermissionError("simulated EPERM on killpg")
        os.killpg = _deny_killpg  # type: ignore[assignment]
        try:
            rc_kp, _, err_kp = qap._run_bounded_compiler([str(ok_sh)], str(tdp), qap._minimal_cc_env(), timeout_s=1.0)
        finally:
            os.killpg = orig_killpg
        assert err_kp is not None and "cleanup failed" in err_kp, f"expected cleanup failure when killpg raises EPERM, got rc={rc_kp} err={err_kp}"
    print("  [PASS] e2e_noisy_post_leader_drain_bounded_and_killpg_error_surfaced")
    passed += 1

    # 42. Flush-only BrokenPipeError + REAL closed OS pipe (exit 1, NOT 120!) + runtime deadlock/pulse error checks
    import io
    class _FlushFailStdout(io.StringIO):
        def flush(self) -> None:
            raise BrokenPipeError("simulated broken stdout on flush")
    orig_stdout = sys.stdout
    orig_argv_42 = sys.argv
    sys.stdout = _FlushFailStdout()
    try:
        sys.argv = ["qtg_ai_patch.py", str(col_json)]
        assert qap.main() == 1
        import qtg_report as qrep
        assert qrep.main(["qtg_report.py", str(col_json), str(OUT / "bp_test.html")]) == 1
    finally:
        sys.stdout = orig_stdout
        sys.argv = orig_argv_42

    # REAL closed OS pipe via subprocess: stdout closed BEFORE child writes -> MUST exit 1 (NEVER 120) with zero traceback!
    for py_cmd in (
        [sys.executable, str(AI_PATCH_PY), str(OUT / "deadlock.json")],
        [sys.executable, str(REPORT_PY), str(col_json), str(OUT / "bp_real.html")],
    ):
        r_fd, w_fd = os.pipe()
        os.close(r_fd)  # Reader closed immediately -> writing to w_fd yields EPIPE / BrokenPipeError!
        try:
            cp_bp = subprocess.run(py_cmd, stdout=w_fd, stderr=subprocess.PIPE, text=True, timeout=30)
        finally:
            os.close(w_fd)
        assert cp_bp.returncode == 1, f"closed OS pipe expected rc=1 (not 120), got {cp_bp.returncode} stderr={cp_bp.stderr}"
        assert "Traceback" not in cp_bp.stderr and "Exception ignored" not in cp_bp.stderr, f"unclean shutdown stderr: {cp_bp.stderr}"
    print("  [PASS] e2e_flush_and_real_closed_pipe_exit_1_clean")
    passed += 1

    # 43. LLM origin/credential binding, outbound allowlist, redirect refusal & fail-closed cases!
    import http.server
    import threading

    orig_k43 = os.environ.get("QTG_LLM_API_KEY")
    orig_ok43 = os.environ.get("OPENAI_API_KEY")
    orig_u43 = os.environ.get("QTG_LLM_BASE_URL")
    orig_open43 = urllib.request.urlopen

    received: list[dict[str, object]] = []

    class _TrackingHandler(http.server.BaseHTTPRequestHandler):
        """Records EVERY request (path, headers, body) and serves a controllable chat completion."""

        response_text = "```c\nint ok = 1; (void)ok;\n```"

        def log_message(self, *args: object) -> None:  # keep the test output silent
            return

        def _record_and_reply(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            received.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})
            if self.path.startswith("/redirect"):
                # Would leak the bearer token/target to /leaked if redirects were ever followed.
                self.send_response(302)
                self.send_header("Location", "/leaked")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = json.dumps(
                {"choices": [{"message": {"content": _TrackingHandler.response_text}}]}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:
            self._record_and_reply()

        def do_GET(self) -> None:
            self._record_and_reply()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TrackingHandler)
    server_port = int(server.server_address[1])
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    # Instrument the actual CLI subprocess before it imports the application.
    # A DNS/connect attempt gets a distinct exit even if application code catches exceptions.
    guard_code = r"""
import os, runpy, socket, sys
def audit(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.gethostbyaddr", "socket.getnameinfo", "socket.sendto"}:
        os._exit(86)
sys.addaudithook(audit)
print("network audit active", file=sys.stderr, flush=True)
if sys.argv[1] == "probe-dns":
    socket.getaddrinfo("localhost", 80)
elif sys.argv[1] == "probe-connect":
    socket.socket().connect(("127.0.0.1", 1))
else:
    del sys.argv[0]
    sys.path.insert(0, os.path.dirname(sys.argv[0]))
    runpy.run_path(sys.argv[0], run_name="__main__")
"""
    guarded = [sys.executable, "-c", guard_code]
    for probe in ("probe-dns", "probe-connect"):
        control = subprocess.run([*guarded, probe], capture_output=True, text=True, timeout=10)
        assert control.returncode == 86 and "network audit active" in control.stderr, probe

    # Separately intercept in-process client calls for the rejected URL cases.
    import socket
    from unittest.mock import patch, DEFAULT
    no_network = patch.multiple(socket, getaddrinfo=DEFAULT,
                                create_connection=DEFAULT)
    denied = no_network.start()
    for call in denied.values():
        call.side_effect = AssertionError("unexpected network call")
    direct_connect = patch.object(socket.socket, "connect", side_effect=AssertionError("unexpected connect"))
    connect_spy = direct_connect.start()
    guard_active = True
    refused_secret = "sk-fake-secret-do-not-echo"
    refused_urls = [
        "https://api.openai.com:8443/v1",
        "https://u:p@api.openai.com/v1",
        f"https://custom-llm.example/v1?token={refused_secret}",
        f"https://custom-llm.example/v1#{refused_secret}",
        "http://example.com/v1",
    ]
    try:
        # (a) Missing API key with --llm --verify-cc MUST fail closed (exit 1) without reaching the loopback mock.
        env_nokey = {k: v for k, v in os.environ.items() if k not in ("QTG_LLM_API_KEY", "OPENAI_API_KEY", "QTG_LLM_BASE_URL")}
        cp_nk = subprocess.run(
            [*guarded, str(AI_PATCH_PY), str(OUT / "deadlock.json"), "--llm", "--verify-cc"],
            env=env_nokey, capture_output=True, text=True, timeout=30,
        )
        assert "network audit active" in cp_nk.stderr
        assert cp_nk.returncode == 1 and "LLM candidate verification failed" in cp_nk.stderr
        assert len(received) == 0, f"missing-key run reached the loopback mock, saw {received}"

        # (b) Every REFUSED origin must produce ZERO outbound requests and never echo the URL/secret.
        os.environ.pop("QTG_LLM_API_KEY", None)
        os.environ["OPENAI_API_KEY"] = "sk-ambient-must-not-leak"
        os.environ.pop("QTG_LLM_BASE_URL", None)

        refused_attempts: list[tuple[str, str]] = []
        # Ambient OPENAI_API_KEY must never be bound to a non-canonical origin (port/userinfo/query).
        for bad_url in (refused_urls[0], refused_urls[1], refused_urls[2], refused_urls[3]):
            os.environ["QTG_LLM_BASE_URL"] = bad_url
            r_bad = qap.enrich_with_llm(
                qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT),
                dl_json, verify_cc=True, repo_root=ROOT,
            )
            assert r_bad["llm_attempted"] is False, f"non-canonical origin must be refused: {bad_url}"
            refused_attempts.append((bad_url, str(r_bad.get("llm_note", "")) + str(r_bad.get("llm_compiler_verification", ""))))

        # A local custom QTG_LLM_BASE_URL with only the AMBIENT key must also be refused.
        os.environ.pop("OPENAI_API_KEY", None)
        os.environ.pop("QTG_LLM_BASE_URL", None)
        os.environ["OPENAI_API_KEY"] = "sk-ambient-must-not-leak"
        os.environ["QTG_LLM_BASE_URL"] = f"http://127.0.0.1:{server_port}/v1"
        r_local_ambient = qap.enrich_with_llm(
            qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT),
            dl_json, verify_cc=True, repo_root=ROOT,
        )
        assert r_local_ambient["llm_attempted"] is False
        assert "requires explicit QTG_LLM_API_KEY" in str(r_local_ambient.get("llm_compiler_verification", ""))
        refused_attempts.append(("localhost-with-ambient-key", str(r_local_ambient.get("llm_note", ""))))

        # Plain http:// against a REMOTE host is refused even with an explicit key.
        os.environ["QTG_LLM_API_KEY"] = "sk-explicit"
        os.environ["QTG_LLM_BASE_URL"] = refused_urls[4]
        r_http = qap.enrich_with_llm(
            qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT),
            dl_json, verify_cc=True, repo_root=ROOT,
        )
        assert r_http["llm_attempted"] is False and "non-HTTPS" in str(r_http.get("llm_compiler_verification", ""))
        refused_attempts.append((refused_urls[4], str(r_http.get("llm_note", ""))))

        # Nothing above may reach the network, and no refused URL / synthetic secret may be echoed.
        assert len(received) == 0, f"refused credentials/origins must make ZERO outbound calls, saw {received}"
        for bad_url, note in refused_attempts:
            for needle in (bad_url, refused_secret, "sk-ambient-must-not-leak", "sk-explicit"):
                assert needle not in note, f"refused URL/secret leaked into llm_note/verification: {note!r}"
        leak_json = OUT / "llm_refused.json"
        leak_json.unlink(missing_ok=True)
        cp_leak = subprocess.run(
            [*guarded, str(AI_PATCH_PY), str(OUT / "deadlock.json"), "--llm", "--verify-cc",
             "--out-json", str(leak_json)],
            env={**env_nokey, "OPENAI_API_KEY": "sk-ambient-must-not-leak",
                 "QTG_LLM_BASE_URL": f"https://custom-llm.example/v1?token={refused_secret}"},
            capture_output=True, text=True, timeout=30,
        )
        assert "network audit active" in cp_leak.stderr
        assert cp_leak.returncode == 1
        leak_payload = leak_json.read_text(encoding="utf-8") if leak_json.is_file() else ""
        for needle in (refused_secret, "custom-llm.example", "sk-ambient-must-not-leak"):
            assert needle not in cp_leak.stderr and needle not in cp_leak.stdout, (
                f"refused origin/secret echoed by the CLI: {cp_leak.stderr!r}"
            )
            assert needle not in leak_payload, f"refused origin/secret echoed into the JSON llm_note: {needle}"
        assert "llm_note" in leak_payload and "refused" in leak_payload
        assert len(received) == 0, "refused CLI run reached the loopback mock"

        no_network.stop()
        direct_connect.stop()
        guard_active = False
        connect_spy.assert_not_called()
        for call in denied.values():
            call.assert_not_called()

        # (c) An HTTP 302 redirect must be REFUSED: no second request may ever reach /leaked.
        os.environ["QTG_LLM_API_KEY"] = "synthetic-test-key"
        os.environ.pop("OPENAI_API_KEY", None)
        os.environ["QTG_LLM_BASE_URL"] = f"http://127.0.0.1:{server_port}/redirect"
        r_redir = qap.enrich_with_llm(
            qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT),
            dl_json, verify_cc=True, repo_root=ROOT,
        )
        assert r_redir["llm_attempted"] is True
        assert r_redir["llm_compiler_verified"] is False
        assert "HTTP 302" in str(r_redir.get("llm_compiler_verification", "")), (
            f"expected a refused-redirect HTTP 302 diagnostic, got {r_redir.get('llm_compiler_verification')!r}"
        )
        redirected_paths = [str(r["path"]) for r in received]
        assert any(p.startswith("/redirect/chat/completions") for p in redirected_paths), (
            f"redirect control request missing: {redirected_paths}"
        )
        assert not any("/leaked" in p for p in redirected_paths), (
            f"redirect was FOLLOWED (bearer token replay!): {redirected_paths}"
        )

        # (d) PERMITTED loopback mock: exact destination/credential + allowlisted, bounded context.
        os.environ["QTG_LLM_BASE_URL"] = f"http://127.0.0.1:{server_port}/v1"
        os.environ["QTG_LLM_API_KEY"] = "synthetic-test-key"
        mark_d = len(received)
        leaky_rep = json.loads(json.dumps(dl_json))
        leaky_rep["header"]["nodename"] = "SECRET_INTERNAL_HOST_99"
        leaky_rep["header"]["extra_token"] = "LEAK_HEADER_SECRET"
        leaky_rep["summary"]["extra_dump"] = "LEAK_SUMMARY_SECRET"
        leaky_rep["summary"]["focus_proc"] = "F" * 4000
        leaky_rep["deadlock_cycles"][0]["nodes"][0]["proc_name"] = "N" * 400
        leaky_rep["deadlock_cycles"][0]["nodes"][0]["nested"] = {"deep": "LEAK_NESTED_SECRET"}
        leaky_rep["processes"] = [{"pid": 1, "name": "P" * 4000, "nested": {"deep": "LEAK_PROC_SECRET"}}]
        r_al = qap.enrich_with_llm(
            qap.build_deterministic_patches(leaky_rep, verify_cc=False, repo_root=ROOT),
            leaky_rep, verify_cc=True, repo_root=ROOT,
        )
        assert r_al["llm_compiler_verified"] is True
        assert len(received) == mark_d + 1, f"permitted mock must receive exactly one request: {received[mark_d:]}"
        req = received[mark_d]
        assert str(req["path"]) == "/v1/chat/completions", f"exact destination required, got {req['path']}"
        req_headers = {str(k).lower(): str(v) for k, v in dict(req["headers"]).items()}  # type: ignore[arg-type]
        assert req_headers.get("authorization") == "Bearer synthetic-test-key", (
            f"exact bearer credential required, got {req_headers.get('authorization')!r}"
        )
        sent_body = json.loads(str(req["body"]))
        assert sent_body["model"] == (os.environ.get("QTG_LLM_MODEL") or "gpt-4o-mini")
        compact_ctx = json.loads(sent_body["messages"][1]["content"])
        ctx_text = str(sent_body["messages"][1]["content"])
        assert "nodename" not in compact_ctx, "compact_ctx must DROP the nodename field"
        for leak in ("SECRET_INTERNAL_HOST_99", "LEAK_HEADER_SECRET", "LEAK_SUMMARY_SECRET",
                     "LEAK_NESTED_SECRET", "LEAK_PROC_SECRET"):
            assert leak not in ctx_text, f"allowlisted compact_ctx leaked {leak}"
        assert set(compact_ctx).issubset({
            "target_os", "event_count", "duration_ms", "sla_passed", "deadlock_cycles",
            "priority_inversions", "pulse_channels", "aps_partitions", "latency",
        }), f"compact_ctx must only carry allowlisted keys, got {sorted(compact_ctx)}"
        assert len(compact_ctx.get("deadlock_cycles", [])) >= 1
        node_name = compact_ctx["deadlock_cycles"][0]["nodes"][0]["name"]
        assert len(node_name) <= 96, f"nested long strings must be bounded, got {len(node_name)} chars"
        assert len(ctx_text.encode("utf-8")) <= 16384, f"compact_ctx byte budget exceeded: {len(ctx_text)}"

        # (e) Inline triple backticks INSIDE a C comment must not close the fence: the whole snippet
        #     is extracted, displayed and compiled byte-identically (zero truncation/mutation).
        _TrackingHandler.response_text = (
            "Root cause summary.\n"
            "```c\n"
            "/* ``` not a closing fence */\n"
            "static const char qtg_marker[] = \"ok\";\n"
            "(void)qtg_marker;\n"
            "```\n"
        )
        mark_e = len(received)
        r_bt = qap.enrich_with_llm(
            qap.build_deterministic_patches(dl_json, verify_cc=False, repo_root=ROOT),
            dl_json, verify_cc=True, repo_root=ROOT,
        )
        expected_body = (
            "/* ``` not a closing fence */\n"
            "static const char qtg_marker[] = \"ok\";\n"
            "(void)qtg_marker;"
        )
        assert len(received) == mark_e + 1
        assert r_bt["llm_c_snippet"] == expected_body, (
            f"entire fenced snippet must be extracted verbatim, got {r_bt['llm_c_snippet']!r}"
        )
        assert r_bt["llm_compiler_verified"] is True, (
            f"snippet with inline backticks must compile: {r_bt.get('llm_compiler_verification')!r}"
        )
        assert r_bt["llm_repaired"] is False, "a compiling snippet must never be post-verify mutated"
        assert r_bt["llm_executive_brief"] == _TrackingHandler.response_text.strip(), (
            "displayed brief must stay byte-identical to the verified LLM response"
        )
        assert expected_body in qap.render_markdown(r_bt), "rendered markdown must show the full snippet"
    finally:
        if guard_active:
            direct_connect.stop()
            no_network.stop()
        server.shutdown()
        server.server_close()
        urllib.request.urlopen = orig_open43
        for env_k, orig_v in (("QTG_LLM_API_KEY", orig_k43), ("OPENAI_API_KEY", orig_ok43), ("QTG_LLM_BASE_URL", orig_u43)):
            if orig_v is None:
                os.environ.pop(env_k, None)
            else:
                os.environ[env_k] = orig_v
    print("  [PASS] e2e_llm_origin_credential_binding_allowlist_and_missing_key_fail_closed")
    passed += 1

    # 44. Empty deadlock cycle & list-length cap rejected; compiler verification memoized; anchor drift fails --require-source-diff!
    empty_cyc = json.loads(json.dumps(col_rep))
    empty_cyc["deadlock_cycles"] = [{"detected_at_ns": 100, "nodes": []}]
    empty_cyc_p = OUT / "empty_cyc.json"
    empty_cyc_p.write_text(json.dumps(empty_cyc), encoding="utf-8")
    run([sys.executable, str(AI_PATCH_PY), str(empty_cyc_p)], expect_rc=1)
    run([sys.executable, str(REPORT_PY), str(empty_cyc_p), str(OUT / "empty_cyc.html")], expect_rc=1)

    too_many = json.loads(json.dumps(col_rep))
    too_many["deadlock_cycles"] = [
        {"detected_at_ns": i, "nodes": [{"pid": 10, "tid": 1, "chid": 1}]}
        for i in range(65)
    ]
    too_many_p = OUT / "too_many_cyc.json"
    too_many_p.write_text(json.dumps(too_many), encoding="utf-8")
    run([sys.executable, str(AI_PATCH_PY), str(too_many_p)], expect_rc=1)

    # Memoization: 3 identical external deadlock cycles compile the identical snippet ONLY ONCE!
    dup3 = json.loads(json.dumps(col_rep))
    dup3["sla"] = {"passed": False, "violations": ["IPC DEADLOCK"]}
    dup3["deadlock_cycles"] = [
        {"detected_at_ns": i * 100, "nodes": [{"pid": 10, "tid": 1, "chid": 1}, {"pid": 20, "tid": 1, "chid": 2}]}
        for i in range(1, 4)
    ]
    orig_vcs = qap._verify_c_snippet
    snip_calls = [0]
    def _count_vcs(code: str, repo_root: Path | None = None, untrusted_llm: bool = False, timeout_s: float = 10.0) -> tuple[bool, str]:
        snip_calls[0] += 1
        return orig_vcs(code, repo_root, untrusted_llm, timeout_s)
    qap._verify_c_snippet = _count_vcs  # type: ignore[assignment]
    try:
        res_m = qap.build_deterministic_patches(dup3, verify_cc=True, repo_root=ROOT)
    finally:
        qap._verify_c_snippet = orig_vcs  # type: ignore[assignment]
    assert len(res_m["findings"]) == 3 and all(f["compiler_verified"] for f in res_m["findings"])
    assert snip_calls[0] == 1, f"expected memoized snippet compile count 1, got {snip_calls[0]}"

    # Anchor drift: corrupted anchor in disposable copy + --allow-demo-diff --require-source-diff MUST exit 1!
    with tempfile.TemporaryDirectory(prefix="qtg_anchor_drift_") as td:
        dr = Path(td)
        shutil.copytree(ROOT / "include", dr / "include")
        shutil.copytree(ROOT / "src", dr / "src")
        shutil.copytree(ROOT / "tools", dr / "tools")
        shutil.copytree(ROOT / "tests" / "qnx_stub_headers", dr / "tests" / "qnx_stub_headers")
        node_c = dr / "src" / "target" / "qtg_resmgr_node.c"
        node_c.write_text(node_c.read_text(encoding="utf-8").replace("QTG_FAULT_DEADLOCK_SIM_BEGIN", "DRIFTED_ANCHOR"), encoding="utf-8")
        cp_dr = run(
            [
                sys.executable, str(dr / "tools" / "qtg_ai_patch.py"), str(OUT / "deadlock.json"),
                "--allow-demo-diff", "--require-source-diff", "--verify-cc",
            ],
            expect_rc=1,
            cwd=dr,
        )
        assert "--require-source-diff" in cp_dr.stderr

    # List-length bounds must be enforced IDENTICALLY by both tools: limit-1 and limit accepted,
    # limit+1 rejected cleanly (exit 1, zero traceback).
    for label, count, expect_rc in (
        ("deadlock_cycles", 63, 0),
        ("deadlock_cycles", 64, 0),
        ("deadlock_cycles", 65, 1),
    ):
        bounded = json.loads(json.dumps(col_rep))
        bounded["sla"] = {"passed": False, "violations": ["IPC DEADLOCK"]}
        bounded[label] = [
            {"detected_at_ns": i, "truncated": False,
             "nodes": [{"pid": 10, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "a_rm"}]}
            for i in range(count)
        ]
        bp = OUT / f"bounds_{label}_{count}.json"
        bp.write_text(json.dumps(bounded), encoding="utf-8")
        cp_b = run([sys.executable, str(AI_PATCH_PY), str(bp), "--out-json", str(OUT / f"bounds_{count}.patch.json")], expect_rc=expect_rc)
        assert "Traceback" not in cp_b.stderr, f"ai_patch traceback at {label}={count}: {cp_b.stderr}"
        cp_r = run([sys.executable, str(REPORT_PY), str(bp), str(OUT / f"bounds_{count}.html")], expect_rc=expect_rc)
        assert "Traceback" not in cp_r.stderr, f"qtg_report traceback at {label}={count}: {cp_r.stderr}"
        if expect_rc == 1:
            assert "ERROR:" in cp_b.stderr and "ERROR:" in cp_r.stderr, (
                f"bound violation must be reported cleanly for {label}={count}"
            )

    # --require-source-diff matrix: pristine demo report PASSES, healthy report FAILS (no findings),
    # and a MIXED 2-fault demo report with 1 intact + 1 drifted anchor FAILS (partial drift can
    # never be masked by the good diff).
    cp_ok_req = run(
        [
            sys.executable, str(AI_PATCH_PY), str(OUT / "deadlock.json"),
            "--allow-demo-diff", "--require-source-diff", "--verify-cc",
            "--out-json", str(OUT / "require_src_ok.json"),
        ],
        expect_rc=0,
    )
    assert "ERROR" not in cp_ok_req.stderr, f"pristine demo report must satisfy --require-source-diff: {cp_ok_req.stderr}"

    cp_healthy_req = run(
        [sys.executable, str(AI_PATCH_PY), str(OUT / "live_healthy.json"), "--allow-demo-diff", "--require-source-diff"],
        expect_rc=1,
    )
    assert "ZERO findings" in cp_healthy_req.stderr, (
        f"healthy (zero-finding) report must fail --require-source-diff: {cp_healthy_req.stderr}"
    )

    mixed_demo_rep = {
        "header": {"sysname": "QNX", "sys_release": "8.0.0", "machine": "x86pc", "nodename": "qnx8-posix-sim", "cpu_num": 2, "cycles_per_sec": 1000000000},
        "summary": {"total_events": 128, "trace_start_ns": 0, "trace_duration_ns": 1000000},
        "sla": {"passed": False, "violations": ["IPC DEADLOCK", "PRIORITY INVERSION"]},
        "processes": [
            {"pid": 101, "name": "qtg_sensor_rm"},
            {"pid": 102, "name": "qtg_planner_rm"},
            {"pid": 103, "name": "qtg_actuator_rm"},
        ],
        "channels": [{"owner_pid": 101, "chid": 1, "resmgr_path": "/dev/qtg_sensor"}],
        "deadlock_cycles": [{
            "detected_at_ns": 700, "truncated": False,
            "nodes": [
                {"pid": 101, "tid": 1, "chid": 1, "id_kind": "ch", "proc_name": "qtg_sensor_rm"},
                {"pid": 102, "tid": 1, "chid": 2, "id_kind": "ch", "proc_name": "qtg_planner_rm"},
                {"pid": 103, "tid": 1, "chid": 3, "id_kind": "ch", "proc_name": "qtg_actuator_rm"},
            ],
        }],
        "priority_inversions": [{
            "kind": "FIXED_PRIORITY_CHANNEL", "evidence_source": "OBSERVED_KERNEL_THRUNNING+CH_FLAG",
            "high_pid": 102, "high_tid": 1, "high_prio": 50,
            "server_pid": 103, "server_tid": 1, "server_prio": 12, "observed_kernel_prio": 12,
            "server_prio_observed": True,
            "preemptor_pid": 101, "preemptor_tid": 1, "preemptor_prio": 30,
            "chid": 3, "id_kind": "ch", "duration_ns": 200000, "preempt_count": 1,
        }],
        "pulse_channels": [], "aps_migrations": [], "timeline_slices": [],
    }
    mixed_p = OUT / "mixed_two_fault_demo.json"
    mixed_p.write_text(json.dumps(mixed_demo_rep), encoding="utf-8")

    # Pristine tree must satisfy BOTH required demo faults first (control for the drift case below).
    cp_mixed_ok = run(
        [
            sys.executable, str(AI_PATCH_PY), str(mixed_p),
            "--allow-demo-diff", "--require-source-diff", "--verify-cc",
            "--out-json", str(OUT / "mixed_ok.json"),
        ],
        expect_rc=0,
    )
    assert "ERROR" not in cp_mixed_ok.stderr, f"pristine mixed demo report must pass: {cp_mixed_ok.stderr}"
    mixed_doc = json.loads((OUT / "mixed_ok.json").read_text(encoding="utf-8"))
    kinds = {f["category"]: f["patch_kind"] for f in mixed_doc["findings"]}
    assert kinds.get("QNX_IPC_DEADLOCK") == "applicable_source_diff"
    assert kinds.get("QNX_FIXED_PRIORITY_CHANNEL") == "applicable_source_diff"

    # Now drift ONLY the _NTO_CHF_FIXED_PRIORITY anchor: the deadlock diff still applies, so a good
    # diff must never mask the partially drifted second fault.
    with tempfile.TemporaryDirectory(prefix="qtg_mixed_drift_") as td:
        dr = Path(td)
        for item in ("include", "src", "tools", "tests"):
            shutil.copytree(ROOT / item, dr / item, ignore=shutil.ignore_patterns("*.pyc", "__pycache__"))
        node_c = dr / "src" / "target" / "qtg_resmgr_node.c"
        drifted = node_c.read_text(encoding="utf-8").replace(
            "act_flags |= QTG_SHIM_CHF_FIXED_PRIORITY; /* Bug: disables priority inheritance */",
            "act_flags |= 0; /* DRIFTED_ANCHOR */",
        ).replace(
            "ch_flags |= QTG_SHIM_CHF_FIXED_PRIORITY; /* Bug: disables priority inheritance */",
            "ch_flags |= 0; /* DRIFTED_ANCHOR */",
        )
        node_c.write_text(drifted, encoding="utf-8")
        cp_drift2 = run(
            [
                sys.executable, str(dr / "tools" / "qtg_ai_patch.py"), str(mixed_p),
                "--allow-demo-diff", "--require-source-diff", "--verify-cc",
            ],
            expect_rc=1,
            cwd=dr,
        )
        assert "fixed_priority_inversion" in cp_drift2.stderr, (
            f"partial anchor drift must be reported: {cp_drift2.stderr}"
        )

    print("  [PASS] e2e_empty_cycle_list_bounds_memoization_and_anchor_drift_fail_closed")
    passed += 1

    # 45. Uniform CONTENT-based recognition across extensions + runtime execution of the REAL patched
    #     PULSE_STORM drain loop (host linker wrappers AND the compiled QNX branch) + honest diff N/A.
    unrec_txt = OUT / "unrec.txt"
    unrec_noext = OUT / "unrec_plain"
    unrec_txt.write_text("just arbitrary release notes, not a trace\n", encoding="utf-8")
    unrec_noext.write_text("just arbitrary release notes, not a trace\n", encoding="utf-8")
    run([str(BIN_QTG), "check-sla", str(unrec_txt), "--no-color"], expect_rc=1)
    run([str(BIN_QTG), "check-sla", str(unrec_noext), "--no-color"], expect_rc=1)

    hdr_only_txt = OUT / "hdr_only.txt"
    hdr_only_noext = OUT / "hdr_only_plain"
    hdr_only_txt.write_text("TRACE_CYCLES_PER_SEC:: 1000000000\n", encoding="utf-8")
    hdr_only_noext.write_text("TRACE_CYCLES_PER_SEC:: 1000000000\n", encoding="utf-8")
    run([str(BIN_QTG), "check-sla", str(hdr_only_txt), "--no-color"], expect_rc=2)
    run([str(BIN_QTG), "check-sla", str(hdr_only_noext), "--no-color"], expect_rc=2)

    # Identical VALID text under .kev, .txt and no extension must decode identically (content wins).
    uniform_text = (
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000100 CPU:00 THREAD  :THREADY pid:10 tid:1 priority:30\n"
        "t:0x00000200 CPU:00 THREAD  :THRUNNING pid:10 tid:1 priority:30\n"
        "t:0x00000300 CPU:00 THREAD  :THREADY pid:10 tid:1 priority:30\n"
        "t:0x00000400 CPU:00 THREAD  :THRUNNING pid:10 tid:1 priority:30\n"
    )
    uniform_paths = [OUT / "uniform.kev", OUT / "uniform.txt", OUT / "uniform_plain"]
    decoded_counts = set()
    for up in uniform_paths:
        up.write_text(uniform_text, encoding="utf-8")
        cp_u = run([str(BIN_QTG), "inspect", str(up)], expect_rc=0)
        m_u = re.search(r"RAW_SLOTS / EVENTS\s+::\s+(\d+) slots -> (\d+) decoded", cp_u.stdout)
        assert m_u is not None, f"missing decode summary for {up}: {cp_u.stdout[:400]}"
        decoded_counts.add((int(m_u.group(1)), int(m_u.group(2))))
        assert "THRUNNING" in cp_u.stdout and "CPU:00" in cp_u.stdout
    assert len(decoded_counts) == 1, f"identical content must decode identically across extensions: {decoded_counts}"

    # A DAMAGED binary .kev body is still recognized as binary under a .txt name -> exit 1, never silent text fallback.
    damaged_body = (
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_LITTLE_ENDIAN:: TRUE\n"
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "TRACE_SYSPAGE_LEN:: 0\n"
        "TRACE_HEADER_END::\n"
    ).encode("utf-8") + b"\x01\x02\x03"
    for name in ("damaged.kev", "damaged_disguised.txt"):
        dp = OUT / name
        dp.write_bytes(damaged_body)
        run([str(BIN_QTG), "inspect", str(dp)], expect_rc=1)

    # Missing/zero baselines must report N/A (never a fabricated +0.0% / +100.0% delta).
    noname_base = OUT / "diff_no_ipc_base.txt"
    noname_cand = OUT / "diff_with_ipc_cand.txt"
    noname_base.write_text(
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:30\n"
        "t:0x00002710 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:30\n",
        encoding="utf-8",
    )
    noname_cand.write_text(
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:30\n"
        "t:0x00001388 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:30\n"
        "t:0x00003000 CPU:00 COMM    :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:30\n"
        "t:0x00005000 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:10 spid:20 stid:1 chid:1\n",
        encoding="utf-8",
    )
    cp_na = run([str(BIN_QTG), "diff", str(noname_base), str(noname_cand), "--max-regression-pct", "25"], expect_rc=0)
    assert "N/A (metric unobserved)" in cp_na.stdout, f"missing metric must render N/A: {cp_na.stdout}"
    ipc_row = [ln for ln in cp_na.stdout.splitlines() if ln.strip().startswith("IPC")]
    assert ipc_row and "N/A" in ipc_row[0], f"IPC row must be N/A for an unobserved baseline: {cp_na.stdout}"
    assert "+100.0%" not in cp_na.stdout and "+0.0%" not in ipc_row[0], (
        f"diff must never fabricate a percentage for an unobserved baseline: {cp_na.stdout}"
    )
    cp_missing = run([str(BIN_QTG), "diff", str(tp_empty), str(tp_base)], expect_rc=1)
    assert "+100.0%" not in cp_missing.stdout and "+0.0%" not in cp_missing.stdout, (
        f"missing baseline must be rejected without fabricated percentages: {cp_missing.stdout}"
    )

    # Runtime execution of the REAL patched PULSE_STORM drain loop: apply the ACTUAL diff emitted by
    # qtg_ai_patch.py, then drive the compiled production code through linker wrappers (no replicas!).
    ps_patch_res = qap.build_deterministic_patches(
        json.loads((OUT / "live_pulse.json").read_text(encoding="utf-8")),
        verify_cc=False, repo_root=ROOT, allow_repo_diff=True,
    )
    ps_diff = ps_patch_res["findings"][0]["unified_diff"]
    assert "errno == ETIMEDOUT" in ps_diff and "ps_rc = -1" in ps_diff
    gcc_bin = shutil.which("gcc") or shutil.which("cc")
    assert gcc_bin, "gcc/cc is required to compile the REAL patched drain loop"

    with tempfile.TemporaryDirectory(prefix="qtg_pulse_rt_") as td:
        ptmp = Path(td)
        for item in ("include", "src", "Makefile"):
            src_item = ROOT / item
            if src_item.is_dir():
                shutil.copytree(src_item, ptmp / item)
            else:
                shutil.copy2(src_item, ptmp / item)
        pf = ptmp / "ps.patch"
        pf.write_text(ps_diff, encoding="utf-8")
        run(["git", "init", "-q"], expect_rc=0, cwd=ptmp)
        run(["git", "apply", str(pf)], expect_rc=0, cwd=ptmp)
        patched_src = (ptmp / "src" / "target" / "qtg_resmgr_node.c").read_text(encoding="utf-8")
        assert "QTraceGuard Fix: bounded non-blocking drain loop" in patched_src, "PULSE_STORM diff not applied"

        # The REAL patched pipeline must drain all 40 storm pulses (0 pending) end to end.
        run(["make", "host"], expect_rc=0, cwd=ptmp)
        ps_after = ptmp / "out" / "ps_after.kev"
        ps_after.parent.mkdir(parents=True, exist_ok=True)
        run([str(ptmp / "build" / "qtg-resmgr-node"), "--scenario", "pulse-storm", "--out", str(ps_after)],
            expect_rc=0, cwd=ptmp)
        ps_after_j = ptmp / "out" / "ps_after.json"
        run([str(ptmp / "build" / "qtraceguard"), "analyze", str(ps_after), "--json", str(ps_after_j), "--no-color"],
            expect_rc=0, cwd=ptmp)
        ps_doc = json.loads(ps_after_j.read_text(encoding="utf-8"))
        assert ps_doc["pulse_channels"] and ps_doc["pulse_channels"][0]["received"] == 40 and ps_doc["pulse_channels"][0]["pending"] == 0, (
            f"patched pulse-storm did not drain all 40 pulses: {ps_doc['pulse_channels']}"
        )

        # (i) HOST branch: the REAL patched POSIX drain loop, entered through --wrap interceptors.
        harness_host = ptmp / "drain_host_rt.c"
        harness_host.write_text(_HOST_DRAIN_HARNESS, encoding="utf-8")
        host_bin = ptmp / "drain_host_rt"
        run(
            [
                gcc_bin, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-Iinclude",
                "src/host/qtg_kev.c", "src/target/qtg_rtos_shim.c", "src/target/qtg_resmgr_node.c",
                str(harness_host), "-o", str(host_bin), "-pthread", "-lm",
                "-Wl,--wrap=qtg_shim_msg_receive", "-Wl,--wrap=qtg_shim_msg_error",
            ],
            expect_rc=0,
            cwd=ptmp,
        )
        for mode, want_rc, label in (
            ("1", 0, "ETIMEDOUT (empty queue) drains cleanly"),
            ("2", 1, "EBADF from the patched receive is fatal"),
            ("3", 0, "MsgError(ESRCH) on an unexpected message is tolerated"),
            ("4", 1, "MsgError(EFAULT) on an unexpected message is fatal"),
            ("5", 1, "unexpected EAGAIN is surfaced (only ETIMEDOUT means empty queue)"),
        ):
            cp_d = subprocess.run(
                [str(host_bin)],
                cwd=str(ptmp),
                env={**os.environ, "QTG_DRAIN_INJECT": mode},
                capture_output=True, text=True, timeout=60,
            )
            assert cp_d.returncode == want_rc, (
                f"patched host drain mode {label}: expected rc={want_rc}, got {cp_d.returncode}\n"
                f"STDOUT:\n{cp_d.stdout}\nSTDERR:\n{cp_d.stderr}"
            )
            assert "drain_calls=" in cp_d.stdout and "drain_calls=0" not in cp_d.stdout, (
                f"patched host drain loop was never entered for mode {mode}: {cp_d.stdout}"
            )

        # (ii) QNX branch: compile the REAL patched QNX drain statements with the clean-room stub
        #      headers and stub MsgReceive/MsgError/TimerTimeout, then drive the same four outcomes.
        qnx_block = _extract_patched_qnx_drain_block(patched_src)
        assert "ETIMEDOUT" in qnx_block and "ESRCH" in qnx_block, "extracted QNX drain block looks truncated"
        harness_qnx = ptmp / "drain_qnx_rt.c"
        harness_qnx.write_text(_QNX_DRAIN_HARNESS.replace("/*__PATCHED_QNX_DRAIN__*/", qnx_block), encoding="utf-8")
        qnx_bin = ptmp / "drain_qnx_rt"
        run(
            [
                gcc_bin, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
                "-D_POSIX_C_SOURCE=200809L", "-D__QNX__", "-D__QNXNTO__", f"-I{ROOT / 'tests' / 'qnx_stub_headers'}", "-Iinclude",
                str(harness_qnx), "-o", str(qnx_bin),
            ],
            expect_rc=0,
            cwd=ptmp,
        )
        for mode, want_rc, label in (
            ("1", 0, "QNX ETIMEDOUT drains cleanly"),
            ("2", 1, "QNX EBADF is fatal"),
            ("3", 0, "QNX MsgError(ESRCH) tolerated"),
            ("4", 1, "QNX MsgError(EFAULT) fatal"),
        ):
            cp_q = subprocess.run(
                [str(qnx_bin)],
                cwd=str(ptmp),
                env={**os.environ, "QTG_DRAIN_INJECT": mode},
                capture_output=True, text=True, timeout=60,
            )
            assert cp_q.returncode == want_rc, (
                f"patched QNX drain mode {label}: expected rc={want_rc}, got {cp_q.returncode}\n"
                f"STDOUT:\n{cp_q.stdout}\nSTDERR:\n{cp_q.stderr}"
            )
            assert "drain_calls=" in cp_q.stdout and "drain_calls=0" not in cp_q.stdout
    print("  [PASS] e2e_uniform_text_recognition_and_pulse_drain_runtime_check")
    passed += 1

    # 46. Optimized Python refused, adversarial SVG/HTML budget honoured, and all 6 bundled fuzz seeds parse.
    for opt_cmd, opt_env in (
        ([sys.executable, "-O", str(ROOT / "tests" / "test_e2e.py")], None),
        ([sys.executable, str(ROOT / "tests" / "test_e2e.py")], {**os.environ, "PYTHONOPTIMIZE": "1"}),
    ):
        cp_opt = subprocess.run(
            opt_cmd,
            cwd=str(ROOT),
            env=opt_env if opt_env is not None else os.environ.copy(),
            capture_output=True, text=True, timeout=120,
        )
        assert cp_opt.returncode != 0, (
            f"optimized Python must be refused immediately, got rc={cp_opt.returncode}"
        )
        assert "requires Python assertions enabled" in (cp_opt.stderr + cp_opt.stdout), (
            f"optimized refusal diagnostic missing: {cp_opt.stderr!r}"
        )

    adv_big = {
        "header": {"sysname": "QNX", "sys_release": "8.0.0", "machine": "x86pc", "nodename": "big", "cpu_num": 4, "cycles_per_sec": 1000000000},
        "summary": {
            "total_events": 5000, "trace_start_ns": 0, "trace_duration_ns": 600000,
            "dispatch_p50_ns": 10, "dispatch_p99_ns": 10, "dispatch_max_ns": 10,
            "ipc_rtt_p50_ns": 10, "ipc_rtt_p99_ns": 10, "ipc_rtt_max_ns": 10,
            "timeline_truncated": False, "timeline_exported_slices": 5000, "timeline_total_slices": 5000,
        },
        "sla": {"passed": False, "violations": ["IPC DEADLOCK"]},
        "processes": [
            {"pid": pid, "name": "LONGNAME" * 50, "has_aid_priority": True}  # 400-char adversarial names
            for pid in (1, 2, 3, 4)
        ],
        "channels": [], "ipc_edges": [], "deadlock_cycles": [], "priority_inversions": [],
        "pulse_channels": [], "aps_migrations": [],
        "timeline_slices": [
            {"cpu": i % 4, "pid": 1 + (i % 4), "tid": 1, "prio": 20,
             "start_ns": i * 100, "end_ns": i * 100 + 50}
            for i in range(5000)
        ],
    }
    adv_big_json = OUT / "adversarial_big.json"
    adv_big_html = OUT / "adversarial_big.html"
    adv_big_json.write_text(json.dumps(adv_big), encoding="utf-8")
    t_big = time.monotonic()
    run([sys.executable, str(REPORT_PY), str(adv_big_json), str(adv_big_html)], expect_rc=0)
    dt_big = time.monotonic() - t_big
    big_txt = adv_big_html.read_text(encoding="utf-8")
    assert dt_big < 2.0, f"5000-slice/400-char-name report must finish fast, took {dt_big:.2f}s"
    assert big_txt.startswith("<!DOCTYPE html>") and big_txt.rstrip().endswith("</html>"), (
        "adversarial dashboard must stay a complete balanced HTML document"
    )
    assert big_txt.count("<svg") == big_txt.count("</svg>") and big_txt.count("<html") == big_txt.count("</html>"), (
        "adversarial dashboard must stay balanced (every <svg>/<html> closed)"
    )
    assert "LONGNAME" * 50 not in big_txt, "400-char process names must be capped before rendering"
    assert "rendering truncated at" in big_txt, "aggregate SVG budget must truncate cleanly with a notice"
    assert len(big_txt) < 2_000_000, f"aggregate dashboard output must stay bounded, got {len(big_txt)} bytes"
    for svg_chunk in re.findall(r"<svg[\s\S]*?</svg>", big_txt):
        assert len(svg_chunk) <= 700 * 1024, f"single SVG exceeded the aggregate budget: {len(svg_chunk)} bytes"

    bundled_kev = sorted(LIVE_QNX8_DIR.glob("*.kev"))
    assert len(bundled_kev) == 5, f"expected exactly 5 bundled live .kev fuzz seeds, got {[p.name for p in bundled_kev]}"
    text_seed = ROOT / "tests" / "fuzz_seeds" / "sample_traceprinter.txt"
    assert text_seed.is_file() and text_seed.stat().st_size > 0, f"missing bundled text fuzz seed: {text_seed}"
    fuzz_seeds = bundled_kev + [text_seed]
    assert len(fuzz_seeds) == 6
    for seed in fuzz_seeds:
        cp_seed = run([str(BIN_QTG), "inspect", str(seed), "--limit", "40"], expect_rc=0)
        assert "decoded" in cp_seed.stdout, f"fuzz seed {seed.name} did not decode cleanly: {cp_seed.stdout[:400]}"
    # Exercise percent encoding independently of JSON escaping on a real POSIX path.
    from urllib.parse import urlsplit, unquote
    strange = OUT / 'a b#?%:"ç\\.kev'
    strange.write_bytes((LIVE_QNX8_DIR / "qnx8_deadlock.kev").read_bytes())
    sarif_file = OUT / "path.sarif"
    run([str(BIN_QTG), "check-sla", str(strange), "--focus", "qtg", "--policy", str(POLICY),
         "--sarif", str(sarif_file)], expect_rc=2)
    sarif_results = json.loads(sarif_file.read_text())["runs"][0]["results"]
    assert sarif_results
    for entry in sarif_results:
        uri = entry["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        parsed = urlsplit(uri)
        assert parsed.scheme == "file" and not (parsed.query or parsed.netloc or parsed.fragment)
        assert uri == strange.as_uri() and unquote(parsed.path) == str(strange)
    # Replay the actual CLI output and mutate one invariant at a time.
    import copy
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import qtg_replay as replay
    finally:
        sys.path.pop(0)
    with tempfile.TemporaryDirectory(dir=OUT) as temp:
        with patch.object(replay, "OUT", Path(temp)):
            replay.main()
            for record in json.loads((Path(temp) / "evidence.json").read_text()):
                key = Path(record["published_report"]).name
                data = json.loads((Path(temp) / key).read_text())
                case = Path(record["source"]).stem.removeprefix("qnx8_")
                raw = "--no-markers" in record["command"]
                if case == "healthy":
                    continue
                mutations = []
                for v in data["sla"]["violations"]:
                    if "LATENCY" in v or "IPC RTT MAX" in v:
                        continue
                    bad = copy.deepcopy(data)
                    bad["sla"]["violations"].remove(v)
                    mutations.append(bad)
                assert mutations
                if data["priority_inversions"]:
                    bad = copy.deepcopy(data)
                    bad["priority_inversions"][-1] = bad["priority_inversions"][0]
                    mutations.append(bad)
                for bad in mutations:
                    try:
                        replay.diagnosis(case, bad, raw)
                    except ValueError:
                        continue
                    raise AssertionError(f"accepted invalid {key} evidence")
            with patch.object(replay, "SAMPLES", Path(temp)):
                try:
                    replay.main()
                except FileNotFoundError:
                    pass
                else:
                    raise AssertionError("missing manifest accepted")
                assert not list(Path(temp).iterdir()), "stale replay evidence survived"
    print("  [PASS] e2e_optimized_python_rejected_radix_svg_and_fuzz_seeds_smoke")
    passed += 1

    print(f"\nE2E Result: {passed} passed, 0 failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
