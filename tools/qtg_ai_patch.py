#!/usr/bin/env python3
"""
QTraceGuard - Neuro-Symbolic Compiler-Verified AI Root-Cause & QNX OS 8.0 Patch Copilot
SPDX-License-Identifier: MIT

Zero mandatory external dependencies (Python stdlib only).
Consumes the deterministic JSON report from `qtraceguard analyze --json <report.json>` and:
  1. Synthesizes causal QNX OS 8.0 microkernel root-cause explanations grounded 100%
     in verified trace facts (zero hallucinated PIDs, channels, or latencies).
  2. When the trace targets QTraceGuard's own QNX 8.0 resource-manager workload
     (`src/target/qtg_resmgr_node.c`), generates REAL unified diffs via `difflib`
     anchored directly against the current source file — NEVER hardcoded stale line
     numbers or fake diffs for third-party bring-your-own traces.
  3. Under `--verify-cc`, performs HONEST multi-stage verification:
       - For applicable repo diffs: runs `git apply --check` + `git apply` in a
         disposable temporary workspace AND compiles the ACTUAL PATCHED
         `src/target/qtg_resmgr_node.c` with real `qcc -Vgcc_ntox86_64 -Werror`
         (when QNX SDP 8.0 is sourced) or host `gcc -Wall -Wextra -Werror` +
         `#ifdef __QNX__` clean-room stub check!
       - For generic/third-party advisory snippets (e.g. APS migration or
         bring-your-own traces): compiles the C snippet and labels it honestly as
         `snippet_only` (NEVER claiming an applied source patch).
  4. Supports Compiler-in-the-Loop LLM patch synthesis (`--llm`), displaying the
     actual verified/repaired candidate and failing closed under `--verify-cc` if
     LLM verification fails.
"""

from __future__ import annotations

import argparse
import difflib
import http.client
import json
import os
import re
import resource
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


def _proc_name(report: Dict[str, Any], pid: int) -> str:
    for p in report.get("processes", []):
        if p.get("pid") == pid:
            return str(p.get("name", f"proc_{pid}"))
    return f"proc_{pid}"


QTG_DEMO_PROCS = {"qtg_sensor_rm", "qtg_planner_rm", "qtg_actuator_rm"}
QTG_DEMO_ALL_PROCS = QTG_DEMO_PROCS | {"qtg_telemetry_bg"}
# Complete DIRECTED demo ring: sensor -> planner -> actuator -> sensor.
# The reverse callback edge (qtg_actuator_rm -> qtg_sensor_rm) is what deadlocks the pipeline,
# and it is matched as a directed pair so any cycle rotation is identified identically.
QTG_DEMO_RING_EDGES = frozenset({
    ("qtg_sensor_rm", "qtg_planner_rm"),
    ("qtg_planner_rm", "qtg_actuator_rm"),
    ("qtg_actuator_rm", "qtg_sensor_rm"),
})


def _md_escape(text: str) -> str:
    """Escape trace-derived text and normalize line breaks before embedding in Markdown headings/prose."""
    flat = str(text or "").replace("\r", " ").replace("\n", " ")
    return re.sub(r"([\\`*_~[\]<>#])", r"\\\1", flat)


def _md_code_span(text: Any) -> str:
    """Wrap untrusted values in a delimiter-safe CommonMark inline code span."""
    s = str(text if text is not None else "").replace("\r", " ").replace("\n", " ")
    runs = [len(m.group(0)) for m in re.finditer(r"`+", s)]
    fence = "`" * (max(runs, default=0) + 1)
    if not s:
        return "``"
    if s.startswith(("`", " ")) or s.endswith(("`", " ")):
        return f"{fence} {s} {fence}"
    return f"{fence}{s}{fence}"


def _require_int(val: Any, field: str, min_v: int = 0, max_v: Optional[int] = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < min_v or (max_v is not None and val > max_v):
        raise ValueError(f"invalid integer field '{field}': {val!r}")
    return val


def _require_str(val: Any, field: str) -> str:
    if not isinstance(val, str):
        raise ValueError(f"invalid string field '{field}': expected str, got {type(val).__name__}")
    return val


def _require_bool(val: Any, field: str) -> bool:
    if not isinstance(val, bool):
        raise ValueError(f"invalid boolean field '{field}': expected bool, got {type(val).__name__}")
    return val


MAX_NS_BOUND = (1 << 62) - 1
MAX_COUNT_BOUND = (1 << 53) - 1
MAX_VIOLATIONS_BOUND = 128
MAX_CYCLE_NODES_BOUND = 128
MAX_VERIFY_COMPILES = 16
MAX_LIST_BOUNDS: Dict[str, int] = {
    "processes": 2048,
    "channels": 4096,
    "ipc_edges": 4096,
    "deadlock_cycles": 64,
    "priority_inversions": 1024,
    "pulse_channels": 512,
    "aps_migrations": 64,
    "timeline_slices": 16384,
}


def validate_report_schema(report: Any) -> Dict[str, Any]:
    """Shared strict schema validator for both qtg_ai_patch.py and qtg_report.py.
    Requires header, summary (with total_events), and sla (with passed), enforces exact
    types and safe finite numeric bounds (preventing float OverflowError), and fails closed."""
    if not isinstance(report, dict):
        raise ValueError("report root must be a JSON object")
    for sec in ("header", "summary", "sla"):
        if sec not in report or not isinstance(report[sec], dict):
            raise ValueError(f"report.{sec} is required and must be an object")

    hdr = report["header"]
    for sk in ("sysname", "sys_release", "machine", "nodename"):
        if sk in hdr:
            _require_str(hdr[sk], f"header.{sk}")
    if "cpu_num" in hdr:
        _require_int(hdr["cpu_num"], "header.cpu_num", 0, 1024)
    if "cycles_per_sec" in hdr:
        _require_int(hdr["cycles_per_sec"], "header.cycles_per_sec", 0, 10**12)

    summ = report["summary"]
    if "total_events" not in summ:
        raise ValueError("report.summary.total_events is required")
    _require_int(summ["total_events"], "summary.total_events", 0, MAX_COUNT_BOUND)
    if "focus_proc" in summ:
        _require_str(summ["focus_proc"], "summary.focus_proc")
    for bk in ("parser_incomplete", "analysis_incomplete", "ignore_user_markers", "timeline_truncated"):
        if bk in summ:
            _require_bool(summ[bk], f"summary.{bk}")
    for k in (
        "trace_start_ns", "trace_duration_ns",
        "dispatch_p50_ns", "dispatch_p95_ns", "dispatch_p99_ns", "dispatch_max_ns",
        "ipc_rtt_p50_ns", "ipc_rtt_p95_ns", "ipc_rtt_p99_ns", "ipc_rtt_max_ns",
    ):
        if k in summ:
            _require_int(summ[k], f"summary.{k}", 0, MAX_NS_BOUND)
    for k in (
        "dispatch_sample_count", "ipc_sample_count",
        "timeline_exported_slices", "timeline_total_slices",
    ):
        if k in summ:
            _require_int(summ[k], f"summary.{k}", 0, MAX_COUNT_BOUND)

    sla = report["sla"]
    if "passed" not in sla:
        raise ValueError("report.sla.passed is required")
    sla_passed = _require_bool(sla["passed"], "sla.passed")
    if "violations" in sla:
        if not isinstance(sla["violations"], list) or not all(isinstance(v, str) for v in sla["violations"]):
            raise ValueError("report.sla.violations must be a list of strings")
        if len(sla["violations"]) > MAX_VIOLATIONS_BOUND:
            raise ValueError(f"report.sla.violations exceeds max bound ({MAX_VIOLATIONS_BOUND})")
        if sla_passed and len(sla["violations"]) > 0:
            raise ValueError("contradictory SLA report: sla.passed=true with non-empty sla.violations")

    for lst_k, max_len in MAX_LIST_BOUNDS.items():
        if lst_k in report:
            if not isinstance(report[lst_k], list) or not all(isinstance(x, dict) for x in report[lst_k]):
                raise ValueError(f"report.{lst_k} must be a list of objects")
            if len(report[lst_k]) > max_len:
                raise ValueError(f"report.{lst_k} length {len(report[lst_k])} exceeds max bound ({max_len})")

    for i, p in enumerate(report.get("processes", [])):
        if "pid" not in p or "name" not in p:
            raise ValueError(f"processes[{i}] requires 'pid' and 'name'")
        _require_int(p["pid"], f"processes[{i}].pid", 0, MAX_COUNT_BOUND)
        _require_str(p["name"], f"processes[{i}].name")
        for bk in ("has_aid_priority", "observed_ceiling_cap"):
            if bk in p:
                _require_bool(p[bk], f"processes[{i}].{bk}")
        if "prio_ceiling" in p:
            _require_int(p["prio_ceiling"], f"processes[{i}].prio_ceiling", 0, 255)

    for i, c in enumerate(report.get("channels", [])):
        if "owner_pid" not in c or "chid" not in c:
            raise ValueError(f"channels[{i}] requires 'owner_pid' and 'chid'")
        _require_int(c["owner_pid"], f"channels[{i}].owner_pid", 0, MAX_COUNT_BOUND)
        _require_int(c["chid"], f"channels[{i}].chid", 0, MAX_COUNT_BOUND)
        for bk in ("fixed_priority", "unblock"):
            if bk in c:
                _require_bool(c[bk], f"channels[{i}].{bk}")
        if "resmgr_path" in c:
            _require_str(c["resmgr_path"], f"channels[{i}].resmgr_path")

    for i, e in enumerate(report.get("ipc_edges", [])):
        for k in ("from_pid", "to_pid", "chid"):
            if k not in e:
                raise ValueError(f"ipc_edges[{i}].{k} is required")
            _require_int(e[k], f"ipc_edges[{i}].{k}", 0, MAX_COUNT_BOUND)
        for k in ("from_tid", "to_tid", "msg_count"):
            if k in e:
                _require_int(e[k], f"ipc_edges[{i}].{k}", 0, MAX_COUNT_BOUND)
        if "active" in e:
            _require_bool(e["active"], f"ipc_edges[{i}].active")
        if "id_kind" in e:
            _require_str(e["id_kind"], f"ipc_edges[{i}].id_kind")

    for i, cyc in enumerate(report.get("deadlock_cycles", [])):
        if "detected_at_ns" not in cyc or "nodes" not in cyc:
            raise ValueError(f"deadlock_cycles[{i}] requires 'detected_at_ns' and 'nodes'")
        _require_int(cyc["detected_at_ns"], f"deadlock_cycles[{i}].detected_at_ns", 0, MAX_NS_BOUND)
        if "truncated" in cyc:
            _require_bool(cyc["truncated"], f"deadlock_cycles[{i}].truncated")
        nodes = cyc["nodes"]
        if not isinstance(nodes, list):
            raise ValueError(f"deadlock_cycles[{i}].nodes must be a list")
        if len(nodes) < 1 or len(nodes) > MAX_CYCLE_NODES_BOUND:
            raise ValueError(
                f"deadlock_cycles[{i}].nodes must contain 1..{MAX_CYCLE_NODES_BOUND} nodes (got {len(nodes)})"
            )
        for j, n in enumerate(nodes):
            if not isinstance(n, dict):
                raise ValueError(f"deadlock_cycles[{i}].nodes[{j}] must be an object")
            for k in ("pid", "tid", "chid"):
                if k not in n:
                    raise ValueError(f"deadlock_cycles[{i}].nodes[{j}].{k} is required")
                _require_int(n[k], f"deadlock_cycles[{i}].nodes[{j}].{k}", 0, MAX_COUNT_BOUND)
            for sk in ("id_kind", "proc_name"):
                if sk in n:
                    _require_str(n[sk], f"deadlock_cycles[{i}].nodes[{j}].{sk}")

    for i, inv in enumerate(report.get("priority_inversions", [])):
        if "kind" not in inv:
            raise ValueError(f"priority_inversions[{i}].kind is required")
        kind = _require_str(inv["kind"], f"priority_inversions[{i}].kind")
        for k in ("high_pid", "high_tid", "server_pid", "server_tid", "chid"):
            if k not in inv:
                raise ValueError(f"priority_inversions[{i}].{k} is required")
            _require_int(inv[k], f"priority_inversions[{i}].{k}", 0, MAX_COUNT_BOUND)
        if "duration_ns" not in inv:
            raise ValueError(f"priority_inversions[{i}].duration_ns is required")
        _require_int(inv["duration_ns"], f"priority_inversions[{i}].duration_ns", 0, MAX_NS_BOUND)
        if "request_since_ns" in inv:
            _require_int(inv["request_since_ns"], f"priority_inversions[{i}].request_since_ns", 0, MAX_NS_BOUND)
        if "preempt_count" in inv:
            _require_int(inv["preempt_count"], f"priority_inversions[{i}].preempt_count", 0, MAX_COUNT_BOUND)
        for pk in ("high_prio", "server_prio"):
            if pk not in inv:
                raise ValueError(f"priority_inversions[{i}].{pk} is required")
            _require_int(inv[pk], f"priority_inversions[{i}].{pk}", 0, 255)
        if "observed_kernel_prio" in inv:
            _require_int(inv["observed_kernel_prio"], f"priority_inversions[{i}].observed_kernel_prio", 0, 255)
        need_pre = (kind != "PROCMGR_AID_PRIORITY_CAP") or (isinstance(inv.get("preemptor_pid"), int) and not isinstance(inv.get("preemptor_pid"), bool) and inv.get("preemptor_pid", 0) > 0)
        if need_pre:
            for k in ("preemptor_pid", "preemptor_tid"):
                if k not in inv:
                    raise ValueError(f"priority_inversions[{i}].{k} is required for kind {kind}")
                _require_int(inv[k], f"priority_inversions[{i}].{k}", 0, MAX_COUNT_BOUND)
            if "preemptor_prio" not in inv:
                raise ValueError(f"priority_inversions[{i}].preemptor_prio is required for kind {kind}")
            _require_int(inv["preemptor_prio"], f"priority_inversions[{i}].preemptor_prio", 0, 255)
        else:
            for k in ("preemptor_pid", "preemptor_tid"):
                if k in inv:
                    _require_int(inv[k], f"priority_inversions[{i}].{k}", 0, MAX_COUNT_BOUND)
            if "preemptor_prio" in inv:
                _require_int(inv["preemptor_prio"], f"priority_inversions[{i}].preemptor_prio", 0, 255)
        for sk in ("evidence_source", "id_kind"):
            if sk in inv:
                _require_str(inv[sk], f"priority_inversions[{i}].{sk}")

    for i, ps in enumerate(report.get("pulse_channels", [])):
        for k in ("pid", "chid", "sent", "received", "max_backlog", "pending"):
            if k not in ps:
                raise ValueError(f"pulse_channels[{i}].{k} is required")
            _require_int(ps[k], f"pulse_channels[{i}].{k}", 0, MAX_COUNT_BOUND)
        if "leak_detected" in ps:
            _require_bool(ps["leak_detected"], f"pulse_channels[{i}].leak_detected")

    for i, a in enumerate(report.get("aps_migrations", [])):
        for k in ("aps_id", "bankruptcy_events"):
            if k not in a:
                raise ValueError(f"aps_migrations[{i}].{k} is required")
            _require_int(a[k], f"aps_migrations[{i}].{k}", 0, MAX_COUNT_BOUND)
        if "budget_percent" not in a:
            raise ValueError(f"aps_migrations[{i}].budget_percent is required")
        _require_int(a["budget_percent"], f"aps_migrations[{i}].budget_percent", 0, 100)
        if "window_ms" in a:
            _require_int(a["window_ms"], f"aps_migrations[{i}].window_ms", 0, MAX_COUNT_BOUND)
        if "name" in a:
            _require_str(a["name"], f"aps_migrations[{i}].name")
        if "qnx8_sporadic" not in a or not isinstance(a["qnx8_sporadic"], dict):
            raise ValueError(f"aps_migrations[{i}].qnx8_sporadic must be an object")
        sp = a["qnx8_sporadic"]
        for k in ("repl_period_ms", "init_budget_ms", "max_repl"):
            if k not in sp:
                raise ValueError(f"aps_migrations[{i}].qnx8_sporadic.{k} is required")
            _require_int(sp[k], f"aps_migrations[{i}].qnx8_sporadic.{k}", 0, MAX_COUNT_BOUND)
        for pk in ("normal_priority", "low_priority"):
            if pk not in sp:
                raise ValueError(f"aps_migrations[{i}].qnx8_sporadic.{pk} is required")
            _require_int(sp[pk], f"aps_migrations[{i}].qnx8_sporadic.{pk}", 0, 255)
        if "requires_aid_priority" in sp:
            _require_bool(sp["requires_aid_priority"], f"aps_migrations[{i}].qnx8_sporadic.requires_aid_priority")

    for i, s in enumerate(report.get("timeline_slices", [])):
        for k in ("cpu", "pid", "tid"):
            if k not in s:
                raise ValueError(f"timeline_slices[{i}].{k} is required")
            _require_int(s[k], f"timeline_slices[{i}].{k}", 0, MAX_COUNT_BOUND)
        for k in ("start_ns", "end_ns"):
            if k not in s:
                raise ValueError(f"timeline_slices[{i}].{k} is required")
            _require_int(s[k], f"timeline_slices[{i}].{k}", 0, MAX_NS_BOUND)
        if "prio" not in s:
            raise ValueError(f"timeline_slices[{i}].prio is required")
        _require_int(s["prio"], f"timeline_slices[{i}].prio", 0, 255)
        if s["end_ns"] < s["start_ns"]:
            raise ValueError(f"timeline_slices[{i}].end_ns < start_ns")
    return report


_validate_report_schema = validate_report_schema


def _sanitize_c_comment(text: str) -> str:
    """Sanitize trace-derived text before placing it inside a C comment."""
    safe = str(text or "").replace("*/", "_").replace("/*", "_")
    safe = re.sub(r"[^A-Za-z0-9_.\-/#: ]+", "_", safe)
    return safe[:64]


def _proc_basename(report: Dict[str, Any], pid: int) -> str:
    return _proc_name(report, pid).split("/")[-1]


def _is_qtg_demo_trace(report: Dict[str, Any]) -> bool:
    """Require genuine QTraceGuard demo workload provenance independent of bare process basenames."""
    raw_names = [str(p.get("name", "")) for p in report.get("processes", [])]
    basenames = {n.split("/")[-1] for n in raw_names}
    if len(basenames & QTG_DEMO_PROCS) < 2:
        return False
    has_qtg_dev = any(str(c.get("resmgr_path", "")).startswith("/dev/qtg_") for c in report.get("channels", []))
    hdr = report.get("header", {})
    is_live_qnx8 = (hdr.get("sysname") == "QNX" and hdr.get("sys_release") == "8.0.0")
    tmp_qtg_procs = {
        n.split("/")[-1]
        for n in raw_names
        if n.startswith(("tmp/qtg_", "/tmp/qtg_"))
    }
    has_live_tmp_qtg = is_live_qnx8 and len(tmp_qtg_procs & QTG_DEMO_PROCS) >= 2
    return has_qtg_dev or has_live_tmp_qtg


def _finding_is_demo_owned(report: Dict[str, Any], pids: List[int], allow_repo_diff: bool = False) -> bool:
    """Require explicit operator authorization (`allow_repo_diff=True` / `--allow-demo-diff`),
    demo pipeline provenance, AND every non-zero participant PID belonging to QTraceGuard's demo processes.
    External reports default to advisory-only so report-supplied strings alone can never trigger repo diffs."""
    if not allow_repo_diff or not _is_qtg_demo_trace(report):
        return False
    valid_pids = [int(p) for p in pids if int(p) != 0]
    if not valid_pids:
        return False
    return all(_proc_basename(report, p) in QTG_DEMO_ALL_PROCS for p in valid_pids)


def _demo_ring_directed_edges(
    report: Dict[str, Any], nodes: List[Dict[str, Any]], truncated: bool
) -> Set[Tuple[str, str]]:
    """Collect EVERY consecutive directed participant edge (nodes[i] -> nodes[(i+1) % len]).

    Deliberately rotation-agnostic: it never assumes `nodes[0]` is the sensor or that the LAST
    node is the actuator, so a capture rotated to planner-first/actuator-first is recognised
    identically. A truncated (open) node list has no closing wrap edge."""
    names = [_proc_basename(report, int(n.get("pid", 0))) for n in nodes]
    edges = set()
    for i in range(len(names)):
        j = (i + 1) % len(names)
        if truncated and j == 0:
            continue
        edges.add((names[i], names[j]))
    return edges


def _demo_ring_matches(report: Dict[str, Any], cyc: Dict[str, Any]) -> bool:
    """True only for the complete closed 3-node DIRECTED demo ring in ANY rotation."""
    nodes = cyc.get("nodes", [])
    if len(nodes) != 3:
        return False
    return _demo_ring_directed_edges(report, nodes, bool(cyc.get("truncated"))) == set(QTG_DEMO_RING_EDGES)


def _demo_actuator_inv_owned(
    report: Dict[str, Any], inv: Dict[str, Any], allow_repo_diff: bool = False
) -> bool:
    """True only for a demo-owned inversion/episode whose blocked server is qtg_actuator_rm."""
    return (
        _finding_is_demo_owned(
            report,
            [inv.get("high_pid", 0), inv.get("server_pid", 0), inv.get("preemptor_pid", 0)],
            allow_repo_diff=allow_repo_diff,
        )
        and _proc_basename(report, inv.get("server_pid", 0)) == "qtg_actuator_rm"
    )


def _required_demo_fault_categories(report: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Enumerate EVERY expected QTraceGuard demo fault present in this report paired with the
    finding category that MUST carry an `applicable_source_diff` (fail-closed gate input)."""
    required: List[Tuple[str, str]] = []
    if not _is_qtg_demo_trace(report):
        return required
    for cyc in report.get("deadlock_cycles", []):
        if _demo_ring_matches(report, cyc) and _finding_is_demo_owned(
            report, [int(n.get("pid", 0)) for n in cyc.get("nodes", [])], allow_repo_diff=True
        ):
            required.append(("deadlock", "QNX_IPC_DEADLOCK"))
            break
    inversions = report.get("priority_inversions", [])
    if any(
        inv.get("kind") == "FIXED_PRIORITY_CHANNEL" and _demo_actuator_inv_owned(report, inv, True)
        for inv in inversions
    ):
        required.append(("fixed_priority_inversion", "QNX_FIXED_PRIORITY_CHANNEL"))
    if any(
        inv.get("kind") == "PROCMGR_AID_PRIORITY_CAP" and _demo_actuator_inv_owned(report, inv, True)
        for inv in inversions
    ):
        required.append(("aid_priority_cap", "QNX8_PROCMGR_AID_PRIORITY_CAP"))
    if any(
        p.get("leak_detected")
        and _proc_basename(report, p.get("pid", 0)) == "qtg_actuator_rm"
        and _finding_is_demo_owned(report, [p.get("pid", 0)], allow_repo_diff=True)
        for p in report.get("pulse_channels", [])
    ):
        required.append(("pulse_storm", "QNX_PULSE_SATURATION"))
    return required


def _unified_diff_from_text(rel_path: str, old_text: str, new_text: str) -> str:
    if old_text == new_text:
        return ""
    diff_lines = list(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=3,
        )
    )
    return "".join(diff_lines)


def _replace_exact_once(text: str, old: str, new: str) -> Optional[str]:
    if text.count(old) != 1:
        return None
    return text.replace(old, new, 1)


def _generate_source_diff_for_fault(fault_kind: str, repo_root: Optional[Path]) -> Tuple[str, str]:
    """Generate a real `git apply`-compatible unified diff directly from live source files.
    Requires EVERY expected host + native QNX anchor to match exactly once (no silent partial patches)."""
    if not repo_root:
        return "", ""
    rel_path = "src/target/qtg_resmgr_node.c"
    src_file = repo_root / rel_path
    if not src_file.is_file():
        return "", ""
    orig = src_file.read_text(encoding="utf-8")
    patched: Optional[str] = orig

    if fault_kind == "FIXED_PRIO":
        patched = _replace_exact_once(
            patched,
            "    if (scen == QTG_SCEN_PRIO_INVERSION) {\n"
            "        act_flags |= QTG_SHIM_CHF_FIXED_PRIORITY; /* Bug: disables priority inheritance */\n"
            "    }\n",
            "    /* QTraceGuard Fix: omit _NTO_CHF_FIXED_PRIORITY so QNX 8.0 priority inheritance remains active */\n",
        )
        if patched is not None:
            patched = _replace_exact_once(
                patched,
                "    if (scen == QTG_SCEN_PRIO_INVERSION && placement == COLD) {\n"
                "        ch_flags |= QTG_SHIM_CHF_FIXED_PRIORITY; /* Bug: disables priority inheritance */\n"
                "    }\n",
                "    /* QTraceGuard Fix: omit _NTO_CHF_FIXED_PRIORITY so QNX 8.0 priority inheritance remains active */\n",
            )
    elif fault_kind == "DEADLOCK":
        sim_pat = r"            /\* QTG_FAULT_DEADLOCK_SIM_BEGIN \*/.*?/\* QTG_FAULT_DEADLOCK_SIM_END \*/"
        mp_pat = r"            /\* QTG_FAULT_DEADLOCK_MP_BEGIN \*/.*?/\* QTG_FAULT_DEADLOCK_MP_END \*/"
        patched, n1 = re.subn(
            sim_pat,
            lambda _: (
                "            /* QTraceGuard Fix: replace cyclic reverse MsgSend with non-blocking pulse;\n"
                "             * tolerate transient EAGAIN/EWOULDBLOCK/EBUSY backpressure, surface all other errors */\n"
                "            errno = 0;\n"
                "            if (qtg_shim_msg_send_pulse(ctx->actuator_pid, 1U, sensor_coid,\n"
                "                                        -1, QTG_SHIM_PULSE_CODE_PING, req.seq) < 0) {\n"
                "                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EBUSY) {\n"
                "                    ctx->act_rc = 1;\n"
                "                }\n"
                "            }"
            ),
            patched,
            flags=re.DOTALL,
        )
        patched, n2 = re.subn(
            mp_pat,
            lambda _: (
                "            /* QTraceGuard Fix: replace cyclic reverse MsgSend with non-blocking pulse;\n"
                "             * tolerate transient EAGAIN/EWOULDBLOCK/EBUSY backpressure, surface all other errors */\n"
                "            errno = 0;\n"
                "            if (qtg_shim_msg_send_pulse((uint32_t)getpid(), 1U, sensor_coid,\n"
                "                                        -1, QTG_SHIM_PULSE_CODE_PING, req.seq) < 0) {\n"
                "                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EBUSY) {\n"
                "                    perror(\"actuator status MsgSendPulse\");\n"
                "                    act_rc = 1;\n"
                "                }\n"
                "            }"
            ),
            patched,
            flags=re.DOTALL,
        )
        if n1 != 1 or n2 != 1:
            patched = None
    elif fault_kind == "AID_CAP":
        patched = _replace_exact_once(
            patched,
            "    bool act_has_aid = (scen != QTG_SCEN_AID_CAP);\n",
            "    /* QTraceGuard Fix: retain PROCMGR_AID_PRIORITY across non-root transition */\n"
            "    bool act_has_aid = true;\n",
        )
        if patched is not None:
            patched = _replace_exact_once(
                patched,
                "        if (qtg_shim_drop_privileges_keep_priority(false) != 0) {\n",
                "        /* QTraceGuard Fix: retain PROCMGR_AID_PRIORITY before setuid(1000) on QNX OS 8.0 */\n"
                "        if (qtg_shim_drop_privileges_keep_priority(true) != 0) {\n",
            )
    elif fault_kind == "PULSE_STORM":
        patched = _replace_exact_once(
            patched,
            "        for (uint32_t i = 0; ps_rc == 0 && i < 4U; i++) {\n"
            "            qtg_shim_pulse_t p;\n"
            "            if (qtg_shim_msg_receive(ctx.actuator_pid, 1U, ctx.actuator_chid, &p, sizeof(p), NULL, 20U) != 0) {\n"
            "                ps_rc = -1;\n"
            "                break;\n"
            "            }\n"
            "        }\n",
            "        /* QTraceGuard Fix: bounded non-blocking drain loop (distinguishes ETIMEDOUT empty queue from fatal channel error) */\n"
            "        for (uint32_t i = 0; ps_rc == 0 && i < 64U; i++) {\n"
            "            qtg_shim_pulse_t p;\n"
            "            memset(&p, 0, sizeof(p));\n"
            "            errno = 0;\n"
            "            int64_t rcv = qtg_shim_msg_receive(ctx.actuator_pid, 1U, ctx.actuator_chid, &p, sizeof(p), NULL, QTG_SHIM_TIMEOUT_NONBLOCK);\n"
            "            if (rcv < 0) {\n"
            "                if (errno == ETIMEDOUT) break;\n"
            "                ps_rc = -1;\n"
            "                break;\n"
            "            }\n"
            "            if (rcv > 0) {\n"
            "                /* Tolerate ONLY ESRCH (stale rcvid / client already unblocked); propagate\n"
            "                 * every other MsgError failure as fatal instead of discarding it. */\n"
            "                errno = 0;\n"
            "                if (qtg_shim_msg_error(ctx.actuator_pid, 1U, rcv, ENOSYS) < 0 && errno != ESRCH) {\n"
            "                    ps_rc = -1;\n"
            "                    break;\n"
            "                }\n"
            "                continue;\n"
            "            }\n"
            "            if (p.code == QTG_SHIM_PULSE_CODE_UNBLOCK) {\n"
            "                (void)qtg_shim_msg_error(ctx.actuator_pid, 1U, (int64_t)p.value, EINTR);\n"
            "            }\n"
            "        }\n",
        )
        if patched is not None:
            patched = _replace_exact_once(
                patched,
                "        for (uint32_t i = 0; i < 4U; i++) {\n"
                "            struct _pulse p;\n"
                "            if (qtg_shim_msg_receive((uint32_t)getpid(), 1U, ch, &p, sizeof(p), NULL, 100U) != 0) {\n"
                "                perror(\"actuator pulse-storm MsgReceive\");\n"
                "                return 1;\n"
                "            }\n"
                "        }\n",
                "        /* QTraceGuard Fix: bounded non-blocking drain loop (distinguishes ETIMEDOUT empty queue from fatal channel error) */\n"
                "        for (uint32_t i = 0; i < 64U; i++) {\n"
                "            struct _pulse p;\n"
                "            memset(&p, 0, sizeof(p));\n"
                "            errno = 0;\n"
                "            int64_t rcv = qtg_shim_msg_receive((uint32_t)getpid(), 1U, ch, &p, sizeof(p), NULL, QTG_SHIM_TIMEOUT_NONBLOCK);\n"
                "            if (rcv < 0) {\n"
                "                if (errno == ETIMEDOUT) break;\n"
                "                perror(\"actuator pulse-storm drain MsgReceive\");\n"
                "                return 1;\n"
                "            }\n"
                "            if (rcv > 0) {\n"
                "                /* Tolerate ONLY ESRCH (stale rcvid / client already unblocked); propagate\n"
                "                 * every other MsgError failure as fatal instead of discarding it. */\n"
                "                errno = 0;\n"
                "                if (qtg_shim_msg_error((uint32_t)getpid(), 1U, rcv, ENOSYS) < 0 && errno != ESRCH) {\n"
                "                    perror(\"actuator pulse-storm drain MsgError\");\n"
                "                    return 1;\n"
                "                }\n"
                "                continue;\n"
                "            }\n"
                "            if (p.code == _PULSE_CODE_UNBLOCK) {\n"
                "                rcvid_t urcv = (rcvid_t)(intptr_t)p.value.sival_ptr;\n"
                "                struct _msg_info uinfo;\n"
                "                memset(&uinfo, 0, sizeof(uinfo));\n"
                "                if (MsgInfo(urcv, &uinfo) == 0 && (uinfo.flags & _NTO_MI_UNBLOCK_REQ) != 0) {\n"
                "                    (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, (int64_t)urcv, EINTR);\n"
                "                }\n"
                "            }\n"
                "        }\n",
            )
    else:
        return "", ""

    if patched is None:
        return "", ""
    return rel_path, _unified_diff_from_text(rel_path, orig, patched)


def _minimal_cc_env() -> Dict[str, str]:
    """Strip host credentials/API keys from compiler subprocesses."""
    env: Dict[str, str] = {}
    for k in ("PATH", "QNX_HOST", "QNX_TARGET", "QNX_CONFIGURATION", "QNX_CONFIGURATION_EXCLUSIVE", "TMPDIR", "LC_ALL", "LANG"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def _limit_cc_resources() -> None:
    """Fail-closed resource limits (CPU, virtual memory, file size) for untrusted LLM syntax check."""
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (1024 * 1024 * 1024, 1024 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024, 4 * 1024 * 1024))


_WAITID_NOWAIT_OK = (
    hasattr(os, "waitid")
    and hasattr(os, "P_PID")
    and hasattr(os, "WEXITED")
    and hasattr(os, "WNOHANG")
    and hasattr(os, "WNOWAIT")
    and hasattr(os, "CLD_EXITED")
)


def _peek_child_exit(pid: int) -> Optional[Tuple[bool, int]]:
    """Non-reaping, ownership-preserving peek at an owned child's exit status.

    Uses `os.waitid(P_PID, pid, WEXITED | WNOHANG | WNOWAIT)` so the zombie (and therefore its
    PID/PGID) stays pinned in the process table until after `os.killpg` completes. Returns None
    while the child is still running, else `(exited_normally, exit_code_or_signal)`. Raises
    ChildProcessError when this process no longer owns the child (ECHILD)."""
    si = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if si is None:
        return None
    return (getattr(si, "si_code", None) == os.CLD_EXITED, int(getattr(si, "si_status", 0) or 0))


def _run_bounded_compiler(
    cmd: List[str],
    cwd: str,
    env: Dict[str, str],
    timeout_s: float = 10.0,
    max_stderr: int = 8192,
    reap_timeout_s: float = 2.0,
    apply_rlimits: bool = True,
) -> Tuple[Optional[int], bytes, Optional[str]]:
    """Run subprocess under ONE wall-clock deadline with credential-stripped env, bounded stderr,
    isolated process group, and non-reaping `waitid(P_PID, pid, WEXITED|WNOHANG|WNOWAIT)` supervision.

    Fails closed (NEVER reports exit code 0) on missing waitid/WNOWAIT support, lost child
    ownership (ECHILD), missing or signal exit status, timeout, or process-group kill failure."""
    if not _WAITID_NOWAIT_OK:
        return 1, b"", "safe non-reaping process supervision (waitid WNOWAIT) unavailable"
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            preexec_fn=_limit_cc_resources if apply_rlimits else None,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return None, b"", f"resource-bounded spawn failed ({exc})"

    err_chunks: List[bytes] = []
    sel: Optional[selectors.BaseSelector] = None
    fd: Optional[int] = None
    timed_out = False
    ownership_lost = False
    setup_err: Optional[str] = None

    def _leader_exited() -> bool:
        return _peek_child_exit(proc.pid) is not None

    try:
        assert proc.stderr is not None
        fd = proc.stderr.fileno()
        os.set_blocking(fd, False)
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        deadline = time.monotonic() + max(0.05, float(timeout_s))
        captured = 0

        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                timed_out = True
                break
            events = sel.select(timeout=min(rem, 0.25))
            if events:
                try:
                    chunk = os.read(fd, 4096)
                except BlockingIOError:
                    chunk = b""
                except OSError:
                    break
                if chunk:
                    if captured < max_stderr:
                        take = chunk[: max_stderr - captured]
                        err_chunks.append(take)
                        captured += len(take)
                elif _leader_exited():
                    break
            if _leader_exited():
                # Leader exited (still un-reaped -> PGID owned by us!). Drain bounded trailing bytes.
                drained = 0
                max_post_drain = max(max_stderr * 8, 65536)
                while drained < max_post_drain:
                    if time.monotonic() >= deadline:
                        timed_out = True
                        break
                    read_sz = min(4096, max_post_drain - drained)
                    try:
                        chunk = os.read(fd, read_sz)
                        if not chunk:
                            break
                        drained += len(chunk)
                        if captured < max_stderr:
                            take = chunk[: max_stderr - captured]
                            err_chunks.append(take)
                            captured += len(take)
                    except (BlockingIOError, OSError):
                        break
                break

        if not timed_out and not _leader_exited():
            # Poll without reaping until the deadline so the PGID stays pinned until signalling.
            while time.monotonic() < deadline:
                if _leader_exited():
                    break
                time.sleep(0.01)
            if not _leader_exited():
                timed_out = True
    except ChildProcessError:
        ownership_lost = True
    except Exception as exc:
        setup_err = f"compiler monitor error ({type(exc).__name__})"
    finally:
        if sel is not None:
            if fd is not None:
                try:
                    sel.unregister(fd)
                except (KeyError, ValueError):
                    pass
            try:
                sel.close()
            except OSError:
                pass
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except OSError:
                pass

    stderr_bytes = b"".join(err_chunks)
    if ownership_lost:
        return None, stderr_bytes, "child ownership lost (ECHILD) during process supervision"

    # Capture the exit status WITHOUT reaping, then signal any surviving group members while the
    # leader's PID/PGID is still pinned in the process table (zero PGID reuse race).
    try:
        peek: Optional[Tuple[bool, int]] = _peek_child_exit(proc.pid)
    except ChildProcessError:
        return None, stderr_bytes, "child ownership lost (ECHILD) before exit status capture"
    if peek is None:
        timed_out = True

    killpg_ok = True
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        killpg_ok = True  # ESRCH: nothing left in the owned group
    except OSError:
        killpg_ok = False

    try:
        reaped_rc: Optional[int] = proc.wait(timeout=max(0.1, float(reap_timeout_s)))
        reaped = True
    except (subprocess.TimeoutExpired, ChildProcessError):
        reaped_rc = None
        reaped = False

    if setup_err is not None:
        suffix = "" if killpg_ok and reaped else " (compiler cleanup failed)"
        return None, stderr_bytes, setup_err + suffix
    if timed_out:
        suffix = "" if reaped else " (cleanup reap failed)"
        return None, stderr_bytes, f"compiler timed out{suffix}"
    if not reaped or reaped_rc is None:
        return None, stderr_bytes, "compiler process cleanup failed (unable to reap)"
    if not killpg_ok:
        return None, stderr_bytes, "compiler process cleanup failed: process group termination failed (killpg error)"
    if reaped_rc < 0:
        return None, stderr_bytes, f"compiler terminated by signal {-int(reaped_rc)}"
    if peek is None or not peek[0]:
        return None, stderr_bytes, "compiler exit status unavailable (no normal exit observed)"
    if int(reaped_rc) != peek[1]:
        return None, stderr_bytes, "compiler exit status inconsistent with observed exit status"
    return int(reaped_rc), stderr_bytes, None


def _verify_c_snippet(
    c_code: str,
    repo_root: Optional[Path] = None,
    untrusted_llm: bool = False,
    timeout_s: float = 10.0,
) -> Tuple[bool, str]:
    """Compile-verify a standalone QNX OS 8.0 C remediation snippet with qcc/qnx-gcc or host gcc -Werror.
    Untrusted LLM snippets ALWAYS run frontend-only (-fsyntax-only, zero codegen/assembler),
    with credential-stripped env, strict RLIMIT_CPU/AS/FSIZE, single wall-clock deadline,
    bounded non-blocking stderr capture, and process-group kill."""
    if untrusted_llm:
        screen_err = _screen_untrusted_llm_c(c_code)
        if screen_err:
            return False, screen_err

    wrapper = (
        "#ifndef _POSIX_C_SOURCE\n"
        "#define _POSIX_C_SOURCE 200809L\n"
        "#endif\n"
        "#ifndef _QNX_SOURCE\n"
        "#define _QNX_SOURCE\n"
        "#endif\n"
        "#include <errno.h>\n"
        "#include <pthread.h>\n"
        "#include <sched.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <string.h>\n"
        "#include <time.h>\n"
        "#include <unistd.h>\n"
        "#include <sys/neutrino.h>\n"
        "#include <sys/procmgr.h>\n\n"
        "static int qtg_verified_patch_snippet(int coid, int chid, int prio, int code, int val,\n"
        "                                      const pthread_t *worker_tids, size_t n_workers, pthread_t tid) {\n"
        "    (void)coid; (void)chid; (void)prio; (void)code; (void)val;\n"
        "    (void)worker_tids; (void)n_workers; (void)tid;\n"
        f"{c_code}\n"
        "    return 0;\n"
        "}\n"
        "int (*qtg_keep_ref)(int, int, int, int, int, const pthread_t *, size_t, pthread_t) = qtg_verified_patch_snippet;\n"
    )
    qnx_gcc = shutil.which("x86_64-pc-nto-qnx8.0.0-gcc")
    qcc = shutil.which("qcc")
    qnx_target = os.environ.get("QNX_TARGET", "")
    gcc = shutil.which("gcc") or shutil.which("cc")

    with tempfile.TemporaryDirectory(prefix="qtg_snip_cc_") as td:
        c_path = str(Path(td) / "snippet.c")
        Path(c_path).write_text(wrapper, encoding="utf-8")
        if untrusted_llm:
            # Frontend-only (-fsyntax-only) ONLY: never invoke assembler or codegen on untrusted LLM text!
            if qnx_gcc and qnx_target:
                cmd = [
                    qnx_gcc, "-std=c11", "-D_QNX_SOURCE", "-fsyntax-only",
                    "-Wall", "-Wextra", "-Werror", "-fno-diagnostics-show-caret", c_path,
                ]
                compiler = "qnx-gcc (QNX SDP 8.0 frontend -fsyntax-only -Werror)"
            elif gcc and repo_root and (repo_root / "tests" / "qnx_stub_headers").is_dir():
                stub_dir = str(repo_root / "tests" / "qnx_stub_headers")
                cmd = [
                    gcc, "-std=c11", "-D__QNX__", "-D__QNXNTO__", "-fsyntax-only",
                    "-Wall", "-Wextra", "-Werror", "-fno-diagnostics-show-caret",
                    f"-I{stub_dir}", c_path,
                ]
                compiler = "gcc (QNX 8.0 clean-room frontend -fsyntax-only -Werror)"
            else:
                return False, "no frontend-only (-fsyntax-only) compiler available for untrusted LLM verification"

            rc, err_bytes, err_reason = _run_bounded_compiler(cmd, td, _minimal_cc_env(), timeout_s=timeout_s)
            if err_reason is not None:
                return False, f"SNIPPET FAILED ({compiler}): {err_reason}"
            if rc == 0:
                return True, f"SNIPPET-ONLY VERIFIED ({compiler}, 0 errors)"
            raw_err = err_bytes.decode("utf-8", errors="replace").strip().splitlines()[:3]
            return False, f"SNIPPET FAILED ({compiler}): " + " | ".join(raw_err)

        if qcc and qnx_target:
            cmd = [
                qcc, "-Vgcc_ntox86_64", "-std=c11", "-c", "-Wall", "-Wextra", "-Werror",
                c_path, "-o", os.devnull,
            ]
            compiler = "qcc (QNX SDP 8.0 gcc_ntox86_64 -Werror)"
        elif gcc and repo_root and (repo_root / "tests" / "qnx_stub_headers").is_dir():
            stub_dir = str(repo_root / "tests" / "qnx_stub_headers")
            cmd = [
                gcc, "-std=c11", "-D__QNX__", "-D__QNXNTO__", "-fsyntax-only",
                "-Wall", "-Wextra", "-Werror",
                "-fno-diagnostics-show-caret",
                f"-I{stub_dir}", c_path,
            ]
            compiler = "gcc (QNX 8.0 clean-room stub check -Werror)"
        else:
            return False, "no compiler available for snippet verification"

        rc_s, err_s, err_reason = _run_bounded_compiler(
            cmd, td, _minimal_cc_env(), timeout_s=max(15.0, float(timeout_s)), apply_rlimits=False
        )
        if err_reason is not None:
            return False, f"SNIPPET FAILED ({compiler}): {err_reason}"
        if rc_s == 0:
            return True, f"SNIPPET-ONLY VERIFIED ({compiler}, 0 errors)"
        raw_err = err_s.decode("utf-8", errors="replace").strip().splitlines()[:3]
        return False, f"SNIPPET FAILED ({compiler}): " + " | ".join(raw_err)


def _verify_applied_source_diff(
    diff_text: str, rel_path: str, repo_root: Optional[Path]
) -> Tuple[bool, bool, List[str], str]:
    """Apply unified_diff in a disposable copy with `git apply --check` + `git apply`,
    then link the ACTUAL patched target executable with qcc and/or host gcc -Wall -Wextra -Werror."""
    if not diff_text or not rel_path or not repo_root:
        return False, False, [], "no source diff to apply"

    git_bin = shutil.which("git")
    qcc = shutil.which("qcc")
    qnx_target = os.environ.get("QNX_TARGET", "")
    gcc = shutil.which("gcc") or shutil.which("cc")
    if not git_bin:
        return False, False, [], "git not available for patch verification"

    with tempfile.TemporaryDirectory(prefix="qtg_patch_verify_") as td:
        tmp = Path(td)
        for sub in ("include", "src"):
            shutil.copytree(repo_root / sub, tmp / sub)
        if (repo_root / "tests" / "qnx_stub_headers").is_dir():
            shutil.copytree(repo_root / "tests" / "qnx_stub_headers", tmp / "tests" / "qnx_stub_headers")

        patch_file = tmp / "candidate.patch"
        patch_file.write_text(diff_text, encoding="utf-8")
        target_path = tmp / rel_path
        orig_target_text = target_path.read_text(encoding="utf-8") if target_path.is_file() else ""

        clean_env = _minimal_cc_env()
        # Initialize isolated temp git repo with credential-stripped env and bounded process-group supervision
        rc_i, err_i, reason_i = _run_bounded_compiler([git_bin, "init", "-q"], str(tmp), clean_env, timeout_s=10.0, apply_rlimits=False)
        if reason_i is not None or rc_i != 0:
            detail = reason_i or " | ".join(err_i.decode("utf-8", errors="replace").strip().splitlines()[:2])
            return False, False, [], f"git init FAILED: {detail}"

        rc_c, err_c, reason_c = _run_bounded_compiler(
            [git_bin, "apply", "--check", str(patch_file)], str(tmp), clean_env, timeout_s=15.0, apply_rlimits=False
        )
        if reason_c is not None or rc_c != 0:
            detail = reason_c or " | ".join(err_c.decode("utf-8", errors="replace").strip().splitlines()[:2])
            return False, False, [], f"git apply --check FAILED: {detail}"

        rc_a, err_a, reason_a = _run_bounded_compiler(
            [git_bin, "apply", str(patch_file)], str(tmp), clean_env, timeout_s=15.0, apply_rlimits=False
        )
        if reason_a is not None or rc_a != 0:
            detail = reason_a or " | ".join(err_a.decode("utf-8", errors="replace").strip().splitlines()[:2])
            return False, False, [], f"git apply FAILED: {detail}"
        if not target_path.is_file() or target_path.read_text(encoding="utf-8") == orig_target_text:
            return False, False, [], f"git apply did not modify expected target '{rel_path}'"

        target_c = str(tmp / rel_path)
        kev_c = str(tmp / "src" / "host" / "qtg_kev.c")
        shim_c = str(tmp / "src" / "target" / "qtg_rtos_shim.c")
        inc_dir = str(tmp / "include")
        bin_qnx = str(tmp / "qtg-resmgr-node-qnx")
        bin_host = str(tmp / "qtg-resmgr-node-host")
        obj_stub = str(tmp / "patched_stub.o")

        checks: List[Tuple[str, List[str]]] = []
        if qcc and qnx_target:
            checks.append((
                "qcc gcc_ntox86_64 link -Werror",
                [qcc, "-Vgcc_ntox86_64", "-std=c11", "-D_QNX_SOURCE", "-DQTG_BUILD_RESMGR_BIN",
                 "-Wall", "-Wextra", "-Werror", f"-I{inc_dir}", kev_c, shim_c, target_c, "-o", bin_qnx],
            ))
        if gcc:
            checks.append((
                "gcc host link -Werror",
                [gcc, "-std=c11", "-DQTG_BUILD_RESMGR_BIN", "-Wall", "-Wextra", "-Werror",
                 f"-I{inc_dir}", kev_c, shim_c, target_c, "-o", bin_host, "-pthread", "-lm"],
            ))
            stub_dir = tmp / "tests" / "qnx_stub_headers"
            if stub_dir.is_dir():
                checks.append((
                    "gcc #ifdef __QNX__ stub compile -Werror",
                    [gcc, "-std=c11", "-D__QNX__", "-D__QNXNTO__", "-DQTG_BUILD_RESMGR_BIN",
                     "-Wall", "-Wextra", "-Werror", f"-I{stub_dir}", f"-I{inc_dir}",
                     "-c", target_c, "-o", obj_stub],
                ))

        if not checks:
            return True, False, ["git apply"], "git apply OK, but no C compiler found"

        passed_labels: List[str] = ["git apply"]
        for lbl, cmd in checks:
            rc_b, err_b, reason_b = _run_bounded_compiler(cmd, str(tmp), clean_env, timeout_s=25.0, apply_rlimits=False)
            if reason_b is not None:
                return True, False, passed_labels, f"git apply OK, but patched target build FAILED ({lbl}): {reason_b}"
            if rc_b != 0:
                err = err_b.decode("utf-8", errors="replace").strip().splitlines()[:3]
                return True, False, passed_labels, f"git apply OK, but patched target build FAILED ({lbl}): " + " | ".join(err)
            passed_labels.append(lbl)

        return True, True, passed_labels, f"APPLIED + TARGET LINK VERIFIED ({', '.join(passed_labels)})"


def _relative_ms(report: Dict[str, Any], ts_ns: int) -> float:
    summ = report.get("summary", {})
    t0_ns = int(summ.get("trace_start_ns", 0))
    if t0_ns > 0 and ts_ns >= t0_ns:
        return (ts_ns - t0_ns) / 1e6
    dur_ns = int(summ.get("trace_duration_ns", 0))
    if dur_ns > 0 and ts_ns > dur_ns:
        return dur_ns / 1e6
    return max(0.0, ts_ns / 1e6)


def _finalize_verification(
    finding: Dict[str, Any],
    diff_rel_path: str,
    diff_text: str,
    c_snippet: str,
    verify_cc: bool,
    repo_root: Optional[Path],
    verify_cache: Optional[Dict[Any, Any]] = None,
    budget: Optional[List[int]] = None,
) -> None:
    is_source_diff = bool(diff_text and diff_rel_path)
    finding["patch_kind"] = "applicable_source_diff" if is_source_diff else "advisory_snippet"
    finding["target_file"] = diff_rel_path if is_source_diff else ""
    finding["unified_diff"] = diff_text
    finding["c_snippet"] = c_snippet
    finding["patch_applies"] = False
    finding["target_build_passed"] = False
    finding["snippet_checked"] = False
    finding["compiler_verified"] = False
    finding["verification_backends"] = []

    if not verify_cc:
        finding["compiler_verification"] = "not run (pass --verify-cc)"
        return

    def _run_cached_snippet(code: str) -> Tuple[bool, str]:
        key = ("snip", code)
        if verify_cache is not None and key in verify_cache:
            return verify_cache[key]
        if budget is not None:
            if budget[0] <= 0:
                return False, f"SNIPPET FAILED: verification compile budget exceeded ({MAX_VERIFY_COMPILES})"
            budget[0] -= 1
        res = _verify_c_snippet(code, repo_root)
        if verify_cache is not None:
            verify_cache[key] = res
        return res

    def _run_cached_diff(dt: str, rp: str) -> Tuple[bool, bool, List[str], str]:
        key = ("diff", rp, dt)
        if verify_cache is not None and key in verify_cache:
            return verify_cache[key]
        if budget is not None:
            if budget[0] <= 0:
                return False, False, [], f"verification compile budget exceeded ({MAX_VERIFY_COMPILES})"
            budget[0] -= 1
        res = _verify_applied_source_diff(dt, rp, repo_root)
        if verify_cache is not None:
            verify_cache[key] = res
        return res

    if is_source_diff:
        applies, built, backends, msg = _run_cached_diff(diff_text, diff_rel_path)
        snip_ok, snip_msg = _run_cached_snippet(c_snippet)
        finding["patch_applies"] = applies
        finding["target_build_passed"] = built
        finding["snippet_checked"] = snip_ok
        finding["verification_backends"] = list(backends)
        finding["compiler_verified"] = bool(applies and built and snip_ok)
        finding["compiler_verification"] = msg if (applies and built and snip_ok) else f"{msg} | {snip_msg}"
    else:
        snip_ok, snip_msg = _run_cached_snippet(c_snippet)
        finding["snippet_checked"] = snip_ok
        finding["verification_backends"] = [snip_msg] if snip_ok else []
        finding["compiler_verified"] = snip_ok
        finding["compiler_verification"] = snip_msg


def build_deterministic_patches(
    report: Dict[str, Any],
    verify_cc: bool = False,
    repo_root: Optional[Path] = None,
    allow_repo_diff: bool = False,
) -> Dict[str, Any]:
    """Generate grounded QNX OS 8.0 root-cause explanations and honestly verified C patches.
    Defaults to advisory_snippet ONLY unless allow_repo_diff=True explicitly authorizes demo repo diffs."""
    report = validate_report_schema(report)
    findings: List[Dict[str, Any]] = []
    verify_cache: Dict[Any, Any] = {}
    verify_budget: List[int] = [MAX_VERIFY_COMPILES]

    # 1. Synchronous IPC Deadlock Cycles
    for idx, cyc in enumerate(report.get("deadlock_cycles", []), 1):
        nodes = cyc.get("nodes", [])
        chain = " -> ".join(
            f"P{n['pid']}:T{n['tid']}({n.get('proc_name') or _proc_name(report, n['pid'])}) "
            f"[{n.get('id_kind', 'ch')}:{n.get('chid', 0)}]"
            for n in nodes
        )
        truncated = bool(cyc.get("truncated"))
        if nodes and not truncated:
            chain += f" -> P{nodes[0]['pid']}:T{nodes[0]['tid']}"
        elif truncated:
            chain += " -> ... (truncated beyond 32 nodes)"
        last_node = nodes[-1] if nodes else {"pid": 0, "tid": 1, "proc_name": "server"}
        first_node = nodes[0] if nodes else {"pid": 0, "tid": 1, "proc_name": "client"}
        last_proc = (last_node.get("proc_name") or _proc_name(report, last_node.get("pid", 0))).split("/")[-1]
        first_proc = (first_node.get("proc_name") or _proc_name(report, first_node.get("pid", 0))).split("/")[-1]
        rel_ms = _relative_ms(report, int(cyc.get("detected_at_ns", 0)))

        c_fix = (
            "    /* QTraceGuard Advisory: replace reverse-edge MsgSend with non-blocking MsgSendPulse;\n"
            "     * keep synchronous service channels configured with _NTO_CHF_UNBLOCK and bounded TimerTimeout(). */\n"
            "    if (MsgSendPulse(coid, prio, code, val) == -1) {\n"
            "        return -1;\n"
            "    }\n"
        )
        cyc_pids = [int(n.get("pid", 0)) for n in nodes]
        # Require the complete DIRECTED 3-node QTraceGuard demo ring in ANY rotation:
        # sensor -> planner -> actuator -> sensor. Matching consecutive directed pairs detects the
        # qtg_actuator_rm -> qtg_sensor_rm callback edge independently of cycle rotation, and a
        # reversed ring lacking that callback edge stays advisory.
        owned = (
            _demo_ring_matches(report, cyc)
            and _finding_is_demo_owned(report, cyc_pids, allow_repo_diff=allow_repo_diff)
        )
        rel_path, diff = _generate_source_diff_for_fault("DEADLOCK", repo_root) if owned else ("", "")
        if truncated:
            rc_desc = (
                f"At +{rel_ms:.3f} ms into the trace, QTraceGuard detected a long synchronous IPC wait-for "
                f"cycle exceeding 32 hops (truncated display: {chain}). Inspect the full process graph to "
                f"locate and break the cyclic synchronous MsgSend() dependency."
            )
        else:
            rc_desc = (
                f"At +{rel_ms:.3f} ms into the trace, QTraceGuard reconstructed a closed synchronous "
                f"IPC wait-for cycle: {chain}. Because QNX MsgSend() blocks the caller in STATE_SEND/STATE_REPLY "
                f"until MsgReply(), a reverse callback from {last_proc} into {first_proc} deadlocks those "
                f"threads until unblock timeout."
            )
        entry: Dict[str, Any] = {
            "id": f"QTG-FIX-DEADLOCK-{idx}",
            "severity": "critical",
            "category": "QNX_IPC_DEADLOCK",
            "title": f"Break {len(nodes)}-Node Synchronous MsgSend Wait-For Cycle" + (" (Truncated >32)" if truncated else ""),
            "root_cause": rc_desc,
            "remediation_steps": [
                "Break the cyclic thread-level MsgSend dependency (keep synchronous upstream calls acyclic or decouple with dedicated responder threads).",
                "Replace reverse-edge status queries with non-blocking MsgSendPulse() or lock-free shared-memory snapshots (/dev/shmem).",
                "Guard critical channels with _NTO_CHF_UNBLOCK (handling _PULSE_CODE_UNBLOCK via MsgError(..., EINTR)) and bound MsgSend() with TimerTimeout().",
            ],
        }
        _finalize_verification(entry, rel_path, diff, c_fix, verify_cc, repo_root, verify_cache, verify_budget)
        findings.append(entry)

    # 2. Priority Inversions (_NTO_CHF_FIXED_PRIORITY / NO_INHERITANCE_OBSERVED / PROCMGR_AID_PRIORITY / Classic)
    invs = report.get("priority_inversions", [])
    fixed_invs = [x for x in invs if x.get("kind") in ("FIXED_PRIORITY_CHANNEL", "NO_INHERITANCE_OBSERVED")]
    aid_invs = [x for x in invs if x.get("kind") == "PROCMGR_AID_PRIORITY_CAP"]
    classic_invs = [x for x in invs if x.get("kind") == "CLASSIC_PREEMPT"]

    def _prio_desc(ev_src_str: str) -> str:
        return "observed kernel prio" if ev_src_str.startswith("OBSERVED_KERNEL") else "reported/modeled prio"

    def _is_demo_actuator_inv(x: Dict[str, Any]) -> bool:
        return _demo_actuator_inv_owned(report, x, allow_repo_diff)

    # Require confirmed FIXED_PRIORITY_CHANNEL flag evidence before emitting a FIXED_PRIO source diff;
    # zero-marker NO_INHERITANCE_OBSERVED stays strictly advisory_snippet!
    demo_fixed = [x for x in fixed_invs if x.get("kind") == "FIXED_PRIORITY_CHANNEL" and _is_demo_actuator_inv(x)]
    ext_fixed = [x for x in fixed_invs if not (x.get("kind") == "FIXED_PRIORITY_CHANNEL" and _is_demo_actuator_inv(x))]
    for bucket, owned in [(b, o) for b, o in [(demo_fixed, True), (ext_fixed, False)] if b]:
        top = max(bucket, key=lambda x: x.get("duration_ns", 0))
        dur_us = top.get("duration_ns", 0) / 1000.0
        id_pfx = top.get("id_kind", "ch")
        ev_src = top.get("evidence_source") or "UNKNOWN"
        p_lbl = _prio_desc(ev_src)
        c_fix = (
            "    /* QTraceGuard Advisory: omit _NTO_CHF_FIXED_PRIORITY so QNX OS 8.0\n"
            "     * message-driven priority inheritance boosts server to client priority. */\n"
            "    int fixed_ch = ChannelCreate(_NTO_CHF_UNBLOCK);\n"
            "    if (fixed_ch == -1) return -1;\n"
            "    if (ChannelDestroy(fixed_ch) == -1) return -1;\n"
        )
        rel_path, diff = _generate_source_diff_for_fault("FIXED_PRIO", repo_root) if owned else ("", "")
        entry = {
            "id": "QTG-FIX-FIXED-PRIO" if owned else "QTG-FIX-FIXED-PRIO-EXT",
            "severity": "high",
            "category": "QNX_FIXED_PRIORITY_CHANNEL",
            "title": f"Restore Priority Inheritance / Audit _NTO_CHF_FIXED_PRIORITY ({len(bucket)} inversion(s), max {dur_us:.2f} us)",
            "root_cause": (
                f"Evidence [{ev_src}]: High-priority client P{top['high_pid']}:T{top['high_tid']} (prio {top['high_prio']}) "
                f"blocked on server P{top['server_pid']}:T{top['server_tid']} ({p_lbl} {top['server_prio']}, "
                f"{id_pfx}:{top['chid']}) and was preempted by medium-priority P{top['preemptor_pid']}:T{top['preemptor_tid']} "
                f"(prio {top['preemptor_prio']}) for {dur_us:.2f} us without inheriting client priority."
            ),
            "remediation_steps": [
                "Remove _NTO_CHF_FIXED_PRIORITY from ChannelCreate() / resmgr_attach() flags on real-time service channels.",
                "Verify in CI (`forbid_fixed_priority_inversion: true`) that observed server THRUNNING priority inherits client priority.",
            ],
        }
        _finalize_verification(entry, rel_path, diff, c_fix, verify_cc, repo_root, verify_cache, verify_budget)
        findings.append(entry)

    demo_aid = [x for x in aid_invs if _is_demo_actuator_inv(x)]
    ext_aid = [x for x in aid_invs if not _is_demo_actuator_inv(x)]
    for bucket, owned in [(b, o) for b, o in [(demo_aid, True), (ext_aid, False)] if b]:
        top = max(bucket, key=lambda x: x.get("duration_ns", 0))
        dur_us = top.get("duration_ns", 0) / 1000.0
        ev_src = top.get("evidence_source") or "UNKNOWN"
        p_lbl = _prio_desc(ev_src)
        c_fix = (
            "    /* QTraceGuard Advisory: retain & lock PROCMGR_AID_PRIORITY BEFORE dropping root */\n"
            "    int rc = procmgr_ability(0,\n"
            "        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PRIORITY,\n"
            "        PROCMGR_ADN_NONROOT | PROCMGR_AOP_LOCK  | PROCMGR_AID_PRIORITY,\n"
            "        PROCMGR_AID_EOL);\n"
            "    if (rc != 0) return -1;\n"
            "    if (geteuid() == 0 && setuid(1000) != 0) return -1;\n"
        )
        rel_path, diff = _generate_source_diff_for_fault("AID_CAP", repo_root) if owned else ("", "")
        pre_txt = (
            f" and allowed prio-{top['preemptor_prio']} preemption ({dur_us:.2f} us)."
            if top.get("preemptor_pid") else
            " (server remained at priority 63 across active high-priority requests; audit PROCMGR_AID_PRIORITY)."
        )
        entry = {
            "id": "QTG-FIX-AID-PRIORITY" if owned else "QTG-FIX-AID-PRIORITY-EXT",
            "severity": "high",
            "category": "QNX8_PROCMGR_AID_PRIORITY_CAP",
            "title": f"Audit & Retain PROCMGR_AID_PRIORITY Ceiling Above 63 ({len(bucket)} cap episode(s))",
            "root_cause": (
                f"Evidence [{ev_src}]: Client P{top['high_pid']} (prio {top['high_prio']}) exceeded QNX OS 8.0's "
                f"unprivileged priority ceiling (63), and server P{top['server_pid']} "
                f"({p_lbl} {top['server_prio']}) appeared clamped at 63{pre_txt}"
            ),
            "remediation_steps": [
                f"Verify whether server P{top['server_pid']} runs non-root without PROCMGR_AID_PRIORITY (or intentionally caps priority at 63).",
                "If priority inheritance > 63 is required, call procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PRIORITY, PROCMGR_AID_EOL) BEFORE setuid().",
                "Lock abilities with PROCMGR_AOP_LOCK (or declare `allow <type> self:ability priority` in QNX 8.0 secpol).",
            ],
        }
        _finalize_verification(entry, rel_path, diff, c_fix, verify_cc, repo_root, verify_cache, verify_budget)
        findings.append(entry)

    # Process CLASSIC_PREEMPT independently (never globally suppressed by unrelated fixed/AID findings;
    # only deduplicate exact (server_pid, high_pid) pairs already covered above, and ALWAYS stay advisory-only!)
    covered_pairs = {
        (x.get("server_pid"), x.get("high_pid"))
        for x in (fixed_invs + aid_invs)
    }
    rem_classic = [
        x for x in classic_invs
        if (x.get("server_pid"), x.get("high_pid")) not in covered_pairs
    ]
    if rem_classic:
        top = max(rem_classic, key=lambda x: x.get("duration_ns", 0))
        dur_us = top.get("duration_ns", 0) / 1000.0
        ev_src = top.get("evidence_source") or "UNKNOWN"
        p_lbl = _prio_desc(ev_src)
        c_fix = (
            "    /* Ensure mutexes use PTHREAD_PRIO_INHERIT and channels omit _NTO_CHF_FIXED_PRIORITY */\n"
            "    int safe_ch = ChannelCreate(_NTO_CHF_UNBLOCK);\n"
            "    if (safe_ch == -1) return -1;\n"
            "    if (ChannelDestroy(safe_ch) == -1) return -1;\n"
        )
        entry = {
            "id": "QTG-FIX-CLASSIC-PREEMPT",
            "severity": "medium",
            "category": "PRIORITY_PREEMPTION",
            "title": f"Eliminate Priority Inversion Window ({len(rem_classic)} event(s), max {dur_us:.2f} us)",
            "root_cause": (
                f"Evidence [{ev_src}]: Server P{top['server_pid']}:T{top['server_tid']} ({p_lbl} {top['server_prio']}) "
                f"serving high-priority client P{top['high_pid']} (prio {top['high_prio']}) was preempted by "
                f"P{top['preemptor_pid']} (prio {top['preemptor_prio']}) for {dur_us:.2f} us."
            ),
            "remediation_steps": [
                "Audit server channel flags for _NTO_CHF_FIXED_PRIORITY and mutexes for PTHREAD_PRIO_INHERIT.",
                "Ensure non-root real-time servers retain PROCMGR_AID_PRIORITY when serving clients above priority 63.",
            ],
        }
        _finalize_verification(entry, "", "", c_fix, verify_cc, repo_root, verify_cache, verify_budget)
        findings.append(entry)

    # 3. Pulse Queue Saturation (BOUNDED non-blocking drain + _PULSE_CODE_UNBLOCK handling + safe ENOSYS reply)
    leaks = [p for p in report.get("pulse_channels", []) if p.get("leak_detected")]
    for idx, ps in enumerate(leaks, 1):
        pname = _proc_name(report, ps["pid"]).split("/")[-1]
        c_fix = (
            "    /* QTraceGuard Advisory: bounded non-blocking pulse drain; distinguish ETIMEDOUT empty queue from fatal error */\n"
            "    struct _pulse pulse;\n"
            "    memset(&pulse, 0, sizeof(pulse));\n"
            "    int latest_tick = 0;\n"
            "    uint64_t zero_ns = 0ULL;\n"
            "    for (unsigned int drained = 0U; drained < 64U; drained++) {\n"
            "        errno = 0;\n"
            "        if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &zero_ns, NULL) == -1) return -1;\n"
            "        rcvid_t rcv = MsgReceive(chid, &pulse, sizeof(pulse), NULL);\n"
            "        if (rcv < 0) {\n"
            "            if (errno == ETIMEDOUT) break;\n"
            "            return -1;\n"
            "        }\n"
            "        if (rcv > 0) {\n"
            "            /* Tolerate ONLY ESRCH (stale rcvid / client already unblocked); propagate any\n"
            "             * other MsgError failure as fatal instead of discarding it. */\n"
            "            errno = 0;\n"
            "            if (MsgError(rcv, ENOSYS) == -1 && errno != ESRCH) return -1;\n"
            "            continue;\n"
            "        }\n"
            "        if (pulse.code == _PULSE_CODE_UNBLOCK) {\n"
            "            rcvid_t urcv = (rcvid_t)(intptr_t)pulse.value.sival_ptr;\n"
            "            struct _msg_info uinfo;\n"
            "            memset(&uinfo, 0, sizeof(uinfo));\n"
            "            if (MsgInfo(urcv, &uinfo) == 0 && (uinfo.flags & _NTO_MI_UNBLOCK_REQ) != 0) {\n"
            "                (void)MsgError(urcv, EINTR);\n"
            "            }\n"
            "            continue;\n"
            "        }\n"
            "        latest_tick = pulse.value.sival_int;\n"
            "    }\n"
            "    (void)latest_tick;\n"
        )
        owned = _finding_is_demo_owned(report, [ps.get("pid", 0)], allow_repo_diff=allow_repo_diff) and pname == "qtg_actuator_rm"
        rel_path, diff = _generate_source_diff_for_fault("PULSE_STORM", repo_root) if owned else ("", "")
        entry = {
            "id": f"QTG-FIX-PULSE-{idx}",
            "severity": "high",
            "category": "QNX_PULSE_SATURATION",
            "title": f"Drain Saturated Pulse Queue on {pname} ch:{ps['chid']} (backlog={ps['max_backlog']})",
            "root_cause": (
                f"Channel ch:{ps['chid']} on PID {ps['pid']} ({pname}) accumulated "
                f"{ps['max_backlog']} queued pulses ({ps['sent']} sent vs {ps['received']} received, "
                f"{ps['pending']} unreceived). Unbounded MsgSendPulse() exhausts QNX kernel pulse pools."
            ),
            "remediation_steps": [
                "Drain queued pulses in a bounded non-blocking TimerTimeout(0) loop (handling _PULSE_CODE_UNBLOCK via MsgError(..., EINTR) and never leaving synchronous callers stranded).",
                "Coalesce high-frequency sensor ticks using a shared-memory sequence counter + single notification pulse.",
            ],
        }
        _finalize_verification(entry, rel_path, diff, c_fix, verify_cc, repo_root, verify_cache, verify_budget)
        findings.append(entry)

    # 4. Legacy QNX 7.1 APS -> QNX OS 8.0 SCHED_SPORADIC Migration (caller-supplied distinct worker_tids[] + error propagation)
    aps_list = report.get("aps_migrations", [])
    if aps_list:
        snippets = [
            f"    /* Advisory template: caller supplies {len(aps_list)} distinct worker_tids[] handles (1 per partition) */",
            f"    if (!worker_tids || n_workers < {len(aps_list)}U) return -1;",
        ]
        for idx_a, a in enumerate(aps_list):
            sp = a.get("qnx8_sporadic", {})
            repl_ms = max(1, int(sp.get("repl_period_ms", 100)))
            budg_ms = max(1, min(repl_ms, int(sp.get("init_budget_ms", 25))))
            norm_p = max(1, min(255, int(sp.get("normal_priority", 40))))
            low_p = max(1, min(norm_p, int(sp.get("low_priority", 10))))
            max_r = max(1, min(64, int(sp.get("max_repl", 4))))
            aid = int(a.get("aps_id", idx_a))
            safe_name = _sanitize_c_comment(str(a.get("name", f"part_{aid}")))
            aid_line = (
                "    /* Grant PROCMGR_AID_PRIORITY BEFORE pthread_setschedparam for prio > 63 */\n"
                "    if (procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PRIORITY, PROCMGR_AID_EOL) != 0) return -1;\n"
                if sp.get("requires_aid_priority") else ""
            )
            snippets.append(
                f"    /* Partition #{aid} '{safe_name}' (legacy budget={int(a.get('budget_percent', 0))}%, bankruptcies={int(a.get('bankruptcy_events', 0))}) */\n"
                f"{aid_line}"
                f"    struct sched_param sp_{idx_a};\n"
                f"    memset(&sp_{idx_a}, 0, sizeof(sp_{idx_a}));\n"
                f"    sp_{idx_a}.sched_priority = {norm_p};\n"
                f"    sp_{idx_a}.sched_ss_low_priority = {low_p};\n"
                f"    sp_{idx_a}.sched_ss_repl_period.tv_sec = {repl_ms // 1000};\n"
                f"    sp_{idx_a}.sched_ss_repl_period.tv_nsec = {repl_ms % 1000}L * 1000000L;\n"
                f"    sp_{idx_a}.sched_ss_init_budget.tv_sec = {budg_ms // 1000};\n"
                f"    sp_{idx_a}.sched_ss_init_budget.tv_nsec = {budg_ms % 1000}L * 1000000L;\n"
                f"    sp_{idx_a}.sched_ss_max_repl = {max_r};\n"
                f"    if (pthread_setschedparam(worker_tids[{idx_a}], SCHED_SPORADIC, &sp_{idx_a}) != 0) return -1;\n"
            )
        c_fix = "\n".join(snippets)
        entry = {
            "id": "QTG-FIX-APS-QNX8",
            "severity": "high",
            "category": "QNX71_APS_TO_QNX8_SPORADIC",
            "title": f"Migrate {len(aps_list)} Legacy QNX 7.1 APS Partition(s) to QNX OS 8.0 SCHED_SPORADIC",
            "root_cause": (
                "QNX OS 8.0 removed the legacy Adaptive Partitioning Scheduler ([module=aps] / SchedCtl returns ENOSYS) "
                "in favor of SCHED_SPORADIC, per-thread CPU clocks, and SMP affinity runmasks. Partitions with "
                "bankruptcy events receive an initial +20% heuristic replenishment headroom for admission testing."
            ),
            "remediation_steps": [
                "Remove `[module=aps]` from your QNX OS 8.0 `mkifs` buildfile and replace `SchedCtl(SCHED_APS_*)` calls.",
                "Pass distinct worker thread handles (`worker_tids[i]`) for each partition and verify total CPU utilization / schedulability.",
                "Grant `PROCMGR_AID_PRIORITY` BEFORE calling `pthread_setschedparam(worker_tids[i], SCHED_SPORADIC, &sp_i)` for priorities > 63.",
            ],
        }
        _finalize_verification(entry, "", "", c_fix, verify_cc, repo_root, verify_cache, verify_budget)
        findings.append(entry)

    # 5. Dispatch Tail Latency Breach -> CPU-count-checked SMP RUNMASK Pinning (advisory snippet)
    sla_viols = report.get("sla", {}).get("violations", [])
    disp_viols = [v for v in sla_viols if "DISPATCH" in v]
    if disp_viols and not findings:
        summ = report.get("summary", {})
        p99_us = summ.get("dispatch_p99_ns", 0) / 1000.0
        max_us = summ.get("dispatch_max_ns", 0) / 1000.0
        cpus = int(report.get("header", {}).get("cpu_num", 1))
        c_fix = (
            "    /* QTraceGuard Advisory: pin RT thread to an available core (clamped to online CPU count) */\n"
            "    long ncpus = sysconf(_SC_NPROCESSORS_ONLN);\n"
            "    if (ncpus < 1L) return -1;\n"
            "    unsigned int target_cpu = (ncpus > 1L) ? 1U : 0U;\n"
            "    uintptr_t rt_core_mask = (uintptr_t)(1U << target_cpu);\n"
            "    if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)rt_core_mask) == -1) return -1;\n"
        )
        entry = {
            "id": "QTG-FIX-SMP-RUNMASK",
            "severity": "medium",
            "category": "QNX8_DISPATCH_TAIL_LATENCY",
            "title": f"Pin Real-Time Threads via Checked _NTO_TCTL_RUNMASK (p99={p99_us:.2f} us, max={max_us:.2f} us, {cpus} vCPU)",
            "root_cause": (
                f"Dispatch latency breached SLA ({'; '.join(disp_viols)}) on {cpus} CPU(s). "
                "Single-core contention or cross-core SMP migration delays READY->RUNNING scheduling."
            ),
            "remediation_steps": [
                "Allocate >= 2 SMP cores so control loops do not contend with tracelogger/SSH/system daemons.",
                "Pin hard real-time threads to an available core using checked ThreadCtl(_NTO_TCTL_RUNMASK, ...) and SCHED_FIFO.",
            ],
        }
        _finalize_verification(entry, "", "", c_fix, verify_cc, repo_root, verify_cache, verify_budget)
        findings.append(entry)

    hdr = report.get("header", {})
    summ = report.get("summary", {})
    sla = report.get("sla", {})
    sla_passed = (sla.get("passed") is True)
    status = "PASS" if sla_passed else "FAIL"
    summary = (
        f"QTraceGuard AI Root-Cause Copilot analyzed {summ.get('total_events', 0)} events across "
        f"{len(report.get('processes', []))} processes on {hdr.get('sysname', 'QNX')} "
        f"{hdr.get('sys_release', '8.0.0')}: SLA verdict is {status} with "
        f"{len(findings)} actionable remediation item(s)."
    )

    return {
        "engine": "qtraceguard-neurosymbolic-copilot-v2",
        "llm_enriched": False,
        "sla_verdict": status,
        "sla_passed": sla_passed,
        "sla_violations": list(sla.get("violations", [])),
        "summary": summary,
        "findings": findings,
    }


_FENCE_OPEN_RE = re.compile(r"^\s*```[cC]?\s*$")
_FENCE_CLOSE_RE = re.compile(r"^\s*```\s*$")


def _extract_c_fence(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Strict line-delimited ``` / ```c fence parser (no regex or substring splitting).

    An opening fence must START a line (`^\\s*```(c|C)?\\s*$`) and so must a closing fence
    (`^\\s*```\\s*$`); inline triple backticks inside C (e.g. `/* ``` */`) therefore can never
    close a block prematurely. Exactly ONE complete fence is required: unterminated, zero, or
    multiple blocks fail closed. The returned body is the FROZEN byte sequence reused verbatim
    for display (markdown / HTML / JSON) and for compiler verification."""
    blocks: List[str] = []
    body: Optional[List[str]] = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if body is None:
            if _FENCE_OPEN_RE.match(line):
                body = []
            continue
        if _FENCE_CLOSE_RE.match(line):
            blocks.append("\n".join(body))
            body = None
            continue
        body.append(line)
    if body is not None:
        return None, "unterminated ``` fence in LLM response"
    if not blocks:
        return None, "expected exactly 1 C code fence, got 0"
    if len(blocks) > 1:
        return None, f"expected exactly 1 C code fence, got {len(blocks)}"
    if not blocks[0].strip():
        return None, "empty C code fence in LLM response"
    return blocks[0], None


def _replace_first_fence_body(text: str, new_body: str) -> str:
    """Splice `new_body` into the FIRST fence by line position (never re-parsing the snippet), so
    the displayed candidate stays byte-identical to the compiler-verified candidate."""
    lines = text.split("\n")
    start: Optional[int] = None
    end: Optional[int] = None
    for i, raw_line in enumerate(lines):
        line = raw_line.rstrip("\r")
        if start is None:
            if _FENCE_OPEN_RE.match(line):
                start = i
        elif _FENCE_CLOSE_RE.match(line):
            end = i
            break
    if start is None or end is None:
        return text
    return "\n".join(lines[:start] + ["```c"] + new_body.split("\n") + ["```"] + lines[end + 1:])


def _screen_untrusted_llm_c(c_code: str) -> Optional[str]:
    """Lexical defense-in-depth pre-screen on untrusted LLM C body snippets before invoking
    frontend-only (-fsyntax-only) syntax checking under stripped env, RLIMIT_CPU/AS/FSIZE,
    wall-clock process-group timeout, and allowlisted diagnostic codes.
    Blocks obvious raw preprocessor/digraph/trigraph/line-splice/attribute/inline-asm patterns
    (does not claim full C tokenization; frontend-only isolation and fixed diagnostic codes
    are the primary containment boundary)."""
    if len(c_code) > 16384:
        return "REJECTED: untrusted LLM snippet exceeds 16 KiB safety limit"
    if "\x00" in c_code:
        return "REJECTED: untrusted LLM snippet contains NUL byte"
    if re.search(r"\\\r?\n", c_code):
        return "REJECTED: untrusted LLM snippet contains line-splice continuation"
    if "#" in c_code or "%:" in c_code or ":%" in c_code or "??" in c_code or "[[" in c_code or "]]" in c_code:
        return "REJECTED: untrusted LLM snippet contains preprocessor/digraph/trigraph/attribute token"
    if re.search(
        r"\b(_Pragma|__has_include|__has_include_next|__has_embed|__attribute__|__attribute|__asm__|__asm|asm)\b|\.incbin\b",
        c_code,
    ):
        return "REJECTED: untrusted LLM snippet contains forbidden _Pragma/attribute/probe/inline-asm construct"
    return None


def _sanitize_compiler_diag(msg: str) -> str:
    """Return ONLY fixed allowlisted diagnostic category codes (zero free-form compiler output,
    file paths, or source quotes ever sent to an external LLM endpoint)."""
    low = str(msg or "").lower()
    cats: List[str] = []
    if "undeclared" in low or "implicit declaration" in low:
        cats.append("UNDECLARED_IDENTIFIER")
    if "expected" in low or "syntax" in low or "incompatible" in low or "invalid" in low or "too few arguments" in low or "too many arguments" in low:
        cats.append("SYNTAX_OR_TYPE_ERROR")
    if "warning:" in low or "treated as errors" in low or "unused" in low:
        cats.append("WARNING_AS_ERROR")
    if "timed out" in low:
        cats.append("COMPILER_TIMEOUT")
    if not cats:
        cats.append("COMPILATION_ERROR")
    return ", ".join(cats)


_CANONICAL_OPENAI_HOST = "api.openai.com"
_CANONICAL_OPENAI_URL = "https://api.openai.com/v1"
_LLM_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CTX_MAX_BYTES = 16384


class _RefuseLLMRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse EVERY HTTP redirect on LLM API calls so an `Authorization: Bearer <key>` header can
    never be replayed to a different origin (no scheme/host/port downgrade possible)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _install_llm_url_opener() -> None:
    """Install the redirect-refusing opener as the process-wide `urlopen` opener (idempotent)."""
    urllib.request.install_opener(
        urllib.request.build_opener(_RefuseLLMRedirects())
    )


def _sanitize_llm_error(exc: BaseException) -> str:
    """Return a FIXED category for LLM transport failures.

    Never echoes raw URLs, credentials, query strings, or response headers into stderr / JSON."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {int(getattr(exc, 'code', 0) or 0)} refused by LLM endpoint (redirects are never followed)"
    if isinstance(exc, urllib.error.URLError):
        return "network transport failure contacting the configured LLM endpoint"
    if isinstance(exc, (KeyError, IndexError, ValueError)):
        return "malformed LLM response payload (missing/invalid chat completion fields)"
    if isinstance(exc, (TimeoutError, OSError)):
        return "LLM endpoint connection/read failure"
    return f"LLM request failed ({type(exc).__name__})"


def _resolve_llm_endpoint_and_key() -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Bind credentials strictly to approved origins (sanitized errors only, never the raw URL).

    - Ambient `OPENAI_API_KEY` is honored ONLY for the EXACT canonical endpoint
      `https://api.openai.com/v1` (https, no userinfo, no explicit/odd port, no query/fragment).
    - Every non-canonical custom `QTG_LLM_BASE_URL` requires an explicit `QTG_LLM_API_KEY`,
      https (or plain http on an exact loopback host for local mock testing), no userinfo and no
      query/fragment component."""
    raw_custom = (os.environ.get("QTG_LLM_BASE_URL") or "").strip()
    candidate = raw_custom or _CANONICAL_OPENAI_URL
    try:
        parts = urllib.parse.urlsplit(candidate)
        port = parts.port
    except ValueError:
        return None, None, "refused unparsable QTG_LLM_BASE_URL (unsupported scheme/port/userinfo encoding)"

    host = (parts.hostname or "").lower()
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return None, None, "refused unsupported URL scheme/port/userinfo"
    if parts.query or parts.fragment:
        return None, None, "refused unsupported URL query/fragment component"

    is_canonical_openai = (
        parts.scheme == "https"
        and host == _CANONICAL_OPENAI_HOST
        and port in (None, 443)
        and parts.path.rstrip("/") == "/v1"
        and parts.query == ""
        and parts.fragment == ""
    )
    qtg_key = os.environ.get("QTG_LLM_API_KEY")

    if is_canonical_openai:
        api_key = qtg_key or os.environ.get("OPENAI_API_KEY")
        if not api_key:
            return None, None, "QTG_LLM_API_KEY / OPENAI_API_KEY not set"
        return _CANONICAL_OPENAI_URL, api_key, None

    if not raw_custom:
        return None, None, "refused non-canonical OpenAI endpoint for ambient OPENAI_API_KEY"

    is_loopback_http = parts.scheme == "http" and host in _LLM_LOOPBACK_HOSTS
    if parts.scheme != "https" and not is_loopback_http:
        return None, None, "refused non-HTTPS QTG_LLM_BASE_URL (only exact loopback hosts may use plain http)"
    if not host:
        return None, None, "refused QTG_LLM_BASE_URL without a host"
    if host == _CANONICAL_OPENAI_HOST and not qtg_key:
        return None, None, "refused non-canonical OpenAI endpoint for ambient OPENAI_API_KEY"
    if not qtg_key:
        return None, None, (
            "custom QTG_LLM_BASE_URL requires explicit QTG_LLM_API_KEY (ambient OPENAI_API_KEY refused)"
        )
    return candidate.rstrip("/"), qtg_key, None


def _ctx_str(value: Any, cap: int) -> Optional[str]:
    """Allowlist a primitive string field: str only, control characters flattened, hard capped."""
    if not isinstance(value, str):
        return None
    flat = re.sub(r"[\x00-\x1f\x7f]+", " ", value)
    return flat[:cap]


def _ctx_int(value: Any) -> Optional[int]:
    """Allowlist a primitive integer field (booleans and floats rejected, bounded to 2**53-1)."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= MAX_COUNT_BOUND else None


def _ctx_bool(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def _ctx_rows(
    rows: Any, spec: Dict[str, Tuple[str, Any]], cap: int
) -> List[Dict[str, Any]]:
    """Recursive allowlist sanitiser: for each row emit ONLY the exact whitelisted primitive
    fields (mapped from an explicit source key), dropping every unknown/nested key such as
    `nodename` or arbitrary dicts/lists, and capping both row count and every value."""
    out: List[Dict[str, Any]] = []
    if not isinstance(rows, list):
        return out
    for row in rows[:cap]:
        if not isinstance(row, dict):
            continue
        clean: Dict[str, Any] = {}
        for out_key, (src_key, sanitizer) in spec.items():
            val = sanitizer(row.get(src_key))
            if val is not None:
                clean[out_key] = val
        if clean:
            out.append(clean)
    return out


def _build_compact_ctx(report: Dict[str, Any]) -> Dict[str, Any]:
    """Build the outbound LLM context from an explicit RECURSIVE schema allowlist plus a hard
    serialized UTF-8 byte budget (lists are truncated cleanly when the budget is exceeded)."""
    hdr = report.get("header", {})
    summ = report.get("summary", {})
    cycles: List[Dict[str, Any]] = []
    for cyc in report.get("deadlock_cycles", [])[:8]:
        nodes = _ctx_rows(
            cyc.get("nodes", []),
            {
                "pid": ("pid", _ctx_int),
                "tid": ("tid", _ctx_int),
                "name": ("proc_name", lambda v: _ctx_str(v, 96)),
                "chid": ("chid", _ctx_int),
                "id_kind": ("id_kind", lambda v: _ctx_str(v, 16)),
            },
            16,
        )
        if nodes:
            cycles.append({"nodes": nodes})
    latency = {
        k: _ctx_int(summ.get(k))
        for k in (
            "dispatch_p50_ns", "dispatch_p99_ns", "dispatch_max_ns",
            "ipc_rtt_p50_ns", "ipc_rtt_p99_ns", "ipc_rtt_max_ns",
        )
    }
    ctx: Dict[str, Any] = {
        "target_os": _ctx_str(hdr.get("sysname"), 32),
        "event_count": _ctx_int(summ.get("total_events")),
        "duration_ms": _ctx_int(summ.get("trace_duration_ns")),
        "sla_passed": _ctx_bool(report.get("sla", {}).get("passed")),
        "deadlock_cycles": cycles,
        "priority_inversions": _ctx_rows(
            report.get("priority_inversions", []),
            {
                "kind": ("kind", lambda v: _ctx_str(v, 32)),
                "evidence_source": ("evidence_source", lambda v: _ctx_str(v, 32)),
                "client_prio": ("high_prio", _ctx_int),
                "server_obs_prio": ("server_prio", _ctx_int),
                "server_pid": ("server_pid", _ctx_int),
                "client_pid": ("high_pid", _ctx_int),
                "preemptor_pid": ("preemptor_pid", _ctx_int),
                "duration_us": ("duration_ns", _ctx_int),
            },
            16,
        ),
        "pulse_channels": _ctx_rows(
            [p for p in report.get("pulse_channels", []) if p.get("leak_detected")],
            {
                "pid": ("pid", _ctx_int),
                "chid": ("chid", _ctx_int),
                "sent": ("sent", _ctx_int),
                "recv": ("received", _ctx_int),
                "max_backlog": ("max_backlog", _ctx_int),
                "pending": ("pending", _ctx_int),
                "saturated": ("leak_detected", _ctx_bool),
            },
            16,
        ),
        "aps_partitions": _ctx_rows(
            report.get("aps_migrations", []),
            {
                "name": ("name", lambda v: _ctx_str(v, 64)),
                "budget_pct": ("budget_percent", _ctx_int),
                "bankruptcies": ("bankruptcy_events", _ctx_int),
            },
            8,
        ),
        "latency": {k: v for k, v in latency.items() if v is not None},
    }
    return _shrink_compact_ctx({k: v for k, v in ctx.items() if v is not None})


def _shrink_compact_ctx(ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Enforce the total serialized UTF-8 byte budget by truncating lists cleanly."""
    def _size() -> int:
        # Measured exactly as sent on the wire (`json.dumps` default separators, ASCII escapes).
        return len(json.dumps(ctx, sort_keys=True, ensure_ascii=True).encode("utf-8"))

    while _size() > _CTX_MAX_BYTES:
        if ctx.get("pulse_channels"):
            ctx["pulse_channels"].pop()
        elif ctx.get("priority_inversions"):
            ctx["priority_inversions"].pop()
        elif ctx.get("aps_partitions"):
            ctx["aps_partitions"].pop()
        elif ctx.get("deadlock_cycles"):
            if ctx["deadlock_cycles"][-1]["nodes"]:
                ctx["deadlock_cycles"][-1]["nodes"].pop()
            else:
                ctx["deadlock_cycles"].pop()
        else:
            break
    return ctx


def enrich_with_llm(
    result: Dict[str, Any], report: Dict[str, Any],
    verify_cc: bool = False, repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Compiler-in-the-loop Neuro-Symbolic LLM patch synthesis & executive brief."""
    model = os.environ.get("QTG_LLM_MODEL") or "gpt-4o-mini"
    result["llm_requested"] = True
    result["llm_attempted"] = False
    result["llm_compiler_verified"] = False
    base_url, api_key, cfg_err = _resolve_llm_endpoint_and_key()
    if cfg_err or not base_url or not api_key:
        result["llm_compiler_verification"] = f"LLM configuration rejected/missing: {cfg_err}"
        result["llm_note"] = f"Skipped live LLM synthesis ({cfg_err}); offline deterministic patches retained."
        return result

    result["llm_attempted"] = True
    result["llm_model"] = model
    compact_ctx = _build_compact_ctx(report)
    messages = [
        {
            "role": "system",
            "content": (
                "You are a BlackBerry QNX OS 8.0 Principal Kernel Engineer. Ground every number strictly "
                "in the provided JSON trace report. Output: (1) 3 concise root-cause bullets, and "
                "(2) one ```c ... ``` body snippet using valid QNX OS 8.0 C11 APIs (using variables "
                "`int coid, int chid, int prio, int code, int val, const pthread_t *worker_tids, size_t n_workers, pthread_t tid`) that fixes the top fault."
            ),
        },
        {"role": "user", "content": json.dumps(compact_ctx)},
    ]

    def _call_llm(msgs: List[Dict[str, str]]) -> str:
        # Refuse ALL HTTP redirects so the bearer token can never be replayed to another origin.
        _install_llm_url_opener()
        payload = {"model": model, "temperature": 0.1, "messages": msgs}
        req = urllib.request.Request(
            f"{base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body["choices"][0]["message"]["content"].strip()

    try:
        text = _call_llm(messages)
    except (urllib.error.URLError, http.client.HTTPException, KeyError, IndexError, TimeoutError, OSError, ValueError) as exc:
        reason = _sanitize_llm_error(exc)
        result["llm_compiler_verified"] = False
        result["llm_compiler_verification"] = f"LLM request failed: {reason}"
        result["llm_note"] = f"Live LLM synthesis failed ({reason}); fail-closed under --verify-cc."
        return result

    c_cand, fence_err = _extract_c_fence(text)
    c_cand = c_cand if c_cand is not None else ""
    llm_repaired = False
    llm_cc_ok = False
    llm_cc_msg = fence_err if fence_err else "not verified"
    result["llm_initial_snippet"] = c_cand
    if c_cand and verify_cc:
        screen_err = _screen_untrusted_llm_c(c_cand)
        if screen_err:
            llm_cc_ok, llm_cc_msg = False, screen_err
        else:
            llm_cc_ok, llm_cc_msg = _verify_c_snippet(c_cand, repo_root, untrusted_llm=True)
        result["llm_initial_verification"] = llm_cc_msg
        if not llm_cc_ok and not screen_err:
            # Compiler-in-the-loop self-repair round (sanitized diagnostics; network error keeps fail-closed!)
            messages.append({"role": "assistant", "content": text})
            messages.append({
                "role": "user",
                "content": (
                    f"Your C snippet failed -Werror compilation: {_sanitize_compiler_diag(llm_cc_msg)}. "
                    "Return ONLY one corrected ```c ... ``` body snippet with no preprocessor directives."
                ),
            })
            try:
                repaired = _call_llm(messages)
                c_rep, rep_fence_err = _extract_c_fence(repaired)
                if c_rep is not None:
                    rep_screen_err = _screen_untrusted_llm_c(c_rep)
                    if rep_screen_err:
                        rep_ok, rep_msg = False, rep_screen_err
                    else:
                        rep_ok, rep_msg = _verify_c_snippet(c_rep, repo_root, untrusted_llm=True)
                    result["llm_repaired_snippet"] = c_rep
                    result["llm_repaired_verification"] = rep_msg
                    llm_cc_ok, llm_cc_msg = rep_ok, rep_msg
                    c_cand = c_rep
                    if rep_ok:
                        llm_repaired = True
                        # Splice by line position (never re-parse): the displayed fence body stays
                        # byte-identical to the compiler-verified candidate and C backslashes survive.
                        text = _replace_first_fence_body(text, c_rep)
                else:
                    llm_cc_msg = f"repair response rejected ({rep_fence_err}); initial error: {llm_cc_msg}"
            except (urllib.error.URLError, http.client.HTTPException, KeyError, IndexError, TimeoutError, OSError, ValueError) as exc:
                llm_cc_ok = False
                llm_cc_msg = f"repair request failed ({_sanitize_llm_error(exc)}); initial error: {llm_cc_msg}"
    elif not verify_cc:
        llm_cc_msg = "not run (pass --verify-cc)"

    result["llm_enriched"] = True
    result["llm_repaired"] = llm_repaired
    result["llm_executive_brief"] = text
    result["llm_c_snippet"] = c_cand
    result["llm_compiler_verified"] = llm_cc_ok
    result["llm_compiler_verification"] = llm_cc_msg
    return result


def render_markdown(res: Dict[str, Any]) -> str:
    llm_verified = (res.get("llm_compiler_verified") is True)
    if res.get("llm_enriched"):
        llm_lbl = (
            f" + {_md_code_span(res.get('llm_model', ''))} (Compiler-Verified LLM Loop)"
            if llm_verified
            else f" + {_md_code_span(res.get('llm_model', ''))} (LLM Unverified)"
        )
    elif res.get("llm_attempted"):
        llm_lbl = f" + {_md_code_span(res.get('llm_model', ''))} (LLM Failed — Deterministic Fallback)"
    else:
        llm_lbl = " (Air-Gapped Deterministic)"
    lines = [
        "# QTraceGuard AI Root-Cause & QNX OS 8.0 Patch Report",
        "",
        f"**SLA Verdict:** {_md_code_span(res['sla_verdict'])} · **Engine:** {_md_code_span(res['engine'])}{llm_lbl}",
        "",
        _md_escape(res["summary"]),
        "",
    ]
    if res.get("llm_attempted") and not res.get("llm_enriched") and res.get("llm_note"):
        lines += [f"**LLM Status:** {_md_escape(res['llm_note'])}", ""]
    if res.get("llm_executive_brief"):
        brief_txt = str(res["llm_executive_brief"]).replace("~~~~", "~ ~ ~ ~")
        brief_hdr = (
            "## Executive AI Kernel Brief (Compiler-Verified LLM Loop)"
            if llm_verified
            else "## Executive AI Kernel Brief (LLM — Unverified)"
        )
        lines += [brief_hdr, "", "~~~~text", brief_txt, "~~~~", ""]
        if res.get("llm_compiler_verification"):
            ver_txt = (
                str(res["llm_compiler_verification"])
                if llm_verified
                else _sanitize_compiler_diag(res["llm_compiler_verification"])
            )
            lines += [f"**LLM Snippet Compiler Check:** {_md_code_span(ver_txt)}", ""]

    if not res["findings"]:
        if res.get("sla_passed") is True:
            lines += ["No real-time faults detected — all QNX OS 8.0 SLA gates passed.", ""]
        else:
            lines += [
                "## SLA Failed (No Automated Code Patch Rule Matched)",
                "",
                "The trace FAILED SLA validation with the following violation(s):",
            ]
            for v in res.get("sla_violations", []):
                lines.append(f"- {_md_escape(v)}")
            lines.append("")
        return "\n".join(lines)

    for f in res["findings"]:
        lines += [
            f"## [{_md_escape(f['id'])}] {_md_escape(f['title'])} ({_md_code_span(str(f['severity']).upper())})",
            "",
            f"**Patch Scope:** {_md_code_span(f.get('patch_kind', 'advisory_snippet'))}"
            + (f" ({_md_code_span(f['target_file'])})" if f.get("target_file") else " (advisory snippet only — no repo diff)"),
            "",
            f"**Root Cause:** {_md_escape(f['root_cause'])}",
            "",
            f"**Verification Status:** {_md_code_span(f['compiler_verification'])}"
            + f" (patch_applies={f.get('patch_applies')}, target_build_passed={f.get('target_build_passed')}, snippet_checked={f.get('snippet_checked')})",
            "",
            "**Remediation Steps:**",
        ]
        for st in f.get("remediation_steps", []):
            lines.append(f"- {_md_escape(st)}")
        if f.get("unified_diff"):
            lines += ["", "```diff", f["unified_diff"].rstrip(), "```"]
        elif f.get("c_snippet"):
            lines += ["", "```c", f["c_snippet"].rstrip(), "```"]
        lines.append("")
    return "\n".join(lines)


def _silence_broken_stdout() -> None:
    """Redirect stdout fd to /dev/null on broken-pipe failure so CPython shutdown does not
    retry flushing the broken pipe and exit 120 instead of our explicit exit code 1."""
    try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_fd, sys.stdout.fileno())
        finally:
            os.close(devnull_fd)
    except (OSError, ValueError, AttributeError):
        pass


def main() -> int:
    ap = argparse.ArgumentParser(description="QTraceGuard Neuro-Symbolic AI Root-Cause & Verified QNX OS 8.0 Patch Copilot")
    ap.add_argument("report_json", help="Input JSON from `qtraceguard analyze --json`")
    ap.add_argument("--out-md", help="Write Markdown PR comment / patch report")
    ap.add_argument("--out-json", help="Write structured JSON patch report")
    ap.add_argument("--verify-cc", action="store_true", help="Apply diffs in temp workspace + compile patched source & snippets with qcc/gcc -Werror")
    ap.add_argument("--allow-demo-diff", action="store_true", help="Explicitly authorize repo-local diffs against src/target/qtg_resmgr_node.c for QTraceGuard demo traces (external reports default to advisory_snippet only)")
    ap.add_argument("--require-source-diff", action="store_true", help="Fail closed (exit 1) if findings were produced without a verified applicable_source_diff (catches source anchor drift)")
    ap.add_argument("--llm", action="store_true", help="Enable compiler-in-the-loop LLM patch synthesis via OpenAI-compatible API")
    args = ap.parse_args()

    try:
        report = json.loads(Path(args.report_json).read_text(encoding="utf-8"))
        repo_root = Path(__file__).resolve().parent.parent
        result = build_deterministic_patches(
            report,
            verify_cc=args.verify_cc,
            repo_root=repo_root,
            allow_repo_diff=args.allow_demo_diff,
        )
        if args.llm:
            result = enrich_with_llm(result, report, verify_cc=args.verify_cc, repo_root=repo_root)
        md = render_markdown(result)
        if args.out_md:
            Path(args.out_md).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out_md).write_text(md, encoding="utf-8")
        if args.out_json:
            Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out_json).write_text(json.dumps(result, indent=2), encoding="utf-8")

        findings = result["findings"]
        verified = sum(1 for f in findings if f.get("compiler_verified"))
        if not args.out_md and not args.out_json:
            print(md)
        else:
            print(
                f"[qtg-ai-patch] Generated {len(findings)} QNX 8.0 remediation item(s) "
                f"(verified={verified}/{len(findings)}) -> {args.out_md or args.out_json}"
            )
        sys.stdout.flush()
    except (
        OSError, UnicodeDecodeError, json.JSONDecodeError,
        ValueError, KeyError, TypeError, AttributeError,
        RecursionError, OverflowError, MemoryError,
    ) as exc:
        _silence_broken_stdout()
        print(f"[qtg-ai-patch] ERROR: failed processing '{args.report_json}': {exc}", file=sys.stderr)
        return 1

    if args.verify_cc and findings and verified < len(findings):
        print("[qtg-ai-patch] ERROR: One or more generated patches failed verification!", file=sys.stderr)
        return 1
    if args.require_source_diff:
        if not findings:
            print(
                "[qtg-ai-patch] ERROR: --require-source-diff set, but ZERO findings/patches were emitted!",
                file=sys.stderr,
            )
            return 1

        def _finding_is_verified_src(f: Dict[str, Any]) -> bool:
            if f.get("patch_kind") != "applicable_source_diff" or not f.get("unified_diff"):
                return False
            if not args.verify_cc:
                return True
            return (
                f.get("compiler_verified") is True
                and f.get("patch_applies") is True
                and f.get("target_build_passed") is True
            )

        required = _required_demo_fault_categories(report)
        missing = [
            label for label, category in required
            if not any(f.get("category") == category and _finding_is_verified_src(f) for f in findings)
        ]
        if missing:
            print(
                "[qtg-ai-patch] ERROR: --require-source-diff set, but these expected demo faults did not "
                f"produce a verified applicable_source_diff (anchor drift?): {', '.join(missing)}",
                file=sys.stderr,
            )
            return 1
        if not required and not any(_finding_is_verified_src(f) for f in findings):
            print(
                "[qtg-ai-patch] ERROR: --require-source-diff set, but no verified applicable_source_diff was produced!",
                file=sys.stderr,
            )
            return 1
    if args.verify_cc and result.get("llm_requested") and not result.get("llm_compiler_verified"):
        print(
            f"[qtg-ai-patch] ERROR: LLM candidate verification failed ({result.get('llm_compiler_verification', 'unknown')})!",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
