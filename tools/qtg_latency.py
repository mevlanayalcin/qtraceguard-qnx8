"""Verify paired native QNX 8.0 captures offline. SPDX-License-Identifier: MIT"""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "qemu/sla_policy.json"
BASE = ROOT / "samples/resident"
ORDER = ("shared", "split", "split", "shared", "shared", "split")
KEYS = ("dispatch_sample_count", "ipc_sample_count", "dispatch_p99_ns",
        "dispatch_max_ns", "ipc_rtt_max_ns")


def require(condition, error):
    if not condition:
        raise ValueError(error)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_burst(report, raw, expected):
    s = report["summary"]
    require(s["ignore_user_markers"] is raw and s["focus_proc"] == "qtg"
            and s["matched_focus_threads"] == 4 and not s["parser_incomplete"]
            and not s["analysis_incomplete"] and s["dropped_buffer_events"] == 0,
            "missing workers, lost events or incomplete report")
    require(not report["deadlock_cycles"] and not report["priority_inversions"],
            "unexpected deadlock or priority inversion")
    roles = ("sensor_rm", "planner_rm", "actuator_rm", "telemetry_bg")
    ids = {}
    for role in roles:
        matches = [p["pid"] for p in report["processes"]
                   if Path(p["name"]).name == "qtg_" + role]
        require(len(matches) == 1, f"ambiguous or missing {role}")
        ids[role] = matches[0]
    require(len(set(ids.values())) == 4, "non-distinct workers")
    for a, b in zip(roles[:2], roles[1:3]):
        edges = [e for e in report["ipc_edges"]
                 if e["from_pid"] == ids[a] and e["to_pid"] == ids[b]]
        require(len(edges) == 1 and edges[0]["msg_count"] == 12
                and not edges[0]["active"], f"incomplete {a} to {b} hop")
    queues = [q for q in report["pulse_channels"] if q["pid"] == ids["telemetry_bg"]]
    require(len(queues) == 1 and queues[0]["sent"] == queues[0]["received"] == 12
            and queues[0]["pending"] == 0, "missing telemetry work")
    require(s["ipc_sample_count"] == 24 and s["dispatch_sample_count"] > 0,
            "unexpected sample counts")
    require(all(s[key] == expected[key] for key in KEYS), "recorded latency changed")
    require(report["sla"]["passed"] is (expected["exit"] == 0) and
            report["sla"]["violations"] == expected["violations"], "unexpected SLA verdict")


def main():
    m = json.loads((BASE / "measurements.json").read_text(encoding="utf-8"))
    require(digest(POLICY) == m["policy_sha256"], "timing policy changed")
    require(len(m["bursts"]) == len(ORDER), "expected all six recordings")
    print("Run          dispatch p99     dispatch max     IPC max     SLA")
    with tempfile.TemporaryDirectory() as tmp:
        for i, layout in enumerate(ORDER):
            row = m["bursts"][i]
            name = f"{i+1:02d}-{layout}"
            require(row["exit"] == (0 if layout == "split" else 2),
                    f"unexpected reference verdict for {name}")
            trace = BASE / (name + ".kev")
            require(row["name"] == name and digest(trace) == row["sha256"],
                    f"unexpected capture {name}")
            for raw in (False, True):
                output = Path(tmp) / f"{name}-{raw}.json"
                command = [str(ROOT / "build/qtraceguard"), "check-sla", str(trace),
                           "--focus", "qtg", "--policy", str(POLICY), "--json", str(output)]
                if raw:
                    command.append("--no-markers")
                run = subprocess.run(command, stdout=subprocess.DEVNULL, timeout=30)
                require(run.returncode == row["exit"] and run.returncode in (0, 2),
                        f"unexpected exit {run.returncode} for {name}")
                verify_burst(json.loads(output.read_text(encoding="utf-8")), raw, row)
            times = [row[k] / 1000 for k in KEYS[2:]]
            print(f"{name:<11} {times[0]:>9.2f} us     {times[1]:>9.2f} us  "
                  f"{times[2]:>9.2f} us   {'PASS' if row['exit'] == 0 else 'FAIL'}")
    print("Verified six recordings in both modes. The SLA column describes the recorded runs.")


if __name__ == "__main__":
    main()
