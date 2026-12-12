"""Replay complete QNX process lifetimes, including startup and exit. MIT."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

from qtg_latency import KEYS, POLICY, ROOT, digest, require

BASE = ROOT / "samples/lifecycle"
CLI = ROOT / "build/qtraceguard"
ORDER = ("split", "lifecycle", "lifecycle", "split", "split", "lifecycle")
ROLES = ("sensor_rm", "planner_rm", "actuator_rm", "telemetry_bg")
EVENT = re.compile(r"t=(\d+\.\d{3}) us CPU:\d+ (\w+)\s*: (\w+)\s+.*?w0=(\d+) w1=(\d+)")


def check_work(report, layout, raw):
    s = report["summary"]
    h = report["header"]
    require(h["sysname"] == "QNX" and h["sys_release"] == "8.0.0" and h["cpu_num"] == 2,
            "expected a two-vCPU QNX 8.0 capture")
    require(s["ignore_user_markers"] is raw and s["focus_proc"] == "qtg"
            and s["matched_focus_threads"] == 4 and not s["parser_incomplete"]
            and not s["analysis_incomplete"] and s["dropped_buffer_events"] == 0,
            "incomplete capture or wrong scope")
    ids = []
    for role in ROLES:
        pids = [p["pid"] for p in report["processes"] if Path(p["name"]).name == "qtg_" + role]
        require(len(pids) == 1, f"missing or duplicate {role}")
        ids.extend(pids)
    require(len(set(ids)) == 4, "non-distinct workers")
    sensor, planner, actuator, bg = ids
    # 24 jobs, two explicit stops, three boot registrations and one pulse
    # registration. Lifecycle also acknowledges both completed bursts.
    expected = {(sensor, planner): 25, (planner, actuator): 24, (sensor, actuator): 1,
                (planner, sensor): 1, (actuator, sensor): 1, (actuator, bg): 1,
                (bg, sensor): 3 if layout == "lifecycle" else 1}
    for e in report["ipc_edges"]:
        pair = e["from_pid"], e["to_pid"]
        if pair[0] in ids and pair[1] in ids:
            require(not e["active"] and expected.pop(pair, None) == e["msg_count"],
                    f"unexpected or unfinished IPC {pair}")
    require(not expected and not report["deadlock_cycles"], "missing IPC or a deadlock")
    queues = [q for q in report["pulse_channels"] if q["pid"] == bg]
    require(len(queues) == 1 and queues[0]["sent"] == queues[0]["received"] == 25
            and queues[0]["pending"] == 0, "incomplete pulse workload")
    return ids, queues[0]["max_backlog"]


def phases(trace, ids, count):
    """Read kernel process boundaries. Markers only locate the two request endpoints."""
    text = subprocess.check_output([CLI, "inspect", trace, "--limit", str(count)],
                                   text=True, timeout=30)
    starts, exits, markers, replies = {}, {}, [], []
    times = []
    for match in EVENT.finditer(text):
        value, cls, event, w0, w1 = match.groups()
        ns = int(value.replace(".", ""))
        times.append(ns)
        parent, pid = int(w0), int(w1)
        if cls == "PR_TH" and event in ("PROCCREATE", "PROCDESTROY") and pid in ids:
            target = starts if event == "PROCCREATE" else exits
            require(pid not in target and (pid == ids[0] or parent == ids[0]),
                    f"unexpected {event} for {pid}")
            target[pid] = ns
        elif cls == "USER" and event == "USER_MARKER" and parent == 2:
            markers.append((pid, ns))
        elif cls == "COMM" and event == "REPLY_MESSAGE" and pid == ids[0]:
            replies.append(ns)
    require(set(starts) == set(exits) == set(ids), "missing process boundary")
    require([i for i, _ in markers] == list(range(24)), "expected 24 request markers")
    first, last = markers[0][1], markers[-1][1]
    require(any(t > last for t in replies), "missing final reply")
    final = min(t for t in replies if t > last)
    start, end = starts[ids[0]], exits[ids[0]]
    require(min(times) < start == min(starts.values()) and max(starts.values()) < first
            and first < last < final < min(exits.values()) and max(exits.values()) == end < max(times),
            "capture does not enclose all four processes")
    return {"startup_ns": first - start, "shutdown_ns": end - final, "lifetime_ns": end - start}

def replay(trace, layout, tmp):
    row = {"name": trace.stem, "sha256": digest(trace)}
    for raw in (False, True):
        output = Path(tmp) / ("raw.json" if raw else "normal.json")
        command = [CLI, "check-sla", trace, "--policy", POLICY, "--focus", "qtg", "--json", output]
        if raw:
            command.append("--no-markers")
        run = subprocess.run(command, stdout=subprocess.DEVNULL, timeout=30)
        require(run.returncode in (0, 2), f"unexpected exit {run.returncode} for {trace}")
        report = json.loads(output.read_text(encoding="utf-8"))
        ids, backlog = check_work(report, layout, raw)
        require(report["sla"]["passed"] is (run.returncode == 0), "unexpected SLA result")
        result = {key: report["summary"][key] for key in KEYS}
        result.update(exit=run.returncode, violations=report["sla"]["violations"], backlog=backlog)
        if raw:
            require(all(row[k] == v for k, v in result.items()), "marker-dependent result")
        else:
            row.update(result)
            row.update(phases(trace, ids, report["summary"]["total_events"]))
    return row


PROFILES = ("active", "default", "prealloc", "tcg")


def main():
    manifest = json.loads((BASE / "measurements.json").read_text(encoding="utf-8"))
    require(digest(POLICY) == manifest["policy_sha256"], "timing policy changed")
    require(set(manifest["runs"]) == set(PROFILES), "expected all four host profiles")
    with tempfile.TemporaryDirectory() as tmp:
        for profile in PROFILES:
            runs = manifest["runs"][profile]
            require(len(runs) == len(ORDER), "expected all six recordings per profile")
            print(f"\n{profile:<14}  startup  shutdown   lifetime     p99     max    IPC max    SLA")
            print("                     ms        ms         ms      us      us         us")
            for i, layout in enumerate(ORDER):
                trace = BASE / profile / f"{i + 1:02d}-{layout}.kev"
                row = replay(trace, layout, tmp)
                require(row == runs[i], f"unexpected capture or replay for {trace}")
                if profile == "active":
                    require(row["exit"] == (0 if layout == "lifecycle" else 2),
                            "unexpected controlled-profile verdict")
                ms = [row[k + "_ns"] / 1e6 for k in ("startup", "shutdown", "lifetime")]
                us = [row[k] / 1e3 for k in KEYS[2:]]
                print(f"{trace.stem:<14} {ms[0]:8.3f} {ms[1]:9.3f} {ms[2]:10.3f} "
                      f"{us[0]:7.2f} {us[1]:7.2f} {us[2]:10.2f}    "
                      f"{'PASS' if row['exit'] == 0 else 'FAIL'}")
            old = [r for r, mode in zip(runs, ORDER) if mode == "split"]
            new = [r for r, mode in zip(runs, ORDER) if mode == "lifecycle"]
            for metric in ("startup_ns", "shutdown_ns", "lifetime_ns"):
                require(max(r[metric] for r in new) < min(r[metric] for r in old),
                        f"{profile} showed no clear improvement in {metric}")
    print("\nVerified all 24 complete captures in both SLA modes. FAIL labels refer to recordings.")


if __name__ == "__main__":
    main()
