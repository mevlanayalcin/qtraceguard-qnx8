"""Replay bundled QNX captures, with and without user events. SPDX-License-Identifier: MIT"""
import hashlib
import html
import json
from pathlib import Path
import re
import subprocess
import tempfile

from qtg_report import build_html

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples/qnx8_live"
OUT = ROOT / "out/replay"
CASES = ("healthy", "deadlock", "prio-inversion", "aid-cap", "pulse-storm")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def diagnosis(case, data, raw):
    summary = data["summary"]
    require(summary["ignore_user_markers"] is raw and summary["matched_focus_threads"] > 0
            and not summary["parser_incomplete"] and not summary["analysis_incomplete"]
            and summary["dropped_buffer_events"] == 0, "incomplete or misconfigured replay")
    require(data["sla"]["passed"] is (case == "healthy"), "unexpected SLA verdict")
    expected = {
        "healthy": set(),
        "deadlock": {"IPC DEADLOCK"},
        "pulse-storm": {"PULSE QUEUE SATURATION"},
        "aid-cap": {"QNX 8.0 PROCMGR_AID_PRIORITY CAP"},
        "prio-inversion": {"PRIORITY INVERSION", "OBSERVED NO-INHERITANCE PREEMPTION"
                           if raw else "_NTO_CHF_FIXED_PRIORITY TRAP"},
    }
    violations = data["sla"]["violations"]
    require(bool(violations) == (case != "healthy"), "contradictory verdict")
    require(expected[case] <= {v.partition(":")[0] for v in violations}, "missing fault-specific SLA violation")
    cycles, inv = data["deadlock_cycles"], data["priority_inversions"]
    queues = [p for p in data["pulse_channels"] if p["leak_detected"]]
    require(len(cycles) == int(case == "deadlock") and len(queues) == int(case == "pulse-storm")
            and len(inv) == (12 if case in ("prio-inversion", "aid-cap") else 0),
            "unexpected finding count")
    if cycles:
        ring = [n["pid"] for n in cycles[0]["nodes"]]
        require(ring == [4055062, 4063256, 4059159] and not cycles[0]["truncated"], "wrong cycle")
        at = (cycles[0]["detected_at_ns"] - summary["trace_start_ns"]) / 1e6
        return f"Sensor → planner → actuator → sensor at +{at:.3f} ms"
    if queues:
        q = queues[0]
        require((q["sent"], q["received"], q["pending"]) == (40, 4, 36), "wrong pulse counts")
        return f'{q["pending"]} pulses pending after {q["received"]} receives'
    if inv:
        times = {i["request_since_ns"] for i in inv}
        require(len(times) == 12 and all(isinstance(t, int) and t > 0 for t in times),
                "expected twelve distinct requests")
        cap = case == "aid-cap"
        kind = "PROCMGR_AID_PRIORITY_CAP" if cap else (
            "NO_INHERITANCE_OBSERVED" if raw else "FIXED_PRIORITY_CHANNEL")
        high, server = (120, 63) if cap else (50, 12)
        require(all(i["kind"] == kind and i["high_prio"] == high and i["server_prio_observed"]
                    and i["observed_kernel_prio"] == server for i in inv), "wrong priority evidence")
        return f'{len(inv)} × {kind} · client {high}, server {server}'
    return f'{summary["dispatch_sample_count"]} dispatches · no SLA violations'


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    index = OUT / "index.html"
    index.unlink(missing_ok=True)
    (OUT / "evidence.json").unlink(missing_ok=True)
    for case in CASES:
        for mode in ("kernel", "standard"):
            for suffix in ("json", "html"):
                (OUT / f"{case}-{mode}.{suffix}").unlink(missing_ok=True)
    manifest = re.findall(r"^([a-f0-9]{64})  samples/qnx8_live/(\S+)$",
                          (SAMPLES / "README.md").read_text(encoding="utf-8"), re.M)
    require(len(manifest) == len(CASES), "invalid sample manifest")
    cards, records = [], []
    with tempfile.TemporaryDirectory(dir=OUT) as work:
        for case in CASES:
            path = SAMPLES / f"qnx8_{case}.kev"
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            require((digest, path.name) in manifest, f"hash mismatch for {path.name}")
            links = []
            for raw in (False, True):
                key = case + ("-kernel" if raw else "-standard")
                report = Path(work) / (key + ".json")
                command = ["build/qtraceguard", "check-sla", str(path.relative_to(ROOT)),
                           "--policy", "qemu/sla_policy.json", "--focus", "qtg", "--no-color"]
                if raw:
                    command.append("--no-markers")
                run = subprocess.run(command + ["--json", str(report)], cwd=ROOT,
                                     stdout=subprocess.PIPE, timeout=30)
                require(run.returncode == (0 if case == "healthy" else 2),
                        f"{key} unexpected exit {run.returncode}")
                data = json.loads(report.read_text(encoding="utf-8"))
                result = diagnosis(case, data, raw)
                (Path(work) / (key + ".html")).write_text(build_html(data), encoding="utf-8")
                records.append(dict(source=path.name, sha256=digest, size_bytes=path.stat().st_size,
                                    command=command + ["--json", str(report.relative_to(ROOT))],
                                    published_report=f"out/replay/{key}.json", exit_code=run.returncode, finding=result))
                mode = "Kernel only" if raw else "With markers"
                links.append(f'<div><b>{mode}</b><p>{html.escape(result)}</p>'
                             f'<a href="{key}.html">Trace Studio ↗</a> · <a href="{key}.json">JSON</a></div>')
                print(f"{key:27} exit {run.returncode}  {result}")
            verdict = "PASS" if case == "healthy" else "EXPECTED FAIL"
            cards.append(f'<article><h2>{case} <small>{verdict}</small></h2><section>'
                         + "".join(links) + f'</section><code>{path.name} · SHA-256 {digest}</code></article>')
        (Path(work) / "evidence.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        for item in Path(work).iterdir():
            item.replace(OUT / item.name)
    index.write_text("""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>QTraceGuard | Capture replay</title>
<style>body{background:#0b1624;color:#edf6ff;font:16px/1.5 system-ui;max-width:960px;margin:4% auto;padding:0 4%}
article{background:#122438;border:1px solid #35516b;border-radius:12px;margin:1em 0;padding:1.2em}
h2,p{margin:0 0 .5em}small{float:right;color:#ffd28a;font-size:.65em}article:first-of-type small,a{color:#75f2d3}
section{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,330px),1fr));gap:1em;overflow-wrap:anywhere}
code{display:block;margin-top:1em;color:#b1c5d7;overflow-wrap:anywhere}</style>
<body><b>QTraceGuard / QNX OS 8.0</b><h1>Five captures, ten verified outcomes</h1>
<p>One healthy baseline and four injected faults. Each recording is replayed twice.
Compare the priority inversion with and without user markers. The kernel shows the missing boost.
The channel flag comes from a marker.</p><a href="evidence.json">Commands and capture hashes</a>
""" + "".join(cards) + "</body></html>\n", encoding="utf-8")
    print("Open out/replay/index.html")


if __name__ == "__main__":
    main()
