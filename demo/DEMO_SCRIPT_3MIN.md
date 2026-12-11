# QTraceGuard — 2:24 Live 1080p QNX OS 8.0 Demo Runsheet

- **Published Public YouTube Demo:** https://youtu.be/3rKQGzK3-J0
- **Format:** `1920x1080 @ 30fps`, `2:24` (`144.06s`), H.264 (`yuv420p`) + AAC (`48 kHz`), real live screen-captured terminal & Chrome sessions (zero static slides), synced neural voiceover (`en-US-AndrewNeural`).
- **Target Device Shown Live:** **QNX OS 8.0 (`QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`, `procnto-smp-instr`)** running under QEMU (`x86_64`), plus dual-architecture QNX SDP 8.0 `qcc` cross-compilation (`x86_64` & `aarch64le`).
- **Note on YouTube Channel:** Hosted on solo entrant Mevlana Yalçın's dedicated demo upload channel (`Ela Yalçın`).
- **Note on Video Timing & Offline Slide Script:** The published 2:24 YouTube video is 100% live screen-captured footage recorded on QNX OS 8.0 prior to the final pre-freeze hardening commit (so live terminal frames show the earlier `13/13` suite count; HEAD expands the suite to `55` C11 + `46` E2E + `55` ASan = `156/156` and adds `--no-markers` + native inversion comparison with remaining latency failures). `demo/render_demo_video.py` is a separate optional offline slide-deck utility and was NOT used for the published live screen-capture video.

---

## Scene-by-Scene Live Footage Timeline (`2:24` Total)

1. **[0:00 – 0:26] Live Native QNX SDP 8.0 Dual-Architecture `qcc` Cross-Compilation (26s)**
   - Live terminal execution of `source ~/qnx800/qnxsdp-env.sh`, `make qnx-x86_64 qnx-aarch64` (`-std=c11 -D_QNX_SOURCE -O2 -Wall -Wextra -Werror`, 0 warnings), and `file` verification of both `x86-64` and `ARM aarch64` QNX ELF binaries (`/usr/lib/ldqnx-64.so.2`).

2. **[0:26 – 0:54] Live QNX OS 8.0 Console (`uname -a`, `pidin`, `/tmp/qtg-probe --json`) (28s)**
   - Live interactive QNX OS 8.0 root serial console showing `QNX noname 8.0.0 ... x86pc`, `pidin` running `procnto-smp-instr`, and live `/tmp/qtg-probe --json` confirming `qnx_native: true`, `aps_supported: false`, `aps_errno: 89 (ENOSYS)`, and `sporadic_supported: true`.

3. **[0:54 – 1:26] Live QNX OS 8.0 `tracelogger` Capture & 3-Process Deadlock SLA Gate (32s)**
   - Live execution of `/tmp/tracelogger -w -s 1 -n 48` alongside 3-process `/tmp/qtg_sensor_rm --scenario deadlock`, pulling the live `556 KB` `.kev` capture from `/dev/shmem/`, and running host `./build/qtraceguard check-sla` catching the exact 3-PID `MsgSend` cycle (`exit 2`, SARIF 2.1.0 + JSON output).
   - *(Note: the live demo captures a fresh `556 KB` TCG trace on camera; our bundled 4-vCPU KVM capture `samples/qnx8_live/qnx8_deadlock.kev` is `461 KB` / `471,407` bytes — see `samples/qnx8_live/README.md` for SHA256 hashes of all bundled captures.)*

4. **[1:26 – 1:54] Live Chrome Interactive HTML5/SVG Trace Studio (28s)**
   - Live browser walkthrough of the generated dark-mode Trace Studio (`tools/qtg_report.py`): clicking a crimson process node in the SVG IPC Wait-For Graph to cross-filter tables, toggling per-CPU swimlane lanes, and inspecting the embedded AI Root-Cause & Patch Copilot diff.

5. **[1:54 – 2:24] Compiler-Verified AI Patch Copilot (`qcc -Werror`), `migrate-aps` & Full Test Suite (30s)**
   - Live execution of `python3 tools/qtg_ai_patch.py ... --verify-cc` compiling patches under real QNX SDP 8.0 `qcc -Vgcc_ntox86_64 -Werror`, `qtraceguard migrate-aps` generating QNX 8.0 `SCHED_SPORADIC` + `procmgr_ability()` code, and `make test` passing 100%.
