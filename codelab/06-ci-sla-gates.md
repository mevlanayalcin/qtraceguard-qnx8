# Module 6: Automating Real-Time SLA Gates, AI Patch Copilot, Fuzzing & SARIF in CI

**Estimated Time:** 7 minutes  
**Objective:** Turn kernel trace inspection from a manual post-mortem task into a fail-closed Pull Request gate combining `sla_policy.json`, `qtraceguard check-sla`, `qtraceguard diff`, **Compiler-Verified AI Patch Copilot** (`tools/qtg_ai_patch.py --verify-cc`), **LibFuzzer + ASan/UBSan**, and **GitHub Code Scanning SARIF 2.1.0**.

---

## 6.1 Defining Your Fail-Closed Real-Time SLA Contract

Inspect [qemu/sla_policy.json](../qemu/sla_policy.json):

```json
{
  "max_dispatch_latency_us": 250,
  "max_p99_dispatch_latency_us": 150,
  "max_ipc_rtt_us": 2000,
  "max_prio_inversion_us": 100,
  "max_deadlock_cycles": 0,
  "max_pulse_backlog": 16,
  "forbid_fixed_priority_inversion": true,
  "forbid_aid_priority_cap": true,
  "forbid_aps_bankruptcy": true
}
```

`qtraceguard check-sla` is strictly **fail-closed**:
- Exits **`0`** ONLY when all timing, cycle, inversion, pulse, and migration gates pass AND the trace is complete with observed scheduling/IPC samples.
- Exits **`1`** on malformed/incomplete binary `.kev` files (trailing bytes, orphan/unclosed combines, invalid clock metadata), unknown CLI flags, or schema-invalid JSON policies.
- Exits **`2`** on any real-time SLA violation **OR** on any silent-pass hazard: `0` decoded events (`EMPTY TRACE`), `0` observed scheduling/IPC samples (`INSUFFICIENT OBSERVATION`), a misspelled `--focus` process matching `0` threads (`FOCUS MISMATCH`), dropped `tracelogger` buffers (`DROPPED TRACE BUFFERS`), or ANY analysis capacity overflow!

Verify fail-closed behavior right now:
```bash
(
  set -eu
  make host
  rc=0
  ./build/qtraceguard check-sla samples/qnx8_live/qnx8_healthy.kev \
      --policy qemu/sla_policy.json --focus nonexistent_typo || rc=$?
  if [ "$rc" -ne 2 ]; then echo "Expected SLA exit 2, got $rc" >&2; exit 1; fi
)
```

---

## 6.2 Comparing Baseline vs. Candidate Builds (`qtraceguard diff`)

Catch regressions before merge by diffing a PR's `.kev` trace against `main`'s baseline trace:

```bash
(
  set -eu
  make host
  rc=0
  ./build/qtraceguard diff samples/qnx8_live/qnx8_healthy.kev \
      samples/qnx8_live/qnx8_prio-inversion.kev --focus qtg --max-regression-pct 25 || rc=$?
  if [ "$rc" -ne 2 ]; then echo "Expected SLA exit 2, got $rc" >&2; exit 1; fi
)
```

`qtraceguard diff` prints a side-by-side latency & fault delta table (`Deadlock Cycles`, `Priority Inversions`, `Dispatch p99`, `IPC RTT max`, `SLA Verdict`) and returns exit code `2` on **any** of: candidate absolute SLA failure, new deadlock cycles or priority inversions, OR relative latency regression exceeding `--max-regression-pct` (default `+25%` with a `10 µs` noise floor).

---

## 6.3 Neuro-Symbolic Compiler-Verified AI Patch Copilot (`tools/qtg_ai_patch.py`)

When an SLA gate fails in CI, `tools/qtg_ai_patch.py` consumes the deterministic JSON trace report, produces a trace-grounded QNX OS 8.0 root-cause explanation + unified diff, and **compiles every generated C remediation snippet with `-Wall -Wextra -Werror`**:

```bash
(
  set -eu
  make host
  rm -f out/ci_dl.json out/ci_dl_patch.{md,json}
  rc=0
  ./build/qtraceguard check-sla samples/qnx8_live/qnx8_deadlock.kev --focus qtg --policy qemu/sla_policy.json --no-color --json out/ci_dl.json || rc=$?
  if [ "$rc" -ne 2 ]; then echo "Expected SLA exit 2, got $rc" >&2; exit 1; fi
  test -s out/ci_dl.json
  python3 tools/qtg_ai_patch.py out/ci_dl.json --out-md out/ci_dl_patch.md --out-json out/ci_dl_patch.json --allow-demo-diff --require-source-diff --verify-cc
  cat out/ci_dl_patch.md
)
```

- **Air-Gapped Default (Zero API Keys Required):** Uses deterministic symbolic rules grounded 100% in the binary trace (zero hallucinated PIDs or latencies).
- **Opt-In Compiler-in-the-Loop LLM Mode (`--llm`):** Set `OPENAI_API_KEY` (bound strictly to `https://api.openai.com/v1`) or explicit `QTG_LLM_API_KEY` with an `https://` `QTG_LLM_BASE_URL` and optional `QTG_LLM_MODEL`, and pass `--llm --verify-cc`. QTraceGuard sends an allowlisted compact summary of verified JSON trace facts to the LLM, compiles its synthesized QNX 8.0 C patch via `qcc`/`gcc -Werror`, and automatically feeds compiler errors back for a self-repair pass — failing closed (`exit 1`) under `--verify-cc` if `--llm` was requested without valid credentials/endpoint or if the LLM patch fails verification; without `--llm`, offline runs stay 100% air-gapped deterministic.

---

## 6.4 Full GitHub Actions Pipeline, LibFuzzer & Code Scanning (SARIF 2.1.0)

Look at [.github/workflows/qnx-ci.yml](../.github/workflows/qnx-ci.yml):
1. Verifies the **fresh-clone README Quick Start** (no pre-existing `out/`), compiles host binaries (`make host`), verifies `#ifdef __QNX__` target branches (`make qnx-compile-check`), and builds + tests with `CMake`/`ctest`.
2. Runs `make replay` to verify ten diagnoses and publish the offline index in the CI artifact. Runs **55 C11 unit tests + 46 Python E2E tests** (including all 5 bundled live multi-process QNX OS 8.0 `.kev` captures in normal and `--no-markers` modes, mocked LLM origin/credential binding & fail-closed checks, wall-clock compiler timeout & orphaned/noisy-grandchild process-group cleanup, strict shared report schema validation & list bounds, SHA-256 manifest verification, and strict negative/fail-closed checks) via `make test`.
3. Runs **`make verify-repair-loop`** — proving POSIX-simulation closed-loop `FAIL (exit 2) -> git apply emitted demo diff -> rebuild -> rerun -> PASS (exit 0)`.
4. Runs AddressSanitizer + UndefinedBehaviorSanitizer (`make asan`) and **Clang LibFuzzer + ASan + UBSan** (`make fuzz FUZZ_TIME=10 FUZZ_MAX_LEN=1048576`, clean 6-seed binary + `traceprinter` text corpus, `1 MiB` max length covering the five bundled QNX 8.0 captures).
5. Runs `./qemu/qnx800_harness.sh --sim-ci`, generates interactive HTML5/SVG Trace Studios + verified AI patches (`--allow-demo-diff --require-source-diff --verify-cc`) for every live QNX 8.0 fault trace, uploads **SARIF 2.1.0 (`QTG001..QTG004`)** directly to **GitHub Code Scanning** via `github/codeql-action/upload-sarif@v4`, and publishes HTML dashboards as workflow artifacts.

Run the full local CI verification suite right now:
```bash
make test && make asan && ./qemu/qnx800_harness.sh --sim-ci
```

---

**Next:** [Module 7: QNX OS 8.0 Real-Time Cheatsheet & Self-Check Quiz →](07-cheatsheet-and-quiz.md)
