# Moving telemetry to CPU 1 brings all four workers within the burst limits

The actuator handled its requests after we restored priority inheritance. A lower-priority telemetry worker could still spend milliseconds ready to run on the same CPU. We kept the worker and its 420 µs of work per pulse. We changed where it runs.

**Three of three split-layout bursts met the timing policy. Both recordings that included startup and shutdown exceeded it.** These are QNX OS 8.0 measurements on a two-vCPU x86_64 QEMU TCG guest with 1 GiB of memory. They do not establish a hardware bound.

The [follow-up lifecycle experiment](LIFECYCLE.md) replaces the recorder waits with telemetry acknowledgments and measures all four processes from launch through exit.

## Replay all six bursts

From the repository root on Linux, run `make verify-latency`. You need Make, a C11 compiler and Python 3.10+. The [six native recordings and measurements](../samples/resident/) work offline. The [replay script](../tools/qtg_latency.py) verifies the policy and recording hashes, then checks each binary twice, with and without application markers. The command succeeds when every recorded outcome matches, including the three expected failures.

Each one-second recording covers a complete **second burst** of 12 sensor requests. Each request makes two synchronous calls. Replay checks 24 IPC samples, 12 calls on each forward edge, 12 telemetry pulses sent and received, no pending telemetry pulses and all four workers. Each process run completed both bursts, 24 requests in total.

| Recording order | Layout | Dispatch samples | Dispatch p99 / max (µs) | IPC max (µs) | Policy |
| --- | --- | ---: | ---: | ---: | --- |
| 1 | Shared | 32 | 6947.89 | 1425.68 | Fail |
| 2 | Split | 26 | 120.03 | 581.06 | Pass |
| 3 | Split | 26 | 86.00 | 460.55 | Pass |
| 4 | Shared | 34 | 1900.04 | 679.63 | Fail |
| 5 | Shared | 41 | 1551.87 | 793.23 | Fail |
| 6 | Split | 26 | 134.16 | 484.93 | Pass |

**Which worker missed the limit?** In all three shared bursts, only telemetry exceeded the dispatch limits. The largest dispatch delay across the sensor, planner and actuator was 122.72 µs in the shared recordings and 134.16 µs in the split recordings. Their IPC round trips met the 2000 µs limit in both layouts. Moving telemetry reduced its worst recorded dispatch wait from 6947.89 µs to 120.03 µs. That brought all four workers within policy in the split bursts. The measurements give no basis for claiming a uniform speedup for control workers.

The [original policy](../qemu/sla_policy.json) limits dispatch p99 to 150 µs, maximum dispatch to 250 µs and maximum IPC round trip to 2000 µs. With these small sample counts, p99 equals the maximum. Dispatch samples count READY to RUNNING transitions. A direct handoff may run a server without a separate READY event.

## What changed

The default `prio-inversion` scenario still injects the fault. On native QNX, `--resident shared` and `--resident split` both enable priority inheritance on the actuator channel and keep the workers alive for two bursts. The planner and actuator return to receive after every reply. The sensor sends explicit stop messages after the recording interval. Workers accept stops from the sensor only, after processing their full request count.

- **Shared** requests CPU 0 for the actuator and telemetry and leaves the sensor and planner to the scheduler. In recording 1 the trace shows the actuator running on both CPUs. Telemetry ran on CPU 0 and had the longest dispatch delay in all three shared recordings.
- **Split** pins the sensor, planner and actuator to CPU 0 and telemetry to CPU 1. The 18 µs planning step, 80 µs actuator work and 420 µs telemetry workload are the same in both layouts. The comparison tests the combined placement change. QNX `traceprinter -n` showed all three control processes running on CPU 0 and telemetry on CPU 1 in each split burst.

The resident servers wait up to 1800 ms for incoming work, allowing the recorder to finish before shutdown. The ordinary scenario uses 400 ms. The 250 ms client call timeout and the much tighter trace policy are unchanged. No samples were removed from a recording.

## What happens at startup?

We also started a two-second recording before each launch in a separate boot. These runs include process creation, registration, both bursts and teardown. The worst split-layout IPC delay was the actuator registering with the sensor. The previous [single-burst experiment](QNX8_KVM_BENCHMARK.md) used a different lifecycle, so we compare the two new layouts with each other.

| Layout | Dispatch p99 (µs) | Dispatch max (µs) | IPC max (µs) | Policy |
| --- | ---: | ---: | ---: | --- |
| Shared | 2685.32 | 8494.50 | 19376.68 | Fail |
| Split | 1354.78 | 2800.68 | 8619.15 | Fail |

The [measurement file](../samples/resident/measurements.json) includes both lifecycle summaries and their checksums. Only the six burst recordings ship in this directory. For all eight recordings we checked the guest and host checksums and compared binary verdicts, sample counts, dispatch p99, maximum dispatch and maximum IPC time against QNX `traceprinter -n` input in both marker modes.

## Record another pair

1. Follow the [setup lab](../codelab/01-qnx8-setup-qemu.md) and build with QNX SDP 8.0 using `make qnx-x86_64`. Use an instrumented QNX OS 8.0 x86_64 guest with two online CPUs. Copy the target to a private guest directory as `qtg_sensor_rm`. Make sure `tracelogger` is available.
2. In the guest, run `./qtg_sensor_rm --scenario prio-inversion --iters 12 --resident shared`. Repeat with `--resident split`. Launch each case separately. Use an automated serial console or shell reader that starts `tracelogger -w -s 1 -n 96 -f /dev/shmem/burst.kev` as soon as it sees `QTG_WARMED 12`. The gap is 240 ms. The sensor waits 1200 ms after the second burst before stopping the workers.
3. Require a zero workload exit and `Completed 24/24`. Copy each file off the guest before reusing its name. On the host run `make host` followed by `./build/qtraceguard check-sla burst.kev --policy qemu/sla_policy.json --focus qtg --json out/burst.json`. Repeat with `--no-markers`. Inspect all four workers, both 12-message edges and the complete pulse counts. Discard an incomplete capture as an invalid experiment. Keep every complete result, including failures.
4. For the separate lifecycle control, run `tracelogger -w -s 2 -n 96 -f /dev/shmem/full.kev` in the background 80 ms before launching the workload. Wait for both processes. Check the full file with the same policy and focus.

Scheduling depends on host load and virtualization. Repeat on the target hardware before relying on a deadline.
