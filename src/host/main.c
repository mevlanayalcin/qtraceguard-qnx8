/*
 * QTraceGuard - Host CLI (`qtraceguard`)
 * SPDX-License-Identifier: MIT
 *
 * Subcommands:
 *   analyze <trace.kev|trace.txt> [--policy sla.json] [--focus proc] [--no-markers] [--json out.json] [--sarif out.sarif] [--no-color]
 *   check-sla <trace.kev|trace.txt> [--policy sla.json] [--focus proc] [--no-markers] [--json out.json] [--sarif out.sarif] [--no-color]
 *   inspect <trace.kev|trace.txt> [--limit N]
 *   generate-demo <scenario> <out.kev> [--iters N]
 *   migrate-aps <legacy_71.kev> [--json out.json]
 *   diff <baseline.kev> <candidate.kev> [--policy sla.json] [--focus proc] [--no-markers] [--max-regression-pct P]
 */

#include "qtg_analyzer.h"
#include "qtg_kev.h"
#include "qtg_resmgr_demo.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool parse_u64_strict(const char *s, uint64_t min_v, uint64_t max_v, uint64_t *out) {
    if (!s || s[0] < '0' || s[0] > '9') return false;
    errno = 0;
    char *endp = NULL;
    unsigned long long v = strtoull(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0') return false;
    if ((uint64_t)v < min_v || (uint64_t)v > max_v) return false;
    *out = (uint64_t)v;
    return true;
}

static bool parse_double_strict(const char *s, double min_v, double max_v, double *out) {
    if (!s || s[0] < '0' || s[0] > '9') return false;
    bool seen_dot = false;
    for (const char *p = s; *p; p++) {
        if (*p >= '0' && *p <= '9') continue;
        if (*p == '.' && !seen_dot) { seen_dot = true; continue; }
        return false; /* Reject whitespace, hex (0x), exponents, or trailing junk */
    }
    errno = 0;
    char *endp = NULL;
    double v = strtod(s, &endp);
    if (errno != 0 || endp == s || *endp != '\0' || isnan(v) || isinf(v)) return false;
    if (v < min_v || v > max_v) return false;
    *out = v;
    return true;
}

static bool is_missing_opt_val(const char *val, bool allow_dash_stdout) {
    if (!val || val[0] == '\0') return true;
    if (val[0] == '-') return !(allow_dash_stdout && val[1] == '\0');
    return false;
}

/* Load a trace by CONTENT, never by filename extension: the codec reads the file once into one
 * bounded buffer (64 MiB cap) and picks the binary .kev or traceprinter-text reader from the bytes
 * themselves. A valid `traceprinter -n` text dump parses identically whether it is named .kev, .txt,
 * .log or has no suffix, while damaged/truncated binary framing fails closed under every suffix. */
static int load_trace_auto(const char *path, qtg_trace_t *tr, char *err, size_t errlen) {
    return qtg_trace_read_auto_file(path, tr, err, errlen);
}

static void print_usage(const char *argv0) {
    fprintf(stderr,
        "QTraceGuard v1.1.0 - QNX OS 8.0 Deterministic IPC Deadlock, Priority-Inversion & SLA Verifier\n\n"
        "Usage:\n"
        "  %s analyze <trace.kev|trace.txt> [--policy sla.json] [--focus proc] [--no-markers] [--json out.json] [--sarif out.sarif] [--no-color]\n"
        "  %s check-sla <trace.kev|trace.txt> [--policy sla.json] [--focus proc] [--no-markers] [--json out.json] [--sarif out.sarif] [--no-color]\n"
        "  %s inspect <trace.kev|trace.txt> [--limit N]\n"
        "  %s generate-demo <healthy|deadlock|prio-inversion|aid-cap|pulse-storm|aps-legacy> <out.kev> [--iters N]\n"
        "  %s migrate-aps <legacy_71.kev> [--json out.json]\n"
        "  %s diff <baseline.kev> <candidate.kev> [--policy sla.json] [--focus proc] [--no-markers] [--max-regression-pct P]\n",
        argv0, argv0, argv0, argv0, argv0, argv0);
}

static int cmd_analyze_or_check(int argc, char **argv, bool enforce_sla) {
    if (argc < 3 || argv[2][0] == '-') {
        print_usage(argv[0]);
        return 1;
    }
    const char *trace_path  = argv[2];
    const char *policy_path = NULL;
    const char *focus_proc  = NULL;
    const char *json_path   = NULL;
    const char *sarif_path  = NULL;
    bool use_color = isatty(STDOUT_FILENO) != 0;
    bool no_markers = false;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--policy") == 0) {
            if (i + 1 >= argc || is_missing_opt_val(argv[i + 1], false)) {
                fprintf(stderr, "Error: --policy requires a path argument\n");
                return 1;
            }
            policy_path = argv[++i];
        } else if (strcmp(argv[i], "--focus") == 0) {
            if (i + 1 >= argc || is_missing_opt_val(argv[i + 1], false)) {
                fprintf(stderr, "Error: --focus requires a process substring argument\n");
                return 1;
            }
            focus_proc = argv[++i];
            if (strlen(focus_proc) >= sizeof(((qtg_sla_policy_t *)0)->focus_proc)) {
                fprintf(stderr, "Error: --focus selector exceeds max length (%zu bytes)\n",
                        sizeof(((qtg_sla_policy_t *)0)->focus_proc) - 1U);
                return 1;
            }
        } else if (strcmp(argv[i], "--json") == 0) {
            if (i + 1 >= argc || is_missing_opt_val(argv[i + 1], true)) {
                fprintf(stderr, "Error: --json requires an output path argument (or '-' for stdout)\n");
                return 1;
            }
            json_path = argv[++i];
        } else if (strcmp(argv[i], "--sarif") == 0) {
            if (i + 1 >= argc || is_missing_opt_val(argv[i + 1], false)) {
                fprintf(stderr, "Error: --sarif requires an output path argument\n");
                return 1;
            }
            sarif_path = argv[++i];
        } else if (strcmp(argv[i], "--no-color") == 0) {
            use_color = false;
        } else if (strcmp(argv[i], "--no-markers") == 0) {
            no_markers = true;
        } else {
            fprintf(stderr, "Error: unknown option '%s'\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[256] = {0};
    if (load_trace_auto(trace_path, &tr, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error reading trace '%s': %s\n", trace_path, err);
        qtg_trace_free(&tr);
        return 1;
    }

    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    if (policy_path && qtg_sla_policy_load_json(policy_path, &pol, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error reading policy '%s': %s\n", policy_path, err);
        qtg_trace_free(&tr);
        return 1;
    }
    if (focus_proc) {
        snprintf(pol.focus_proc, sizeof(pol.focus_proc), "%s", focus_proc);
    }
    if (no_markers) {
        pol.ignore_user_markers = true;
    }

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    if (!rep) { qtg_trace_free(&tr); return 1; }
    qtg_analyze_trace(&tr, &pol, rep);

    if (!json_path || strcmp(json_path, "-") != 0) {
        qtg_report_print_text(rep, stdout, use_color);
    }
    if (json_path && qtg_report_write_json(rep, json_path) != 0) {
        fprintf(stderr, "Error writing JSON report to '%s'\n", json_path);
        free(rep);
        qtg_trace_free(&tr);
        return 1;
    }
    if (sarif_path && qtg_report_write_sarif(rep, trace_path, sarif_path) != 0) {
        fprintf(stderr, "Error writing SARIF report to '%s'\n", sarif_path);
        free(rep);
        qtg_trace_free(&tr);
        return 1;
    }

    int rc = (enforce_sla && !rep->sla.passed) ? 2 : 0;
    free(rep);
    qtg_trace_free(&tr);
    return rc;
}

static int cmd_inspect(int argc, char **argv) {
    if (argc < 3 || argv[2][0] == '-') { print_usage(argv[0]); return 1; }
    const char *path = argv[2];
    size_t limit = 40U;
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--limit") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "Error: --limit requires an integer argument\n"); return 1; }
            uint64_t lim = 0;
            if (!parse_u64_strict(argv[++i], 1ULL, 1000000ULL, &lim)) {
                fprintf(stderr, "Error: invalid --limit value '%s'\n", argv[i]);
                return 1;
            }
            limit = (size_t)lim;
        } else {
            fprintf(stderr, "Error: unknown option '%s'\n", argv[i]);
            return 1;
        }
    }
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[256] = {0};
    if (load_trace_auto(path, &tr, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error: %s\n", err);
        qtg_trace_free(&tr);
        return 1;
    }
    printf("-- QTraceGuard KEV Header --\n");
    printf("TRACE_SYSNAME        :: %s %s (%s)\n", tr.header.sysname, tr.header.sys_release, tr.header.machine);
    printf("TRACE_CPU_NUM        :: %u\n", tr.header.cpu_num);
    printf("TRACE_CYCLES_PER_SEC :: %llu\n", (unsigned long long)tr.header.cycles_per_sec);
    printf("TRACE_LITTLE_ENDIAN  :: %s\n", tr.header.little_endian ? "TRUE" : "FALSE");
    printf("RAW_SLOTS / EVENTS   :: %llu slots -> %zu decoded (%llu combine)\n\n",
           (unsigned long long)tr.raw_slots_read, tr.count,
           (unsigned long long)tr.combine_events_reassembled);

    size_t n = (tr.count < limit) ? tr.count : limit;
    for (size_t i = 0; i < n; i++) {
        const qtg_event_t *ev = &tr.events[i];
        printf("[%4zu] t=%9.3f us CPU:%02u %-7s : %-20s (%s, %u words) w0=%u w1=%u",
               i, (double)ev->timestamp_ns / 1000.0, ev->cpu,
               qtg_class_name(ev->event_class), qtg_event_name(ev->event_class, ev->event_id),
               ev->is_combine ? "COMB" : "SIMP", ev->word_count,
               ev->word_count > 0 ? ev->words[0] : 0U,
               ev->word_count > 1 ? ev->words[1] : 0U);
        if (ev->word_count > 2U) printf(" w2=%u", ev->words[2]);
        printf("\n");
    }
    if (tr.count > n) printf("... (%zu more events omitted; use --limit N)\n", tr.count - n);
    qtg_trace_free(&tr);
    return 0;
}

static int cmd_generate_demo(int argc, char **argv) {
    if (argc < 4) { print_usage(argv[0]); return 1; }
    qtg_scenario_t scen;
    if (qtg_parse_scenario_name(argv[2], &scen) != 0) {
        fprintf(stderr, "Unknown scenario '%s'\n", argv[2]);
        return 1;
    }
    const char *out_kev = argv[3];
    uint32_t iters = 12U;
    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--iters") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "Error: --iters requires an integer argument\n"); return 1; }
            uint64_t val = 0;
            if (!parse_u64_strict(argv[++i], 1ULL, 10000ULL, &val)) {
                fprintf(stderr, "Error: --iters must be between 1 and 10000 (got '%s')\n", argv[i]);
                return 1;
            }
            iters = (uint32_t)val;
        } else {
            fprintf(stderr, "Error: unknown option '%s'\n", argv[i]);
            return 1;
        }
    }
    if (qtg_run_demo_scenario(scen, out_kev, iters) != 0) {
        fprintf(stderr, "Failed generating demo scenario '%s'\n", argv[2]);
        return 1;
    }
    printf("Generated QNX-compatible binary trace '%s' (scenario=%s, iters=%u)\n",
           out_kev, argv[2], iters);
    return 0;
}

static int cmd_migrate_aps(int argc, char **argv) {
    if (argc < 3 || argv[2][0] == '-') { print_usage(argv[0]); return 1; }
    const char *trace_path = argv[2];
    const char *json_path  = NULL;
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            if (i + 1 >= argc || is_missing_opt_val(argv[i + 1], true)) {
                fprintf(stderr, "Error: --json requires an output path argument (or '-' for stdout)\n");
                return 1;
            }
            json_path = argv[++i];
        } else {
            fprintf(stderr, "Error: unknown option '%s'\n", argv[i]);
            return 1;
        }
    }
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[256] = {0};
    if (load_trace_auto(trace_path, &tr, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error: %s\n", err);
        qtg_trace_free(&tr);
        return 1;
    }
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    if (!rep) { qtg_trace_free(&tr); return 1; }
    qtg_analyze_trace(&tr, NULL, rep);

    printf("=== QNX 7.1 APS -> QNX OS 8.0 SCHED_SPORADIC Migration Code Generator ===\n");
    if (rep->aps_count == 0U) {
        printf("No legacy APS partition events found in '%s'.\n", trace_path);
    } else {
        for (size_t i = 0; i < rep->aps_count; i++) {
            const qtg_aps_migration_t *a = &rep->aps_migrations[i];
            printf("\n/* Partition #%u: '%s' (legacy APS budget=%u%%, crit=%ums, win=%ums, bankruptcies=%u) */\n",
                   a->aps_id, a->name, a->budget_percent, a->critical_budget_ms,
                   a->window_ms, a->bankruptcy_events);
            if (a->requires_aid_priority) {
                printf("/* Grant PROCMGR_AID_PRIORITY BEFORE calling pthread_setschedparam for prio %u > 63: */\n",
                       a->rec_normal_priority);
                printf("procmgr_ability(0, PROCMGR_ADN_NONROOT|PROCMGR_AOP_ALLOW|PROCMGR_AID_PRIORITY, PROCMGR_AID_EOL);\n");
            }
            printf("struct sched_param sp_%u = {0};\n", a->aps_id);
            printf("sp_%u.sched_priority              = %u;\n", a->aps_id, a->rec_normal_priority);
            printf("sp_%u.sched_ss_low_priority       = %u;\n", a->aps_id, a->rec_low_priority);
            printf("sp_%u.sched_ss_repl_period.tv_sec  = %u;\n", a->aps_id, a->rec_repl_period_ms / 1000U);
            printf("sp_%u.sched_ss_repl_period.tv_nsec = %uL * 1000000L;\n", a->aps_id, a->rec_repl_period_ms % 1000U);
            printf("sp_%u.sched_ss_init_budget.tv_sec  = %u;\n", a->aps_id, a->rec_init_budget_ms / 1000U);
            printf("sp_%u.sched_ss_init_budget.tv_nsec = %uL * 1000000L;\n", a->aps_id, a->rec_init_budget_ms % 1000U);
            printf("sp_%u.sched_ss_max_repl           = %u;\n", a->aps_id, a->rec_max_repl);
            printf("pthread_setschedparam(tid_%u, SCHED_SPORADIC, &sp_%u);\n", a->aps_id, a->aps_id);
        }
    }
    int rc = 0;
    if (json_path && qtg_report_write_json(rep, json_path) != 0) {
        fprintf(stderr, "Error writing JSON report to '%s'\n", json_path);
        rc = 1;
    }
    free(rep);
    qtg_trace_free(&tr);
    return rc;
}

/* Honest latency diff row. An unobserved operand (0 samples) makes both the absolute delta and the
 * relative percentage N/A instead of subtracting a zero placeholder from a real sample, and a zero
 * baseline value makes the percentage N/A so no artificial +0.0%, +100.0%, inf or nan is reported. */
static void print_latency_diff_row(const char *label, uint64_t base_ns, uint64_t base_samples,
                                   uint64_t cand_ns, uint64_t cand_samples) {
    char base_txt[32];
    char cand_txt[32];
    char delta_txt[80];
    if (base_samples > 0ULL) {
        snprintf(base_txt, sizeof(base_txt), "%.2f us", (double)base_ns / 1000.0);
    } else {
        snprintf(base_txt, sizeof(base_txt), "N/A");
    }
    if (cand_samples > 0ULL) {
        snprintf(cand_txt, sizeof(cand_txt), "%.2f us", (double)cand_ns / 1000.0);
    } else {
        snprintf(cand_txt, sizeof(cand_txt), "N/A");
    }
    if (base_samples == 0ULL || cand_samples == 0ULL) {
        snprintf(delta_txt, sizeof(delta_txt), "N/A (metric unobserved)");
    } else {
        double delta_us = ((double)cand_ns - (double)base_ns) / 1000.0;
        if (base_ns == 0ULL) {
            snprintf(delta_txt, sizeof(delta_txt), "%+.2f us (N/A)", delta_us);
        } else {
            double pct = ((double)cand_ns - (double)base_ns) * 100.0 / (double)base_ns;
            snprintf(delta_txt, sizeof(delta_txt), "%+.2f us (%+.1f%%)", delta_us, pct);
        }
    }
    printf("%-23s | %14s | %14s | %s\n", label, base_txt, cand_txt, delta_txt);
}

static int cmd_diff(int argc, char **argv) {
    if (argc < 4 || argv[2][0] == '-' || argv[3][0] == '-') { print_usage(argv[0]); return 1; }
    const char *policy_path = NULL;
    const char *focus_proc  = NULL;
    bool no_markers = false;
    double max_reg_pct = 25.0;

    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--focus") == 0) {
            if (i + 1 >= argc || is_missing_opt_val(argv[i + 1], false)) {
                fprintf(stderr, "Error: --focus requires a process substring argument\n");
                return 1;
            }
            focus_proc = argv[++i];
            if (strlen(focus_proc) >= sizeof(((qtg_sla_policy_t *)0)->focus_proc)) {
                fprintf(stderr, "Error: --focus selector exceeds max length (%zu bytes)\n",
                        sizeof(((qtg_sla_policy_t *)0)->focus_proc) - 1U);
                return 1;
            }
        } else if (strcmp(argv[i], "--policy") == 0) {
            if (i + 1 >= argc || is_missing_opt_val(argv[i + 1], false)) {
                fprintf(stderr, "Error: --policy requires a path argument\n");
                return 1;
            }
            policy_path = argv[++i];
        } else if (strcmp(argv[i], "--no-markers") == 0) {
            no_markers = true;
        } else if (strcmp(argv[i], "--max-regression-pct") == 0) {
            if (i + 1 >= argc || is_missing_opt_val(argv[i + 1], false)) {
                fprintf(stderr, "Error: --max-regression-pct requires a number\n");
                return 1;
            }
            if (!parse_double_strict(argv[++i], 0.0, 10000.0, &max_reg_pct)) {
                fprintf(stderr, "Error: invalid --max-regression-pct '%s'\n", argv[i]);
                return 1;
            }
        } else {
            fprintf(stderr, "Error: unknown option '%s'\n", argv[i]);
            return 1;
        }
    }

    qtg_trace_t t1, t2;
    qtg_trace_init(&t1);
    qtg_trace_init(&t2);
    char err[256] = {0};
    if (load_trace_auto(argv[2], &t1, err, sizeof(err)) != 0) {
        fprintf(stderr, "Baseline error: %s\n", err);
        qtg_trace_free(&t1);
        return 1;
    }
    if (load_trace_auto(argv[3], &t2, err, sizeof(err)) != 0) {
        fprintf(stderr, "Candidate error: %s\n", err);
        qtg_trace_free(&t1);
        qtg_trace_free(&t2);
        return 1;
    }

    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    if (policy_path && qtg_sla_policy_load_json(policy_path, &pol, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error reading policy '%s': %s\n", policy_path, err);
        qtg_trace_free(&t1);
        qtg_trace_free(&t2);
        return 1;
    }
    if (focus_proc) {
        snprintf(pol.focus_proc, sizeof(pol.focus_proc), "%s", focus_proc);
    }
    if (no_markers) {
        pol.ignore_user_markers = true;
    }

    qtg_report_t *r1 = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    qtg_report_t *r2 = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    if (!r1 || !r2) {
        free(r1); free(r2);
        qtg_trace_free(&t1); qtg_trace_free(&t2);
        fprintf(stderr, "Out of memory allocating reports\n");
        return 1;
    }
    qtg_analyze_trace(&t1, &pol, r1);
    qtg_analyze_trace(&t2, &pol, r2);

    if (r1->analysis_incomplete || r1->total_events == 0ULL ||
        (r1->dispatch_sample_count == 0ULL && r1->ipc_sample_count == 0ULL)) {
        fprintf(stderr, "Baseline error: baseline trace '%s' is incomplete or has 0 dispatch/IPC latency samples for regression diff\n",
                argv[2]);
        free(r1); free(r2);
        qtg_trace_free(&t1); qtg_trace_free(&t2);
        return 1;
    }

    /* Per-metric sample loss check + inclusive subtraction-based >= 10 us noise floor.
     * Compare latency regression ONLY when BOTH traces measured that metric (never confuse
     * an unobserved 0-sample baseline metric with a measured 0 us latency!). */
    bool disp_lost = (r1->dispatch_sample_count > 0ULL && r2->dispatch_sample_count == 0ULL);
    bool ipc_lost  = (r1->ipc_sample_count > 0ULL && r2->ipc_sample_count == 0ULL);
    bool disp_both = (r1->dispatch_sample_count > 0ULL && r2->dispatch_sample_count > 0ULL);
    bool ipc_both  = (r1->ipc_sample_count > 0ULL && r2->ipc_sample_count > 0ULL);
    bool disp_floor = disp_both && (r2->dispatch_p99_ns >= r1->dispatch_p99_ns) &&
                      ((r2->dispatch_p99_ns - r1->dispatch_p99_ns) >= 10000ULL);
    bool ipc_floor  = ipc_both && (r2->ipc_rtt_max_ns >= r1->ipc_rtt_max_ns) &&
                      ((r2->ipc_rtt_max_ns - r1->ipc_rtt_max_ns) >= 10000ULL);
    double disp_pct = (disp_both && r1->dispatch_p99_ns > 0ULL)
        ? (((double)r2->dispatch_p99_ns - (double)r1->dispatch_p99_ns) * 100.0 / (double)r1->dispatch_p99_ns)
        : 0.0;
    double ipc_pct = (ipc_both && r1->ipc_rtt_max_ns > 0ULL)
        ? (((double)r2->ipc_rtt_max_ns - (double)r1->ipc_rtt_max_ns) * 100.0 / (double)r1->ipc_rtt_max_ns)
        : 0.0;
    bool disp_reg = disp_floor && ((r1->dispatch_p99_ns == 0ULL) || (disp_pct > max_reg_pct));
    bool ipc_reg  = ipc_floor  && ((r1->ipc_rtt_max_ns == 0ULL) || (ipc_pct > max_reg_pct));
    bool fault_reg = (r2->cycle_count > r1->cycle_count) || (r2->inversion_count > r1->inversion_count);
    bool sla_fail = !r2->sla.passed || r2->analysis_incomplete;
    bool regressed = sla_fail || fault_reg || disp_reg || ipc_reg || disp_lost || ipc_lost;

    printf("=== QTraceGuard CI Trace Regression Diff ===\n");
    printf("Baseline  : %s\nCandidate : %s\nThreshold : +%.1f%% relative latency regression (>= 10 us floor) or SLA failure\n\n",
           argv[2], argv[3], max_reg_pct);
    printf("Metric                  | Baseline       | Candidate      | Delta\n");
    printf("------------------------+----------------+----------------+----------------\n");
    printf("Deadlock Cycles         | %14zu | %14zu | %+ld\n",
           r1->cycle_count, r2->cycle_count, (long)r2->cycle_count - (long)r1->cycle_count);
    printf("Priority Inversions     | %14zu | %14zu | %+ld\n",
           r1->inversion_count, r2->inversion_count, (long)r2->inversion_count - (long)r1->inversion_count);
    print_latency_diff_row("Dispatch p99 (us)", r1->dispatch_p99_ns, r1->dispatch_sample_count,
                           r2->dispatch_p99_ns, r2->dispatch_sample_count);
    print_latency_diff_row("IPC RTT max (us)", r1->ipc_rtt_max_ns, r1->ipc_sample_count,
                           r2->ipc_rtt_max_ns, r2->ipc_sample_count);
    printf("SLA Verdict             | %14s | %14s | %s\n",
           r1->sla.passed ? "PASS" : "FAIL", r2->sla.passed ? "PASS" : "FAIL",
           regressed ? "REGRESSION!" : "OK");
    if (disp_lost) {
        printf("  [REGRESSION] Candidate lost all dispatch latency samples (baseline had %llu)\n",
               (unsigned long long)r1->dispatch_sample_count);
    }
    if (ipc_lost) {
        printf("  [REGRESSION] Candidate lost all IPC RTT samples (baseline had %llu)\n",
               (unsigned long long)r1->ipc_sample_count);
    }
    if (disp_reg) {
        if (r1->dispatch_p99_ns > 0ULL) {
            printf("  [REGRESSION] Dispatch p99 increased by +%.1f%% (limit: +%.1f%%)\n", disp_pct, max_reg_pct);
        } else {
            printf("  [REGRESSION] Dispatch p99 rose above an unmeasurable 0 us baseline (percentage N/A, limit: +%.1f%%)\n",
                   max_reg_pct);
        }
    }
    if (ipc_reg) {
        if (r1->ipc_rtt_max_ns > 0ULL) {
            printf("  [REGRESSION] IPC RTT max increased by +%.1f%% (limit: +%.1f%%)\n", ipc_pct, max_reg_pct);
        } else {
            printf("  [REGRESSION] IPC RTT max rose above an unmeasurable 0 us baseline (percentage N/A, limit: +%.1f%%)\n",
                   max_reg_pct);
        }
    }
    if (sla_fail) {
        printf("  [ABSOLUTE SLA FAIL] Candidate failed %u SLA gate(s)\n", r2->sla.violation_count);
    }

    free(r1); free(r2);
    qtg_trace_free(&t1); qtg_trace_free(&t2);
    return regressed ? 2 : 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { print_usage(argv[0]); return 1; }
    if (strcmp(argv[1], "analyze") == 0)       return cmd_analyze_or_check(argc, argv, false);
    if (strcmp(argv[1], "check-sla") == 0)     return cmd_analyze_or_check(argc, argv, true);
    if (strcmp(argv[1], "inspect") == 0)       return cmd_inspect(argc, argv);
    if (strcmp(argv[1], "generate-demo") == 0) return cmd_generate_demo(argc, argv);
    if (strcmp(argv[1], "migrate-aps") == 0)   return cmd_migrate_aps(argc, argv);
    if (strcmp(argv[1], "diff") == 0)          return cmd_diff(argc, argv);
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    fprintf(stderr, "Unknown subcommand: %s\n", argv[1]);
    print_usage(argv[0]);
    return 1;
}
