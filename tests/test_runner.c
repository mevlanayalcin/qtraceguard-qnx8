/*
 * QTraceGuard - Comprehensive C11 Unit & Integration Test Suite
 * SPDX-License-Identifier: MIT
 */

#include "qtg_analyzer.h"
#include "qtg_kev.h"
#include "qtg_resmgr_demo.h"
#include "qtg_rtos_shim.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int g_pass = 0;
static int g_fail = 0;

#define ASSERT_TRUE(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int before = g_fail; \
    fn(); \
    if (g_fail == before) { \
        printf("  [PASS] %s\n", #fn); \
        g_pass++; \
    } \
} while (0)

static void test_kev_binary_roundtrip_and_combine_smp(void) {
    const char *path = "out/test_roundtrip.kev";
    qtg_kev_header_t hdr;
    qtg_kev_header_defaults(&hdr);
    hdr.cycles_per_sec = 2000000000ULL; /* 2 GHz */
    hdr.cpu_num = 8U;
    hdr.little_endian = true;

    qtg_kev_writer_t w;
    ASSERT_TRUE(qtg_kev_writer_open(&w, path, &hdr) == 0, "writer open");

    /* Emit simple event + combine event + timestamp crossing 32-bit boundary! */
    ASSERT_TRUE(qtg_kev_writer_write_simple(&w, 1U, QTG_CLASS_USER, QTG_USER_MARKER,
                                            1000000ULL, 0xAAU, 0xBBU) == 0, "simple write");
    ASSERT_TRUE(qtg_kev_writer_write_name(&w, 2U, QTG_CLASS_PR_TH, QTG_PR_TH_CREATE_P_NAME,
                                          2000000ULL, 1U, 101U, "lidar_resmgr") == 0, "name write");
    /* Timestamp > 2^32 triggers CONTROL_TIME upper-word sync */
    uint64_t hi_ts = (2ULL << 32) + 4000000ULL;
    uint32_t payload[6] = { 7U, 102U, 101U, 1U, 1U, 50U };
    ASSERT_TRUE(qtg_kev_writer_write_combine(&w, 3U, QTG_CLASS_COMM, QTG_COMM_SMSG,
                                             hi_ts, payload, 6U) == 0, "combine write");
    ASSERT_TRUE(qtg_kev_writer_close(&w) == 0, "writer close");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "kev read");
    ASSERT_TRUE(tr.header.cycles_per_sec == 2000000000ULL, "cycles_per_sec match");
    ASSERT_TRUE(tr.header.cpu_num == 8U, "cpu_num match");
    ASSERT_TRUE(tr.count == 3U, "3 decoded events");
    ASSERT_TRUE(tr.combine_events_reassembled == 2U, "2 combine events reassembled");

    ASSERT_TRUE(tr.events[0].cpu == 1U && tr.events[0].timestamp_ns == 500000ULL, "event 0 ns");
    ASSERT_TRUE(tr.events[0].words[0] == 0xAAU && tr.events[0].words[1] == 0xBBU, "event 0 payload");

    char pname[64] = {0};
    qtg_extract_ascii_from_words(&tr.events[1].words[2], tr.events[1].word_count - 2U, pname, sizeof(pname));
    ASSERT_TRUE(strcmp(pname, "lidar_resmgr") == 0, "extracted combine proc name");

    ASSERT_TRUE(tr.events[2].cpu == 3U && tr.events[2].timestamp_cycles == hi_ts, "64-bit cycle rollover");
    ASSERT_TRUE(tr.events[2].word_count == 6U && tr.events[2].words[5] == 50U, "6-word combine payload");

    qtg_trace_free(&tr);
}

static void test_kev_big_endian_swap(void) {
    const char *path = "out/test_be.kev";
    qtg_kev_header_t hdr;
    qtg_kev_header_defaults(&hdr);
    hdr.little_endian = false; /* Force big-endian file */
    hdr.cycles_per_sec = 1000000000ULL;

    qtg_kev_writer_t w;
    ASSERT_TRUE(qtg_kev_writer_open(&w, path, &hdr) == 0, "be writer open");
    ASSERT_TRUE(qtg_kev_writer_write_simple(&w, 2U, QTG_CLASS_COMM, QTG_COMM_SMSG,
                                            123456ULL, 9U, 202U) == 0, "be simple write");
    ASSERT_TRUE(qtg_kev_writer_close(&w) == 0, "be writer close");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "be kev read");
    ASSERT_TRUE(!tr.header.little_endian, "big endian parsed");
    ASSERT_TRUE(tr.count == 1U, "1 event");
    ASSERT_TRUE(tr.events[0].cpu == 2U && tr.events[0].words[0] == 9U && tr.events[0].words[1] == 202U,
                "byte-swapped fields match");
    qtg_trace_free(&tr);
}

static void test_traceprinter_text_import(void) {
    const char *path = "out/test_tp.txt";
    FILE *fp = fopen(path, "w");
    ASSERT_TRUE(fp != NULL, "create traceprinter fixture");
    fprintf(fp,
        "TRACEPRINTER version 1.02\n"
        "-- HEADER FILE INFORMATION --\n"
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "TRACE_SYSNAME:: QNX\n"
        "TRACE_SYS_RELEASE:: 8.0.0\n"
        "-- KERNEL EVENTS --\n"
        "t:0x00001000 CPU:00 PR_TH :PROCCREATE_NAME ppid:1 pid:10 name:alpha_rm\n"
        "t:0x00001100 CPU:00 PR_TH :PROCCREATE_NAME ppid:1 pid:20 name:beta_rm\n"
        "t:0x00002000 CPU:00 COMM :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:40\n"
        "t:0x00003000 CPU:01 COMM :SND_MESSAGE chid:2 pid:10 cpid:20 ctid:1 stid:1 prio:40\n");
    fclose(fp);

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_file(path, &tr, err, sizeof(err)) == 0, "read traceprinter");
    ASSERT_TRUE(tr.count == 4U, "4 traceprinter events");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze traceprinter");
    ASSERT_TRUE(rep->cycle_count == 1U, "2-node deadlock cycle detected from traceprinter text");
    ASSERT_TRUE(rep->cycles[0].length == 2U, "cycle length == 2");
    ASSERT_TRUE(!rep->sla.passed, "SLA fails on deadlock");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_scenario_healthy_passes_sla(void) {
    const char *path = "out/unit_healthy.kev";
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_HEALTHY, path, 14U) == 0, "run healthy scenario");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "read healthy kev");
    ASSERT_TRUE(tr.count > 50U, "non-trivial event stream");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze healthy");
    ASSERT_TRUE(rep->cycle_count == 0U, "zero deadlock cycles");
    ASSERT_TRUE(rep->inversion_count == 0U, "zero priority inversions");
    ASSERT_TRUE(rep->ipc_rtt_p99_ns > 0ULL, "measured IPC RTT");
    ASSERT_TRUE(rep->sla.passed, "healthy scenario passes SLA");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_scenario_deadlock_3node_cycle(void) {
    const char *path = "out/unit_deadlock.kev";
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_DEADLOCK, path, 1U) == 0, "run deadlock scenario");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "read deadlock kev");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze deadlock");
    ASSERT_TRUE(rep->cycle_count == 1U, "exactly 1 canonical 3-node cycle detected");
    ASSERT_TRUE(rep->cycles[0].length == 3U, "cycle length == 3 (sensor->planner->actuator->sensor)");
    ASSERT_TRUE(rep->cycles[0].pids[0] == 101U && rep->cycles[0].pids[1] == 102U &&
                rep->cycles[0].pids[2] == 103U, "exact PIDs 101->102->103 in cycle");
    ASSERT_TRUE(!rep->sla.passed, "deadlock fails SLA");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_scenario_fixed_priority_inversion(void) {
    const char *path = "out/unit_prio_inv.kev";
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_PRIO_INVERSION, path, 6U) == 0, "run prio-inversion");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "read prio-inv kev");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze prio-inv");
    ASSERT_TRUE(rep->inversion_count >= 1U, "detected priority inversion");
    bool saw_fixed = false;
    for (size_t i = 0; i < rep->inversion_count; i++) {
        if (rep->inversions[i].kind == QTG_INV_FIXED_PRIO_CHANNEL &&
            rep->inversions[i].duration_ns >= 350000ULL) {
            saw_fixed = true;
        }
    }
    ASSERT_TRUE(saw_fixed, "classified as _NTO_CHF_FIXED_PRIORITY inversion with >=350us duration");
    ASSERT_TRUE(!rep->sla.passed, "prio-inversion fails SLA");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_scenario_qnx8_aid_priority_cap(void) {
    const char *path = "out/unit_aid_cap.kev";
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_AID_CAP, path, 6U) == 0, "run aid-cap");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "read aid-cap kev");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze aid-cap");
    bool saw_cap = false;
    for (size_t i = 0; i < rep->inversion_count; i++) {
        if (rep->inversions[i].kind == QTG_INV_AID_PRIORITY_CAP &&
            rep->inversions[i].server_prio == 63U &&
            rep->inversions[i].high_prio > 63U) {
            saw_cap = true;
        }
    }
    ASSERT_TRUE(saw_cap, "detected QNX 8.0 PROCMGR_AID_PRIORITY ceiling cap at 63");
    ASSERT_TRUE(!rep->sla.passed, "aid-cap fails SLA");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_scenario_pulse_storm_leak(void) {
    const char *path = "out/unit_pulse.kev";
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_PULSE_STORM, path, 1U) == 0, "run pulse-storm");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "read pulse-storm kev");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze pulse-storm");
    ASSERT_TRUE(rep->pulse_count >= 1U, "pulse channel tracked");
    ASSERT_TRUE(rep->pulses[0].sent_count == 40ULL && rep->pulses[0].received_count == 4ULL,
                "40 sent / 4 received");
    ASSERT_TRUE(rep->pulses[0].leak_detected, "pulse queue saturation flagged");
    ASSERT_TRUE(!rep->sla.passed, "pulse-storm fails SLA");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_scenario_aps_to_qnx8_sporadic_advisor(void) {
    const char *path = "out/unit_aps.kev";
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_APS_LEGACY, path, 6U) == 0, "run aps-legacy");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "read aps-legacy kev");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze aps-legacy");
    ASSERT_TRUE(rep->aps_count == 3U, "parsed 3 legacy QNX 7.1 APS partitions");
    const qtg_aps_migration_t *adas = &rep->aps_migrations[1];
    ASSERT_TRUE(strcmp(adas->name, "ADAS_Control") == 0, "ADAS_Control partition parsed");
    ASSERT_TRUE(adas->bankruptcy_events == 1U, "APS bankruptcy recorded");
    ASSERT_TRUE(adas->rec_init_budget_ms == 60U, "50ms + 20% bankruptcy safety headroom -> 60ms");
    ASSERT_TRUE(adas->requires_aid_priority, "critical partition prio 72 flags PROCMGR_AID_PRIORITY");
    ASSERT_TRUE(!rep->sla.passed, "APS bankruptcy fails SLA");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_fail_closed_empty_focus_and_dropped(void) {
    /* 1. Empty trace must fail closed */
    qtg_trace_t empty;
    qtg_trace_init(&empty);
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&empty, NULL, rep) == 0, "analyze empty trace");
    ASSERT_TRUE(!rep->sla.passed, "empty trace fails closed");

    /* 2. Focus typo matching 0 threads must fail closed */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file("out/unit_healthy.kev", &tr, err, sizeof(err)) == 0, "read unit_healthy.kev");
    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    snprintf(pol.focus_proc, sizeof(pol.focus_proc), "nonexistent_proc_xyz");
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze focus mismatch");
    ASSERT_TRUE(rep->matched_focus_threads == 0U && !rep->sla.passed, "focus mismatch fails closed");

    /* 3. Dropped tracelogger buffers must fail closed */
    tr.dropped_buffer_events = 2ULL;
    qtg_sla_policy_defaults(&pol);
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze dropped buffers");
    ASSERT_TRUE(!rep->sla.passed, "dropped trace buffers fail closed");

    free(rep);
    qtg_trace_free(&tr);
    qtg_trace_free(&empty);
}

static void test_smp_per_cpu_control_time_ordering(void) {
    const char *path = "out/unit_smp_ctrl.kev";
    qtg_kev_writer_t w;
    ASSERT_TRUE(qtg_kev_writer_open(&w, path, NULL) == 0, "open smp ctrl kev");
    /* CPU0 emits at 0x1_00000010, then CPU1 (flushed out of order) emits at 0x0_FFFFFF00 */
    ASSERT_TRUE(qtg_kev_writer_write_simple(&w, 0U, QTG_CLASS_PR_TH, QTG_TH_RUNNING,
                                            0x100000010ULL, 100U, 1U) == 0, "write cpu0 hi=1");
    ASSERT_TRUE(qtg_kev_writer_write_simple(&w, 1U, QTG_CLASS_PR_TH, QTG_TH_RUNNING,
                                            0x0FFFFFF00ULL, 200U, 1U) == 0, "write cpu1 hi=0");
    ASSERT_TRUE(qtg_kev_writer_close(&w) == 0, "close smp ctrl kev");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "read smp ctrl kev");
    ASSERT_TRUE(tr.count == 2U, "2 events decoded");
    ASSERT_TRUE(tr.events[0].cpu == 1U && tr.events[0].timestamp_cycles == 0x0FFFFFF00ULL,
                "CPU1 earlier timestamp sorted first");
    ASSERT_TRUE(tr.events[1].cpu == 0U && tr.events[1].timestamp_cycles == 0x100000010ULL,
                "CPU0 later timestamp sorted second");
    qtg_trace_free(&tr);
}

static void test_no_self_edge_false_deadlock(void) {
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1000ULL;
    ev.timestamp_ns = 1000ULL;
    ev.cpu = 0U;
    ev.event_class = QTG_CLASS_COMM;
    ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true;
    ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 500U; ev.words[2] = 500U; ev.words[3] = 1U;
    ev.words[4] = 0U; /* unknown srv_tid on same PID must NOT become self-edge (500,1)->(500,1) */
    ev.words[5] = 30U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push self-pid smsg");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze self-pid smsg");
    ASSERT_TRUE(rep->cycle_count == 0U, "no false 1-node self-edge cycle");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_traceprinter_token_boundary_and_sarif_qtg004(void) {
    const char *tp =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "t:0x00001000 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:4242 name:victim_rm\n"
        "t:0x00002000 CPU:00 THREAD  :THREADY pid:4242 tid:1 prio:50\n"
        "t:0x00090000 CPU:00 THREAD  :THRUNNING pid:4242 tid:1 prio:50\n";
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp, strlen(tp), &tr, err, sizeof(err)) == 0, "parse tp buf");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze tp buf");
    ASSERT_TRUE(strcmp(qtg_report_proc_name(rep, 4242U), "victim_rm") == 0,
                "token-boundary pid:4242 gets name victim_rm (not ppid:1)");
    ASSERT_TRUE(strcmp(qtg_report_proc_name(rep, 1U), "victim_rm") != 0,
                "ppid:1 not clobbered by victim_rm");
    ASSERT_TRUE(!rep->sla.passed, "dispatch max latency breach fails SLA");
    ASSERT_TRUE(qtg_report_write_sarif(rep, "tp.txt", "out/unit_tp.sarif") == 0, "write tp sarif");
    FILE *fp = fopen("out/unit_tp.sarif", "r");
    ASSERT_TRUE(fp != NULL, "open unit_tp.sarif");
    char sbuf[4096] = {0};
    size_t n = fread(sbuf, 1U, sizeof(sbuf) - 1U, fp);
    fclose(fp);
    (void)n;
    ASSERT_TRUE(strstr(sbuf, "QTG004") != NULL, "SARIF includes QTG004 latency violation");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_kev_big_endian_name_roundtrip(void) {
    const char *path = "out/test_be_name.kev";
    qtg_kev_header_t hdr;
    qtg_kev_header_defaults(&hdr);
    hdr.little_endian = false;
    hdr.cycles_per_sec = 1000000000ULL;

    qtg_kev_writer_t w;
    ASSERT_TRUE(qtg_kev_writer_open(&w, path, &hdr) == 0, "be name writer open");
    ASSERT_TRUE(qtg_kev_writer_write_name(&w, 0U, QTG_CLASS_PR_TH, QTG_PR_TH_CREATE_P_NAME,
                                          1000ULL, 1U, 77U, "lidar_be_rm") == 0, "be name write");
    ASSERT_TRUE(qtg_kev_writer_close(&w) == 0, "be name writer close");

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_kev_read_file(path, &tr, err, sizeof(err)) == 0, "be name kev read");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze be name");
    ASSERT_TRUE(strcmp(qtg_report_proc_name(rep, 77U), "lidar_be_rm") == 0,
                "big-endian PROCCREATE_NAME decoded without byte reversal");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_kev_rejects_incomplete_trailing_and_orphan_combines(void) {
    /* Self-contained fixture (never relies on files left by earlier tests!) */
    const char *path = "out/test_incomplete_fixture.kev";
    qtg_kev_header_t hdr;
    qtg_kev_header_defaults(&hdr);
    hdr.cycles_per_sec = 1000000000ULL;
    hdr.cpu_num = 2U;
    hdr.little_endian = true;
    qtg_kev_writer_t w;
    ASSERT_TRUE(qtg_kev_writer_open(&w, path, &hdr) == 0, "fixture open");
    ASSERT_TRUE(qtg_kev_writer_write_simple(&w, 0U, QTG_CLASS_PR_TH, QTG_TH_READY, 1000ULL, 10U, 1U) == 0, "fixture ev1");
    ASSERT_TRUE(qtg_kev_writer_write_simple(&w, 0U, QTG_CLASS_PR_TH, QTG_TH_RUNNING, 2000ULL, 10U, 1U) == 0, "fixture ev2");
    ASSERT_TRUE(qtg_kev_writer_close(&w) == 0, "fixture close");

    /* 1. Trailing partial bytes */
    FILE *fp = fopen(path, "rb");
    ASSERT_TRUE(fp != NULL, "open valid kev");
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 32U);
    ASSERT_TRUE(buf != NULL, "malloc");
    size_t n = fread(buf, 1U, (size_t)sz, fp);
    fclose(fp);
    ASSERT_TRUE(n == (size_t)sz, "read full kev");

    /* Append 7 trailing bytes */
    memset(buf + n, 0xAA, 7U);
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[256] = {0};
    ASSERT_TRUE(qtg_kev_read_buffer(buf, n + 7U, &tr, err, sizeof(err)) != 0,
                "reject trailing partial bytes");
    ASSERT_TRUE(tr.trailing_bytes == 7ULL && tr.parser_incomplete, "trailing_bytes flagged");

    /* 2. Append orphan CE slot (16 bytes) */
    uint32_t orphan_ce[4] = { QTG_HDR_MAKE(QTG_STRUCT_CE, 0U, QTG_CLASS_USER, 1U), 9999U, 1U, 2U };
    memcpy(buf + n, orphan_ce, 16U);
    ASSERT_TRUE(qtg_kev_read_buffer(buf, n + 16U, &tr, err, sizeof(err)) != 0,
                "reject orphan CE slot");
    ASSERT_TRUE(tr.orphan_combines == 1U && tr.parser_incomplete, "orphan_combines flagged");

    /* 3. Append unclosed CB slot at EOF */
    uint32_t open_cb[4] = { QTG_HDR_MAKE(QTG_STRUCT_CB, 0U, QTG_CLASS_USER, 1U), 9999U, 1U, 2U };
    memcpy(buf + n, open_cb, 16U);
    ASSERT_TRUE(qtg_kev_read_buffer(buf, n + 16U, &tr, err, sizeof(err)) != 0,
                "reject unclosed CB at EOF");
    ASSERT_TRUE(tr.incomplete_combines == 1U && tr.parser_incomplete, "incomplete_combines flagged");

    /* 4. Missing/zero TRACE_CYCLES_PER_SEC fails closed */
    const char *bad_clk =
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_CYCLES_PER_SEC:: 0\n"
        "TRACE_HEADER_END::\n";
    ASSERT_TRUE(qtg_kev_read_buffer((const uint8_t *)bad_clk, strlen(bad_clk), &tr, err, sizeof(err)) != 0,
                "reject zero TRACE_CYCLES_PER_SEC");
    ASSERT_TRUE(tr.invalid_clock_meta && tr.parser_incomplete, "invalid_clock_meta flagged");

    /* 5. Defense-in-depth: passing parser_incomplete trace into analyzer still fails SLA */
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze incomplete");
    ASSERT_TRUE(!rep->sla.passed && rep->analysis_incomplete, "analyzer fails closed on parser_incomplete");

    free(rep);
    free(buf);
    qtg_trace_free(&tr);
}

static void test_fail_closed_overflow_and_unobserved_metrics(void) {
    /* 1. Trace with only a user marker (0 dispatch, 0 IPC samples) must NOT pass SLA */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1000ULL;
    ev.timestamp_ns = 1000ULL;
    ev.event_class = QTG_CLASS_USER;
    ev.event_id = QTG_USER_MARKER;
    ev.word_count = 2U;
    ev.words[0] = 1U;
    ev.words[1] = 2U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push marker");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze marker-only");
    ASSERT_TRUE(!rep->sla.passed, "marker-only unobserved trace fails closed");

    /* 2. Channel capacity overflow (> QTG_MAX_CHANNELS) must fail closed */
    qtg_trace_free(&tr);
    qtg_trace_init(&tr);
    for (uint32_t c = 1U; c <= QTG_MAX_CHANNELS + 5U; c++) {
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 1000ULL + c;
        ev.timestamp_ns = 1000ULL + c;
        ev.event_class = QTG_CLASS_SYSTEM;
        ev.event_id = QTG_SYS_CH_FLAGS;
        ev.word_count = 3U;
        ev.words[0] = 10U;
        ev.words[1] = c;
        ev.words[2] = 0U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push channel");
    }
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze channel overflow");
    ASSERT_TRUE(rep->overflow_channels >= 5U && rep->analysis_incomplete && !rep->sla.passed,
                "channel overflow fails closed");

    /* 3. Pending SMSG table overflow (> 256 active native SMSGs) must fail closed */
    qtg_trace_free(&tr);
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 50U; ev.words[1] = 1U; ev.words[2] = 20U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push running");
    for (uint32_t r = 1U; r <= 270U; r++) {
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 200ULL + r; ev.timestamp_ns = 200ULL + r;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = false; ev.word_count = 2U;
        ev.words[0] = r; ev.words[1] = 99U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push pending smsg");
    }
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze pending smsg overflow");
    ASSERT_TRUE(rep->overflow_pending_smsg > 0U && rep->analysis_incomplete && !rep->sla.passed,
                "pending SMSG overflow fails closed");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_strict_json_policy_rejects_malformed_and_typos(void) {
    const char *bad_cases[] = {
        "{\"max_disptach_latency_us\": 10}",
        "{\"max_deadlock_cycles\": 0} trailing",
        "{\"max_deadlock_cycles\": \"zero\"}",
        "{\"max_deadlock_cycles\": -1}",
        "{\"max_deadlock_cycles\": 0",
        "{\"max_deadlock_cycles\": 0, \"max_deadlock_cycles\": 1}",
        "{\"max_deadlock_cycles\": 999999999999}",
        "{\"forbid_aid_priority_cap\": truex}",
        "not json at all"
    };
    qtg_sla_policy_t pol;
    char err[256] = {0};
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        const char *p = "out/bad_policy.json";
        FILE *fp = fopen(p, "w");
        ASSERT_TRUE(fp != NULL, "write bad policy");
        fputs(bad_cases[i], fp);
        fclose(fp);
        ASSERT_TRUE(qtg_sla_policy_load_json(p, &pol, err, sizeof(err)) != 0,
                    "malformed or misspelled SLA policy must be rejected");
    }
    ASSERT_TRUE(qtg_sla_policy_load_json("qemu/sla_policy.json", &pol, err, sizeof(err)) == 0,
                "valid qemu/sla_policy.json loads cleanly");
}

static void test_explicit_self_send_deadlock_and_no_marker_collision(void) {
    /* 1. Explicit self-send (same pid & explicit same tid) IS a real 1-node deadlock */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1000ULL; ev.timestamp_ns = 1000ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 7U; ev.words[1] = 500U; ev.words[2] = 500U;
    ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 30U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push explicit self-send");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze self-send");
    ASSERT_TRUE(rep->cycle_count == 1U && rep->cycles[0].length == 1U, "explicit self-send cycle detected");

    /* 2. Foreign process emitting un-namespaced USER 0x120 / 0x122 must NOT collide */
    qtg_trace_free(&tr);
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_USER; ev.event_id = QTG_SYS_CH_FLAGS;
    ev.word_count = 2U; ev.words[0] = 900U; ev.words[1] = 0x1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push foreign user 0x120");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_USER; ev.event_id = QTG_SYS_ABILITY_CAP;
    ev.word_count = 2U; ev.words[0] = 900U; ev.words[1] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push foreign user 0x122");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze foreign user events");
    ASSERT_TRUE(rep->channel_count == 0U && rep->inversion_count == 0U,
                "un-namespaced foreign user events ignored cleanly");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_pure_kernel_no_markers_live_qnx8_traces(void) {
    /* Strip ALL QTG_CLASS_USER markers via ignore_user_markers=true and verify real QNX 8.0 captures! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[256] = {0};
    if (qtg_kev_read_file("samples/qnx8_live/qnx8_aid-cap.kev", &tr, err, sizeof(err)) != 0) {
        ASSERT_TRUE(false, "read samples/qnx8_live/qnx8_aid-cap.kev");
    }
    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    snprintf(pol.focus_proc, sizeof(pol.focus_proc), "qtg");
    pol.ignore_user_markers = true;

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze live aid-cap --no-markers");
    bool saw_obs_cap = false;
    for (size_t i = 0; i < rep->inversion_count; i++) {
        if (rep->inversions[i].kind == QTG_INV_AID_PRIORITY_CAP &&
            rep->inversions[i].observed_kernel_prio == 63U &&
            rep->inversions[i].high_prio > 63U &&
            strcmp(rep->inversions[i].evidence_source, "OBSERVED_KERNEL_THRUNNING") == 0) {
            saw_obs_cap = true;
            break;
        }
    }
    ASSERT_TRUE(saw_obs_cap && !rep->sla.passed,
                "pure raw kernel THRUNNING detects QNX 8.0 AID ceiling-63 cap with --no-markers");

    qtg_trace_free(&tr);
    qtg_trace_init(&tr);
    ASSERT_TRUE(qtg_kev_read_file("samples/qnx8_live/qnx8_prio-inversion.kev", &tr, err, sizeof(err)) == 0,
                "read samples/qnx8_live/qnx8_prio-inversion.kev");
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze live prio-inv --no-markers");
    ASSERT_TRUE(rep->inversion_count >= 1U && !rep->sla.passed &&
                strcmp(rep->inversions[0].evidence_source, "OBSERVED_KERNEL_THRUNNING") == 0,
                "pure raw kernel THRUNNING detects QNX 8.0 priority inversion with --no-markers");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_traceprinter_dropped_buffers_fail_closed(void) {
    const char *tp =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "t:0x00001000 CPU:00 CONTROL :BUFFER_DROP count:3\n"
        "t:0x00002000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:20\n"
        "t:0x00003000 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:20\n";
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp, strlen(tp), &tr, err, sizeof(err)) == 0, "parse tp drop");
    ASSERT_TRUE(tr.dropped_buffer_events == 3ULL, "parsed 3 dropped buffers");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze tp drop");
    ASSERT_TRUE(!rep->sla.passed && rep->analysis_incomplete, "traceprinter dropped buffers fail closed");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_aid_cap_ignores_legitimate_base63_and_stale_sample(void) {
    /* Case 1: Server legitimately running at base_priority 63 must NOT trigger PROCMGR_AID_PRIORITY_CAP */
    const char *tp_base63 =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00001000 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:10 name:cli_rt\n"
        "t:0x00001100 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:20 name:srv_legit63\n"
        "t:0x00002000 CPU:00 THREAD  :THRUNNING pid:20 tid:1 priority:63\n"
        "t:0x00003000 CPU:01 THREAD  :THRUNNING pid:10 tid:1 priority:120\n"
        "t:0x00004000 CPU:01 COMM    :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:120\n"
        "t:0x00005000 CPU:00 THREAD  :THRUNNING pid:20 tid:1 priority:63\n"
        "t:0x00006000 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:10 spid:20 stid:1 chid:1\n";
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_base63, strlen(tp_base63), &tr, err, sizeof(err)) == 0, "parse base63");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze base63");
    ASSERT_TRUE(rep->inversion_count == 0U, "legitimate base-63 server must not trigger false AID cap");

    /* Case 2: Stale pre-send prio-63 observation before SMSG must NOT trigger AID cap */
    const char *tp_stale =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00001000 CPU:00 THREAD  :THRUNNING pid:20 tid:1 priority:12\n"
        "t:0x00001500 CPU:00 COMM    :SND_MESSAGE chid:1 pid:20 cpid:99 ctid:1 stid:1 prio:63\n"
        "t:0x00002000 CPU:00 THREAD  :THRUNNING pid:20 tid:1 priority:63\n"
        "t:0x00002500 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:99 spid:20 stid:1 chid:1\n"
        "t:0x00003000 CPU:01 THREAD  :THRUNNING pid:10 tid:1 priority:120\n"
        "t:0x00004000 CPU:01 COMM    :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:120\n"
        "t:0x00005000 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:10 spid:20 stid:1 chid:1\n";
    qtg_trace_free(&tr);
    qtg_trace_init(&tr);
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_stale, strlen(tp_stale), &tr, err, sizeof(err)) == 0, "parse stale");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze stale");
    ASSERT_TRUE(rep->inversion_count == 0U, "stale pre-send prio-63 sample must not trigger false AID cap");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_no_inheritance_observed_classification(void) {
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[256] = {0};
    ASSERT_TRUE(qtg_kev_read_file("samples/qnx8_live/qnx8_prio-inversion.kev", &tr, err, sizeof(err)) == 0,
                "read live prio-inversion");
    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    snprintf(pol.focus_proc, sizeof(pol.focus_proc), "qtg");
    pol.ignore_user_markers = true;

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze live prio-inversion --no-markers");
    ASSERT_TRUE(rep->inversion_count == 12U, "12 inversions observed without markers");
    ASSERT_TRUE(rep->inversions[0].kind == QTG_INV_NO_INHERITANCE,
                "marker-free unboosted server classified honestly as NO_INHERITANCE_OBSERVED");
    ASSERT_TRUE(strcmp(rep->inversions[0].evidence_source, "OBSERVED_KERNEL_THRUNNING") == 0,
                "evidence_source is OBSERVED_KERNEL_THRUNNING");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_benign_pulse_and_aps_zero_sample_fail_closed(void) {
    /* Benign single pulse (no saturation) with 0 dispatch/IPC samples must still fail INSUFFICIENT OBSERVATION */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1000ULL; ev.timestamp_ns = 1000ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SPULSE;
    ev.word_count = 2U; ev.words[0] = 1U; ev.words[1] = 100U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push benign pulse");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze benign pulse-only");
    ASSERT_TRUE(!rep->sla.passed, "benign pulse-only trace with 0 dispatch/IPC fails closed");

    /* Benign APS name/budget (0 bankruptcies) with 0 dispatch/IPC samples must also fail closed */
    qtg_trace_free(&tr);
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1000ULL; ev.timestamp_ns = 1000ULL;
    ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_APS_BUDGETS;
    ev.word_count = 4U; ev.words[0] = 1U; ev.words[1] = 50U; ev.words[2] = 0U; ev.words[3] = 100U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push benign aps");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze benign aps-only");
    ASSERT_TRUE(!rep->sla.passed, "benign aps-only trace with 0 dispatch/IPC fails closed");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_traceprinter_invalid_clock_and_kev_missing_meta_rejected(void) {
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[256] = {0};
    const char *bad_tp =
        "TRACE_CYCLES_PER_SEC:: 0\n"
        "t:0x00001000 CPU:00 THREAD :THRUNNING pid:10 tid:1 prio:20\n";
    ASSERT_TRUE(qtg_traceprinter_read_buffer(bad_tp, strlen(bad_tp), &tr, err, sizeof(err)) != 0,
                "traceprinter zero TRACE_CYCLES_PER_SEC rejected");
    ASSERT_TRUE(tr.invalid_clock_meta && tr.parser_incomplete, "traceprinter invalid_clock_meta flagged");

    const char *missing_cpu_kev =
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_SYSPAGE_LEN:: 0\n"
        "TRACE_HEADER_END::\n";
    ASSERT_TRUE(qtg_kev_read_buffer((const uint8_t *)missing_cpu_kev, strlen(missing_cpu_kev), &tr, err, sizeof(err)) != 0,
                "binary kev missing TRACE_CPU_NUM rejected");

    const char *missing_sp_kev =
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "TRACE_HEADER_END::\n";
    ASSERT_TRUE(qtg_kev_read_buffer((const uint8_t *)missing_sp_kev, strlen(missing_sp_kev), &tr, err, sizeof(err)) != 0,
                "binary kev missing TRACE_SYSPAGE_LEN rejected");
    qtg_trace_free(&tr);
}

static void test_focused_long_cycle_not_missed_by_truncation(void) {
    /* 35-node deadlock cycle where ONLY node #34 (index > QTG_MAX_CYCLE_LEN=32) matches --focus! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    const uint32_t N = 35U;
    for (uint32_t i = 0; i < N; i++) {
        uint32_t pid = 1000U + i;
        qtg_event_t nev;
        memset(&nev, 0, sizeof(nev));
        nev.timestamp_cycles = 100ULL + i; nev.timestamp_ns = 100ULL + i;
        nev.event_class = QTG_CLASS_PR_TH; nev.event_id = QTG_PR_TH_CREATE_P_NAME;
        nev.is_combine = true;
        nev.words[0] = 1U; nev.words[1] = pid;
        const char *nm = (i == N - 1U) ? "target_tail_rm" : "other_node";
        size_t nlen = strlen(nm);
        for (size_t k = 0; k < nlen; k++) {
            nev.words[2U + (k / 4U)] |= ((uint32_t)(uint8_t)nm[k]) << ((k % 4U) * 8U);
        }
        nev.word_count = (uint32_t)(2U + (nlen + 4U) / 4U);
        ASSERT_TRUE(qtg_trace_push(&tr, &nev) == 0, "push proc name");
    }
    for (uint32_t i = 0; i < N; i++) {
        qtg_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 1000ULL + i * 10ULL; ev.timestamp_ns = ev.timestamp_cycles;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 1U;
        ev.words[1] = 1000U + ((i + 1U) % N);
        ev.words[2] = 1000U + i;
        ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 30U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push ring edge");
    }
    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    snprintf(pol.focus_proc, sizeof(pol.focus_proc), "target_tail_rm");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze 35-node ring");
    ASSERT_TRUE(rep->cycle_count == 1U && rep->cycles[0].truncated && !rep->sla.passed,
                "focused node at index 34 in 35-node truncated cycle must be detected");
    ASSERT_TRUE(rep->cycles[0].pids[0] == 1000U + N - 1U, "truncated cycle anchored at focused node");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_policy_permitted_cycle_zero_samples_still_fails_insufficient_obs(void) {
    /* A trace with 1 cycle, 0 dispatch samples, 0 IPC RTT samples, and policy max_deadlock_cycles=1
     * MUST STILL FAIL CLOSED with INSUFFICIENT OBSERVATION (never silent PASS)! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1000ULL; ev.timestamp_ns = 1000ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 7U; ev.words[1] = 500U; ev.words[2] = 500U;
    ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 30U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push self-send cycle");

    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    pol.max_deadlock_cycles = 1U;
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze permitted cycle zero samples");
    ASSERT_TRUE(rep->cycle_count == 1U, "1 cycle present");
    ASSERT_TRUE(!rep->sla.passed && rep->sla.violation_count >= 1U &&
                strstr(rep->sla.violations[0], "INSUFFICIENT OBSERVATION") != NULL,
                "policy-permitted finding with 0 samples must still fail INSUFFICIENT OBSERVATION");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_modeled_preemptor_not_labeled_pure_kernel(void) {
    /* Server has kernel prio 12, client has kernel prio 50, but preemptor THRUNNING omits word 2
     * (only modeled prio 30 via earlier COMM word) -> MUST NOT be labeled pure OBSERVED_KERNEL_THRUNNING! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;
    /* Client prio 50 (kernel) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli kernel prio 50");
    /* Server prio 12 (kernel) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv kernel prio 12");
    /* Preemptor PID 30 gets modeled prio 30 via COMM SMSG word (not kernel PR_TH!) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 9U; ev.words[1] = 40U; ev.words[2] = 30U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 30U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "preemptor comm prio 30");
    /* Client sends to server */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli->srv smsg");
    /* Server READY at prio 12 (kernel, fresh >= 300) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 350ULL; ev.timestamp_ns = 350ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready 12");
    /* Preemptor runs with 2-word THRUNNING (no kernel priority word!) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 400ULL; ev.timestamp_ns = 400ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 2U; ev.words[0] = 30U; ev.words[1] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "preemptor 2-word running");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze modeled preemptor");
    ASSERT_TRUE(rep->inversion_count == 1U, "inversion recorded");
    ASSERT_TRUE(strcmp(rep->inversions[0].evidence_source, "OBSERVED_KERNEL_THRUNNING") != 0,
                "modeled preemptor must NOT be labeled pure OBSERVED_KERNEL_THRUNNING");
    ASSERT_TRUE(strstr(rep->inversions[0].evidence_source, "MODELED_PREEMPTOR") != NULL,
                "evidence_source explicitly flags MODELED_PREEMPTOR");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_rcvid_chid_isolation_no_false_fixed_prio(void) {
    /* Server PID 20 owns fixed-prio channel ch:1, while native 2-word COMM uses rcvid:1.
     * rcvid:1 MUST NOT collide with ch:1 -> classified honestly as NO_INHERITANCE_OBSERVED! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    /* Register ch:1 as FIXED_PRIORITY on PID 20 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_CH_FLAGS;
    ev.is_combine = true; ev.word_count = 3U;
    ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = QTG_CHF_FIXED_PRIORITY;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "sys ch:1 fixed");

    /* Client PID 10 runs at prio 50 on CPU 0 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL; ev.cpu = 0U;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli run 50");

    /* Server PID 20 initial base prio 12 on CPU 0 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 210ULL; ev.timestamp_ns = 210ULL; ev.cpu = 0U;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv run 12");

    /* Client resumes on CPU 0 and sends native 2-word SMSG with rcvid=1 to PID 20 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL; ev.cpu = 0U;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli run2 50");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL; ev.cpu = 0U;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = false; ev.word_count = 2U;
    ev.words[0] = 1U; ev.words[1] = 20U; /* native rcvid=1 -> server pid=20 */
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "native smsg rcvid:1");

    /* Server runs at prio 12 and receives rcvid=1 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 320ULL; ev.timestamp_ns = 320ULL; ev.cpu = 0U;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv run3 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 330ULL; ev.timestamp_ns = 330ULL; ev.cpu = 0U;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_RMSG;
    ev.is_combine = false; ev.word_count = 2U;
    ev.words[0] = 1U; ev.words[1] = 20U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "native rmsg rcvid:1");

    /* Server preempted to READY at prio 12 by PID 30 at prio 30 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 350ULL; ev.timestamp_ns = 350ULL; ev.cpu = 0U;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 400ULL; ev.timestamp_ns = 400ULL; ev.cpu = 0U;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 30U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "preemptor run 30");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze rcvid isolation");
    ASSERT_TRUE(rep->inversion_count == 1U, "one inversion detected");
    ASSERT_TRUE(rep->inversions[0].id_kind == QTG_ID_KIND_RCVID, "inversion preserves rcvid provenance");
    ASSERT_TRUE(rep->inversions[0].kind == QTG_INV_NO_INHERITANCE,
                "native rcvid:1 must NEVER collide with ch:1 FIXED_PRIORITY");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_late_proccreate_name_focus_cycle_not_dropped(void) {
    /* Deadlock cycle occurs BEFORE PROCCREATE_NAME arrives; pre-pass must resolve names for --focus! */
    const char *tp =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00001000 CPU:00 COMM    :SND_MESSAGE chid:1 pid:702 cpid:701 ctid:1 stid:1 prio:40\n"
        "t:0x00002000 CPU:00 COMM    :SND_MESSAGE chid:2 pid:701 cpid:702 ctid:1 stid:1 prio:40\n"
        "t:0x00003000 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:701 name:late_focus_rm\n"
        "t:0x00004000 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:702 name:peer_rm\n";
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp, strlen(tp), &tr, err, sizeof(err)) == 0, "parse late name tp");
    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    snprintf(pol.focus_proc, sizeof(pol.focus_proc), "late_focus");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze late name focus");
    ASSERT_TRUE(rep->cycle_count == 1U, "cycle retained when PROCCREATE_NAME arrives after deadlock");
    ASSERT_TRUE(!rep->sla.passed, "late-named focused deadlock fails SLA");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_traceprinter_missing_clock_and_nonblock_shim_receive(void) {
    /* 1. Traceprinter events without TRACE_CYCLES_PER_SEC MUST fail closed! */
    const char *no_clk_tp =
        "t:0x00001000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:20\n"
        "t:0x00002000 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:20\n";
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(no_clk_tp, strlen(no_clk_tp), &tr, err, sizeof(err)) != 0,
                "traceprinter without TRACE_CYCLES_PER_SEC rejected");
    ASSERT_TRUE(tr.invalid_clock_meta && tr.parser_incomplete, "missing clock flags parser_incomplete");
    qtg_trace_free(&tr);

    /* 2. Non-blocking qtg_shim_msg_receive(..., QTG_SHIM_TIMEOUT_NONBLOCK) on empty queue returns immediately */
    ASSERT_TRUE(qtg_shim_init(NULL, 2U) == 0, "shim init nonblock");
    uint32_t spid = qtg_shim_register_proc(301U, "nb_srv", true);
    ASSERT_TRUE(qtg_shim_register_thread(spid, 1U, "nb_t", 20U, 0U) == 0, "reg nb thr");
    int ch = qtg_shim_channel_create(spid, 1U, QTG_SHIM_CHF_UNBLOCK, NULL);
    ASSERT_TRUE(ch > 0, "create nb ch");
    qtg_shim_pulse_t p;
    uint64_t t0 = qtg_shim_now_ns();
    errno = 0;
    int64_t rcv = qtg_shim_msg_receive(spid, 1U, ch, &p, sizeof(p), NULL, QTG_SHIM_TIMEOUT_NONBLOCK);
    uint64_t elapsed_ns = qtg_shim_now_ns() - t0;
    ASSERT_TRUE(rcv == -1 && errno == ETIMEDOUT, "non-blocking receive on empty queue returns -1/ETIMEDOUT");
    ASSERT_TRUE(elapsed_ns < 50000000ULL, "non-blocking receive returns immediately (<50ms)");
    qtg_shim_shutdown();
}

static void test_interleaved_ocb_read_snapshots_isolated(void) {
    /* Exercise the ACTUAL production qtg_sensor_snap_read() used by QNX qtg_io_read()! */
    uint32_t global_seq = 0U;
    qtg_sensor_snap_t a, b;
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    int64_t off_a = 0, off_b = 0;
    char out_a[128] = {0}, out_b[128] = {0};
    size_t na1 = qtg_sensor_snap_read(&a, &off_a, &global_seq, out_a, 14U);
    size_t nb  = qtg_sensor_snap_read(&b, &off_b, &global_seq, out_b, sizeof(out_b) - 1U);
    size_t na2 = qtg_sensor_snap_read(&a, &off_a, &global_seq, out_a + na1, sizeof(out_a) - 1U - na1);
    size_t na3 = qtg_sensor_snap_read(&a, &off_a, &global_seq, out_a + na1 + na2, 16U);
    ASSERT_TRUE(na1 == 14U && na2 > 0U && nb > 0U && na3 == 0U, "production interleaved partial reads & EOF succeed");
    ASSERT_TRUE(strcmp(out_a, "qtg_sensor seq=1 distance_mm=3201 qnx8=ok\n") == 0,
                "production OCB A tail stays consistent with seq=1 despite interleaved OCB B open");
    ASSERT_TRUE(strcmp(out_b, "qtg_sensor seq=2 distance_mm=3202 qnx8=ok\n") == 0,
                "production OCB B receives independent seq=2 snapshot");
}

static void test_traceprinter_oversized_line_and_embedded_nul_rejected(void) {
    char err[256] = {0};
    qtg_trace_t tr;
    qtg_trace_init(&tr);

    /* 1. Oversized logical line (>1024 bytes) alongside valid latency samples MUST fail closed on BOTH readers! */
    char big[2048];
    int p = snprintf(big, sizeof(big),
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "t:0x00001000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:20\n"
        "t:0x00002000 CPU:00 THREAD  :THRUNNING pid:10 tid:1 prio:20\n"
        "t:0x00003000 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:10 name:");
    ASSERT_TRUE(p > 0 && p < 300, "build big header");
    memset(big + p, 'A', 1200U);
    big[p + 1200] = '\n';
    big[p + 1201] = '\0';
    size_t blen = (size_t)(p + 1201);

    ASSERT_TRUE(qtg_traceprinter_read_buffer(big, blen, &tr, err, sizeof(err)) != 0,
                "oversized traceprinter buffer line rejected");
    ASSERT_TRUE(tr.parser_incomplete, "oversized buffer line marks parser_incomplete");

    const char *path = "out/test_oversized_tp.txt";
    FILE *fp = fopen(path, "wb");
    ASSERT_TRUE(fp != NULL, "create oversized tp file");
    ASSERT_TRUE(fwrite(big, 1U, blen, fp) == blen, "write oversized tp file");
    fclose(fp);
    ASSERT_TRUE(qtg_traceprinter_read_file(path, &tr, err, sizeof(err)) != 0,
                "oversized traceprinter file line rejected identically");
    ASSERT_TRUE(tr.parser_incomplete, "oversized file line marks parser_incomplete");

    /* 2. Embedded NUL byte MUST fail closed! */
    char with_nul[256];
    int nlen = snprintf(with_nul, sizeof(with_nul),
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "t:0x00001000 CPU:00 THREAD  :THREADY pid:10 tid:1 prio:20\n");
    with_nul[nlen + 1] = 'X';
    ASSERT_TRUE(qtg_traceprinter_read_buffer(with_nul, (size_t)(nlen + 2), &tr, err, sizeof(err)) != 0,
                "embedded NUL byte in traceprinter rejected");
    ASSERT_TRUE(tr.parser_incomplete, "embedded NUL marks parser_incomplete");

    /* 3. Genuine QNX traceprinter right-aligned indented headers with CRLF must parse cleanly! */
    const char *indented_tp =
        "TRACEPRINTER version 1.02\r\n"
        " -- HEADER FILE INFORMATION -- \r\n"
        "  TRACE_CYCLES_PER_SEC:: 2799963344\r\n"
        "         TRACE_CPU_NUM:: 4\r\n"
        "         TRACE_SYSNAME:: QNX\r\n"
        "t:0x00001000 CPU:00 THREAD  :THREADY pid:10 tid:1 priority:20\r\n"
        "t:0x00002000 CPU:00 THREAD  :THRUNNING pid:10 tid:1 priority:20\r\n";
    ASSERT_TRUE(qtg_traceprinter_read_buffer(indented_tp, strlen(indented_tp), &tr, err, sizeof(err)) == 0,
                "indented real QNX traceprinter headers accepted");
    ASSERT_TRUE(tr.header.cycles_per_sec == 2799963344ULL && tr.header.cpu_num == 4U && tr.count == 2U,
                "indented traceprinter clock & cpu metadata parsed accurately");
    qtg_trace_free(&tr);
}

static void test_truncated_long_cycles_same_prefix_deduped_by_full_hash(void) {
    /* Two distinct 35-node cycles sharing the exact same first 32 nodes (1000..1031)
     * but diverging at tail nodes (1032..1034 vs 2032..2034) MUST count as 2 cycles! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    uint64_t ts = 1000ULL;

    /* Cycle 1: 1000 -> 1001 -> ... -> 1031 -> 1032 -> 1033 -> 1034 -> 1000 */
    for (uint32_t i = 0; i < 35U; i++) {
        uint32_t from = 1000U + i;
        uint32_t to   = 1000U + ((i + 1U) % 35U);
        qtg_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ts += 100ULL;
        ev.timestamp_cycles = ts; ev.timestamp_ns = ts;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 1U; ev.words[1] = to; ev.words[2] = from; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 30U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "c1 edge");
    }
    /* Clear tail edges 1031->1032..1034->1000 via THRUNNING, then form distinct tail 1031->2032->2033->2034->1000 */
    uint32_t clr[4] = {1031U, 1032U, 1033U, 1034U};
    for (size_t k = 0; k < 4U; k++) {
        qtg_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ts += 100ULL;
        ev.timestamp_cycles = ts; ev.timestamp_ns = ts;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
        ev.word_count = 3U; ev.words[0] = clr[k]; ev.words[1] = 1U; ev.words[2] = 30U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "clear c1 tail");
    }
    uint32_t tail2_from[4] = {1031U, 2032U, 2033U, 2034U};
    uint32_t tail2_to[4]   = {2032U, 2033U, 2034U, 1000U};
    for (size_t k = 0; k < 4U; k++) {
        qtg_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ts += 100ULL;
        ev.timestamp_cycles = ts; ev.timestamp_ns = ts;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 1U; ev.words[1] = tail2_to[k]; ev.words[2] = tail2_from[k];
        ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 30U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "c2 tail edge");
    }

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze two long cycles");
    ASSERT_TRUE(rep->cycle_count == 2U, "two distinct 35-node cycles sharing 32-node prefix must NOT collapse into 1");
    ASSERT_TRUE(rep->cycles[0].truncated && rep->cycles[1].truncated, "both marked truncated");
    ASSERT_TRUE(rep->cycles[0].full_cycle_hash != rep->cycles[1].full_cycle_hash, "distinct full_cycle_hash");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_ready_only_preemption_labeled_observed_kernel_state(void) {
    /* Server has ONLY THREADY (no THRUNNING) priority word -> MUST be labeled OBSERVED_KERNEL_STATE, NOT THRUNNING! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    /* Client runs at prio 50 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli run 50");

    /* Client sends to server PID 20 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "smsg");

    /* Server enters READY with prio 12 (NEVER had THRUNNING!) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready 12");

    /* Preemptor runs at prio 30 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 30U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "preemptor run 30");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze ready-only preempt");
    ASSERT_TRUE(rep->inversion_count == 1U, "inversion recorded");
    ASSERT_TRUE(strcmp(rep->inversions[0].evidence_source, "OBSERVED_KERNEL_STATE") == 0,
                "READY-only server prio must be labeled OBSERVED_KERNEL_STATE, not OBSERVED_KERNEL_THRUNNING");

    /* Case 2: Client priority changed from 40 (THRUNNING) to 50 (THSEND) without a new THRUNNING ->
     * must ALSO downgrade to OBSERVED_KERNEL_STATE, never OBSERVED_KERNEL_THRUNNING! */
    qtg_trace_free(&tr);
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 40U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli initial run 40");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 150ULL; ev.timestamp_ns = 150ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_SEND;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli blocked prio changed to 50");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "smsg2");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 220ULL; ev.timestamp_ns = 220ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv run 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready2 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 30U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "preemptor2 run 30");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze changed client prio");
    ASSERT_TRUE(rep->inversion_count == 1U, "changed client inversion recorded");
    ASSERT_TRUE(strcmp(rep->inversions[0].evidence_source, "OBSERVED_KERNEL_STATE") == 0,
                "client prio changed in THSEND after THRUNNING must downgrade to OBSERVED_KERNEL_STATE");
    free(rep);
    qtg_trace_free(&tr);
}

typedef struct pulse_worker_ctx {
    uint32_t srv_pid;
    int      chid;
    uint32_t target_reqs;
    uint32_t pulses_seen;
    uint32_t bad_len_seen;
    uint32_t bad_type_seen;
    uint32_t handled;
    int      failed;
} pulse_worker_ctx_t;

static void *pulse_and_err_worker(void *arg) {
    pulse_worker_ctx_t *w = (pulse_worker_ctx_t *)arg;
    uint32_t budget = 32U;
    while (w->handled < w->target_reqs) {
        qtg_ipc_request_t req;
        qtg_shim_msg_info_t info;
        memset(&req, 0, sizeof(req));
        memset(&info, 0, sizeof(info));
        int64_t rcv = qtg_shim_msg_receive(w->srv_pid, 1U, w->chid, &req, sizeof(req), &info, 500U);
        if (rcv < 0) { w->failed = 1; break; }
        if (rcv == 0) {
            w->pulses_seen++;
            if (budget-- == 0U) { w->failed = 1; break; }
            continue;
        }
        if (info.msglen != sizeof(qtg_ipc_request_t) || info.srcmsglen != sizeof(qtg_ipc_request_t)) {
            w->bad_len_seen++;
            if (qtg_shim_msg_error(w->srv_pid, 1U, rcv, EMSGSIZE) != 0) { w->failed = 1; break; }
            continue;
        }
        if (req.type != QTG_MSG_TYPE_ACTUATOR_CMD) {
            w->bad_type_seen++;
            if (qtg_shim_msg_error(w->srv_pid, 1U, rcv, EACCES) != 0) { w->failed = 1; break; }
            continue;
        }
        qtg_ipc_reply_t rep;
        memset(&rep, 0, sizeof(rep));
        rep.type = QTG_MSG_TYPE_ACTUATOR_CMD;
        rep.seq = req.seq;
        if (qtg_shim_msg_reply(w->srv_pid, 1U, rcv, 0, &rep, sizeof(rep)) != 0) {
            w->failed = 1;
            break;
        }
        w->handled++;
    }
    return NULL;
}

static void test_recompute_prio_per_edge_and_pulses_dont_consume_iters(void) {
    /* 1. Server has ch:1 (FIXED_PRIORITY) AND ch:2 (normal).
     *    Client 11 sends prio 50 on normal ch:2; Client 12 sends HIGHER prio 70 on fixed ch:1!
     *    Exact per-edge semantics MUST yield srv_eff == 50U:
     *      - fails (70U) if fixed ch:1 wrongly boosts server
     *      - fails (10U) if fixed ch:1 wrongly wipes normal ch:2 inheritance! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_CH_FLAGS;
    ev.is_combine = true; ev.word_count = 3U;
    ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = QTG_CHF_FIXED_PRIORITY;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "ch:1 fixed");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 110ULL; ev.timestamp_ns = 110ULL;
    ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_CH_FLAGS;
    ev.is_combine = true; ev.word_count = 3U;
    ev.words[0] = 20U; ev.words[1] = 2U; ev.words[2] = QTG_CHF_UNBLOCK;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "ch:2 normal");

    /* Client 11 sends prio 50 on normal ch:2 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 2U; ev.words[1] = 20U; ev.words[2] = 11U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli11 -> ch:2 normal (50)");

    /* Client 12 sends HIGHER prio 70 on fixed ch:1 -> MUST NOT boost to 70 AND MUST NOT wipe 50! */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 12U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 70U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli12 -> ch:1 fixed (70)");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze per-edge prio");
    uint32_t srv_eff = 0U;
    for (size_t i = 0; i < rep->thread_count; i++) {
        if (rep->threads[i].pid == 20U && rep->threads[i].tid == 1U) srv_eff = rep->threads[i].effective_priority;
    }
    ASSERT_TRUE(srv_eff == 50U, "higher-prio fixed ch:1 (70) must neither boost to 70 nor wipe normal ch:2 (50)");
    free(rep);
    qtg_trace_free(&tr);

    /* 2. Real threaded worker: interleaved pulses do NOT consume request quota,
     *    oversized/short payload caught via srcmsglen/msglen (EMSGSIZE), and
     *    MsgError(..., EACCES) propagates exact errno to sender! */
    ASSERT_TRUE(qtg_shim_init(NULL, 2U) == 0, "shim init pulse/srcmsglen");
    uint32_t spid = qtg_shim_register_proc(401U, "srv_p", true);
    uint32_t cpid = qtg_shim_register_proc(402U, "cli_p", true);
    ASSERT_TRUE(qtg_shim_register_thread(spid, 1U, "st", 20U, 0U) == 0, "st");
    ASSERT_TRUE(qtg_shim_register_thread(cpid, 1U, "ct", 30U, 1U) == 0, "ct");
    int ch = qtg_shim_channel_create(spid, 1U, QTG_SHIM_CHF_UNBLOCK, NULL);
    int coid = qtg_shim_connect_attach(spid, ch);
    ASSERT_TRUE(ch > 0 && coid >= 0, "ch & coid");

    pulse_worker_ctx_t wctx;
    memset(&wctx, 0, sizeof(wctx));
    wctx.srv_pid = spid;
    wctx.chid = ch;
    wctx.target_reqs = 3U;
    pthread_t wth;
    ASSERT_TRUE(pthread_create(&wth, NULL, pulse_and_err_worker, &wctx) == 0, "spawn worker");

    for (uint32_t k = 0; k < 3U; k++) {
        ASSERT_TRUE(qtg_shim_msg_send_pulse(cpid, 1U, coid, 30, QTG_SHIM_PULSE_CODE_PING, k) == 0, "interleaved pulse");
    }
    char big_payload[sizeof(qtg_ipc_request_t) + 16U];
    memset(big_payload, 0x5A, sizeof(big_payload));
    qtg_ipc_reply_t rbuf;
    errno = 0;
    int rc_big = qtg_shim_msg_send(cpid, 1U, coid, big_payload, sizeof(big_payload), &rbuf, sizeof(rbuf), 500U);
    ASSERT_TRUE(rc_big == -1 && errno == EMSGSIZE, "oversized payload rejected via srcmsglen with EMSGSIZE");

    qtg_ipc_request_t bad_req;
    memset(&bad_req, 0, sizeof(bad_req));
    bad_req.type = QTG_MSG_TYPE_STATUS_QUERY;
    errno = 0;
    int rc_bad = qtg_shim_msg_send(cpid, 1U, coid, &bad_req, sizeof(bad_req), &rbuf, sizeof(rbuf), 500U);
    ASSERT_TRUE(rc_bad == -1 && errno == EACCES, "MsgError(EACCES) propagated exact errno to sender");

    for (uint32_t seq = 1U; seq <= 3U; seq++) {
        if (seq <= 2U) {
            ASSERT_TRUE(qtg_shim_msg_send_pulse(cpid, 1U, coid, 30, QTG_SHIM_PULSE_CODE_PING, 100U + seq) == 0, "mid pulse");
        }
        qtg_ipc_request_t ok_req;
        memset(&ok_req, 0, sizeof(ok_req));
        ok_req.type = QTG_MSG_TYPE_ACTUATOR_CMD;
        ok_req.seq = seq;
        memset(&rbuf, 0, sizeof(rbuf));
        ASSERT_TRUE(qtg_shim_msg_send(cpid, 1U, coid, &ok_req, sizeof(ok_req), &rbuf, sizeof(rbuf), 500U) == 0, "valid req");
        ASSERT_TRUE(rbuf.seq == seq, "reply seq matched");
    }

    pthread_join(wth, NULL);
    ASSERT_TRUE(wctx.failed == 0 && wctx.handled == 3U && wctx.pulses_seen == 5U &&
                wctx.bad_len_seen == 1U && wctx.bad_type_seen == 1U,
                "all 3 counted requests completed despite 5 pulses + bad len + bad type");
    qtg_shim_connect_detach(coid);
    qtg_shim_shutdown();
}

static void test_aid_cap_ready_only_client_and_separate_ceiling_flag(void) {
    /* Client has ONLY THREADY (no THRUNNING) priority 120, server runs at THRUNNING priority 63:
     * 1) evidence_source MUST downgrade to OBSERVED_KERNEL_STATE (NOT OBSERVED_KERNEL_THRUNNING!)
     * 2) server proc must record observed_ceiling_cap=true WITHOUT mutating has_aid_priority=false! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv base 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 150ULL; ev.timestamp_ns = 150ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli ready 120");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "smsg 120");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv run 63");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze aid ready-only cli");
    ASSERT_TRUE(rep->inversion_count == 1U && rep->inversions[0].kind == QTG_INV_AID_PRIORITY_CAP, "aid cap detected");
    ASSERT_TRUE(strcmp(rep->inversions[0].evidence_source, "OBSERVED_KERNEL_STATE") == 0,
                "READY-only client must downgrade AID cap evidence to OBSERVED_KERNEL_STATE");
    bool found_srv = false;
    for (size_t i = 0; i < rep->proc_count; i++) {
        if (rep->procs[i].pid == 20U) {
            found_srv = true;
            ASSERT_TRUE(rep->procs[i].observed_ceiling_cap == true, "observed_ceiling_cap recorded");
            ASSERT_TRUE(rep->procs[i].has_aid_priority == true,
                        "unmarked kernel ceiling observation must not falsely assert ability non-ownership");
            ASSERT_TRUE(rep->procs[i].prio_ceiling == 255U,
                        "unmarked kernel ceiling observation must not overwrite configured prio_ceiling metadata");
        }
    }
    ASSERT_TRUE(found_srv, "server proc present");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_get_edge_replaces_stale_chid_and_id_kind(void) {
    /* Request 1 uses fixed-prio ch:1, replies; Request 2 between same threads has chid==0!
     * Edge MUST clear stale ch:1 -> chid=0, id_kind=QTG_ID_KIND_NONE (no false FIXED_PRIORITY_CHANNEL)! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_CH_FLAGS;
    ev.is_combine = true; ev.word_count = 3U;
    ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = QTG_CHF_FIXED_PRIORITY;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "ch:1 fixed");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req1 ch:1");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
    ev.is_combine = true; ev.word_count = 5U;
    ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 1U; ev.words[4] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "reply1");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 0U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req2 chid:0");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze stale edge clear");
    ASSERT_TRUE(rep->edge_count == 1U, "single edge updated");
    ASSERT_TRUE(rep->edges[0].chid == 0U && rep->edges[0].id_kind == QTG_ID_KIND_NONE,
                "stale ch:1 cleared to chid=0, id_kind=QTG_ID_KIND_NONE");
    uint32_t srv_eff = 0U;
    for (size_t i = 0; i < rep->thread_count; i++) {
        if (rep->threads[i].pid == 20U && rep->threads[i].tid == 1U) srv_eff = rep->threads[i].effective_priority;
    }
    ASSERT_TRUE(srv_eff == 50U, "cleared edge no longer retains stale fixed-priority channel attribution");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_traceprinter_proc_name_dropped_ignored_and_msg_error_rtt(void) {
    /* Process literally named MY_DROPPED_SVC MUST NOT count as dropped buffer,
     * while COMM :MSG_ERROR cleanly terminates an IPC Send->Reply RTT measurement! */
    const char *tp =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000100 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:50 name:MY_DROPPED_BUFFER_SVC\n"
        "t:0x00000200 CPU:00 THREAD  :THREADY pid:50 tid:1 priority:40\n"
        "t:0x00000500 CPU:00 THREAD  :THRUNNING pid:50 tid:1 priority:40\n"
        "t:0x00001000 CPU:00 COMM    :SND_MESSAGE rcvid:0x00000005 pid:60\n"
        "t:0x00003000 CPU:00 COMM    :MSG_ERROR tid:1 pid:50\n";
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp, strlen(tp), &tr, err, sizeof(err)) == 0, "parse tp msg_error");
    ASSERT_TRUE(tr.dropped_buffer_events == 0ULL, "DROPPED inside PROCCREATE_NAME must NOT count as buffer drop");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze tp msg_error");
    ASSERT_TRUE(rep->sla.passed, "benign DROPPED process name + MSG_ERROR trace passes SLA");
    ASSERT_TRUE(rep->ipc_sample_count == 1ULL && rep->ipc_rtt_max_ns == 0x2000ULL,
                "COMM :MSG_ERROR closes IPC Send->Reply RTT accurately");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_threaded_demo_scenarios_and_snap_bounds(void) {
    /* Verify upgraded threaded demo error propagation returns 0 on healthy & deadlock,
     * and production qtg_sensor_snap_read cleanly handles negative/EOF offsets. */
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_HEALTHY, "out/test_thr_healthy.kev", 4U) == 0,
                "threaded healthy scenario succeeds with checked replies");
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_DEADLOCK, "out/test_thr_deadlock.kev", 1U) == 0,
                "threaded deadlock scenario handles ETIMEDOUT cleanly");
    qtg_sensor_snap_t s;
    memset(&s, 0, sizeof(s));
    uint32_t cnt = 0U;
    int64_t neg_off = -5;
    char buf[64] = {0};
    ASSERT_TRUE(qtg_sensor_snap_read(&s, &neg_off, &cnt, buf, sizeof(buf)) == 0U,
                "negative offset returns 0 bytes safely");
    ASSERT_TRUE(qtg_sensor_snap_read(NULL, &neg_off, &cnt, buf, sizeof(buf)) == 0U,
                "null snapshot returns 0 bytes safely");
}

static void test_traceprinter_32bit_wrap_control_time_and_strict_fields(void) {
    /* 1. Explicit CONTROL :TIME msb:0x1 across 32-bit wraparound -> exact 0x2000 cycles, NO double increment! */
    const char *tp_msb =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0xFFFFF000 CPU:00 THREAD  :THREADY pid:50 tid:1 priority:40\n"
        "t:0x00000100 CPU:00 CONTROL :TIME msb:0x1\n"
        "t:0x00001000 CPU:00 THREAD  :THRUNNING pid:50 tid:1 priority:40\n";
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_msb, strlen(tp_msb), &tr, err, sizeof(err)) == 0, "parse 32-bit CONTROL :TIME wrap");
    ASSERT_TRUE(!tr.parser_incomplete && tr.count == 2U, "two thread events preserved cleanly");
    ASSERT_TRUE(tr.events[1].timestamp_cycles == 0x100001000ULL, "exact 64-bit cycle timestamp (no double msb bump)");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze 32-bit CONTROL :TIME wrap");
    ASSERT_TRUE(rep->dispatch_sample_count == 1ULL && rep->dispatch_max_ns == 0x2000ULL,
                "dispatch latency across 32-bit CONTROL :TIME wrap is exact 0x2000 ns");
    qtg_trace_free(&tr);

    /* 2. Implicit 32-bit wraparound without CONTROL :TIME + untimestamped generic CONTROL vs exact BUFFER_DROP */
    const char *tp_wrap =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "CONTROL info summary=ok\n"
        "t:0xFFFFF800 CPU:00 THREAD  :THREADY pid:50 tid:1 priority:40\n"
        "t:0x00000800 CPU:00 THREAD  :THRUNNING pid:50 tid:1 priority:40\n";
    qtg_trace_init(&tr);
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_wrap, strlen(tp_wrap), &tr, err, sizeof(err)) == 0, "parse implicit 32-bit wrap");
    ASSERT_TRUE(tr.dropped_buffer_events == 0ULL, "generic untimestamped CONTROL info must NOT count as drop");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze implicit wrap");
    ASSERT_TRUE(rep->dispatch_sample_count == 1ULL && rep->dispatch_max_ns == 0x1000ULL,
                "implicit 32-bit wrap yields exact 0x1000 ns dispatch latency");
    qtg_trace_free(&tr);

    const char *tp_drop =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "BUFFER_DROP count:2\n"
        "t:0x00001000 CPU:00 THREAD  :THRUNNING pid:50 tid:1 priority:40\n";
    qtg_trace_init(&tr);
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_drop, strlen(tp_drop), &tr, err, sizeof(err)) == 0, "parse exact BUFFER_DROP");
    ASSERT_TRUE(tr.dropped_buffer_events == 2ULL, "exact BUFFER_DROP count:2 recorded");
    qtg_trace_free(&tr);

    /* 3. Strict fail-closed validation on malformed hex timestamp & missing required IDs */
    const char *bad_lines[] = {
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0xZZZ CPU:00 THREAD :THRUNNING pid:1 tid:1 priority:10\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 THREAD :THRUNNING pid:1 priority:10\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 COMM :REC_MESSAGE pid:1\n",
    };
    for (size_t i = 0; i < sizeof(bad_lines) / sizeof(bad_lines[0]); i++) {
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_traceprinter_read_buffer(bad_lines[i], strlen(bad_lines[i]), &tr, err, sizeof(err)) != 0,
                    "malformed traceprinter line rejected");
        ASSERT_TRUE(tr.parser_incomplete, "malformed traceprinter sets parser_incomplete");
        qtg_trace_free(&tr);
    }

    /* 4. Extended 6-word SND_MESSAGE with rcvid:5 and NO chid: must NOT substitute rcvid into chid slot! */
    const char *tp_ext_no_chid =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00001000 CPU:00 COMM :SND_MESSAGE rcvid:5 pid:20 cpid:10 ctid:1 stid:1 prio:50\n";
    qtg_trace_init(&tr);
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_ext_no_chid, strlen(tp_ext_no_chid), &tr, err, sizeof(err)) == 0,
                "parse extended SND_MESSAGE without chid");
    ASSERT_TRUE(tr.count == 1U && tr.events[0].is_combine && tr.events[0].words[0] == 0U,
                "extended SND_MESSAGE without chid keeps words[0]==0 (never substitutes rcvid:5)");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze extended SND_MESSAGE without chid");
    ASSERT_TRUE(rep->edge_count == 1U && rep->edges[0].chid == 0U && rep->edges[0].id_kind == QTG_ID_KIND_NONE,
                "missing chid stays chid=0, id_kind=QTG_ID_KIND_NONE");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_modeled_client_not_labeled_comm_word(void) {
    /* Client has NO kernel priority and NO COMM priority word (words[5]==0 -> default modeled prio 10).
     * Server runs at THRUNNING prio 2, preempted by THRUNNING prio 5 -> MUST be labeled +MODELED_CLIENT, NEVER +COMM_WORD! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 0U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "smsg without comm prio");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 150ULL; ev.timestamp_ns = 150ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 2U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv run 2");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 2U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready 2");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 5U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "preemptor run 5");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze modeled client");
    ASSERT_TRUE(rep->inversion_count == 1U, "modeled client inversion recorded");
    ASSERT_TRUE(strstr(rep->inversions[0].evidence_source, "MODELED_CLIENT") != NULL &&
                strstr(rep->inversions[0].evidence_source, "COMM_WORD") == NULL,
                "default modeled client must be labeled MODELED_CLIENT, never COMM_WORD");

    /* Contrast: when COMM SMSG actually supplies words[5]==50, label IS +COMM_WORD! */
    tr.events[0].words[5] = 50U;
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze comm-word client");
    ASSERT_TRUE(rep->inversion_count == 1U, "comm-word inversion recorded");
    ASSERT_TRUE(strstr(rep->inversions[0].evidence_source, "COMM_WORD") != NULL &&
                strstr(rep->inversions[0].evidence_source, "MODELED_CLIENT") == NULL,
                "explicit COMM priority word labeled COMM_WORD");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_thsend_preserves_chid_kind_and_pulse_storm_rc(void) {
    /* 1. Threaded pulse-storm scenario checks every send/receive return value and succeeds cleanly. */
    ASSERT_TRUE(qtg_run_demo_scenario(QTG_SCEN_PULSE_STORM, "out/test_thr_pulse_storm.kev", 4U) == 0,
                "threaded pulse-storm succeeds with checked send/receive return values");

    /* 2. THSEND closing-edge inference is STRICTLY REQUIRED to close an unresolved intra-process
     *    combine SMSG (explicit_srv_tid=0) and preserves QTG_ID_KIND_CHID (never hardcodes RCVID)! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    /* A (10:1) sends to B (10:2) on chid 7 with explicit stid=2 -> edge 10:1 -> 10:2 (ch:7) active. */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 7U; ev.words[1] = 10U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 2U; ev.words[5] = 40U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "A->B ch:7");

    /* B (10:2) sends back to pid 10 on chid 9 with stid=0 (unresolved -> NO edge activated yet!) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 9U; ev.words[1] = 10U; ev.words[2] = 10U; ev.words[3] = 2U; ev.words[4] = 0U; ev.words[5] = 40U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "B->pid10 unresolved ch:9");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze before THSEND");
    ASSERT_TRUE(rep->cycle_count == 0U, "before THSEND, unresolved B->pid10 SMSG must NOT close cycle");

    /* Now B (10:2) emits THSEND -> closing-edge inference closes 10:2 -> 10:1 preserving ch:9 & CHID! */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_SEND;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 2U; ev.words[2] = 40U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "B THSEND closes cycle");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze after THSEND");
    ASSERT_TRUE(rep->cycle_count == 1U && rep->cycles[0].length == 2U, "THSEND closes 2-node intra-pid cycle");
    ASSERT_TRUE(rep->cycles[0].id_kinds[0] == QTG_ID_KIND_CHID && rep->cycles[0].id_kinds[1] == QTG_ID_KIND_CHID &&
                ((rep->cycles[0].chids[0] == 7U && rep->cycles[0].chids[1] == 9U) ||
                 (rep->cycles[0].chids[0] == 9U && rep->cycles[0].chids[1] == 7U)),
                "THSEND closing-edge preserves QTG_ID_KIND_CHID and chid=9 rather than hardcoding RCVID");

    /* 3. EXACT directed endpoint tuples: every stored wait-for edge must keep the precise
     *    (from_pid, from_tid, to_pid, to_tid, chid, id_kind) tuple, so a swapped TID or a
     *    mis-assigned channel on the THSEND closing edge fails loudly instead of silently
     *    forming a plausible-looking cycle. */
    ASSERT_TRUE(rep->edge_count == 2U, "exactly 2 directed edges recorded (explicit ch:7 + THSEND ch:9)");
    bool edge_a_to_b = false;
    bool edge_b_to_a = false;
    for (size_t i = 0; i < rep->edge_count; i++) {
        const qtg_wait_edge_t *e = &rep->edges[i];
        if (e->from_pid == 10U && e->from_tid == 1U && e->to_pid == 10U && e->to_tid == 2U) {
            /* A(10:1) -> B(10:2) keeps the EXPLICIT channel 7 and CHID provenance. */
            ASSERT_TRUE(e->chid == 7U && e->id_kind == QTG_ID_KIND_CHID,
                        "edge 10:1 -> 10:2 must be (chid=7, id_kind=CHID)");
            edge_a_to_b = true;
        } else if (e->from_pid == 10U && e->from_tid == 2U && e->to_pid == 10U && e->to_tid == 1U) {
            /* B(10:2) -> A(10:1) is the THSEND-inferred closing edge: channel 9, never swapped. */
            ASSERT_TRUE(e->chid == 9U && e->id_kind == QTG_ID_KIND_CHID,
                        "THSEND edge 10:2 -> 10:1 must be (chid=9, id_kind=CHID)");
            edge_b_to_a = true;
        } else {
            ASSERT_TRUE(false, "unexpected extra/reversed wait-for edge tuple");
        }
    }
    ASSERT_TRUE(edge_a_to_b && edge_b_to_a, "both exact directed endpoint tuples present");

    /* Cycle nodes carry the SAME per-segment (from_tid, chid, id_kind) tuples. */
    bool seg_a_to_b = false;
    bool seg_b_to_a = false;
    for (uint32_t k = 0; k < rep->cycles[0].length; k++) {
        uint32_t nk = (k + 1U) % rep->cycles[0].length;
        uint32_t fp = rep->cycles[0].pids[k], ft = rep->cycles[0].tids[k];
        uint32_t tp = rep->cycles[0].pids[nk], tt = rep->cycles[0].tids[nk];
        uint32_t ch = rep->cycles[0].chids[k];
        uint8_t ik = rep->cycles[0].id_kinds[k];
        if (fp == 10U && ft == 1U && tp == 10U && tt == 2U) {
            ASSERT_TRUE(ch == 7U && ik == QTG_ID_KIND_CHID, "cycle segment 10:1 -> 10:2 must carry chid=7/CHID");
            seg_a_to_b = true;
        } else if (fp == 10U && ft == 2U && tp == 10U && tt == 1U) {
            ASSERT_TRUE(ch == 9U && ik == QTG_ID_KIND_CHID, "cycle segment 10:2 -> 10:1 must carry chid=9/CHID");
            seg_b_to_a = true;
        } else {
            ASSERT_TRUE(false, "cycle contains an unexpected (swapped) directed segment");
        }
    }
    ASSERT_TRUE(seg_a_to_b && seg_b_to_a, "cycle nodes expose both exact directed segments");

    free(rep);
    qtg_trace_free(&tr);
}

static void test_threceive_retained_prio63_preserves_base_priority(void) {
    /* Real QNX OS 8.0 procnto-smp-instr retains inherited priority (63) into THRECEIVE after MsgReply.
     * Verify base_priority stays 12 across iterations so iteration 2 preemption is still PROCMGR_AID_PRIORITY_CAP! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    /* Server starts at unboosted base prio 12 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv base 12");

    /* Client runs at prio 120 */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 150ULL; ev.timestamp_ns = 150ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli run 120");

    /* Iter 1: SMSG -> server capped at 63 -> REPLY -> THRECEIVE still at 63! */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "iter1 smsg");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "iter1 srv 63");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
    ev.is_combine = true; ev.word_count = 5U;
    ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 1U; ev.words[4] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "iter1 reply");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 350ULL; ev.timestamp_ns = 350ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RECEIVE;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "iter1 THRECEIVE retained prio 63");

    /* Iter 2: SMSG -> server capped at 63 -> preempted by bg prio 80 -> MUST still be PROCMGR_AID_PRIORITY_CAP! */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 400ULL; ev.timestamp_ns = 400ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "iter2 smsg");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 450ULL; ev.timestamp_ns = 450ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "iter2 srv 63");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 500ULL; ev.timestamp_ns = 500ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "iter2 srv ready 63");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 550ULL; ev.timestamp_ns = 550ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 80U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "iter2 bg preempt 80");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze retained prio 63");
    ASSERT_TRUE(rep->inversion_count == 2U, "both iterations detected");
    ASSERT_TRUE(rep->inversions[0].kind == QTG_INV_AID_PRIORITY_CAP &&
                rep->inversions[1].kind == QTG_INV_AID_PRIORITY_CAP &&
                rep->inversions[1].preemptor_pid == 30U,
                "THRECEIVE retained prio 63 must not clobber base_priority=12 or misclassify iter2 as NO_INHERITANCE");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_aid_cap_preemption_upgrade_no_double_count(void) {
    /* Single request (e->since_ns=200): server runs at 63 -> preempted by bg prio 80 (upgrades record)
     * -> resumes running at 63 on the SAME request -> MUST remain exactly 1 PROCMGR_AID_PRIORITY_CAP (no double-count)! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv base 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 150ULL; ev.timestamp_ns = 150ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli run 120");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "smsg at 200");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv run 63 before preempt");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 280ULL; ev.timestamp_ns = 280ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready 63");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 80U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "bg preempt 80 at 300");

    /* Server resumes at prio 63 on the SAME active request -> MUST NOT duplicate! */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 700ULL; ev.timestamp_ns = 700ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv resume 63 at 700");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze no double count");
    ASSERT_TRUE(rep->inversion_count == 1U, "single capped+preempted request must produce exactly 1 AID-cap record");
    ASSERT_TRUE(rep->inversions[0].kind == QTG_INV_AID_PRIORITY_CAP &&
                rep->inversions[0].preemptor_pid == 30U &&
                rep->inversions[0].duration_ns == 400ULL &&
                rep->inversions[0].request_since_ns == 200ULL,
                "upgraded record preserves request_since_ns=200 and preemption duration=400ns");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_traceprinter_cpu08_decimal_cpu64_reject_and_strict_kv(void) {
    /* 1. Zero-padded decimal CPU:08 and CPU:09 MUST parse as CPUs 8 and 9 (NOT octal 0!). */
    const char *tp_ok =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 16\n"
        "t:0x00001000 CPU:08 THREAD :THREADY pid:50 tid:1 priority:40\n"
        "t:0x00002000 CPU:09 THREAD :THRUNNING pid:50 tid:1 priority:40\n";
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_ok, strlen(tp_ok), &tr, err, sizeof(err)) == 0, "parse CPU:08/09");
    ASSERT_TRUE(tr.count == 2U && tr.events[0].cpu == 8U && tr.events[1].cpu == 9U,
                "CPU:08 and CPU:09 decoded as decimal 8 and 9");
    qtg_trace_free(&tr);

    /* 2. Reject CPU>=64, non-hex t: prefix, trailing kv garbage, and malformed CONTROL :TIME msb */
    const char *bad_cases[] = {
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:64 THREAD :THRUNNING pid:1 tid:1 priority:10\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:1234 CPU:00 THREAD :THRUNNING pid:1 tid:1 priority:10\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 THREAD :THRUNNING pid:12abc tid:1 priority:10\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 CONTROL :TIME msb:bad\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nBUFFER_DROP count:bad\n",
    };
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_traceprinter_read_buffer(bad_cases[i], strlen(bad_cases[i]), &tr, err, sizeof(err)) != 0,
                    "malformed traceprinter input rejected");
        ASSERT_TRUE(tr.parser_incomplete, "rejected input sets parser_incomplete");
        qtg_trace_free(&tr);
    }
}

static void test_aid_cap_double_preemption_accumulates_and_midrun_first_sample63(void) {
    /* (a) Single request capped at 63 preempted TWICE (300ns + 250ns) -> 1 cap record, preempt_count=2, duration=550ns! */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv base 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 150ULL; ev.timestamp_ns = 150ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli run 120");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "smsg at 200");

    /* First preemption: bg 80 runs 300..600 (300ns) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv 63 #1");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 280ULL; ev.timestamp_ns = 280ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready #1");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 80U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "bg preempt #1");

    /* Second preemption during SAME request: srv runs 600..650, then bg runs 700..950 (250ns) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 600ULL; ev.timestamp_ns = 600ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv 63 #2");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 650ULL; ev.timestamp_ns = 650ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready #2");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 700ULL; ev.timestamp_ns = 700ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 80U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "bg preempt #2");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 950ULL; ev.timestamp_ns = 950ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv finish 63");

    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze double preemption");
    ASSERT_TRUE(rep->inversion_count == 1U, "double preemption in same request produces exactly 1 AID-cap record");
    ASSERT_TRUE(rep->inversions[0].preempt_count == 2U && rep->inversions[0].duration_ns == 550ULL &&
                rep->inversions[0].request_since_ns == 200ULL,
                "accumulated preempt_count=2, duration=550ns, request_since_ns=200");
    qtg_trace_free(&tr);

    /* (b) Mid-run capture: server has NO pre-IPC sample; very first sample is in-service prio 63 -> MUST still detect cap! */
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "midrun cli 120");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "midrun smsg");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "midrun srv first sample at 63 in-service");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze midrun cap");
    ASSERT_TRUE(rep->inversion_count == 1U && rep->inversions[0].kind == QTG_INV_AID_PRIORITY_CAP,
                "mid-run in-service first sample at 63 must not poison base_priority or suppress AID-cap");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_channel_table_overflow_fails_closed(void) {
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    qtg_event_t ev;
    for (uint32_t i = 1U; i <= (uint32_t)QTG_MAX_CHANNELS + 5U; i++) {
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = (uint64_t)i * 10ULL;
        ev.timestamp_ns = (uint64_t)i * 10ULL;
        ev.event_class = QTG_CLASS_SYSTEM;
        ev.event_id = QTG_SYS_CH_FLAGS;
        ev.is_combine = true;
        ev.word_count = 3U;
        ev.words[0] = 100U;
        ev.words[1] = i;
        ev.words[2] = QTG_CHF_UNBLOCK;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "push ch_flags");
    }
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze ch overflow");
    ASSERT_TRUE(rep->overflow_channels == 5U && rep->analysis_incomplete && !rep->sla.passed,
                "channel table overflow increments overflow_channels and fails SLA closed");
    free(rep);
    qtg_trace_free(&tr);
}

static void test_traceprinter_strict_opt_fields_cpu_pos_and_chid_only_smsg(void) {
    const char *bad_cases[] = {
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 THREAD :THRUNNING pid:1 tid:1 priority:12abc\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 COMM :SND_MESSAGE chid:1 pid:20 cpid:bad\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 COMM :SND_MESSAGE chid:3 pid:20\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 garbage CPU:00 THREAD :THRUNNING pid:1 tid:1 priority:10\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 PROCESS :PROCCREATE_NAME ppid:bad pid:10 name:a\n",
    };
    qtg_trace_t tr;
    char err[128];
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_traceprinter_read_buffer(bad_cases[i], strlen(bad_cases[i]), &tr, err, sizeof(err)) != 0,
                    "strict optional-field/CPU-pos/CHID-only-SMSG case rejected");
        ASSERT_TRUE(tr.parser_incomplete, "rejected case sets parser_incomplete");
        qtg_trace_free(&tr);
    }
    /* Unknown SND_PULSE_* suffix is NOT matched as SND_PULSE */
    const char *tp_bogus =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "t:0x1000 CPU:00 COMM :SND_PULSE_BOGUS scoid:1 pid:20\n";
    qtg_trace_init(&tr);
    err[0] = '\0';
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_bogus, strlen(tp_bogus), &tr, err, sizeof(err)) == 0 && tr.count == 0U,
                "unknown SND_PULSE_BOGUS ignored instead of prefix-matched");
    qtg_trace_free(&tr);
}

/* Minimal complete binary .kev ASCII metadata header (endianness, clock, CPU count and syspage
 * length are all mandatory, so every fixture that must reach the event decoder uses this text). */
static const char *qtg_test_kev_hdr(void) {
    return "TRACE_HEADER_BEGIN::\n"
           "TRACE_LITTLE_ENDIAN:: TRUE\n"
           "TRACE_CYCLES_PER_SEC:: 1000000000\n"
           "TRACE_CPU_NUM:: 2\n"
           "TRACE_SYSPAGE_LEN:: 0\n"
           "TRACE_HEADER_END::\n";
}

/* Lay out `<header text>` + NUL padding to a 16-byte boundary + raw 4-word trace slots. */
static size_t qtg_test_build_kev(const char *hdr_text, const uint32_t *slots, size_t slot_words,
                                 uint8_t *out, size_t out_cap) {
    if (!hdr_text || !slots || !out) return 0U;
    size_t hlen = strlen(hdr_text);
    size_t payload = slot_words * sizeof(uint32_t);
    size_t off = (hlen + 15U) & ~(size_t)15U;
    if (off + payload > out_cap) return 0U;
    memset(out, 0, out_cap);
    memcpy(out, hdr_text, hlen);
    memcpy(out + off, slots, payload);
    return off + payload;
}

static void test_traceprinter_duplicates_conflicts_opaque_name_and_combine_id(void) {
    /* 1. Reject conflicting aliases, duplicate keys, invalid endian/clock conflicts,
     *    IDs inside opaque name: payload, and arbitrary unrecognized text! */
    const char *bad_cases[] = {
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 THREAD :THRUNNING pid:1 tid:1 priority:40 prio:bad\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 THREAD :THRUNNING pid:1 tid:1 priority:40 prio:50\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 THREAD :THRUNNING pid:1 pid:2 tid:1 priority:40\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 CONTROL :TIME msb:1 lsb(offset):2 lsb:3\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 name:evil pid:99\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1000 CPU:00 PROCESS :PROCTHREAD_NAME pid:10 name:evil tid:5\n",
        "TRACE_LITTLE_ENDIAN:: MAYBE\nTRACE_CYCLES_PER_SEC:: 1000000000\n",
        "TRACE_LITTLE_ENDIAN:: TRUE\nTRACE_BIG_ENDIAN:: TRUE\nTRACE_CYCLES_PER_SEC:: 1000000000\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nTRACE_CYCLES_PER_SEC:: 2000000000\n",
        "hello world this is not a QNX trace file\n",
    };
    qtg_trace_t tr;
    char err[256];
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_traceprinter_read_buffer(bad_cases[i], strlen(bad_cases[i]), &tr, err, sizeof(err)) != 0,
                    "duplicate/conflicting/opaque-name/header-conflict/unrecognized text rejected");
        ASSERT_TRUE(tr.parser_incomplete, "rejected text sets parser_incomplete");
        qtg_trace_free(&tr);
    }

    /* 2. Valid PROCCREATE_NAME with 'pid:99' inside opaque name payload parses real pid=42 cleanly! */
    const char *tp_opaque =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "t:0x1000 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:42 name:svc_with pid:99\n";
    qtg_trace_init(&tr);
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_opaque, strlen(tp_opaque), &tr, err, sizeof(err)) == 0,
                "opaque name containing pid:99 parses real pid=42");
    ASSERT_TRUE(tr.count == 1U && tr.events[0].words[1] == 42U, "real pid=42 preserved, name stays opaque");
    qtg_trace_free(&tr);

    /* 3. Binary .kev combine reassembly: independently mutate BOTH the QTG_STRUCT_CC and the
     *    QTG_STRUCT_CE class/ID fields (including cross-CPU mismatches) while keeping valid
     *    interleaving controls, so every corruption path is exercised separately. */
    uint32_t cb_comm      = QTG_HDR_MAKE(QTG_STRUCT_CB, 0U, QTG_CLASS_COMM, QTG_COMM_SMSG);
    uint32_t cc_comm      = QTG_HDR_MAKE(QTG_STRUCT_CC, 0U, QTG_CLASS_COMM, QTG_COMM_SMSG);
    uint32_t ce_comm      = QTG_HDR_MAKE(QTG_STRUCT_CE, 0U, QTG_CLASS_COMM, QTG_COMM_SMSG);
    uint32_t cc_bad_class = QTG_HDR_MAKE(QTG_STRUCT_CC, 0U, QTG_CLASS_PR_TH, QTG_TH_RUNNING);
    uint32_t cc_bad_ev    = QTG_HDR_MAKE(QTG_STRUCT_CC, 0U, QTG_CLASS_COMM, QTG_COMM_RMSG);
    uint32_t ce_bad_class = QTG_HDR_MAKE(QTG_STRUCT_CE, 0U, QTG_CLASS_PR_TH, QTG_TH_RUNNING);
    uint32_t ce_bad_ev    = QTG_HDR_MAKE(QTG_STRUCT_CE, 0U, QTG_CLASS_COMM, QTG_COMM_REPLY);
    uint32_t cc_cpu1      = QTG_HDR_MAKE(QTG_STRUCT_CC, 1U, QTG_CLASS_COMM, QTG_COMM_SMSG);
    uint32_t ce_cpu1      = QTG_HDR_MAKE(QTG_STRUCT_CE, 1U, QTG_CLASS_COMM, QTG_COMM_SMSG);

    /* CC class mutation, CC event mutation, CE class mutation, CE event mutation, and the
     * cross-CPU CC/CE variants (a combine never spans CPUs). */
    const uint32_t bad_slots_cc_class[12] = { cb_comm, 100U, 1U, 2U, cc_bad_class, 100U, 3U, 4U, ce_comm, 100U, 5U, 6U };
    const uint32_t bad_slots_cc_ev[12]    = { cb_comm, 100U, 1U, 2U, cc_bad_ev,    100U, 3U, 4U, ce_comm, 100U, 5U, 6U };
    const uint32_t bad_slots_ce_class[12] = { cb_comm, 100U, 1U, 2U, cc_comm,     100U, 3U, 4U, ce_bad_class, 100U, 5U, 6U };
    const uint32_t bad_slots_ce_ev[12]    = { cb_comm, 100U, 1U, 2U, cc_comm,     100U, 3U, 4U, ce_bad_ev,    100U, 5U, 6U };
    const uint32_t bad_slots_cc_cpu[12]   = { cb_comm, 100U, 1U, 2U, cc_cpu1,     100U, 3U, 4U, ce_cpu1,      100U, 5U, 6U };
    const uint32_t bad_slots_ce_cpu[12]   = { cb_comm, 100U, 1U, 2U, cc_comm,     100U, 3U, 4U, ce_cpu1,      100U, 5U, 6U };

    const struct {
        const uint32_t *words;
        size_t          nwords;
        const char     *label;
    } combine_cases[] = {
        { bad_slots_cc_class, 12U, "CC class mismatch rejected fail-closed" },
        { bad_slots_cc_ev,    12U, "CC event-ID mismatch rejected fail-closed" },
        { bad_slots_ce_class, 12U, "CE class mismatch rejected fail-closed" },
        { bad_slots_ce_ev,    12U, "CE event-ID mismatch rejected fail-closed" },
        { bad_slots_cc_cpu,   12U, "cross-CPU CC rejected fail-closed" },
        { bad_slots_ce_cpu,   12U, "cross-CPU CE rejected fail-closed" },
    };
    for (size_t i = 0; i < sizeof(combine_cases) / sizeof(combine_cases[0]); i++) {
        uint8_t cbuf[512];
        size_t clen = qtg_test_build_kev(qtg_test_kev_hdr(), combine_cases[i].words,
                                         combine_cases[i].nwords, cbuf, sizeof(cbuf));
        ASSERT_TRUE(clen > 0U, "combine fixture buffer built");
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_kev_read_buffer(cbuf, clen, &tr, err, sizeof(err)) != 0 && tr.parser_incomplete,
                    combine_cases[i].label);
        qtg_trace_free(&tr);
    }

    /* Valid interleaving control: an intact CB/CC/CE triple on ONE CPU still reassembles the
     * full 6-word combine (proving the rejections above are not blanket failures). */
    const uint32_t good_slots[12] = { cb_comm, 100U, 1U, 2U, cc_comm, 100U, 3U, 4U, ce_comm, 100U, 5U, 6U };
    uint8_t gbuf[512];
    size_t glen = qtg_test_build_kev(qtg_test_kev_hdr(), good_slots, 12U, gbuf, sizeof(gbuf));
    ASSERT_TRUE(glen > 0U, "valid combine fixture buffer built");
    qtg_trace_init(&tr);
    err[0] = '\0';
    ASSERT_TRUE(qtg_kev_read_buffer(gbuf, glen, &tr, err, sizeof(err)) == 0, "intact combine triple accepted");
    ASSERT_TRUE(!tr.parser_incomplete && tr.count == 1U && tr.events[0].word_count == 6U &&
                tr.combine_events_reassembled == 1U,
                "intact combine triple reassembles into exactly 1 event with 6 payload words");
    qtg_trace_free(&tr);
}

static void test_midrun_retained_prio63_threceive_and_fixed_prio_aid_exclusion(void) {
    qtg_event_t ev;
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");

    /* (a) Mid-run capture with an INITIAL retained THRECEIVE(63) that arrives BEFORE any observed
     *     service: a retained 63 must never seed base_priority, so the very first AID-cap episode
     *     is still detected and labeled +BASE_UNOBSERVED. */
    qtg_trace_t tr;
    qtg_trace_init(&tr);

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 50ULL; ev.timestamp_ns = 50ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RECEIVE;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "pre-service retained THRECEIVE 63");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 1U; ev.words[2] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "cli 120");

    /* Req 1: SMSG at 200 -> srv first sample at 63 -> REPLY at 300 -> THRECEIVE at 63 (no active edge!) */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req1 smsg");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req1 srv 63");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
    ev.is_combine = true; ev.word_count = 5U;
    ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 1U; ev.words[4] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req1 reply");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 350ULL; ev.timestamp_ns = 350ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RECEIVE;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req1 post-reply THRECEIVE at retained 63");

    /* Req 2 at 400 -> srv runs at 63 -> MUST STILL be caught as AID_CAP (+BASE_UNOBSERVED)! */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 400ULL; ev.timestamp_ns = 400ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req2 smsg");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 450ULL; ev.timestamp_ns = 450ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req2 srv 63");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 460ULL; ev.timestamp_ns = 460ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
    ev.is_combine = true; ev.word_count = 5U;
    ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 1U; ev.words[4] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req2 reply");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze midrun retained THRECEIVE");
    ASSERT_TRUE(rep->inversion_count == 2U, "both Req1 and Req2 caught after post-IPC retained-63 THRECEIVE");
    ASSERT_TRUE(rep->inversions[0].kind == QTG_INV_AID_PRIORITY_CAP &&
                rep->inversions[1].kind == QTG_INV_AID_PRIORITY_CAP &&
                strstr(rep->inversions[1].evidence_source, "+BASE_UNOBSERVED") != NULL,
                "mid-run unobserved base labeled +BASE_UNOBSERVED and never suppressed");
    ASSERT_TRUE(strstr(rep->inversions[0].evidence_source, "+BASE_UNOBSERVED") != NULL,
                "pre-service retained THRECEIVE(63) never seeds base_priority -> first cap IS +BASE_UNOBSERVED");
    ASSERT_TRUE(rep->inversions[0].server_prio == 63U && rep->inversions[0].server_prio_observed &&
                rep->inversions[0].request_since_ns == 200ULL,
                "first AID-cap keeps observed kernel prio 63 and the exact request timestamp");
    {
        bool found_srv = false;
        for (size_t i = 0; i < rep->thread_count; i++) {
            if (rep->threads[i].pid == 20U && rep->threads[i].tid == 1U) {
                ASSERT_TRUE(!rep->threads[i].prio_known, "retained THRECEIVE(63) leaves prio_known == false");
                ASSERT_TRUE(rep->threads[i].base_priority != 63U,
                            "retained THRECEIVE(63) never seeds base_priority == 63");
                found_srv = true;
            }
        }
        ASSERT_TRUE(found_srv, "server 20:1 tracked");
    }
    qtg_trace_free(&tr);

    /* (a2) THREE genuine equal-time SMSG requests (three DISTINCT client threads, no replies in
     *      between): each request is a separate generation/transfer and MUST produce its own
     *      AID-cap record (never merged by equal timestamps), all +BASE_UNOBSERVED. */
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 50ULL; ev.timestamp_ns = 50ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RECEIVE;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "trio: initial retained THRECEIVE 63");

    for (uint32_t tid = 2U; tid <= 4U; tid++) {
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 400ULL; ev.timestamp_ns = 400ULL;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = tid; ev.words[4] = 1U; ev.words[5] = 120U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "trio: equal-time SMSG request");
    }

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 450ULL; ev.timestamp_ns = 450ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "trio: srv observed at capped 63");

    for (uint32_t tid = 2U; tid <= 4U; tid++) {
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 500ULL + (uint64_t)tid * 10ULL;
        ev.timestamp_ns = 500ULL + (uint64_t)tid * 10ULL;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
        ev.is_combine = true; ev.word_count = 5U;
        ev.words[0] = tid; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 1U; ev.words[4] = 1U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "trio: matching reply transfer");
    }

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze three equal-time requests");
    ASSERT_TRUE(rep->inversion_count == 3U, "3 genuine equal-time requests yield 3 distinct AID-cap generations");
    ASSERT_TRUE(rep->edge_count == 3U, "3 distinct client threads create 3 distinct wait-for transfers");
    for (size_t i = 0; i < rep->edge_count; i++) {
        ASSERT_TRUE(rep->edges[i].msg_count == 1ULL && !rep->edges[i].active,
                    "each of the 3 equal-time requests counts exactly ONE transfer and is closed by its reply");
    }
    for (size_t i = 0; i < rep->inversion_count; i++) {
        const qtg_prio_inversion_t *inv = &rep->inversions[i];
        ASSERT_TRUE(inv->kind == QTG_INV_AID_PRIORITY_CAP && inv->request_since_ns == 400ULL &&
                    inv->high_prio == 120U && inv->server_prio == 63U && inv->server_prio_observed,
                    "equal-time cap record keeps exact request time/priorities and observed kernel 63");
        ASSERT_TRUE(strstr(inv->evidence_source, "+BASE_UNOBSERVED") != NULL,
                    "equal-time cap record labeled +BASE_UNOBSERVED");
        for (size_t j = i + 1U; j < rep->inversion_count; j++) {
            ASSERT_TRUE(inv->request_id != rep->inversions[j].request_id,
                        "equal-time requests keep 3 DISTINCT request ids (never merged by timestamp)");
        }
    }
    qtg_trace_free(&tr);

    /* (b) Fixed-priority channel at prio 63 MUST be excluded from PROCMGR_AID_PRIORITY_CAP! */
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 50ULL; ev.timestamp_ns = 50ULL;
    ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_CH_FLAGS;
    ev.is_combine = true; ev.word_count = 3U;
    ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = QTG_CHF_FIXED_PRIORITY;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "fixed ch");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "fixed ch req1");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "fixed ch srv 63");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze fixed ch exclusion");
    ASSERT_TRUE(rep->inversion_count == 0U, "known FIXED_PRIORITY channel excluded from AID_CAP");
    qtg_trace_free(&tr);

    /* (c) THCREATE at priority 63 is a legitimate NON-SERVICE creation sample: it DOES seed
     *     base_priority = 63, so a server that really runs at 63 is never mislabeled as capped. */
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 50ULL; ev.timestamp_ns = 50ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_PR_TH_CREATE_T;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "THCREATE prio 63 seeds base priority");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "thcreate req1");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "thcreate srv 63");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze THCREATE-seeded base priority");
    ASSERT_TRUE(rep->inversion_count == 0U,
                "legitimate THCREATE base_priority=63 suppresses the false AID-cap finding");
    {
        bool found_srv = false;
        for (size_t i = 0; i < rep->thread_count; i++) {
            if (rep->threads[i].pid == 20U && rep->threads[i].tid == 1U) {
                ASSERT_TRUE(rep->threads[i].prio_known && rep->threads[i].base_priority == 63U,
                            "THCREATE at prio 63 legitimately seeds base_priority == 63");
                found_srv = true;
            }
        }
        ASSERT_TRUE(found_srv, "THCREATE-created server thread tracked");
    }
    qtg_trace_free(&tr);

    free(rep);
}

static void test_request_scoped_client_prio_provisional_edge_and_multi_edge_dfs(void) {
    qtg_event_t ev;
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");

    /* (a) REQUEST-SCOPED client priority (Wave 14 rule):
     *     Req1 c_prio=90, Req2 c_prio=40 -> Req2 uses 40 (COMM_WORD) and NEVER the stale 90,
     *     Req3 is wordless with no kernel prio on the client -> must NOT inherit 40 or 90 as
     *     MODELED_CLIENT (so a prio-25 background thread creates NO false inversion),
     *     Req4 sends fresh COMM 120 while a stale kernel THREADY prio 10 exists for that client
     *     -> the fresh COMM word wins (COMM_WORD), never the stale kernel sample. */
    qtg_trace_t tr;
    qtg_trace_init(&tr);

    /* Req 1: c_prio=90 then reply */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 90U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req1 comm 90");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 110ULL; ev.timestamp_ns = 110ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv observed 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 120ULL; ev.timestamp_ns = 120ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
    ev.is_combine = true; ev.word_count = 5U;
    ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 1U; ev.words[4] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req1 reply");

    /* Req 2: c_prio=40 (lower!) replaces 90 for THIS request only */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 40U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req2 comm 40");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 210ULL; ev.timestamp_ns = 210ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv still 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 220ULL; ev.timestamp_ns = 220ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready 12");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 230ULL; ev.timestamp_ns = 230ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 25U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "bg run 25");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 240ULL; ev.timestamp_ns = 240ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
    ev.is_combine = true; ev.word_count = 5U;
    ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 1U; ev.words[4] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req2 reply");

    /* Req 3: wordless request (c_prio omitted) -> client prio stays MODELED (default 10), so a
     * prio-25 background thread can never be reported as preempting a prio-40/90 client! */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 0U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req3 wordless");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 310ULL; ev.timestamp_ns = 310ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv ready 12 (req3)");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 320ULL; ev.timestamp_ns = 320ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 25U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "bg run 25 (req3)");

    /* Req 4: stale kernel THREADY prio 10 for client 10:2, then a FRESH COMM SMSG with 120. */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 350ULL; ev.timestamp_ns = 350ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 10U; ev.words[1] = 2U; ev.words[2] = 10U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "client 10:2 stale kernel prio 10");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 400ULL; ev.timestamp_ns = 400ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 2U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "req4 fresh comm 120");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 450ULL; ev.timestamp_ns = 450ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "srv capped 63 (req4)");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze request-scoped client prio");
    ASSERT_TRUE(rep->inversion_count == 2U, "exactly 2 findings: Req2 classic 40 + Req4 comm 120");
    ASSERT_TRUE(rep->inversions[0].kind == QTG_INV_CLASSIC_PREEMPT &&
                rep->inversions[0].high_prio == 40U &&
                strstr(rep->inversions[0].evidence_source, "COMM_WORD") != NULL &&
                strstr(rep->inversions[0].evidence_source, "MODELED_CLIENT") == NULL,
                "Req2 uses its own COMM 40 (never the stale 90 from Req1)");
    ASSERT_TRUE(rep->inversions[0].duration_ns == 10ULL &&
                rep->inversions[0].request_since_ns == 200ULL,
                "Req2 preemption window is exactly [230,240] us with the Req2 request timestamp");
    ASSERT_TRUE(rep->inversions[1].kind == QTG_INV_AID_PRIORITY_CAP &&
                rep->inversions[1].high_prio == 120U &&
                strstr(rep->inversions[1].evidence_source, "COMM_WORD") != NULL,
                "fresh COMM 120 overrides the stale kernel THREADY prio 10 (COMM_WORD, high_prio 120)");
    for (size_t i = 0; i < rep->inversion_count; i++) {
        ASSERT_TRUE(rep->inversions[i].high_prio != 90U,
                    "wordless Req3 never inherits the stale prio 90 (no false inversion)");
        ASSERT_TRUE(rep->inversions[i].high_prio != 10U,
                    "stale kernel prio 10 never overrides a fresh COMM word");
    }
    qtg_trace_free(&tr);

    /* (a2) Isolated wordless-request control: with Req1/Req2 absent, the wordless Req3 client has
     *      no kernel priority and no COMM word, so it stays MODELED at the default prio 10 and a
     *      prio-25 background thread can NEVER produce a false inversion (inversion_count == 0). */
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 0U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "isolated req3 wordless");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 310ULL; ev.timestamp_ns = 310ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 12U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "isolated req3 srv ready 12");
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 320ULL; ev.timestamp_ns = 320ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 25U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "isolated req3 bg run 25");
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze isolated wordless request");
    ASSERT_TRUE(rep->inversion_count == 0U,
                "wordless Req3 with no kernel/COMM prio stays MODELED and yields ZERO inversions");
    qtg_trace_free(&tr);

    /* (b) Provisional T1 retirement: an unresolved cross-process combine SMSG (stid=0) creates a
     *     provisional edge to (srv_pid, T1); the following RMSG confirms the real serving thread
     *     T2. The provisional T1 edge must be INACTIVE/REMOVED, its cycles/caps retired, while the
     *     confirmed T2 cycle is present and repeated transfers count each request exactly ONCE. */
    qtg_trace_init(&tr);

    /* Transfer 1: 20:2 -> 10:1 established first, then a provisional 10:1 -> 20:? request. */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 2U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 2U; ev.words[4] = 1U; ev.words[5] = 40U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "20:2 -> 10:1");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 0U; ev.words[5] = 40U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "10:1 -> 20:? provisional");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_RMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 11U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 2U; ev.words[4] = 1U; ev.words[5] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "20:2 RMSG confirms target T2 and closes cycle");

    /* Reply clears the transient cycle; only the RMSG-time DFS could have caught it. */
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
    ev.is_combine = true; ev.word_count = 5U;
    ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 2U; ev.words[4] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "reply clears cycle");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze provisional correlation");
    ASSERT_TRUE(rep->cycle_count == 1U && rep->cycles[0].length == 2U, "RMSG correlation catches transient T2 cycle");
    bool saw_t2 = (rep->cycles[0].pids[0] == 20U && rep->cycles[0].tids[0] == 2U) ||
                  (rep->cycles[0].pids[1] == 20U && rep->cycles[0].tids[1] == 2U);
    ASSERT_TRUE(saw_t2, "cycle names confirmed T2, not provisional T1");
    {
        bool saw_provisional_t1 = false;
        bool saw_confirmed_edge = false;
        for (size_t i = 0; i < rep->edge_count; i++) {
            const qtg_wait_edge_t *e = &rep->edges[i];
            if (e->from_pid == 10U && e->from_tid == 1U && e->to_pid == 20U && e->to_tid == 1U) {
                /* The retired provisional T1 edge may only exist as an INACTIVE tombstone. */
                ASSERT_TRUE(!e->active, "provisional T1 edge (10:1 -> 20:1) is retired/inactive");
                saw_provisional_t1 = true;
            }
            if (e->from_pid == 10U && e->from_tid == 1U && e->to_pid == 20U && e->to_tid == 2U) {
                ASSERT_TRUE(!e->active && !e->provisional,
                            "reply closes the confirmed T2 edge (10:1 -> 20:2)");
                ASSERT_TRUE(e->msg_count == 1ULL, "one request counts exactly ONE transfer");
                saw_confirmed_edge = true;
            }
        }
        ASSERT_TRUE(saw_provisional_t1 && saw_confirmed_edge,
                    "provisional T1 edge present-but-inactive and confirmed T2 edge closed");
    }
    for (uint32_t k = 0; k < rep->cycles[0].length; k++) {
        ASSERT_TRUE(!(rep->cycles[0].pids[k] == 20U && rep->cycles[0].tids[k] == 1U),
                    "no cycle node is the retired provisional T1 thread 20:1");
    }
    qtg_trace_free(&tr);

    /* (b2) A second transfer through the same provisional T1 -> confirmed T2 handoff proves
     *      repeated transfers count each request ONCE (msg_count == 2 after two requests). */
    qtg_trace_init(&tr);
    for (uint32_t round = 0; round < 2U; round++) {
        uint64_t base_ts = 1000ULL + (uint64_t)round * 100ULL;
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = base_ts; ev.timestamp_ns = base_ts;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 0U; ev.words[5] = 40U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "repeat: provisional SMSG");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = base_ts + 20ULL; ev.timestamp_ns = base_ts + 20ULL;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_RMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 11U + round; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 2U; ev.words[4] = 1U; ev.words[5] = 1U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "repeat: RMSG confirms T2");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = base_ts + 40ULL; ev.timestamp_ns = base_ts + 40ULL;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
        ev.is_combine = true; ev.word_count = 5U;
        ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 2U; ev.words[4] = 1U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "repeat: reply completes the transfer");
    }
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze repeated transfers");
    {
        size_t confirmed_edges = 0U;
        bool provisional_once = false;
        for (size_t i = 0; i < rep->edge_count; i++) {
            const qtg_wait_edge_t *e = &rep->edges[i];
            if (e->from_pid == 10U && e->from_tid == 1U && e->to_pid == 20U && e->to_tid == 2U) {
                ASSERT_TRUE(!e->active && !e->provisional && e->msg_count == 2ULL, "T2 counts two completed requests");
                confirmed_edges++;
            }
            if (e->from_pid == 10U && e->from_tid == 1U && e->to_pid == 20U && e->to_tid == 1U) {
                /* Confirmed T2 requests must not appear in T1 totals. */
                ASSERT_TRUE(!e->active && e->msg_count == 0ULL,
                            "no double counting on the retired T1 edge");
                provisional_once = true;
            }
        }
        ASSERT_TRUE(confirmed_edges == 1U,
                    "repeated transfers keep exactly ONE confirmed T2 edge (no parallel T1+T2 duplication)");
        ASSERT_TRUE(provisional_once, "provisional T1 edge tracked across repeated transfers");
    }
    qtg_trace_free(&tr);

    /* (b3) The provisional T1 AID-cap finding must be RETIRED when the RMSG confirms a
     *      _NTO_CHF_FIXED_PRIORITY channel (chid 2), so no provisional cap survives. */
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 50ULL; ev.timestamp_ns = 50ULL;
    ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_CH_FLAGS;
    ev.is_combine = true; ev.word_count = 3U;
    ev.words[0] = 20U; ev.words[1] = 2U; ev.words[2] = QTG_CHF_FIXED_PRIORITY;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "confirmed fixed-priority channel chid 2");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 0U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "provisional T1 request for a >63 client");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 150ULL; ev.timestamp_ns = 150ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "provisional T1 cap observed at 63");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze provisional T1 cap before confirmation");
    ASSERT_TRUE(rep->inversion_count == 1U && rep->inversions[0].provisional,
                "provisional T1 AID-cap recorded while the serving thread is unknown");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_RMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 12U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 2U; ev.words[4] = 1U; ev.words[5] = 2U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "RMSG confirms T2 on the fixed-priority channel");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze provisional T1 cap retirement");
    ASSERT_TRUE(rep->inversion_count == 0U,
                "provisional T1 AID-cap retired once the confirmed channel is _NTO_CHF_FIXED_PRIORITY");
    qtg_trace_free(&tr);

    /* (c) Focused DFS counterexample: edges inserted in the adversarial order A->B, A->C, C->B,
     *     B->A. A global-black 3-color DFS would blacken B while exploring A->B->A and could miss
     *     A->C->B->A; the path-local (on_stack) search must still find the exact 3-node cycle. */
    qtg_trace_init(&tr);
    const struct {
        uint32_t chid;
        uint32_t srv_pid;
        uint32_t cli_pid;
        uint32_t srv_tid;
        const char *label;
    } dfs_edges[] = {
        { 1U, 200U, 100U, 1U, "A -> B" },
        { 2U, 300U, 100U, 1U, "A -> C" },
        { 3U, 200U, 300U, 1U, "C -> B" },
        { 4U, 100U, 200U, 1U, "B -> A" },
    };
    for (size_t i = 0; i < sizeof(dfs_edges) / sizeof(dfs_edges[0]); i++) {
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 100ULL + (uint64_t)i * 10ULL;
        ev.timestamp_ns = 100ULL + (uint64_t)i * 10ULL;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = dfs_edges[i].chid; ev.words[1] = dfs_edges[i].srv_pid;
        ev.words[2] = dfs_edges[i].cli_pid; ev.words[3] = 1U;
        ev.words[4] = dfs_edges[i].srv_tid; ev.words[5] = 40U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, dfs_edges[i].label);
    }
    {
        const char *names[3] = { "A", "B", "C" };
        uint32_t pids[3] = { 100U, 200U, 300U };
        for (size_t i = 0; i < 3U; i++) {
            memset(&ev, 0, sizeof(ev));
            ev.timestamp_cycles = 50ULL; ev.timestamp_ns = 50ULL;
            ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_PR_TH_CREATE_P_NAME;
            ev.is_combine = true; ev.word_count = 3U;
            ev.words[0] = 1U; ev.words[1] = pids[i];
            ev.words[2] = (uint32_t)(uint8_t)names[i][0];
            ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "dfs proc name");
        }
    }
    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    snprintf(pol.focus_proc, sizeof(pol.focus_proc), "C");
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze focused A->C->B->A counterexample");
    ASSERT_TRUE(rep->cycle_count == 1U && rep->cycles[0].length == 3U,
                "--focus C must still find the exact 3-node cycle A->C->B->A");
    {
        bool seg_ac = false, seg_cb = false, seg_ba = false;
        for (uint32_t k = 0; k < rep->cycles[0].length; k++) {
            uint32_t nk = (k + 1U) % rep->cycles[0].length;
            uint32_t fp = rep->cycles[0].pids[k], tp = rep->cycles[0].pids[nk];
            uint32_t ch = rep->cycles[0].chids[k];
            if (fp == 100U && tp == 300U && ch == 2U) seg_ac = true;
            if (fp == 300U && tp == 200U && ch == 3U) seg_cb = true;
            if (fp == 200U && tp == 100U && ch == 4U) seg_ba = true;
        }
        ASSERT_TRUE(seg_ac && seg_cb && seg_ba,
                    "focused cycle carries the EXACT A->C(ch2)->B(ch3)->A(ch4) directed segments");
    }
    ASSERT_TRUE(rep->matched_focus_threads >= 1U, "focused node C matched");
    pol.focus_proc[0] = '\0';
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze unfocused counterexample");
    ASSERT_TRUE(rep->cycle_count == 2U,
                "unfocused exhaustive search finds BOTH A->B->A and A->C->B->A");
    qtg_trace_free(&tr);

    free(rep);
}


/* ---------------------------------------------------------------------------------------------
 * Strict little helpers used to DECODE the generated JSON / SARIF documents (structure balance,
 * typed value lookup and complete escape/unescape round-trip) instead of grepping raw bytes.
 * ------------------------------------------------------------------------------------------- */
static bool qtg_test_json_balanced(const char *json) {
    if (!json) return false;
    size_t curly = 0U, square = 0U;
    bool in_str = false, esc = false;
    for (size_t i = 0U; json[i] != '\0'; i++) {
        char c = json[i];
        if (in_str) {
            if (esc) { esc = false; continue; }
            if (c == '\\') { esc = true; continue; }
            if (c == '"') { in_str = false; continue; }
            if ((unsigned char)c < 0x20U) return false; /* raw control byte inside a JSON string */
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '{') curly++;
        else if (c == '}') { if (curly == 0U) return false; curly--; }
        else if (c == '[') square++;
        else if (c == ']') { if (square == 0U) return false; square--; }
    }
    return !in_str && !esc && curly == 0U && square == 0U;
}

/* Return a pointer to the first character after `"<key>":` (whitespace skipped) or NULL. */
static const char *qtg_test_json_value(const char *json, const char *key) {
    if (!json || !key) return NULL;
    char needle[96];
    if (snprintf(needle, sizeof(needle), "\"%s\"", key) >= (int)sizeof(needle)) return NULL;
    const char *p = strstr(json, needle);
    if (!p) return NULL;
    p += strlen(needle);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return NULL;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

/* Fully decode one JSON string literal starting at `p` (which must be the opening quote),
 * unescaping \" \\ \/ \n \r \t \b \f and \uXXXX so the result matches the original bytes. */
static bool qtg_test_json_unescape(const char *p, char *out, size_t out_len) {
    if (!p || !out || out_len == 0U || *p != '"') return false;
    p++;
    size_t o = 0U;
    while (*p != '\0' && *p != '"') {
        char c = *p;
        if (c == '\\') {
            p++;
            char e = *p;
            if (e == '"' || e == '\\' || e == '/') c = e;
            else if (e == 'n') c = '\n';
            else if (e == 'r') c = '\r';
            else if (e == 't') c = '\t';
            else if (e == 'b') c = '\b';
            else if (e == 'f') c = '\f';
            else if (e == 'u') {
                unsigned int v = 0U;
                if (sscanf(p + 1, "%4x", &v) != 1) return false;
                c = (char)(v & 0xFFU);
                p += 4;
            } else {
                return false;
            }
            p++;
        } else {
            p++;
        }
        if (o + 1U >= out_len) return false;
        out[o++] = c;
    }
    if (*p != '"') return false;
    out[o] = '\0';
    return true;
}

static bool qtg_test_read_file(const char *path, char *buf, size_t buf_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    size_t n = fread(buf, 1U, buf_len - 1U, fp);
    bool bad = ferror(fp) != 0;
    fclose(fp);
    buf[n] = '\0';
    return !bad;
}

static void test_per_metric_sla_observation_and_json_sarif_escape_roundtrip(void) {
    const char *tp_disp_only =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000100 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:50 name:svc\"q\\x\n"
        "t:0x00000200 CPU:00 THREAD  :THREADY pid:50 tid:1 priority:40\n"
        "t:0x00000500 CPU:00 THREAD  :THRUNNING pid:50 tid:1 priority:40\n";
    const char *tp_ipc_only =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x00000200 CPU:00 COMM    :SND_MESSAGE chid:1 pid:20 cpid:10 ctid:1 stid:1 prio:40\n"
        "t:0x00000300 CPU:00 COMM    :REPLY_MESSAGE tid:1 pid:10 spid:20 stid:1 chid:1\n";

    qtg_trace_t tr;
    qtg_trace_init(&tr);
    char err[128] = {0};
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_disp_only, strlen(tp_disp_only), &tr, err, sizeof(err)) == 0,
                "parse disp-only");
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");

    qtg_sla_policy_t pol;
    qtg_sla_policy_defaults(&pol);
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze disp-only default pol");
    ASSERT_TRUE(!rep->sla.passed && rep->sla.violation_count >= 1U &&
                strstr(rep->sla.violations[0], "INSUFFICIENT OBSERVATION") != NULL,
                "dispatch-only trace fails closed when max_ipc_rtt_us > 0");
    ASSERT_TRUE(rep->dispatch_sample_count > 0ULL && rep->ipc_sample_count == 0ULL,
                "dispatch-only trace observed dispatch samples and ZERO IPC RTT samples");

    pol.max_ipc_rtt_us = 0ULL;
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze disp-only ipc disabled");
    ASSERT_TRUE(rep->sla.passed, "dispatch-only trace passes when max_ipc_rtt_us=0 disables IPC limit");
    qtg_trace_free(&tr);

    /* Reciprocal metric coverage: an IPC-only trace must fail the DISPATCH observation gate while
     * dispatch limits stay enabled, and pass once BOTH dispatch limits are disabled. */
    qtg_trace_init(&tr);
    ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_ipc_only, strlen(tp_ipc_only), &tr, err, sizeof(err)) == 0,
                "parse ipc-only");
    qtg_sla_policy_defaults(&pol);
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze ipc-only default pol");
    ASSERT_TRUE(rep->ipc_sample_count > 0ULL && rep->dispatch_sample_count == 0ULL,
                "ipc-only trace observed IPC RTT samples and ZERO dispatch samples");
    ASSERT_TRUE(!rep->sla.passed && rep->sla.violation_count >= 1U &&
                strstr(rep->sla.violations[0], "INSUFFICIENT OBSERVATION") != NULL &&
                strstr(rep->sla.violations[0], "dispatch") != NULL,
                "ipc-only trace fails closed when the dispatch SLA limits are enabled");
    pol.max_dispatch_latency_us = 0ULL;
    pol.max_p99_dispatch_latency_us = 0ULL;
    ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze ipc-only dispatch disabled");
    ASSERT_TRUE(rep->sla.passed, "ipc-only trace passes once BOTH dispatch limits are disabled");
    qtg_trace_free(&tr);

    /* Observed-kernel inversion report: escapes quotes/backslashes in the process name and
     * exposes exact typed numeric fields (preempt_count, high_prio, duration_ns). */
    qtg_trace_init(&tr);
    {
        qtg_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_PR_TH_CREATE_P_NAME;
        ev.is_combine = true; ev.word_count = 5U;
        ev.words[0] = 1U; ev.words[1] = 50U;
        ev.words[2] = (uint32_t)'s' | ((uint32_t)'v' << 8) | ((uint32_t)'c' << 16) | ((uint32_t)'"' << 24);
        ev.words[3] = (uint32_t)'q' | ((uint32_t)'\\' << 8) | ((uint32_t)'x' << 16);
        ev.words[4] = 0U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "proc name with quote+backslash");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 7U; ev.words[1] = 60U; ev.words[2] = 50U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "observed report request");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 210ULL; ev.timestamp_ns = 210ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
        ev.word_count = 3U; ev.words[0] = 60U; ev.words[1] = 1U; ev.words[2] = 12U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "observed server prio 12");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 220ULL; ev.timestamp_ns = 220ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
        ev.word_count = 3U; ev.words[0] = 60U; ev.words[1] = 1U; ev.words[2] = 12U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "observed server ready 12");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 230ULL; ev.timestamp_ns = 230ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
        ev.word_count = 3U; ev.words[0] = 70U; ev.words[1] = 1U; ev.words[2] = 25U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "observed preemptor 25");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 330ULL; ev.timestamp_ns = 330ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
        ev.word_count = 3U; ev.words[0] = 60U; ev.words[1] = 1U; ev.words[2] = 12U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "observed server resumes at 330");
    }
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze observed inversion report");
    ASSERT_TRUE(rep->inversion_count == 1U && rep->inversions[0].server_prio_observed &&
                rep->inversions[0].observed_kernel_prio == 12U &&
                rep->inversions[0].duration_ns == 100ULL,
                "observed inversion keeps observed kernel prio 12 and the exact 100ns window");
    ASSERT_TRUE(strcmp(qtg_report_proc_name(rep, 50U), "svc\"q\\x") == 0,
                "in-memory process name keeps the raw quote and backslash");

    ASSERT_TRUE(qtg_report_write_json(rep, "out/test_esc.json") == 0, "write escaped json");
    ASSERT_TRUE(qtg_report_write_sarif(rep, "trace\"quoted\\path.kev", "out/test_esc.sarif") == 0,
                "write escaped sarif");

    char jbuf[16384];
    ASSERT_TRUE(qtg_test_read_file("out/test_esc.json", jbuf, sizeof(jbuf)), "read escaped json");
    ASSERT_TRUE(qtg_test_json_balanced(jbuf), "JSON document is structurally balanced");
    ASSERT_TRUE(strstr(jbuf, "svc\\\"q\\\\x") != NULL, "JSON escapes quotes and backslashes in proc name");
    {
        const char *v = qtg_test_json_value(jbuf, "proc_name");
        char decoded[128];
        ASSERT_TRUE(v != NULL && qtg_test_json_unescape(v, decoded, sizeof(decoded)),
                    "JSON string literal fully decoded");
        ASSERT_TRUE(strcmp(decoded, "svc\"q\\x") == 0,
                    "JSON unescaping round-trips the original quote/backslash process name");
    }
    {
        const char *v = qtg_test_json_value(jbuf, "server_prio_observed");
        ASSERT_TRUE(v != NULL && strncmp(v, "true", 4U) == 0,
                    "JSON reports server_prio_observed: true for a genuine kernel observation");
        v = qtg_test_json_value(jbuf, "preempt_count");
        ASSERT_TRUE(v != NULL && strtoul(v, NULL, 10) == 1UL, "JSON preempt_count is a typed integer 1");
        v = qtg_test_json_value(jbuf, "high_prio");
        ASSERT_TRUE(v != NULL && strtoul(v, NULL, 10) == 50UL, "JSON high_prio is a typed integer 50");
        v = qtg_test_json_value(jbuf, "duration_ns");
        ASSERT_TRUE(v != NULL && strtoull(v, NULL, 10) == 100ULL, "JSON duration_ns is the exact 100ns window");
        const char *inversions = qtg_test_json_value(jbuf, "priority_inversions");
        ASSERT_TRUE(inversions && *inversions == '[', "inversion array");
        v = qtg_test_json_value(inversions, "observed_kernel_prio");
        ASSERT_TRUE(v != NULL && strtoul(v, NULL, 10) == 12UL, "JSON observed_kernel_prio is 12");
        v = qtg_test_json_value(jbuf, "cycles_per_sec");
        ASSERT_TRUE(v != NULL && strtoull(v, NULL, 10) == 1000000000ULL, "JSON header clock is a typed integer");
        v = qtg_test_json_value(jbuf, "parser_incomplete");
        ASSERT_TRUE(v != NULL && strncmp(v, "false", 5U) == 0, "JSON summary booleans are typed");
    }

    char sbuf[16384];
    ASSERT_TRUE(qtg_test_read_file("out/test_esc.sarif", sbuf, sizeof(sbuf)), "read escaped sarif");
    ASSERT_TRUE(qtg_test_json_balanced(sbuf), "SARIF document is structurally balanced");
    {
        const char *v = qtg_test_json_value(sbuf, "uri");
        char uri[256];
        ASSERT_TRUE(v && qtg_test_json_unescape(v, uri, sizeof(uri)), "decode SARIF JSON string");
        ASSERT_TRUE(strcmp(uri, "trace%22quoted%5Cpath.kev") == 0, "URI uses percent escapes");
    }
    ASSERT_TRUE(strstr(sbuf, "\"version\": \"2.1.0\"") != NULL, "SARIF declares version 2.1.0");

    /* Control-character escaping/decoding of the same round-trip decoder. */
    {
        const char *literal = "\"a\\\"b\\\\c\\n\\t\\u0001\"";
        char decoded[32];
        ASSERT_TRUE(qtg_test_json_unescape(literal, decoded, sizeof(decoded)), "control escapes decoded");
        ASSERT_TRUE(strcmp(decoded, "a\"b\\c\n\t\1") == 0, "control escapes decode to the exact original bytes");
    }

    qtg_trace_free(&tr);

    /* Modeled server priority: JSON must expose server_prio_observed: false and the text report
     * must say modeled_prio (never obs_prio). */
    qtg_trace_init(&tr);
    {
        qtg_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 50ULL; ev.timestamp_ns = 50ULL;
        ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_ABILITY_CAP;
        ev.is_combine = true; ev.word_count = 3U;
        ev.words[0] = 20U; ev.words[1] = 0U; ev.words[2] = 12U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "modeled server ceiling 12");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "modeled request cprio 50");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
        ev.word_count = 2U; ev.words[0] = 20U; ev.words[1] = 1U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "modeled server READY without kernel prio word");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
        ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 25U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "modeled preemptor 25");
    }
    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze modeled inversion report");
    ASSERT_TRUE(rep->inversion_count == 1U && !rep->inversions[0].server_prio_observed &&
                rep->inversions[0].server_prio == 12U &&
                strstr(rep->inversions[0].evidence_source, "MODELED_PRIO") != NULL,
                "modeled inversion has no observed kernel prio and is labeled MODELED_PRIO");
    ASSERT_TRUE(qtg_report_write_json(rep, "out/test_modeled.json") == 0, "write modeled json");
    ASSERT_TRUE(qtg_report_write_sarif(rep, "modeled.kev", "out/test_modeled.sarif") == 0, "write modeled sarif");
    ASSERT_TRUE(qtg_test_read_file("out/test_modeled.json", jbuf, sizeof(jbuf)), "read modeled json");
    ASSERT_TRUE(qtg_test_json_balanced(jbuf), "modeled JSON document is structurally balanced");
    {
        const char *v = qtg_test_json_value(jbuf, "server_prio_observed");
        ASSERT_TRUE(v != NULL && strncmp(v, "false", 5U) == 0,
                    "JSON reports server_prio_observed: false when the server priority is modeled");
        v = qtg_test_json_value(jbuf, "server_prio");
        ASSERT_TRUE(v != NULL && strtoul(v, NULL, 10) == 12UL, "modeled server_prio stays a typed integer");
    }
    ASSERT_TRUE(qtg_test_read_file("out/test_modeled.sarif", sbuf, sizeof(sbuf)), "read modeled sarif");
    ASSERT_TRUE(qtg_test_json_balanced(sbuf), "modeled SARIF document is structurally balanced");
    ASSERT_TRUE(strstr(sbuf, "modeled_prio") != NULL && strstr(sbuf, "obs_prio") == NULL,
                "SARIF labels a modeled server priority as modeled_prio (never obs_prio)");
    qtg_trace_free(&tr);

    FILE *ftxt = fopen("out/test_modeled.txt", "w");
    ASSERT_TRUE(ftxt != NULL, "open modeled text report");
    qtg_report_print_text(rep, ftxt, false);
    fclose(ftxt);
    {
        char tbuf[8192];
        ASSERT_TRUE(qtg_test_read_file("out/test_modeled.txt", tbuf, sizeof(tbuf)), "read modeled text report");
        ASSERT_TRUE(strstr(tbuf, "modeled_prio") != NULL && strstr(tbuf, "obs_prio") == NULL,
                    "text report labels a modeled server priority as modeled_prio (never obs_prio)");
    }

    free(rep);
}

static void test_wave14_content_uniform_loader_strict_kv_and_binary_meta(void) {
    /* 1. IDENTICAL valid `traceprinter -n` text stored under three DIFFERENT (and deliberately
     *    misleading) extensions must load identically: the auto loader chooses its codec by
     *    CONTENT only, never by filename. */
    static const char uniform_text[] =
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "t:0x000000ff CPU:00 CONTROL :BUFFER sequence = 1, num_events = 1011\n"
        "t:0x000000ff CPU:00 KER_CALL :SIGNAL_PROCMASK/30 pid:0 how:0x0 bits[0]:0xffffffff\n"
        "t:0x000000ff CPU:00 COMM :SIGNAL si_signo:18 __pad[0]:0x00538016\n"
        "t:0x00000100 CPU:00 THREAD  :THREADY pid:10 tid:1 priority:50\n"
        "t:0x00000200 CPU:00 THREAD  :THRUNNING pid:10 tid:1 priority:50\n"
        "t:0x00000300 CPU:00 THREAD  :THREADY pid:10 tid:1 priority:50\n"
        "t:0x00000400 CPU:00 THREAD  :THRUNNING pid:10 tid:1 priority:50\n";
    const char *uniform_paths[3] = {
        "out/test_w14_uniform.kev",
        "out/test_w14_uniform.txt",
        "out/test_w14_uniform_plain",
    };
    for (size_t i = 0; i < 3U; i++) {
        FILE *fp = fopen(uniform_paths[i], "wb");
        ASSERT_TRUE(fp != NULL, "create uniform fixture");
        size_t wr = fwrite(uniform_text, 1U, strlen(uniform_text), fp);
        fclose(fp);
        ASSERT_TRUE(wr == strlen(uniform_text), "uniform fixture fully written");
    }
    qtg_trace_t tr;
    char err[256];
    for (size_t i = 0; i < 3U; i++) {
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_trace_read_auto_file(uniform_paths[i], &tr, err, sizeof(err)) == 0,
                    "content-uniform auto loader accepts identical traceprinter text");
        ASSERT_TRUE(tr.count == 4U, "identical 4 events decoded regardless of extension");
        ASSERT_TRUE(tr.events[0].timestamp_ns == 0x100ULL && tr.events[1].timestamp_ns == 0x200ULL &&
                    tr.events[2].timestamp_ns == 0x300ULL && tr.events[3].timestamp_ns == 0x400ULL,
                    "identical timestamps decoded regardless of extension");
        ASSERT_TRUE(!tr.parser_incomplete, "uniform text load is complete");
        qtg_trace_free(&tr);
    }

    /* 2. Malformed BINARY .kev framing written under BOTH .txt and .kev must fail closed (no
     *    silent fall-back to the text reader for a recognized binary document). */
    uint8_t bin_fixture[512];
    memset(bin_fixture, 0, sizeof(bin_fixture));
    size_t bin_hdr_len = strlen(qtg_test_kev_hdr());
    memcpy(bin_fixture, qtg_test_kev_hdr(), bin_hdr_len);
    bin_fixture[bin_hdr_len + 1U] = 0xABU; /* stray trailing bytes -> non-multiple-of-16 framing */
    bin_fixture[bin_hdr_len + 2U] = 0xCDU;
    size_t bin_len = bin_hdr_len + 5U;
    const char *bin_paths[2] = { "out/test_w14_damaged.txt", "out/test_w14_damaged.kev" };
    for (size_t i = 0; i < 2U; i++) {
        FILE *fp = fopen(bin_paths[i], "wb");
        ASSERT_TRUE(fp != NULL, "create damaged binary fixture");
        size_t wr = fwrite(bin_fixture, 1U, bin_len, fp);
        fclose(fp);
        ASSERT_TRUE(wr == bin_len, "damaged binary fixture fully written");
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_trace_read_auto_file(bin_paths[i], &tr, err, sizeof(err)) != 0,
                    "damaged binary .kev framing fails closed under ANY extension");
        ASSERT_TRUE(tr.parser_incomplete, "damaged binary framing marks the parse incomplete");
        qtg_trace_free(&tr);
    }

    /* 3. Strict text rejection: a bogus TRACE_ key, a nameless CONTROL event and a line carrying
     *    decoy/duplicate identifiers are all rejected (with a valid clock header present!). */
    const char *bad_text[] = {
        "TRACE_BOGUS::1\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1 CPU:0 CONTROL :\n",
        "TRACE_CYCLES_PER_SEC:: 1000000000\nt:0x1 CPU:0 THREAD :THREADY fake-pid:7 tid::2 CPU:1\n",
    };
    for (size_t i = 0; i < sizeof(bad_text) / sizeof(bad_text[0]); i++) {
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_traceprinter_read_buffer(bad_text[i], strlen(bad_text[i]), &tr, err, sizeof(err)) != 0,
                    "bogus key / nameless CONTROL / decoy identifiers rejected");
        ASSERT_TRUE(tr.parser_incomplete, "strict text rejection sets parser_incomplete");
        qtg_trace_free(&tr);
    }

    /* 4. A legitimate PROCCREATE_NAME whose opaque `name:` payload itself contains
     *    "pid:99 tid:9 CPU:9" must still parse with the REAL pid (42) and keep the name verbatim. */
    {
        const char *tp_opaque =
            "TRACE_CYCLES_PER_SEC:: 1000000000\n"
            "t:0x1000 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:42 name:svc_a pid:99 tid:9 CPU:9\n";
        qtg_trace_init(&tr);
        err[0] = '\0';
        ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_opaque, strlen(tp_opaque), &tr, err, sizeof(err)) == 0,
                    "opaque name payload containing pid:/tid:/CPU: accepted");
        ASSERT_TRUE(tr.count == 1U && tr.events[0].words[1] == 42U, "real pid=42 preserved");
        {
            char name[80];
            qtg_extract_ascii_from_words(&tr.events[0].words[2], tr.events[0].word_count - 2U, name, sizeof(name));
            ASSERT_TRUE(strcmp(name, "svc_a pid:99 tid:9 CPU:9") == 0,
                        "opaque name payload stored verbatim, never re-parsed as identifiers");
        }
        qtg_trace_free(&tr);
    }

    /* 5. Binary metadata is validated BEFORE any event word is decoded: missing endianness and
     *    conflicting/duplicate TRACE_VER_* values are resolved up front. */
    const char *hdr_no_endian =
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "TRACE_SYSPAGE_LEN:: 0\n"
        "TRACE_HEADER_END::\n";
    const char *hdr_ver_major_conflict =
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_LITTLE_ENDIAN:: TRUE\n"
        "TRACE_VER_MAJOR:: 1\n"
        "TRACE_VER_MAJOR:: 2\n"
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "TRACE_SYSPAGE_LEN:: 0\n"
        "TRACE_HEADER_END::\n";
    const char *hdr_ver_minor_conflict =
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_LITTLE_ENDIAN:: TRUE\n"
        "TRACE_VER_MINOR:: 1\n"
        "TRACE_VER_MINOR:: 3\n"
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "TRACE_SYSPAGE_LEN:: 0\n"
        "TRACE_HEADER_END::\n";
    const char *hdr_ver_identical =
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_LITTLE_ENDIAN:: TRUE\n"
        "TRACE_VER_MAJOR:: 1\n"
        "TRACE_VER_MAJOR:: 1\n"
        "TRACE_VER_MINOR:: 1\n"
        "TRACE_VER_MINOR:: 1\n"
        "TRACE_CYCLES_PER_SEC:: 1000000000\n"
        "TRACE_CPU_NUM:: 2\n"
        "TRACE_SYSPAGE_LEN:: 0\n"
        "TRACE_HEADER_END::\n";

    uint32_t cb_name = QTG_HDR_MAKE(QTG_STRUCT_CB, 0U, QTG_CLASS_PR_TH, QTG_PR_TH_CREATE_P_NAME);
    uint32_t cc_name = QTG_HDR_MAKE(QTG_STRUCT_CC, 0U, QTG_CLASS_PR_TH, QTG_PR_TH_CREATE_P_NAME);
    uint32_t ce_name = QTG_HDR_MAKE(QTG_STRUCT_CE, 0U, QTG_CLASS_PR_TH, QTG_PR_TH_CREATE_P_NAME);
    uint32_t name_w0 = (uint32_t)'a' | ((uint32_t)'l' << 8) | ((uint32_t)'p' << 16) | ((uint32_t)'h' << 24);
    uint32_t name_w1 = (uint32_t)'a' | ((uint32_t)'_' << 8) | ((uint32_t)'r' << 16) | ((uint32_t)'m' << 24);
    const uint32_t name_slots[12] = {
        cb_name, 1U, 0U, 42U,
        cc_name, 1U, name_w0, name_w1,
        ce_name, 1U, 0U, 0U,
    };

    const struct {
        const char *hdr;
        bool        must_accept;
        const char *label;
    } meta_cases[] = {
        { hdr_no_endian,           false, "binary .kev missing endianness rejected (!saw_endian)" },
        { hdr_ver_major_conflict,  false, "conflicting TRACE_VER_MAJOR rejected" },
        { hdr_ver_minor_conflict,  false, "conflicting TRACE_VER_MINOR rejected" },
        { hdr_ver_identical,       true,  "identical duplicate TRACE_VER_* values accepted" },
    };
    for (size_t i = 0; i < sizeof(meta_cases) / sizeof(meta_cases[0]); i++) {
        uint8_t mbuf[512];
        size_t mlen = qtg_test_build_kev(meta_cases[i].hdr, name_slots, 12U, mbuf, sizeof(mbuf));
        ASSERT_TRUE(mlen > 0U, "metadata fixture buffer built");
        qtg_trace_init(&tr);
        err[0] = '\0';
        int mrc = qtg_kev_read_buffer(mbuf, mlen, &tr, err, sizeof(err));
        if (meta_cases[i].must_accept) {
            ASSERT_TRUE(mrc == 0, meta_cases[i].label);
            ASSERT_TRUE(tr.count == 1U && tr.raw_slots_read == 3U,
                        "accepted metadata decodes the combine event slots");
            {
                char name[64];
                qtg_extract_ascii_from_words(&tr.events[0].words[2], tr.events[0].word_count - 2U,
                                             name, sizeof(name));
                ASSERT_TRUE(strcmp(name, "alpha_rm") == 0, "accepted metadata decodes the process name");
            }
        } else {
            ASSERT_TRUE(mrc != 0, meta_cases[i].label);
            ASSERT_TRUE(tr.parser_incomplete && tr.invalid_clock_meta,
                        "rejected metadata is flagged before any event decoding");
            ASSERT_TRUE(tr.raw_slots_read == 0U && tr.count == 0U,
                        "metadata validation happens BEFORE packing/decoding names");
        }
        qtg_trace_free(&tr);
    }
}

static void test_wave14_ipc_reply_framing_wide_status_and_zero_byte_ocb(void) {
    qtg_ipc_reply_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.magic = QTG_IPC_REPLY_MAGIC;
    rep.type = QTG_MSG_TYPE_SENSOR_SAMPLE;
    rep.status = 0U;
    rep.seq = 7U;
    rep.handle_ns = 1234567ULL;
    rep.applied_torque_mNm = 42;
    rep.tail_magic = QTG_IPC_REPLY_TAIL;

    ASSERT_TRUE(sizeof(qtg_ipc_reply_t) - offsetof(qtg_ipc_reply_t, tail_magic) == sizeof(uint32_t),
                "terminal tail_magic occupies the exact last byte of the reply frame");
    ASSERT_TRUE(qtg_validate_ipc_reply(0, &rep, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) == 0,
                "exact valid reply accepted");
    ASSERT_TRUE(qtg_validate_ipc_reply(1, &rep, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                "positive rc=1 rejected (native status width is not a success)");
    ASSERT_TRUE(qtg_validate_ipc_reply((int64_t)(1LL << 33), &rep, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                "wide non-zero 64-bit rc (1<<33) rejected without narrowing");
    ASSERT_TRUE(qtg_validate_ipc_reply(-EINVAL, &rep, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                "negative rc rejected");
    ASSERT_TRUE(qtg_validate_ipc_reply(0, NULL, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                "null reply rejected");

    {
        qtg_ipc_reply_t wrong_type = rep;
        wrong_type.type = QTG_MSG_TYPE_ACTUATOR_CMD;
        ASSERT_TRUE(qtg_validate_ipc_reply(0, &wrong_type, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                    "wrong reply type rejected");
        qtg_ipc_reply_t wrong_status = rep;
        wrong_status.status = 0x0100U;
        ASSERT_TRUE(qtg_validate_ipc_reply(0, &wrong_status, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                    "non-zero reply status rejected");
        qtg_ipc_reply_t wrong_seq = rep;
        wrong_seq.seq = 8U;
        ASSERT_TRUE(qtg_validate_ipc_reply(0, &wrong_seq, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                    "mismatched reply seq rejected");
        qtg_ipc_reply_t bad_magic = rep;
        bad_magic.magic = 0U;
        ASSERT_TRUE(qtg_validate_ipc_reply(0, &bad_magic, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                    "missing header magic rejected");
    }

    /* Truncated reply: the header fields validate but the terminal sentinel was never written,
     * so the 0xA5 pre-fill can never forge a complete frame. */
    {
        qtg_ipc_reply_t trunc;
        memset(&trunc, QTG_REPLY_PREFILL, sizeof(trunc));
        trunc.magic = QTG_IPC_REPLY_MAGIC;
        trunc.type = QTG_MSG_TYPE_SENSOR_SAMPLE;
        trunc.status = 0U;
        trunc.seq = 7U;
        trunc.handle_ns = 999ULL;
        ASSERT_TRUE(trunc.tail_magic == 0xA5A5A5A5U, "0xA5 pre-fill leaves the tail sentinel forged-proof");
        ASSERT_TRUE(qtg_validate_ipc_reply(0, &trunc, QTG_MSG_TYPE_SENSOR_SAMPLE, 7U) != 0,
                    "truncated 0xA5-prefilled reply rejected (invalid tail_magic)");
    }

    /* Zero-byte OCB read: no offset advance and no payload bytes delivered, then a fresh
     * first non-zero read still samples sequence 1 cleanly (exactly what the guarded
     * req_bytes == 0 OCB short-circuit guarantees in production). */
    {
        qtg_sensor_snap_t snap;
        memset(&snap, 0, sizeof(snap));
        int64_t off = 0;
        uint32_t counter = 0U;
        char buf[128];
        memset(buf, 0x5A, sizeof(buf));
        ASSERT_TRUE(qtg_sensor_snap_read(&snap, &off, &counter, buf, 0U) == 0U,
                    "req_bytes == 0 returns 0 bytes");
        ASSERT_TRUE(off == 0, "req_bytes == 0 leaves *offset == 0 (never advances the OCB)");
        for (size_t k = 0; k < sizeof(buf); ++k)
            ASSERT_TRUE((unsigned char)buf[k] == 0x5A, "empty read leaves buffer unchanged");
        ASSERT_TRUE(!counter && !snap.snap_ready && !snap.snap_seq, "zero read cannot sample");
        size_t n1 = qtg_sensor_snap_read(&snap, &off, &counter, buf, sizeof(buf) - 1U);
        ASSERT_TRUE(n1 > 0U && counter == 1U && snap.snap_seq == 1U,
                    "first non-zero read samples sequence 1 cleanly");
        ASSERT_TRUE(off == (int64_t)n1 && strncmp(buf, "qtg_sensor seq=1 ", 17U) == 0,
                    "sequence-1 snapshot payload delivered and offset advanced exactly once");
        size_t n2 = qtg_sensor_snap_read(&snap, &off, &counter, buf + n1, sizeof(buf) - 1U - n1);
        ASSERT_TRUE(n2 == 0U && counter == 1U, "follow-up read at EOF never regenerates a sequence");
        ASSERT_TRUE(qtg_sensor_snap_read(NULL, &off, &counter, buf, 8U) == 0U, "null snapshot rejected");
        ASSERT_TRUE(qtg_sensor_snap_read(&snap, NULL, &counter, buf, 8U) == 0U, "null offset rejected");
        ASSERT_TRUE(qtg_sensor_snap_read(&snap, &off, NULL, buf, 8U) == 0U, "null counter rejected");
    }
}

static void test_wave14_request_keyed_inversions_budget_markers_and_logger_focus(void) {
    qtg_event_t ev;
    qtg_report_t *rep = (qtg_report_t *)calloc(1U, sizeof(qtg_report_t));
    ASSERT_TRUE(rep != NULL, "alloc report");

    /* (a) Two OVERLAPPING waits on the same CPU for one capped server, plus a cross-CPU server
     *     resume: each request's preemption interval must close exactly ONCE with the accurately
     *     accumulated duration (no double counting, no lost concurrent wait). */
    qtg_trace_t tr;
    qtg_trace_init(&tr);
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 120U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "waiter A request");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 250ULL; ev.timestamp_ns = 250ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
    ev.is_combine = true; ev.word_count = 6U;
    ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 11U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 110U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "waiter B request");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "server observed capped at 63");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 350ULL; ev.timestamp_ns = 350ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "server back to READY");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 400ULL; ev.timestamp_ns = 400ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 80U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "first preemptor at 400");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 500ULL; ev.timestamp_ns = 500ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 31U; ev.words[1] = 1U; ev.words[2] = 85U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "second preemptor at 500");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 900ULL; ev.timestamp_ns = 900ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ev.cpu = 2U; /* server resumes on a DIFFERENT CPU than the preemptor */
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "server resumes on cpu 2 at 900");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 950ULL; ev.timestamp_ns = 950ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "server READY again at 950");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1000ULL; ev.timestamp_ns = 1000ULL;
    ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_REPLY;
    ev.is_combine = true; ev.word_count = 5U;
    ev.words[0] = 1U; ev.words[1] = 10U; ev.words[2] = 20U; ev.words[3] = 1U; ev.words[4] = 1U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "waiter A completed at 1000");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1100ULL; ev.timestamp_ns = 1100ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 32U; ev.words[1] = 1U; ev.words[2] = 90U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "third preemptor (waiter B) at 1100");

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = 1300ULL; ev.timestamp_ns = 1300ULL;
    ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
    ev.word_count = 3U; ev.words[0] = 20U; ev.words[1] = 1U; ev.words[2] = 63U;
    ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "server resumes at 1300");

    ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze overlapping request intervals");
    ASSERT_TRUE(rep->inversion_count == 2U, "each concurrently waiting request keeps its own record");
    ASSERT_TRUE(rep->inversions[0].kind == QTG_INV_AID_PRIORITY_CAP &&
                rep->inversions[0].preempt_count == 2U &&
                rep->inversions[0].multi_preemptor &&
                rep->inversions[0].duration_ns == 500ULL &&
                rep->inversions[0].request_since_ns == 200ULL &&
                rep->inversions[0].start_ns == 400ULL,
                "waiter A accumulates [400,500)+[500,900) = 500ns across two preemptors exactly once");
    ASSERT_TRUE(rep->inversions[1].kind == QTG_INV_AID_PRIORITY_CAP &&
                rep->inversions[1].preempt_count == 1U &&
                !rep->inversions[1].multi_preemptor &&
                rep->inversions[1].duration_ns == 200ULL &&
                rep->inversions[1].request_since_ns == 250ULL &&
                rep->inversions[1].start_ns == 1100ULL &&
                rep->inversions[1].preemptor_pid == 32U,
                "concurrent waiter B keeps its own [1100,1300) = 200ns interval (never lost/merged)");
    {
        bool edge_a_closed = false;
        bool edge_b_open = false;
        for (size_t i = 0; i < rep->edge_count; i++) {
            const qtg_wait_edge_t *e = &rep->edges[i];
            if (e->from_pid == 10U && e->to_pid == 20U) {
                ASSERT_TRUE(!e->active && e->msg_count == 1ULL, "waiter A transfer closed exactly once");
                edge_a_closed = true;
            }
            if (e->from_pid == 11U && e->to_pid == 20U) {
                ASSERT_TRUE(e->active && e->msg_count == 1ULL, "waiter B transfer still outstanding");
                edge_b_open = true;
            }
        }
        ASSERT_TRUE(edge_a_closed && edge_b_open, "both concurrent wait edges tracked independently");
    }
    qtg_trace_free(&tr);

    /* (b) Legacy (un-namespaced) marker authorization: only the EXACT authorized basename may set
     *     fixed-priority channel flags; "my_qtg_evil" must be ignored entirely. */
    {
        const char *tp_markers =
            "TRACE_CYCLES_PER_SEC:: 1000000000\n"
            "t:0x00000100 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:40 name:my_qtg_evil\n"
            "t:0x00000110 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:20 name:qtg_actuator_rm\n";
        qtg_trace_init(&tr);
        char err[128] = {0};
        ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_markers, strlen(tp_markers), &tr, err, sizeof(err)) == 0,
                    "parse marker provenance processes");
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 500ULL; ev.timestamp_ns = 500ULL;
        ev.event_class = QTG_CLASS_USER; ev.event_id = QTG_SYS_CH_FLAGS;
        ev.is_combine = true; ev.word_count = 3U;
        ev.words[0] = 40U; ev.words[1] = QTG_CHF_FIXED_PRIORITY; ev.words[2] = 1U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "unauthorized legacy marker");
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 600ULL; ev.timestamp_ns = 600ULL;
        ev.event_class = QTG_CLASS_USER; ev.event_id = QTG_SYS_CH_FLAGS;
        ev.is_combine = true; ev.word_count = 3U;
        ev.words[0] = 20U; ev.words[1] = QTG_CHF_FIXED_PRIORITY; ev.words[2] = 1U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "authorized legacy marker");
        ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze legacy marker authorization");
        {
            size_t fixed_channels = 0U;
            bool saw_authorized = false;
            for (size_t i = 0; i < rep->channel_count; i++) {
                const qtg_channel_info_t *ch = &rep->channels[i];
                if ((ch->flags & QTG_CHF_FIXED_PRIORITY) != 0U) {
                    fixed_channels++;
                    ASSERT_TRUE(ch->owner_pid == 20U,
                                "unauthorized 'my_qtg_evil' marker never sets fixed-priority flags");
                }
                if (ch->owner_pid == 20U && ch->chid == 1U) {
                    ASSERT_TRUE((ch->flags & QTG_CHF_FIXED_PRIORITY) != 0U && ch->is_user_marker,
                                "exact authorized basename 'qtg_actuator_rm' marker accepted");
                    saw_authorized = true;
                }
            }
            ASSERT_TRUE(saw_authorized, "authorized marker channel tracked");
            ASSERT_TRUE(fixed_channels == 1U,
                        "exactly one fixed-priority channel recorded (the authorized basename only)");
        }
        qtg_trace_free(&tr);
    }

    /* (c) The trace recorder itself must never satisfy --focus qtg, even when its directory path
     *     contains the focus substring: with no real qtg process the run MUST fail closed. */
    {
        const char *tp_logger =
            "TRACE_CYCLES_PER_SEC:: 1000000000\n"
            "t:0x00000100 CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:77 name:/tmp/qtg_dir/tracelogger\n"
            "t:0x00000200 CPU:00 THREAD  :THREADY pid:77 tid:1 priority:40\n"
            "t:0x00000300 CPU:00 THREAD  :THRUNNING pid:77 tid:1 priority:40\n";
        qtg_trace_init(&tr);
        char err[128] = {0};
        ASSERT_TRUE(qtg_traceprinter_read_buffer(tp_logger, strlen(tp_logger), &tr, err, sizeof(err)) == 0,
                    "parse tracelogger-only trace");
        qtg_sla_policy_t pol;
        qtg_sla_policy_defaults(&pol);
        snprintf(pol.focus_proc, sizeof(pol.focus_proc), "qtg");
        ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze tracelogger focus exclusion");
        ASSERT_TRUE(rep->matched_focus_threads == 0U,
                    "/tmp/qtg_dir/tracelogger is excluded from --focus qtg");
        {
            bool saw_focus_mismatch = false;
            for (uint32_t i = 0; i < rep->sla.violation_count; i++) {
                if (strstr(rep->sla.violations[i], "FOCUS MISMATCH") != NULL) saw_focus_mismatch = true;
            }
            ASSERT_TRUE(!rep->sla.passed && saw_focus_mismatch,
                        "no real qtg process -> FOCUS MISMATCH fail-closed violation");
        }
        snprintf(pol.focus_proc, sizeof(pol.focus_proc), "tracelogger");
        ASSERT_TRUE(qtg_analyze_trace(&tr, &pol, rep) == 0, "analyze explicit tracelogger focus");
        ASSERT_TRUE(rep->matched_focus_threads >= 1U,
                    "explicit --focus tracelogger still resolves the recorder process");
        {
            bool saw_focus_mismatch = false;
            for (uint32_t i = 0; i < rep->sla.violation_count; i++) {
                if (strstr(rep->sla.violations[i], "FOCUS MISMATCH") != NULL) saw_focus_mismatch = true;
            }
            ASSERT_TRUE(!saw_focus_mismatch, "explicit tracelogger focus never raises FOCUS MISMATCH");
        }
        qtg_trace_free(&tr);
    }

    /* (d) Modeled server priority emits modeled_prio (never obs_prio) in text/SARIF and
     *     server_prio_observed: false in JSON. */
    {
        qtg_trace_init(&tr);
        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 50ULL; ev.timestamp_ns = 50ULL;
        ev.event_class = QTG_CLASS_SYSTEM; ev.event_id = QTG_SYS_ABILITY_CAP;
        ev.is_combine = true; ev.word_count = 3U;
        ev.words[0] = 20U; ev.words[1] = 0U; ev.words[2] = 12U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "modeled ceiling 12");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 100ULL; ev.timestamp_ns = 100ULL;
        ev.event_class = QTG_CLASS_COMM; ev.event_id = QTG_COMM_SMSG;
        ev.is_combine = true; ev.word_count = 6U;
        ev.words[0] = 1U; ev.words[1] = 20U; ev.words[2] = 10U; ev.words[3] = 1U; ev.words[4] = 1U; ev.words[5] = 50U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "modeled request");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 200ULL; ev.timestamp_ns = 200ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_READY;
        ev.word_count = 2U; ev.words[0] = 20U; ev.words[1] = 1U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "modeled server READY without kernel prio");

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_cycles = 300ULL; ev.timestamp_ns = 300ULL;
        ev.event_class = QTG_CLASS_PR_TH; ev.event_id = QTG_TH_RUNNING;
        ev.word_count = 3U; ev.words[0] = 30U; ev.words[1] = 1U; ev.words[2] = 25U;
        ASSERT_TRUE(qtg_trace_push(&tr, &ev) == 0, "modeled preemptor");

        ASSERT_TRUE(qtg_analyze_trace(&tr, NULL, rep) == 0, "analyze modeled server priority");
        ASSERT_TRUE(rep->inversion_count == 1U && !rep->inversions[0].server_prio_observed &&
                    rep->inversions[0].server_prio == 12U,
                    "modeled server priority has no observed kernel sample");
        FILE *ftxt = fopen("out/test_w14_modeled.txt", "w");
        ASSERT_TRUE(ftxt != NULL, "open modeled text report");
        qtg_report_print_text(rep, ftxt, false);
        fclose(ftxt);
        char tbuf[8192];
        ASSERT_TRUE(qtg_test_read_file("out/test_w14_modeled.txt", tbuf, sizeof(tbuf)), "read modeled text");
        ASSERT_TRUE(strstr(tbuf, "modeled_prio") != NULL && strstr(tbuf, "obs_prio") == NULL,
                    "text report emits modeled_prio (never obs_prio) for a modeled priority");
        ASSERT_TRUE(qtg_report_write_sarif(rep, "modeled.kev", "out/test_w14_modeled.sarif") == 0,
                    "write modeled sarif");
        char sbuf[8192];
        ASSERT_TRUE(qtg_test_read_file("out/test_w14_modeled.sarif", sbuf, sizeof(sbuf)), "read modeled sarif");
        ASSERT_TRUE(strstr(sbuf, "modeled_prio") != NULL && strstr(sbuf, "obs_prio") == NULL,
                    "SARIF emits modeled_prio (never obs_prio) for a modeled priority");
        ASSERT_TRUE(qtg_report_write_json(rep, "out/test_w14_modeled.json") == 0, "write modeled json");
        char jbuf[8192];
        ASSERT_TRUE(qtg_test_read_file("out/test_w14_modeled.json", jbuf, sizeof(jbuf)), "read modeled json");
        {
            const char *v = qtg_test_json_value(jbuf, "server_prio_observed");
            ASSERT_TRUE(v != NULL && strncmp(v, "false", 5U) == 0,
                        "JSON emits server_prio_observed: false for a modeled priority");
        }
        qtg_trace_free(&tr);
    }

    free(rep);
}


int main(void) {
    if (mkdir("out", 0755) != 0 && errno != EEXIST) {
        perror("mkdir out");
        return 1;
    }
    printf("=== QTraceGuard C11 Unit & Integration Test Suite ===\n");
    RUN_TEST(test_kev_binary_roundtrip_and_combine_smp);
    RUN_TEST(test_kev_big_endian_swap);
    RUN_TEST(test_traceprinter_text_import);
    RUN_TEST(test_scenario_healthy_passes_sla);
    RUN_TEST(test_scenario_deadlock_3node_cycle);
    RUN_TEST(test_scenario_fixed_priority_inversion);
    RUN_TEST(test_scenario_qnx8_aid_priority_cap);
    RUN_TEST(test_scenario_pulse_storm_leak);
    RUN_TEST(test_scenario_aps_to_qnx8_sporadic_advisor);
    RUN_TEST(test_fail_closed_empty_focus_and_dropped);
    RUN_TEST(test_smp_per_cpu_control_time_ordering);
    RUN_TEST(test_no_self_edge_false_deadlock);
    RUN_TEST(test_traceprinter_token_boundary_and_sarif_qtg004);
    RUN_TEST(test_kev_big_endian_name_roundtrip);
    RUN_TEST(test_kev_rejects_incomplete_trailing_and_orphan_combines);
    RUN_TEST(test_fail_closed_overflow_and_unobserved_metrics);
    RUN_TEST(test_strict_json_policy_rejects_malformed_and_typos);
    RUN_TEST(test_explicit_self_send_deadlock_and_no_marker_collision);
    RUN_TEST(test_pure_kernel_no_markers_live_qnx8_traces);
    RUN_TEST(test_traceprinter_dropped_buffers_fail_closed);
    RUN_TEST(test_aid_cap_ignores_legitimate_base63_and_stale_sample);
    RUN_TEST(test_no_inheritance_observed_classification);
    RUN_TEST(test_benign_pulse_and_aps_zero_sample_fail_closed);
    RUN_TEST(test_traceprinter_invalid_clock_and_kev_missing_meta_rejected);
    RUN_TEST(test_focused_long_cycle_not_missed_by_truncation);
    RUN_TEST(test_policy_permitted_cycle_zero_samples_still_fails_insufficient_obs);
    RUN_TEST(test_modeled_preemptor_not_labeled_pure_kernel);
    RUN_TEST(test_rcvid_chid_isolation_no_false_fixed_prio);
    RUN_TEST(test_late_proccreate_name_focus_cycle_not_dropped);
    RUN_TEST(test_traceprinter_missing_clock_and_nonblock_shim_receive);
    RUN_TEST(test_interleaved_ocb_read_snapshots_isolated);
    RUN_TEST(test_traceprinter_oversized_line_and_embedded_nul_rejected);
    RUN_TEST(test_truncated_long_cycles_same_prefix_deduped_by_full_hash);
    RUN_TEST(test_ready_only_preemption_labeled_observed_kernel_state);
    RUN_TEST(test_recompute_prio_per_edge_and_pulses_dont_consume_iters);
    RUN_TEST(test_aid_cap_ready_only_client_and_separate_ceiling_flag);
    RUN_TEST(test_get_edge_replaces_stale_chid_and_id_kind);
    RUN_TEST(test_traceprinter_proc_name_dropped_ignored_and_msg_error_rtt);
    RUN_TEST(test_threaded_demo_scenarios_and_snap_bounds);
    RUN_TEST(test_traceprinter_32bit_wrap_control_time_and_strict_fields);
    RUN_TEST(test_modeled_client_not_labeled_comm_word);
    RUN_TEST(test_thsend_preserves_chid_kind_and_pulse_storm_rc);
    RUN_TEST(test_threceive_retained_prio63_preserves_base_priority);
    RUN_TEST(test_aid_cap_preemption_upgrade_no_double_count);
    RUN_TEST(test_traceprinter_cpu08_decimal_cpu64_reject_and_strict_kv);
    RUN_TEST(test_aid_cap_double_preemption_accumulates_and_midrun_first_sample63);
    RUN_TEST(test_channel_table_overflow_fails_closed);
    RUN_TEST(test_traceprinter_strict_opt_fields_cpu_pos_and_chid_only_smsg);
    RUN_TEST(test_traceprinter_duplicates_conflicts_opaque_name_and_combine_id);
    RUN_TEST(test_midrun_retained_prio63_threceive_and_fixed_prio_aid_exclusion);
    RUN_TEST(test_request_scoped_client_prio_provisional_edge_and_multi_edge_dfs);
    RUN_TEST(test_per_metric_sla_observation_and_json_sarif_escape_roundtrip);
    RUN_TEST(test_wave14_content_uniform_loader_strict_kv_and_binary_meta);
    RUN_TEST(test_wave14_ipc_reply_framing_wide_status_and_zero_byte_ocb);
    RUN_TEST(test_wave14_request_keyed_inversions_budget_markers_and_logger_focus);

    printf("\nResult: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
