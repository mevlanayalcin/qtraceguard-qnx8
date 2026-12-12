/*
 * QTraceGuard - QNX OS 8.0 Resource Manager & Deterministic Scenario Workload
 * SPDX-License-Identifier: MIT
 *
 * Demonstrates real QNX OS 8.0 Resource Manager idioms (`iofunc_attr_init`,
 * `iofunc_func_init`, `resmgr_attach`, `dispatch_create`, `procmgr_ability`,
 * `_NTO_CHF_UNBLOCK`, `SCHED_SPORADIC`, `TraceEvent`) and executes 6 reproducible
 * real-time fault/health scenarios across BOTH:
 *   - Live multi-process QNX OS 8.0 (`fork`+`execv` distinct PIDs: `qtg_sensor_rm`,
 *     `qtg_planner_rm`, `qtg_actuator_rm`, `qtg_telemetry_bg` + real `resmgr_attach`
 *     `/dev/qtg_sensor` + real `setuid(1000)` `PROCMGR_AID_PRIORITY` ceiling-63 trap)
 *   - Portable POSIX CI simulation (Linux/macOS host verification)
 */

#define _POSIX_C_SOURCE 200809L
#if defined(__QNX__) || defined(__QNXNTO__)
#ifndef _QNX_SOURCE
#define _QNX_SOURCE
#endif
#endif

#include "qtg_resmgr_demo.h"
#include "qtg_rtos_shim.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define QTG_MAX_ITERS 10000U
/* Bound on rejected unauthorized messages/pulses (paired with a monotonic deadline)
 * so unauthorized flood traffic neither advances workload state nor hangs completion. */
#define QTG_MAX_REJECTED_MSGS 64U
#define QTG_REJECT_DEADLINE_NS 10000000000ULL /* 10 s monotonic flood deadline */

#if defined(QTG_BUILD_RESMGR_BIN) && (defined(__QNX__) || defined(__QNXNTO__))
/* Native, opt-in two-burst priority experiment. The ordinary fault demo stays intact. */
static enum { COLD, SHARED, SPLIT } placement;
/* Use telemetry completion instead of the split recorder gaps. */
static bool continuous;

static void qtg_sleep_ms(uint32_t ms) {
    struct timespec ts = { (time_t)(ms / 1000U), (long)((ms % 1000U) * 1000000U) };
    (void)nanosleep(&ts, NULL);
}
#endif

#if defined(__QNX__) || defined(__QNXNTO__)
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/resmgr.h>
#include <sys/neutrino.h>
#include <sys/trace.h>
#include <devctl.h>
#define QTG_DCMD_GET_HEALTH __DIOF(_DCMD_MISC, 1, uint32_t)
#endif

typedef struct pipeline_ctx {
    qtg_scenario_t scen;
    uint32_t       iterations;
    uint32_t       sensor_pid;
    uint32_t       planner_pid;
    uint32_t       actuator_pid;
    uint32_t       bg_pid;
    int            sensor_chid;
    int            planner_chid;
    int            actuator_chid;
    uint32_t       actuator_flags;
    bool           actuator_has_aid;
    int            act_rc;
    int            plan_rc;
} pipeline_ctx_t;

typedef union qtg_msg_or_pulse {
    qtg_ipc_request_t req;
    qtg_shim_pulse_t  shim_pulse;
#if defined(__QNX__) || defined(__QNXNTO__)
    struct _pulse     qnx_pulse;
#endif
} qtg_msg_or_pulse_t;

static bool qtg_handle_unblock_pulse(uint32_t srv_pid, uint32_t srv_tid,
                                     const qtg_msg_or_pulse_t *buf) {
#if defined(__QNX__) || defined(__QNXNTO__)
    if (buf->qnx_pulse.code == _PULSE_CODE_UNBLOCK) {
        rcvid_t urcv = (rcvid_t)(intptr_t)buf->qnx_pulse.value.sival_ptr;
        struct _msg_info uinfo;
        memset(&uinfo, 0, sizeof(uinfo));
        if (MsgInfo(urcv, &uinfo) == 0 && (uinfo.flags & _NTO_MI_UNBLOCK_REQ) != 0) {
            (void)qtg_shim_msg_error(srv_pid, srv_tid, (int64_t)urcv, EINTR);
        }
        return true;
    }
    return false;
#else
    (void)srv_pid; (void)srv_tid; (void)buf;
    return false;
#endif
}

static void *actuator_thread(void *arg) {
    pipeline_ctx_t *ctx = (pipeline_ctx_t *)arg;
#if defined(__QNX__) || defined(__QNXNTO__)
    if (qtg_shim_register_thread(ctx->actuator_pid, 1U, "brake_act", 12U, 2U) != 0) {
        ctx->act_rc = 1;
        return NULL;
    }
#endif
    int sensor_coid = -1;
    if (ctx->scen == QTG_SCEN_DEADLOCK) {
        sensor_coid = qtg_shim_connect_attach(ctx->sensor_pid, ctx->sensor_chid);
        if (sensor_coid < 0) {
            ctx->act_rc = 1;
            return NULL;
        }
    }

    uint32_t handled = 0U;
    uint32_t pulse_budget = 64U;
    uint32_t rejected = 0U;
    uint64_t reject_deadline = qtg_shim_now_ns() + QTG_REJECT_DEADLINE_NS;
    bool got_shutdown = false;
    bool deadlock_cb_issued = false;
    while (handled < ctx->iterations) {
        qtg_msg_or_pulse_t buf;
        qtg_shim_msg_info_t info;
        memset(&buf, 0, sizeof(buf));
        memset(&info, 0, sizeof(info));
        errno = 0;
        int64_t rcvid = qtg_shim_msg_receive(ctx->actuator_pid, 1U, ctx->actuator_chid,
                                             &buf, sizeof(buf), &info, 250U);
        if (rcvid < 0) {
            /* Fail closed on receive error before any deadlock callback was issued! */
            ctx->act_rc = 1;
            break;
        }
        if (rcvid == 0) {
            if (qtg_handle_unblock_pulse(ctx->actuator_pid, 1U, &buf)) {
                if (pulse_budget-- == 0U) { ctx->act_rc = 1; break; }
            } else {
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) {
                    ctx->act_rc = 1;
                    break;
                }
            }
            continue;
        }
        if (info.msglen != sizeof(qtg_ipc_request_t) || info.srcmsglen != sizeof(qtg_ipc_request_t)) {
            (void)qtg_shim_msg_error(ctx->actuator_pid, 1U, rcvid, EMSGSIZE);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { ctx->act_rc = 1; break; }
            continue;
        }
        qtg_ipc_request_t req = buf.req;
        if (req.type == QTG_MSG_TYPE_SHUTDOWN) {
            /* Sender identity check: only the sensor may shut the actuator down */
            if (info.pid != ctx->sensor_pid) {
                (void)qtg_shim_msg_error(ctx->actuator_pid, 1U, rcvid, EACCES);
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { ctx->act_rc = 1; break; }
                continue;
            }
            if (qtg_shim_msg_reply(ctx->actuator_pid, 1U, rcvid, 0, NULL, 0) != 0) {
                ctx->act_rc = 1;
            }
            got_shutdown = true;
            break;
        }
        /* Sender identity check: only the planner may issue actuator commands */
        if (info.pid != ctx->planner_pid) {
            (void)qtg_shim_msg_error(ctx->actuator_pid, 1U, rcvid, EACCES);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { ctx->act_rc = 1; break; }
            continue;
        }
        if (req.type != QTG_MSG_TYPE_ACTUATOR_CMD) {
            (void)qtg_shim_msg_error(ctx->actuator_pid, 1U, rcvid, EINVAL);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { ctx->act_rc = 1; break; }
            continue;
        }

        if (ctx->scen == QTG_SCEN_DEADLOCK) {
            deadlock_cb_issued = true;
            /* QTG_FAULT_DEADLOCK_SIM_BEGIN */
            qtg_ipc_request_t cb = { .type = QTG_MSG_TYPE_STATUS_QUERY, .seq = req.seq };
            qtg_ipc_reply_t cb_rep;
            memset(&cb_rep, QTG_REPLY_PREFILL, sizeof(cb_rep));
            int64_t cb_rc = qtg_shim_msg_send(ctx->actuator_pid, 1U, sensor_coid,
                                  &cb, sizeof(cb), &cb_rep, sizeof(cb_rep), 75U);
            if (cb_rc < 0) {
                int send_err = errno ? errno : EIO;
                (void)qtg_shim_msg_error(ctx->actuator_pid, 1U, rcvid, send_err);
                if (send_err != ETIMEDOUT) ctx->act_rc = 1;
                break;
            }
            if (qtg_validate_ipc_reply(cb_rc, &cb_rep, QTG_MSG_TYPE_STATUS_QUERY, req.seq) != 0) {
                /* Malformed or positive-status callback reply: fail instead of replying success */
                (void)qtg_shim_msg_error(ctx->actuator_pid, 1U, rcvid, EPROTO);
                ctx->act_rc = 1;
                break;
            }
            /* QTG_FAULT_DEADLOCK_SIM_END */
        } else if (ctx->scen == QTG_SCEN_PRIO_INVERSION &&
                   (ctx->actuator_flags & QTG_SHIM_CHF_FIXED_PRIORITY) != 0U) {
            /* _NTO_CHF_FIXED_PRIORITY prevented actuator (prio 12) from inheriting planner/sensor prio 50.
             * Removing QTG_SHIM_CHF_FIXED_PRIORITY restores inheritance (50 > 30) and eliminates preemption. */
            qtg_shim_simulate_preempt(ctx->actuator_pid, 1U, ctx->bg_pid, 1U, 30U, 0U, 420U);
        } else if (ctx->scen == QTG_SCEN_AID_CAP && !ctx->actuator_has_aid) {
            /* QNX 8.0 PROCMGR_AID_PRIORITY ceiling (63) capped actuator while serving prio-120 client.
             * Retaining PROCMGR_AID_PRIORITY allows inheritance to 120 (> 80) and eliminates preemption. */
            qtg_shim_simulate_preempt(ctx->actuator_pid, 1U, ctx->bg_pid, 1U, 80U, 0U, 380U);
        } else {
            qtg_shim_simulate_work(ctx->actuator_pid, 1U, 2U, 22U);
        }

        qtg_ipc_reply_t rep = {
            .magic = QTG_IPC_REPLY_MAGIC,
            .type = QTG_MSG_TYPE_ACTUATOR_CMD,
            .status = 0,
            .seq = req.seq,
            .handle_ns = qtg_shim_now_ns(),
            .applied_torque_mNm = req.target_torque_mNm,
            .tail_magic = QTG_IPC_REPLY_TAIL
        };
        if (qtg_shim_msg_reply(ctx->actuator_pid, 1U, rcvid, 0, &rep, sizeof(rep)) != 0) {
            ctx->act_rc = 1;
            break;
        }
        handled++;
    }
    if (!got_shutdown && handled < ctx->iterations && !(ctx->scen == QTG_SCEN_DEADLOCK && deadlock_cb_issued)) {
        ctx->act_rc = 1;
    }

    if (sensor_coid >= 0) qtg_shim_connect_detach(sensor_coid);
    return NULL;
}

static void *planner_thread(void *arg) {
    pipeline_ctx_t *ctx = (pipeline_ctx_t *)arg;
#if defined(__QNX__) || defined(__QNXNTO__)
    uint32_t plan_prio = (ctx->scen == QTG_SCEN_AID_CAP) ? 115U : 45U;
    if (qtg_shim_register_thread(ctx->planner_pid, 1U, "traj_planner", plan_prio, 1U) != 0) {
        ctx->plan_rc = 1;
        return NULL;
    }
#endif
    int act_coid = qtg_shim_connect_attach(ctx->actuator_pid, ctx->actuator_chid);
    if (act_coid < 0) {
        ctx->plan_rc = 1;
        return NULL;
    }

    uint32_t handled = 0U;
    uint32_t pulse_budget = 64U;
    uint32_t rejected = 0U;
    uint64_t reject_deadline = qtg_shim_now_ns() + QTG_REJECT_DEADLINE_NS;
    bool got_shutdown = false;
    bool forwarded_req = false;
    while (handled < ctx->iterations) {
        qtg_msg_or_pulse_t buf;
        qtg_shim_msg_info_t info;
        memset(&buf, 0, sizeof(buf));
        memset(&info, 0, sizeof(info));
        errno = 0;
        int64_t rcvid = qtg_shim_msg_receive(ctx->planner_pid, 1U, ctx->planner_chid,
                                             &buf, sizeof(buf), &info, 250U);
        if (rcvid < 0) {
            /* Fail closed on receive timeout/error before handling a request */
            ctx->plan_rc = 1;
            break;
        }
        if (rcvid == 0) {
            if (qtg_handle_unblock_pulse(ctx->planner_pid, 1U, &buf)) {
                if (pulse_budget-- == 0U) { ctx->plan_rc = 1; break; }
            } else {
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) {
                    ctx->plan_rc = 1;
                    break;
                }
            }
            continue;
        }
        if (info.msglen != sizeof(qtg_ipc_request_t) || info.srcmsglen != sizeof(qtg_ipc_request_t)) {
            (void)qtg_shim_msg_error(ctx->planner_pid, 1U, rcvid, EMSGSIZE);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { ctx->plan_rc = 1; break; }
            continue;
        }
        /* Sender identity check: only the sensor may talk to the planner */
        if (info.pid != ctx->sensor_pid) {
            (void)qtg_shim_msg_error(ctx->planner_pid, 1U, rcvid, EACCES);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { ctx->plan_rc = 1; break; }
            continue;
        }
        qtg_ipc_request_t req = buf.req;
        if (req.type == QTG_MSG_TYPE_SHUTDOWN) {
            if (qtg_shim_msg_reply(ctx->planner_pid, 1U, rcvid, 0, NULL, 0) != 0) {
                ctx->plan_rc = 1;
            }
            got_shutdown = true;
            break;
        }
        if (req.type != QTG_MSG_TYPE_PLAN_COMPUTE) {
            (void)qtg_shim_msg_error(ctx->planner_pid, 1U, rcvid, EINVAL);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { ctx->plan_rc = 1; break; }
            continue;
        }

        qtg_shim_simulate_work(ctx->planner_pid, 1U, 1U, 18U);
        qtg_ipc_request_t act_req = {
            .type = QTG_MSG_TYPE_ACTUATOR_CMD,
            .seq = req.seq,
            .sensor_distance_mm = req.sensor_distance_mm,
            .target_torque_mNm = (req.sensor_distance_mm < 5000) ? -450 : 120
        };
        qtg_ipc_reply_t act_rep;
        memset(&act_rep, QTG_REPLY_PREFILL, sizeof(act_rep));
        forwarded_req = true;
        int64_t rc = qtg_shim_msg_send(ctx->planner_pid, 1U, act_coid,
                                       &act_req, sizeof(act_req), &act_rep, sizeof(act_rep),
                                       (ctx->scen == QTG_SCEN_DEADLOCK) ? 45U : 200U);
        if (rc < 0) {
            int send_err = errno ? errno : EIO;
            (void)qtg_shim_msg_error(ctx->planner_pid, 1U, rcvid, send_err);
            if (ctx->scen != QTG_SCEN_DEADLOCK || send_err != ETIMEDOUT) ctx->plan_rc = 1;
            break;
        }
        if (qtg_validate_ipc_reply(rc, &act_rep, QTG_MSG_TYPE_ACTUATOR_CMD, act_req.seq) != 0) {
            (void)qtg_shim_msg_error(ctx->planner_pid, 1U, rcvid, EPROTO);
            ctx->plan_rc = 1;
            break;
        }

        qtg_ipc_reply_t rep = {
            .magic = QTG_IPC_REPLY_MAGIC,
            .type = QTG_MSG_TYPE_PLAN_COMPUTE,
            .status = 0,
            .seq = req.seq,
            .handle_ns = qtg_shim_now_ns(),
            .applied_torque_mNm = act_rep.applied_torque_mNm,
            .tail_magic = QTG_IPC_REPLY_TAIL
        };
        if (qtg_shim_msg_reply(ctx->planner_pid, 1U, rcvid, 0, &rep, sizeof(rep)) != 0) {
            ctx->plan_rc = 1;
            break;
        }
        handled++;
    }
    if (!got_shutdown && handled < ctx->iterations && !(ctx->scen == QTG_SCEN_DEADLOCK && forwarded_req)) {
        ctx->plan_rc = 1;
    }

    qtg_shim_connect_detach(act_coid);
    return NULL;
}

int qtg_run_demo_scenario(qtg_scenario_t scen, const char *kev_out_path, uint32_t iterations) {
    if (iterations == 0U) iterations = 12U;
    if (iterations > QTG_MAX_ITERS) iterations = QTG_MAX_ITERS;
    if (scen == QTG_SCEN_DEADLOCK) iterations = 1U;

    if (qtg_shim_init(kev_out_path, 4U) != 0) {
        return -1;
    }

    pipeline_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.scen = scen;
    ctx.iterations = iterations;

    bool act_has_aid = (scen != QTG_SCEN_AID_CAP);
    uint32_t sensor_prio = (scen == QTG_SCEN_AID_CAP) ? 120U : 50U;
    uint32_t planner_prio = (scen == QTG_SCEN_AID_CAP) ? 115U : 45U;
    uint32_t act_base_prio = 12U;
    uint32_t act_flags = QTG_SHIM_CHF_UNBLOCK;
    if (scen == QTG_SCEN_PRIO_INVERSION) {
        act_flags |= QTG_SHIM_CHF_FIXED_PRIORITY; /* Bug: disables priority inheritance */
    }
    ctx.actuator_flags = act_flags;
    ctx.actuator_has_aid = act_has_aid;

    ctx.sensor_pid   = qtg_shim_register_proc(101U, "qtg_sensor_rm",   true);
    ctx.planner_pid  = qtg_shim_register_proc(102U, "qtg_planner_rm",  true);
    ctx.actuator_pid = qtg_shim_register_proc(103U, "qtg_actuator_rm", act_has_aid);
    ctx.bg_pid       = qtg_shim_register_proc(104U, "qtg_telemetry_bg", true);

    if (qtg_shim_register_thread(ctx.sensor_pid, 1U, "lidar_fusion", sensor_prio, 0U) != 0) {
        qtg_shim_shutdown();
        return -1;
    }
#if !defined(__QNX__) && !defined(__QNXNTO__)
    if (qtg_shim_register_thread(ctx.planner_pid, 1U, "traj_planner", planner_prio, 1U) != 0 ||
        qtg_shim_register_thread(ctx.actuator_pid, 1U, "brake_act", act_base_prio, 2U) != 0 ||
        qtg_shim_register_thread(ctx.bg_pid, 1U, "diag_logger",
                                 (scen == QTG_SCEN_AID_CAP) ? 80U : 30U, 0U) != 0) {
        qtg_shim_shutdown();
        return -1;
    }
#else
    (void)planner_prio; (void)act_base_prio;
#endif

#if defined(__QNX__) || defined(__QNXNTO__)
    uint32_t sensor_flags = (scen == QTG_SCEN_DEADLOCK) ? QTG_SHIM_CHF_NONE : QTG_SHIM_CHF_UNBLOCK;
#else
    uint32_t sensor_flags = QTG_SHIM_CHF_UNBLOCK;
#endif
    ctx.sensor_chid   = qtg_shim_channel_create(ctx.sensor_pid, 1U, sensor_flags, "/dev/qtg_sensor");
    ctx.planner_chid  = qtg_shim_channel_create(ctx.planner_pid, 1U, QTG_SHIM_CHF_UNBLOCK, "/dev/qtg_planner");
    ctx.actuator_chid = qtg_shim_channel_create(ctx.actuator_pid, 1U, act_flags, "/dev/qtg_actuator");
    if (ctx.sensor_chid < 0 || ctx.planner_chid < 0 || ctx.actuator_chid < 0) {
        qtg_shim_shutdown();
        return -1;
    }

#if !defined(__QNX__) && !defined(__QNXNTO__)
    if (scen == QTG_SCEN_HEALTHY) {
        if (qtg_shim_configure_sporadic(ctx.bg_pid, 1U, 30U, 10U, 100U, 15U, 4U) != 0) {
            qtg_shim_shutdown();
            return -1;
        }
    }
#endif

    if (scen == QTG_SCEN_APS_LEGACY) {
        qtg_shim_trace_aps_legacy_record(0U, 0U, "System",       25U,  0U, 100U, false);
        qtg_shim_trace_aps_legacy_record(0U, 1U, "ADAS_Control", 50U, 15U, 100U, true);
        qtg_shim_trace_aps_legacy_record(0U, 2U, "Infotainment", 25U,  0U, 100U, false);
    }

    if (scen == QTG_SCEN_PULSE_STORM) {
        int coid = qtg_shim_connect_attach(ctx.actuator_pid, ctx.actuator_chid);
        if (coid < 0) {
            qtg_shim_shutdown();
            return -1;
        }
        int ps_rc = 0;
        for (uint32_t i = 0; i < 40U; i++) {
            if (qtg_shim_msg_send_pulse(ctx.sensor_pid, 1U, coid, 40, QTG_SHIM_PULSE_CODE_TICK, i) < 0) {
                ps_rc = -1;
                break;
            }
        }
        for (uint32_t i = 0; ps_rc == 0 && i < 4U; i++) {
            qtg_shim_pulse_t p;
            if (qtg_shim_msg_receive(ctx.actuator_pid, 1U, ctx.actuator_chid, &p, sizeof(p), NULL, 20U) != 0) {
                ps_rc = -1;
                break;
            }
        }
        qtg_shim_connect_detach(coid);
        qtg_shim_shutdown();
        return ps_rc;
    }

    pthread_t th_act, th_plan;
    if (pthread_create(&th_act, NULL, actuator_thread, &ctx) != 0) {
        qtg_shim_shutdown();
        return -1;
    }
    if (pthread_create(&th_plan, NULL, planner_thread, &ctx) != 0) {
        pthread_join(th_act, NULL);
        qtg_shim_shutdown();
        return -1;
    }

    int plan_coid = qtg_shim_connect_attach(ctx.planner_pid, ctx.planner_chid);
    int send_rc = (plan_coid < 0) ? 1 : 0;
    uint32_t completed_reqs = 0U;
    uint32_t deadlock_timeouts = 0U;
    for (uint32_t i = 0; send_rc == 0 && i < iterations; i++) {
        qtg_shim_trace_marker(0U, QTG_USER_MARKER, (uint32_t)scen, i);
        qtg_ipc_request_t req = {
            .type = QTG_MSG_TYPE_PLAN_COMPUTE,
            .seq = i + 1U,
            .emit_ns = qtg_shim_now_ns(),
            .sensor_distance_mm = 3200 + (int32_t)(i * 150U)
        };
        qtg_ipc_reply_t rep;
        memset(&rep, QTG_REPLY_PREFILL, sizeof(rep));
        errno = 0;
        int64_t rc = qtg_shim_msg_send(ctx.sensor_pid, 1U, plan_coid,
                                       &req, sizeof(req), &rep, sizeof(rep),
                                       (scen == QTG_SCEN_DEADLOCK) ? 35U : 200U);
        int send_err = errno;
        if (qtg_validate_ipc_reply(rc, &rep, QTG_MSG_TYPE_PLAN_COMPUTE, req.seq) == 0) {
            completed_reqs++;
        } else if (scen == QTG_SCEN_DEADLOCK && rc < 0 && send_err == ETIMEDOUT) {
            deadlock_timeouts++;
        } else {
            send_rc = 1;
            break;
        }
    }
    if (plan_coid >= 0) qtg_shim_connect_detach(plan_coid);

    pthread_join(th_plan, NULL);
    pthread_join(th_act, NULL);
    qtg_shim_shutdown();
    if (scen == QTG_SCEN_DEADLOCK) {
        if (completed_reqs == 0U && deadlock_timeouts == 0U) send_rc = 1;
    } else if (completed_reqs != iterations) {
        send_rc = 1;
    }
    return (send_rc == 0 && ctx.act_rc == 0 && ctx.plan_rc == 0) ? 0 : -1;
}

int qtg_parse_scenario_name(const char *name, qtg_scenario_t *out) {
    if (!name || !out) return -1;
    if (strcmp(name, "healthy") == 0)         { *out = QTG_SCEN_HEALTHY; return 0; }
    if (strcmp(name, "deadlock") == 0)        { *out = QTG_SCEN_DEADLOCK; return 0; }
    if (strcmp(name, "prio-inversion") == 0)  { *out = QTG_SCEN_PRIO_INVERSION; return 0; }
    if (strcmp(name, "aid-cap") == 0)         { *out = QTG_SCEN_AID_CAP; return 0; }
    if (strcmp(name, "pulse-storm") == 0)     { *out = QTG_SCEN_PULSE_STORM; return 0; }
    if (strcmp(name, "aps-legacy") == 0)      { *out = QTG_SCEN_APS_LEGACY; return 0; }
    return -1;
}

const char *qtg_scenario_name(qtg_scenario_t scen) {
    switch (scen) {
        case QTG_SCEN_HEALTHY:        return "healthy";
        case QTG_SCEN_DEADLOCK:       return "deadlock";
        case QTG_SCEN_PRIO_INVERSION: return "prio-inversion";
        case QTG_SCEN_AID_CAP:        return "aid-cap";
        case QTG_SCEN_PULSE_STORM:    return "pulse-storm";
        case QTG_SCEN_APS_LEGACY:     return "aps-legacy";
        default:                      return "unknown";
    }
}

size_t qtg_sensor_snap_read(qtg_sensor_snap_t *s, int64_t *offset, uint32_t *counter,
                            char *out_buf, size_t req_bytes) {
    if (!s || !offset || !counter || !out_buf || !req_bytes || *offset < 0) return 0U;
    if (!s->snap_ready || *offset == 0) {
        uint32_t seq = ++(*counter);
        int full_len = snprintf(s->snap, sizeof(s->snap),
                                "qtg_sensor seq=%u distance_mm=%u qnx8=ok\n",
                                seq, 3200U + (seq % 500U));
        if (full_len < 0) full_len = 0;
        if ((size_t)full_len >= sizeof(s->snap)) full_len = (int)(sizeof(s->snap) - 1U);
        s->snap_len = (size_t)full_len;
        s->snap_seq = seq;
        s->snap_ready = true;
    }
    if (*offset < 0 || (size_t)(*offset) >= s->snap_len) {
        return 0U;
    }
    size_t avail = s->snap_len - (size_t)(*offset);
    size_t to_send = (avail < req_bytes) ? avail : req_bytes;
    memcpy(out_buf, s->snap + (size_t)(*offset), to_send);
    *offset += (int64_t)to_send;
    return to_send;
}

#if defined(QTG_BUILD_RESMGR_BIN)

#if defined(__QNX__) || defined(__QNXNTO__)
/* Genuine QNX OS 8.0 Resource Manager daemon exposing /dev/qtg_sensor with per-OCB read snapshots */
typedef struct qtg_ocb {
    iofunc_ocb_t      base;
    qtg_sensor_snap_t state;
} qtg_ocb_t;

static resmgr_connect_funcs_t g_connect_funcs;
static resmgr_io_funcs_t      g_io_funcs;
static iofunc_attr_t          g_attr;
static iofunc_mount_t         g_mount;
static uint32_t               g_read_counter = 0U;

static IOFUNC_OCB_T *qtg_ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr) {
    (void)ctp;
    (void)attr;
    qtg_ocb_t *qocb = (qtg_ocb_t *)calloc(1U, sizeof(qtg_ocb_t));
    return qocb ? &qocb->base : NULL;
}

static void qtg_ocb_free(IOFUNC_OCB_T *ocb) {
    free(ocb);
}

static iofunc_funcs_t g_ocb_funcs = {
    _IOFUNC_NFUNCS,
    qtg_ocb_calloc,
    qtg_ocb_free,
    NULL,
    NULL,
    NULL
};

static int qtg_io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;

    /* Reject offset/special xtypes explicitly instead of misusing sequential ocb->offset */
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    qtg_ocb_t *qocb = (qtg_ocb_t *)ocb;
    size_t req_bytes = (size_t)_IO_READ_GET_NBYTES(msg);
    /* nbytes == 0: reply 0 bytes immediately WITHOUT generating a snapshot
     * (no sequence-number consumption) and WITHOUT advancing ocb->offset */
    if (req_bytes == 0U) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    char chunk[128];
    if (req_bytes > sizeof(chunk)) req_bytes = sizeof(chunk);
    int64_t next_off = (int64_t)ocb->offset;
    size_t to_send = qtg_sensor_snap_read(&qocb->state, &next_off, &g_read_counter, chunk, req_bytes);
    if (to_send == 0U) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, QTG_USER_MARKER, 0x52454144U, qocb->state.snap_seq);
    if (MsgReply(ctp->rcvid, (int64_t)to_send, chunk, to_send) == -1) {
        return _RESMGR_NOREPLY; /* Do NOT advance ocb->offset when delivery fails */
    }
    ocb->offset = (int)next_off;
    return _RESMGR_NOREPLY;
}

static int qtg_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) return status;
    uint32_t *val = (uint32_t *)_DEVCTL_DATA(msg->i);
    if (msg->i.dcmd == QTG_DCMD_GET_HEALTH) {
        *val = g_read_counter;
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = sizeof(uint32_t);
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(uint32_t));
    }
    return ENOSYS;
}

static int run_qnx8_resmgr_daemon(const char *dev_path) {
    dispatch_t *dpp = dispatch_create();
    if (!dpp) { perror("dispatch_create"); return 1; }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 2;
    rattr.msg_max_size = 2048;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_connect_funcs,
                     _RESMGR_IO_NFUNCS, &g_io_funcs);
    g_io_funcs.read   = qtg_io_read;
    g_io_funcs.devctl = qtg_io_devctl;
    iofunc_attr_init(&g_attr, S_IFCHR | 0666, NULL, NULL);
    memset(&g_mount, 0, sizeof(g_mount));
    g_mount.funcs = &g_ocb_funcs;
    g_attr.mount = &g_mount;

    if (resmgr_attach(dpp, &rattr, dev_path, _FTYPE_ANY, 0,
                      &g_connect_funcs, &g_io_funcs, &g_attr) == -1) {
        perror("resmgr_attach");
        return 1;
    }

    /* Drop root while retaining PROCMGR_AID_PRIORITY per QNX 8.0 least-privilege best practice */
    if (qtg_shim_drop_privileges_keep_priority(true) != 0) {
        perror("qtg_shim_drop_privileges_keep_priority");
        return 1;
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (!ctp) { perror("dispatch_context_alloc"); return 1; }

    printf("[qtg-resmgr-node] QNX 8.0 Resource Manager mounted at %s\n", dev_path);
    fflush(stdout);
    while (1) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            perror("dispatch_block");
            return 1;
        }
        dispatch_handler(ctp);
    }
    return 0;
}

/* ===================== GENUINE MULTI-PROCESS QNX OS 8.0 PIPELINE =====================
 * Spawns 3-4 distinct QNX OS 8.0 processes (`qtg_sensor_rm`, `qtg_planner_rm`,
 * `qtg_actuator_rm`, and `qtg_telemetry_bg`) via fork()+execv() so procnto-smp-instr
 * emits distinct PIDs and real PROCCREATE_NAME records in tracelogger .kev streams,
 * exercises real resmgr_attach("/dev/qtg_sensor"), and reproduces genuine non-root
 * setuid(1000) PROCMGR_AID_PRIORITY ceiling-63 inheritance capping! */

#define QTG_BG_SHUTDOWN_PULSE_MAGIC 0x53485554U

#define QTG_MP_BOOT_MAGIC   0x51544742U /* "QTGB" */
#define QTG_MP_BOOT_VERSION 1U
#define QTG_MP_BOOT_TAIL    0x51544754U /* "QTGT" terminal completion sentinel */

typedef struct qtg_mp_reg {
    uint32_t role; /* 1=actuator, 2=planner, 3=bg */
    uint32_t pid;
    int32_t  chid;
} qtg_mp_reg_t;

typedef struct qtg_mp_cfg {
    uint32_t magic;        /* QTG_MP_BOOT_MAGIC header framing */
    uint32_t version;      /* QTG_MP_BOOT_VERSION */
    uint32_t sensor_pid;
    int32_t  sensor_chid;
    uint32_t planner_pid;
    int32_t  planner_chid;
    uint32_t actuator_pid;
    int32_t  actuator_chid;
    uint32_t bg_pid;
    int32_t  bg_chid;
    uint32_t parent_pid;
    uint32_t self_pid;    /* pid of the child this cfg reply is addressed to */
    int32_t  status;        /* 0 == bootstrap OK */
    uint32_t tail_magic;   /* QTG_MP_BOOT_TAIL terminal sentinel (must be exact last byte) */
} qtg_mp_cfg_t;

_Static_assert(offsetof(qtg_mp_cfg_t, tail_magic) + sizeof(uint32_t) == sizeof(qtg_mp_cfg_t),
               "qtg_mp_cfg_t tail_magic must be the terminal field at the exact last byte");

typedef qtg_mp_reg_t qtg_mp_boot_msg_t;

/* Bootstrap receive storage large enough for BOTH struct _pulse and qtg_mp_cfg_t */
typedef union qtg_mp_boot_rx {
    struct _pulse     pulse;
    qtg_mp_boot_msg_t msg;
    qtg_mp_cfg_t      cfg;
} qtg_mp_boot_rx_t;

/* Validate the bootstrap cfg reply: exact framing, status, and live kernel identities */
static int qtg_validate_mp_cfg(const qtg_mp_cfg_t *cfg, uint32_t self_pid, uint32_t role, int self_chid, qtg_scenario_t scen) {
    if (!cfg) return -1;
    if (cfg->magic != QTG_MP_BOOT_MAGIC || cfg->version != QTG_MP_BOOT_VERSION ||
        cfg->tail_magic != QTG_MP_BOOT_TAIL) return -1;
    if (cfg->status != 0) return -1;
    if (cfg->parent_pid != (uint32_t)getppid()) return -1;
    if (cfg->sensor_pid != (uint32_t)getppid()) return -1;
    if (cfg->self_pid != self_pid) return -1;
    uint32_t self_role_pid = (role == 1U) ? cfg->actuator_pid
                             : (role == 2U) ? cfg->planner_pid : cfg->bg_pid;
    if (self_role_pid != self_pid) return -1;
    if (cfg->sensor_pid == 0U) return -1;
    uint32_t pids[4]  = { cfg->sensor_pid, cfg->planner_pid, cfg->actuator_pid, cfg->bg_pid };
    int32_t  chids[4] = { cfg->sensor_chid, cfg->planner_chid, cfg->actuator_chid, cfg->bg_chid };
    bool required[4] = { true, scen != QTG_SCEN_PULSE_STORM, true,
                         scen == QTG_SCEN_PRIO_INVERSION || scen == QTG_SCEN_AID_CAP };
    for (int i = 0; i < 4; i++) {
        if (!required[i]) {
            if (pids[i] != 0U || chids[i] != -1) return -1;
            continue;
        }
        if (pids[i] == 0U || (pids[i] == self_pid && chids[i] != self_chid)) return -1;
        if (chids[i] <= 0) return -1;                /* positive peer CHIDs only */
        for (int j = i + 1; j < 4; j++) {
            if (pids[j] != 0U && pids[i] == pids[j]) return -1; /* distinct peer PIDs */
        }
    }
    return 0;
}

/* Cross-check a live connection via ConnectServerInfo: the coid must be served by expected_pid */
static int qtg_check_coid_server(int coid, uint32_t expected_pid, const char *label) {
    struct _server_info sinfo;
    memset(&sinfo, 0, sizeof(sinfo));
    /* QNX returns the first matching connection ID at or above coid. */
    int found = ConnectServerInfo(0, coid, &sinfo);
    if (found != coid) {
        if (found >= 0) errno = EBADF;
        perror(label);
        return -1;
    }
    if ((uint32_t)sinfo.pid != expected_pid) {
        fprintf(stderr, "[qtg-resmgr-node] %s: coid=%d served by pid=%d, expected pid=%u\n",
                label, coid, (int)sinfo.pid, expected_pid);
        errno = EACCES;
        return -1;
    }
    return 0;
}

/* Keep at most 12 work pulses outstanding even for larger --iters.
 * Drain the last partial group of each burst before advancing. */
static bool telemetry_due(uint32_t done, uint32_t total) {
    uint32_t half = total / 2U;
    uint32_t in_burst = done > half ? done - half : done;
    return done == half || done == total || in_burst % 12U == 0U;
}

static int run_mp_bg_process(qtg_scenario_t scen, uint32_t expected_iters,
                             uint32_t parent_pid, int boot_chid) {
    uint32_t bg_prio = (scen == QTG_SCEN_AID_CAP) ? 80U : 30U;
    if (scen == QTG_SCEN_AID_CAP) {
        /* Drop to uid=1000 WITH PROCMGR_AID_PRIORITY retained so (a) bg proves non-root prio 80 > 63
         * works with PROCMGR_AID_PRIORITY and (b) non-root uid=1000 actuator can deliver trigger pulses
         * to bg without hitting QNX EPERM on cross-UID MsgSendPulse into a root-owned channel! */
        if (qtg_shim_drop_privileges_keep_priority(true) != 0) {
            perror("bg drop_privileges_keep_priority");
            return 1;
        }
    }
    if (qtg_shim_register_thread((uint32_t)getpid(), 1U, "diag_logger", bg_prio, 0U) != 0) {
        perror("bg register_thread");
        return 1;
    }
    /* In the split layout the same pulse handler and CPU work run on CPU 1. */
    uintptr_t mask = placement == SPLIT ? 2U : 1U;
    if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)mask) == -1) {
        perror("bg ThreadCtl RUNMASK");
        return 1;
    }
    /* Fixed-priority trigger channel keeps bg_prio (30/80) even when triggered by pulse */
    int ch = ChannelCreate(_NTO_CHF_FIXED_PRIORITY | _NTO_CHF_SENDER_LEN);
    if (ch < 0) { perror("bg ChannelCreate"); return 1; }
    int bc = qtg_shim_connect_attach(parent_pid, boot_chid);
    if (bc < 0) { perror("bg ConnectAttach"); return 1; }
    if (qtg_check_coid_server(bc, parent_pid, "bg boot coid") != 0) {
        qtg_shim_connect_detach(bc);
        return 1;
    }
    qtg_mp_reg_t reg = { .role = 3U, .pid = (uint32_t)getpid(), .chid = ch };
    qtg_mp_cfg_t cfg;
    memset(&cfg, QTG_REPLY_PREFILL, sizeof(cfg)); /* invalid pre-fill: truncated reply cannot validate */
    int64_t boot_rc = qtg_shim_msg_send((uint32_t)getpid(), 1U, bc, &reg, sizeof(reg), &cfg, sizeof(cfg), 1000U);
    if (boot_rc != 0) { /* strict: positive non-zero status is a failure too */
        perror("bg bootstrap MsgSend");
        qtg_shim_connect_detach(bc);
        return 1;
    }
    if (qtg_validate_mp_cfg(&cfg, (uint32_t)getpid(), 3U, ch, scen) != 0) {
        fprintf(stderr, "[qtg_telemetry_bg] invalid bootstrap cfg reply\n");
        qtg_shim_connect_detach(bc);
        return 1;
    }
    /* Keep this verified connection for the drain notifications. */
    if (!continuous) qtg_shim_connect_detach(bc);

    /* Stay alive across arbitrary iteration counts (up to QTG_MAX_ITERS) until authenticated shutdown!
     * IPC authorization is bound to live kernel identities: pulses are NEVER authorized by
     * pulse code/value alone, only when they arrive on a connection (scoid) that a verified peer
     * registered first via an authenticated message on the SAME coid. */
    int bg_rc = 0;
    uint32_t triggers_seen = 0U;
    bool got_shutdown = false;
    int registered_actuator_scoid = -1; /* only actuator legitimately sends pulses to bg */
    uint32_t rejected = 0U;
    uint64_t reject_deadline = qtg_shim_now_ns() + QTG_REJECT_DEADLINE_NS;
    uint32_t max_receives = expected_iters + 128U;
    for (uint32_t k = 0; k < max_receives; k++) {
        qtg_msg_or_pulse_t buf;
        qtg_shim_msg_info_t info;
        memset(&buf, 0, sizeof(buf));
        memset(&info, 0, sizeof(info));
        errno = 0;
        int64_t rcvid = qtg_shim_msg_receive((uint32_t)getpid(), 1U, ch, &buf, sizeof(buf), &info, 2000U);
        if (rcvid < 0) {
            bg_rc = 1;
            break;
        }
        if (rcvid == 0) {
            struct _pulse p = buf.qnx_pulse;
            if (p.code == _PULSE_CODE_DISCONNECT) {
                /* Live connection teardown: clear actuator registration on disconnect */
                if (p.scoid == registered_actuator_scoid) registered_actuator_scoid = -1;
                (void)ConnectDetach(p.scoid);
                continue;
            }
            if (p.code == QTG_SHIM_PULSE_CODE_PING &&
                registered_actuator_scoid >= 0 && p.scoid == registered_actuator_scoid) {
                triggers_seen++;
                uint32_t dur_us = (uint32_t)p.value.sival_int;
                if (dur_us == 0U || dur_us > 2000U) dur_us = 400U;
                uint64_t deadline = qtg_shim_now_ns() + (uint64_t)dur_us * 1000ULL;
                while (qtg_shim_now_ns() < deadline) {
                    /* Keep the full background workload in both layouts. */
                }
                if (continuous && telemetry_due(triggers_seen, expected_iters)) {
                    if (qtg_shim_msg_send((uint32_t)getpid(), 1U, bc,
                                          &triggers_seen, sizeof(triggers_seen),
                                          NULL, 0, 250U) != 0) {
                        perror("telemetry drain");
                        bg_rc = 1;
                        break;
                    }
                }
            } else if (p.code == QTG_SHIM_PULSE_CODE_TICK &&
                       (uint32_t)p.value.sival_int == QTG_BG_SHUTDOWN_PULSE_MAGIC &&
                       registered_actuator_scoid >= 0 && p.scoid == registered_actuator_scoid) {
                got_shutdown = true;
                break; /* authenticated shutdown pulse from registered actuator connection */
            } else {
                /* Reject unauthorized/mismatched pulse scoid or unexpected pulse code;
                 * bound by count AND monotonic deadline so flood traffic cannot stall bg. */
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) {
                    bg_rc = 1;
                    break;
                }
                continue;
            }
        } else {
            if (info.msglen != sizeof(qtg_ipc_request_t) || info.srcmsglen != sizeof(qtg_ipc_request_t)) {
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EMSGSIZE);
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { bg_rc = 1; break; }
                continue;
            }
            /* Authenticated registration of actuator's live connection for subsequent pulses */
            if (buf.req.type == QTG_MSG_TYPE_PING &&
                info.pid == cfg.actuator_pid && info.scoid >= 0) {
                registered_actuator_scoid = info.scoid;
                qtg_ipc_reply_t ack = {
                    .magic = QTG_IPC_REPLY_MAGIC,
                    .type = QTG_MSG_TYPE_PING,
                    .status = 0,
                    .seq = buf.req.seq,
                    .tail_magic = QTG_IPC_REPLY_TAIL
                };
                if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, rcvid, 0, &ack, sizeof(ack)) != 0) {
                    perror("bg registration MsgReply");
                    bg_rc = 1;
                    break;
                }
                continue;
            }
            if (info.pid != cfg.sensor_pid) {
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EACCES);
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { bg_rc = 1; break; }
                continue;
            }
            if (buf.req.type != QTG_MSG_TYPE_SHUTDOWN) {
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EINVAL);
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { bg_rc = 1; break; }
                continue;
            }
            if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, rcvid, 0, NULL, 0) != 0) {
                perror("bg shutdown MsgReply");
                bg_rc = 1;
            }
            got_shutdown = true;
            break;
        }
    }
    if (continuous) qtg_shim_connect_detach(bc);
    if (!got_shutdown || triggers_seen != expected_iters) {
        fprintf(stderr, "[qtg_telemetry_bg] incomplete run: triggers=%u/%u shutdown=%d\n",
                triggers_seen, expected_iters, got_shutdown ? 1 : 0);
        bg_rc = 1;
    }
    return bg_rc;
}

static int run_mp_actuator_process(qtg_scenario_t scen, uint32_t iterations,
                                   uint32_t parent_pid, int boot_chid) {
    if (qtg_shim_register_thread((uint32_t)getpid(), 1U, "brake_act", 12U, 0U) != 0) {
        perror("actuator register_thread");
        return 1;
    }
    if (scen == QTG_SCEN_PRIO_INVERSION || scen == QTG_SCEN_AID_CAP) {
        if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)1U) == -1) {
            perror("actuator ThreadCtl RUNMASK");
            return 1;
        }
    }
    if (scen == QTG_SCEN_AID_CAP) {
        /* GENUINE QNX OS 8.0 non-root privilege drop WITHOUT PROCMGR_AID_PRIORITY:
         * procnto-smp-instr itself caps inherited priority at exactly 63! */
        if (qtg_shim_drop_privileges_keep_priority(false) != 0) {
            perror("actuator drop_privileges");
            return 1;
        }
    }
    uint32_t ch_flags = QTG_SHIM_CHF_UNBLOCK;
    if (scen == QTG_SCEN_PRIO_INVERSION && placement == COLD) {
        ch_flags |= QTG_SHIM_CHF_FIXED_PRIORITY; /* Bug: disables priority inheritance */
    }
    int ch = qtg_shim_channel_create((uint32_t)getpid(), 1U, ch_flags, "/dev/qtg_actuator");
    if (ch < 0) { perror("actuator ChannelCreate"); return 1; }

    int bc = qtg_shim_connect_attach(parent_pid, boot_chid);
    if (bc < 0) { perror("actuator bootstrap ConnectAttach"); return 1; }
    if (qtg_check_coid_server(bc, parent_pid, "actuator boot coid") != 0) {
        qtg_shim_connect_detach(bc);
        return 1;
    }
    qtg_mp_reg_t reg = { .role = 1U, .pid = (uint32_t)getpid(), .chid = ch };
    qtg_mp_cfg_t cfg;
    memset(&cfg, QTG_REPLY_PREFILL, sizeof(cfg)); /* invalid pre-fill: truncated reply cannot validate */
    int64_t boot_rc = qtg_shim_msg_send((uint32_t)getpid(), 1U, bc, &reg, sizeof(reg), &cfg, sizeof(cfg), 1000U);
    if (boot_rc != 0) { /* strict: positive non-zero status is a failure too */
        perror("actuator bootstrap MsgSend");
        qtg_shim_connect_detach(bc);
        return 1;
    }
    if (qtg_validate_mp_cfg(&cfg, (uint32_t)getpid(), 1U, ch, scen) != 0) {
        fprintf(stderr, "[qtg_actuator_rm] invalid bootstrap cfg reply\n");
        qtg_shim_connect_detach(bc);
        return 1;
    }
    qtg_shim_connect_detach(bc);

    if (scen == QTG_SCEN_PULSE_STORM) {
        /* Authenticate the storm sender's live connection (scoid) via an authenticated message
         * on the SAME coid BEFORE accepting any storm pulses; never authorize by pulse code alone. */
        int registered_storm_scoid = -1;
        uint32_t rejected = 0U;
        uint64_t reject_deadline = qtg_shim_now_ns() + QTG_REJECT_DEADLINE_NS;
        while (registered_storm_scoid < 0) {
            qtg_msg_or_pulse_t abuf;
            qtg_shim_msg_info_t ainfo;
            memset(&abuf, 0, sizeof(abuf));
            memset(&ainfo, 0, sizeof(ainfo));
            errno = 0;
            int64_t arcvid = qtg_shim_msg_receive((uint32_t)getpid(), 1U, ch, &abuf, sizeof(abuf), &ainfo, 200U);
            if (arcvid < 0) {
                perror("actuator storm auth MsgReceive");
                return 1;
            }
            if (arcvid == 0) {
                if (abuf.qnx_pulse.code == _PULSE_CODE_DISCONNECT) {
                    if (abuf.qnx_pulse.scoid == registered_storm_scoid) registered_storm_scoid = -1;
                    (void)ConnectDetach(abuf.qnx_pulse.scoid);
                    continue;
                }
                /* Foreign pulse before/without registration: reject, bounded by count+deadline */
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) {
                    fprintf(stderr, "[qtg_actuator_rm] unauthorized pulse flood during storm auth\n");
                    return 1;
                }
                continue;
            }
            if (ainfo.pid != cfg.sensor_pid || ainfo.msglen != sizeof(qtg_ipc_request_t) ||
                ainfo.srcmsglen != sizeof(qtg_ipc_request_t) || ainfo.scoid < 0 ||
                abuf.req.type != QTG_MSG_TYPE_PING) {
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, arcvid, EACCES);
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) {
                    fprintf(stderr, "[qtg_actuator_rm] unauthorized message flood during storm auth\n");
                    return 1;
                }
                continue;
            }
            registered_storm_scoid = ainfo.scoid;
            qtg_ipc_reply_t ack = {
                .magic = QTG_IPC_REPLY_MAGIC,
                .type = QTG_MSG_TYPE_PING,
                .status = 0,
                .seq = abuf.req.seq,
                .tail_magic = QTG_IPC_REPLY_TAIL
            };
            if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, arcvid, 0, &ack, sizeof(ack)) != 0) {
                perror("actuator storm auth MsgReply");
                return 1;
            }
        }
        /* Drain only 4 of the 40 pulses sent by qtg_sensor_rm -> real kernel backlog */
        qtg_sleep_ms(25U);
        for (uint32_t i = 0; i < 4U; i++) {
            struct _pulse p;
            if (qtg_shim_msg_receive((uint32_t)getpid(), 1U, ch, &p, sizeof(p), NULL, 100U) != 0) {
                perror("actuator pulse-storm MsgReceive");
                return 1;
            }
        }
        /* Bounded rejection sweep: any remaining pulse from a foreign scoid is rejected */
        rejected = 0U;
        for (uint32_t i = 0; i < QTG_MAX_REJECTED_MSGS; i++) {
            qtg_msg_or_pulse_t pbuf;
            qtg_shim_msg_info_t pinfo;
            memset(&pbuf, 0, sizeof(pbuf));
            memset(&pinfo, 0, sizeof(pinfo));
            errno = 0;
            int64_t prcv = qtg_shim_msg_receive((uint32_t)getpid(), 1U, ch, &pbuf, sizeof(pbuf), &pinfo, QTG_SHIM_TIMEOUT_NONBLOCK);
            if (prcv < 0) {
                if (errno == ETIMEDOUT) break; /* queue drained */
                perror("actuator pulse-storm sweep MsgReceive");
                return 1;
            }
            if (prcv > 0) {
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, prcv, ENOSYS);
                continue;
            }
            if (pbuf.qnx_pulse.code == _PULSE_CODE_DISCONNECT) {
                if (pbuf.qnx_pulse.scoid == registered_storm_scoid) registered_storm_scoid = -1;
                (void)ConnectDetach(pbuf.qnx_pulse.scoid);
                continue;
            }
            if (pbuf.qnx_pulse.scoid != registered_storm_scoid) {
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) {
                    fprintf(stderr, "[qtg_actuator_rm] foreign pulse scoid in storm backlog\n");
                    return 1;
                }
            }
        }
        return 0;
    }

    int sensor_coid = -1;
    int bg_coid = -1;
    if (scen == QTG_SCEN_DEADLOCK) {
        sensor_coid = qtg_shim_connect_attach(cfg.sensor_pid, cfg.sensor_chid);
        if (sensor_coid < 0) { perror("actuator sensor ConnectAttach"); return 1; }
        if (qtg_check_coid_server(sensor_coid, cfg.sensor_pid, "actuator sensor coid") != 0) return 1;
    }
    if ((scen == QTG_SCEN_PRIO_INVERSION || scen == QTG_SCEN_AID_CAP) && cfg.bg_pid != 0U) {
        bg_coid = qtg_shim_connect_attach(cfg.bg_pid, cfg.bg_chid);
        if (bg_coid < 0) { perror("actuator bg ConnectAttach"); return 1; }
        if (qtg_check_coid_server(bg_coid, cfg.bg_pid, "actuator bg coid") != 0) return 1;
        /* Register this live connection with bg via an authenticated message BEFORE any
         * trigger pulse is accepted there (bg binds pulses to this registered scoid). */
        qtg_ipc_request_t reg_msg = { .type = QTG_MSG_TYPE_PING, .seq = 1U };
        qtg_ipc_reply_t reg_rep;
        memset(&reg_rep, QTG_REPLY_PREFILL, sizeof(reg_rep));
        int64_t reg_rc = qtg_shim_msg_send((uint32_t)getpid(), 1U, bg_coid,
                                           &reg_msg, sizeof(reg_msg), &reg_rep, sizeof(reg_rep), 500U);
        if (qtg_validate_ipc_reply(reg_rc, &reg_rep, QTG_MSG_TYPE_PING, 1U) != 0) {
            fprintf(stderr, "[qtg_actuator_rm] bg registration handshake failed\n");
            return 1;
        }
    }

    int act_rc = 0;
    bool got_shutdown = false;
    bool deadlock_cb_issued = false;
    uint32_t handled = 0U;
    uint32_t pulse_budget = 64U;
    uint32_t rejected = 0U;
    uint64_t reject_deadline = qtg_shim_now_ns() + QTG_REJECT_DEADLINE_NS;
    /* Allow exactly one extra authenticated message for the resident stop.
     * Keep the receive path identical after every reply, including the last.
     * The resident idle wait covers the recorder interval, never a client deadline. */
    const uint32_t receive_limit = iterations + (placement != COLD ? 1U : 0U);
    const uint32_t idle_ms = placement == COLD ? 400U : 1800U;
    while (handled < receive_limit) {
        qtg_msg_or_pulse_t buf;
        qtg_shim_msg_info_t info;
        memset(&buf, 0, sizeof(buf));
        memset(&info, 0, sizeof(info));
        errno = 0;
        int64_t rcvid = qtg_shim_msg_receive((uint32_t)getpid(), 1U, ch, &buf, sizeof(buf), &info,
                                              idle_ms);
        if (rcvid < 0) {
            act_rc = 1;
            break;
        }
        if (rcvid == 0) {
            qtg_handle_unblock_pulse((uint32_t)getpid(), 1U, &buf);
            if (pulse_budget-- == 0U) { act_rc = 1; break; }
            continue;
        }
        if (info.msglen != sizeof(qtg_ipc_request_t) || info.srcmsglen != sizeof(qtg_ipc_request_t)) {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EMSGSIZE);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { act_rc = 1; break; }
            continue;
        }
        qtg_ipc_request_t req = buf.req;
        if (req.type == QTG_MSG_TYPE_SHUTDOWN) {
            if (info.pid != cfg.sensor_pid) {
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EACCES);
                if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { act_rc = 1; break; }
                continue;
            }
            if (placement != COLD && handled != iterations) {
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EPROTO);
                act_rc = 1;
                break;
            }
            if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, rcvid, 0, NULL, 0) != 0) {
                perror("actuator shutdown MsgReply");
                act_rc = 1;
            }
            got_shutdown = true;
            break;
        }
        if (info.pid != cfg.planner_pid) {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EACCES);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { act_rc = 1; break; }
            continue;
        }
        if (handled == iterations || req.type != QTG_MSG_TYPE_ACTUATOR_CMD) {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EINVAL);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { act_rc = 1; break; }
            continue;
        }
        if (scen == QTG_SCEN_DEADLOCK) {
            deadlock_cb_issued = true;
            /* QTG_FAULT_DEADLOCK_MP_BEGIN */
            qtg_ipc_request_t cb = { .type = QTG_MSG_TYPE_STATUS_QUERY, .seq = req.seq };
            qtg_ipc_reply_t cb_rep;
            memset(&cb_rep, QTG_REPLY_PREFILL, sizeof(cb_rep));
            int64_t cb_rc = qtg_shim_msg_send((uint32_t)getpid(), 1U, sensor_coid,
                                  &cb, sizeof(cb), &cb_rep, sizeof(cb_rep), 75U);
            if (cb_rc < 0) {
                int send_err = errno ? errno : EIO;
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, send_err);
                if (send_err != ETIMEDOUT) act_rc = 1;
                break;
            }
            if (qtg_validate_ipc_reply(cb_rc, &cb_rep, QTG_MSG_TYPE_STATUS_QUERY, req.seq) != 0) {
                /* Malformed or positive-status callback reply: fail instead of replying success */
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EPROTO);
                act_rc = 1;
                break;
            }
            /* QTG_FAULT_DEADLOCK_MP_END */
        } else if ((scen == QTG_SCEN_PRIO_INVERSION || scen == QTG_SCEN_AID_CAP) && bg_coid >= 0) {
            uint32_t dur_us = (scen == QTG_SCEN_AID_CAP) ? 380U : 420U;
            /* Fire a pulse to the fixed-priority worker on its assigned CPU. */
            if (qtg_shim_msg_send_pulse((uint32_t)getpid(), 1U, bg_coid, -1,
                                        QTG_SHIM_PULSE_CODE_PING, dur_us) < 0) {
                int send_err = errno ? errno : EIO;
                perror("actuator bg trigger MsgSendPulse");
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, send_err);
                act_rc = 1;
                break;
            }
            uint64_t end = qtg_shim_now_ns() + 80000ULL;
            while (qtg_shim_now_ns() < end) {
                /* 80 us actuation work (preempted for 420 us if priority inheritance is disabled) */
            }
        } else {
            qtg_shim_simulate_work((uint32_t)getpid(), 1U, 2U, 22U);
        }
        qtg_ipc_reply_t rep = {
            .magic = QTG_IPC_REPLY_MAGIC,
            .type = QTG_MSG_TYPE_ACTUATOR_CMD,
            .status = 0,
            .seq = req.seq,
            .handle_ns = qtg_shim_now_ns(),
            .applied_torque_mNm = req.target_torque_mNm,
            .tail_magic = QTG_IPC_REPLY_TAIL
        };
        if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, rcvid, 0, &rep, sizeof(rep)) != 0) {
            perror("actuator MsgReply");
            act_rc = 1;
            break;
        }
        handled++;
    }
    if (!got_shutdown && handled < receive_limit && !(scen == QTG_SCEN_DEADLOCK && deadlock_cb_issued)) {
        act_rc = 1;
    }

    if (bg_coid >= 0) {
        if (qtg_shim_msg_send_pulse((uint32_t)getpid(), 1U, bg_coid, -1,
                                    QTG_SHIM_PULSE_CODE_TICK, QTG_BG_SHUTDOWN_PULSE_MAGIC) < 0) {
            perror("actuator bg shutdown MsgSendPulse");
            act_rc = 1;
        }
        qtg_shim_connect_detach(bg_coid);
    }
    if (sensor_coid >= 0) qtg_shim_connect_detach(sensor_coid);
    return act_rc;
}

static int run_mp_planner_process(qtg_scenario_t scen, uint32_t iterations,
                                  uint32_t parent_pid, int boot_chid) {
    uint32_t plan_prio = (scen == QTG_SCEN_AID_CAP) ? 115U : 45U;
    if (qtg_shim_register_thread((uint32_t)getpid(), 1U, "traj_planner", plan_prio, 1U) != 0) {
        perror("planner register_thread");
        return 1;
    }
    int ch = qtg_shim_channel_create((uint32_t)getpid(), 1U, QTG_SHIM_CHF_UNBLOCK, "/dev/qtg_planner");
    if (ch < 0) { perror("planner ChannelCreate"); return 1; }

    int bc = qtg_shim_connect_attach(parent_pid, boot_chid);
    if (bc < 0) { perror("planner bootstrap ConnectAttach"); return 1; }
    if (qtg_check_coid_server(bc, parent_pid, "planner boot coid") != 0) {
        qtg_shim_connect_detach(bc);
        return 1;
    }
    qtg_mp_reg_t reg = { .role = 2U, .pid = (uint32_t)getpid(), .chid = ch };
    qtg_mp_cfg_t cfg;
    memset(&cfg, QTG_REPLY_PREFILL, sizeof(cfg)); /* invalid pre-fill: truncated reply cannot validate */
    int64_t boot_rc = qtg_shim_msg_send((uint32_t)getpid(), 1U, bc, &reg, sizeof(reg), &cfg, sizeof(cfg), 1000U);
    if (boot_rc != 0) { /* strict: positive non-zero status is a failure too */
        perror("planner bootstrap MsgSend");
        qtg_shim_connect_detach(bc);
        return 1;
    }
    if (qtg_validate_mp_cfg(&cfg, (uint32_t)getpid(), 2U, ch, scen) != 0) {
        fprintf(stderr, "[qtg_planner_rm] invalid bootstrap cfg reply\n");
        qtg_shim_connect_detach(bc);
        return 1;
    }
    qtg_shim_connect_detach(bc);

    int act_coid = qtg_shim_connect_attach(cfg.actuator_pid, cfg.actuator_chid);
    if (act_coid < 0) { perror("planner actuator ConnectAttach"); return 1; }
    if (qtg_check_coid_server(act_coid, cfg.actuator_pid, "planner actuator coid") != 0) return 1;

    int plan_rc = 0;
    bool got_shutdown = false;
    bool forwarded_req = false;
    uint32_t handled = 0U;
    uint32_t pulse_budget = 64U;
    uint32_t rejected = 0U;
    uint64_t reject_deadline = qtg_shim_now_ns() + QTG_REJECT_DEADLINE_NS;
    /* Allow exactly one extra authenticated message for the resident stop.
     * Keep the receive path identical after every reply, including the last.
     * The resident idle wait covers the recorder interval, never a client deadline. */
    const uint32_t receive_limit = iterations + (placement != COLD ? 1U : 0U);
    const uint32_t idle_ms = placement == COLD ? 400U : 1800U;
    while (handled < receive_limit) {
        qtg_msg_or_pulse_t buf;
        qtg_shim_msg_info_t info;
        memset(&buf, 0, sizeof(buf));
        memset(&info, 0, sizeof(info));
        errno = 0;
        int64_t rcvid = qtg_shim_msg_receive((uint32_t)getpid(), 1U, ch, &buf, sizeof(buf), &info,
                                              idle_ms);
        if (rcvid < 0) {
            plan_rc = 1;
            break;
        }
        if (rcvid == 0) {
            qtg_handle_unblock_pulse((uint32_t)getpid(), 1U, &buf);
            if (pulse_budget-- == 0U) { plan_rc = 1; break; }
            continue;
        }
        if (info.msglen != sizeof(qtg_ipc_request_t) || info.srcmsglen != sizeof(qtg_ipc_request_t)) {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EMSGSIZE);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { plan_rc = 1; break; }
            continue;
        }
        if (info.pid != cfg.sensor_pid) {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EACCES);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { plan_rc = 1; break; }
            continue;
        }
        qtg_ipc_request_t req = buf.req;
        if (req.type == QTG_MSG_TYPE_SHUTDOWN) {
            if (placement != COLD && handled != iterations) {
                (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EPROTO);
                plan_rc = 1;
                break;
            }
            if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, rcvid, 0, NULL, 0) != 0) {
                perror("planner shutdown MsgReply");
                plan_rc = 1;
            }
            got_shutdown = true;
            break;
        }
        if (handled == iterations || req.type != QTG_MSG_TYPE_PLAN_COMPUTE) {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EINVAL);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { plan_rc = 1; break; }
            continue;
        }
        qtg_shim_simulate_work((uint32_t)getpid(), 1U, 1U, 18U);
        qtg_ipc_request_t act_req = {
            .type = QTG_MSG_TYPE_ACTUATOR_CMD,
            .seq = req.seq,
            .sensor_distance_mm = req.sensor_distance_mm,
            .target_torque_mNm = (req.sensor_distance_mm < 5000) ? -450 : 120
        };
        qtg_ipc_reply_t act_rep;
        memset(&act_rep, QTG_REPLY_PREFILL, sizeof(act_rep));
        forwarded_req = true;
        int64_t rc = qtg_shim_msg_send((uint32_t)getpid(), 1U, act_coid,
                                       &act_req, sizeof(act_req), &act_rep, sizeof(act_rep),
                                       (scen == QTG_SCEN_DEADLOCK) ? 45U : 250U);
        if (rc < 0) {
            int send_err = errno ? errno : EIO;
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, send_err);
            if (scen != QTG_SCEN_DEADLOCK || send_err != ETIMEDOUT) plan_rc = 1;
            break;
        }
        if (qtg_validate_ipc_reply(rc, &act_rep, QTG_MSG_TYPE_ACTUATOR_CMD, act_req.seq) != 0) {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EPROTO);
            plan_rc = 1;
            break;
        }
        qtg_ipc_reply_t rep = {
            .magic = QTG_IPC_REPLY_MAGIC,
            .type = QTG_MSG_TYPE_PLAN_COMPUTE,
            .status = 0,
            .seq = req.seq,
            .handle_ns = qtg_shim_now_ns(),
            .applied_torque_mNm = act_rep.applied_torque_mNm,
            .tail_magic = QTG_IPC_REPLY_TAIL
        };
        if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, rcvid, 0, &rep, sizeof(rep)) != 0) {
            perror("planner MsgReply");
            plan_rc = 1;
            break;
        }
        handled++;
    }
    if (!got_shutdown && handled < receive_limit && !(scen == QTG_SCEN_DEADLOCK && forwarded_req)) {
        plan_rc = 1;
    }
    qtg_shim_connect_detach(act_coid);
    return plan_rc;
}

static pid_t spawn_mp_child(const char *self_bin, const char *alias_dir, const char *alias_name,
                            const char *role, qtg_scenario_t scen,
                            uint32_t iters, uint32_t parent_pid, int boot_chid) {
    char link_path[192];
    const char *exec_path = self_bin;
    if (alias_dir && alias_dir[0] != '\0') {
        int n = snprintf(link_path, sizeof(link_path), "%s/%s", alias_dir, alias_name);
        if (n > 0 && (size_t)n < sizeof(link_path)) {
            errno = 0;
            if (unlink(link_path) != 0 && errno != ENOENT) {
                /* tolerate only ENOENT: the symlink was never created before */
                perror("unlink stale alias");
                return (pid_t)-1;
            }
            if (symlink(self_bin, link_path) != 0) {
                perror("symlink alias");
                return (pid_t)-1;
            }
            exec_path = link_path;
        }
    }

    pid_t pid = fork();
    if (pid == 0) {
        char s_iters[24], s_ppid[24], s_bch[24];
        snprintf(s_iters, sizeof(s_iters), "%u", iters);
        snprintf(s_ppid, sizeof(s_ppid), "%u", parent_pid);
        snprintf(s_bch, sizeof(s_bch), "%d", boot_chid);
        char *child_argv[14];
        int k = 0;
        child_argv[k++] = (char *)alias_name;
        child_argv[k++] = (char *)"--role";
        child_argv[k++] = (char *)role;
        child_argv[k++] = (char *)"--scenario";
        child_argv[k++] = (char *)qtg_scenario_name(scen);
        child_argv[k++] = (char *)"--iters";
        child_argv[k++] = s_iters;
        child_argv[k++] = (char *)"--parent-pid";
        child_argv[k++] = s_ppid;
        child_argv[k++] = (char *)"--boot-chid";
        child_argv[k++] = s_bch;
        if (placement != COLD) {
            child_argv[k++] = (char *)"--resident";
            child_argv[k++] = (char *)(continuous ? "lifecycle" :
                                      placement == SPLIT ? "split" : "shared");
        }
        child_argv[k++] = NULL;
        execv(exec_path, child_argv);
        _exit(127);
    }
    return pid;
}

static int cleanup_alias_dir(const char *alias_dir) {
    if (!alias_dir || alias_dir[0] == '\0') return 0;
    static const char *names[] = { "qtg_telemetry_bg", "qtg_actuator_rm", "qtg_planner_rm" };
    int rc = 0;
    char p[192];
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int n = snprintf(p, sizeof(p), "%s/%s", alias_dir, names[i]);
        if (n > 0 && (size_t)n < sizeof(p)) {
            errno = 0;
            if (unlink(p) != 0 && errno != ENOENT) {
                perror("unlink alias");
                rc = -1;
            }
        }
    }
    errno = 0;
    if (rmdir(alias_dir) != 0 && errno != ENOENT) {
        perror("rmdir alias_dir");
        rc = -1;
    }
    return rc;
}

static int reap_child_ok(pid_t pid, const char *label) {
    if (pid <= 0) return 0;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) {
        perror(label);
        return -1;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "[qtg-resmgr-node] child '%s' (pid=%d) failed (status=0x%x)\n",
                label, (int)pid, st);
        return -1;
    }
    return 0;
}

/* The sensor receives only after the burst. No request holds a reply
 * while waiting for telemetry. Check kernel sender, framing and progress. */
static int await_telemetry(int chid, uint32_t bg_pid, uint32_t expected) {
    union { struct _pulse pulse; uint32_t completed; } msg = {0};
    qtg_shim_msg_info_t info = {0};
    int64_t rcvid = qtg_shim_msg_receive((uint32_t)getpid(), 1U, chid,
                                         &msg, sizeof(msg), &info, 1000U);
    if (rcvid <= 0) return -1;
    if (info.pid != bg_pid || info.msglen != sizeof(msg.completed) ||
        info.srcmsglen != sizeof(msg.completed) || msg.completed != expected) {
        (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EPROTO);
        return -1;
    }
    return qtg_shim_msg_reply((uint32_t)getpid(), 1U, rcvid, 0, NULL, 0);
}

static int run_qnx8_multiprocess_scenario(const char *self_bin, qtg_scenario_t scen, uint32_t iterations) {
    if (iterations == 0U) iterations = 12U;
    if (iterations > QTG_MAX_ITERS) iterations = QTG_MAX_ITERS;
    if (scen == QTG_SCEN_DEADLOCK) iterations = 1U;
    if (qtg_shim_init(NULL, 4U) != 0) return 1;

    int boot_chid = ChannelCreate(_NTO_CHF_SENDER_LEN);
    if (boot_chid < 0) { perror("boot ChannelCreate"); qtg_shim_shutdown(); return 1; }
    uint32_t sensor_flags = (scen == QTG_SCEN_DEADLOCK) ? QTG_SHIM_CHF_NONE : QTG_SHIM_CHF_UNBLOCK;
    int sensor_chid = qtg_shim_channel_create((uint32_t)getpid(), 1U, sensor_flags, "/dev/qtg_sensor");
    if (sensor_chid < 0) { perror("sensor ChannelCreate"); (void)ChannelDestroy(boot_chid); qtg_shim_shutdown(); return 1; }

    /* In healthy mode, start real /dev/qtg_sensor resmgr and verify open/read before IPC bench */
    pid_t rm_pid = -1;
    if (scen == QTG_SCEN_HEALTHY) {
        rm_pid = fork();
        if (rm_pid < 0) {
            perror("fork resmgr");
            (void)ChannelDestroy(sensor_chid);
            (void)ChannelDestroy(boot_chid);
            qtg_shim_shutdown();
            return 1;
        }
        if (rm_pid == 0) {
            _exit(run_qnx8_resmgr_daemon("/dev/qtg_sensor"));
        }
    }

    bool need_bg = (scen == QTG_SCEN_PRIO_INVERSION || scen == QTG_SCEN_AID_CAP);
    bool need_plan = (scen != QTG_SCEN_PULSE_STORM);
    int fail_rc = 0;

    /* Create private 0700 alias directory (never predictable symlinks in shared /tmp) */
    char alias_dir[64] = "/tmp/qtg_mp_XXXXXX";
    if (!mkdtemp(alias_dir)) {
        perror("mkdtemp alias_dir");
        alias_dir[0] = '\0';
        fail_rc = 1;
    } else if (chmod(alias_dir, 0700) != 0) {
        perror("chmod alias_dir");
        fail_rc = 1;
    }

    qtg_mp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = QTG_MP_BOOT_MAGIC;
    cfg.version = QTG_MP_BOOT_VERSION;
    cfg.sensor_pid = (uint32_t)getpid();
    cfg.sensor_chid = sensor_chid;
    cfg.planner_chid = -1;
    cfg.actuator_chid = -1;
    cfg.bg_chid = -1;
    cfg.parent_pid = (uint32_t)getpid();
    cfg.status = 0;
    cfg.tail_magic = QTG_MP_BOOT_TAIL;
    int plan_chid = -1;

    /* Spawn all needed children, collect & authenticate EVERY bootstrap registration before replying
     * so every peer receives complete exact peer PIDs/CHIDs for workload authentication! */
    pid_t bg_pid = -1, act_pid = -1, plan_pid = -1;
    int64_t bg_rcvid = -1, act_rcvid = -1, plan_rcvid = -1;
    uint32_t expected_regs = 1U + (need_bg ? 1U : 0U) + (need_plan ? 1U : 0U);
    if (fail_rc == 0 && need_bg) {
        bg_pid = spawn_mp_child(self_bin, alias_dir, "qtg_telemetry_bg", "bg", scen, iterations, (uint32_t)getpid(), boot_chid);
        if (bg_pid < 0) { perror("spawn bg"); fail_rc = 1; }
    }
    if (fail_rc == 0) {
        act_pid = spawn_mp_child(self_bin, alias_dir, "qtg_actuator_rm", "actuator", scen, iterations, (uint32_t)getpid(), boot_chid);
        if (act_pid < 0) { perror("spawn actuator"); fail_rc = 1; }
    }
    if (fail_rc == 0 && need_plan) {
        plan_pid = spawn_mp_child(self_bin, alias_dir, "qtg_planner_rm", "planner", scen, iterations, (uint32_t)getpid(), boot_chid);
        if (plan_pid < 0) { perror("spawn planner"); fail_rc = 1; }
    }
    uint32_t got_regs = 0U;
    uint32_t rejected = 0U;
    uint64_t reject_deadline = qtg_shim_now_ns() + QTG_REJECT_DEADLINE_NS;
    uint32_t max_boot_attempts = expected_regs + 16U;
    for (uint32_t att = 0; fail_rc == 0 && got_regs < expected_regs && att < max_boot_attempts; att++) {
        qtg_mp_boot_rx_t brx; /* receive storage large enough for pulse AND cfg */
        qtg_shim_msg_info_t binfo;
        memset(&brx, 0, sizeof(brx));
        memset(&binfo, 0, sizeof(binfo));
        int64_t rcvid = qtg_shim_msg_receive((uint32_t)getpid(), 1U, boot_chid, &brx, sizeof(brx), &binfo, 2500U);
        if (rcvid < 0) {
            fprintf(stderr, "[qtg-resmgr-node] bootstrap timeout (%u/%u registered)\n", got_regs, expected_regs);
            fail_rc = 1;
            break;
        }
        if (rcvid == 0) {
            /* Pulses are rejected during bootstrap, bounded by count AND deadline */
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) {
                fprintf(stderr, "[qtg-resmgr-node] unauthorized pulse flood during bootstrap\n");
                fail_rc = 1;
                break;
            }
            continue;
        }
        qtg_mp_reg_t reg = brx.msg;
        if (binfo.srcmsglen != sizeof(reg) || binfo.msglen != sizeof(reg) || reg.chid <= 0 || binfo.pid != reg.pid) {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EINVAL);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { fail_rc = 1; break; }
            continue;
        }
        if (need_bg && bg_rcvid < 0 && binfo.pid == (uint32_t)bg_pid && reg.role == 3U) {
            cfg.bg_pid = reg.pid;
            cfg.bg_chid = reg.chid;
            bg_rcvid = rcvid;
            got_regs++;
        } else if (act_rcvid < 0 && binfo.pid == (uint32_t)act_pid && reg.role == 1U) {
            cfg.actuator_pid = reg.pid;
            cfg.actuator_chid = reg.chid;
            act_rcvid = rcvid;
            got_regs++;
        } else if (need_plan && plan_rcvid < 0 && binfo.pid == (uint32_t)plan_pid && reg.role == 2U) {
            cfg.planner_pid = reg.pid;
            cfg.planner_chid = reg.chid;
            plan_chid = reg.chid;
            plan_rcvid = rcvid;
            got_regs++;
        } else {
            (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, rcvid, EACCES);
            if (++rejected > QTG_MAX_REJECTED_MSGS || qtg_shim_now_ns() > reject_deadline) { fail_rc = 1; break; }
        }
    }
    if (fail_rc == 0 && got_regs != expected_regs) {
        fprintf(stderr, "[qtg-resmgr-node] incomplete bootstrap (%u/%u)\n", got_regs, expected_regs);
        fail_rc = 1;
    }
    if (fail_rc == 0) {
        if (bg_rcvid > 0) {
            cfg.self_pid = cfg.bg_pid;
            if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, bg_rcvid, 0, &cfg, sizeof(cfg)) != 0) {
                perror("bootstrap reply bg"); fail_rc = 1;
            }
        }
        if (act_rcvid > 0) {
            cfg.self_pid = cfg.actuator_pid;
            if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, act_rcvid, 0, &cfg, sizeof(cfg)) != 0) {
                perror("bootstrap reply actuator"); fail_rc = 1;
            }
        }
        if (plan_rcvid > 0) {
            cfg.self_pid = cfg.planner_pid;
            if (qtg_shim_msg_reply((uint32_t)getpid(), 1U, plan_rcvid, 0, &cfg, sizeof(cfg)) != 0) {
                perror("bootstrap reply planner"); fail_rc = 1;
            }
        }
    } else {
        if (bg_rcvid > 0) (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, bg_rcvid, ECANCELED);
        if (act_rcvid > 0) (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, act_rcvid, ECANCELED);
        if (plan_rcvid > 0) (void)qtg_shim_msg_error((uint32_t)getpid(), 1U, plan_rcvid, ECANCELED);
    }

    /* Let the launcher run on either CPU during fork/exec. Pin the
     * actual control loop after all workers have registered. */
    if (!fail_rc && continuous &&
        ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)1U) == -1) {
        perror("lifecycle sensor runmask");
        fail_rc = 1;
    }
    /* Raise sensor to safety priority AFTER children finish execv() and bootstrap */
    if (fail_rc == 0) {
        uint32_t sensor_prio = (scen == QTG_SCEN_AID_CAP) ? 120U : 50U;
        if (qtg_shim_register_thread((uint32_t)getpid(), 1U, "lidar_fusion", sensor_prio, 0U) != 0) {
            perror("sensor register_thread");
            fail_rc = 1;
        }
    }
    /* All channels are registered. The first synchronous request can
     * queue until the worker finishes validating its configuration. */
    if (!continuous) qtg_sleep_ms(5U);

    /* Exercise real /dev/qtg_sensor iofunc_read via POSIX open/read/close.
     * Prove the LAUNCHED resmgr daemon (rm_pid) served the request: reject a stale
     * /dev/qtg_sensor owned by another PID, then validate the exact payload to EOF. */
    if (fail_rc == 0 && rm_pid > 0) {
        int fd = -1;
        for (int tries = 0; tries < 10; tries++) {
            fd = open("/dev/qtg_sensor", O_RDONLY);
            if (fd >= 0) break;
            qtg_sleep_ms(5U); /* daemon may still be mounting */
        }
        if (fd < 0) {
            fprintf(stderr, "[qtg-resmgr-node] open /dev/qtg_sensor failed\n");
            fail_rc = 1;
        } else {
            struct stat st;
            struct _server_info sinfo;
            memset(&st, 0, sizeof(st));
            memset(&sinfo, 0, sizeof(sinfo));
            if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode) ||
                ConnectServerInfo(0, fd, &sinfo) != fd || (pid_t)sinfo.pid != rm_pid) {
                fprintf(stderr,
                        "[qtg-resmgr-node] /dev/qtg_sensor not served by launched daemon pid=%d\n",
                        (int)rm_pid);
                fail_rc = 1;
            } else {
                /* Read until EOF and validate the exact expected snapshot payload */
                static const char expected[] = "qtg_sensor seq=1 distance_mm=3201 qnx8=ok\n";
                char acc[64];
                size_t got = 0U;
                bool payload_ok = true;
                while (got < sizeof(acc)) {
                    ssize_t nr = read(fd, acc + got, sizeof(acc) - got);
                    if (nr < 0) { payload_ok = false; break; }
                    if (nr == 0) break; /* EOF verified */
                    got += (size_t)nr;
                }
                if (!payload_ok || got != sizeof(expected) - 1U ||
                    memcmp(acc, expected, sizeof(expected) - 1U) != 0) {
                    fprintf(stderr,
                            "[qtg-resmgr-node] unexpected /dev/qtg_sensor payload (got=%u bytes)\n",
                            (unsigned)got);
                    fail_rc = 1;
                }
            }
            close(fd);
        }
    }

    uint32_t completed_reqs = 0U;
    uint32_t deadlock_timeouts = 0U;
    if (fail_rc == 0 && scen == QTG_SCEN_PULSE_STORM && cfg.actuator_pid != 0U) {
        int coid = qtg_shim_connect_attach(cfg.actuator_pid, cfg.actuator_chid);
        if (coid < 0) { perror("pulse-storm ConnectAttach"); fail_rc = 1; }
        else if (qtg_check_coid_server(coid, cfg.actuator_pid, "pulse-storm coid") != 0) {
            qtg_shim_connect_detach(coid);
            fail_rc = 1;
        }
        else {
            /* Register this live connection with the actuator via an authenticated
             * message on the SAME coid BEFORE any storm pulse is sent: the receiver
             * binds storm pulses to this registered scoid (never pulse code/value alone). */
            qtg_ipc_request_t reg = { .type = QTG_MSG_TYPE_PING, .seq = 1U };
            qtg_ipc_reply_t reg_rep;
            memset(&reg_rep, QTG_REPLY_PREFILL, sizeof(reg_rep));
            int64_t reg_rc = qtg_shim_msg_send((uint32_t)getpid(), 1U, coid,
                                               &reg, sizeof(reg), &reg_rep, sizeof(reg_rep), 500U);
            if (qtg_validate_ipc_reply(reg_rc, &reg_rep, QTG_MSG_TYPE_PING, 1U) != 0) {
                fprintf(stderr, "[qtg-resmgr-node] pulse-storm registration handshake failed\n");
                fail_rc = 1;
            } else {
                for (uint32_t i = 0; i < 40U; i++) {
                    if (qtg_shim_msg_send_pulse((uint32_t)getpid(), 1U, coid, 40,
                                                QTG_SHIM_PULSE_CODE_TICK, i) < 0) {
                        fail_rc = 1;
                        break;
                    }
                }
            }
            qtg_shim_connect_detach(coid);
        }
    } else if (fail_rc == 0 && plan_pid > 0 && plan_chid >= 0) {
        int plan_coid = qtg_shim_connect_attach((uint32_t)plan_pid, plan_chid);
        if (plan_coid < 0) { perror("sensor planner ConnectAttach"); fail_rc = 1; }
        else if (qtg_check_coid_server(plan_coid, (uint32_t)plan_pid, "sensor planner coid") != 0) {
            qtg_shim_connect_detach(plan_coid);
            fail_rc = 1;
        }
        else {
            for (uint32_t i = 0; i < iterations; i++) {
                /* Give an external recorder time to start between the two bursts. */
                if (placement != COLD && !continuous && i == iterations / 2U) {
                    printf("QTG_WARMED %u\n", i);
                    fflush(stdout);
                    qtg_sleep_ms(240U);
                }
                qtg_shim_trace_marker(0U, QTG_USER_MARKER, (uint32_t)scen, i);
                qtg_ipc_request_t req = {
                    .type = QTG_MSG_TYPE_PLAN_COMPUTE,
                    .seq = i + 1U,
                    .emit_ns = qtg_shim_now_ns(),
                    .sensor_distance_mm = 3200 + (int32_t)(i * 150U)
                };
                qtg_ipc_reply_t rep;
                memset(&rep, QTG_REPLY_PREFILL, sizeof(rep)); /* truncated replies cannot validate */
                errno = 0;
                int64_t rc = qtg_shim_msg_send((uint32_t)getpid(), 1U, plan_coid,
                                               &req, sizeof(req), &rep, sizeof(rep),
                                               (scen == QTG_SCEN_DEADLOCK) ? 35U : 250U);
                int send_err = errno;
                if (qtg_validate_ipc_reply(rc, &rep, QTG_MSG_TYPE_PLAN_COMPUTE, req.seq) == 0) {
                    completed_reqs++;
                    if (continuous && telemetry_due(completed_reqs, iterations) &&
                        await_telemetry(boot_chid, cfg.bg_pid, completed_reqs) != 0) {
                        fprintf(stderr, "Missing telemetry drain at %u\n", completed_reqs);
                        fail_rc = 1;
                        break;
                    }
                } else if (scen == QTG_SCEN_DEADLOCK && rc < 0 && send_err == ETIMEDOUT) {
                    deadlock_timeouts++;
                } else {
                    fprintf(stderr, "[qtg-resmgr-node] MsgSend iter %u failed (rc=%lld, errno=%d, rep.seq=%u)\n",
                            i + 1U, (long long)rc, send_err, rep.seq);
                    fail_rc = 1;
                    break;
                }
            }
            if (placement != COLD && !fail_rc) {
                /* Both servers go straight back to receive after the last reply.
                 * Stop them explicitly after the optional recording, with the
                 * existing sensor PID and channel checks on both sides. */
                if (!continuous) qtg_sleep_ms(1200U);
                qtg_ipc_request_t stop = { .type = QTG_MSG_TYPE_SHUTDOWN };
                int coid = qtg_shim_connect_attach(cfg.actuator_pid, cfg.actuator_chid);
                if (coid < 0 ||
                    qtg_check_coid_server(coid, cfg.actuator_pid, "actuator stop") != 0 ||
                    qtg_shim_msg_send((uint32_t)getpid(), 1U, plan_coid,
                                      &stop, sizeof(stop), NULL, 0, 250U) != 0 ||
                    qtg_shim_msg_send((uint32_t)getpid(), 1U, coid,
                                      &stop, sizeof(stop), NULL, 0, 250U) != 0) {
                    fprintf(stderr, "Resident worker shutdown failed\n");
                    fail_rc = 1;
                }
                if (coid >= 0) qtg_shim_connect_detach(coid);
            }
            qtg_shim_connect_detach(plan_coid);
        }
    }

    if (fail_rc != 0) {
        if (plan_pid > 0) (void)kill(plan_pid, SIGTERM);
        if (act_pid > 0)  (void)kill(act_pid, SIGTERM);
        if (bg_pid > 0)   (void)kill(bg_pid, SIGTERM);
    }
    if (rm_pid > 0) {
        /* Verify the launched daemon exits cleanly when shut down:
         * clean exit 0 or the expected SIGTERM shutdown status, nothing else. */
        int rst = 0;
        (void)kill(rm_pid, SIGTERM);
        if (waitpid(rm_pid, &rst, 0) < 0) {
            perror("waitpid resmgr daemon");
            fail_rc = 1;
        } else if (!((WIFEXITED(rst) && WEXITSTATUS(rst) == 0) ||
                    (WIFSIGNALED(rst) && WTERMSIG(rst) == SIGTERM))) {
            fprintf(stderr,
                    "[qtg-resmgr-node] resmgr daemon unclean shutdown (status=0x%x)\n", rst);
            fail_rc = 1;
        }
    }
    if (reap_child_ok(plan_pid, "qtg_planner_rm") != 0) fail_rc = 1;
    if (reap_child_ok(act_pid, "qtg_actuator_rm") != 0) fail_rc = 1;
    if (reap_child_ok(bg_pid, "qtg_telemetry_bg") != 0) fail_rc = 1;
    if (cleanup_alias_dir(alias_dir) != 0) fail_rc = 1;
    (void)ChannelDestroy(sensor_chid);
    (void)ChannelDestroy(boot_chid);
    qtg_shim_shutdown();

    if (scen == QTG_SCEN_DEADLOCK) {
        if (completed_reqs == 0U && deadlock_timeouts == 0U) fail_rc = 1;
        printf("[qtg-resmgr-node] Deadlock scenario outcome: completed=%u deadlock_timeouts=%u\n",
               completed_reqs, deadlock_timeouts);
    } else if (scen != QTG_SCEN_PULSE_STORM) {
        printf("[qtg-resmgr-node] Completed %u/%u synchronous IPC requests\n", completed_reqs, iterations);
        if (completed_reqs != iterations) fail_rc = 1;
    }
    return fail_rc;
}
#endif

static void usage(const char *argv0) {
    fprintf(stderr,
        "Usage: %s --scenario <healthy|deadlock|prio-inversion|aid-cap|pulse-storm|aps-legacy>\n"
        "          [--out trace.kev] [--iters N]\n"
#if defined(__QNX__) || defined(__QNXNTO__)
        "          [--resident shared|split|lifecycle] (prio-inversion only, two N-request bursts)\n"
        "          lifecycle uses split placement with telemetry acknowledgments and no recorder sleeps\n"
        "       %s --resmgr-daemon [/dev/qtg_sensor]\n"
#endif
        , argv0
#if defined(__QNX__) || defined(__QNXNTO__)
        , argv0
#endif
    );
}

static bool qtg_parse_u32_strict(const char *s, uint32_t min_v, uint32_t max_v, uint32_t *out) {
    if (!s || s[0] == '\0' || s[0] < '0' || s[0] > '9') return false;
    errno = 0;
    char *endp = NULL;
    unsigned long v = strtoul(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0' || v < (unsigned long)min_v || v > (unsigned long)max_v) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

int main(int argc, char **argv) {
    qtg_scenario_t scen = QTG_SCEN_HEALTHY;
    const char *out_path = NULL;
    uint32_t iters = 12U;
#if defined(__QNX__) || defined(__QNXNTO__)
    const char *role = NULL;
    uint32_t parent_pid = 0U;
    int boot_chid = -1;
    bool single_proc = false;
#endif

    for (int i = 1; i < argc; i++) {
#if defined(__QNX__) || defined(__QNXNTO__)
        if (strcmp(argv[i], "--resmgr-daemon") == 0) {
            const char *path = (i + 1 < argc) ? argv[i + 1] : "/dev/qtg_sensor";
            return run_qnx8_resmgr_daemon(path);
        } else if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) {
            role = argv[++i];
        } else if (strcmp(argv[i], "--parent-pid") == 0 && i + 1 < argc) {
            parent_pid = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--boot-chid") == 0 && i + 1 < argc) {
            boot_chid = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--resident") == 0) {
            if (placement != COLD || ++i >= argc) return 1;
            if (strcmp(argv[i], "shared") == 0) placement = SHARED;
            else if (strcmp(argv[i], "split") == 0) placement = SPLIT;
            else if (strcmp(argv[i], "lifecycle") == 0) {
                placement = SPLIT;
                continuous = true;
            } else return 1;
        } else if (strcmp(argv[i], "--single-process") == 0) {
            single_proc = true;
        } else
#endif
        if (strcmp(argv[i], "--scenario") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "Error: --scenario requires an argument\n"); return 1; }
            if (qtg_parse_scenario_name(argv[++i], &scen) != 0) {
                fprintf(stderr, "Unknown scenario: %s\n", argv[i]);
                return 1;
            }
        } else if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "Error: --out requires an argument\n"); return 1; }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--iters") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "Error: --iters requires an argument\n"); return 1; }
            if (!qtg_parse_u32_strict(argv[++i], 1U, QTG_MAX_ITERS, &iters)) {
                fprintf(stderr, "Error: --iters must be an integer in 1..%u (got '%s')\n", QTG_MAX_ITERS, argv[i]);
                return 1;
            }
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    if (scen == QTG_SCEN_DEADLOCK) iters = 1U;
#if defined(__QNX__) || defined(__QNXNTO__)
    if (placement != COLD) {
        if (single_proc || scen != QTG_SCEN_PRIO_INVERSION || out_path ||
            (!role && iters > QTG_MAX_ITERS / 2U)) {
            usage(argv[0]);
            return 1;
        }
        /* Child arguments already contain the total. Keep unique sequence IDs. */
        if (!role) iters *= 2U;
        if (placement == SPLIT && ((!role && !continuous) || (role && strcmp(role, "planner") == 0)) &&
            ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)1U) == -1) {
            perror("control pipeline runmask");
            return 1;
        }
    }
    if (role) {
        if (strcmp(role, "actuator") == 0) return run_mp_actuator_process(scen, iters, parent_pid, boot_chid);
        if (strcmp(role, "planner") == 0)  return run_mp_planner_process(scen, iters, parent_pid, boot_chid);
        if (strcmp(role, "bg") == 0)       return run_mp_bg_process(scen, iters, parent_pid, boot_chid);
        return 1;
    }
    if (!single_proc && scen != QTG_SCEN_APS_LEGACY) {
        /* Do not block the lifecycle run behind the serial console driver. */
        if (!continuous) {
            printf("[qtg-resmgr-node] Running multi-process QNX 8.0 scenario '%s' (iters=%u)\n",
                   qtg_scenario_name(scen), iters);
        }
        return run_qnx8_multiprocess_scenario(argv[0], scen, iters);
    }
#endif

    printf("[qtg-resmgr-node] Running scenario '%s' (iters=%u, out=%s)\n",
           qtg_scenario_name(scen), iters, out_path ? out_path : "<qnx-tracelogger>");
    return (qtg_run_demo_scenario(scen, out_path, iters) == 0) ? 0 : 1;
}
#endif /* QTG_BUILD_RESMGR_BIN */
