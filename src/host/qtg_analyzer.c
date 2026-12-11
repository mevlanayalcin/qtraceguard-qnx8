/*
 * QTraceGuard - Deterministic IPC Deadlock, Priority-Inversion & Scheduling
 *               Latency Verifier + QNX 7.1 APS -> QNX 8.0 SCHED_SPORADIC Advisor
 * SPDX-License-Identifier: MIT
 */

#include "qtg_analyzer.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* Dynamic u64 vector for exact percentile calculation */
typedef struct qtg_u64_vec {
    uint64_t *data;
    size_t    len;
    size_t    cap;
} qtg_u64_vec_t;

static void qtg_u64_vec_push(qtg_u64_vec_t *v, uint64_t val, uint32_t *alloc_failures) {
    if (v->len == v->cap) {
        if (v->cap > (SIZE_MAX / 2U) || (v->cap > 0U && v->cap > (SIZE_MAX / sizeof(uint64_t)) / 2U)) {
            if (alloc_failures) (*alloc_failures)++;
            return;
        }
        size_t ncap = (v->cap == 0) ? 128U : (v->cap * 2U);
        uint64_t *nd = (uint64_t *)realloc(v->data, ncap * sizeof(uint64_t));
        if (!nd) {
            if (alloc_failures) (*alloc_failures)++;
            return;
        }
        v->data = nd;
        v->cap = ncap;
    }
    v->data[v->len++] = val;
}

static int qtg_cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

static uint64_t qtg_percentile(qtg_u64_vec_t *v, double pct) {
    if (!v || v->len == 0) return 0ULL;
    size_t idx = (size_t)((pct / 100.0) * (double)(v->len - 1U) + 0.5);
    if (idx >= v->len) idx = v->len - 1U;
    return v->data[idx];
}

void qtg_sla_policy_defaults(qtg_sla_policy_t *pol) {
    if (!pol) return;
    memset(pol, 0, sizeof(*pol));
    pol->max_dispatch_latency_us = 250ULL;
    pol->max_p99_dispatch_latency_us = 150ULL;
    pol->max_ipc_rtt_us = 2000ULL;
    pol->max_prio_inversion_us = 100ULL;
    pol->max_deadlock_cycles = 0U;
    pol->max_pulse_backlog = 16U;
    pol->forbid_fixed_priority_inversion = true;
    pol->forbid_aid_priority_cap = true;
    pol->forbid_aps_bankruptcy = true;
    pol->ignore_user_markers = false;
    pol->focus_proc[0] = '\0';
}

static void qtg_skip_ws(const char **pp) {
    while (**pp == ' ' || **pp == '\t' || **pp == '\n' || **pp == '\r') (*pp)++;
}

static bool qtg_parse_json_string(const char **pp, char *out, size_t out_len,
                                  char *errbuf, size_t errlen) {
    const char *p = *pp;
    if (*p != '"') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "expected '\"' for JSON string");
        return false;
    }
    p++;
    size_t n = 0U;
    while (*p != '\0' && *p != '"') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U) {
            if (errbuf && errlen) snprintf(errbuf, errlen, "unescaped control character in JSON string");
            return false;
        }
        char decoded;
        if (*p == '\\') {
            p++;
            switch (*p) {
                case '"':  decoded = '"'; break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/'; break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                default:
                    if (errbuf && errlen) snprintf(errbuf, errlen, "unsupported JSON escape '\\%c'", *p ? *p : '?');
                    return false;
            }
            p++;
        } else {
            decoded = *p++;
        }
        if (n + 1U >= out_len) {
            if (errbuf && errlen) snprintf(errbuf, errlen, "JSON string exceeds max length (%zu)", out_len - 1U);
            return false;
        }
        out[n++] = decoded;
    }
    if (*p != '"') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "unterminated JSON string");
        return false;
    }
    out[n] = '\0';
    *pp = p + 1;
    return true;
}

static bool qtg_parse_json_u64(const char **pp, uint64_t max_val, uint64_t *out,
                               char *errbuf, size_t errlen) {
    const char *p = *pp;
    if (!isdigit((unsigned char)*p)) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "expected unsigned integer");
        return false;
    }
    if (*p == '0' && isdigit((unsigned char)p[1])) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "leading zeros are invalid in JSON numbers");
        return false;
    }
    const char *start = p;
    while (isdigit((unsigned char)*p)) p++;
    if (*p == '.' || *p == 'e' || *p == 'E') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "expected integer, not floating-point number");
        return false;
    }
    char numbuf[32];
    size_t nlen = (size_t)(p - start);
    if (nlen == 0U || nlen >= sizeof(numbuf)) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "integer literal out of range");
        return false;
    }
    memcpy(numbuf, start, nlen);
    numbuf[nlen] = '\0';
    errno = 0;
    char *endp = NULL;
    unsigned long long val = strtoull(numbuf, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || (uint64_t)val > max_val) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "integer value '%s' exceeds allowed width", numbuf);
        return false;
    }
    *out = (uint64_t)val;
    *pp = p;
    return true;
}

static bool qtg_parse_json_bool(const char **pp, bool *out, char *errbuf, size_t errlen) {
    const char *p = *pp;
    if (strncmp(p, "true", 4) == 0 && !isalnum((unsigned char)p[4]) && p[4] != '_') {
        *out = true;
        *pp = p + 4;
        return true;
    }
    if (strncmp(p, "false", 5) == 0 && !isalnum((unsigned char)p[5]) && p[5] != '_') {
        *out = false;
        *pp = p + 5;
        return true;
    }
    if (errbuf && errlen) snprintf(errbuf, errlen, "expected boolean 'true' or 'false'");
    return false;
}

int qtg_sla_policy_load_json(const char *path, qtg_sla_policy_t *pol, char *errbuf, size_t errlen) {
    if (!path || !pol) return -1;
    qtg_sla_policy_defaults(pol);
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "cannot open SLA policy '%s': %s", path, strerror(errno));
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "fseek failed on SLA policy '%s'", path);
        return -1;
    }
    long sz = ftell(fp);
    if (sz <= 0 || sz >= 16384L) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "SLA policy '%s' is empty or exceeds 16 KiB limit", path);
        return -1;
    }
    rewind(fp);
    char buf[16384];
    size_t n = fread(buf, 1U, (size_t)sz, fp);
    int had_err = ferror(fp);
    fclose(fp);
    if (had_err || n != (size_t)sz) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "short read or I/O error reading SLA policy '%s'", path);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        if (buf[i] == '\0') {
            if (errbuf && errlen) snprintf(errbuf, errlen, "NUL byte found in JSON SLA policy");
            return -1;
        }
    }
    buf[n] = '\0';

    const char *p = buf;
    qtg_skip_ws(&p);
    if (*p != '{') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "SLA policy JSON must start with '{'");
        return -1;
    }
    p++;
    qtg_skip_ws(&p);

    uint32_t seen_mask = 0U;
    bool first = true;
    while (*p != '\0' && *p != '}') {
        if (!first) {
            if (*p != ',') {
                if (errbuf && errlen) snprintf(errbuf, errlen, "expected ',' or '}' in SLA policy JSON");
                return -1;
            }
            p++;
            qtg_skip_ws(&p);
            if (*p == '}') {
                if (errbuf && errlen) snprintf(errbuf, errlen, "trailing comma is invalid in SLA policy JSON");
                return -1;
            }
        }
        first = false;

        char key[64];
        if (!qtg_parse_json_string(&p, key, sizeof(key), errbuf, errlen)) return -1;
        qtg_skip_ws(&p);
        if (*p != ':') {
            if (errbuf && errlen) snprintf(errbuf, errlen, "expected ':' after key '%s'", key);
            return -1;
        }
        p++;
        qtg_skip_ws(&p);

        uint32_t bit = 0U;
        uint64_t uval = 0ULL;
        bool bval = false;
        char sval[64];
        if (strcmp(key, "max_dispatch_latency_us") == 0) {
            bit = 1U << 0;
            if (!qtg_parse_json_u64(&p, UINT64_MAX, &uval, errbuf, errlen)) return -1;
            pol->max_dispatch_latency_us = uval;
        } else if (strcmp(key, "max_p99_dispatch_latency_us") == 0) {
            bit = 1U << 1;
            if (!qtg_parse_json_u64(&p, UINT64_MAX, &uval, errbuf, errlen)) return -1;
            pol->max_p99_dispatch_latency_us = uval;
        } else if (strcmp(key, "max_ipc_rtt_us") == 0) {
            bit = 1U << 2;
            if (!qtg_parse_json_u64(&p, UINT64_MAX, &uval, errbuf, errlen)) return -1;
            pol->max_ipc_rtt_us = uval;
        } else if (strcmp(key, "max_prio_inversion_us") == 0) {
            bit = 1U << 3;
            if (!qtg_parse_json_u64(&p, UINT64_MAX, &uval, errbuf, errlen)) return -1;
            pol->max_prio_inversion_us = uval;
        } else if (strcmp(key, "max_deadlock_cycles") == 0) {
            bit = 1U << 4;
            if (!qtg_parse_json_u64(&p, UINT32_MAX, &uval, errbuf, errlen)) return -1;
            pol->max_deadlock_cycles = (uint32_t)uval;
        } else if (strcmp(key, "max_pulse_backlog") == 0) {
            bit = 1U << 5;
            if (!qtg_parse_json_u64(&p, UINT32_MAX, &uval, errbuf, errlen)) return -1;
            pol->max_pulse_backlog = (uint32_t)uval;
        } else if (strcmp(key, "forbid_fixed_priority_inversion") == 0) {
            bit = 1U << 6;
            if (!qtg_parse_json_bool(&p, &bval, errbuf, errlen)) return -1;
            pol->forbid_fixed_priority_inversion = bval;
        } else if (strcmp(key, "forbid_aid_priority_cap") == 0) {
            bit = 1U << 7;
            if (!qtg_parse_json_bool(&p, &bval, errbuf, errlen)) return -1;
            pol->forbid_aid_priority_cap = bval;
        } else if (strcmp(key, "forbid_aps_bankruptcy") == 0) {
            bit = 1U << 8;
            if (!qtg_parse_json_bool(&p, &bval, errbuf, errlen)) return -1;
            pol->forbid_aps_bankruptcy = bval;
        } else if (strcmp(key, "ignore_user_markers") == 0) {
            bit = 1U << 9;
            if (!qtg_parse_json_bool(&p, &bval, errbuf, errlen)) return -1;
            pol->ignore_user_markers = bval;
        } else if (strcmp(key, "focus_proc") == 0) {
            bit = 1U << 10;
            if (!qtg_parse_json_string(&p, sval, sizeof(sval), errbuf, errlen)) return -1;
            snprintf(pol->focus_proc, sizeof(pol->focus_proc), "%s", sval);
        } else {
            if (errbuf && errlen) snprintf(errbuf, errlen, "unknown SLA policy key '%s'", key);
            return -1;
        }

        if (seen_mask & bit) {
            if (errbuf && errlen) snprintf(errbuf, errlen, "duplicate SLA policy key '%s'", key);
            return -1;
        }
        seen_mask |= bit;
        qtg_skip_ws(&p);
    }

    if (*p != '}') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "unterminated SLA policy JSON object (missing '}')");
        return -1;
    }
    p++;
    qtg_skip_ws(&p);
    if (*p != '\0') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "unexpected trailing content after SLA policy JSON object");
        return -1;
    }
    return 0;
}

/* Lookup / upsert helpers */
static qtg_proc_info_t *qtg_get_proc(qtg_report_t *rep, uint32_t pid) {
    for (size_t i = 0; i < rep->proc_count; i++) {
        if (rep->procs[i].pid == pid) return &rep->procs[i];
    }
    if (rep->proc_count >= QTG_MAX_PROCS) {
        rep->overflow_procs++;
        return NULL;
    }
    qtg_proc_info_t *p = &rep->procs[rep->proc_count++];
    memset(p, 0, sizeof(*p));
    p->pid = pid;
    snprintf(p->name, sizeof(p->name), "proc_%u", pid);
    p->has_aid_priority = true;
    p->prio_ceiling = 255U;
    return p;
}

static const qtg_channel_info_t *qtg_find_channel_ro(const qtg_report_t *rep, uint32_t owner_pid, uint32_t chid) {
    for (size_t i = 0; i < rep->channel_count; i++) {
        if (rep->channels[i].chid == chid &&
            (owner_pid == 0U || rep->channels[i].owner_pid == owner_pid)) {
            return &rep->channels[i];
        }
    }
    return NULL;
}

/* Strictly verify channel fixed-priority flag respecting identifier provenance:
 * - For confirmed CHID (QTG_ID_KIND_CHID): exact (owner_pid, chid) lookup ONLY.
 * - For native QNX RCVID (QTG_ID_KIND_RCVID): NEVER pass rcvid into channel lookup
 *   and NEVER match QTG_CLASS_SYSTEM numbered channels (preventing rcvid/chid collisions).
 *   Only return true if owner_pid has EXACTLY ONE registered channel, emitted via our
 *   explicit QTG_CLASS_USER channel-create marker (legacy 2-word or 3-word with chid),
 *   and that sole channel carries QTG_CHF_FIXED_PRIORITY. */
static bool qtg_proc_has_fixed_prio_channel(const qtg_report_t *rep, uint32_t owner_pid,
                                            uint32_t id, uint8_t id_kind) {
    if (id_kind == QTG_ID_KIND_NONE) {
        return false;
    }
    if (id_kind == QTG_ID_KIND_CHID) {
        if (id == 0U) return false;
        const qtg_channel_info_t *exact = qtg_find_channel_ro(rep, owner_pid, id);
        return (exact && (exact->flags & QTG_CHF_FIXED_PRIORITY) != 0U);
    }
    bool saw_user_fixed = false;
    size_t proc_ch_count = 0U;
    for (size_t i = 0; i < rep->channel_count; i++) {
        if (rep->channels[i].owner_pid != owner_pid) continue;
        proc_ch_count++;
        if (rep->channels[i].is_user_marker &&
            (rep->channels[i].flags & QTG_CHF_FIXED_PRIORITY) != 0U) {
            saw_user_fixed = true;
        }
    }
    return saw_user_fixed && proc_ch_count == 1U;
}

static qtg_channel_info_t *qtg_get_channel(qtg_report_t *rep, uint32_t owner_pid, uint32_t chid) {
    for (size_t i = 0; i < rep->channel_count; i++) {
        if (rep->channels[i].chid == chid &&
            (owner_pid == 0U || rep->channels[i].owner_pid == owner_pid)) {
            return &rep->channels[i];
        }
    }
    if (rep->channel_count >= QTG_MAX_CHANNELS) {
        rep->overflow_channels++;
        return NULL;
    }
    qtg_channel_info_t *ch = &rep->channels[rep->channel_count++];
    memset(ch, 0, sizeof(*ch));
    ch->chid = chid;
    ch->owner_pid = owner_pid;
    ch->owner_tid = 1U;
    return ch;
}

static qtg_thread_stats_t *qtg_get_thread(qtg_report_t *rep, uint32_t pid, uint32_t tid) {
    if (tid == 0U) tid = 1U;
    for (size_t i = 0; i < rep->thread_count; i++) {
        if (rep->threads[i].pid == pid && rep->threads[i].tid == tid) {
            return &rep->threads[i];
        }
    }
    if (rep->thread_count >= QTG_MAX_THREADS) {
        rep->overflow_threads++;
        return NULL;
    }
    qtg_thread_stats_t *t = &rep->threads[rep->thread_count++];
    memset(t, 0, sizeof(*t));
    t->pid = pid;
    t->tid = tid;
    snprintf(t->name, sizeof(t->name), "T%u", tid);
    t->base_priority = 10U;
    t->effective_priority = 10U;
    t->current_state = QTG_TH_READY;
    qtg_get_proc(rep, pid);
    return t;
}

static qtg_wait_edge_t *qtg_get_edge(qtg_report_t *rep, uint32_t fp, uint32_t ft,
                                     uint32_t tp, uint32_t tt, uint32_t chid,
                                     uint8_t id_kind, bool allow_self) {
    if (ft == 0U) ft = 1U;
    if (tt == 0U) tt = 1U;
    if (!allow_self && fp == tp && ft == tt) return NULL;
    uint8_t norm_kind = (chid != 0U) ? id_kind : QTG_ID_KIND_NONE;
    for (size_t i = 0; i < rep->edge_count; i++) {
        qtg_wait_edge_t *e = &rep->edges[i];
        if (e->from_pid == fp && e->from_tid == ft && e->to_pid == tp && e->to_tid == tt) {
            /* Always replace edge identifier and provenance on each new request (never retain stale chid!) */
            e->chid = chid;
            e->id_kind = norm_kind;
            return e;
        }
    }
    if (rep->edge_count >= QTG_MAX_EDGES) {
        rep->overflow_edges++;
        return NULL;
    }
    qtg_wait_edge_t *e = &rep->edges[rep->edge_count++];
    memset(e, 0, sizeof(*e));
    e->from_pid = fp;
    e->from_tid = ft;
    e->to_pid = tp;
    e->to_tid = tt;
    e->chid = chid;
    e->id_kind = norm_kind;
    return e;
}

static qtg_pulse_channel_stat_t *qtg_get_pulse_stat(qtg_report_t *rep, uint32_t pid, uint32_t chid) {
    for (size_t i = 0; i < rep->pulse_count; i++) {
        if (rep->pulses[i].pid == pid && rep->pulses[i].chid == chid) {
            return &rep->pulses[i];
        }
    }
    if (rep->pulse_count >= QTG_MAX_PULSE_LEAKS) {
        rep->overflow_pulses++;
        return NULL;
    }
    qtg_pulse_channel_stat_t *ps = &rep->pulses[rep->pulse_count++];
    memset(ps, 0, sizeof(*ps));
    ps->pid = pid;
    ps->chid = chid;
    return ps;
}

static qtg_aps_migration_t *qtg_get_aps(qtg_report_t *rep, uint32_t aps_id) {
    for (size_t i = 0; i < rep->aps_count; i++) {
        if (rep->aps_migrations[i].aps_id == aps_id) return &rep->aps_migrations[i];
    }
    if (rep->aps_count >= QTG_MAX_APS_PARTS) {
        rep->overflow_aps++;
        return NULL;
    }
    qtg_aps_migration_t *a = &rep->aps_migrations[rep->aps_count++];
    memset(a, 0, sizeof(*a));
    a->aps_id = aps_id;
    snprintf(a->name, sizeof(a->name), "aps_part_%u", aps_id);
    a->window_ms = 100U;
    return a;
}

static void qtg_record_slice(qtg_report_t *rep, uint64_t *slice_stride,
                             uint32_t cpu, uint32_t pid, uint32_t tid,
                             uint32_t state, uint32_t prio, uint64_t start_ns, uint64_t end_ns) {
    if (end_ns <= start_ns) return;
    uint64_t seq = rep->timeline_total_slices++;
    uint64_t stride = (*slice_stride > 0ULL) ? *slice_stride : 1ULL;
    if ((seq % stride) != 0ULL) {
        rep->timeline_truncated = true;
        return;
    }
    if (rep->slice_count >= QTG_MAX_TIMELINE_SLICE) {
        /* Deterministic 2x stride thinning so exported slices span the entire trace duration */
        size_t kept = 0U;
        for (size_t i = 0; i < rep->slice_count; i += 2U) {
            rep->slices[kept++] = rep->slices[i];
        }
        rep->slice_count = kept;
        *slice_stride = stride * 2ULL;
        rep->timeline_truncated = true;
        if ((seq % (*slice_stride)) != 0ULL) return;
    }
    qtg_timeline_slice_t *s = &rep->slices[rep->slice_count++];
    s->cpu = cpu;
    s->pid = pid;
    s->tid = tid;
    s->state = state;
    s->priority = prio;
    s->start_ns = start_ns;
    s->end_ns = end_ns;
}

static bool qtg_proc_matches_focus(const qtg_report_t *rep, uint32_t pid, const char *focus);

/* Canonicalize, focus-filter & deduplicate detected IPC wait-for deadlock cycle */
static void qtg_add_cycle(qtg_report_t *rep, const qtg_deadlock_cycle_t *cand, const char *focus) {
    if (cand->length == 0U) return;
    if (focus && focus[0] != '\0') {
        bool match = false;
        for (uint32_t k = 0; k < cand->length; k++) {
            if (qtg_proc_matches_focus(rep, cand->pids[k], focus)) {
                match = true;
                break;
            }
        }
        if (!match) return; /* Focus filter BEFORE exhausting QTG_MAX_CYCLES */
    }
    qtg_deadlock_cycle_t norm = *cand;
    /* Rotate so smallest (pid, tid) is at index 0 (only when complete / not truncated) */
    if (!norm.truncated) {
        uint32_t min_idx = 0U;
        for (uint32_t i = 1U; i < norm.length; i++) {
            if (norm.pids[i] < norm.pids[min_idx] ||
                (norm.pids[i] == norm.pids[min_idx] && norm.tids[i] < norm.tids[min_idx])) {
                min_idx = i;
            }
        }
        if (min_idx > 0U) {
            qtg_deadlock_cycle_t rot = norm;
            for (uint32_t i = 0; i < norm.length; i++) {
                uint32_t src = (min_idx + i) % norm.length;
                rot.pids[i]     = norm.pids[src];
                rot.tids[i]     = norm.tids[src];
                rot.chids[i]    = norm.chids[src];
                rot.id_kinds[i] = norm.id_kinds[src];
            }
            norm = rot;
        }
    }
    for (size_t i = 0; i < rep->cycle_count; i++) {
        if (rep->cycles[i].length != norm.length ||
            rep->cycles[i].truncated != norm.truncated ||
            rep->cycles[i].full_length != norm.full_length ||
            rep->cycles[i].full_cycle_hash != norm.full_cycle_hash) {
            continue;
        }
        bool same = true;
        for (uint32_t k = 0; k < norm.length; k++) {
            if (rep->cycles[i].pids[k] != norm.pids[k] || rep->cycles[i].tids[k] != norm.tids[k]) {
                same = false;
                break;
            }
        }
        if (same) return;
    }
    if (rep->cycle_count >= QTG_MAX_CYCLES) {
        rep->overflow_cycles++;
        return;
    }
    rep->cycles[rep->cycle_count++] = norm;
}

/* Deterministic DFS cycle search across currently active IPC wait edges */
static int qtg_find_thread_idx(const qtg_report_t *rep, uint32_t pid, uint32_t tid) {
    for (size_t i = 0; i < rep->thread_count; i++) {
        if (rep->threads[i].pid == pid && rep->threads[i].tid == tid) return (int)i;
    }
    return -1;
}

/* Forward declaration for pending-SMSG lookup */
#define QTG_MAX_PENDING_SMSG 256U

typedef struct qtg_pending_smsg {
    bool     active;
    uint32_t srv_pid;
    uint32_t rcvid;
    uint32_t cli_pid;
    uint32_t cli_tid;
    uint64_t send_ns;
    uint64_t send_seq;
    uint64_t request_id;
    uint32_t client_prio;
    uint8_t  client_prio_src;
} qtg_pending_smsg_t;

static void qtg_record_cycle_from_stack(qtg_report_t *rep,
                                        const int *stack_node,
                                        const uint32_t *stack_chid,
                                        const uint8_t *stack_id_kind,
                                        size_t pos, size_t sp,
                                        uint64_t now_ns, const char *focus) {
    size_t full_len = sp - pos;
    if (full_len == 0U) return;
    /* Check focus across ALL cycle members BEFORE truncating to QTG_MAX_CYCLE_LEN */
    size_t anchor_off = 0U;
    if (focus && focus[0] != '\0') {
        bool any_match = false;
        for (size_t off = 0; off < full_len; off++) {
            int nidx = stack_node[pos + off];
            if (qtg_proc_matches_focus(rep, rep->threads[nidx].pid, focus)) {
                if (!any_match) {
                    anchor_off = off;
                    any_match = true;
                } else {
                    int a = stack_node[pos + anchor_off];
                    if (rep->threads[nidx].pid < rep->threads[a].pid ||
                        (rep->threads[nidx].pid == rep->threads[a].pid &&
                         rep->threads[nidx].tid < rep->threads[a].tid)) {
                        anchor_off = off;
                    }
                }
            }
        }
        if (!any_match) return;
    } else if (full_len > QTG_MAX_CYCLE_LEN) {
        /* Deterministic anchor for truncated cycles so dedupe is rotation-invariant */
        for (size_t off = 1U; off < full_len; off++) {
            int a = stack_node[pos + anchor_off];
            int b = stack_node[pos + off];
            if (rep->threads[b].pid < rep->threads[a].pid ||
                (rep->threads[b].pid == rep->threads[a].pid &&
                 rep->threads[b].tid < rep->threads[a].tid)) {
                anchor_off = off;
            }
        }
    }
    /* Compute rotation-invariant canonical FNV-1a hash over ALL full_len cycle nodes
     * BEFORE truncating to QTG_MAX_CYCLE_LEN so distinct long cycles never collide! */
    size_t canon_off = 0U;
    for (size_t off = 1U; off < full_len; off++) {
        int a = stack_node[pos + canon_off];
        int b = stack_node[pos + off];
        if (rep->threads[b].pid < rep->threads[a].pid ||
            (rep->threads[b].pid == rep->threads[a].pid &&
             rep->threads[b].tid < rep->threads[a].tid)) {
            canon_off = off;
        }
    }
    uint64_t full_hash = 14695981039346656037ULL;
    for (size_t off = 0; off < full_len; off++) {
        int nidx = stack_node[pos + ((canon_off + off) % full_len)];
        uint64_t pair = ((uint64_t)rep->threads[nidx].pid << 32) | (uint64_t)rep->threads[nidx].tid;
        for (int b = 0; b < 8; b++) {
            full_hash ^= (pair >> (b * 8)) & 0xFFULL;
            full_hash *= 1099511628211ULL;
        }
    }

    qtg_deadlock_cycle_t cyc;
    memset(&cyc, 0, sizeof(cyc));
    cyc.detected_at_ns = now_ns;
    cyc.full_length = (uint32_t)full_len;
    cyc.full_cycle_hash = full_hash;
    if (full_len > QTG_MAX_CYCLE_LEN) {
        cyc.truncated = true;
    }
    for (size_t off = 0; off < full_len && cyc.length < QTG_MAX_CYCLE_LEN; off++) {
        size_t k = pos + ((anchor_off + off) % full_len);
        int nidx = stack_node[k];
        cyc.pids[cyc.length]     = rep->threads[nidx].pid;
        cyc.tids[cyc.length]     = rep->threads[nidx].tid;
        cyc.chids[cyc.length]    = stack_chid[k];
        cyc.id_kinds[cyc.length] = stack_id_kind[k];
        cyc.length++;
    }
    qtg_add_cycle(rep, &cyc, focus);
}

/* Bounded focus-aware simple directed cycle enumeration using path-local membership (on_stack).
 * Replaces global-black 3-color DFS pruning, which could miss cycles such as A->C->B->A when
 * edges arrive as A->B, A->C, C->B, B->A (exploring A->B->A first would blacken B and stop at it).
 * Starts from eligible focused nodes when --focus is set (any cycle touching a focused node is
 * found from that node), otherwise from all nodes. Strict hard budgets; on exhaustion the caller
 * fails closed via analysis_incomplete instead of claiming 0 deadlocks. */
static void qtg_detect_active_cycles(qtg_report_t *rep, uint64_t now_ns, const char *focus,
                                      bool *search_exhausted) {
    uint8_t  on_stack[QTG_MAX_THREADS];
    int      stack_node[QTG_MAX_THREADS];
    size_t   stack_edge_idx[QTG_MAX_THREADS];
    uint32_t stack_chid[QTG_MAX_THREADS];
    uint8_t  stack_id_kind[QTG_MAX_THREADS];
    memset(on_stack, 0, sizeof(on_stack));
    uint64_t steps = 0U;

    for (size_t start = 0; start < rep->thread_count; start++) {
        if (steps >= QTG_MAX_CYCLE_SEARCH_STEPS) {
            if (search_exhausted) *search_exhausted = true;
            return;
        }
        if (focus && focus[0] != '\0' &&
            !qtg_proc_matches_focus(rep, rep->threads[start].pid, focus)) {
            continue;
        }

        size_t sp = 1U;
        stack_node[0] = (int)start;
        stack_edge_idx[0] = 0U;
        stack_chid[0] = 0U;
        stack_id_kind[0] = QTG_ID_KIND_NONE;
        on_stack[start] = 1U;

        while (sp > 0U) {
            size_t top = sp - 1U;
            int cur = stack_node[top];
            bool descended = false;
            while (stack_edge_idx[top] < rep->edge_count) {
                if (steps >= QTG_MAX_CYCLE_SEARCH_STEPS) break;
                steps++;
                const qtg_wait_edge_t *we = &rep->edges[stack_edge_idx[top]++];
                if (!we->active) continue;
                if (we->from_pid != rep->threads[cur].pid || we->from_tid != rep->threads[cur].tid) continue;
                int next_node = qtg_find_thread_idx(rep, we->to_pid, we->to_tid);
                if (next_node < 0) continue;
                stack_chid[top] = we->chid;
                stack_id_kind[top] = we->id_kind;
                if (on_stack[next_node]) {
                    /* Path-local back edge: simple directed cycle stack[pos..sp-1] + closing edge */
                    size_t pos = 0U;
                    while (pos < sp && stack_node[pos] != next_node) pos++;
                    if (pos < sp) {
                        qtg_record_cycle_from_stack(rep, stack_node, stack_chid, stack_id_kind,
                                                    pos, sp, now_ns, focus);
                    }
                } else if (sp <= QTG_MAX_CYCLE_DEPTH && sp < QTG_MAX_THREADS) {
                    on_stack[next_node] = 1U;
                    stack_node[sp] = next_node;
                    stack_edge_idx[sp] = 0U;
                    stack_chid[sp] = 0U;
                    stack_id_kind[sp] = QTG_ID_KIND_NONE;
                    sp++;
                    descended = true;
                    break;
                }
            }
            if (!descended) {
                on_stack[cur] = 0U;
                sp--;
            }
            if (steps >= QTG_MAX_CYCLE_SEARCH_STEPS) {
                while (sp > 0U) {
                    on_stack[stack_node[sp - 1U]] = 0U;
                    sp--;
                }
                if (search_exhausted) *search_exhausted = true;
                return;
            }
        }
    }
}

/* Safely seed unboosted base_priority without letting in-service or post-IPC retained-63
 * samples corrupt base_priority on mid-run captures!
 * A THRECEIVE sample at >= 63 is ambiguous retained inherited priority (QNX keeps the boosted
 * priority across MsgReply -> THRECEIVE until the next priority-changing event), so it must
 * NEVER seed prio_known = true; only demonstrable non-service observations (THCREATE/THREADY/
 * THRUNNING while !serving, or an explicit non-63 pre-service THRECEIVE) may seed base_priority. */
static void qtg_maybe_seed_base_prio(qtg_thread_stats_t *t, bool serving_or_pending, uint32_t ev_prio,
                                     bool from_threceive) {
    if (!t || serving_or_pending || ev_prio == 0U) return;
    if (from_threceive && ev_prio >= QTG_QNX8_UNPRIV_PRIO_CEILING) return;
    if (!t->has_served_ipc) {
        t->base_priority = ev_prio;
        t->prio_known = true;
    } else if (ev_prio < QTG_QNX8_UNPRIV_PRIO_CEILING &&
               (!t->prio_known || ev_prio < t->base_priority)) {
        t->base_priority = ev_prio;
        t->prio_known = true;
    } else if (t->prio_known && ev_prio < t->base_priority) {
        t->base_priority = ev_prio;
    }
}

static void qtg_snapshot_client_prio(const qtg_thread_stats_t *cli, bool has_comm_word, uint32_t comm_prio,
                                     uint32_t *out_prio, uint8_t *out_src) {
    if (!cli) {
        *out_prio = has_comm_word ? comm_prio : 0U;
        *out_src  = has_comm_word ? QTG_CLI_PRIO_COMM : QTG_CLI_PRIO_MODELED;
        return;
    }
    if (has_comm_word && comm_prio > 0U) {
        /* Fresh COMM priority word at SMSG: only keep kernel provenance when prior kernel
         * observation matches the exact same priority; a different prior kernel state is stale
         * relative to this fresh COMM word and must NOT override it! */
        if (cli->has_observed_kernel_prio && cli->observed_kernel_prio == comm_prio) {
            *out_prio = comm_prio;
            *out_src  = (cli->has_thrunning_prio && cli->observed_prio_is_thrunning &&
                         cli->last_thrunning_prio == comm_prio)
                        ? QTG_CLI_PRIO_KERNEL_THRUNNING : QTG_CLI_PRIO_KERNEL_STATE;
        } else {
            *out_prio = comm_prio;
            *out_src  = QTG_CLI_PRIO_COMM;
        }
        return;
    }
    if (cli->has_observed_kernel_prio) {
        *out_prio = cli->observed_kernel_prio;
        *out_src  = (cli->has_thrunning_prio && cli->observed_prio_is_thrunning &&
                     cli->last_thrunning_prio == cli->observed_kernel_prio)
                    ? QTG_CLI_PRIO_KERNEL_THRUNNING : QTG_CLI_PRIO_KERNEL_STATE;
    } else {
        *out_prio = cli->effective_priority;
        *out_src  = QTG_CLI_PRIO_MODELED;
    }
}

/* Re-evaluate the request-scoped client priority with monotonic event-index freshness:
 * a kernel observation only refines the edge when it is at least as fresh as the request
 * (prio_obs_seq >= since_seq); a stale kernel sample (obs_seq < request seq) must NOT override
 * the fresher per-request COMM priority word captured on the edge. Equal timestamps are
 * disambiguated cleanly by ev_idx. */
static void qtg_resolve_edge_client_prio(const qtg_wait_edge_t *we, const qtg_thread_stats_t *cli,
                                         uint32_t *out_prio, uint8_t *out_src) {
    if (cli && cli->has_observed_kernel_prio && cli->prio_obs_seq >= we->since_seq) {
        *out_prio = cli->observed_kernel_prio;
        *out_src  = (cli->has_thrunning_prio && cli->observed_prio_is_thrunning &&
                     cli->last_thrunning_prio == cli->observed_kernel_prio)
                    ? QTG_CLI_PRIO_KERNEL_THRUNNING : QTG_CLI_PRIO_KERNEL_STATE;
        return;
    }
    if (we->client_prio > 0U) {
        *out_prio = we->client_prio;
        *out_src  = we->client_prio_src;
        return;
    }
    qtg_snapshot_client_prio(cli, false, 0U, out_prio, out_src);
}

static bool qtg_thread_has_active_clients(const qtg_report_t *rep, uint32_t srv_pid, uint32_t srv_tid) {
    for (size_t i = 0; i < rep->edge_count; i++) {
        const qtg_wait_edge_t *e = &rep->edges[i];
        if (e->active && e->to_pid == srv_pid && e->to_tid == srv_tid) return true;
    }
    return false;
}

static bool qtg_thread_is_serving_or_pending(const qtg_report_t *rep,
                                             const qtg_pending_smsg_t *pending_smsg,
                                             uint32_t srv_pid, uint32_t srv_tid) {
    if (qtg_thread_has_active_clients(rep, srv_pid, srv_tid)) return true;
    if (pending_smsg) {
        for (size_t k = 0; k < QTG_MAX_PENDING_SMSG; k++) {
            if (pending_smsg[k].active && pending_smsg[k].srv_pid == srv_pid) return true;
        }
    }
    return false;
}

/* Recompute modeled effective priority ONLY when raw kernel priority words are absent.
 * Evaluates fixed-priority channel flags strictly per active incoming edge! */
static void qtg_recompute_server_priority(qtg_report_t *rep, uint32_t srv_pid, uint32_t srv_tid,
                                          uint32_t id, uint8_t id_kind) {
    (void)id;
    (void)id_kind;
    qtg_thread_stats_t *srv = qtg_get_thread(rep, srv_pid, srv_tid);
    qtg_proc_info_t    *sp  = qtg_get_proc(rep, srv_pid);
    if (!srv || !sp) return;
    if (srv->has_observed_kernel_prio) {
        /* Observed kernel THRUNNING/THREADY priority words always take precedence */
        srv->effective_priority = srv->observed_kernel_prio;
        return;
    }

    uint32_t eff = srv->base_priority;

    for (size_t i = 0; i < rep->edge_count; i++) {
        const qtg_wait_edge_t *e = &rep->edges[i];
        if (!e->active || e->to_pid != srv_pid || e->to_tid != srv_tid) continue;
        qtg_thread_stats_t *cli = qtg_get_thread(rep, e->from_pid, e->from_tid);
        if (!cli) continue;
        if (qtg_proc_has_fixed_prio_channel(rep, srv_pid, e->chid, e->id_kind)) continue;
        uint32_t boosted = 0U;
        uint8_t  boost_src = QTG_CLI_PRIO_MODELED;
        qtg_resolve_edge_client_prio(e, cli, &boosted, &boost_src);
        (void)boost_src;
        if (!sp->has_aid_priority && boosted > sp->prio_ceiling) {
            boosted = sp->prio_ceiling;
        }
        if (boosted > eff) eff = boosted;
    }
    srv->effective_priority = eff;
}

/* Pure raw-kernel observation of QNX 8.0 unprivileged ceiling-63 inheritance cap.
 * Requires:
 *   1. Actual PR_TH kernel-observed server priority == 63,
 *   2. Server's unboosted base_priority < 63 (never flag a server legitimately at prio 63),
 *   3. Server priority sample timestamped >= e->since_ns (never flag a stale pre-send sample),
 *   4. Active waiting client priority > 63. */
static void qtg_check_observed_aid_cap(qtg_report_t *rep, qtg_thread_stats_t *srv,
                                       const char *focus) {
    if (!srv || srv->pid <= 1U || !srv->has_observed_kernel_prio || srv->is_idle) return;
    uint32_t obs_srv_prio = srv->observed_kernel_prio;
    if (obs_srv_prio != QTG_QNX8_UNPRIV_PRIO_CEILING) return;
    if (srv->prio_known && srv->base_priority >= QTG_QNX8_UNPRIV_PRIO_CEILING) return;

    for (size_t i = 0; i < rep->edge_count; i++) {
        const qtg_wait_edge_t *e = &rep->edges[i];
        if (!e->active || e->to_pid != srv->pid || e->to_tid != srv->tid) continue;
        if (srv->prio_obs_seq < e->since_seq) continue; /* stale pre-request sample by ev_idx */
        if (qtg_proc_has_fixed_prio_channel(rep, srv->pid, e->chid, e->id_kind)) continue;
        qtg_thread_stats_t *cli = qtg_get_thread(rep, e->from_pid, e->from_tid);
        if (!cli || cli->is_idle) continue;
        uint32_t obs_cli_prio = 0U;
        uint8_t  cli_src = QTG_CLI_PRIO_MODELED;
        qtg_resolve_edge_client_prio(e, cli, &obs_cli_prio, &cli_src);
        if (obs_cli_prio <= QTG_QNX8_UNPRIV_PRIO_CEILING) continue;
        if (!qtg_proc_matches_focus(rep, cli->pid, focus) &&
            !qtg_proc_matches_focus(rep, srv->pid, focus)) {
            continue;
        }
        qtg_proc_info_t *sp = qtg_get_proc(rep, srv->pid);
        if (sp) {
            /* Record observed priority-63 ceiling separately from configured prio_ceiling & ability ownership */
            sp->observed_ceiling_cap = true;
        }
        bool already = false;
        for (size_t k = 0; k < rep->inversion_count; k++) {
            if (rep->inversions[k].kind == QTG_INV_AID_PRIORITY_CAP &&
                rep->inversions[k].request_id == e->request_id &&
                e->request_id != 0ULL) {
                already = true;
                break;
            }
        }
        if (!already) {
            if (rep->inversion_count >= QTG_MAX_INVERSIONS) {
                rep->overflow_inversions++;
            } else {
                bool srv_thrun = (srv->has_thrunning_prio &&
                                  srv->observed_prio_is_thrunning &&
                                  srv->last_thrunning_seq >= e->since_seq &&
                                  srv->last_thrunning_prio == obs_srv_prio);
                bool cli_kernel = (cli_src == QTG_CLI_PRIO_KERNEL_THRUNNING ||
                                   cli_src == QTG_CLI_PRIO_KERNEL_STATE);
                bool cli_thrun = (cli_src == QTG_CLI_PRIO_KERNEL_THRUNNING);
                const char *base_ev = (srv_thrun && cli_thrun)
                    ? "OBSERVED_KERNEL_THRUNNING"
                    : (cli_kernel
                        ? "OBSERVED_KERNEL_STATE"
                        : ((cli_src == QTG_CLI_PRIO_COMM)
                            ? (srv_thrun ? "OBSERVED_KERNEL_THRUNNING+COMM_WORD"
                                         : "OBSERVED_KERNEL_STATE+COMM_WORD")
                            : (srv_thrun ? "OBSERVED_KERNEL_THRUNNING+MODELED_CLIENT"
                                         : "OBSERVED_KERNEL_STATE+MODELED_CLIENT")));
                qtg_prio_inversion_t *inv = &rep->inversions[rep->inversion_count++];
                memset(inv, 0, sizeof(*inv));
                inv->kind = QTG_INV_AID_PRIORITY_CAP;
                inv->high_pid = cli->pid;
                inv->high_tid = cli->tid;
                inv->high_prio = obs_cli_prio;
                inv->server_pid = srv->pid;
                inv->server_tid = srv->tid;
                inv->server_prio = obs_srv_prio;
                inv->observed_kernel_prio = obs_srv_prio;
                inv->server_prio_observed = true; /* requires genuine kernel THRUNNING/THREADY sample */
                inv->provisional = e->provisional;
                inv->chid = e->chid;
                inv->id_kind = e->id_kind;
                snprintf(inv->evidence_source, sizeof(inv->evidence_source), "%s%s",
                         base_ev, srv->prio_known ? "" : "+BASE_UNOBSERVED");
                inv->request_id = e->request_id;
                inv->request_since_ns = e->since_ns;
                inv->start_ns = e->since_ns;
                inv->active_slice_start_ns = e->since_ns;
                inv->duration_ns = 0ULL;
            }
        }
    }
}

/* Request-keyed inversion interval tracking: each inversion record owns its active preemption
 * slice, so multiple overlapping waits on one CPU and cross-CPU server migration both work. */
static void qtg_close_inv_slice(qtg_prio_inversion_t *inv, uint64_t now_ns) {
    if (inv && inv->active_preempt) {
        if (now_ns > inv->active_slice_start_ns) {
            inv->duration_ns += (now_ns - inv->active_slice_start_ns); /* accumulate, never overwrite */
        }
        inv->active_preempt = false;
    }
}

static void qtg_close_inv_slices_for_cpu(qtg_report_t *rep, uint32_t cpu, uint64_t now_ns) {
    for (size_t i = 0; i < rep->inversion_count; i++) {
        if (rep->inversions[i].active_preempt && rep->inversions[i].active_preempt_cpu == cpu) {
            qtg_close_inv_slice(&rep->inversions[i], now_ns);
        }
    }
}

static void qtg_close_inv_slices_for_server(qtg_report_t *rep, uint32_t srv_pid, uint32_t srv_tid,
                                            uint64_t now_ns) {
    for (size_t i = 0; i < rep->inversion_count; i++) {
        if (rep->inversions[i].active_preempt &&
            rep->inversions[i].server_pid == srv_pid && rep->inversions[i].server_tid == srv_tid) {
            qtg_close_inv_slice(&rep->inversions[i], now_ns);
        }
    }
}

static void qtg_close_inv_slices_for_request(qtg_report_t *rep, uint64_t request_id, uint64_t now_ns) {
    if (request_id == 0ULL) return;
    for (size_t i = 0; i < rep->inversion_count; i++) {
        if (rep->inversions[i].active_preempt && rep->inversions[i].request_id == request_id) {
            qtg_close_inv_slice(&rep->inversions[i], now_ns);
        }
    }
}

/* Legacy (un-namespaced) user-marker authorization: EXACT authorized basename match only,
 * never a loose process-name substring (so arbitrary "my_qtg_evil" can never collide). */
static bool qtg_proc_is_authorized_legacy_marker(const char *pname) {
    static const char *const kAuthorized[] = {
        "qtg_sensor_rm", "qtg_planner_rm", "qtg_actuator_rm",
        "qtg_telemetry_bg", "qtg-resmgr-node", "qtg-probe"
    };
    if (!pname) return false;
    const char *base = strrchr(pname, '/');
    base = base ? (base + 1) : pname;
    for (size_t k = 0; k < sizeof(kAuthorized) / sizeof(kAuthorized[0]); k++) {
        if (strcmp(base, kAuthorized[k]) == 0) return true;
    }
    return false;
}

static bool qtg_proc_matches_focus(const qtg_report_t *rep, uint32_t pid, const char *focus) {
    if (!focus || focus[0] == '\0') return true;
    const char *pname = qtg_report_proc_name(rep, pid);
    if (!pname) return false;
    /* Never let the trace recorder itself pollute focused reports, even when its directory
     * path contains the --focus substring (unless --focus explicitly targets it) */
    const char *base = strrchr(pname, '/');
    base = base ? (base + 1) : pname;
    if (strcmp(base, "tracelogger") == 0 && strcmp(focus, "tracelogger") != 0) return false;
    return (strstr(pname, focus) != NULL);
}

/* Check whether (start_pid, start_tid) currently reaches (goal_pid, goal_tid) via active IPC edges */
static bool qtg_can_reach_active(const qtg_report_t *rep,
                                 uint32_t start_pid, uint32_t start_tid,
                                 uint32_t goal_pid, uint32_t goal_tid) {
    int start_idx = qtg_find_thread_idx(rep, start_pid, start_tid);
    int goal_idx  = qtg_find_thread_idx(rep, goal_pid, goal_tid);
    if (start_idx < 0 || goal_idx < 0) return false;
    uint8_t vis[QTG_MAX_THREADS];
    memset(vis, 0, sizeof(vis));
    int cur = start_idx;
    while (cur >= 0 && !vis[cur]) {
        if (cur == goal_idx) return true;
        vis[cur] = 1U;
        int next = -1;
        for (size_t e = 0; e < rep->edge_count; e++) {
            const qtg_wait_edge_t *we = &rep->edges[e];
            if (we->active &&
                we->from_pid == rep->threads[cur].pid &&
                we->from_tid == rep->threads[cur].tid) {
                next = qtg_find_thread_idx(rep, we->to_pid, we->to_tid);
                break;
            }
        }
        cur = next;
    }
    return false;
}

static void qtg_clear_client_edges(qtg_report_t *rep, uint32_t cli_pid, uint32_t cli_tid,
                                   uint64_t ts, bool record_rtt) {
    for (size_t e = 0; e < rep->edge_count; e++) {
        qtg_wait_edge_t *we = &rep->edges[e];
        if (we->active && we->from_pid == cli_pid && we->from_tid == cli_tid) {
            if (record_rtt && ts >= we->since_ns) {
                uint64_t rtt = ts - we->since_ns;
                we->sum_rtt_ns += rtt;
                if (rtt > we->max_rtt_ns) we->max_rtt_ns = rtt;
            }
            uint32_t sp = we->to_pid;
            uint32_t st = we->to_tid;
            uint32_t ch = we->chid;
            uint8_t  ik = we->id_kind;
            /* REPLY / MSG_ERROR / cancellation / wait-edge removal closes the request's slice once */
            qtg_close_inv_slices_for_request(rep, we->request_id, ts);
            qtg_close_inv_slices_for_server(rep, sp, st, ts);
            we->active = false;
            qtg_recompute_server_priority(rep, sp, st, ch, ik);
        }
    }
}

static void qtg_clear_server_edges(qtg_report_t *rep, uint32_t srv_pid, uint32_t srv_tid) {
    for (size_t e = 0; e < rep->edge_count; e++) {
        qtg_wait_edge_t *we = &rep->edges[e];
        if (we->active && we->to_pid == srv_pid && we->to_tid == srv_tid) {
            we->active = false;
        }
    }
}

/* Retire provisional T1 cycles that were recorded through the retired provisional edge
 * (cli_pid, cli_tid) -> (srv_pid, old_tid): RMSG confirmed a different serving thread, so any
 * recorded cycle crossing that exact segment was a provisional T1 artifact. Only one edge per
 * (from, to) thread pair can exist, so a stored consecutive segment (cli -> old_tid) can only
 * have come from the retired provisional edge. */
static void qtg_retire_provisional_cycles(qtg_report_t *rep, uint32_t cli_pid, uint32_t cli_tid,
                                          uint32_t srv_pid, uint32_t old_tid) {
    for (size_t i = rep->cycle_count; i > 0U; i--) {
        const qtg_deadlock_cycle_t *c = &rep->cycles[i - 1U];
        bool via_provisional = false;
        if (c->length >= 2U) {
            for (uint32_t k = 0; k < c->length && !via_provisional; k++) {
                if (c->pids[k] != cli_pid || c->tids[k] != cli_tid) continue;
                uint32_t nk = (k + 1U) % c->length;
                if (c->pids[nk] == srv_pid && c->tids[nk] == old_tid) {
                    via_provisional = true;
                }
            }
        }
        if (via_provisional) {
            memmove(&rep->cycles[i - 1U], &rep->cycles[i],
                    (rep->cycle_count - i) * sizeof(qtg_deadlock_cycle_t));
            rep->cycle_count--;
        }
    }
}

int qtg_analyze_trace(const qtg_trace_t *tr, const qtg_sla_policy_t *pol_in, qtg_report_t *rep) {
    if (!tr || !rep) return -1;
    memset(rep, 0, sizeof(*rep));
    rep->header = tr->header;
    rep->total_events = tr->count;
    rep->dropped_buffer_events = tr->dropped_buffer_events;
    rep->parser_incomplete = tr->parser_incomplete;

    qtg_sla_policy_t pol;
    if (pol_in) pol = *pol_in;
    else qtg_sla_policy_defaults(&pol);
    rep->ignore_user_markers = pol.ignore_user_markers;
    snprintf(rep->focus_proc, sizeof(rep->focus_proc), "%s", pol.focus_proc);

    qtg_u64_vec_t dispatch_samples = {0};
    qtg_u64_vec_t ipc_rtt_samples  = {0};
    uint64_t slice_stride = 1ULL;
    uint64_t next_request_id = 0ULL;
    bool file_le = tr->header.little_endian;

    /* Track currently running thread per CPU (for native QNX 8.0 2-word COMM & preemption) */
    uint32_t running_pid[64];
    uint32_t running_tid[64];
    memset(running_pid, 0, sizeof(running_pid));
    memset(running_tid, 0, sizeof(running_tid));

    bool cycle_search_exhausted = false;

    qtg_pending_smsg_t pending_smsg[QTG_MAX_PENDING_SMSG];
    memset(pending_smsg, 0, sizeof(pending_smsg));

    if (tr->count > 0U) {
        rep->trace_start_ns = tr->events[0].timestamp_ns;
        rep->trace_end_ns   = tr->events[tr->count - 1U].timestamp_ns;
        rep->trace_duration_ns = (rep->trace_end_ns >= rep->trace_start_ns)
            ? (rep->trace_end_ns - rep->trace_start_ns) : 0ULL;
    }

    /* Pre-pass: resolve all PROCCREATE_NAME records up front so --focus filtering on
     * cycles, inversions, and latency never misses a process whose name arrives later! */
    for (size_t i = 0; i < tr->count; i++) {
        const qtg_event_t *ev = &tr->events[i];
        if (ev->event_class == QTG_CLASS_PR_TH &&
            ev->event_id == QTG_PR_TH_CREATE_P_NAME &&
            ev->word_count >= 2U) {
            qtg_proc_info_t *p = qtg_get_proc(rep, ev->words[1]);
            if (p && ev->word_count > 2U) {
                qtg_extract_ascii_from_words_endian(&ev->words[2], ev->word_count - 2U,
                                                    file_le, p->name, sizeof(p->name));
            }
        }
    }

    for (size_t i = 0; i < tr->count; i++) {
        const qtg_event_t *ev = &tr->events[i];
        uint32_t cpu = ev->cpu & 63U;
        uint64_t ts  = ev->timestamp_ns;
        uint64_t ev_idx = (uint64_t)i; /* monotonic event index for freshness comparisons */

        if (ev->event_class == QTG_CLASS_PR_TH) {
            if (ev->event_id == QTG_PR_TH_CREATE_P_NAME && ev->word_count >= 2U) {
                uint32_t pid = ev->words[1];
                qtg_proc_info_t *p = qtg_get_proc(rep, pid);
                if (p && ev->word_count > 2U) {
                    qtg_extract_ascii_from_words_endian(&ev->words[2], ev->word_count - 2U,
                                                        file_le, p->name, sizeof(p->name));
                }
            } else if (ev->event_id == QTG_PR_TH_NAME_T && ev->word_count >= 2U) {
                qtg_thread_stats_t *t = qtg_get_thread(rep, ev->words[0], ev->words[1]);
                if (t && ev->word_count > 2U) {
                    qtg_extract_ascii_from_words_endian(&ev->words[2], ev->word_count - 2U,
                                                        file_le, t->name, sizeof(t->name));
                    if (strncmp(t->name, "idle", 4) == 0) {
                        t->is_idle = true;
                        t->base_priority = 0U;
                        t->effective_priority = 0U;
                        t->prio_known = true;
                    }
                }
            } else if (ev->event_id == QTG_PR_TH_CREATE_T && ev->word_count >= 2U) {
                /* THCREATE is an eligible non-service base-priority seed: a freshly created thread
                 * cannot be serving yet, so an explicit initial priority word proves base_priority
                 * (including a legitimate base 63, unlike ambiguous retained THRECEIVE samples). */
                qtg_thread_stats_t *t = qtg_get_thread(rep, ev->words[0], ev->words[1]);
                if (t) {
                    t->current_state = QTG_PR_TH_CREATE_T;
                    if (ev->word_count >= 3U && ev->words[2] != 0U) {
                        uint32_t ev_prio = ev->words[2];
                        t->observed_kernel_prio = ev_prio;
                        t->observed_prio_ts = ts;
                        t->prio_obs_seq = ev_idx;
                        t->has_observed_kernel_prio = true;
                        if (!t->has_thrunning_prio || ev_prio != t->last_thrunning_prio) {
                            t->has_thrunning_prio = false;
                            t->observed_prio_is_thrunning = false;
                        }
                        qtg_maybe_seed_base_prio(t,
                                                 qtg_thread_is_serving_or_pending(rep, pending_smsg,
                                                                                  t->pid, t->tid),
                                                 ev_prio, false);
                        t->effective_priority = ev_prio;
                    }
                }
            } else if (ev->event_id == QTG_PR_TH_DESTROY_T && ev->word_count >= 2U) {
                /* Thread teardown: close any active preemption slice and clear wait edges */
                qtg_thread_stats_t *t = qtg_get_thread(rep, ev->words[0], ev->words[1]);
                if (t) {
                    qtg_clear_client_edges(rep, t->pid, t->tid, ts, false);
                    qtg_clear_server_edges(rep, t->pid, t->tid);
                    qtg_close_inv_slices_for_server(rep, t->pid, t->tid, ts);
                }
            } else if (ev->event_id == QTG_TH_READY && ev->word_count >= 2U) {
                qtg_thread_stats_t *t = qtg_get_thread(rep, ev->words[0], ev->words[1]);
                if (t) {
                    /* Unblocked client (timeout/signal/reply) entering READY is no longer blocked in IPC */
                    if (t->in_send_or_reply) {
                        t->in_send_or_reply = false;
                        t->waiting_on_pid = 0U;
                        t->waiting_on_tid = 0U;
                        qtg_clear_client_edges(rep, t->pid, t->tid, ts, false);
                    }
                    if (ev->word_count >= 3U) {
                        uint32_t ev_prio = ev->words[2];
                        t->observed_kernel_prio = ev_prio;
                        t->observed_prio_ts = ts;
                        t->prio_obs_seq = ev_idx;
                        t->has_observed_kernel_prio = true;
                        if (!t->has_thrunning_prio || ev_prio != t->last_thrunning_prio) {
                            t->has_thrunning_prio = false;
                            t->observed_prio_is_thrunning = false;
                        }
                        if (ev_prio == 0U) {
                            t->is_idle = true;
                            t->base_priority = 0U;
                            t->effective_priority = 0U;
                            t->prio_known = true;
                        } else {
                            qtg_maybe_seed_base_prio(t, qtg_thread_is_serving_or_pending(rep, pending_smsg, t->pid, t->tid), ev_prio, false);
                            t->effective_priority = ev_prio;
                        }
                    }
                    if (t->in_running && ts > t->running_enter_ns) {
                        uint64_t dur = ts - t->running_enter_ns;
                        t->total_running_ns += dur;
                        qtg_record_slice(rep, &slice_stride, t->last_cpu, t->pid, t->tid, QTG_TH_RUNNING,
                                         t->effective_priority, t->running_enter_ns, ts);
                        t->in_running = false;
                        if (running_pid[t->last_cpu & 63U] == t->pid && running_tid[t->last_cpu & 63U] == t->tid) {
                            running_pid[t->last_cpu & 63U] = 0U;
                            running_tid[t->last_cpu & 63U] = 0U;
                        }
                    }
                    t->current_state = QTG_TH_READY;
                    t->ready_enter_ns = ts;
                    t->in_ready = true;
                    t->last_cpu = cpu;
                }
            } else if (ev->event_id == QTG_TH_RUNNING && ev->word_count >= 2U) {
                uint32_t pid = ev->words[0];
                uint32_t tid = ev->words[1];
                qtg_thread_stats_t *t = qtg_get_thread(rep, pid, tid);

                /* If this thread migrated CPUs without an intermediate state event, close old CPU slice */
                if (t && t->in_running && t->last_cpu != cpu) {
                    if (ts > t->running_enter_ns) {
                        t->total_running_ns += (ts - t->running_enter_ns);
                        qtg_record_slice(rep, &slice_stride, t->last_cpu, t->pid, t->tid, QTG_TH_RUNNING,
                                         t->effective_priority, t->running_enter_ns, ts);
                    }
                    if (running_pid[t->last_cpu & 63U] == pid && running_tid[t->last_cpu & 63U] == tid) {
                        running_pid[t->last_cpu & 63U] = 0U;
                        running_tid[t->last_cpu & 63U] = 0U;
                    }
                    t->in_running = false;
                }

                /* Close previous running slice on this CPU if different thread */
                if (running_pid[cpu] != 0U &&
                    (running_pid[cpu] != pid || running_tid[cpu] != tid)) {
                    qtg_thread_stats_t *prev = qtg_get_thread(rep, running_pid[cpu], running_tid[cpu]);
                    if (prev && prev->in_running && ts > prev->running_enter_ns) {
                        prev->total_running_ns += (ts - prev->running_enter_ns);
                        qtg_record_slice(rep, &slice_stride, cpu, prev->pid, prev->tid, QTG_TH_RUNNING,
                                         prev->effective_priority, prev->running_enter_ns, ts);
                        prev->in_running = false;
                    }
                }
                /* Close any active preemption slice on this CPU (accumulate across multi-preemption
                 * AID-cap windows); request-keyed so cross-CPU migration and overlapping waits work */
                qtg_close_inv_slices_for_cpu(rep, cpu, ts);

                if (t) {
                    /* A running thread cannot still be blocked in synchronous MsgSend/REPLY */
                    if (t->in_send_or_reply) {
                        t->in_send_or_reply = false;
                        t->waiting_on_pid = 0U;
                        t->waiting_on_tid = 0U;
                        qtg_clear_client_edges(rep, pid, tid, ts, false);
                    }
                    if (ev->word_count >= 3U) {
                        uint32_t ev_prio = ev->words[2];
                        t->observed_kernel_prio = ev_prio;
                        t->observed_prio_ts = ts;
                        t->prio_obs_seq = ev_idx;
                        t->has_observed_kernel_prio = true;
                        t->observed_prio_is_thrunning = true;
                        t->last_thrunning_prio = ev_prio;
                        t->last_thrunning_ts = ts;
                        t->last_thrunning_seq = ev_idx;
                        t->has_thrunning_prio = true;
                        if (ev_prio == 0U) {
                            t->is_idle = true;
                            t->base_priority = 0U;
                            t->effective_priority = 0U;
                            t->prio_known = true;
                        } else {
                            qtg_maybe_seed_base_prio(t, qtg_thread_is_serving_or_pending(rep, pending_smsg, t->pid, t->tid), ev_prio, false);
                            t->effective_priority = ev_prio;
                        }
                    }
                    if (!t->is_idle && t->in_ready && ts >= t->ready_enter_ns) {
                        uint64_t lat = ts - t->ready_enter_ns;
                        t->dispatch_count++;
                        t->sum_dispatch_ns += lat;
                        if (lat > t->max_dispatch_ns) t->max_dispatch_ns = lat;
                        if (qtg_proc_matches_focus(rep, pid, pol.focus_proc)) {
                            qtg_u64_vec_push(&dispatch_samples, lat, &rep->alloc_failures);
                        }
                        t->in_ready = false;
                    }
                    t->current_state = QTG_TH_RUNNING;
                    t->running_enter_ns = ts;
                    t->in_running = true;
                    t->last_cpu = cpu;
                    running_pid[cpu] = pid;
                    running_tid[cpu] = tid;

                    /* Server resumed THRUNNING on ANY CPU (cross-CPU migration): close its active
                     * preemption slice once, accumulating cleanly */
                    qtg_close_inv_slices_for_server(rep, pid, tid, ts);

                    /* Check pure kernel-observed AID ceiling cap if this running thread is serving a >63 client */
                    qtg_check_observed_aid_cap(rep, t, pol.focus_proc);

                    /* SMP-AWARE PRIORITY INVERSION CHECK (pure observed kernel priority words):
                     * Require same CPU as the preempted READY server (or single-CPU trace)
                     * so independent work on another SMP core never triggers a false positive. */
                    uint32_t t_prio = t->has_observed_kernel_prio
                        ? t->observed_kernel_prio
                        : (t->has_comm_prio ? t->last_comm_prio : t->effective_priority);
                    if (!t->is_idle && t_prio > 0U) {
                        for (size_t e = 0; e < rep->edge_count; e++) {
                            const qtg_wait_edge_t *we = &rep->edges[e];
                            if (!we->active) continue;
                            qtg_thread_stats_t *cli = qtg_get_thread(rep, we->from_pid, we->from_tid);
                            qtg_thread_stats_t *srv = qtg_get_thread(rep, we->to_pid, we->to_tid);
                            if (!cli || !srv || cli->is_idle || srv->is_idle) continue;
                            if (srv->pid == t->pid && srv->tid == t->tid) continue;
                            if (cli->pid == t->pid && cli->tid == t->tid) continue;
                            if (rep->header.cpu_num > 1U && srv->last_cpu != cpu) continue;
                            if (!qtg_proc_matches_focus(rep, cli->pid, pol.focus_proc) &&
                                !qtg_proc_matches_focus(rep, srv->pid, pol.focus_proc)) {
                                continue;
                            }

                            uint32_t cli_prio = 0U;
                            uint8_t  cli_src = QTG_CLI_PRIO_MODELED;
                            qtg_resolve_edge_client_prio(we, cli, &cli_prio, &cli_src);
                            uint32_t srv_prio = srv->has_observed_kernel_prio ? srv->observed_kernel_prio : srv->effective_priority;

                            if (srv->current_state == QTG_TH_READY &&
                                cli_prio > t_prio &&
                                t_prio > srv_prio) {
                                bool fresh_kernel_srv = (srv->has_observed_kernel_prio && srv->prio_obs_seq >= we->since_seq);
                                bool fresh_thrunning_srv = (srv->has_thrunning_prio && srv->last_thrunning_seq >= we->since_seq &&
                                                            srv->last_thrunning_prio == srv_prio);
                                bool cli_kernel = (cli_src == QTG_CLI_PRIO_KERNEL_THRUNNING || cli_src == QTG_CLI_PRIO_KERNEL_STATE);
                                bool thrunning_cli = (cli_src == QTG_CLI_PRIO_KERNEL_THRUNNING);
                                bool thrunning_pre = (t->has_thrunning_prio && t->observed_prio_is_thrunning &&
                                                      t->last_thrunning_prio == t_prio && t->last_thrunning_ts == ts);
                                bool kernel_all3 = (fresh_kernel_srv && cli_kernel && t->has_observed_kernel_prio);
                                bool thrunning_all3 = (fresh_thrunning_srv && thrunning_cli && thrunning_pre);
                                qtg_inversion_kind_t kind = QTG_INV_CLASSIC_PREEMPT;
                                const char *ev_src = thrunning_all3
                                    ? "OBSERVED_KERNEL_THRUNNING"
                                    : (kernel_all3
                                        ? "OBSERVED_KERNEL_STATE"
                                        : (fresh_kernel_srv
                                            ? (!t->has_observed_kernel_prio
                                                ? (fresh_thrunning_srv ? "OBSERVED_KERNEL_THRUNNING+MODELED_PREEMPTOR" : "OBSERVED_KERNEL_STATE+MODELED_PREEMPTOR")
                                                : ((cli_src == QTG_CLI_PRIO_COMM)
                                                    ? (fresh_thrunning_srv ? "OBSERVED_KERNEL_THRUNNING+COMM_WORD" : "OBSERVED_KERNEL_STATE+COMM_WORD")
                                                    : (fresh_thrunning_srv ? "OBSERVED_KERNEL_THRUNNING+MODELED_CLIENT" : "OBSERVED_KERNEL_STATE+MODELED_CLIENT")))
                                            : "MODELED_PRIO"));

                                if (qtg_proc_has_fixed_prio_channel(rep, srv->pid, we->chid, we->id_kind)) {
                                    kind = QTG_INV_FIXED_PRIO_CHANNEL;
                                    ev_src = thrunning_all3
                                        ? "OBSERVED_KERNEL_THRUNNING+CH_FLAG"
                                        : (kernel_all3
                                            ? "OBSERVED_KERNEL_STATE+CH_FLAG"
                                            : (fresh_kernel_srv ? "OBSERVED_KERNEL_STATE+CH_FLAG+MODELED" : "MARKER_ASSISTED"));
                                } else if (fresh_kernel_srv &&
                                           srv->pid > 1U &&
                                           cli_prio > QTG_QNX8_UNPRIV_PRIO_CEILING &&
                                           srv_prio == QTG_QNX8_UNPRIV_PRIO_CEILING &&
                                           (!srv->prio_known || srv->base_priority < QTG_QNX8_UNPRIV_PRIO_CEILING)) {
                                    kind = QTG_INV_AID_PRIORITY_CAP;
                                } else if (kernel_all3 &&
                                           srv->prio_known &&
                                           srv_prio == srv->base_priority &&
                                           cli_prio > srv->base_priority) {
                                    /* Honest zero-marker classification: observed no inheritance without claiming channel flags */
                                    kind = QTG_INV_NO_INHERITANCE;
                                }

                                /* Upgrade or accumulate into existing AID-cap record by unique request_id
                                 * (so refined chid never duplicates and equal-timestamp requests never merge!). */
                                size_t target_idx = rep->inversion_count;
                                bool accumulate_existing = false;
                                if (kind == QTG_INV_AID_PRIORITY_CAP && rep->inversion_count > 0U && we->request_id != 0ULL) {
                                    for (size_t k = rep->inversion_count; k > 0U; k--) {
                                        qtg_prio_inversion_t *cand = &rep->inversions[k - 1U];
                                        if (cand->kind == QTG_INV_AID_PRIORITY_CAP &&
                                            cand->request_id == we->request_id) {
                                            target_idx = k - 1U;
                                            accumulate_existing = (cand->preemptor_pid != 0U);
                                            break;
                                        }
                                    }
                                }
                                if (target_idx >= QTG_MAX_INVERSIONS) {
                                    rep->overflow_inversions++;
                                } else {
                                    if (target_idx == rep->inversion_count) rep->inversion_count++;
                                    qtg_prio_inversion_t *inv = &rep->inversions[target_idx];
                                    if (accumulate_existing) {
                                        if (inv->preemptor_pid != t->pid || inv->preemptor_tid != t->tid) {
                                            inv->multi_preemptor = true;
                                        }
                                        inv->preemptor_pid = t->pid;
                                        inv->preemptor_tid = t->tid;
                                        inv->preemptor_prio = t_prio;
                                        inv->preempt_count++;
                                        inv->active_slice_start_ns = ts;
                                    } else {
                                        memset(inv, 0, sizeof(*inv));
                                        inv->kind = kind;
                                        inv->high_pid = cli->pid;
                                        inv->high_tid = cli->tid;
                                        inv->high_prio = cli_prio;
                                        inv->server_pid = srv->pid;
                                        inv->server_tid = srv->tid;
                                        inv->server_prio = srv_prio;
                                        inv->observed_kernel_prio = srv->observed_kernel_prio;
                                        inv->server_prio_observed = srv->has_observed_kernel_prio;
                                        inv->provisional = we->provisional;
                                        inv->preemptor_pid = t->pid;
                                        inv->preemptor_tid = t->tid;
                                        inv->preemptor_prio = t_prio;
                                        inv->chid = we->chid;
                                        inv->id_kind = we->id_kind;
                                        snprintf(inv->evidence_source, sizeof(inv->evidence_source), "%s%s",
                                                 ev_src,
                                                 (kind == QTG_INV_AID_PRIORITY_CAP && !srv->prio_known) ? "+BASE_UNOBSERVED" : "");
                                        inv->request_id = we->request_id;
                                        inv->request_since_ns = we->since_ns;
                                        inv->preempt_count = 1U;
                                        inv->start_ns = ts;
                                        inv->active_slice_start_ns = ts;
                                        inv->duration_ns = 0ULL;
                                    }
                                    /* Open/continue the request-keyed active preemption slice */
                                    inv->active_preempt = true;
                                    inv->active_preempt_cpu = cpu;
                                }
                                break;
                            }
                        }
                    }
                }
            } else if ((ev->event_id == QTG_TH_SEND || ev->event_id == QTG_TH_RECEIVE ||
                        ev->event_id == QTG_TH_REPLY || ev->event_id == QTG_TH_MUTEX ||
                        ev->event_id == QTG_TH_DEAD) && ev->word_count >= 2U) {
                qtg_thread_stats_t *t = qtg_get_thread(rep, ev->words[0], ev->words[1]);
                if (t) {
                    if (t->in_running && ts > t->running_enter_ns) {
                        t->total_running_ns += (ts - t->running_enter_ns);
                        qtg_record_slice(rep, &slice_stride, t->last_cpu, t->pid, t->tid, QTG_TH_RUNNING,
                                         t->effective_priority, t->running_enter_ns, ts);
                        t->in_running = false;
                        if (running_pid[t->last_cpu & 63U] == t->pid && running_tid[t->last_cpu & 63U] == t->tid) {
                            running_pid[t->last_cpu & 63U] = 0U;
                            running_tid[t->last_cpu & 63U] = 0U;
                        }
                    }
                    t->current_state = ev->event_id;
                    t->in_ready = false;
                    if (ev->event_id == QTG_TH_DEAD) {
                        t->in_send_or_reply = false;
                        t->waiting_on_pid = 0U;
                        t->waiting_on_tid = 0U;
                        qtg_clear_client_edges(rep, t->pid, t->tid, ts, false);
                        qtg_clear_server_edges(rep, t->pid, t->tid);
                        qtg_close_inv_slices_for_server(rep, t->pid, t->tid, ts);
                    }
                    if (ev->word_count >= 3U) {
                        uint32_t ev_prio = ev->words[2];
                        t->observed_kernel_prio = ev_prio;
                        t->observed_prio_ts = ts;
                        t->prio_obs_seq = ev_idx;
                        t->has_observed_kernel_prio = true;
                        if (!t->has_thrunning_prio || ev_prio != t->last_thrunning_prio) {
                            t->has_thrunning_prio = false;
                            t->observed_prio_is_thrunning = false;
                        }
                        if (ev_prio == 0U) {
                            t->is_idle = true;
                            t->effective_priority = 0U;
                        } else {
                            /* In QNX OS 8.0, a server retains its last inherited priority across MsgReply
                             * into THRECEIVE until the next MsgReceive() changes it; a retained THRECEIVE
                             * sample at >= 63 is ambiguous and must never seed base_priority/prio_known! */
                            qtg_maybe_seed_base_prio(t, qtg_thread_is_serving_or_pending(rep, pending_smsg, t->pid, t->tid),
                                                     ev_prio, (ev->event_id == QTG_TH_RECEIVE));
                            t->effective_priority = ev_prio;
                        }
                    }
                    /* Native QNX 8.0 blocked-SMSG deadlock closing-edge check:
                     * Only infer a blocked closing edge when the caller actually entered THSEND
                     * AND the target server process has no live runnable/receiving worker thread
                     * AND a blocked thread in srv_pid already transitively waits on this caller! */
                    if (ev->event_id == QTG_TH_SEND && t->in_send_or_reply && t->waiting_on_pid != 0U) {
                        uint32_t spid = t->waiting_on_pid;
                        bool srv_has_free_worker = false;
                        for (size_t k = 0; k < rep->thread_count; k++) {
                            const qtg_thread_stats_t *w = &rep->threads[k];
                            if (w->pid != spid) continue;
                            if (w->pid == t->pid && w->tid == t->tid) continue;
                            if (w->current_state == QTG_TH_RECEIVE ||
                                w->current_state == QTG_TH_RUNNING ||
                                w->current_state == QTG_TH_READY) {
                                srv_has_free_worker = true;
                                break;
                            }
                        }
                        if (!srv_has_free_worker) {
                            for (size_t k = 0; k < rep->thread_count; k++) {
                                const qtg_thread_stats_t *cand = &rep->threads[k];
                                if (cand->pid != spid) continue;
                                if (cand->pid == t->pid && cand->tid == t->tid) continue;
                                if (cand->current_state != QTG_TH_SEND &&
                                    cand->current_state != QTG_TH_REPLY) {
                                    continue;
                                }
                                if (qtg_can_reach_active(rep, cand->pid, cand->tid, t->pid, t->tid)) {
                                    qtg_wait_edge_t *we = qtg_get_edge(rep, t->pid, t->tid,
                                                                       cand->pid, cand->tid,
                                                                       t->waiting_on_chid,
                                                                       t->waiting_on_id_kind, false);
                                    if (we) {
                                        we->active = true;
                                        we->observed_ever = true;
                                        we->provisional = false;
                                        we->since_ns = t->send_enter_ns ? t->send_enter_ns : ts;
                                        we->since_seq = ev_idx;
                                        we->request_id = t->pending_request_id ? t->pending_request_id : ++next_request_id;
                                        qtg_snapshot_client_prio(t, false, 0U, &we->client_prio, &we->client_prio_src);
                                        we->msg_count++;
                                        t->waiting_on_tid = cand->tid;
                                        qtg_detect_active_cycles(rep, ts, pol.focus_proc, &cycle_search_exhausted);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        } else if (ev->event_class == QTG_CLASS_COMM) {
            bool native_qnx_comm = (!ev->is_combine && ev->word_count == 2U);

            if (ev->event_id == QTG_COMM_SMSG && ev->word_count >= 2U) {
                if (native_qnx_comm) {
                    /* Native QNX OS 8.0 2-word SEND_MESSAGE: w0=rcvid, w1=server_pid;
                     * sender is the currently RUNNING thread on ev->cpu. */
                    uint32_t rcvid   = ev->words[0];
                    uint32_t srv_pid = ev->words[1];
                    uint32_t cli_pid = running_pid[cpu];
                    uint32_t cli_tid = running_tid[cpu];
                    if (cli_pid != 0U && srv_pid != 0U) {
                        uint64_t req_id = ++next_request_id;
                        qtg_thread_stats_t *cli = qtg_get_thread(rep, cli_pid, cli_tid);
                        uint32_t snap_prio = 0U;
                        uint8_t  snap_src = QTG_CLI_PRIO_MODELED;
                        if (cli) {
                            /* Wordless native 2-word SMSG: reset per-request COMM fields cleanly so a
                             * previous request's COMM priority never carries over! */
                            cli->has_comm_prio = false;
                            cli->last_comm_prio = 0U;
                            cli->req_comm_seq = ev_idx;
                        }
                        qtg_snapshot_client_prio(cli, false, 0U, &snap_prio, &snap_src);
                        if (cli) {
                            cli->send_enter_ns = ts;
                            cli->in_send_or_reply = true;
                            cli->waiting_on_pid = srv_pid;
                            cli->waiting_on_tid = 0U;
                            cli->waiting_on_chid = rcvid;
                            cli->waiting_on_id_kind = (rcvid != 0U) ? QTG_ID_KIND_RCVID : QTG_ID_KIND_NONE;
                            cli->pending_request_id = req_id;
                            cli->current_state = QTG_TH_SEND;
                        }
                        /* Record pending SMSG for exact RMSG correlation (flag overflow if table full!) */
                        size_t slot = 0U;
                        bool placed = false;
                        for (size_t k = 0; k < QTG_MAX_PENDING_SMSG; k++) {
                            if (!pending_smsg[k].active ||
                                (pending_smsg[k].srv_pid == srv_pid && pending_smsg[k].rcvid == rcvid)) {
                                slot = k;
                                placed = true;
                                break;
                            }
                        }
                        if (!placed) {
                            rep->overflow_pending_smsg++;
                            slot = rcvid % QTG_MAX_PENDING_SMSG;
                        }
                        pending_smsg[slot].active  = true;
                        pending_smsg[slot].srv_pid = srv_pid;
                        pending_smsg[slot].rcvid   = rcvid;
                        pending_smsg[slot].cli_pid = cli_pid;
                        pending_smsg[slot].cli_tid = cli_tid;
                        pending_smsg[slot].send_ns = ts;
                        pending_smsg[slot].send_seq = ev_idx;
                        pending_smsg[slot].request_id = req_id;
                        pending_smsg[slot].client_prio = snap_prio;
                        pending_smsg[slot].client_prio_src = snap_src;
                    }
                } else {
                    /* Extended combine SMSG (POSIX simulation / enriched trace) */
                    uint32_t chid    = ev->words[0];
                    uint32_t srv_pid = ev->words[1];
                    uint32_t cli_pid = (ev->word_count >= 3U && ev->words[2] != 0U) ? ev->words[2] : running_pid[cpu];
                    uint32_t cli_tid = (ev->word_count >= 4U && ev->words[3] != 0U) ? ev->words[3] : running_tid[cpu];
                    uint32_t explicit_srv_tid = (ev->word_count >= 5U) ? ev->words[4] : 0U;
                    uint32_t srv_tid = explicit_srv_tid;
                    uint32_t c_prio  = (ev->word_count >= 6U) ? ev->words[5] : 0U;

                    if (cli_pid != 0U && srv_pid != 0U) {
                        uint64_t req_id = ++next_request_id;
                        bool is_provisional = (explicit_srv_tid == 0U && srv_pid != cli_pid);
                        if (is_provisional) srv_tid = 1U;
                        qtg_thread_stats_t *cli = qtg_get_thread(rep, cli_pid, cli_tid);
                        if (cli) {
                            /* Reset per-request priority fields on EVERY new request (SMSG): a wordless
                             * request (c_prio == 0) never carries over the previous request's COMM word
                             * into thread base_priority or effective_priority! */
                            cli->has_comm_prio = (c_prio > 0U);
                            cli->last_comm_prio = c_prio;
                            cli->req_comm_seq = ev_idx;
                        }
                        if (cli) {
                            cli->send_enter_ns = ts;
                            cli->in_send_or_reply = true;
                            cli->waiting_on_pid = srv_pid;
                            cli->waiting_on_tid = srv_tid;
                            cli->waiting_on_chid = chid;
                            cli->waiting_on_id_kind = (chid != 0U) ? QTG_ID_KIND_CHID : QTG_ID_KIND_NONE;
                            cli->pending_request_id = req_id;
                            cli->current_state = QTG_TH_SEND;
                        }
                        bool allow_self = (explicit_srv_tid != 0U);
                        if (srv_tid != 0U) {
                            qtg_thread_stats_t *srv = qtg_get_thread(rep, srv_pid, srv_tid);
                            qtg_wait_edge_t *we = qtg_get_edge(rep, cli_pid, cli_tid, srv_pid, srv_tid,
                                                               chid, QTG_ID_KIND_CHID, allow_self);
                            if (we) {
                                we->active = true;
                                we->observed_ever = true;
                                we->provisional = is_provisional;
                                we->since_ns = ts;
                                we->since_seq = ev_idx;
                                we->request_id = req_id;
                                qtg_snapshot_client_prio(cli, c_prio > 0U, c_prio, &we->client_prio, &we->client_prio_src);
                                we->msg_count++;
                            }
                            if (srv) {
                                srv->has_served_ipc = true;
                                qtg_recompute_server_priority(rep, srv_pid, srv_tid, chid, QTG_ID_KIND_CHID);
                                qtg_check_observed_aid_cap(rep, srv, pol.focus_proc);
                            }
                            qtg_detect_active_cycles(rep, ts, pol.focus_proc, &cycle_search_exhausted);
                        }
                    }
                }
            } else if (ev->event_id == QTG_COMM_RMSG && ev->word_count >= 2U) {
                if (native_qnx_comm) {
                    /* Native QNX OS 8.0 2-word REC_MESSAGE: w0=rcvid, w1=server_pid;
                     * server thread is currently running on ev->cpu. Correlate with pending SMSG. */
                    uint32_t rcvid   = ev->words[0];
                    uint32_t srv_pid = ev->words[1];
                    uint32_t srv_tid = (running_pid[cpu] == srv_pid && running_tid[cpu] != 0U)
                                       ? running_tid[cpu] : 0U;
                    uint32_t cli_pid = 0U, cli_tid = 0U;
                    uint64_t send_ts = ts;
                    uint64_t send_seq = ev_idx;
                    uint64_t req_id = 0ULL;
                    uint32_t snap_prio = 0U;
                    uint8_t  snap_src = QTG_CLI_PRIO_MODELED;
                    for (size_t k = 0; k < QTG_MAX_PENDING_SMSG; k++) {
                        if (pending_smsg[k].active &&
                            pending_smsg[k].srv_pid == srv_pid &&
                            pending_smsg[k].rcvid == rcvid) {
                            cli_pid = pending_smsg[k].cli_pid;
                            cli_tid = pending_smsg[k].cli_tid;
                            send_ts = pending_smsg[k].send_ns;
                            send_seq = pending_smsg[k].send_seq;
                            req_id  = pending_smsg[k].request_id;
                            snap_prio = pending_smsg[k].client_prio;
                            snap_src  = pending_smsg[k].client_prio_src;
                            pending_smsg[k].active = false;
                            break;
                        }
                    }
                    if (srv_tid == 0U && cli_pid != 0U && srv_pid != cli_pid) {
                        srv_tid = 1U;
                    }
                    if (cli_pid != 0U && srv_pid != 0U && srv_tid != 0U &&
                        !(cli_pid == srv_pid && cli_tid == srv_tid)) {
                        if (req_id == 0ULL) req_id = ++next_request_id;
                        qtg_thread_stats_t *cli = qtg_get_thread(rep, cli_pid, cli_tid);
                        if (cli) {
                            cli->current_state = QTG_TH_REPLY;
                            cli->waiting_on_pid = srv_pid;
                            cli->waiting_on_tid = srv_tid;
                            cli->waiting_on_chid = rcvid;
                            cli->pending_request_id = req_id;
                            cli->in_send_or_reply = true;
                        }
                        qtg_wait_edge_t *we = qtg_get_edge(rep, cli_pid, cli_tid, srv_pid, srv_tid,
                                                           rcvid, QTG_ID_KIND_RCVID, false);
                        if (we) {
                            we->rcvid = rcvid;
                            we->active = true;
                            we->observed_ever = true;
                            we->provisional = false;
                            we->since_ns = send_ts;
                            we->since_seq = send_seq;
                            we->request_id = req_id;
                            we->client_prio = snap_prio;
                            we->client_prio_src = snap_src;
                            we->msg_count++;
                        }
                        qtg_thread_stats_t *srv = qtg_get_thread(rep, srv_pid, srv_tid);
                        if (srv) srv->has_served_ipc = true;
                        qtg_recompute_server_priority(rep, srv_pid, srv_tid, rcvid, QTG_ID_KIND_RCVID);
                        /* QNX 8.0 emits THRUNNING (with actual kernel inherited priority) right before REC_MESSAGE! */
                        qtg_check_observed_aid_cap(rep, srv, pol.focus_proc);
                        qtg_detect_active_cycles(rep, ts, pol.focus_proc, &cycle_search_exhausted);
                    }
                } else {
                    uint32_t rcvid   = ev->words[0];
                    uint32_t cli_pid = ev->words[1];
                    uint32_t srv_pid = (ev->word_count >= 3U && ev->words[2] != 0U) ? ev->words[2] : running_pid[cpu];
                    uint32_t srv_tid = (ev->word_count >= 4U && ev->words[3] != 0U) ? ev->words[3] : running_tid[cpu];
                    uint32_t cli_tid = (ev->word_count >= 5U && ev->words[4] != 0U) ? ev->words[4] : 0U;
                    uint32_t chid    = (ev->word_count >= 6U) ? ev->words[5] : 0U;

                    if (cli_tid == 0U && cli_pid != srv_pid) cli_tid = 1U;
                    if (srv_tid == 0U && cli_pid != srv_pid) srv_tid = 1U;
                    if (cli_pid != 0U && srv_pid != 0U && cli_tid != 0U && srv_tid != 0U &&
                        !(cli_pid == srv_pid && cli_tid == srv_tid)) {
                        /* Retire any provisional edge from (cli_pid, cli_tid) -> (srv_pid, *) and carry
                         * its request_id / since_ns / client_prio into the confirmed (srv_pid, srv_tid) edge! */
                        uint64_t carry_req_id = 0ULL;
                        uint64_t carry_since = ts;
                        uint64_t carry_seq = ev_idx;
                        uint32_t carry_cprio = 0U;
                        uint32_t carry_old_tid = 0U;
                        uint8_t  carry_csrc = QTG_CLI_PRIO_MODELED;
                        bool     carried = false;
                        bool     carry_tid_changed = false;
                        for (size_t k = 0; k < rep->edge_count; k++) {
                            qtg_wait_edge_t *pe = &rep->edges[k];
                            if (pe->active && pe->provisional &&
                                pe->from_pid == cli_pid && pe->from_tid == cli_tid &&
                                pe->to_pid == srv_pid) {
                                carry_req_id = pe->request_id;
                                carry_since  = pe->since_ns;
                                carry_seq    = pe->since_seq;
                                carry_cprio  = pe->client_prio;
                                carry_csrc   = pe->client_prio_src;
                                carried = true;
                                if (pe->to_tid != srv_tid) {
                                    uint32_t old_st = pe->to_tid;
                                    uint32_t old_ch = pe->chid;
                                    uint8_t  old_ik = pe->id_kind;
                                    carry_old_tid = old_st;
                                    carry_tid_changed = true;
                                    /* SMSG charged this request to the guessed thread. Move
                                     * just that charge, preserving earlier real T1 traffic. */
                                    if (pe->msg_count) pe->msg_count--;
                                    pe->active = false;
                                    pe->provisional = false;
                                    qtg_recompute_server_priority(rep, srv_pid, old_st, old_ch, old_ik);
                                }
                                break;
                            }
                        }
                        qtg_thread_stats_t *cli = qtg_get_thread(rep, cli_pid, cli_tid);
                        if (cli) {
                            cli->current_state = QTG_TH_REPLY;
                            cli->waiting_on_pid = srv_pid;
                            cli->waiting_on_tid = srv_tid;
                        }
                        qtg_wait_edge_t *we = qtg_get_edge(rep, cli_pid, cli_tid, srv_pid, srv_tid,
                                                           chid, QTG_ID_KIND_CHID, false);
                        if (we) {
                            we->rcvid = rcvid;
                            we->provisional = false;
                            if (carried) {
                                /* Single transfer: the one request_id moves to the confirmed T2 edge;
                                 * no parallel T1+T2 edges and no double counting! */
                                we->active = true;
                                we->observed_ever = true;
                                we->since_ns = carry_since;
                                we->since_seq = carry_seq;
                                we->request_id = carry_req_id ? carry_req_id : ++next_request_id;
                                we->client_prio = carry_cprio;
                                we->client_prio_src = carry_csrc;
                                if (carry_tid_changed) we->msg_count++;
                            } else if (!we->active) {
                                we->active = true;
                                we->observed_ever = true;
                                we->since_ns = ts;
                                we->since_seq = ev_idx;
                                /* Replies / duplicate observations contribute 0 NEW requests: reuse the
                                 * client's outstanding request id when it still targets this server;
                                 * only a fully unobserved orphan request (SMSG never seen) allocates. */
                                we->request_id = (cli && cli->in_send_or_reply &&
                                                  cli->waiting_on_pid == srv_pid &&
                                                  cli->pending_request_id != 0ULL)
                                                 ? cli->pending_request_id : ++next_request_id;
                                qtg_snapshot_client_prio(cli, false, 0U, &we->client_prio, &we->client_prio_src);
                                we->msg_count++;
                            }
                        }
                        /* Re-evaluate confirmed channel flags (including _NTO_CHF_FIXED_PRIORITY on the
                         * confirmed (srv_pid, chid)) BEFORE re-emitting AID-cap findings: retire every
                         * provisional T1 finding tagged with this request_id when the confirmed serving
                         * thread differs from the provisional T1 (mis-attributed to the wrong thread,
                         * and it would otherwise block the correct T2 re-emission via request-id dedupe)
                         * or when the confirmed channel is fixed-priority! */
                        bool confirmed_fixed_ch = qtg_proc_has_fixed_prio_channel(rep, srv_pid, chid,
                                                                                  QTG_ID_KIND_CHID);
                        if (carried && carry_req_id != 0ULL &&
                            (carry_tid_changed || confirmed_fixed_ch)) {
                            for (size_t k = rep->inversion_count; k > 0U; k--) {
                                qtg_prio_inversion_t *iv = &rep->inversions[k - 1U];
                                if (iv->provisional && iv->request_id == carry_req_id) {
                                    qtg_close_inv_slice(iv, ts);
                                    memmove(&rep->inversions[k - 1U], &rep->inversions[k],
                                            (rep->inversion_count - k) * sizeof(qtg_prio_inversion_t));
                                    rep->inversion_count--;
                                }
                            }
                        }
                        if (carry_tid_changed) {
                            /* RETIRE / REMOVE provisional T1 cycles recorded through the retired
                             * provisional edge (cli) -> (srv_pid, carry_old_tid) segment! */
                            qtg_retire_provisional_cycles(rep, cli_pid, cli_tid, srv_pid, carry_old_tid);
                        }
                        qtg_thread_stats_t *srv = qtg_get_thread(rep, srv_pid, srv_tid);
                        if (srv) srv->has_served_ipc = true;
                        qtg_recompute_server_priority(rep, srv_pid, srv_tid, chid, QTG_ID_KIND_CHID);
                        qtg_check_observed_aid_cap(rep, srv, pol.focus_proc);
                        qtg_detect_active_cycles(rep, ts, pol.focus_proc, &cycle_search_exhausted);
                    }
                }
            } else if ((ev->event_id == QTG_COMM_REPLY || ev->event_id == QTG_COMM_ERROR) &&
                       ev->word_count >= 2U) {
                uint32_t cli_tid = ev->words[0];
                uint32_t cli_pid = ev->words[1];
                uint32_t srv_pid = (ev->word_count >= 3U && ev->words[2] != 0U) ? ev->words[2] : 0U;
                uint32_t srv_tid = (ev->word_count >= 4U && ev->words[3] != 0U) ? ev->words[3] : 0U;
                uint32_t chid    = (ev->word_count >= 5U) ? ev->words[4] : 0U;

                qtg_thread_stats_t *cli = qtg_get_thread(rep, cli_pid, cli_tid);
                if (cli && cli->in_send_or_reply && ts >= cli->send_enter_ns) {
                    uint64_t rtt = ts - cli->send_enter_ns;
                    cli->ipc_rtt_count++;
                    cli->sum_ipc_rtt_ns += rtt;
                    if (rtt > cli->max_ipc_rtt_ns) cli->max_ipc_rtt_ns = rtt;
                    if (qtg_proc_matches_focus(rep, cli_pid, pol.focus_proc)) {
                        qtg_u64_vec_push(&ipc_rtt_samples, rtt, &rep->alloc_failures);
                    }
                    cli->in_send_or_reply = false;
                    cli->waiting_on_pid = 0U;
                    cli->waiting_on_tid = 0U;
                }
                /* Clear ALL active outgoing wait edges for this client */
                qtg_clear_client_edges(rep, cli_pid, cli_tid, ts, true);
                if (srv_pid != 0U) {
                    qtg_recompute_server_priority(rep, srv_pid, srv_tid ? srv_tid : 1U, chid,
                                                  (chid != 0U) ? QTG_ID_KIND_CHID : QTG_ID_KIND_RCVID);
                }
            } else if (ev->event_id == QTG_COMM_SPULSE || ev->event_id == QTG_COMM_SPULSE_UN ||
                       ev->event_id == QTG_COMM_SPULSE_EXE || ev->event_id == QTG_COMM_SPULSE_DIS ||
                       ev->event_id == QTG_COMM_SPULSE_DEA || ev->event_id == QTG_COMM_SPULSE_QUN) {
                if (ev->word_count >= 2U) {
                    qtg_pulse_channel_stat_t *ps = qtg_get_pulse_stat(rep, ev->words[1], ev->words[0]);
                    if (ps) {
                        ps->sent_count++;
                        ps->current_backlog++;
                        if (ev->event_id == QTG_COMM_SPULSE_UN) ps->unblock_pulses++;
                        if (ps->current_backlog > ps->max_backlog) {
                            ps->max_backlog = ps->current_backlog;
                        }
                    }
                }
            } else if (ev->event_id == QTG_COMM_RPULSE && ev->word_count >= 2U) {
                qtg_pulse_channel_stat_t *ps = qtg_get_pulse_stat(rep, ev->words[1], ev->words[0]);
                if (ps) {
                    ps->received_count++;
                    if (ps->current_backlog > 0ULL) ps->current_backlog--;
                }
            }
        } else if (ev->event_class == QTG_CLASS_SYSTEM) {
            if (ev->event_id == QTG_SYS_CH_FLAGS && ev->word_count >= 3U) {
                qtg_channel_info_t *ch = qtg_get_channel(rep, ev->words[0], ev->words[1]);
                if (ch) {
                    ch->flags = ev->words[2];
                    if (ev->word_count >= 4U && ev->words[3] != 0U) ch->owner_tid = ev->words[3];
                }
            } else if (ev->event_id == QTG_SYS_RESMGR_ATTACH && ev->word_count >= 2U) {
                qtg_channel_info_t *ch = qtg_get_channel(rep, ev->words[0], ev->words[1]);
                if (ch && ev->word_count > 2U) {
                    qtg_extract_ascii_from_words_endian(&ev->words[2], ev->word_count - 2U,
                                                        file_le, ch->resmgr_path, sizeof(ch->resmgr_path));
                }
            } else if (ev->event_id == QTG_SYS_ABILITY_CAP && ev->word_count >= 3U) {
                qtg_proc_info_t *p = qtg_get_proc(rep, ev->words[0]);
                if (p) {
                    p->has_aid_priority = (ev->words[1] != 0U);
                    p->prio_ceiling = (ev->words[2] > 0U) ? ev->words[2] : QTG_QNX8_UNPRIV_PRIO_CEILING;
                }
            } else if (ev->event_id == QTG_SYS_SPORADIC_REPL && ev->word_count >= 2U) {
                qtg_thread_stats_t *t = qtg_get_thread(rep, ev->words[0], ev->words[1]);
                if (t) t->sporadic_repl_count++;
            } else if (ev->event_id == QTG_SYS_APS_NAME && ev->word_count >= 2U) {
                qtg_aps_migration_t *a = qtg_get_aps(rep, ev->words[0]);
                if (a && ev->word_count > 2U) {
                    qtg_extract_ascii_from_words_endian(&ev->words[2], ev->word_count - 2U,
                                                        file_le, a->name, sizeof(a->name));
                }
            } else if (ev->event_id == QTG_SYS_APS_BUDGETS && ev->word_count >= 2U) {
                qtg_aps_migration_t *a = qtg_get_aps(rep, ev->words[0]);
                if (a) {
                    a->budget_percent = ev->words[1];
                    if (ev->word_count >= 3U) a->critical_budget_ms = ev->words[2];
                    if (ev->word_count >= 4U && ev->words[3] > 0U) a->window_ms = ev->words[3];
                }
            } else if (ev->event_id == QTG_SYS_APS_BNKR && ev->word_count >= 1U) {
                qtg_aps_migration_t *a = qtg_get_aps(rep, ev->words[0]);
                if (a) a->bankruptcy_events++;
            }
        } else if (ev->event_class == QTG_CLASS_USER && ev->word_count >= 2U && !pol.ignore_user_markers) {
            /* Namespaced QTraceGuard diagnostic markers (upper 24 bits == QTG_USER_MAGIC_TAG).
             * Strict legacy fallback ONLY for already-identified qtg_* demo processes so arbitrary
             * third-party TraceEvent user IDs 0x120/0x122 NEVER collide! */
            bool has_magic = ((ev->words[1] & QTG_USER_MAGIC_MASK) == QTG_USER_MAGIC_TAG);
            uint32_t payload = has_magic ? (ev->words[1] & 0xFFU) : ev->words[1];
            const char *pname = qtg_report_proc_name(rep, ev->words[0]);
            bool known_qtg = qtg_proc_is_authorized_legacy_marker(pname);

            if (ev->event_id == QTG_SYS_CH_FLAGS &&
                (has_magic || (known_qtg && payload <= 0x7U))) {
                uint32_t marker_chid = (ev->word_count >= 3U) ? ev->words[2] : 0U;
                qtg_channel_info_t *ch = qtg_get_channel(rep, ev->words[0], marker_chid);
                if (ch) {
                    ch->flags |= payload;
                    ch->is_user_marker = true;
                }
            } else if (ev->event_id == QTG_SYS_ABILITY_CAP &&
                       (has_magic || (known_qtg && payload == QTG_QNX8_UNPRIV_PRIO_CEILING))) {
                /* Metadata hint only — AID_PRIORITY_CAP inversions require observed kernel THRUNNING == 63 */
                qtg_proc_info_t *p = qtg_get_proc(rep, ev->words[0]);
                if (p) {
                    p->has_aid_priority = false;
                    p->prio_ceiling = (payload > 0U) ? payload : QTG_QNX8_UNPRIV_PRIO_CEILING;
                }
            }
        }
    }

    /* Final sweep for any still-open inversions or residual deadlock cycles at end-of-trace */
    for (size_t i = 0; i < rep->inversion_count; i++) {
        qtg_close_inv_slice(&rep->inversions[i], rep->trace_end_ns);
    }
    qtg_detect_active_cycles(rep, rep->trace_end_ns, pol.focus_proc, &cycle_search_exhausted);

    /* Count focused threads for fail-closed validation */
    rep->matched_focus_threads = 0U;
    for (size_t i = 0; i < rep->thread_count; i++) {
        if (!rep->threads[i].is_idle &&
            qtg_proc_matches_focus(rep, rep->threads[i].pid, pol.focus_proc)) {
            rep->matched_focus_threads++;
        }
    }

    /* Finalize pulse leak detection (respects --focus filter) */
    for (size_t i = 0; i < rep->pulse_count; i++) {
        qtg_pulse_channel_stat_t *ps = &rep->pulses[i];
        if (!qtg_proc_matches_focus(rep, ps->pid, pol.focus_proc)) continue;
        if (ps->max_backlog > pol.max_pulse_backlog || ps->current_backlog > pol.max_pulse_backlog) {
            ps->leak_detected = true;
        }
    }

    /* Compute QNX 7.1 APS -> QNX 8.0 SCHED_SPORADIC migration recommendations (checked 64-bit math) */
    for (size_t i = 0; i < rep->aps_count; i++) {
        qtg_aps_migration_t *a = &rep->aps_migrations[i];
        uint32_t win = (a->window_ms > 0U) ? a->window_ms : 100U;
        uint32_t pct = a->budget_percent;
        if (pct == 0U) pct = 1U;
        if (pct > 100U) pct = 100U;
        uint64_t budget64 = ((uint64_t)win * (uint64_t)pct) / 100ULL;
        if (budget64 == 0ULL) budget64 = 1ULL;
        if (a->bankruptcy_events > 0U) {
            /* Add 20% deterministic safety margin when legacy APS experienced bankruptcies */
            uint64_t boosted64 = (budget64 * 120ULL + 99ULL) / 100ULL;
            if (boosted64 > (uint64_t)win) boosted64 = (uint64_t)win;
            budget64 = boosted64;
        }
        a->rec_repl_period_ms  = win;
        a->rec_init_budget_ms  = (uint32_t)budget64;
        a->rec_normal_priority = (a->critical_budget_ms > 0U) ? 72U : 40U;
        a->rec_low_priority    = 10U;
        a->rec_max_repl        = 4U;
        a->requires_aid_priority = (a->rec_normal_priority > QTG_QNX8_UNPRIV_PRIO_CEILING);
    }

    /* Compute exact aggregate latency percentiles & record observation counts */
    rep->dispatch_sample_count = (uint64_t)dispatch_samples.len;
    rep->ipc_sample_count      = (uint64_t)ipc_rtt_samples.len;
    if (dispatch_samples.len > 0U) {
        qsort(dispatch_samples.data, dispatch_samples.len, sizeof(uint64_t), qtg_cmp_u64);
        rep->dispatch_p50_ns = qtg_percentile(&dispatch_samples, 50.0);
        rep->dispatch_p95_ns = qtg_percentile(&dispatch_samples, 95.0);
        rep->dispatch_p99_ns = qtg_percentile(&dispatch_samples, 99.0);
        rep->dispatch_max_ns = dispatch_samples.data[dispatch_samples.len - 1U];
    }
    if (ipc_rtt_samples.len > 0U) {
        qsort(ipc_rtt_samples.data, ipc_rtt_samples.len, sizeof(uint64_t), qtg_cmp_u64);
        rep->ipc_rtt_p50_ns = qtg_percentile(&ipc_rtt_samples, 50.0);
        rep->ipc_rtt_p95_ns = qtg_percentile(&ipc_rtt_samples, 95.0);
        rep->ipc_rtt_p99_ns = qtg_percentile(&ipc_rtt_samples, 99.0);
        rep->ipc_rtt_max_ns = ipc_rtt_samples.data[ipc_rtt_samples.len - 1U];
    }
    free(dispatch_samples.data);
    free(ipc_rtt_samples.data);

    /* Track verdict-relevant completeness separately from display truncation */
    bool any_overflow = (rep->overflow_procs > 0U) || (rep->overflow_threads > 0U) ||
                        (rep->overflow_channels > 0U) || (rep->overflow_edges > 0U) ||
                        (rep->overflow_pulses > 0U) || (rep->overflow_aps > 0U) ||
                        (rep->overflow_pending_smsg > 0U) || (rep->overflow_cycles > 0U) ||
                        (rep->overflow_inversions > 0U);
    if (cycle_search_exhausted) {
        /* Bounded cycle search ran out of budget: fail closed rather than claim 0 deadlocks */
        rep->overflow_cycles++;
    }
    any_overflow = (rep->overflow_procs > 0U) || (rep->overflow_threads > 0U) ||
                   (rep->overflow_channels > 0U) || (rep->overflow_edges > 0U) ||
                   (rep->overflow_pulses > 0U) || (rep->overflow_aps > 0U) ||
                   (rep->overflow_pending_smsg > 0U) || (rep->overflow_cycles > 0U) ||
                   (rep->overflow_inversions > 0U);
    rep->analysis_incomplete = rep->parser_incomplete ||
                               (rep->dropped_buffer_events > 0ULL) ||
                               any_overflow ||
                               (rep->alloc_failures > 0U);

    /* Evaluate Real-Time SLA Gates (STRICT FAIL-CLOSED on incomplete, overflow, alloc, or unobserved!) */
    _Static_assert(sizeof(rep->sla.violations) / sizeof(rep->sla.violations[0]) == QTG_MAX_VIOLATIONS,
                   "ADD_VIOL cap must match sla.violations array length");
    rep->sla.passed = true;
    rep->sla.violation_count = 0U;
    #define ADD_VIOL(...) do { \
        rep->sla.passed = false; \
        if (rep->sla.violation_count < QTG_MAX_VIOLATIONS) { \
            snprintf(rep->sla.violations[rep->sla.violation_count++], sizeof(rep->sla.violations[0]), __VA_ARGS__); \
        } \
    } while (0)

    if (rep->parser_incomplete) {
        ADD_VIOL("INCOMPLETE TRACE STREAM: binary parser flagged trailing/orphan/unclosed records or invalid clock metadata");
    }
    if (rep->total_events == 0ULL) {
        ADD_VIOL("EMPTY TRACE: 0 kernel events decoded (fail-closed safety gate)");
    }
    if (pol.focus_proc[0] != '\0' && rep->matched_focus_threads == 0U) {
        ADD_VIOL("FOCUS MISMATCH: --focus '%s' matched 0 threads in trace (fail-closed)", pol.focus_proc);
    }
    if (rep->dropped_buffer_events > 0ULL) {
        ADD_VIOL("DROPPED TRACE BUFFERS: tracelogger dropped %llu kernel event buffer(s) (incomplete trace)",
                 (unsigned long long)rep->dropped_buffer_events);
    }
    if (any_overflow) {
        ADD_VIOL("ANALYSIS CAPACITY OVERFLOW: dropped state (procs=%u threads=%u ch=%u edges=%u smsg=%u pulses=%u cyc=%u inv=%u aps=%u)",
                 rep->overflow_procs, rep->overflow_threads, rep->overflow_channels,
                 rep->overflow_edges, rep->overflow_pending_smsg, rep->overflow_pulses,
                 rep->overflow_cycles, rep->overflow_inversions, rep->overflow_aps);
    }
    if (rep->alloc_failures > 0U) {
        ADD_VIOL("ALLOCATION FAILURE: %u latency sample allocation(s) failed (incomplete analysis)",
                 rep->alloc_failures);
    }
    if (rep->cycle_count > pol.max_deadlock_cycles) {
        ADD_VIOL("IPC DEADLOCK: detected %zu wait-for cycle(s) (limit: %u)",
                 rep->cycle_count, pol.max_deadlock_cycles);
    }
    if (pol.max_dispatch_latency_us > 0ULL &&
        pol.max_dispatch_latency_us <= (UINT64_MAX / 1000ULL) &&
        rep->dispatch_max_ns > pol.max_dispatch_latency_us * 1000ULL) {
        ADD_VIOL("DISPATCH MAX LATENCY: %.2f us exceeds limit %llu us",
                 (double)rep->dispatch_max_ns / 1000.0,
                 (unsigned long long)pol.max_dispatch_latency_us);
    }
    if (pol.max_p99_dispatch_latency_us > 0ULL &&
        pol.max_p99_dispatch_latency_us <= (UINT64_MAX / 1000ULL) &&
        rep->dispatch_p99_ns > pol.max_p99_dispatch_latency_us * 1000ULL) {
        ADD_VIOL("DISPATCH P99 LATENCY: %.2f us exceeds limit %llu us",
                 (double)rep->dispatch_p99_ns / 1000.0,
                 (unsigned long long)pol.max_p99_dispatch_latency_us);
    }
    if (pol.max_ipc_rtt_us > 0ULL &&
        pol.max_ipc_rtt_us <= (UINT64_MAX / 1000ULL) &&
        rep->ipc_rtt_max_ns > pol.max_ipc_rtt_us * 1000ULL) {
        ADD_VIOL("IPC RTT MAX: %.2f us exceeds limit %llu us",
                 (double)rep->ipc_rtt_max_ns / 1000.0,
                 (unsigned long long)pol.max_ipc_rtt_us);
    }

    uint64_t max_inv_ns = 0ULL;
    size_t fixed_inv_cnt = 0U, aid_cap_cnt = 0U, no_inh_cnt = 0U;
    for (size_t i = 0; i < rep->inversion_count; i++) {
        if (rep->inversions[i].duration_ns > max_inv_ns) max_inv_ns = rep->inversions[i].duration_ns;
        if (rep->inversions[i].kind == QTG_INV_FIXED_PRIO_CHANNEL) fixed_inv_cnt++;
        if (rep->inversions[i].kind == QTG_INV_AID_PRIORITY_CAP) aid_cap_cnt++;
        if (rep->inversions[i].kind == QTG_INV_NO_INHERITANCE) no_inh_cnt++;
    }
    if (pol.max_prio_inversion_us <= (UINT64_MAX / 1000ULL) &&
        max_inv_ns > pol.max_prio_inversion_us * 1000ULL) {
        ADD_VIOL("PRIORITY INVERSION: max window %.2f us exceeds limit %llu us",
                 (double)max_inv_ns / 1000.0, (unsigned long long)pol.max_prio_inversion_us);
    }
    if (pol.forbid_fixed_priority_inversion && fixed_inv_cnt > 0U) {
        ADD_VIOL("_NTO_CHF_FIXED_PRIORITY TRAP: %zu priority-inversion event(s) on fixed-priority channel",
                 fixed_inv_cnt);
    }
    if (pol.forbid_fixed_priority_inversion && no_inh_cnt > 0U) {
        ADD_VIOL("OBSERVED NO-INHERITANCE PREEMPTION: %zu preemption(s) with unboosted server kernel priority (audit _NTO_CHF_FIXED_PRIORITY)",
                 no_inh_cnt);
    }
    if (pol.forbid_aid_priority_cap && aid_cap_cnt > 0U) {
        ADD_VIOL("QNX 8.0 PROCMGR_AID_PRIORITY CAP: %zu server inheritance cap event(s) observed at kernel priority 63",
                 aid_cap_cnt);
    }
    for (size_t i = 0; i < rep->pulse_count; i++) {
        if (rep->pulses[i].leak_detected) {
            ADD_VIOL("PULSE QUEUE SATURATION: %s ch:%u max_backlog=%llu unreceived=%llu (limit: %u)",
                     qtg_report_proc_name(rep, rep->pulses[i].pid),
                     rep->pulses[i].chid,
                     (unsigned long long)rep->pulses[i].max_backlog,
                     (unsigned long long)rep->pulses[i].current_backlog,
                     pol.max_pulse_backlog);
        }
    }
    if (pol.forbid_aps_bankruptcy) {
        for (size_t i = 0; i < rep->aps_count; i++) {
            if (rep->aps_migrations[i].bankruptcy_events > 0U) {
                ADD_VIOL("LEGACY APS BANKRUPTCY: partition '%s' had %u bankruptcy event(s) -> migrate to QNX 8.0 SCHED_SPORADIC",
                         rep->aps_migrations[i].name, rep->aps_migrations[i].bankruptcy_events);
            }
        }
    }
    /* Evaluate INSUFFICIENT OBSERVATION LAST: require observed samples for EVERY policy-limited
     * latency metric (and never allow 0 dispatch + 0 IPC samples to pass!). */
    if (rep->total_events > 0ULL && rep->sla.passed) {
        bool need_disp = (pol.max_dispatch_latency_us > 0ULL || pol.max_p99_dispatch_latency_us > 0ULL);
        bool need_ipc  = (pol.max_ipc_rtt_us > 0ULL);
        if (need_disp && rep->dispatch_sample_count == 0ULL) {
            ADD_VIOL("INSUFFICIENT OBSERVATION: 0 scheduling dispatch samples observed for dispatch SLA policy (fail-closed)");
        }
        if (need_ipc && rep->ipc_sample_count == 0ULL) {
            ADD_VIOL("INSUFFICIENT OBSERVATION: 0 IPC RTT samples observed for IPC SLA policy (fail-closed)");
        }
        if (!need_disp && !need_ipc &&
            rep->dispatch_sample_count == 0ULL && rep->ipc_sample_count == 0ULL) {
            ADD_VIOL("INSUFFICIENT OBSERVATION: 0 scheduling dispatch samples and 0 IPC RTT samples observed (fail-closed)");
        }
    }
    #undef ADD_VIOL

    return 0;
}

const char *qtg_report_proc_name(const qtg_report_t *rep, uint32_t pid) {
    if (!rep) return "unknown";
    for (size_t i = 0; i < rep->proc_count; i++) {
        if (rep->procs[i].pid == pid) return rep->procs[i].name;
    }
    return "unknown";
}

const char *qtg_inversion_kind_str(qtg_inversion_kind_t kind) {
    switch (kind) {
        case QTG_INV_CLASSIC_PREEMPT:    return "CLASSIC_PREEMPT";
        case QTG_INV_FIXED_PRIO_CHANNEL: return "FIXED_PRIORITY_CHANNEL";
        case QTG_INV_AID_PRIORITY_CAP:   return "PROCMGR_AID_PRIORITY_CAP";
        case QTG_INV_NO_INHERITANCE:     return "NO_INHERITANCE_OBSERVED";
        default:                         return "UNKNOWN";
    }
}

static const char *qtg_id_kind_prefix(uint8_t id_kind) {
    if (id_kind == QTG_ID_KIND_RCVID) return "rcvid";
    if (id_kind == QTG_ID_KIND_NONE)  return "none";
    return "ch";
}

void qtg_report_print_text(const qtg_report_t *rep, FILE *out, bool use_color) {
    if (!rep || !out) return;
    const char *C_RESET = use_color ? "\033[0m" : "";
    const char *C_BOLD  = use_color ? "\033[1m" : "";
    const char *C_RED   = use_color ? "\033[31m" : "";
    const char *C_GRN   = use_color ? "\033[32m" : "";
    const char *C_YLW   = use_color ? "\033[33m" : "";
    const char *C_CYN   = use_color ? "\033[36m" : "";

    fprintf(out, "%s=== QTraceGuard QNX OS 8.0 Deterministic Trace Report ===%s\n", C_BOLD, C_RESET);
    fprintf(out, "Target     : %s %s (%s) on %s | CPUs: %u | Clock: %llu Hz\n",
            rep->header.sysname, rep->header.sys_release, rep->header.machine,
            rep->header.nodename, rep->header.cpu_num,
            (unsigned long long)rep->header.cycles_per_sec);
    fprintf(out, "Trace      : %llu events | Duration: %.3f ms | Procs: %zu | Threads: %zu | IPC Edges: %zu%s\n",
            (unsigned long long)rep->total_events,
            (double)rep->trace_duration_ns / 1e6,
            rep->proc_count, rep->thread_count, rep->edge_count,
            rep->ignore_user_markers ? " [NO-MARKERS]" : "");

    fprintf(out, "\n%s[1] Scheduling & IPC Latency Summary%s\n", C_CYN, C_RESET);
    fprintf(out, "  Dispatch (READY->RUNNING, n=%llu) : p50=%7.2f us | p95=%7.2f us | p99=%7.2f us | max=%7.2f us\n",
            (unsigned long long)rep->dispatch_sample_count,
            (double)rep->dispatch_p50_ns / 1000.0, (double)rep->dispatch_p95_ns / 1000.0,
            (double)rep->dispatch_p99_ns / 1000.0, (double)rep->dispatch_max_ns / 1000.0);
    fprintf(out, "  IPC RTT  (Send->Reply,    n=%llu) : p50=%7.2f us | p95=%7.2f us | p99=%7.2f us | max=%7.2f us\n",
            (unsigned long long)rep->ipc_sample_count,
            (double)rep->ipc_rtt_p50_ns / 1000.0, (double)rep->ipc_rtt_p95_ns / 1000.0,
            (double)rep->ipc_rtt_p99_ns / 1000.0, (double)rep->ipc_rtt_max_ns / 1000.0);

    fprintf(out, "\n%s[2] IPC Wait-For Deadlock Cycles (%zu detected)%s\n", C_CYN, rep->cycle_count, C_RESET);
    if (rep->cycle_count == 0U) {
        fprintf(out, "  %sOK%s No synchronous MsgSend/MsgReply cycles detected.\n", C_GRN, C_RESET);
    } else {
        for (size_t i = 0; i < rep->cycle_count; i++) {
            const qtg_deadlock_cycle_t *c = &rep->cycles[i];
            uint64_t rel_ns = (c->detected_at_ns >= rep->trace_start_ns)
                              ? (c->detected_at_ns - rep->trace_start_ns) : 0ULL;
            fprintf(out, "  %sCYCLE #%zu%s (at %.3f ms): ", C_RED, i + 1U, C_RESET,
                    (double)rel_ns / 1e6);
            for (uint32_t k = 0; k < c->length; k++) {
                fprintf(out, "P%u:T%u(%s) --[%s:%u]--> ",
                        c->pids[k], c->tids[k], qtg_report_proc_name(rep, c->pids[k]),
                        qtg_id_kind_prefix(c->id_kinds[k]), c->chids[k]);
            }
            if (c->truncated) {
                fprintf(out, "... (truncated beyond %u nodes)\n", QTG_MAX_CYCLE_LEN);
            } else {
                fprintf(out, "P%u:T%u(%s)\n",
                        c->pids[0], c->tids[0], qtg_report_proc_name(rep, c->pids[0]));
            }
        }
    }

    fprintf(out, "\n%s[3] Priority Inversions & QNX 8.0 Priority-Inheritance Diagnostics (%zu detected)%s\n",
            C_CYN, rep->inversion_count, C_RESET);
    if (rep->inversion_count == 0U) {
        fprintf(out, "  %sOK%s No priority inversions or PROCMGR_AID_PRIORITY ceiling caps detected.\n",
                C_GRN, C_RESET);
    } else {
        for (size_t i = 0; i < rep->inversion_count; i++) {
            const qtg_prio_inversion_t *inv = &rep->inversions[i];
            fprintf(out, "  %s[%s]%s High P%u:T%u(%s, prio %u) blocked on Server P%u:T%u(%s, %s %u, %s:%u) [%s]",
                    C_YLW, qtg_inversion_kind_str(inv->kind), C_RESET,
                    inv->high_pid, inv->high_tid, qtg_report_proc_name(rep, inv->high_pid), inv->high_prio,
                    inv->server_pid, inv->server_tid, qtg_report_proc_name(rep, inv->server_pid),
                    inv->server_prio_observed ? "obs_prio" : "modeled_prio", inv->server_prio,
                    qtg_id_kind_prefix(inv->id_kind), inv->chid,
                    inv->evidence_source[0] ? inv->evidence_source : "OBSERVED");
            if (inv->preemptor_pid != 0U) {
                if (inv->preempt_count > 1U) {
                    fprintf(out, " preempted %ux (request total %.2f us; last: P%u:T%u(%s, prio %u))",
                            inv->preempt_count, (double)inv->duration_ns / 1000.0,
                            inv->preemptor_pid, inv->preemptor_tid,
                            qtg_report_proc_name(rep, inv->preemptor_pid),
                            inv->preemptor_prio);
                } else {
                    fprintf(out, " preempted by P%u:T%u(%s, prio %u) for %.2f us",
                            inv->preemptor_pid, inv->preemptor_tid,
                            qtg_report_proc_name(rep, inv->preemptor_pid),
                            inv->preemptor_prio, (double)inv->duration_ns / 1000.0);
                }
            }
            if (inv->kind == QTG_INV_AID_PRIORITY_CAP && inv->request_since_ns >= rep->trace_start_ns) {
                fprintf(out, " [req @+%.3f ms]", (double)(inv->request_since_ns - rep->trace_start_ns) / 1e6);
            }
            fprintf(out, "\n");
        }
    }

    if (rep->pulse_count > 0U) {
        fprintf(out, "\n%s[4] Pulse Queue Health (%zu channel(s))%s\n", C_CYN, rep->pulse_count, C_RESET);
        for (size_t i = 0; i < rep->pulse_count; i++) {
            const qtg_pulse_channel_stat_t *ps = &rep->pulses[i];
            fprintf(out, "  P%u(%s) ch:%u | sent=%llu recv=%llu unblock=%llu max_backlog=%llu pending=%llu [%s%s%s]\n",
                    ps->pid, qtg_report_proc_name(rep, ps->pid), ps->chid,
                    (unsigned long long)ps->sent_count, (unsigned long long)ps->received_count,
                    (unsigned long long)ps->unblock_pulses, (unsigned long long)ps->max_backlog,
                    (unsigned long long)ps->current_backlog,
                    ps->leak_detected ? C_RED : C_GRN,
                    ps->leak_detected ? "SATURATED" : "OK", C_RESET);
        }
    }

    if (rep->aps_count > 0U) {
        fprintf(out, "\n%s[5] QNX 7.1 APS -> QNX OS 8.0 SCHED_SPORADIC Migration Advisor%s\n", C_CYN, C_RESET);
        fprintf(out, "  Note: QNX OS 8.0 omits legacy [module=aps] (SchedCtl returns ENOSYS) in favor of\n");
        fprintf(out, "        SCHED_SPORADIC + per-thread runtime clocks for linear 2-64 core scalability.\n");
        for (size_t i = 0; i < rep->aps_count; i++) {
            const qtg_aps_migration_t *a = &rep->aps_migrations[i];
            fprintf(out, "  APS#%u '%s' (budget=%u%%, crit=%ums, win=%ums, bankruptcies=%u)\n",
                    a->aps_id, a->name, a->budget_percent, a->critical_budget_ms,
                    a->window_ms, a->bankruptcy_events);
            fprintf(out, "    -> QNX 8.0: SCHED_SPORADIC normal_prio=%u low_prio=%u repl_period=%ums init_budget=%ums max_repl=%u%s\n",
                    a->rec_normal_priority, a->rec_low_priority, a->rec_repl_period_ms,
                    a->rec_init_budget_ms, a->rec_max_repl,
                    a->requires_aid_priority ? " [REQUIRES PROCMGR_AID_PRIORITY]" : "");
        }
    }

    fprintf(out, "\n%s[SLA VERDICT]%s %s%s%s", C_BOLD, C_RESET,
            rep->sla.passed ? C_GRN : C_RED,
            rep->sla.passed ? "PASS" : "FAIL", C_RESET);
    if (!rep->sla.passed) {
        fprintf(out, " (%u violation(s))\n", rep->sla.violation_count);
        for (uint32_t i = 0; i < rep->sla.violation_count; i++) {
            fprintf(out, "  %s- %s%s\n", C_RED, rep->sla.violations[i], C_RESET);
        }
    } else {
        fprintf(out, " (all deterministic real-time gates satisfied)\n");
    }
}

static void qtg_json_escape(FILE *fp, const char *s) {
    fputc('"', fp);
    for (; s && *s; s++) {
        unsigned char uc = (unsigned char)*s;
        if (uc == '"' || uc == '\\') { fputc('\\', fp); fputc((int)uc, fp); }
        else if (uc == '\n') { fputs("\\n", fp); }
        else if (uc == '\r') { fputs("\\r", fp); }
        else if (uc == '\t') { fputs("\\t", fp); }
        else if (uc >= 0x20U && uc < 0x7FU) { fputc((int)uc, fp); }
        else { fprintf(fp, "\\u%04x", (unsigned int)uc); }
    }
    fputc('"', fp);
}

static int qtg_ensure_parent_dir(const char *path) {
    if (!path || strcmp(path, "-") == 0 || strcmp(path, "/dev/null") == 0) return 0;
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) return 0;
    size_t dlen = (size_t)(slash - path);
    if (dlen >= 1024U) return -1;
    char dir[1024];
    memcpy(dir, path, dlen);
    dir[dlen] = '\0';
    for (size_t i = 1U; i <= dlen; i++) {
        if (dir[i] == '/' || dir[i] == '\0') {
            char saved = dir[i];
            dir[i] = '\0';
            if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            dir[i] = saved;
        }
    }
    return 0;
}

int qtg_report_write_json(const qtg_report_t *rep, const char *path) {
    if (!rep || !path) return -1;
    if (qtg_ensure_parent_dir(path) != 0) return -1;
    FILE *fp = (strcmp(path, "-") == 0) ? stdout : fopen(path, "w");
    if (!fp) return -1;

    fprintf(fp, "{\n");
    fprintf(fp, "  \"tool\": \"QTraceGuard\",\n");
    fprintf(fp, "  \"version\": \"1.1.0\",\n");
    fprintf(fp, "  \"header\": {\n");
    fprintf(fp, "    \"sysname\": "); qtg_json_escape(fp, rep->header.sysname); fprintf(fp, ",\n");
    fprintf(fp, "    \"sys_release\": "); qtg_json_escape(fp, rep->header.sys_release); fprintf(fp, ",\n");
    fprintf(fp, "    \"machine\": "); qtg_json_escape(fp, rep->header.machine); fprintf(fp, ",\n");
    fprintf(fp, "    \"nodename\": "); qtg_json_escape(fp, rep->header.nodename); fprintf(fp, ",\n");
    fprintf(fp, "    \"cpu_num\": %u,\n", rep->header.cpu_num);
    fprintf(fp, "    \"cycles_per_sec\": %llu,\n", (unsigned long long)rep->header.cycles_per_sec);
    fprintf(fp, "    \"little_endian\": %s\n", rep->header.little_endian ? "true" : "false");
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"summary\": {\n");
    fprintf(fp, "    \"total_events\": %llu,\n", (unsigned long long)rep->total_events);
    fprintf(fp, "    \"dropped_buffer_events\": %llu,\n", (unsigned long long)rep->dropped_buffer_events);
    fprintf(fp, "    \"parser_incomplete\": %s,\n", rep->parser_incomplete ? "true" : "false");
    fprintf(fp, "    \"analysis_incomplete\": %s,\n", rep->analysis_incomplete ? "true" : "false");
    fprintf(fp, "    \"ignore_user_markers\": %s,\n", rep->ignore_user_markers ? "true" : "false");
    fprintf(fp, "    \"matched_focus_threads\": %u,\n", rep->matched_focus_threads);
    fprintf(fp, "    \"focus_proc\": "); qtg_json_escape(fp, rep->focus_proc); fprintf(fp, ",\n");
    fprintf(fp, "    \"trace_start_ns\": %llu,\n", (unsigned long long)rep->trace_start_ns);
    fprintf(fp, "    \"trace_duration_ns\": %llu,\n", (unsigned long long)rep->trace_duration_ns);
    fprintf(fp, "    \"dispatch_sample_count\": %llu,\n", (unsigned long long)rep->dispatch_sample_count);
    fprintf(fp, "    \"ipc_sample_count\": %llu,\n", (unsigned long long)rep->ipc_sample_count);
    fprintf(fp, "    \"timeline_total_slices\": %llu,\n", (unsigned long long)rep->timeline_total_slices);
    fprintf(fp, "    \"timeline_exported_slices\": %zu,\n", rep->slice_count);
    fprintf(fp, "    \"timeline_truncated\": %s,\n", rep->timeline_truncated ? "true" : "false");
    fprintf(fp, "    \"overflows\": {\"procs\": %u, \"threads\": %u, \"channels\": %u, \"edges\": %u, "
                "\"pending_smsg\": %u, \"pulses\": %u, \"cycles\": %u, \"inversions\": %u, "
                "\"aps\": %u, \"alloc_failures\": %u},\n",
            rep->overflow_procs, rep->overflow_threads, rep->overflow_channels,
            rep->overflow_edges, rep->overflow_pending_smsg, rep->overflow_pulses,
            rep->overflow_cycles, rep->overflow_inversions, rep->overflow_aps, rep->alloc_failures);
    fprintf(fp, "    \"dispatch_p50_ns\": %llu,\n", (unsigned long long)rep->dispatch_p50_ns);
    fprintf(fp, "    \"dispatch_p95_ns\": %llu,\n", (unsigned long long)rep->dispatch_p95_ns);
    fprintf(fp, "    \"dispatch_p99_ns\": %llu,\n", (unsigned long long)rep->dispatch_p99_ns);
    fprintf(fp, "    \"dispatch_max_ns\": %llu,\n", (unsigned long long)rep->dispatch_max_ns);
    fprintf(fp, "    \"ipc_rtt_p50_ns\": %llu,\n", (unsigned long long)rep->ipc_rtt_p50_ns);
    fprintf(fp, "    \"ipc_rtt_p95_ns\": %llu,\n", (unsigned long long)rep->ipc_rtt_p95_ns);
    fprintf(fp, "    \"ipc_rtt_p99_ns\": %llu,\n", (unsigned long long)rep->ipc_rtt_p99_ns);
    fprintf(fp, "    \"ipc_rtt_max_ns\": %llu\n", (unsigned long long)rep->ipc_rtt_max_ns);
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"sla\": {\n");
    fprintf(fp, "    \"passed\": %s,\n", rep->sla.passed ? "true" : "false");
    fprintf(fp, "    \"violations\": [");
    for (uint32_t i = 0; i < rep->sla.violation_count; i++) {
        if (i > 0U) fprintf(fp, ", ");
        qtg_json_escape(fp, rep->sla.violations[i]);
    }
    fprintf(fp, "]\n  },\n");

    fprintf(fp, "  \"processes\": [\n");
    for (size_t i = 0; i < rep->proc_count; i++) {
        const qtg_proc_info_t *p = &rep->procs[i];
        fprintf(fp, "    {\"pid\": %u, \"name\": ", p->pid);
        qtg_json_escape(fp, p->name);
        fprintf(fp, ", \"has_aid_priority\": %s, \"observed_ceiling_cap\": %s, \"prio_ceiling\": %u}%s\n",
                p->has_aid_priority ? "true" : "false",
                p->observed_ceiling_cap ? "true" : "false",
                p->prio_ceiling,
                (i + 1U < rep->proc_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"channels\": [\n");
    for (size_t i = 0; i < rep->channel_count; i++) {
        const qtg_channel_info_t *ch = &rep->channels[i];
        fprintf(fp, "    {\"chid\": %u, \"owner_pid\": %u, \"owner_tid\": %u, \"flags\": %u, \"fixed_priority\": %s, \"resmgr_path\": ",
                ch->chid, ch->owner_pid, ch->owner_tid, ch->flags,
                (ch->flags & QTG_CHF_FIXED_PRIORITY) ? "true" : "false");
        qtg_json_escape(fp, ch->resmgr_path);
        fprintf(fp, "}%s\n", (i + 1U < rep->channel_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"threads\": [\n");
    for (size_t i = 0; i < rep->thread_count; i++) {
        const qtg_thread_stats_t *t = &rep->threads[i];
        fprintf(fp, "    {\"pid\": %u, \"tid\": %u, \"proc_name\": ", t->pid, t->tid);
        qtg_json_escape(fp, qtg_report_proc_name(rep, t->pid));
        fprintf(fp, ", \"name\": "); qtg_json_escape(fp, t->name);
        fprintf(fp, ", \"base_priority\": %u, \"effective_priority\": %u, \"observed_kernel_prio\": %u, "
                    "\"dispatch_count\": %llu, \"max_dispatch_ns\": %llu, \"ipc_rtt_count\": %llu, "
                    "\"max_ipc_rtt_ns\": %llu, \"total_running_ns\": %llu, \"sporadic_repl_count\": %u}%s\n",
                t->base_priority, t->effective_priority, t->observed_kernel_prio,
                (unsigned long long)t->dispatch_count, (unsigned long long)t->max_dispatch_ns,
                (unsigned long long)t->ipc_rtt_count, (unsigned long long)t->max_ipc_rtt_ns,
                (unsigned long long)t->total_running_ns, t->sporadic_repl_count,
                (i + 1U < rep->thread_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"ipc_edges\": [\n");
    for (size_t i = 0; i < rep->edge_count; i++) {
        const qtg_wait_edge_t *e = &rep->edges[i];
        fprintf(fp, "    {\"from_pid\": %u, \"from_tid\": %u, \"to_pid\": %u, \"to_tid\": %u, "
                    "\"chid\": %u, \"id_kind\": \"%s\", \"active\": %s, \"msg_count\": %llu, \"max_rtt_ns\": %llu}%s\n",
                e->from_pid, e->from_tid, e->to_pid, e->to_tid, e->chid,
                qtg_id_kind_prefix(e->id_kind),
                e->active ? "true" : "false", (unsigned long long)e->msg_count,
                (unsigned long long)e->max_rtt_ns, (i + 1U < rep->edge_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"deadlock_cycles\": [\n");
    for (size_t i = 0; i < rep->cycle_count; i++) {
        const qtg_deadlock_cycle_t *c = &rep->cycles[i];
        fprintf(fp, "    {\"detected_at_ns\": %llu, \"truncated\": %s, \"nodes\": [",
                (unsigned long long)c->detected_at_ns, c->truncated ? "true" : "false");
        for (uint32_t k = 0; k < c->length; k++) {
            fprintf(fp, "{\"pid\": %u, \"tid\": %u, \"chid\": %u, \"id_kind\": \"%s\", \"proc_name\": ",
                    c->pids[k], c->tids[k], c->chids[k], qtg_id_kind_prefix(c->id_kinds[k]));
            qtg_json_escape(fp, qtg_report_proc_name(rep, c->pids[k]));
            fprintf(fp, "}%s", (k + 1U < c->length) ? ", " : "");
        }
        fprintf(fp, "]}%s\n", (i + 1U < rep->cycle_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"priority_inversions\": [\n");
    for (size_t i = 0; i < rep->inversion_count; i++) {
        const qtg_prio_inversion_t *inv = &rep->inversions[i];
        fprintf(fp, "    {\"kind\": "); qtg_json_escape(fp, qtg_inversion_kind_str(inv->kind));
        fprintf(fp, ", \"evidence_source\": ");
        qtg_json_escape(fp, inv->evidence_source[0] ? inv->evidence_source : "OBSERVED");
        fprintf(fp, ", \"high_pid\": %u, \"high_tid\": %u, \"high_prio\": %u, "
                    "\"server_pid\": %u, \"server_tid\": %u, \"server_prio\": %u, \"server_prio_observed\": %s, \"observed_kernel_prio\": %u, "
                    "\"preemptor_pid\": %u, \"preemptor_tid\": %u, \"preemptor_prio\": %u, "
                    "\"chid\": %u, \"id_kind\": \"%s\", \"request_since_ns\": %llu, \"preempt_count\": %u, \"start_ns\": %llu, \"duration_ns\": %llu}%s\n",
                inv->high_pid, inv->high_tid, inv->high_prio,
                inv->server_pid, inv->server_tid, inv->server_prio,
                inv->server_prio_observed ? "true" : "false", inv->observed_kernel_prio,
                inv->preemptor_pid, inv->preemptor_tid, inv->preemptor_prio,
                inv->chid, qtg_id_kind_prefix(inv->id_kind),
                (unsigned long long)inv->request_since_ns, inv->preempt_count,
                (unsigned long long)inv->start_ns, (unsigned long long)inv->duration_ns,
                (i + 1U < rep->inversion_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"pulse_channels\": [\n");
    for (size_t i = 0; i < rep->pulse_count; i++) {
        const qtg_pulse_channel_stat_t *ps = &rep->pulses[i];
        fprintf(fp, "    {\"pid\": %u, \"chid\": %u, \"sent\": %llu, \"received\": %llu, "
                    "\"unblock_pulses\": %llu, \"max_backlog\": %llu, \"pending\": %llu, \"leak_detected\": %s}%s\n",
                ps->pid, ps->chid, (unsigned long long)ps->sent_count, (unsigned long long)ps->received_count,
                (unsigned long long)ps->unblock_pulses, (unsigned long long)ps->max_backlog,
                (unsigned long long)ps->current_backlog, ps->leak_detected ? "true" : "false",
                (i + 1U < rep->pulse_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"aps_migrations\": [\n");
    for (size_t i = 0; i < rep->aps_count; i++) {
        const qtg_aps_migration_t *a = &rep->aps_migrations[i];
        fprintf(fp, "    {\"aps_id\": %u, \"name\": ", a->aps_id);
        qtg_json_escape(fp, a->name);
        fprintf(fp, ", \"budget_percent\": %u, \"critical_budget_ms\": %u, \"window_ms\": %u, "
                    "\"bankruptcy_events\": %u, \"qnx8_sporadic\": {\"repl_period_ms\": %u, "
                    "\"init_budget_ms\": %u, \"normal_priority\": %u, \"low_priority\": %u, "
                    "\"max_repl\": %u, \"requires_aid_priority\": %s}}%s\n",
                a->budget_percent, a->critical_budget_ms, a->window_ms, a->bankruptcy_events,
                a->rec_repl_period_ms, a->rec_init_budget_ms, a->rec_normal_priority,
                a->rec_low_priority, a->rec_max_repl, a->requires_aid_priority ? "true" : "false",
                (i + 1U < rep->aps_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"timeline_slices\": [\n");
    for (size_t i = 0; i < rep->slice_count; i++) {
        const qtg_timeline_slice_t *s = &rep->slices[i];
        fprintf(fp, "    {\"cpu\": %u, \"pid\": %u, \"tid\": %u, \"prio\": %u, \"start_ns\": %llu, \"end_ns\": %llu}%s\n",
                s->cpu, s->pid, s->tid, s->priority,
                (unsigned long long)(s->start_ns >= rep->trace_start_ns ? s->start_ns - rep->trace_start_ns : 0ULL),
                (unsigned long long)(s->end_ns >= rep->trace_start_ns ? s->end_ns - rep->trace_start_ns : 0ULL),
                (i + 1U < rep->slice_count) ? "," : "");
    }
    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");

    int io_err = ferror(fp);
    if (fp != stdout) {
        if (fclose(fp) != 0) io_err = 1;
    } else {
        if (fflush(fp) != 0) io_err = 1;
    }
    return io_err ? -1 : 0;
}

/* Input is a filesystem path, not a previously encoded URI. Keep path
 * separators and RFC 3986 unreserved bytes, escaping UTF-8 byte by byte. */
static void qtg_write_artifact_uri(FILE *fp, const char *path) {
    const unsigned char *p = (const unsigned char *)(path && *path ? path : "tracebuffer.kev");
    fputc('"', fp);
    if (*p == '/') fputs("file://", fp);
    for (; *p; ++p) {
        unsigned int c = *p;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || strchr("/-._~", (int)c))
            fputc((int)c, fp);
        else
            fprintf(fp, "%%%02X", c);
    }
    fputc('"', fp);
}

int qtg_report_write_sarif(const qtg_report_t *rep, const char *trace_path, const char *path) {
    if (!rep || !path) return -1;
    if (qtg_ensure_parent_dir(path) != 0) return -1;
    FILE *fp = fopen(path, "w");
    if (!fp) return -1;

    fprintf(fp, "{\n");
    fprintf(fp, "  \"version\": \"2.1.0\",\n");
    fprintf(fp, "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    fprintf(fp, "  \"runs\": [{\n");
    fprintf(fp, "    \"tool\": {\"driver\": {\"name\": \"QTraceGuard\", \"version\": \"1.1.0\", \"rules\": [\n");
    fprintf(fp, "      {\"id\": \"QTG001\", \"shortDescription\": {\"text\": \"Synchronous QNX IPC Wait-For Deadlock Cycle\"}},\n");
    fprintf(fp, "      {\"id\": \"QTG002\", \"shortDescription\": {\"text\": \"Priority Inversion or QNX 8.0 PROCMGR_AID_PRIORITY Ceiling Cap\"}},\n");
    fprintf(fp, "      {\"id\": \"QTG003\", \"shortDescription\": {\"text\": \"QNX Resource Manager Pulse Queue Saturation\"}},\n");
    fprintf(fp, "      {\"id\": \"QTG004\", \"shortDescription\": {\"text\": \"Real-Time SLA Latency, Completeness or Legacy APS Migration Violation\"}}\n");
    fprintf(fp, "    ]}},\n");
    fprintf(fp, "    \"results\": [\n");

    bool first = true;
    for (size_t i = 0; i < rep->cycle_count; i++) {
        if (!first) fprintf(fp, ",\n");
        first = false;
        char msg[256];
        snprintf(msg, sizeof(msg), "Cyclic MsgSend/MsgReply deadlock of length %u%s starting at P%u:T%u (%s)",
                 rep->cycles[i].length, rep->cycles[i].truncated ? "+" : "",
                 rep->cycles[i].pids[0], rep->cycles[i].tids[0],
                 qtg_report_proc_name(rep, rep->cycles[i].pids[0]));
        fprintf(fp, "      {\"ruleId\": \"QTG001\", \"level\": \"error\", \"message\": {\"text\": ");
        qtg_json_escape(fp, msg);
        fprintf(fp, "}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ");
        qtg_write_artifact_uri(fp, trace_path);
        fprintf(fp, "}}}]}");
    }
    for (size_t i = 0; i < rep->inversion_count; i++) {
        if (!first) fprintf(fp, ",\n");
        first = false;
        char msg[256];
        snprintf(msg, sizeof(msg), "%s [%s]: high-prio P%u(%u) blocked on P%u(%s %u) %s:%u for %.2f us",
                 qtg_inversion_kind_str(rep->inversions[i].kind),
                 rep->inversions[i].evidence_source[0] ? rep->inversions[i].evidence_source : "OBSERVED",
                 rep->inversions[i].high_pid, rep->inversions[i].high_prio,
                 rep->inversions[i].server_pid,
                 rep->inversions[i].server_prio_observed ? "obs_prio" : "modeled_prio",
                 rep->inversions[i].server_prio,
                 qtg_id_kind_prefix(rep->inversions[i].id_kind),
                 rep->inversions[i].chid, (double)rep->inversions[i].duration_ns / 1000.0);
        fprintf(fp, "      {\"ruleId\": \"QTG002\", \"level\": \"error\", \"message\": {\"text\": ");
        qtg_json_escape(fp, msg);
        fprintf(fp, "}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ");
        qtg_write_artifact_uri(fp, trace_path);
        fprintf(fp, "}}}]}");
    }
    for (size_t i = 0; i < rep->pulse_count; i++) {
        if (!rep->pulses[i].leak_detected) continue;
        if (!first) fprintf(fp, ",\n");
        first = false;
        char msg[256];
        snprintf(msg, sizeof(msg), "Pulse queue saturation on P%u (%s) ch:%u max_backlog=%llu",
                 rep->pulses[i].pid, qtg_report_proc_name(rep, rep->pulses[i].pid),
                 rep->pulses[i].chid, (unsigned long long)rep->pulses[i].max_backlog);
        fprintf(fp, "      {\"ruleId\": \"QTG003\", \"level\": \"warning\", \"message\": {\"text\": ");
        qtg_json_escape(fp, msg);
        fprintf(fp, "}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ");
        qtg_write_artifact_uri(fp, trace_path);
        fprintf(fp, "}}}]}");
    }
    if (!rep->sla.passed) {
        for (uint32_t i = 0; i < rep->sla.violation_count; i++) {
            const char *v = rep->sla.violations[i];
            /* Avoid duplicating deadlock/inversion/pulse items already emitted under QTG001..QTG003 */
            if (rep->cycle_count > 0U && strncmp(v, "IPC DEADLOCK:", 13) == 0) continue;
            if (rep->inversion_count > 0U &&
                (strncmp(v, "PRIORITY INVERSION:", 19) == 0 ||
                 strncmp(v, "_NTO_CHF_FIXED_PRIORITY", 23) == 0 ||
                 strncmp(v, "OBSERVED NO-INHERITANCE", 23) == 0 ||
                 strncmp(v, "QNX 8.0 PROCMGR_AID_PRIORITY", 28) == 0)) continue;
            if (strncmp(v, "PULSE QUEUE SATURATION:", 23) == 0) continue;
            if (!first) fprintf(fp, ",\n");
            first = false;
            fprintf(fp, "      {\"ruleId\": \"QTG004\", \"level\": \"error\", \"message\": {\"text\": ");
            qtg_json_escape(fp, v);
            fprintf(fp, "}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ");
            qtg_write_artifact_uri(fp, trace_path);
            fprintf(fp, "}}}]}");
        }
    }
    fprintf(fp, "\n    ]\n  }]}\n");
    int io_err = ferror(fp);
    if (fclose(fp) != 0) io_err = 1;
    return io_err ? -1 : 0;
}
