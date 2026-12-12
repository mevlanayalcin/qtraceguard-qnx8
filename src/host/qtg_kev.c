/*
 * QTraceGuard - Clean-room QNX Kernel Event (.kev) binary format codec
 * SPDX-License-Identifier: MIT
 */

#include "qtg_kev.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static uint32_t qtg_bswap32(uint32_t v) {
    return ((v & 0x000000FFU) << 24) |
           ((v & 0x0000FF00U) << 8)  |
           ((v & 0x00FF0000U) >> 8)  |
           ((v & 0xFF000000U) >> 24);
}

static bool qtg_host_is_little_endian(void) {
    const uint16_t probe = 0x0102U;
    return (*((const uint8_t *)&probe) == 0x02U);
}

static uint32_t qtg_read_u32(const uint8_t *p, bool file_le) {
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    if (file_le != qtg_host_is_little_endian()) {
        v = qtg_bswap32(v);
    }
    return v;
}

static void qtg_write_u32(uint8_t *p, uint32_t v, bool file_le) {
    if (file_le != qtg_host_is_little_endian()) {
        v = qtg_bswap32(v);
    }
    memcpy(p, &v, sizeof(v));
}

uint64_t qtg_cycles_to_ns(uint64_t cycles, uint64_t cycles_per_sec) {
    if (cycles_per_sec == 0ULL) {
        return cycles;
    }
    uint64_t secs = cycles / cycles_per_sec;
    uint64_t rem  = cycles % cycles_per_sec;
    /* Guard against uint64_t overflow on hostile/tiny cycles_per_sec headers */
    if (secs >= (UINT64_MAX / 1000000000ULL)) {
        return UINT64_MAX;
    }
    uint64_t ns_rem = 0;
    if (rem <= (UINT64_MAX / 1000000000ULL)) {
        ns_rem = (rem * 1000000000ULL) / cycles_per_sec;
    } else {
        double frac = (double)rem / (double)cycles_per_sec;
        ns_rem = (uint64_t)(frac * 1e9);
    }
    uint64_t base = secs * 1000000000ULL;
    return (ns_rem > UINT64_MAX - base) ? UINT64_MAX : (base + ns_rem);
}

void qtg_trace_init(qtg_trace_t *tr) {
    if (!tr) return;
    memset(tr, 0, sizeof(*tr));
    qtg_kev_header_defaults(&tr->header);
}

void qtg_trace_free(qtg_trace_t *tr) {
    if (!tr) return;
    free(tr->events);
    tr->events = NULL;
    tr->count = 0;
    tr->capacity = 0;
}

int qtg_trace_push(qtg_trace_t *tr, const qtg_event_t *ev) {
    if (!tr || !ev) return -1;
    if (tr->count == tr->capacity) {
        if (tr->capacity > (SIZE_MAX / 2U) || (tr->capacity > 0 && tr->capacity > (SIZE_MAX / sizeof(qtg_event_t)) / 2U)) {
            return -1;
        }
        size_t new_cap = (tr->capacity == 0) ? 256U : (tr->capacity * 2U);
        if (new_cap > 4194304U) {
            return -1; /* Hard cap: 4M events (~1.2 GB) protects against hostile trace bombs */
        }
        qtg_event_t *next = (qtg_event_t *)realloc(tr->events, new_cap * sizeof(qtg_event_t));
        if (!next) return -1;
        tr->events = next;
        tr->capacity = new_cap;
    }
    tr->events[tr->count++] = *ev;
    return 0;
}

void qtg_kev_header_defaults(qtg_kev_header_t *hdr) {
    if (!hdr) return;
    memset(hdr, 0, sizeof(*hdr));
    snprintf(hdr->file_name, sizeof(hdr->file_name), "/dev/shmem/tracebuffer.kev");
    snprintf(hdr->date, sizeof(hdr->date), "2026-11-23T00:00:00Z");
    snprintf(hdr->sysname, sizeof(hdr->sysname), "QNX");
    snprintf(hdr->nodename, sizeof(hdr->nodename), "qnx8-qemu-target");
    snprintf(hdr->sys_release, sizeof(hdr->sys_release), "8.0.0");
    snprintf(hdr->machine, sizeof(hdr->machine), "x86_64");
    snprintf(hdr->tracelogger_args, sizeof(hdr->tracelogger_args),
             "tracelogger -w -n 4 -f /dev/shmem/tracebuffer.kev");
    hdr->ver_major = 1U;
    hdr->ver_minor = 1U;
    hdr->little_endian = true;
    hdr->cycles_per_sec = 1000000000ULL; /* 1 GHz => 1 cycle == 1 ns */
    hdr->cpu_num = 4U;
    hdr->syspage_len = 0U;
}

static void qtg_trim_copy(char *dst, size_t dst_len, const char *src, size_t src_len) {
    while (src_len > 0 && (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n')) {
        src++;
        src_len--;
    }
    while (src_len > 0 && (src[src_len - 1] == ' ' || src[src_len - 1] == '\t' ||
                           src[src_len - 1] == '\r' || src[src_len - 1] == '\n' ||
                           src[src_len - 1] == '\0')) {
        src_len--;
    }
    if (src_len >= dst_len) {
        src_len = dst_len - 1U;
    }
    if (src_len > 0) {
        memcpy(dst, src, src_len);
    }
    dst[src_len] = '\0';
}

typedef struct qtg_hdr_parse_state {
    bool saw_cps;
    bool cps_valid;
    bool saw_cpu_num;
    bool saw_syspage_len;
    bool saw_endian;
    bool endian_val;
    bool saw_ver_major;
    bool saw_ver_minor;
    bool bad_meta;
} qtg_hdr_parse_state_t;

static bool qtg_parse_strict_u64_val(const char *val, uint64_t *out) {
    if (!val || val[0] == '\0' || !isdigit((unsigned char)val[0])) return false;
    errno = 0;
    char *endp = NULL;
    unsigned long long v = strtoull(val, &endp, 10);
    if (errno != 0 || endp == val || *endp != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

static bool qtg_parse_strict_bool_val(const char *val, bool *out) {
    if (!val || !out) return false;
    if (strcmp(val, "TRUE") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(val, "FALSE") == 0 || strcmp(val, "false") == 0 || strcmp(val, "0") == 0) {
        *out = false;
        return true;
    }
    return false;
}

static void qtg_apply_header_kv(qtg_kev_header_t *hdr, const char *key, const char *val,
                                qtg_hdr_parse_state_t *st) {
    size_t vlen = strlen(val);
    if (strcmp(key, "TRACE_FILE_NAME") == 0) {
        qtg_trim_copy(hdr->file_name, sizeof(hdr->file_name), val, vlen);
    } else if (strcmp(key, "TRACE_DATE") == 0) {
        qtg_trim_copy(hdr->date, sizeof(hdr->date), val, vlen);
    } else if (strcmp(key, "TRACE_VER_MAJOR") == 0) {
        uint64_t v = 0;
        if (qtg_parse_strict_u64_val(val, &v) && v <= UINT32_MAX) {
            if (st && st->saw_ver_major && hdr->ver_major != (uint32_t)v) {
                st->bad_meta = true; /* Conflicting repeat: identical duplicates stay accepted */
            } else {
                hdr->ver_major = (uint32_t)v;
                if (st) st->saw_ver_major = true;
            }
        } else if (st) {
            st->bad_meta = true;
        }
    } else if (strcmp(key, "TRACE_VER_MINOR") == 0) {
        uint64_t v = 0;
        if (qtg_parse_strict_u64_val(val, &v) && v <= UINT32_MAX) {
            if (st && st->saw_ver_minor && hdr->ver_minor != (uint32_t)v) {
                st->bad_meta = true;
            } else {
                hdr->ver_minor = (uint32_t)v;
                if (st) st->saw_ver_minor = true;
            }
        } else if (st) {
            st->bad_meta = true;
        }
    } else if (strcmp(key, "TRACE_LITTLE_ENDIAN") == 0) {
        bool b = false;
        if (!qtg_parse_strict_bool_val(val, &b)) {
            if (st) st->bad_meta = true;
        } else {
            if (st && st->saw_endian && st->endian_val != b) {
                st->bad_meta = true;
            }
            hdr->little_endian = b;
            if (st) {
                st->saw_endian = true;
                st->endian_val = b;
            }
        }
    } else if (strcmp(key, "TRACE_BIG_ENDIAN") == 0) {
        bool b = false;
        if (!qtg_parse_strict_bool_val(val, &b)) {
            if (st) st->bad_meta = true;
        } else {
            bool le = !b;
            if (st && st->saw_endian && st->endian_val != le) {
                st->bad_meta = true;
            }
            hdr->little_endian = le;
            if (st) {
                st->saw_endian = true;
                st->endian_val = le;
            }
        }
    } else if (strcmp(key, "TRACE_CYCLES_PER_SEC") == 0) {
        bool had_cps = (st && st->saw_cps);
        if (st) st->saw_cps = true;
        uint64_t cps = 0;
        if (qtg_parse_strict_u64_val(val, &cps) && cps > 0ULL) {
            if (had_cps && st->cps_valid && hdr->cycles_per_sec != cps) {
                st->cps_valid = false;
                st->bad_meta = true;
            } else {
                hdr->cycles_per_sec = cps;
                if (st) st->cps_valid = true;
            }
        } else if (st) {
            st->cps_valid = false;
            st->bad_meta = true;
        }
    } else if (strcmp(key, "TRACE_CPU_NUM") == 0) {
        bool had_cpu = (st && st->saw_cpu_num);
        if (st) st->saw_cpu_num = true;
        uint64_t cpus = 0;
        if (qtg_parse_strict_u64_val(val, &cpus) && cpus > 0ULL && cpus <= 64ULL) {
            if (had_cpu && hdr->cpu_num != (uint32_t)cpus) {
                st->bad_meta = true;
            } else {
                hdr->cpu_num = (uint32_t)cpus;
            }
        } else if (st) {
            st->bad_meta = true;
        }
    } else if (strcmp(key, "TRACE_SYSNAME") == 0) {
        qtg_trim_copy(hdr->sysname, sizeof(hdr->sysname), val, vlen);
    } else if (strcmp(key, "TRACE_NODENAME") == 0) {
        qtg_trim_copy(hdr->nodename, sizeof(hdr->nodename), val, vlen);
    } else if (strcmp(key, "TRACE_SYS_RELEASE") == 0) {
        qtg_trim_copy(hdr->sys_release, sizeof(hdr->sys_release), val, vlen);
    } else if (strcmp(key, "TRACE_MACHINE") == 0) {
        qtg_trim_copy(hdr->machine, sizeof(hdr->machine), val, vlen);
    } else if (strcmp(key, "TRACE_SYSPAGE_LEN") == 0) {
        bool had_sp = (st && st->saw_syspage_len);
        if (st) st->saw_syspage_len = true;
        uint64_t sp = 0;
        if (qtg_parse_strict_u64_val(val, &sp) && sp <= 64ULL * 1024ULL * 1024ULL) {
            if (had_sp && hdr->syspage_len != (uint32_t)sp) {
                st->bad_meta = true;
            } else {
                hdr->syspage_len = (uint32_t)sp;
            }
        } else {
            hdr->syspage_len = 0xFFFFFFFFU;
            if (st) st->bad_meta = true;
        }
    } else if (strcmp(key, "TRACE_TRACELOGGER_ARGS") == 0) {
        qtg_trim_copy(hdr->tracelogger_args, sizeof(hdr->tracelogger_args), val, vlen);
    }
}

/* Header keys this codec actually understands. Unknown TRACE_* keys are ignored by
 * qtg_apply_header_kv, so they must never mark a traceprinter text input as recognized. */
static bool qtg_is_supported_header_key(const char *key) {
    static const char *const keys[] = {
        "TRACE_FILE_NAME", "TRACE_DATE", "TRACE_VER_MAJOR", "TRACE_VER_MINOR",
        "TRACE_LITTLE_ENDIAN", "TRACE_BIG_ENDIAN", "TRACE_CYCLES_PER_SEC",
        "TRACE_CPU_NUM", "TRACE_SYSNAME", "TRACE_NODENAME", "TRACE_SYS_RELEASE",
        "TRACE_MACHINE", "TRACE_SYSPAGE_LEN", "TRACE_TRACELOGGER_ARGS"
    };
    for (size_t i = 0U; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (strcmp(key, keys[i]) == 0) return true;
    }
    return false;
}

/* Locate substring inside binary buffer safely */
static const uint8_t *qtg_memfind(const uint8_t *hay, size_t hay_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || hay_len < nlen) return NULL;
    for (size_t i = 0; i + nlen <= hay_len; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

typedef struct qtg_combine_acc {
    bool        active;
    qtg_event_t ev;
} qtg_combine_acc_t;

int qtg_cmp_event_ts_fn(const void *a, const void *b) {
    const qtg_event_t *ea = (const qtg_event_t *)a;
    const qtg_event_t *eb = (const qtg_event_t *)b;
    if (ea->timestamp_cycles < eb->timestamp_cycles) return -1;
    if (ea->timestamp_cycles > eb->timestamp_cycles) return 1;
    if (ea->seq < eb->seq) return -1;
    if (ea->seq > eb->seq) return 1;
    return 0;
}

int qtg_kev_read_buffer(const uint8_t *buf, size_t len, qtg_trace_t *out_trace, char *errbuf, size_t errlen) {
    if (!buf || !out_trace) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "invalid null argument");
        return -1;
    }
    qtg_trace_free(out_trace);
    qtg_trace_init(out_trace);

    size_t scan_limit = (len < 65536U) ? len : 65536U;
    const uint8_t *hdr_begin = qtg_memfind(buf, scan_limit, "TRACE_HEADER_BEGIN");
    const uint8_t *hdr_end   = NULL;
    size_t end_marker_len = 16U;
    if (hdr_begin) {
        size_t rem_scan = scan_limit - (size_t)(hdr_begin - buf);
        hdr_end = qtg_memfind(hdr_begin, rem_scan, "TRACE_HEADER_END");
        if (!hdr_end) {
            hdr_end = qtg_memfind(hdr_begin, rem_scan, "HEADER_END");
            end_marker_len = 10U;
        }
    }
    if (!hdr_begin || !hdr_end || hdr_end < hdr_begin) {
        if (errbuf && errlen) {
            snprintf(errbuf, errlen, "missing TRACE_HEADER_BEGIN .. TRACE_HEADER_END markers");
        }
        return -1;
    }

    /* Parse all TRACE_<KEY>::<VAL> entries between hdr_begin and hdr_end.
     * Supports both newline-delimited headers and NUL-delimited QNX kevfile headers. */
    qtg_hdr_parse_state_t hdr_st;
    memset(&hdr_st, 0, sizeof(hdr_st));
    const uint8_t *p = hdr_begin;
    while (p < hdr_end) {
        while (p < hdr_end && (*p == '\0' || *p == '\n' || *p == '\r' || *p == ' ' || *p == '\t')) {
            p++;
        }
        if (p >= hdr_end) break;

        const uint8_t *rec_start = p;
        while (p < hdr_end && *p != '\n' && *p != '\0') {
            p++;
        }
        size_t rec_len = (size_t)(p - rec_start);

        /* Also handle concatenated "::TRACE_" segments inside a single record */
        const uint8_t *seg = rec_start;
        const uint8_t *rec_end = rec_start + rec_len;
        while (seg < rec_end) {
            const uint8_t *sep = qtg_memfind(seg, (size_t)(rec_end - seg), "::");
            if (!sep) break;
            char key[64];
            qtg_trim_copy(key, sizeof(key), (const char *)seg, (size_t)(sep - seg));
            const uint8_t *val_start = sep + 2;
            const uint8_t *next_trace = qtg_memfind(val_start, (size_t)(rec_end - val_start), "TRACE_");
            const uint8_t *val_end = next_trace ? next_trace : rec_end;
            /* If value itself is a filename containing TRACE_, only split if followed by "::" */
            if (next_trace) {
                const uint8_t *check_sep = qtg_memfind(next_trace, (size_t)(rec_end - next_trace), "::");
                if (!check_sep || (check_sep - next_trace) > 32) {
                    val_end = rec_end;
                    next_trace = NULL;
                }
            }
            char val[256];
            qtg_trim_copy(val, sizeof(val), (const char *)val_start, (size_t)(val_end - val_start));
            if (key[0] != '\0' && strcmp(key, "TRACE_HEADER_BEGIN") != 0) {
                qtg_apply_header_kv(&out_trace->header, key, val, &hdr_st);
            }
            if (!next_trace) break;
            seg = next_trace;
        }
    }

    /* Version envelope: QNX 7.x/8.x headers use 1.0/1.01/2.x; anything wildly out of range is bogus. */
    if (hdr_st.saw_ver_major && (out_trace->header.ver_major == 0U || out_trace->header.ver_major > 4U)) {
        hdr_st.bad_meta = true;
    }
    if (hdr_st.saw_ver_minor && out_trace->header.ver_minor > 99U) {
        hdr_st.bad_meta = true;
    }

    /* Every complete binary .kev header declares endianness plus clock, CPU count and syspage length.
     * All of it is resolved and validated HERE, before a single event byte is decoded or any name
     * payload is unpacked, so late/conflicting metadata can never be applied half-way. */
    if (!hdr_st.saw_endian || !hdr_st.saw_cps || !hdr_st.cps_valid ||
        !hdr_st.saw_cpu_num || !hdr_st.saw_syspage_len || hdr_st.bad_meta) {
        out_trace->invalid_clock_meta = true;
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) {
            snprintf(errbuf, errlen,
                     "incomplete/malformed binary .kev header (endian=%s, clock=%s, cpu_num=%s, "
                     "syspage_len=%s, conflicting_metadata=%s)",
                     hdr_st.saw_endian ? "declared" : "missing",
                     (hdr_st.saw_cps && hdr_st.cps_valid) ? "valid" : "missing/invalid",
                     hdr_st.saw_cpu_num ? "declared" : "missing",
                     hdr_st.saw_syspage_len ? "declared" : "missing",
                     hdr_st.bad_meta ? "true" : "false");
        }
        return -1;
    }

    /* Advance past HEADER_END marker, optional "::", then either exact QNX syspage
     * (no NUL-skipping: real QNX tracelogger writes raw syspage immediately after "::"
     * and raw 16-byte events immediately after syspage_len) or synthetic NUL padding. */
    size_t data_off = (size_t)((hdr_end - buf) + end_marker_len);
    if (data_off + 2U <= len && buf[data_off] == ':' && buf[data_off + 1U] == ':') {
        data_off += 2U;
    }
    if (out_trace->header.syspage_len > 0U) {
        if (out_trace->header.syspage_len > len - data_off) {
            out_trace->parser_incomplete = true;
            if (errbuf && errlen) {
                snprintf(errbuf, errlen, "truncated syspage (%u bytes)", out_trace->header.syspage_len);
            }
            return -1;
        }
        data_off += out_trace->header.syspage_len;
    } else {
        if (data_off < len && buf[data_off] == '\r') data_off++;
        if (data_off < len && buf[data_off] == '\n') data_off++;
        /* Align to 16-byte boundary while bytes are NUL padding (synthetic writer) */
        while ((data_off % 16U) != 0U && data_off < len && buf[data_off] == 0U) {
            data_off++;
        }
    }

    if (((len - data_off) % 16U) != 0U) {
        out_trace->trailing_bytes = (uint64_t)((len - data_off) % 16U);
        out_trace->parser_incomplete = true;
    }

    bool file_le = out_trace->header.little_endian;
    /* Per-CPU 64-bit timestamp tracking prevents SMP buffer out-of-order wrap corruption */
    uint32_t ts_hi[64];
    uint32_t last_ts_lo[64];
    bool     have_ts[64];
    bool     have_ctrl_time[64];
    memset(ts_hi, 0, sizeof(ts_hi));
    memset(last_ts_lo, 0, sizeof(last_ts_lo));
    memset(have_ts, 0, sizeof(have_ts));
    memset(have_ctrl_time, 0, sizeof(have_ctrl_time));
    uint64_t seq_counter = 0ULL;

    qtg_combine_acc_t combine[64];
    memset(combine, 0, sizeof(combine));

    while (data_off + 16U <= len) {
        uint32_t raw_hdr = qtg_read_u32(buf + data_off,      file_le);
        uint32_t d0      = qtg_read_u32(buf + data_off + 4U, file_le);
        uint32_t d1      = qtg_read_u32(buf + data_off + 8U, file_le);
        uint32_t d2      = qtg_read_u32(buf + data_off + 12U, file_le);
        data_off += 16U;
        out_trace->raw_slots_read++;

        uint32_t st  = QTG_HDR_GET_STRUCT(raw_hdr);
        uint32_t cpu = QTG_HDR_GET_CPU(raw_hdr);
        uint32_t cls = QTG_HDR_GET_CLASS(raw_hdr);
        uint32_t ev  = QTG_HDR_GET_EVENT(raw_hdr);
        uint32_t cidx = cpu & 63U;

        if (cls == QTG_CLASS_EMPTY && ev == 0U && st == QTG_STRUCT_S) {
            continue; /* Empty padding slot */
        }

        if (cls == QTG_CLASS_CONTROL && ev == QTG_EV_CTRL_TIME) {
            /* CONTROL_TIME updates upper 32 bits of 64-bit cycle counter for this CPU */
            ts_hi[cidx] = d1;
            last_ts_lo[cidx] = d0;
            have_ts[cidx] = true;
            have_ctrl_time[cidx] = true;
            /* Seed CPUs that have not yet emitted their own CONTROL_TIME */
            for (uint32_t k = 0; k < 64U; k++) {
                if (!have_ctrl_time[k] && !have_ts[k]) {
                    ts_hi[k] = d1;
                }
            }
            continue;
        }
        if (cls == QTG_CLASS_CONTROL && ev == QTG_EV_CTRL_BUFFER) {
            /* Buffer sequence metadata (QNX 8.0 CONTROL_BUFFER) */
            continue;
        }
        if (cls == QTG_CLASS_CONTROL && ev == QTG_EV_CTRL_BUFFER_END) {
            /* End-of-buffer sentinel (<hdr, ts, 0xe6e6e6e6, 0xe6e6e6e6>) */
            continue;
        }
        if (cls == QTG_CLASS_CONTROL && ev == QTG_EV_CTRL_DROPPED) {
            out_trace->dropped_buffer_events += (d1 > 0U) ? d1 : 1U;
            continue;
        }

        /* Reconstruct 64-bit cycle timestamp with per-CPU 32-bit wraparound protection */
        if (have_ts[cidx] && d0 < last_ts_lo[cidx] && (last_ts_lo[cidx] - d0) > 0x80000000U) {
            ts_hi[cidx]++;
        }
        last_ts_lo[cidx] = d0;
        have_ts[cidx] = true;
        uint64_t cycles = (((uint64_t)ts_hi[cidx]) << 32) | (uint64_t)d0;
        uint64_t ts_ns  = qtg_cycles_to_ns(cycles, out_trace->header.cycles_per_sec);

        if (st == QTG_STRUCT_S) {
            qtg_event_t item;
            memset(&item, 0, sizeof(item));
            item.timestamp_cycles = cycles;
            item.timestamp_ns = ts_ns;
            item.seq = seq_counter++;
            item.cpu = cpu;
            item.event_class = cls;
            item.event_id = ev;
            item.word_count = 2U;
            item.words[0] = d1;
            item.words[1] = d2;
            item.is_combine = false;
            if (qtg_trace_push(out_trace, &item) != 0) {
                if (errbuf && errlen) snprintf(errbuf, errlen, "out of memory");
                return -1;
            }
        } else if (st == QTG_STRUCT_CB) {
            qtg_combine_acc_t *acc = &combine[cpu & 63U];
            if (acc->active) {
                out_trace->incomplete_combines++;
                out_trace->parser_incomplete = true;
            }
            memset(acc, 0, sizeof(*acc));
            acc->active = true;
            acc->ev.timestamp_cycles = cycles;
            acc->ev.timestamp_ns = ts_ns;
            acc->ev.seq = seq_counter++;
            acc->ev.cpu = cpu;
            acc->ev.event_class = cls;
            acc->ev.event_id = ev;
            acc->ev.is_combine = true;
            acc->ev.words[0] = d1;
            acc->ev.words[1] = d2;
            acc->ev.word_count = 2U;
        } else if (st == QTG_STRUCT_CC) {
            qtg_combine_acc_t *acc = &combine[cpu & 63U];
            if (acc->active && acc->ev.event_class == cls && acc->ev.event_id == ev) {
                if (acc->ev.word_count < QTG_MAX_EVENT_WORDS) acc->ev.words[acc->ev.word_count++] = d1;
                else { out_trace->truncated_combine_words++; out_trace->parser_incomplete = true; }
                if (acc->ev.word_count < QTG_MAX_EVENT_WORDS) acc->ev.words[acc->ev.word_count++] = d2;
                else { out_trace->truncated_combine_words++; out_trace->parser_incomplete = true; }
            } else {
                if (acc->active) {
                    out_trace->incomplete_combines++;
                    acc->active = false;
                }
                out_trace->orphan_combines++;
                out_trace->parser_incomplete = true;
            }
        } else if (st == QTG_STRUCT_CE) {
            qtg_combine_acc_t *acc = &combine[cpu & 63U];
            if (acc->active && acc->ev.event_class == cls && acc->ev.event_id == ev) {
                if (acc->ev.word_count < QTG_MAX_EVENT_WORDS) acc->ev.words[acc->ev.word_count++] = d1;
                else { out_trace->truncated_combine_words++; out_trace->parser_incomplete = true; }
                if (acc->ev.word_count < QTG_MAX_EVENT_WORDS) acc->ev.words[acc->ev.word_count++] = d2;
                else { out_trace->truncated_combine_words++; out_trace->parser_incomplete = true; }
                if (qtg_trace_push(out_trace, &acc->ev) != 0) {
                    if (errbuf && errlen) snprintf(errbuf, errlen, "out of memory");
                    return -1;
                }
                out_trace->combine_events_reassembled++;
                acc->active = false;
            } else {
                if (acc->active) {
                    out_trace->incomplete_combines++;
                    acc->active = false;
                }
                out_trace->orphan_combines++;
                out_trace->parser_incomplete = true;
            }
        }
    }

    for (uint32_t k = 0; k < 64U; k++) {
        if (combine[k].active) {
            out_trace->incomplete_combines++;
            out_trace->parser_incomplete = true;
        }
    }

    /* Stable chronological sort across SMP per-CPU tracebuf_t buffers */
    if (out_trace->count > 1U) {
        /* Use exact same (timestamp_cycles, seq) predicate as qtg_cmp_event_ts_fn */
        bool unsorted = false;
        for (size_t i = 1U; i < out_trace->count; i++) {
            if (qtg_cmp_event_ts_fn(&out_trace->events[i], &out_trace->events[i - 1U]) < 0) {
                unsorted = true;
                break;
            }
        }
        if (unsorted) {
            qsort(out_trace->events, out_trace->count, sizeof(qtg_event_t), qtg_cmp_event_ts_fn);
        }
    }

    if (out_trace->parser_incomplete) {
        if (errbuf && errlen) {
            snprintf(errbuf, errlen,
                     "incomplete/malformed binary .kev (trailing_bytes=%llu, incomplete_combines=%u, "
                     "orphan_combines=%u, truncated_words=%u, invalid_clock_meta=%s)",
                     (unsigned long long)out_trace->trailing_bytes,
                     out_trace->incomplete_combines,
                     out_trace->orphan_combines,
                     out_trace->truncated_combine_words,
                     out_trace->invalid_clock_meta ? "true" : "false");
        }
        return -1;
    }

    return 0;
}

int qtg_kev_read_file(const char *path, qtg_trace_t *out_trace, char *errbuf, size_t errlen) {
    if (!path || !out_trace) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "invalid null path");
        return -1;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "cannot open '%s': %s", path, strerror(errno));
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "fseek failed");
        return -1;
    }
    long sz = ftell(fp);
    if (sz < 0 || (unsigned long)sz > 64UL * 1024UL * 1024UL) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "file size invalid or exceeds 64 MiB safety cap");
        return -1;
    }
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1U);
    if (!buf) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "malloc failed");
        return -1;
    }
    size_t nread = fread(buf, 1U, (size_t)sz, fp);
    int had_err = ferror(fp);
    fclose(fp);
    if (had_err || nread != (size_t)sz) {
        free(buf);
        if (errbuf && errlen) snprintf(errbuf, errlen, "short read or I/O error reading '%s'", path);
        return -1;
    }
    buf[nread] = 0U;

    int rc = qtg_kev_read_buffer(buf, nread, out_trace, errbuf, errlen);
    free(buf);
    return rc;
}

/* Parse standard QNX `traceprinter` key:value unsigned 32-bit integer strictly within [line, line+slen).
 * - Requires a WHITESPACE (or slice start) token boundary before `key`, so neither "ppid:"/"cpid:"/"
 *   "spid:" nor hyphen-prefixed look-alikes like "fake-pid:7" ever match a real "pid:" field.
 * - Rejects duplicate keys anywhere inside [line, line+slen) so conflicting/malformed repeats never hide.
 * - The value must start immediately after the colon with a base-16 "0x.." or a base-10 digit run
 *   (never ':' as in "tid::2"), must consume the whole token up to whitespace/EOL, and must fit uint32.
 * - Uses base 16 ONLY on explicit 0x/0X prefix (NEVER octal, so CPU:08/09 parse as 8/9!). */
static bool qtg_at_token_start(const char *s, size_t slen, size_t i) {
    if (i == 0U) return true;
    if (i >= slen) return false;
    return s[i - 1U] == ' ' || s[i - 1U] == '\t';
}

static const char *qtg_find_token_slice(const char *s, size_t slen, const char *key) {
    size_t klen = strlen(key);
    if (klen == 0U || klen > slen) return NULL;
    for (size_t i = 0; i + klen <= slen; i++) {
        if (memcmp(s + i, key, klen) == 0 && qtg_at_token_start(s, slen, i)) {
            return s + i;
        }
    }
    return NULL;
}

/* Split off the opaque `name:` payload FIRST: only a whole whitespace-delimited `name:` token starts
 * it, so identifiers such as "filename:" or "procname:" never truncate the structured fields. */
static const char *qtg_find_name_token(const char *s, size_t slen) {
    static const char name_key[] = "name:";
    size_t klen = sizeof(name_key) - 1U;
    if (slen < klen) return NULL;
    for (size_t i = 0U; i + klen <= slen; i++) {
        if (memcmp(s + i, name_key, klen) == 0 && qtg_at_token_start(s, slen, i)) {
            return s + i;
        }
    }
    return NULL;
}

static bool qtg_has_kv_key(const char *line, const char *key) {
    return qtg_find_token_slice(line, strlen(line), key) != NULL;
}

/* Parse optional uint32 key strictly within bounded slice [s, s+slen):
 * - 0 occurrences -> *present=false, returns true
 * - >=2 occurrences -> returns false (rejects duplicate/conflicting keys!)
 * - 1 occurrence -> validates strict base-10 / 0x-hex uint32, sets *out & *present=true. */
static bool qtg_parse_opt_u32_slice(const char *s, size_t slen, const char *key,
                                    uint32_t *out, bool *present) {
    size_t klen = strlen(key);
    if (present) *present = false;
    if (klen == 0U || klen > slen) return true;

    const char *match = NULL;
    for (size_t i = 0; i + klen <= slen; i++) {
        if (memcmp(s + i, key, klen) == 0 && qtg_at_token_start(s, slen, i)) {
            if (match != NULL) {
                return false; /* Duplicate key occurrence rejected fail-closed */
            }
            match = s + i;
        }
    }
    if (!match) return true;

    const char *end_slice = s + slen;
    const char *vp = match + klen;
    /* The value must begin IMMEDIATELY after the key's colon: "tid::2", "pid: 7" or "CPU:=" are all
     * malformed rather than silently re-anchored. */
    if (vp >= end_slice) return false;

    int base = 10;
    if ((size_t)(end_slice - vp) >= 2U && vp[0] == '0' && (vp[1] == 'x' || vp[1] == 'X')) {
        base = 16;
        vp += 2;
        if (vp >= end_slice || !isxdigit((unsigned char)*vp)) return false;
    } else if (!isdigit((unsigned char)*vp)) {
        return false;
    }

    const char *num_start = vp;
    while (vp < end_slice &&
           ((base == 16) ? isxdigit((unsigned char)*vp) : isdigit((unsigned char)*vp))) {
        vp++;
    }
    /* The numeric run must consume the ENTIRE token: only whitespace/EOL/slice end may follow,
     * so "pid:12abc", "pid:12-3" and similar trailing garbage fail closed. */
    if (vp < end_slice && *vp != ' ' && *vp != '\t' && *vp != '\r' && *vp != '\n') {
        return false;
    }
    size_t nlen = (size_t)(vp - num_start);
    if (nlen == 0U || nlen >= 32U) return false;
    char numbuf[32];
    memcpy(numbuf, num_start, nlen);
    numbuf[nlen] = '\0';

    errno = 0;
    char *endp = NULL;
    unsigned long val = strtoul(numbuf, &endp, base);
    if (errno != 0 || endp != numbuf + nlen || val > UINT32_MAX) {
        return false;
    }
    if (out) *out = (uint32_t)val;
    if (present) *present = true;
    return true;
}

static bool qtg_parse_opt_u32(const char *line, const char *key, uint32_t *out, bool *present) {
    return qtg_parse_opt_u32_slice(line, strlen(line), key, out, present);
}

/* Strict whole-value check used by the event-line tokenizer: digits only, or 0x/0X + hex digits. */
static bool qtg_value_is_strict_uint_text(const char *v, size_t vlen, bool allow_hex) {
    if (vlen == 0U) return false;
    size_t i = 0U;
    if (allow_hex && vlen >= 3U && v[0] == '0' && (v[1] == 'x' || v[1] == 'X')) {
        i = 2U;
        for (; i < vlen; i++) {
            if (!isxdigit((unsigned char)v[i])) return false;
        }
        return true;
    }
    for (; i < vlen; i++) {
        if (!isdigit((unsigned char)v[i])) return false;
    }
    return true;
}

/* Fields QNX traceprinter prints as unsigned numbers. Their values are strictly numeric even when the
 * current event type does not consume them, so junk like "pid:12abc" can never ride along unnoticed. */
static bool qtg_key_is_numeric_field(const char *key) {
    static const char *const keys[] = {
        "t", "CPU", "pid", "ppid", "tid", "stid", "spid", "cpid", "ctid",
        "prio", "priority", "rcvid", "chid", "scoid", "coid", "count",
        "msb", "lsb", "lsb(offset)", "code", "value"
    };
    for (size_t i = 0U; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (strcmp(key, keys[i]) == 0) return true;
    }
    return false;
}

/* "fake-pid:7" is well-formed but its hyphen suffix collides with the real required "pid:" field.
 * Since parsing now needs a whitespace boundary, such decoys are inert -- reject them outright so a
 * line that carries them is never accepted as a genuine QNX record. */
static bool qtg_key_suffix_collides(const char *key) {
    for (const char *dash = strchr(key, '-'); dash; dash = strchr(dash + 1, '-')) {
        if (qtg_key_is_numeric_field(dash + 1) || strcmp(dash + 1, "name") == 0) {
            return true;
        }
    }
    return false;
}

typedef struct qtg_ev_token_scan {
    uint32_t t_count;
    uint32_t cpu_count;
} qtg_ev_token_scan_t;

/* Validate every whitespace-delimited key:value token in the structured (pre-`name:`) part of an event
 * line. Rejects '::' delimiters ("tid::2"), empty keys/values ("... CONTROL :", "pid:"), hyphen-prefixed
 * decoy keys ("fake-pid:7"), malformed key characters and non-numeric known numeric fields. Counts any
 * repeated t:/CPU: tokens so the caller can reject duplicate or conflicting timestamps/CPU fields. */
static bool qtg_validate_event_tokens(const char *s, size_t slen, qtg_ev_token_scan_t *scan) {
    size_t i = 0U;
    while (i < slen) {
        while (i < slen && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
        if (i >= slen) break;
        size_t ts = i;
        while (i < slen && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') i++;
        size_t tl = i - ts;
        const char *tok = s + ts;

        for (size_t k = 0U; k + 1U < tl; k++) {
            if (tok[k] == ':' && tok[k + 1U] == ':') return false;
        }
        size_t colon = tl;
        for (size_t k = 0U; k < tl; k++) {
            if (tok[k] == ':') { colon = k; break; }
        }
        if (colon == 0U || colon >= tl) return false;
        if (!((tok[0] >= 'A' && tok[0] <= 'Z') || (tok[0] >= 'a' && tok[0] <= 'z') || tok[0] == '_')) {
            return false;
        }
        for (size_t k = 1U; k < colon; k++) {
            char c = tok[k];
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '_' || c == '(' || c == ')' || c == '.' || c == '-';
            if (!ok) return false;
        }
        if (colon + 1U >= tl) return false;                  /* Empty value: "pid:" */
        if (tok[colon + 1U] == ':') return false;            /* Double colon: "tid::2" */
        char key[64];
        if (colon >= sizeof(key)) return false;
        memcpy(key, tok, colon);
        key[colon] = '\0';
        if (qtg_key_suffix_collides(key)) return false;
        const char *val = tok + colon + 1U;
        size_t vlen = tl - colon - 1U;
        if (strcmp(key, "t") == 0) {
            scan->t_count++;
            if (!qtg_value_is_strict_uint_text(val, vlen, true)) return false;
        } else if (strcmp(key, "CPU") == 0) {
            scan->cpu_count++;
            if (!qtg_value_is_strict_uint_text(val, vlen, false)) return false;
        } else if (qtg_key_is_numeric_field(key)) {
            if (!qtg_value_is_strict_uint_text(val, vlen, true)) return false;
        }
    }
    return true;
}

static void qtg_pack_name_words(const char *name_str, bool le, uint32_t *dst_words, uint32_t *word_count_io) {
    char nbuf[64];
    qtg_trim_copy(nbuf, sizeof(nbuf), name_str, strlen(name_str));
    size_t nlen = strlen(nbuf);
    size_t nwords = (nlen + 4U) / 4U;
    if (*word_count_io + nwords > QTG_MAX_EVENT_WORDS) nwords = QTG_MAX_EVENT_WORDS - *word_count_io;
    memset(&dst_words[*word_count_io], 0, nwords * sizeof(uint32_t));
    for (size_t k = 0; k < nlen && (*word_count_io + (k / 4U)) < QTG_MAX_EVENT_WORDS; k++) {
        uint32_t shift = le ? (uint32_t)((k % 4U) * 8U) : (uint32_t)((3U - (k % 4U)) * 8U);
        dst_words[*word_count_io + (k / 4U)] |= ((uint32_t)(uint8_t)nbuf[k]) << shift;
    }
    *word_count_io = (uint32_t)(*word_count_io + nwords);
}

typedef struct qtg_tp_ts_state {
    uint32_t ts_hi[64];
    uint32_t last_ts_lo[64];
    bool     has_msb[64];
    bool     have_ts[64];
} qtg_tp_ts_state_t;

static bool qtg_is_exact_token(const char *s, const char *tok) {
    size_t n = strlen(tok);
    return strncmp(s, tok, n) == 0 && (s[n] == '\0' || s[n] == ' ' || s[n] == '\t' || s[n] == ':' || s[n] == '\r' || s[n] == '\n');
}

/* Parse standard QNX `traceprinter -n` plain-text output into qtg_trace_t.
 * Note: requires single-line `traceprinter -n` event records (strict validation fails closed on
 * malformed timestamps, missing required IDs, or unrecognized control/drop formats). */
static int qtg_traceprinter_parse_line(const char *line, qtg_trace_t *out_trace,
                                       uint64_t *seq_counter, qtg_hdr_parse_state_t *hdr_st,
                                       qtg_tp_ts_state_t *ts_st, bool *saw_recognized,
                                       char *errbuf, size_t errlen) {
    /* Parse header metadata lines (KEY:: VALUE), skipping leading whitespace used by real QNX traceprinter */
    const char *lp = line;
    while (*lp == ' ' || *lp == '\t') lp++;
    if (*lp == '\0' || *lp == '\r' || *lp == '\n' || *lp == '#') {
        return 0;
    }
    const char *sep = strstr(lp, "::");
    if (sep && strncmp(lp, "TRACE_", 6) == 0) {
        char key[64], val[256];
        qtg_trim_copy(key, sizeof(key), lp, (size_t)(sep - lp));
        qtg_trim_copy(val, sizeof(val), sep + 2, strlen(sep + 2));
        /* Only a supported TRACE_* key with a valid '::' delimiter AND a value this codec accepts
         * counts as a recognized record: "TRACE_BOGUS::1" is ignored and marks nothing. */
        if (!qtg_is_supported_header_key(key)) return 0;
        qtg_apply_header_kv(&out_trace->header, key, val, hdr_st);
        if (saw_recognized && !hdr_st->bad_meta) *saw_recognized = true;
        return 0;
    }
    /* Event lines MUST start with t:0x... CPU:XX <CLASS> :<EVENT> ... */
    bool starts_hex_ts = (strncmp(lp, "t:0x", 4) == 0 || strncmp(lp, "t:0X", 4) == 0);
    if (!starts_hex_ts) {
        if (strncmp(lp, "t:", 2) == 0 || qtg_has_kv_key(lp, "CPU:")) {
            out_trace->parser_incomplete = true;
            if (errbuf && errlen) snprintf(errbuf, errlen, "malformed traceprinter event timestamp prefix");
            return -1;
        }
        /* Standalone non-comment drop summary lines ONLY for exact drop tokens (never generic CONTROL prefix) */
        if (qtg_is_exact_token(lp, "BUFFER_DROP") ||
            qtg_is_exact_token(lp, "MISSED_EVENT") ||
            qtg_is_exact_token(lp, "DROPPED")) {
            uint32_t cnt = 1U;
            bool has_cnt = false;
            if (!qtg_parse_opt_u32(lp, "count:", &cnt, &has_cnt) || (has_cnt && cnt == 0U)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "malformed count in traceprinter drop summary");
                return -1;
            }
            out_trace->dropped_buffer_events += cnt;
            if (saw_recognized) *saw_recognized = true;
        }
        return 0;
    }
    const char *tp = lp;
    /* Strict hex timestamp parse (fail closed on malformed t:0x... tokens!) */
    const char *hex_start = tp + 4;
    if (!isxdigit((unsigned char)*hex_start)) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "malformed hex timestamp in traceprinter line");
        return -1;
    }
    errno = 0;
    char *ts_end = NULL;
    unsigned long long raw_cycles = strtoull(tp + 2, &ts_end, 16);
    if (errno != 0 || ts_end == tp + 2 || (*ts_end != ' ' && *ts_end != '\t')) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "malformed/overflow hex timestamp in traceprinter line");
        return -1;
    }
    /* Parse expected CPU:<0..63> token immediately after timestamp whitespace in one pass */
    const char *cp = ts_end;
    while (*cp == ' ' || *cp == '\t') cp++;
    if (strncmp(cp, "CPU:", 4) != 0) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "missing CPU: token immediately after timestamp in traceprinter line");
        return -1;
    }
    const char *cpu_vp = cp + 4;
    while (*cpu_vp == ' ' || *cpu_vp == '\t') cpu_vp++;
    if (!isdigit((unsigned char)*cpu_vp)) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "invalid non-decimal CPU field in traceprinter event line");
        return -1;
    }
    errno = 0;
    char *cpu_end = NULL;
    unsigned long cpu_ul = strtoul(cpu_vp, &cpu_end, 10);
    if (errno != 0 || cpu_end == cpu_vp || cpu_ul >= 64UL || (*cpu_end != ' ' && *cpu_end != '\t')) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "invalid/out-of-range CPU field (must be decimal 0..63) in traceprinter event line");
        return -1;
    }
    uint32_t cidx = (uint32_t)cpu_ul;

    /* Structurally parse <CLASS> :<EVENT> right after consumed CPU token so process names containing
     * keywords like "DROPPED" or "SND_MESSAGE" never spoof record types! */
    const char *p = cpu_end;
    while (*p == ' ' || *p == '\t') p++;
    char cls_tok[32] = {0};
    size_t clen = 0U;
    while (*p && *p != ' ' && *p != '\t' && *p != ':' && *p != '\r' && *p != '\n') {
        if (clen + 1U < sizeof(cls_tok)) cls_tok[clen++] = *p;
        p++;
    }
    cls_tok[clen] = '\0';
    if (clen == 0U) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "missing event class token in traceprinter line");
        return -1;
    }
    for (size_t k = 0U; k < clen; k++) {
        char c = cls_tok[k];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_')) {
            out_trace->parser_incomplete = true;
            if (errbuf && errlen) snprintf(errbuf, errlen, "malformed event class token in traceprinter line");
            return -1;
        }
    }
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "malformed traceprinter event class/subtype separator");
        return -1;
    }
    p++;
    while (*p == ' ' || *p == '\t') p++;
    char ev_tok[48] = {0};
    size_t elen = 0U;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        if (elen + 1U < sizeof(ev_tok)) ev_tok[elen++] = *p;
        p++;
    }
    ev_tok[elen] = '\0';
    if (elen == 0U) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "missing event subtype token in traceprinter line");
        return -1;
    }
    /* Native traceprinter uses free-form payloads for these unconsumed records,
     * including CALL/number, C array indices, and "sequence = ..." text.
     * Never count them as parsed evidence or apply the IPC field grammar. */
    if (strcmp(cls_tok, "KER_CALL") == 0 || strcmp(cls_tok, "KER_EXIT") == 0 ||
        strcmp(cls_tok, "INTERRUPT") == 0 || strcmp(cls_tok, "SYSTEM") == 0 ||
        strcmp(cls_tok, "USREVENT") == 0 ||
        (strcmp(cls_tok, "CONTROL") == 0 &&
         (strcmp(ev_tok, "BUFFER") == 0 || strcmp(ev_tok, "BUFFER_END") == 0)) ||
        (strcmp(cls_tok, "COMM") == 0 && strcmp(ev_tok, "SIGNAL") == 0)) return 0;
    for (size_t k = 0U; k < elen; k++) {
        char c = ev_tok[k];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
            out_trace->parser_incomplete = true;
            if (errbuf && errlen) snprintf(errbuf, errlen, "malformed event subtype token in traceprinter line");
            return -1;
        }
    }
    const char *rest = p;
    size_t rest_len = strlen(rest);
    /* The opaque `name:` payload is split off FIRST so pid:/tid:-looking text inside a process name is
     * never parsed as a structured field. Everything before it is validated token by token. */
    const char *name_pos = qtg_find_name_token(rest, rest_len);
    size_t kv_len = name_pos ? (size_t)(name_pos - rest) : rest_len;
    qtg_ev_token_scan_t tok_scan;
    memset(&tok_scan, 0, sizeof(tok_scan));
    if (!qtg_validate_event_tokens(rest, kv_len, &tok_scan)) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "malformed key:value token in traceprinter %s %s", cls_tok, ev_tok);
        return -1;
    }
    /* Exactly one t: timestamp and one CPU: token per line: repeats (or "CPU:0 ... CPU:1") are conflicts. */
    if (tok_scan.t_count != 0U || tok_scan.cpu_count != 0U) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "duplicate/conflicting t: or CPU: token in traceprinter event line");
        return -1;
    }

    /* Recognize CONTROL :TIME msb and exact CONTROL drop record types */
    if (strcmp(cls_tok, "CONTROL") == 0) {
        if (strcmp(ev_tok, "TIME") == 0) {
            uint32_t msb = 0U, lsb1 = 0U, lsb2 = 0U;
            bool got_msb = false, got_lsb1 = false, got_lsb2 = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "msb:", &msb, &got_msb) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "lsb(offset):", &lsb1, &got_lsb1) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "lsb:", &lsb2, &got_lsb2) ||
                (got_lsb1 && got_lsb2)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "malformed or conflicting msb/lsb field in CONTROL :TIME");
                return -1;
            }
            bool got_lsb = got_lsb1 || got_lsb2;
            uint32_t lsb = got_lsb1 ? lsb1 : lsb2;
            if (got_msb) {
                ts_st->ts_hi[cidx] = msb;
                ts_st->has_msb[cidx] = true;
                /* Anchor low-32 reference at this CONTROL :TIME record so the next event after
                 * an explicit msb update never double-increments ts_hi via implicit wraparound. */
                ts_st->last_ts_lo[cidx] = got_lsb ? lsb : (uint32_t)(raw_cycles & 0xFFFFFFFFULL);
                ts_st->have_ts[cidx] = true;
            } else if (got_lsb) {
                ts_st->last_ts_lo[cidx] = lsb;
                ts_st->have_ts[cidx] = true;
            }
            if (saw_recognized) *saw_recognized = true;
            return 0;
        }
        if (strcmp(ev_tok, "BUFFER_DROP") == 0 || strcmp(ev_tok, "DROPPED") == 0 ||
            strcmp(ev_tok, "MISSED_EVENT") == 0) {
            uint32_t cnt = 1U;
            bool has_cnt = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "count:", &cnt, &has_cnt) || (has_cnt && cnt == 0U)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "malformed count in CONTROL drop event");
                return -1;
            }
            out_trace->dropped_buffer_events += cnt;
            if (saw_recognized) *saw_recognized = true;
        }
        return 0;
    }

    /* Compose 64-bit cycle timestamp: if input carries 32-bit low timestamps (<= 0xFFFFFFFF),
     * apply per-CPU CONTROL :TIME msb and 32-bit wraparound carry; if input already carries full
     * >32-bit QNX traceprinter timestamps (e.g. 0x6377f8e686b), preserve all 64 bits verbatim. */
    uint64_t cycles = (uint64_t)raw_cycles;
    if (cycles <= 0xFFFFFFFFULL) {
        uint32_t lo = (uint32_t)cycles;
        if (ts_st->have_ts[cidx] && lo < ts_st->last_ts_lo[cidx] &&
            (ts_st->last_ts_lo[cidx] - lo) > 0x80000000U) {
            ts_st->ts_hi[cidx]++;
            ts_st->has_msb[cidx] = true;
        }
        ts_st->last_ts_lo[cidx] = lo;
        ts_st->have_ts[cidx] = true;
        if (ts_st->has_msb[cidx]) {
            cycles = (((uint64_t)ts_st->ts_hi[cidx]) << 32) | (uint64_t)lo;
        }
    } else {
        ts_st->ts_hi[cidx] = (uint32_t)(cycles >> 32);
        ts_st->last_ts_lo[cidx] = (uint32_t)(cycles & 0xFFFFFFFFULL);
        ts_st->has_msb[cidx] = true;
        ts_st->have_ts[cidx] = true;
    }

    qtg_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_cycles = cycles;
    ev.timestamp_ns = qtg_cycles_to_ns(cycles, out_trace->header.cycles_per_sec);
    ev.seq = (*seq_counter)++;
    ev.cpu = cidx;

    uint32_t pid = 0, tid = 0, prio = 0, rcvid = 0, chid = 0, scoid = 0, spid = 0, stid = 0;
    if (strcmp(cls_tok, "COMM") == 0) {
        ev.event_class = QTG_CLASS_COMM;
        if (strcmp(ev_tok, "SND_MESSAGE") == 0) {
            ev.event_id = QTG_COMM_SMSG;
            bool has_rcvid = false, has_chid = false, has_spid = false, has_cpid = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "rcvid:", &rcvid, &has_rcvid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "chid:", &chid, &has_chid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "pid:", &spid, &has_spid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "cpid:", &pid, &has_cpid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "ctid:", &tid, NULL) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "stid:", &stid, NULL) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "prio:", &prio, NULL)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "SND_MESSAGE has malformed numeric field");
                return -1;
            }
            if (!has_spid || (!has_cpid && !has_rcvid)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "SND_MESSAGE requires pid and either cpid (6-word) or rcvid (native 2-word)");
                return -1;
            }
            if (has_cpid) {
                /* Extended 6-word CHID format: NEVER substitute rcvid into chid slot! */
                ev.is_combine = true;
                ev.words[0] = has_chid ? chid : 0U;
                ev.words[1] = spid;
                ev.words[2] = pid;
                ev.words[3] = tid;
                ev.words[4] = stid;
                ev.words[5] = prio;
                ev.word_count = 6U;
            } else {
                /* Native 2-word QNX format: strictly w0=rcvid, w1=server_pid (never place chid in rcvid slot!) */
                ev.is_combine = false;
                ev.words[0] = rcvid;
                ev.words[1] = spid;
                ev.word_count = 2U;
            }
        } else if (strcmp(ev_tok, "REC_MESSAGE") == 0) {
            ev.event_id = QTG_COMM_RMSG;
            bool has_rcvid = false, has_pid = false, has_spid = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "rcvid:", &rcvid, &has_rcvid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "pid:", &pid, &has_pid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "spid:", &spid, &has_spid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "stid:", &stid, NULL) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "ctid:", &tid, NULL) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "chid:", &chid, NULL)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "REC_MESSAGE has malformed numeric field");
                return -1;
            }
            if (!has_rcvid || !has_pid) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "REC_MESSAGE missing required rcvid/pid field");
                return -1;
            }
            ev.words[0] = rcvid;
            ev.words[1] = pid;
            ev.words[2] = spid;
            ev.words[3] = stid;
            ev.words[4] = tid;
            ev.words[5] = chid;
            ev.is_combine = has_spid;
            ev.word_count = has_spid ? 6U : 2U;
        } else if (strcmp(ev_tok, "REPLY_MESSAGE") == 0 || strcmp(ev_tok, "MSG_ERROR") == 0) {
            ev.event_id = (strcmp(ev_tok, "MSG_ERROR") == 0) ? QTG_COMM_ERROR : QTG_COMM_REPLY;
            bool has_tid = false, has_pid = false, has_spid = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "tid:", &tid, &has_tid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "pid:", &pid, &has_pid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "spid:", &spid, &has_spid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "stid:", &stid, NULL) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "chid:", &chid, NULL)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "%s has malformed numeric field", ev_tok);
                return -1;
            }
            if (!has_tid || !has_pid) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "%s missing required tid/pid field", ev_tok);
                return -1;
            }
            ev.words[0] = tid;
            ev.words[1] = pid;
            ev.words[2] = spid;
            ev.words[3] = stid;
            ev.words[4] = chid;
            ev.is_combine = has_spid;
            ev.word_count = has_spid ? 5U : 2U;
        } else if (strcmp(ev_tok, "SND_PULSE") == 0 ||
                   strcmp(ev_tok, "SND_PULSE_UN") == 0 ||
                   strcmp(ev_tok, "SND_PULSE_EXE") == 0 ||
                   strcmp(ev_tok, "SND_PULSE_DIS") == 0 ||
                   strcmp(ev_tok, "SND_PULSE_DEA") == 0 ||
                   strcmp(ev_tok, "SND_PULSE_QUN") == 0) {
            if (strcmp(ev_tok, "SND_PULSE_UN") == 0) ev.event_id = QTG_COMM_SPULSE_UN;
            else if (strcmp(ev_tok, "SND_PULSE_EXE") == 0) ev.event_id = QTG_COMM_SPULSE_EXE;
            else if (strcmp(ev_tok, "SND_PULSE_DIS") == 0) ev.event_id = QTG_COMM_SPULSE_DIS;
            else if (strcmp(ev_tok, "SND_PULSE_DEA") == 0) ev.event_id = QTG_COMM_SPULSE_DEA;
            else if (strcmp(ev_tok, "SND_PULSE_QUN") == 0) ev.event_id = QTG_COMM_SPULSE_QUN;
            else ev.event_id = QTG_COMM_SPULSE;
            bool has_scoid = false, has_chid = false, has_pid = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "scoid:", &scoid, &has_scoid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "chid:", &chid, &has_chid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "pid:", &pid, &has_pid)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "%s has malformed numeric field", ev_tok);
                return -1;
            }
            if (!has_pid || (!has_scoid && !has_chid)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "%s missing required pid/scoid field", ev_tok);
                return -1;
            }
            ev.words[0] = has_chid ? chid : scoid;
            ev.words[1] = pid;
            ev.word_count = 2U;
        } else if (strcmp(ev_tok, "REC_PULSE") == 0) {
            ev.event_id = QTG_COMM_RPULSE;
            bool has_scoid = false, has_chid = false, has_pid = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "scoid:", &scoid, &has_scoid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "chid:", &chid, &has_chid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "pid:", &pid, &has_pid)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "REC_PULSE has malformed numeric field");
                return -1;
            }
            if (!has_pid || (!has_scoid && !has_chid)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "REC_PULSE missing required pid/scoid field");
                return -1;
            }
            ev.words[0] = has_chid ? chid : scoid;
            ev.words[1] = pid;
            ev.word_count = 2U;
        } else {
            return 0;
        }
    } else if (strcmp(cls_tok, "THREAD") == 0 || strcmp(cls_tok, "PROCESS") == 0 || strcmp(cls_tok, "PR_TH") == 0) {
        ev.event_class = QTG_CLASS_PR_TH;
        if (strcmp(ev_tok, "THRUNNING") == 0 || strcmp(ev_tok, "THREADY") == 0 ||
            strcmp(ev_tok, "THSEND") == 0 || strcmp(ev_tok, "THRECEIVE") == 0 ||
            strcmp(ev_tok, "THREPLY") == 0 || strcmp(ev_tok, "THMUTEX") == 0 ||
            strcmp(ev_tok, "THDEAD") == 0) {
            if (strcmp(ev_tok, "THRUNNING") == 0) ev.event_id = QTG_TH_RUNNING;
            else if (strcmp(ev_tok, "THREADY") == 0) ev.event_id = QTG_TH_READY;
            else if (strcmp(ev_tok, "THSEND") == 0) ev.event_id = QTG_TH_SEND;
            else if (strcmp(ev_tok, "THRECEIVE") == 0) ev.event_id = QTG_TH_RECEIVE;
            else if (strcmp(ev_tok, "THREPLY") == 0) ev.event_id = QTG_TH_REPLY;
            else if (strcmp(ev_tok, "THDEAD") == 0) ev.event_id = QTG_TH_DEAD;
            else ev.event_id = QTG_TH_MUTEX;
            uint32_t prio1 = 0U, prio2 = 0U;
            bool has_pid = false, has_tid = false, has_prio1 = false, has_prio2 = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "pid:", &pid, &has_pid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "tid:", &tid, &has_tid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "priority:", &prio1, &has_prio1) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "prio:", &prio2, &has_prio2) ||
                (has_prio1 && has_prio2)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "%s has malformed or conflicting numeric field", ev_tok);
                return -1;
            }
            if (!has_pid || !has_tid) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "%s missing required pid/tid field", ev_tok);
                return -1;
            }
            bool has_prio = has_prio1 || has_prio2;
            prio = has_prio1 ? prio1 : prio2;
            ev.words[0] = pid;
            ev.words[1] = tid;
            if (has_prio) {
                ev.words[2] = prio;
                ev.word_count = 3U;
            } else {
                ev.word_count = 2U;
            }
        } else if (strcmp(ev_tok, "PROCCREATE_NAME") == 0) {
            ev.event_id = QTG_PR_TH_CREATE_P_NAME;
            uint32_t ppid = 0;
            bool has_pid = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "ppid:", &ppid, NULL) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "pid:", &pid, &has_pid)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "PROCCREATE_NAME has malformed numeric field");
                return -1;
            }
            if (!has_pid) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "PROCCREATE_NAME missing required pid field");
                return -1;
            }
            ev.words[0] = ppid;
            ev.words[1] = pid;
            ev.word_count = 2U;
            if (name_pos) {
                const char *np = name_pos + 5;
                while (*np == ' ') np++;
                qtg_pack_name_words(np, out_trace->header.little_endian, ev.words, &ev.word_count);
            }
        } else if (strcmp(ev_tok, "PROCTHREAD_NAME") == 0) {
            ev.event_id = QTG_PR_TH_NAME_T;
            bool has_pid = false, has_tid = false;
            if (!qtg_parse_opt_u32_slice(rest, kv_len, "pid:", &pid, &has_pid) ||
                !qtg_parse_opt_u32_slice(rest, kv_len, "tid:", &tid, &has_tid)) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "PROCTHREAD_NAME has malformed numeric field");
                return -1;
            }
            if (!has_pid || !has_tid) {
                out_trace->parser_incomplete = true;
                if (errbuf && errlen) snprintf(errbuf, errlen, "PROCTHREAD_NAME missing required pid/tid field");
                return -1;
            }
            ev.words[0] = pid;
            ev.words[1] = tid;
            ev.word_count = 2U;
            if (name_pos) {
                const char *np = name_pos + 5;
                while (*np == ' ') np++;
                qtg_pack_name_words(np, out_trace->header.little_endian, ev.words, &ev.word_count);
            }
        } else {
            return 0;
        }
    } else {
        return 0;
    }
    if (saw_recognized) *saw_recognized = true;
    if (qtg_trace_push(out_trace, &ev) != 0) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "out of memory");
        return -1;
    }
    return 0;
}

static void qtg_trace_sort_chronological(qtg_trace_t *tr) {
    if (!tr || tr->count <= 1U) return;
    bool unsorted = false;
    for (size_t i = 1U; i < tr->count; i++) {
        if (qtg_cmp_event_ts_fn(&tr->events[i], &tr->events[i - 1U]) < 0) {
            unsorted = true;
            break;
        }
    }
    if (unsorted) {
        qsort(tr->events, tr->count, sizeof(qtg_event_t), qtg_cmp_event_ts_fn);
    }
}

int qtg_traceprinter_read_buffer(const char *buf, size_t len, qtg_trace_t *out_trace, char *errbuf, size_t errlen) {
    if (!buf || !out_trace) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "invalid null argument");
        return -1;
    }
    qtg_trace_free(out_trace);
    qtg_trace_init(out_trace);

    if (len > 0U && memchr(buf, '\0', len) != NULL) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "embedded NUL byte in traceprinter text input");
        return -1;
    }

    qtg_hdr_parse_state_t hdr_st;
    memset(&hdr_st, 0, sizeof(hdr_st));
    qtg_tp_ts_state_t ts_st;
    memset(&ts_st, 0, sizeof(ts_st));
    bool saw_recognized = false;
    uint64_t seq_counter = 0ULL;
    size_t pos = 0U;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (pos < len && buf[pos] == '\n') pos++;
        char line[1024];
        if (llen >= sizeof(line)) {
            out_trace->parser_incomplete = true;
            if (errbuf && errlen) snprintf(errbuf, errlen, "oversized traceprinter line (%zu bytes >= %zu limit)", llen, sizeof(line));
            return -1;
        }
        memcpy(line, buf + start, llen);
        line[llen] = '\0';
        if (qtg_traceprinter_parse_line(line, out_trace, &seq_counter, &hdr_st, &ts_st, &saw_recognized, errbuf, errlen) != 0) {
            return -1;
        }
    }
    if (!saw_recognized) {
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "unrecognized traceprinter text input (no valid header or event lines)");
        return -1;
    }
    if (hdr_st.bad_meta || (hdr_st.saw_cps && !hdr_st.cps_valid) ||
        (out_trace->count > 0U && !hdr_st.cps_valid)) {
        out_trace->invalid_clock_meta = true;
        out_trace->parser_incomplete = true;
        if (errbuf && errlen) snprintf(errbuf, errlen, "missing or invalid traceprinter clock metadata (TRACE_CYCLES_PER_SEC required for cycle timestamps)");
        return -1;
    }
    for (size_t i = 0U; i < out_trace->count; i++) {
        out_trace->events[i].timestamp_ns = qtg_cycles_to_ns(out_trace->events[i].timestamp_cycles, out_trace->header.cycles_per_sec);
    }
    qtg_trace_sort_chronological(out_trace);
    return 0;
}

int qtg_traceprinter_read_file(const char *path, qtg_trace_t *out_trace, char *errbuf, size_t errlen) {
    if (!path || !out_trace) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "invalid null path");
        return -1;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "cannot open '%s': %s", path, strerror(errno));
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "fseek failed");
        return -1;
    }
    long sz = ftell(fp);
    if (sz < 0 || (unsigned long)sz > 64UL * 1024UL * 1024UL) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "file size invalid or exceeds 64 MiB safety cap");
        return -1;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1U);
    if (!buf) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "malloc failed");
        return -1;
    }
    size_t nread = fread(buf, 1U, (size_t)sz, fp);
    int had_err = ferror(fp);
    fclose(fp);
    if (had_err || nread != (size_t)sz) {
        free(buf);
        if (errbuf && errlen) snprintf(errbuf, errlen, "short read or I/O error reading '%s'", path);
        return -1;
    }
    buf[nread] = '\0';
    int rc = qtg_traceprinter_read_buffer(buf, nread, out_trace, errbuf, errlen);
    free(buf);
    return rc;
}

#define QTG_MAX_TRACE_INPUT_BYTES (64UL * 1024UL * 1024UL)

/* Read an entire input file in ONE pass into a single bounded heap buffer. The 64 MiB cap is enforced
 * while reading, so pipes/devices and oversized regular files are rejected cleanly instead of
 * truncated, and the caller classifies the content after the whole file is in memory. */
static int qtg_read_bounded_file(const char *path, uint8_t **out_buf, size_t *out_len,
                                 char *errbuf, size_t errlen) {
    if (!path || !out_buf || !out_len) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "invalid null path");
        return -1;
    }
    *out_buf = NULL;
    *out_len = 0U;
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "cannot open '%s': %s", path, strerror(errno));
        return -1;
    }
    size_t cap = 64U * 1024U;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        fclose(fp);
        if (errbuf && errlen) snprintf(errbuf, errlen, "malloc failed");
        return -1;
    }
    size_t len = 0U;
    for (;;) {
        if (len == cap) {
            if (cap > QTG_MAX_TRACE_INPUT_BYTES) {
                free(buf);
                fclose(fp);
                if (errbuf && errlen) snprintf(errbuf, errlen, "file size exceeds 64 MiB safety cap");
                return -1;
            }
            /* Allow exactly one byte past the cap so an oversized file is detected, never truncated. */
            size_t next_cap = (cap > (QTG_MAX_TRACE_INPUT_BYTES / 2U)) ? (QTG_MAX_TRACE_INPUT_BYTES + 1U)
                                                                      : (cap * 2U);
            uint8_t *grown = (uint8_t *)realloc(buf, next_cap);
            if (!grown) {
                free(buf);
                fclose(fp);
                if (errbuf && errlen) snprintf(errbuf, errlen, "out of memory");
                return -1;
            }
            buf = grown;
            cap = next_cap;
        }
        size_t got = fread(buf + len, 1U, cap - len, fp);
        len += got;
        if (got == 0U) {
            if (ferror(fp)) {
                free(buf);
                fclose(fp);
                if (errbuf && errlen) snprintf(errbuf, errlen, "I/O error reading '%s'", path);
                return -1;
            }
            break; /* EOF */
        }
    }
    fclose(fp);
    *out_buf = buf;
    *out_len = len;
    return 0;
}

/* Content classification for the auto loader. Genuine .kev framing is either NUL-bearing binary or
 * carries a line-anchored TRACE_HEADER_BEGIN marker (even when damaged/truncated later); plain
 * traceprinter text is NUL-free and never contains that framing marker. */
static bool qtg_buffer_looks_binary(const uint8_t *buf, size_t len) {
    if (!buf || len == 0U) return false;
    if (memchr(buf, 0, len) != NULL) return true;
    static const char magic[] = "TRACE_HEADER_BEGIN";
    size_t mlen = sizeof(magic) - 1U;
    if (len < mlen) return false;
    for (size_t i = 0U; i + mlen <= len; i++) {
        if ((i == 0U || buf[i - 1U] == '\n') && memcmp(buf + i, magic, mlen) == 0) {
            return true;
        }
    }
    return false;
}

int qtg_trace_read_auto_file(const char *path, qtg_trace_t *out_trace, char *errbuf, size_t errlen) {
    if (!path || !out_trace) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "invalid null path");
        return -1;
    }
    uint8_t *buf = NULL;
    size_t len = 0U;
    if (qtg_read_bounded_file(path, &buf, &len, errbuf, errlen) != 0) {
        return -1;
    }
    int rc;
    if (qtg_buffer_looks_binary(buf, len)) {
        /* Recognized binary framing commits to the .kev codec: a binary parse failure is TERMINAL and
         * never falls back to the text reader, under ANY filename or extension. */
        rc = qtg_kev_read_buffer(buf, len, out_trace, errbuf, errlen);
    } else {
        rc = qtg_traceprinter_read_buffer((const char *)buf, len, out_trace, errbuf, errlen);
    }
    free(buf);
    return rc;
}

static int qtg_writer_emit_slot(qtg_kev_writer_t *w, uint32_t hdr, uint32_t d0, uint32_t d1, uint32_t d2) {
    uint8_t slot[16];
    qtg_write_u32(slot + 0U,  hdr, w->header.little_endian);
    qtg_write_u32(slot + 4U,  d0,  w->header.little_endian);
    qtg_write_u32(slot + 8U,  d1,  w->header.little_endian);
    qtg_write_u32(slot + 12U, d2,  w->header.little_endian);
    if (fwrite(slot, 1U, sizeof(slot), w->fp) != sizeof(slot)) {
        return -1;
    }
    w->slots_written++;
    return 0;
}

static int qtg_writer_sync_time(qtg_kev_writer_t *w, uint32_t cpu, uint64_t cycles) {
    uint32_t cidx = cpu & 63U;
    uint32_t hi = (uint32_t)(cycles >> 32);
    uint32_t lo = (uint32_t)(cycles & 0xFFFFFFFFULL);
    if (!w->has_ts[cidx] || hi != w->last_ts_hi[cidx]) {
        uint32_t chdr = QTG_HDR_MAKE(QTG_STRUCT_S, cpu, QTG_CLASS_CONTROL, QTG_EV_CTRL_TIME);
        if (qtg_writer_emit_slot(w, chdr, lo, hi, 0U) != 0) return -1;
        w->last_ts_hi[cidx] = hi;
        w->last_ts_lo[cidx] = lo;
        w->has_ts[cidx] = true;
    } else {
        w->last_ts_lo[cidx] = lo;
    }
    return 0;
}

int qtg_kev_writer_open(qtg_kev_writer_t *w, const char *path, const qtg_kev_header_t *hdr) {
    if (!w || !path) return -1;
    memset(w, 0, sizeof(*w));
    if (hdr) {
        w->header = *hdr;
    } else {
        qtg_kev_header_defaults(&w->header);
    }
    /* Synthetic writer writes no raw syspage blob; keep syspage_len=0 for roundtrip safety */
    w->header.syspage_len = 0U;
    w->fp = fopen(path, "wb");
    if (!w->fp) return -1;

    char hbuf[2048];
    int n = snprintf(hbuf, sizeof(hbuf),
        "TRACE_HEADER_BEGIN::\n"
        "TRACE_FILE_NAME:: %s\n"
        "TRACE_DATE:: %s\n"
        "TRACE_VER_MAJOR:: %u\n"
        "TRACE_VER_MINOR:: %u\n"
        "TRACE_LITTLE_ENDIAN:: %s\n"
        "TRACE_ENCODING:: 16 byte events\n"
        "TRACE_CYCLES_PER_SEC:: %llu\n"
        "TRACE_CPU_NUM:: %u\n"
        "TRACE_SYSNAME:: %s\n"
        "TRACE_NODENAME:: %s\n"
        "TRACE_SYS_RELEASE:: %s\n"
        "TRACE_MACHINE:: %s\n"
        "TRACE_SYSPAGE_LEN:: %u\n"
        "TRACE_TRACELOGGER_ARGS:: %s\n"
        "TRACE_HEADER_END::\n",
        w->header.file_name,
        w->header.date,
        w->header.ver_major,
        w->header.ver_minor,
        w->header.little_endian ? "TRUE" : "FALSE",
        (unsigned long long)w->header.cycles_per_sec,
        w->header.cpu_num,
        w->header.sysname,
        w->header.nodename,
        w->header.sys_release,
        w->header.machine,
        w->header.syspage_len,
        w->header.tracelogger_args);
    if (n <= 0 || (size_t)n >= sizeof(hbuf)) {
        fclose(w->fp);
        w->fp = NULL;
        return -1;
    }
    if (fwrite(hbuf, 1U, (size_t)n, w->fp) != (size_t)n) {
        fclose(w->fp);
        w->fp = NULL;
        return -1;
    }
    /* Pad to 16-byte alignment */
    size_t pad = (16U - ((size_t)n % 16U)) % 16U;
    uint8_t zeros[16] = {0};
    if (pad > 0 && fwrite(zeros, 1U, pad, w->fp) != pad) {
        fclose(w->fp);
        w->fp = NULL;
        return -1;
    }
    return 0;
}

int qtg_kev_writer_write_simple(qtg_kev_writer_t *w, uint32_t cpu, uint32_t cls, uint32_t ev,
                                uint64_t cycles, uint32_t w1, uint32_t w2) {
    if (!w || !w->fp) return -1;
    if (qtg_writer_sync_time(w, cpu, cycles) != 0) return -1;
    uint32_t hdr = QTG_HDR_MAKE(QTG_STRUCT_S, cpu, cls, ev);
    return qtg_writer_emit_slot(w, hdr, (uint32_t)(cycles & 0xFFFFFFFFULL), w1, w2);
}

int qtg_kev_writer_write_combine(qtg_kev_writer_t *w, uint32_t cpu, uint32_t cls, uint32_t ev,
                                 uint64_t cycles, const uint32_t *words, size_t word_count) {
    if (!w || !w->fp) return -1;
    if (word_count > 2U && !words) return -1;
    if (word_count <= 2U) {
        uint32_t a = (word_count > 0U && words) ? words[0] : 0U;
        uint32_t b = (word_count > 1U && words) ? words[1] : 0U;
        return qtg_kev_writer_write_simple(w, cpu, cls, ev, cycles, a, b);
    }
    if (qtg_writer_sync_time(w, cpu, cycles) != 0) return -1;
    uint32_t lo = (uint32_t)(cycles & 0xFFFFFFFFULL);
    size_t num_slots = (word_count + 1U) / 2U;
    for (size_t s = 0; s < num_slots; s++) {
        uint32_t st = (s == 0U) ? QTG_STRUCT_CB :
                      (s + 1U == num_slots) ? QTG_STRUCT_CE : QTG_STRUCT_CC;
        uint32_t a = words[s * 2U];
        uint32_t b = (s * 2U + 1U < word_count) ? words[s * 2U + 1U] : 0U;
        uint32_t hdr = QTG_HDR_MAKE(st, cpu, cls, ev);
        if (qtg_writer_emit_slot(w, hdr, lo, a, b) != 0) return -1;
    }
    return 0;
}

int qtg_kev_writer_write_name(qtg_kev_writer_t *w, uint32_t cpu, uint32_t cls, uint32_t ev,
                              uint64_t cycles, uint32_t id1, uint32_t id2, const char *name) {
    if (!w) return -1;
    uint32_t words[20];
    memset(words, 0, sizeof(words));
    words[0] = id1;
    words[1] = id2;
    size_t nlen = name ? strlen(name) : 0U;
    if (nlen > 63U) nlen = 63U;
    /* Pack ASCII string in file-endian order so on-disk bytes remain chronological ASCII */
    bool le = w->header.little_endian;
    for (size_t i = 0; i < nlen; i++) {
        uint32_t shift = le ? (uint32_t)((i % 4U) * 8U) : (uint32_t)((3U - (i % 4U)) * 8U);
        words[2U + (i / 4U)] |= ((uint32_t)(uint8_t)name[i]) << shift;
    }
    size_t str_words = (nlen + 4U) / 4U;
    if (str_words < 1U) str_words = 1U;
    return qtg_kev_writer_write_combine(w, cpu, cls, ev, cycles, words, 2U + str_words);
}

int qtg_kev_writer_close(qtg_kev_writer_t *w) {
    if (!w) return -1;
    if (w->fp) {
        int rc = fclose(w->fp);
        w->fp = NULL;
        return rc;
    }
    return 0;
}

void qtg_extract_ascii_from_words_endian(const uint32_t *words, size_t word_count,
                                         bool little_endian, char *out, size_t out_len) {
    if (!out || out_len == 0U) return;
    size_t pos = 0;
    for (size_t i = 0; i < word_count && pos + 1U < out_len; i++) {
        uint32_t w = words[i];
        for (int b = 0; b < 4 && pos + 1U < out_len; b++) {
            uint32_t shift = little_endian ? (uint32_t)(b * 8) : (uint32_t)((3 - b) * 8);
            char ch = (char)((w >> shift) & 0xFFU);
            if (ch == '\0') {
                out[pos] = '\0';
                return;
            }
            if (isprint((unsigned char)ch)) {
                out[pos++] = ch;
            }
        }
    }
    out[pos] = '\0';
}

void qtg_extract_ascii_from_words(const uint32_t *words, size_t word_count, char *out, size_t out_len) {
    qtg_extract_ascii_from_words_endian(words, word_count, true, out, out_len);
}

const char *qtg_class_name(uint32_t cls) {
    switch (cls) {
        case QTG_CLASS_EMPTY:   return "EMPTY";
        case QTG_CLASS_CONTROL: return "CONTROL";
        case QTG_CLASS_KERCALL: return "KERCALL";
        case QTG_CLASS_INT:     return "INT";
        case QTG_CLASS_PR_TH:   return "PR_TH";
        case QTG_CLASS_SYSTEM:  return "SYSTEM";
        case QTG_CLASS_USER:    return "USER";
        case QTG_CLASS_COMM:    return "COMM";
        default:                return "UNKNOWN";
    }
}

const char *qtg_event_name(uint32_t cls, uint32_t ev) {
    if (cls == QTG_CLASS_COMM) {
        switch (ev) {
            case QTG_COMM_SMSG:      return "SND_MESSAGE";
            case QTG_COMM_SPULSE:    return "SND_PULSE";
            case QTG_COMM_RMSG:      return "REC_MESSAGE";
            case QTG_COMM_RPULSE:    return "REC_PULSE";
            case QTG_COMM_SIGNAL:    return "SIGNAL";
            case QTG_COMM_REPLY:     return "REPLY_MESSAGE";
            case QTG_COMM_ERROR:     return "COMM_ERROR";
            case QTG_COMM_SPULSE_UN: return "SND_PULSE_UNBLOCK";
            default:                 return "COMM_OTHER";
        }
    }
    if (cls == QTG_CLASS_PR_TH) {
        switch (ev) {
            case QTG_TH_DEAD:            return "THDEAD";
            case QTG_TH_RUNNING:         return "THRUNNING";
            case QTG_TH_READY:           return "THREADY";
            case QTG_TH_STOPPED:         return "THSTOPPED";
            case QTG_TH_SEND:            return "THSEND";
            case QTG_TH_RECEIVE:         return "THRECEIVE";
            case QTG_TH_REPLY:           return "THREPLY";
            case QTG_TH_MUTEX:           return "THMUTEX";
            case QTG_TH_CONDVAR:         return "THCONDVAR";
            case QTG_PR_TH_CREATE_T:     return "THCREATE";
            case QTG_PR_TH_DESTROY_T:    return "THDESTROY";
            case QTG_PR_TH_NAME_T:       return "THNAME";
            case QTG_PR_TH_CREATE_P:     return "PROCCREATE";
            case QTG_PR_TH_CREATE_P_NAME:return "PROCCREATE_NAME";
            case QTG_PR_TH_DESTROY_P:    return "PROCDESTROY";
            default:                     return "PR_TH_OTHER";
        }
    }
    if (cls == QTG_CLASS_SYSTEM) {
        switch (ev) {
            case QTG_SYS_APS_NAME:      return "APS_NAME";
            case QTG_SYS_APS_BUDGETS:   return "APS_BUDGETS";
            case QTG_SYS_APS_BNKR:      return "APS_BANKRUPTCY";
            case QTG_SYS_CH_FLAGS:      return "CHANNEL_FLAGS";
            case QTG_SYS_SPORADIC_REPL: return "SPORADIC_REPL";
            case QTG_SYS_ABILITY_CAP:   return "ABILITY_PRIORITY_CAP";
            case QTG_SYS_RESMGR_ATTACH: return "RESMGR_ATTACH";
            default:                    return "SYS_OTHER";
        }
    }
    if (cls == QTG_CLASS_CONTROL) {
        if (ev == QTG_EV_CTRL_TIME) return "CONTROL_TIME";
        if (ev == QTG_EV_CTRL_BUFFER) return "CONTROL_BUFFER";
    }
    if (cls == QTG_CLASS_USER) {
        return "USER_MARKER";
    }
    return "EVENT";
}
