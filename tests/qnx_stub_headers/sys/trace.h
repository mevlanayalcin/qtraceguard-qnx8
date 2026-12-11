/* Clean-room compile-check stub ONLY. SPDX-License-Identifier: MIT */
#ifndef QTG_STUB_SYS_TRACE_H
#define QTG_STUB_SYS_TRACE_H
#define _NTO_TRACE_INSERTSUSEREVENT (((0x00000004U) << 28) | 30U)
#define _NTO_TRACE_INSERTCUSEREVENT (((0x00000004U) << 28) | 31U)
int TraceEvent(int mode, ...);
#endif
