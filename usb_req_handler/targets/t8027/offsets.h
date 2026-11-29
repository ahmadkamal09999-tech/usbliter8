// T8027 ROM (A12X / A12Z — iPad Pro 11" 2018, iPad Pro 12.9" 3rd gen, DTK)
//
// Every value here is traced to the T8027 SecureROM image
// t8027_4172.0.0.100.14.bin (SHA-256 223866855772be24ac57d4ac0033fd6f99
// 012a2e94646b9e2094b3adee7a8baf) or to arithmetic on such values; the
// provenance for each is docs/t8027-target-data-sheet.md §2.A.
//
// Do NOT use the published third-party T8027 port's values:
//   HANDLE_USB_REQ 0x10000EDEC  -> skips the pacibsp, breaks the retab
//                                  epilogue (data sheet §6).  Correct
//                                  value is the entry, 0x10000EDE8.
//   WITH_PAC omitted / "SCTLR 0x048D520D means PAC off" -> T8027 is
//                                  PAC-compiled; the ROM enables EnIB at
//                                  0x100001D1C, before DFU runs (M1 §5).
#pragma once

#include "placeholders.h"

#define WITH_PAC    (1)

#if !WITH_PAC
#error "T8027 is PAC-compiled (M1 P4a): WITH_PAC must be 1"
#endif

/* USB request handler entry — the pacibsp, not the stp after it.
   Materialised once in the image, as `adr x9,#0x10000EDE8` at
   0x10000ED88 (data sheet A2, M1 §6.1). */
#define HANDLE_USB_REQ              0x10000EDE8

/* Writes 0xA050C030 to 0x23D2BC000 and reads it back (data sheet A3). */
#define PLATFORM_DEMOTE             0x10000844C

/* ldr/orr #0x20/str on 0x23B0B8000 (data sheet A4). */
#define PLATFORM_SET_REMOTE_BOOT    0x100006E9C

/* The saved-x30 slot the CUSTOM_BOOT request signs into.  UNRESOLVED —
   INDICATED, not measured (data sheet A5).  Comes from placeholders.h. */
#define MAIN_TASK_STACK_LR          T8027_MAIN_TASK_STACK_LR

/* 0x1000020A0: bl set_remote_boot; x1 = 0x19C030000; w0 = 0; x2 = 0;
   bl 0x100008F54 (jump_to_next_stage) (data sheet A6). */
#define JUMP_AWAY                   0x1000020A0
