/*
 * T8027 (A12X / A12Z) SecureROM restart parameters.
 *
 * Derived in docs/t8027-m2-restart-parameters.md (§5.2, §10) from the
 * published image t8027_4172.0.0.100.14.bin (SHA-256 22386685…8baf).
 * Nothing here is copied from T8030: every value is read out of the T8027
 * image at a named address or is arithmetic on such a value, and the
 * arithmetic is unit-checked against T8030's documented layout (§4.3).
 *
 * Layout (§5.2).  The copied ROM sits flush against SRAM_END, exactly the
 * shape T8030 uses; the trampoline and the handler live inside the copy's
 * own window, at fixed negative offsets from ROM_NEW_PA + ROM_SIZE, so the
 * same level-3 table that maps the ROM maps them executable:
 *
 *   0x19C030000 (+0x3A0000)  LOAD AREA   (ROM's own default is 0x3D0000)
 *   0x19C3D0000 (+0x4000)    TTBR        level-2 table, 2048 x 32 MB
 *   0x19C3D4000 (+0x4000)    ROM PTEs    level-3 table, 10 of 2048 used
 *   0x19C3D8000 (+0x28000)   ROM copy    content 0x2492F + tramp + handler
 *     tramp   PA 0x19C3FF800   VA 0x100027800   (TRAMP_OFF   = -0x800)
 *     handler PA 0x19C3FFC00   VA 0x100027C00   (HANDLER_OFF = -0x400)
 *   0x19C400000              SRAM_END    (= ROM_NEW_PA + ROM_SIZE, flush)
 *
 * The amount of load area the restart steals is exactly
 * ROM_SIZE + 0x8000 = the copy plus the two tables (§4.1).
 */

#pragma once

/* The one placeholder location, shared with the handler target.  Nothing
 * in *this* file is a placeholder — the restart parameter set is closed —
 * but the build must still refuse to emit a payload while the exploit-side
 * values are guesses, so the guard has to see the same header. */
#include "../usb_req_handler/targets/t8027/placeholders.h"

#define PAGE_SIZE       (0x4000)        /* TCR_EL1.TG0 = 0b10 (§8.1)      */
#define L1_PAGE_SIZE    (0x2000000)     /* one L2 entry: 2048 x 16 KB      */

#define SRAM_BASE   0x19C000000         /* descriptor @0x100024650         */
#define SRAM_END    0x19C400000         /* descriptor size 0x400000, and
                                           the clamp 0x671<<22 (§3.1)      */
#define IO_BASE     0x200000000         /* map(IO_BASE, 0x7C000000)        */
#define LOAD_AREA_BASE 0x19C030000      /* add x0,x19,#0x30,lsl#12         */

#define NEW_SP      0x19C01E000         /* literal @0x100000370 (SP_EL0)   */

#define ROM_BASE    0x100000000
#define ROM_SIZE    0x28000             /* 10 x 0x4000; content 0x2492F     */
#define ROM_NEW_PA  0x19C3D8000         /* SRAM_END - ROM_SIZE, flush      */

#define TTBR_BASE       0x19C3D0000     /* ROM_PTE_BASE - 0x4000           */
#define ROM_PTE_BASE    0x19C3D4000     /* ROM_NEW_PA - 0x4000             */

#define TRAMP_OFF       -0x800
#define HANDLER_OFF     -0x400

/* TTBR_BASE - LOAD_AREA_BASE == ROM_DEFAULT(0x3D0000) - ROM_SIZE - 0x8000.
 * Not a tunable: if this is not exactly TTBR_BASE - LOAD_AREA_BASE, TTBR0
 * points at memory tt_make() never filled (§6). */
#define LOAD_AREA_SIZE  0x3A0000

#define BOOT_TRAMP      0x100007D00     /* the ROM's own staging copy       */
#define BOOT_TRAMP_REL  (BOOT_TRAMP - ROM_BASE)
/* 0x500, not T8030's 0x400: the ROM's own staging copy at 0x100006C38 is
 * [0x100007D00, 0x100008200), and the highest PC-relative literal the
 * copied window touches is 0x1000081C8 (§5.4, data sheet B15/D2). */
#define BOOT_TRAMP_LEN  0x500

#define STRLCPY     0x1000116C8
#define MEMCPY      0x100011730         /* the pacibsp entry, not +4 (§0/D1) */

/* Derived addresses, for patch.c and for the checks below. */
#define TRAMP_PA        (ROM_NEW_PA + ROM_SIZE + TRAMP_OFF)
#define HANDLER_PA      (ROM_NEW_PA + ROM_SIZE + HANDLER_OFF)
#define TRAMP_VA        (ROM_BASE + ROM_SIZE + TRAMP_OFF)
#define HANDLER_VA      (ROM_BASE + ROM_SIZE + HANDLER_OFF)

/* The five ROM patch sites (§10, M1 §7.2).  Offsets from ROM_BASE, i.e.
 * from the start of the copy; rom_patchup() adds ROM_NEW_PA. */
#define PATCH_LOAD_AREA     0x73EC      /* C1: the size getter's entry     */
#define PATCH_ROM_REMAP     0x74E8      /* C2: map(ROM_BASE, 0x2000000, 6) */
#define PATCH_FORCE_DFU     0x79AC      /* C3: cset w0,eq                  */
#define PATCH_PWND_SN       0x68C0      /* C4: bl strlcpy                  */
#define PATCH_HANDLER_ADR   0xED88      /* C5: adr x9,#0x10000EDE8         */

/* ------------------------------------------------------------------ *
 * Build-time layout assertions.  These are §4.2's constraints, not
 * decoration: each one, if violated, is a silent fault at the MMU
 * switch or a wiped payload after the restart.  .S files are
 * preprocessed, so both the assembler and the C compiler see them.
 * ------------------------------------------------------------------ */

/* ROM_SIZE must be a whole number of pages: tt.c maps
 * ROM_SIZE/PAGE_SIZE entries while MEMCPY copies ROM_SIZE bytes, so a
 * non-multiple leaves the tail of the copy unmapped (§4.2). */
#if (ROM_SIZE % PAGE_SIZE) != 0
#error "ROM_SIZE must be a multiple of PAGE_SIZE"
#endif

/* One level-3 table covers one 0x2000000 entry, and holds 2048 PTEs. */
#if ROM_SIZE > L1_PAGE_SIZE
#error "ROM_SIZE must not exceed one L1_PAGE_SIZE entry"
#endif
#if (ROM_SIZE / PAGE_SIZE) > 2048
#error "ROM_SIZE/PAGE_SIZE exceeds one 0x4000-byte L3 table"
#endif

/* The copy must fit in SRAM, flush against SRAM_END. */
#if (ROM_NEW_PA + ROM_SIZE) != SRAM_END
#error "ROM_NEW_PA + ROM_SIZE must be exactly SRAM_END (flush layout)"
#endif
#if (ROM_NEW_PA % PAGE_SIZE) != 0
#error "ROM_NEW_PA must be PAGE_SIZE aligned"
#endif
#if (ROM_PTE_BASE % 0x4000) != 0
#error "ROM_PTE_BASE must be 16 KB aligned (table descriptors carry bits [47:12])"
#endif
#if (TTBR_BASE % 0x4000) != 0
#error "TTBR_BASE must be 16 KB aligned for a 16 KB granule"
#endif
#if (ROM_PTE_BASE + 0x4000) != ROM_NEW_PA
#error "ROM_PTE_BASE must be exactly one 16 KB table below ROM_NEW_PA"
#endif
#if (TTBR_BASE + 0x4000) != ROM_PTE_BASE
#error "TTBR_BASE must be exactly one 16 KB table below ROM_PTE_BASE"
#endif

/* LOAD_AREA_SIZE is one degree of freedom with TTBR_BASE and ROM_NEW_PA:
 * too large and the restarted ROM's DFU buffer memset wipes the copy; too
 * small and TTBR0 points at a table tt_make() never filled (§6, §7.3). */
#if LOAD_AREA_SIZE != (TTBR_BASE - LOAD_AREA_BASE)
#error "LOAD_AREA_SIZE must equal TTBR_BASE - LOAD_AREA_BASE"
#endif
#if LOAD_AREA_SIZE > 0x3D0000
#error "LOAD_AREA_SIZE must stay inside the ROM's own default (0x3D0000)"
#endif
#if (LOAD_AREA_BASE + LOAD_AREA_SIZE) >= ROM_NEW_PA
#error "the load-area clear would reach the ROM copy"
#endif

/* The trampoline and the handler are 0x400 apart and the handler must end
 * by ROM_NEW_PA + ROM_SIZE (§4.2, §5.4). */
#if (HANDLER_OFF - TRAMP_OFF) < 0x400
#error "TRAMP_OFF and HANDLER_OFF must be at least 0x400 apart"
#endif
#if HANDLER_OFF > 0
#error "HANDLER_OFF must be negative (it lives inside the copy's window)"
#endif

/* The C5 adr patch has to reach the handler VA from the patch site; the
 * delta is 0x18E78, comfortably inside adr's +-1 MB (§5.2). */
#if ((HANDLER_VA - (ROM_BASE + PATCH_HANDLER_ADR)) >= 0x100000) || \
    ((HANDLER_VA - (ROM_BASE + PATCH_HANDLER_ADR)) < -0x100000)
#error "HANDLER_VA is out of adr range from the C5 patch site"
#endif

/* The boot trampoline must be staged inside the ROM copy's window. */
#if BOOT_TRAMP_LEN > 0x800
#error "BOOT_TRAMP_LEN must fit below the shellcode's start+0x800 staging area"
#endif
