/*
 * T8027 (A12X / A12Z) ROM patches — applied to the SRAM copy at
 * ROM_NEW_PA before the MMU is switched over, i.e. while the copy is
 * still writable (M1 §6.2).
 *
 * Five sites, all named by M2 §10 and verified by tools/t8027-patch-check.py
 * against the published image:
 *
 *   C1  ROM+0x73EC  the load-area size getter's entry  -> return a constant
 *   C2  ROM+0x74E8  map(ROM_BASE, 0x2000000, attr 6)   -> _restore_rom_table
 *   C3  ROM+0x79AC  cset w0, eq                        -> mov w0, #1 (DFU)
 *   C4  ROM+0x68C0  bl strlcpy (serial number)         -> _add_pwnd_hook
 *   C5  ROM+0xED88  adr x9, #0x10000EDE8               -> adr x9, HANDLER_VA
 *
 * C5 is the one place where the T8030 recipe does not transfer: T8030
 * writes the handler address into a ROM *data* qword at ROM+0x29078, and
 * T8027 has no such qword — 0x10000EDE8 occurs in the image only as the
 * adr immediate at 0x10000ED88 (data sheet C5, M1 §6.1).  So the handler is
 * installed by patching that adr instead.  The vtable builder that consumes
 * it (0x10000ECCC) is one-shot on a BSS flag, and the restart re-zeroes
 * that BSS, so the builder is expected to re-run after the restart and pick
 * up the patched adr — that reachability is M4's open item, not M3's.
 */
#include <stdint.h>
#include "offsets.h"

extern void *tramp;
extern void *restore_rom_table;
extern void *add_pwnd_hook;

#define SET32(_addr, _val) \
    *(volatile uint32_t *)(_addr) = _val;

#define SET64(_addr, _val) \
    *(volatile uint64_t *)(_addr) = _val;

#define NOP (0xd503201f)

static
uint32_t arm64_assemble_bl(uint64_t src, uint64_t dst) {
    return ((0b100101 << 26) | (((dst - src) / 4) & 0x3FFFFFF));
}

/* adr X<rd>, #<dst> — immlo[30:29] | 10000 | immhi[23:5] | rd.
 * Range is +-1 MB; offsets.h asserts the C5 delta is inside it. */
static
uint32_t arm64_assemble_adr(uint64_t src, uint64_t dst, int rd) {
    int64_t delta = (int64_t)dst - (int64_t)src;
    uint32_t imm  = (uint32_t)(delta & 0x1FFFFF);

    return ((imm & 0x3) << 29) | (0b10000 << 24) | ((imm >> 2) << 5) | (rd & 0x1F);
}

/* Where a trampoline-section function ends up once the section has been
 * copied to ROM_NEW_PA + ROM_SIZE + TRAMP_OFF and mapped at ROM_BASE. */
static
uint64_t tramp_func_off(void *func) {
    uint64_t shc_off = func - (void *)&tramp;
    return ROM_BASE + ROM_SIZE + shc_off + TRAMP_OFF;
}

_Static_assert(HANDLER_VA - (ROM_BASE + PATCH_HANDLER_ADR) < 0x100000,
               "C5 adr target out of range");
_Static_assert(HANDLER_VA > ROM_BASE + PATCH_HANDLER_ADR,
               "C5 adr target must be above the patch site");

void rom_patchup(void) {
    /* C1: load-area size.
     *
     * The replaced function returns "how much of the load area is in use",
     * clamped to the ROM's own default 0x3D0000; its three callers are the
     * NAND/USB loader, the init map and the DFU buffer prepare.  The patch
     * is `adr x0,#0xc; ldr w0,[x0]; ret; <LOAD_AREA_SIZE>` at the entry, so
     * the adr (PC = entry, +0xC) lands on the fourth word.
     *
     * This is load-bearing, not cosmetic: the DFU buffer prepare does
     * memset(0x19C030000, LOAD_AREA_SIZE), and the unpatched 0x3D0000
     * reaches 0x19C400000, i.e. it wipes the copy, every patch, the
     * trampoline and the handler (M2 §7.3). */
    SET32(ROM_NEW_PA + PATCH_LOAD_AREA + 0x0, 0x10000060); // adr x0, #0xc
    SET32(ROM_NEW_PA + PATCH_LOAD_AREA + 0x4, 0xb9400000); // ldr w0, [x0]
    SET32(ROM_NEW_PA + PATCH_LOAD_AREA + 0x8, 0xd65f03c0); // ret
    SET32(ROM_NEW_PA + PATCH_LOAD_AREA + 0xc, LOAD_AREA_SIZE);

    /* C2: keep the ROM remap.
     *
     * The restarted ROM's init calls map(0x100000000, 0x2000000, attr 6) —
     * an identity map, i.e. the real ROM chip.  Replace that call with
     * _restore_rom_table, which writes ROM_PTE_BASE|3 into the ROM's own
     * level-2 table at SRAM_BASE + (ROM_BASE / L1_PAGE_SIZE) * 8.  The
     * reset path zeroes that table ([0x19C000000, 0x19C00C000)) before this
     * call runs, so the ordering is what makes the hook safe (M2 §7.4). */
    SET32(ROM_NEW_PA + PATCH_ROM_REMAP,
          arm64_assemble_bl(ROM_BASE + PATCH_ROM_REMAP,
                            tramp_func_off(&restore_rom_table)));

    /* C3: force DFU.
     *
     * The wrapper is `mov w0,#0x1506; bl 0x1000031E4; cmp w0,#0; cset w0,eq`.
     * All three callers treat a non-zero return as "enter DFU"
     * (cbz w0 at 0x100001D70 / 0x100001DB4, eor w22,w0,#1 at 0x100001C14),
     * so forcing 1 is correct on T8027 despite the polarity differing from
     * T8030 (data sheet D7, M1 §7.2). */
    SET32(ROM_NEW_PA + PATCH_FORCE_DFU, 0x52800020); // mov w0, #1

    /* C4: append " PWND:[usbliter8]" to the serial number. */
    SET32(ROM_NEW_PA + PATCH_PWND_SN,
          arm64_assemble_bl(ROM_BASE + PATCH_PWND_SN,
                            tramp_func_off(&add_pwnd_hook)));

    /* C5: install our USB request handler.
     *
     * Replaces the adr that materialises the ROM's own handler into the
     * driver-ops vtable (stp x9,x10,[x19,#0x40], x19 = 0x19C010DD0).
     * HANDLER_VA is 0x100027C00, 0x18E78 above the patch site. */
    SET32(ROM_NEW_PA + PATCH_HANDLER_ADR,
          arm64_assemble_adr(ROM_BASE + PATCH_HANDLER_ADR, HANDLER_VA, 9));
}
