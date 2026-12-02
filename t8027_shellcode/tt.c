/*
 * T8027 (A12X / A12Z) page tables for the ROM restart.
 *
 * Identical in structure to t8030_shellcode/tt.c — the descriptor encodings
 * are the exploit's own, encoded against its own MAIR = 0x0000FF04, and are
 * the same on both parts (data sheet E1/E2/E3, M2 §8).  What changes is the
 * geometry: ROM_SIZE / PAGE_SIZE is 10 entries on T8027 (T8030: 12), and
 * the level-3 table covers 0x19C3D8000..0x19C400000, which contains the
 * trampoline (0x19C3FF800) and the handler (0x19C3FFC00).
 */
#include <stdint.h>
#include "offsets.h"

/* Executable ROM page: valid + page, AttrIndx=1 (0xFF, normal WB), NS=1,
 * AP=0b11 (read-only), SH=0b10, AF=1.  The read-only AP is forced by
 * SCTLR.WXN=1 in the value the trampoline installs. */
static inline
uint64_t l3_pte_make_exec(uint64_t p) {
    return (0x6E7) | (p & ~0x3FFF);
}

static inline
uint64_t l3_pte_make_data(uint64_t p) {
    return (0x60000000000667) | (p & ~0x3FFF);
}

/* IO block descriptor: valid + block, AttrIndx=2 (0x00, device-nGnRnE). */
static inline
uint64_t l3_pte_make_io(uint64_t p) {
    return (0x60000000000469) | (p & ~0x3FFF);
}

static inline
uint64_t l3_tte_make(uint64_t p) {
    return (p & ~0x3FFF) | 0b11;
}

static inline
uint64_t l1_off(uint64_t p) {
    return p / L1_PAGE_SIZE;
}

__attribute__((section("__TEXT,__tramp")))
void tt_make(void) {
    uint64_t *ttbr = (void *)TTBR_BASE;

    uint64_t t;

    /* ROM: ROM_SIZE / PAGE_SIZE = 10 entries, mapping the SRAM copy.
     * The last one covers [0x19C3FC000, 0x19C400000), i.e. the trampoline
     * and the handler, so both are executable through the ROM window. */
    t = ROM_PTE_BASE;
    for (int p = 0; p < ROM_SIZE / PAGE_SIZE; p++) {
        uint64_t *ptep = (uint64_t *)t + p;
        *ptep = l3_pte_make_exec(ROM_NEW_PA + p * PAGE_SIZE);
    }

    /* index 0x80: this is the entry C2 re-points in the ROM's own table */
    *(ttbr + l1_off(ROM_BASE)) = l3_tte_make(t);

    /* SRAM: index 0xCE, one 32 MB device block */
    *(ttbr + l1_off(SRAM_BASE)) = l3_pte_make_io(SRAM_BASE);

    /* IO: 62 x 32 MB = 0x7C000000, matching the ROM's own map length.
     * Indices 0x100..0x13D cover the USB controller at 0x25D100000. */
    t = IO_BASE;
    for (int p = 0; p < 62; p++) {
        *(ttbr + l1_off(IO_BASE) + p) = l3_pte_make_io(t + p * L1_PAGE_SIZE);
    }
}
