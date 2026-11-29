/*
 * T8027 (A12X / A12Z) — the values this port does NOT know yet.
 *
 * This is the single place where unresolved T8027 values live.  Every
 * macro here is a placeholder: it is either a T8030 value carried over
 * as a guess, or an obvious poison value.  Nothing here is traced to the
 * T8027 binary, because none of it is in the binary — it is runtime
 * SecureROM SRAM/heap state that only a measurement (or a heap replay)
 * can produce.  See docs/t8027-target-data-sheet.md §2.D and §5 in
 * /Users/mohammmadalakkaoui/Projects/research/orchard-a12z-bringup.
 *
 * Every group below has a marker macro `T8027_PH_<GROUP>` set to 1 while
 * the group is unresolved.  `T8027_PLACEHOLDER_COUNT` counts them.
 *
 * Guard: a payload build (one that defines T8027_BUILD_PAYLOAD, i.e.
 * t8027_shellcode/make.sh and usb_req_handler/make.sh) FAILS to compile
 * while T8027_PLACEHOLDER_COUNT is non-zero, and the make.sh install step
 * refuses to write the resources headers.  That is deliberate: no payload
 * that embeds a guessed SRAM address may be produced by accident.
 * Resolving a group means replacing its values with measured ones and
 * setting its marker to 0.
 *
 * The exploit firmware itself still compiles: t8027_exploit_run() refuses
 * to run while T8027_PLACEHOLDER_COUNT is non-zero.
 */

#pragma once

/* ------------------------------------------------------------------ */
/* A5 — MAIN_TASK_STACK_LR                                            */
/*                                                                    */
/* Data sheet A5: status D (DERIVABLE), confidence INDICATED.  The    */
/* value is the address of the saved x30 of the USB task frame whose  */
/* retab authenticates with SP, so it must be measured on T8027: the  */
/* 0xF8 offset from SP_EL0 is a T8030 number and no frame arithmetic  */
/* in either image produces it (data sheet §4/A5).  Carried over from */
/* T8030 as a guess only.                                             */
/* ------------------------------------------------------------------ */
#define T8027_PH_MAIN_TASK_STACK_LR 1
#define T8027_MAIN_TASK_STACK_LR    0x19C01DF08

/* ------------------------------------------------------------------ */
/* D1 — shc_start: the EP0 DMA cursor at the moment the shellcode is  */
/* transferred.  Runtime heap value = the EP0 DMA buffer address,     */
/* which the allocator writes into [0x19C010860+0x20] (data sheet D1).*/
/* ------------------------------------------------------------------ */
#define T8027_PH_SHC_START 1
#define T8027_SHC_START    0x19C018808

/* ------------------------------------------------------------------ */
/* D3 + D4 — the DART/panic object the chain has to "repair" so the   */
/* corrupted allocation is not freed.  The object lives somewhere in  */
/* 0x19C028000..0x19C030000 (bounded by the ROM's own init memset),   */
/* but its address and contents are T8030 numbers today.              */
/* ------------------------------------------------------------------ */
#define T8027_PH_PANIC_OBJ 1
#define T8027_PANICDEPTH_OW_START 0x19C02950C
#define T8027_PANIC_OBJ_LEN       0x4e00
#define T8027_PANIC_OBJ_PTR       0x19C01031D  /* a T8030 BSS pointer */
#define T8027_PANIC_OBJ_A         0x19C0294D8
#define T8027_PANIC_OBJ_B         0x19C0294E0

/* ------------------------------------------------------------------ */
/* D6 + D8 — the DMA-cursor race geometry: how many ACKs move the     */
/* cursor where, and the device-side scheduling window.  All four     */
/* counts and the sleep are relative displacements from D1.           */
/* ------------------------------------------------------------------ */
#define T8027_PH_RACE 1
#define T8027_PUSH_COUNT_1    (0x300 + 3)
#define T8027_PUSH_SLEEP_US   (133)
#define T8027_PUSH_COUNT_2    (0x18 + 6 - 3)
#define T8027_PUSH_COUNT_3    (3 * 0x1536)
#define T8027_PUSH_COUNT_4    (3 * 0x405)

/* ------------------------------------------------------------------ */
/* D7 — the IRQ-enter depth / task critical-section smash.  Four      */
/* T8030-specific addresses and four magic words.                     */
/* ------------------------------------------------------------------ */
#define T8027_PH_LOCKREF 1
#define T8027_LOCKREF_ADDR_A  0x9C028858
#define T8027_LOCKREF_ADDR_B  0x9C00C900
#define T8027_LOCKREF_ADDR_C  0x9C0107C8
#define T8027_LOCKREF_MAGIC_A 0x68
#define T8027_LOCKREF_MAGIC_B 0x69
#define T8027_LOCKREF_MAGIC_C 0x71
#define T8027_LOCKREF_MAGIC_D 0x72

/* ------------------------------------------------------------------ */
/* D9 — the backward BSS smash: a base such that one write of         */
/* BSS_SMASH_DWORDS dwords reaches every D10/D11 target, plus the     */
/* length itself.  T8030 uses 0x19C014FBC / 0x140C.                   */
/* ------------------------------------------------------------------ */
#define T8027_PH_BSS_SMASH 1
#define T8027_BSS_SMASH_BASE   0x19C014FBC
#define T8027_BSS_SMASH_DWORDS 0x140C

/* ------------------------------------------------------------------ */
/* D10 — the USB driver's saved-register block that must be restored  */
/* before the fcall, and the four values it has to hold.  The values  */
/* are runtime driver state, not ROM immediates (data sheet D10).     */
/* ------------------------------------------------------------------ */
#define T8027_PH_USB_MAGIC 1
#define T8027_USB_MAGIC_BASE   0x19C010A54
#define T8027_USB_MAGIC_0      1
#define T8027_USB_MAGIC_1      0x3FF
#define T8027_USB_MAGIC_2      0x7FFFF
#define T8027_USB_MAGIC_3      0x300A

/* ------------------------------------------------------------------ */
/* D11 — the x22 validation struct base.  Its *contents* are known    */
/* (fn pointer 0x100008FB4 is CONFIRMED, data sheet D11); only the    */
/* base has to be a free, ROM-idle, writable word inside the D9       */
/* backward write, with 0x58 bytes after it.                          */
/* ------------------------------------------------------------------ */
#define T8027_PH_X22_STRUCT 1
#define T8027_X22_STRUCT_BASE  0x19C010208

/* ------------------------------------------------------------------ */
/* D13 — timing.  Recalibrate on hardware.                            */
/* ------------------------------------------------------------------ */
#define T8027_PH_TIMING 1
#define T8027_CRAZY_DELAY_US (2)
#define T8027_FCALL_DELAY_MS (286)

/* ------------------------------------------------------------------ */
/* The counter and the guard.  Do not edit below this line by hand:   */
/* add a group above, with a marker, and extend the count.            */
/* ------------------------------------------------------------------ */

#define T8027_PLACEHOLDER_COUNT ( \
      T8027_PH_MAIN_TASK_STACK_LR \
    + T8027_PH_SHC_START          \
    + T8027_PH_PANIC_OBJ          \
    + T8027_PH_RACE               \
    + T8027_PH_LOCKREF            \
    + T8027_PH_BSS_SMASH          \
    + T8027_PH_USB_MAGIC          \
    + T8027_PH_X22_STRUCT         \
    + T8027_PH_TIMING             \
)

#if (T8027_PLACEHOLDER_COUNT > 0) && defined(T8027_BUILD_PAYLOAD) && !defined(T8027_ALLOW_PLACEHOLDERS)
#error "T8027 payload build with unresolved placeholders: see usb_req_handler/targets/t8027/placeholders.h (T8027_PLACEHOLDER_COUNT groups). Refusing to emit a payload that embeds guessed SRAM addresses."
#endif
