/* STUB, NOT THE PICO SDK.
 *
 * Just enough of the Pico SDK's surface for `clang -fsyntax-only` to type
 * check exploit.c on a host without PICO_SDK_PATH or an arm-none-eabi
 * toolchain.  Nothing here is linked, and nothing here is a substitute for
 * building the firmware: it exists so that a change to exploit.c can be
 * checked for C errors before it reaches a machine that has the SDK.
 *
 * tools/hostcheck-t8027.sh drives it.
 */
#pragma once
#define SYSINFO_BASE 0x40000000
#define SYSINFO_CHIP_ID_OFFSET 0x0
#define SYSINFO_CHIP_ID_REVISION_BITS 0xFu
#define SYSINFO_CHIP_ID_REVISION_LSB 0u
