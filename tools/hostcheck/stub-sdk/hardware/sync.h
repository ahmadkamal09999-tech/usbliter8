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
#include <stdint.h>
uint32_t save_and_disable_interrupts(void);
void restore_interrupts(uint32_t status);
