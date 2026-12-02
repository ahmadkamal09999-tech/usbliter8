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
#include <stdbool.h>
#include <stddef.h>
#include "pico/time.h"
#define __always_inline __inline__ __attribute__((always_inline))
#define __no_inline_not_in_flash_func(func_name) __attribute__((noinline)) func_name
#define __not_in_flash_func(func_name) func_name
uint32_t gpio_get(uint32_t gpio);
void gpio_put(uint32_t gpio, bool value);
typedef unsigned int uint;
#define __time_critical_func(func_name) func_name
#define __not_in_flash(group)
#define __in_flash(group) 
