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
typedef volatile uint32_t io_ro_32;
typedef volatile uint32_t io_rw_32;
typedef struct { io_rw_32 clkdiv; io_rw_32 execctrl; io_rw_32 shiftctrl; io_rw_32 pinctrl; } pio_sm_hw;
typedef struct { pio_sm_hw sm[4]; io_rw_32 ctrl; io_rw_32 fstat; io_rw_32 fdebug; io_rw_32 flevel;
                 io_rw_32 txf[4]; io_rw_32 rxf[4]; io_rw_32 irq; io_rw_32 irq_force;
                 io_rw_32 input_sync_bypass; io_rw_32 dbg_padout; io_rw_32 dbg_padoe;
                 io_rw_32 instr_mem[32]; } pio_hw_t;
typedef pio_hw_t *PIO;
typedef struct pio_program { const uint16_t *instructions; uint8_t length; int8_t origin; } pio_program_t;
typedef struct { uint32_t clkdiv; uint32_t execctrl; uint32_t shiftctrl; uint32_t pinctrl; } pio_sm_config;
typedef struct { io_rw_32 io[32]; } pads_bank0_hw_t;
extern pads_bank0_hw_t *pads_bank0_hw;
#define PADS_BANK0_GPIO0_IE_BITS 0x80u
#define PIO0_BASE 0x50200000u
#define PIO1_BASE 0x50300000u
#define PIO2_BASE 0x50400000u
#define PIO_SM0_EXECCTRL_JMP_PIN_BITS 0x1Fu
#define PIO_SM0_EXECCTRL_JMP_PIN_LSB 24u
void pio_sm_set_pins_with_mask(PIO pio, uint sm, uint32_t pinvals, uint32_t pinmask);
void pio_sm_set_pindirs_with_mask(PIO pio, uint sm, uint32_t pindirs, uint32_t pinmask);
void pio_sm_set_out_pins(PIO pio, uint sm, uint pin_base, uint pin_count);
void pio_sm_set_set_pins(PIO pio, uint sm, uint pin_base, uint pin_count);
void pio_sm_set_sideset_pins(PIO pio, uint sm, uint pin_base);
void pio_gpio_init(PIO pio, uint pin);
uint pio_add_program(PIO pio, const pio_program_t *program);
void pio_sm_init(PIO pio, uint sm, uint initial_pc, const pio_sm_config *config);
void pio_sm_set_enabled(PIO pio, uint sm, bool enabled);
void pio_sm_clear_fifos(PIO pio, uint sm);
void pio_sm_set_consecutive_pindirs(PIO pio, uint sm, uint pin_base, uint pin_count, bool is_out);
void pio_sm_restart(PIO pio, uint sm);
void pio_claim_sm_mask(PIO pio, uint32_t mask);
int pio_claim_free_sm_and_add_program_for_gpio_range(const pio_program_t *program, PIO *pio, uint *sm, uint *offset, uint gpio_base, uint gpio_count, bool set_gpio_base);
void gpio_pull_down(uint gpio);
void gpio_pull_up(uint gpio);
void gpio_init(uint gpio);
void gpio_set_function(uint gpio, uint fn);
uint32_t pio_calculate_clkdiv_from_float(float div);
static inline void hw_clear_bits(volatile uint32_t *addr, uint32_t bits) { *addr &= ~bits; }
static inline void hw_set_bits(volatile uint32_t *addr, uint32_t bits) { *addr |= bits; }
void pio_sm_set_clkdiv_int_frac(PIO pio, uint sm, uint16_t div_int, uint8_t div_frac);

static inline pio_sm_config pio_get_default_sm_config(void) { pio_sm_config c = {0}; return c; }
static inline void sm_config_set_wrap(pio_sm_config *c, uint16_t a, uint16_t b) { (void)c; (void)a; (void)b; }
static inline void sm_config_set_sideset(pio_sm_config *c, uint n, bool a, bool b) { (void)c; (void)n; (void)a; (void)b; }

#define PICO_SDK_VERSION_MAJOR 2
#define PICO_SDK_VERSION_MINOR 2
typedef enum { PIO_FIFO_JOIN_NONE=0, PIO_FIFO_JOIN_TX=1, PIO_FIFO_JOIN_RX=2 } pio_fifo_join;
typedef enum { GPIO_OVERRIDE_NORMAL=0, GPIO_OVERRIDE_INVERT=1, GPIO_OVERRIDE_LOW=2, GPIO_OVERRIDE_HIGH=3 } gpio_override;
void sm_config_set_out_shift(pio_sm_config *c, bool shift_right, bool autopull, uint threshold);
void sm_config_set_in_shift(pio_sm_config *c, bool shift_right, bool autopush, uint threshold);
void sm_config_set_fifo_join(pio_sm_config *c, pio_fifo_join join);
void sm_config_set_clkdiv(pio_sm_config *c, float div);
void sm_config_set_clkdiv_int_frac(pio_sm_config *c, uint16_t div_int, uint8_t div_frac);
void sm_config_set_sideset_pins(pio_sm_config *c, uint base);
void sm_config_set_in_pins(pio_sm_config *c, uint base);
void sm_config_set_jmp_pin(pio_sm_config *c, uint pin);
void gpio_set_inover(uint gpio, gpio_override ov);

void pio_sm_set_pins_with_mask64(PIO pio, uint sm, uint64_t pinvals, uint64_t pinmask);
void pio_sm_set_pindirs_with_mask64(PIO pio, uint sm, uint64_t pindirs, uint64_t pinmask);
void pio_sm_exec(PIO pio, uint sm, uint16_t instr);
uint16_t pio_encode_mov_not(int dest, int src);
#define pio_osr 0
#define pio_null 1
#define __force_inline inline __attribute__((always_inline))
