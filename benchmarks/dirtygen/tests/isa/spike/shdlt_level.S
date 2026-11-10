/* G-stage dirty-log entry: compile with -DLEVEL=0/1/2 (RV32 supports 0/1).
 * The guest address deliberately lies inside the leaf, not at its base.
 */
#ifndef LEVEL
#error LEVEL is required
#endif
#if LEVEL < 0 || LEVEL > 2
#error unsupported G-stage level
#endif
#if defined(NAPOT) && (LEVEL != 0 || __riscv_xlen != 64)
#error NAPOT record test requires RV64 level 0
#endif
#if __riscv_xlen == 64
#define LOAD ld
#define STORE sd
#define HSTORE hsv.d
#define PTESIZE 8
#define HGATP_MODE 0x8000000000000000
#define GPA_BASE_1 0x200000
#define GPA_BASE_2 0x40000000
#else
#if LEVEL == 2
#error RV32 has no level-2 G-stage leaf
#endif
#define LOAD lw
#define STORE sw
#define HSTORE hsv.w
#define PTESIZE 4
#define HGATP_MODE 0x80000000
#define GPA_BASE_1 0x400000
#endif

.option norvc
.option norelax
.section .text.init, "ax"
.globl _start
_start:
  la t0, pmp_probe_done
  csrw mtvec, t0
  li t0, -1
  csrw pmpaddr0, t0
  li t0, 0x1f
  csrw pmpcfg0, t0
pmp_probe_done:
  la t0, fail
  csrw mtvec, t0

#if __riscv_xlen == 64
  li t0, (1 << 61)
  csrw menvcfg, t0
#else
  li t0, (1 << 29)
  csrw 0x31a, t0
#endif

  la t2, root
#if LEVEL == 0
  la t0, leaf
  srli t0, t0, 2
  ori t0, t0, 1
#if __riscv_xlen == 64
  la t1, middle
  STORE t0, 0(t1)
  srli t0, t1, 2
  ori t0, t0, 1
#endif
  STORE t0, 0(t2)
  la s1, leaf
#ifdef NAPOT
  la s2, target
  li s3, 0x20000
  li t0, 0xffff
  and s0, s2, t0
  add s0, s0, s3
  srli t0, s0, 12
  andi t0, t0, 0x1ff
  slli t0, t0, 3
  add s1, s1, t0
  li t0, -65536
  and t0, s2, t0
  srli t0, t0, 2
  li t1, 0x2057 /* NAPOT PPN bit 3 plus V R W U A. */
  or t0, t0, t1
  li t1, 0x8000000000000000
  or t0, t0, t1
#else
  addi s1, s1, 16 * PTESIZE
  la s2, target
  srli t0, s2, 2
  ori t0, t0, 0x57 /* V R W U A; D=0 */
  li s0, 0x10000
  li s3, 0x10000
#endif
  STORE t0, 0(s1)
#else
  la s2, target
  li t0, 0x80000000
  sub s0, s2, t0
#if LEVEL == 1
  li s3, GPA_BASE_1
#if __riscv_xlen == 64
  la s1, middle
  addi s1, s1, PTESIZE
  la t0, middle
  srli t0, t0, 2
  ori t0, t0, 1
  STORE t0, 0(t2)
#else
  addi s1, t2, PTESIZE
#endif
  li t0, 0x80000000
#else
  li s3, GPA_BASE_2
  addi s1, t2, PTESIZE
  li t0, 0x80000000
#endif
  srli t0, t0, 2
  ori t0, t0, 0x57 /* Superpage physical base is 0x80000000. */
  STORE t0, 0(s1)
  add s0, s0, s3
#endif

  la t0, logbuf
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 1
  csrw 0x681, t0 /* HDLTCTL: buffer PPN, SIZE=0, EN=1. */
  csrw 0x682, zero

  srli t0, t2, 12
  li t1, HGATP_MODE
  or t0, t0, t1
  csrw hgatp, t0
  csrw vsatp, zero
  hfence.gvma
  la t0, fail
  csrw stvec, t0
  li t0, 0x100
  csrs hstatus, t0
  la t0, body
  csrw mepc, t0
  li t0, 0x1800
  csrc mstatus, t0
  li t0, 0x800
  csrs mstatus, t0
  mret

body:
  li t0, 0x5a
  HSTORE t0, (s0)
  fence rw, rw
  csrr t1, 0x682
  li t2, 1
  bne t1, t2, fail
  la t1, logbuf
  LOAD t1, 0(t1)
  li t2, LEVEL * 2
  or t2, t2, s3
#ifdef NAPOT
  ori t2, t2, 0x80
#endif
  bne t1, t2, fail
  LOAD t1, 0(s1)
  andi t1, t1, 0x80
  beqz t1, fail
  la t1, target
  LOAD t1, 0(t1)
  bne t1, t0, fail
.globl pass
pass:
  li a0, 1
  j finish
.globl fail
fail:
  li a0, 3
finish:
  la t0, tohost
  STORE a0, 0(t0)
1: j 1b

.section .tohost, "aw"
.balign 64
.globl tohost, fromhost
tohost: .dword 0
fromhost: .dword 0

.section .data, "aw"
.balign 16384
root: .zero 16384
middle: .zero 4096
leaf: .zero 4096
target: .zero 4096
.balign 4096
logbuf: .zero 4096
