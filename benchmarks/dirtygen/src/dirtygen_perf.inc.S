/* Independent dirtygen performance coordinator and shared VS workloads. */

#if defined(DIRTYGEN_PERF_WP_EPOCH) || defined(DIRTYGEN_PERF_NO_TRACKING)
#define DIRTYGEN_PERF_WP_GUEST_CONTRACT
#endif
#ifdef DIRTYGEN_PERF_RANDOM
#include "dirtygen_perf_random.h"
#endif

#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_EPOCH)
#ifdef DIRTYGEN_PERF_WP_EPOCH
#include "dirtygen_perf_wp_epoch.h"
#else
#include "dirtygen_epoch.h"
#endif

dirtygen_perf_hs_start:
  call dirtygen_perf_init
  li s1, 0                         /* run 0 warmup; runs 1..5 measured */

dirtygen_perf_run_loop:
#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_EPOCH)
  .globl dirtygen_perf_epoch_trace_start
dirtygen_perf_epoch_trace_start:
  nop
#endif
  li a0, 0
  seqz a1, s1
  beqz s1, 1f
  addi a2, s1, -1
  j 2f
1:
  li a2, 0
2:
  call dirtygen_perf_fixture
  fence rw, rw
  call dirtygen_perf_prepare_ptes
  call dirtygen_perf_activate

  /* The guest arguments and workload are shared with the legacy image. */
  li a0, TRACKED_GPA_BASE
  la t0, dirtygen_perf_current_pages
  ld a1, 0(t0)
  la t0, dirtygen_perf_current_value_prefix
  ld a2, 0(t0)
  la t0, dirtygen_perf_current_pattern
  ld a3, 0(t0)
  la t0, dirtygen_perf_current_operations
  ld a4, 0(t0)
  la a5, dirtygen_perf_guest_entry
  SPA2GPA_VCODE(a5)
  RVTEST_SRET_VS(a5)
#else
dirtygen_perf_hs_start:
  call dirtygen_perf_init
  li s0, 0                         /* first configuration to consider */

dirtygen_perf_config_loop:
  mv a0, s0
  call dirtygen_perf_next_config
  li t0, DIRTYGEN_PERF_CONFIG_COUNT
  bgeu a0, t0, dirtygen_perf_done
  mv s0, a0                        /* selected config */
  li s1, 0                         /* run 0 warmup; runs 1..5 measured */

dirtygen_perf_run_loop:
  mv a0, s0
  seqz a1, s1
  beqz s1, 1f
  addi a2, s1, -1
  j 2f
1:
  li a2, 0
2:
  call dirtygen_perf_fixture
  fence rw, rw

  /* epoch begins immediately before the first PTE rearm operation. */
  csrr s2, cycle
  mv s3, s2
  la t0, dirtygen_perf_epoch_start
  sd s2, 0(t0)
  call dirtygen_perf_prepare_ptes
  HFENCE_GVMA(zero, zero)
  call dirtygen_perf_activate
  csrr t0, cycle
  sub t0, t0, s3
  la t1, dirtygen_perf_prepare_cycles
  sd t0, 0(t1)

  /* Set every guest argument before the workload reads either counter. */
  li a0, TRACKED_GPA_BASE
  la t0, dirtygen_perf_current_pages
  ld a1, 0(t0)
  la t0, dirtygen_perf_current_value_prefix
  ld a2, 0(t0)
  la t0, dirtygen_perf_current_pattern
  ld a3, 0(t0)
  la t0, dirtygen_perf_current_operations
  ld a4, 0(t0)
  la a5, dirtygen_perf_guest_entry
  SPA2GPA_VCODE(a5)
  RVTEST_SRET_VS(a5)
#endif

.align 6
dirtygen_perf_guest_entry:
#ifdef DIRTYGEN_PERF_WP_GUEST_CONTRACT
  li s6, 0x5750444952545931
#endif
#ifdef DIRTYGEN_PERF_RANDOM
  /* The frozen input occupies the first non-tracked guest data alias. */
  li a6, DIRTYGEN_RANDOM_PAGE_IDS_GPA
  li t0, 0
#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_GUEST_CONTRACT)
  .globl dirtygen_perf_random_timed_start
dirtygen_perf_random_timed_start:
#endif
  csrr s4, cycle
  csrr s5, instret
dirtygen_perf_guest_random_loop:
  slli t1, t0, 1
  add t1, a6, t1
  lhu t2, 0(t1)
  slli t2, t2, RISCV_PGSHIFT
  add t3, a0, t2
  addi t4, t0, 1
  .globl dirtygen_perf_guest_random_store
dirtygen_perf_guest_random_store:
  sd t4, 0(t3)
  addi t0, t0, 1
  bltu t0, a4, dirtygen_perf_guest_random_loop
  j dirtygen_perf_guest_complete
#else
  li t0, DIRTYGEN_PERF_PATTERN_REPEAT
  beq a3, t0, dirtygen_perf_guest_repeat

  /* UNIQUE: one 64-bit store to each of a1 consecutive pages. */
  li t0, 0
  li t1, RISCV_PGSIZE
#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_GUEST_CONTRACT)
  .globl dirtygen_perf_unique_timed_start
dirtygen_perf_unique_timed_start:
#endif
  csrr s4, cycle
  csrr s5, instret
dirtygen_perf_guest_unique_loop:
  or t2, a2, t0
#ifdef DIRTYGEN_PERF_WP_GUEST_CONTRACT
  .globl dirtygen_perf_guest_unique_store
dirtygen_perf_guest_unique_store:
#endif
  sd t2, 0(a0)
  add a0, a0, t1
  addi t0, t0, 1
  bltu t0, a1, dirtygen_perf_guest_unique_loop
  j dirtygen_perf_guest_complete

.align 6
dirtygen_perf_guest_repeat:
  /* REPEAT: a4 stores to the first page with a changing value. */
  li t0, 0
#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_GUEST_CONTRACT)
  .globl dirtygen_perf_repeat_timed_start
dirtygen_perf_repeat_timed_start:
#endif
  csrr s4, cycle
  csrr s5, instret
dirtygen_perf_guest_repeat_loop:
  or t2, a2, t0
#ifdef DIRTYGEN_PERF_WP_GUEST_CONTRACT
  .globl dirtygen_perf_guest_repeat_store
dirtygen_perf_guest_repeat_store:
#endif
  sd t2, 0(a0)
  addi t0, t0, 1
  bltu t0, a4, dirtygen_perf_guest_repeat_loop
#endif

dirtygen_perf_guest_complete:
  fence rw, rw
  csrr t3, cycle
  csrr t4, instret
#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_GUEST_CONTRACT)
  .globl dirtygen_perf_timed_end
dirtygen_perf_timed_end:
#endif
  sub a0, t3, s4
  sub a1, t4, s5
#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_GUEST_CONTRACT)
  /* Absolute boundaries are outside the unchanged counter interval. */
  mv a2, s4
  mv a3, t3
#endif
  ecall
  unimp

dirtygen_perf_trap_handler:
#ifndef DIRTYGEN_PERF_WP_EPOCH
  la t0, trap_scause
  ld t1, 0(t0)
  li t2, CAUSE_VIRTUAL_SUPERVISOR_ECALL
  bne t1, t2, dirtygen_perf_unexpected_trap

  la t0, dirtygen_perf_workload_cycles
  sd a0, 0(t0)
  la t0, dirtygen_perf_workload_instret
  sd a1, 0(t0)
#ifdef DIRTYGEN_PERF_EPOCH
  la t0, dirtygen_perf_epoch_workload_start
  sd a2, 0(t0)
  la t0, dirtygen_perf_epoch_workload_end
  sd a3, 0(t0)
#endif
#else
dirtygen_perf_wp_terminal:
#endif
  call dirtygen_perf_collect
#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_EPOCH)
  .globl dirtygen_perf_epoch_trace_end
dirtygen_perf_epoch_trace_end:
  nop
#endif
  addi s1, s1, 1
#if defined(DIRTYGEN_PERF_EPOCH) || defined(DIRTYGEN_PERF_WP_EPOCH)
  li t0, DIRTYGEN_EPOCH_RUNS
  bltu s1, t0, dirtygen_perf_run_loop
  j dirtygen_perf_done
#else
  li t0, DIRTYGEN_PERF_RUNS_PER_CONFIG
  bltu s1, t0, dirtygen_perf_run_loop
  addi s0, s0, 1
  j dirtygen_perf_config_loop
#endif

dirtygen_perf_unexpected_trap:
  call dirtygen_perf_unexpected
  li TESTNUM, 21
  j fail

dirtygen_perf_done:
  call dirtygen_perf_finish
  bnez a0, dirtygen_perf_oracle_fail
  j pass

dirtygen_perf_oracle_fail:
  li TESTNUM, 22
  j fail

#ifdef DIRTYGEN_PERF_WP_EPOCH
.align 2
dirtygen_perf_wp_trap_entry:
  csrrw sp, sscratch, sp
  addi sp, sp, -256
  sd ra, 8(sp)
  sd gp, 24(sp)
  sd tp, 32(sp)
  sd t0, 40(sp)
  sd t1, 48(sp)
  sd t2, 56(sp)
  sd s0, 64(sp)
  sd s1, 72(sp)
  sd a0, 80(sp)
  sd a1, 88(sp)
  sd a2, 96(sp)
  sd a3, 104(sp)
  sd a4, 112(sp)
  sd a5, 120(sp)
  sd a6, 128(sp)
  sd a7, 136(sp)
  sd s2, 144(sp)
  sd s3, 152(sp)
  sd s4, 160(sp)
  sd s5, 168(sp)
  sd s6, 176(sp)
  sd s7, 184(sp)
  sd s8, 192(sp)
  sd s9, 200(sp)
  sd s10, 208(sp)
  sd s11, 216(sp)
  sd t3, 224(sp)
  sd t4, 232(sp)
  sd t5, 240(sp)
  sd t6, 248(sp)
  csrr t0, sscratch
  sd t0, 16(sp)

  mv a0, sp
  csrr a1, scause
  csrr a2, sepc
  csrr a3, stval
  csrr a4, htval
  call dirtygen_perf_wp_trap_dispatch
  li t0, 1
  beq a0, t0, dirtygen_perf_wp_trap_resume
  beqz a0, dirtygen_perf_wp_trap_terminal
  j dirtygen_perf_wp_trap_error

dirtygen_perf_wp_trap_resume:
  ld ra, 8(sp)
  ld gp, 24(sp)
  ld tp, 32(sp)
  ld t0, 40(sp)
  ld t1, 48(sp)
  ld t2, 56(sp)
  ld s0, 64(sp)
  ld s1, 72(sp)
  ld a0, 80(sp)
  ld a1, 88(sp)
  ld a2, 96(sp)
  ld a3, 104(sp)
  ld a4, 112(sp)
  ld a5, 120(sp)
  ld a6, 128(sp)
  ld a7, 136(sp)
  ld s2, 144(sp)
  ld s3, 152(sp)
  ld s4, 160(sp)
  ld s5, 168(sp)
  ld s6, 176(sp)
  ld s7, 184(sp)
  ld s8, 192(sp)
  ld s9, 200(sp)
  ld s10, 208(sp)
  ld s11, 216(sp)
  ld t3, 224(sp)
  ld t4, 232(sp)
  ld t5, 240(sp)
  ld t6, 248(sp)
  addi sp, sp, 256
  csrrw sp, sscratch, sp
  sret

dirtygen_perf_wp_trap_terminal:
  addi sp, sp, 256
  csrw sscratch, sp
  la sp, stack_top
  j dirtygen_perf_wp_terminal

dirtygen_perf_wp_trap_error:
  addi sp, sp, 256
  csrw sscratch, sp
  la sp, stack_top
  call dirtygen_perf_unexpected
  li TESTNUM, 23
  j fail
#endif

#ifdef DIRTYGEN_PERF_WP_GUEST_CONTRACT
#undef DIRTYGEN_PERF_WP_GUEST_CONTRACT
#endif
