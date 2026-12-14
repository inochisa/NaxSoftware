#include "dirtygen_perf_mc.h"
#ifdef DIRTYGEN_MC_REARM_MINI
.file "dirtygen_perf_mc_startup.S"
#endif
.option norvc

.section .text.init
.align 6
.globl _start
.type _start,@function
_start:
  csrr tp, mhartid
  la t0, dirtygen_perf_mc_selection
  ld t1, PERF_MC_SELECTION_HART_COUNT(t0)
  bgeu tp, t1, dirtygen_perf_mc_park

  la sp, dirtygen_perf_mc_stack_space
  slli t0, tp, 12
  add sp, sp, t0
  li t0, 4096
  add sp, sp, t0
  csrw satp, zero
  csrw medeleg, zero
  csrw mideleg, zero
  la t0, dirtygen_perf_mc_machine_trap
  csrw mtvec, t0
  la t0, dirtygen_perf_mc_hs_trap
  csrw stvec, t0
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  la t0, dirtygen_perf_mc_trap_stack_space
  slli t1, tp, 12
  add t0, t0, t1
  li t1, 4096
  add t0, t0, t1
  csrw sscratch, t0
#endif

  /* Four SHDLT-specific HPM events, readable from HS after delegation. */
  li t0, 0x30
  csrw PERF_MC_CSR_MHPMEVENT3, t0
  li t0, 0x31
  csrw PERF_MC_CSR_MHPMEVENT4, t0
  li t0, 0x32
  csrw PERF_MC_CSR_MHPMEVENT5, t0
  li t0, 0x33
  csrw PERF_MC_CSR_MHPMEVENT6, t0
  li t0, 0x7d
  csrs mcounteren, t0
  csrs hcounteren, t0

  li t0, PERF_MC_MENVCFG_ADUE
  csrs menvcfg, t0
  csrs henvcfg, t0
  li t0, (1 << 10) | (1 << 20) | (1 << 21) | (1 << 23) | (1 << 24)
  csrs medeleg, t0

#ifndef DIRTYGEN_MC_REARM_MINI
  mv a0, tp
  la a1, dirtygen_perf_mc_guest_start
  la t0, dirtygen_perf_mc_guest_end
  sub a2, t0, a1
  call dirtygen_perf_mc_boot
  /* FENCE.I encoding; keep the requested rv64ia_zicsr build string. */
  .word 0x0000100f
#endif

  li t0, PERF_MC_MSTATUS_MPP | PERF_MC_MSTATUS_MPV
  csrc mstatus, t0
  li t0, PERF_MC_MSTATUS_MPP_HS
  csrs mstatus, t0
  la t0, dirtygen_perf_mc_hs_entry
  csrw mepc, t0
  mret

.align 2
dirtygen_perf_mc_hs_entry:
  la t0, dirtygen_perf_mc_hs_trap
  csrw stvec, t0
  csrw vsatp, zero
#ifdef DIRTYGEN_MC_REARM_MINI
  mv a0, tp
  call dirtygen_mc_rearm_mini
  beqz a0, fail
  j pass
dirtygen_perf_mc_hs_trap:
  j fail
#else
  call dirtygen_perf_mc_root
  srli t0, a0, 12
  li t1, PERF_MC_HGATP_MODE_SV39X4
  slli t1, t1, 60
  or t0, t0, t1
  csrw PERF_MC_CSR_HGATP, t0
  PERF_MC_HFENCE_GVMA()

dirtygen_perf_mc_hs_loop:
  mv a0, tp
  call dirtygen_perf_mc_prepare_next
  beqz a0, dirtygen_perf_mc_hs_done
  li t0, PERF_MC_SSTATUS_SPP
  csrs sstatus, t0
  li t0, PERF_MC_HSTATUS_SPV
  csrs hstatus, t0
  li t0, PERF_MC_GUEST_CODE_GPA
  csrw sepc, t0
  sret

dirtygen_perf_mc_hs_after_guest:
  mv a0, tp
  call dirtygen_perf_mc_complete
  j dirtygen_perf_mc_hs_loop

.align 2
dirtygen_perf_mc_hs_done:
  mv a0, tp
  call dirtygen_perf_mc_finish
  beqz a0, fail
  j pass

.align 2
dirtygen_perf_mc_hs_trap:
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  j dirtygen_perf_mc_wp_trap_entry
#else
  addi sp, sp, -16
  sd ra, 0(sp)
  sd tp, 8(sp)

  /* Freeze first; all subsequent inspection is outside the timed window. */
  li t0, 1
  csrc PERF_MC_CSR_HDLTCTL, t0
  fence rw, rw
  mv a0, tp
  csrr a1, scause
  csrr a2, sepc
  csrr a3, stval
  csrr a4, PERF_MC_CSR_HTVAL
  call dirtygen_perf_mc_record_trap

  ld ra, 0(sp)
  ld tp, 8(sp)
  addi sp, sp, 16
  j dirtygen_perf_mc_hs_after_guest
#endif

#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
.align 2
dirtygen_perf_mc_wp_trap_entry:
  csrrw sp, sscratch, sp
  addi sp, sp, -256
#ifdef DIRTYGEN_PERF_MC_ACCESS
  /* s0 carries the start across the C dispatch. Never time terminal ECALL. */
  sd s0, 64(sp)
  csrr s0, scause
  addi s0, s0, -23
  bnez s0, 1f
  fence rw, i
  rdcycle s0
  fence i, rw
1:
#endif
  sd ra, 8(sp)
  sd gp, 24(sp)
  sd tp, 32(sp)
  sd t0, 40(sp)
  sd t1, 48(sp)
  sd t2, 56(sp)
#ifndef DIRTYGEN_PERF_MC_ACCESS
  sd s0, 64(sp)
#endif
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

  mv a0, tp
  mv a1, sp
  csrr a2, scause
  csrr a3, sepc
  csrr a4, stval
  csrr a5, PERF_MC_CSR_HTVAL
  call dirtygen_perf_mc_wp_trap_dispatch
  li t0, 1
  bne a0, t0, dirtygen_perf_mc_wp_trap_terminal

  ld ra, 8(sp)
  ld gp, 24(sp)
  ld tp, 32(sp)
#ifndef DIRTYGEN_PERF_MC_ACCESS
  ld t0, 40(sp)
  ld t1, 48(sp)
#endif
  ld t2, 56(sp)
#ifndef DIRTYGEN_PERF_MC_ACCESS
  ld s0, 64(sp)
#endif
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
#ifdef DIRTYGEN_PERF_MC_ACCESS
  /* Only accepted WP retries reach here. x0's unused slot holds the record. */
  ld t1, 0(sp)
  fence rw, i
  rdcycle t0
  fence i, rw
  sd s0, 0(t1)
  sd t0, 8(t1)
  ld s0, 64(sp)
  ld t0, 40(sp)
  ld t1, 48(sp)
#endif
  addi sp, sp, 256
  csrrw sp, sscratch, sp
  sret

dirtygen_perf_mc_wp_trap_terminal:
  addi sp, sp, 256
  csrw sscratch, sp
  la sp, dirtygen_perf_mc_stack_space
  slli t0, tp, 12
  add sp, sp, t0
  li t0, 4096
  add sp, sp, t0
  j dirtygen_perf_mc_hs_after_guest
#endif
#endif

.align 2
dirtygen_perf_mc_machine_trap:
  j fail

.align 2
dirtygen_perf_mc_park:
  wfi
  j dirtygen_perf_mc_park

.align 2
.globl pass
pass:
  j pass

.align 2
.globl fail
fail:
  j fail
