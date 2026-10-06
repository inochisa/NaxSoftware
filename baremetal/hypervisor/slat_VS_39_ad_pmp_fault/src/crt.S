/* Svadu G-stage A/D updates: a readable but non-writable leaf PTE page. */
.option norvc

.section .text.init,"ax",@progbits
.globl _start
_start:
  la sp, m_stack_end
  la t0, m_trap
  csrw mtvec, t0
  csrw medeleg, zero
  csrw mideleg, zero
  csrw satp, zero
  csrw 0x280, zero             /* vsatp = Bare */

  /* Sv39x4 root -> L1 -> L0.  Only GPA 0 (code) and 0x1000 (data). */
  la t0, gpt_l1
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 1
  la t1, gpt_root
  sd t0, 0(t1)
  la t0, gpt_l0
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 1
  la t1, gpt_l1
  sd t0, 0(t1)

  la t0, guest_code_page
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 0x5b           /* V|R|X|U|A */
  la t1, gpt_l0
  sd t0, 0(t1)
  la t0, guest_data_page
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 0xd7           /* V|R|W|U|A|D */
  sd t0, 8(t1)
  la t0, guest_data_page
  sd zero, 0(t0)

  li t0, 0x2000000000000000 /* menvcfg.ADUE and henvcfg.ADUE */
  csrs 0x30a, t0
  csrs 0x60a, t0
  csrr t1, 0x30a
  and t1, t1, t0
  bne t1, t0, fail

  /* PMP0: R-only G-stage leaf table page.  PMP1: RWX catch-all. */
  csrw pmpcfg0, zero
  la t0, gpt_l0
  srli t0, t0, 2
  ori t0, t0, 0x1ff         /* 4 KiB NAPOT encoding */
  csrw pmpaddr0, t0
  li t0, 0x1fffffffffffff
  csrw pmpaddr1, t0
  li t0, 0x1f19            /* entry 0: NAPOT|R; entry 1: NAPOT|RWX */
  csrw pmpcfg0, t0
  csrr t1, pmpcfg0
  li t2, 0xffff
  and t1, t1, t2
  bne t1, t0, fail
  la t0, gpt_l0
  srli t0, t0, 2
  ori t0, t0, 0x1ff
  csrr t1, pmpaddr0
  bne t1, t0, fail
  /* Physical address width is WARL; low 30 ones cover this <4 GiB ELF. */
  li t0, 0x3fffffff
  csrr t1, pmpaddr1
  and t1, t1, t0
  bne t1, t0, fail
  sfence.vma zero, zero
  hfence.gvma zero, zero

  la t0, gpt_root
  srli t0, t0, 12
  li t1, 8
  slli t1, t1, 60
  or t0, t0, t1
  csrw 0x680, t0            /* hgatp = Sv39x4 */
  hfence.gvma zero, zero

  li s0, 0                  /* stage: control, A fault, D fault */
  la t0, control_entry
  j enter_guest

enter_guest:
  la t1, guest_code_page
  sub t0, t0, t1           /* VS PC: guest code mapped at GPA zero */
  li t1, 0x1800
  csrc mstatus, t1
  li t1, 0x8000000800       /* MPV=1, MPP=S */
  csrs mstatus, t1
  csrw mepc, t0
  mret

.align 2
m_trap:
  csrr t0, mcause
  csrr t1, mepc
  beqz s0, check_control
  li t2, 1
  beq s0, t2, check_a_fault
  li t2, 2
  beq s0, t2, check_d_fault
  j fail

check_control:
  li t2, 3                  /* guest ebreak after successful store */
  bne t0, t2, fail
  la t2, control_done
  la t3, guest_code_page
  sub t2, t2, t3
  bne t1, t2, fail
  la t2, guest_data_page
  ld t3, 0(t2)
  li t4, 0x11
  bne t3, t4, fail
  la t2, gpt_l0
  ld t3, 8(t2)
  la t4, guest_data_page
  srli t4, t4, 12
  slli t4, t4, 10
  ori t4, t4, 0xd7
  bne t3, t4, fail

  /* Software starts a new A=0 epoch; invalidate its cached translation. */
  li t5, 0x17
  j set_test_leaf

check_a_fault:
  li t2, 5                  /* load access fault, not guest-page-fault */
  bne t0, t2, fail
  la t2, faulting_load
  la t3, guest_code_page
  sub t2, t2, t3
  bne t1, t2, fail
  li t5, 0x17
  jal check_unchanged
  li t5, 0x57               /* A=1,D=0: only D update is needed */
  j set_test_leaf

check_d_fault:
  li t2, 7                  /* store access fault, not guest-page-fault */
  bne t0, t2, fail
  la t2, faulting_store
  la t3, guest_code_page
  sub t2, t2, t3
  bne t1, t2, fail
  li t5, 0x57
  jal check_unchanged
  j pass

/* Expect complete PTE and guest data unchanged by a failed A/D update. */
check_unchanged:
  la t2, guest_data_page
  ld t3, 0(t2)
  li t4, 0x11
  bne t3, t4, fail
  srli t4, t2, 12
  slli t4, t4, 10
  or t4, t4, t5
  la t2, gpt_l0
  ld t3, 8(t2)
  bne t3, t4, fail
  ret

set_test_leaf:
  la t2, guest_data_page
  srli t2, t2, 12
  slli t2, t2, 10
  or t2, t2, t5
  la t3, gpt_l0
  sd t2, 8(t3)              /* M-mode write to unlocked PMP region */
  fence rw,w
  hfence.gvma zero, zero   /* software PTE modification -> local fence */
  addi s0, s0, 1
  li t2, 1
  beq s0, t2, launch_a
  la t0, store_entry
  j enter_guest
launch_a:
  la t0, load_entry
  j enter_guest

.globl fail
fail:
  j fail
.globl pass
pass:
  j pass

.section .text,"ax",@progbits
.balign 4096
.globl guest_code_page
guest_code_page:
.globl control_entry
control_entry:
  li t0, 0x1000
  li t1, 0x11
.globl control_store
control_store:
  sd t1, 0(t0)
.globl control_done
control_done:
  ebreak
.globl load_entry
load_entry:
  li t0, 0x1000
.globl faulting_load
faulting_load:
  ld t1, 0(t0)
  ebreak                   /* any unexpected completion must fail */
.globl store_entry
store_entry:
  li t0, 0x1000
  li t1, 0x22
.globl faulting_store
faulting_store:
  sd t1, 0(t0)
  ebreak

.section .data,"aw",@progbits
.balign 4096
.globl guest_data_page
guest_data_page:
  .zero 4096

.section .bss,"aw",@nobits
.balign 16384
gpt_root: .skip 16384
.balign 4096
gpt_l1: .skip 4096
.balign 4096
.globl gpt_l0
gpt_l0: .skip 4096
.balign 4096
m_stack: .skip 4096
m_stack_end:
