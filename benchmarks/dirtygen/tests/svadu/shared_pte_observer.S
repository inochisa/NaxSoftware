.option norvc
.section .text.init,"ax",@progbits
.globl _start
.type _start,@function
_start:
  csrr tp, mhartid
  la sp, m_stacks
  slli t0, tp, 12
  add sp, sp, t0
  li t0, 4096
  add sp, sp, t0
  la t0, m_trap
  csrw mtvec, t0

  bnez tp, .Lwait_tables
  /* Sv39x4: guest code GPA 0, data +4 KiB, synchronization +8 KiB. */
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

  /* Only the data leaf starts with A=D=0. */
  la t0, guest_code_page
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 0x5b         /* V|R|X|U|A */
  la t1, gpt_l0
  sd t0, 0(t1)
  la t0, guest_data_page
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 0x17         /* V|R|W|U; A=D=0 */
  sd t0, 8(t1)
  la t0, sync_page
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 0xd7         /* V|R|W|U|A|D */
  sd t0, 16(t1)

  la t0, guest_data_page
  sd zero, 0(t0)
  la t0, sync_page
  sd zero, 0(t0)           /* barrier count; load_done at +4 */
  sd zero, 8(t0)           /* store_done at +8; guest_error at +12 */
  fence rw,w
  la t0, tables_ready
  li t1, 1
  sw t1, 0(t0)

.Lwait_tables:
  la t0, tables_ready
.Ltables_spin:
  lw t1, 0(t0)
  beqz t1, .Ltables_spin
  fence r,rw

  /* Software initialized the page table: each hart locally fences first. */
  li t0, 0x2000000000000000
  csrs 0x30a, t0           /* menvcfg.HADE */
  csrs 0x60a, t0           /* henvcfg.HADE */
  la t0, gpt_root
  srli t0, t0, 12
  li t1, 8
  slli t1, t1, 60
  or t0, t0, t1
  csrw 0x680, t0           /* hgatp = Sv39x4 */
  hfence.gvma zero, zero
  csrw 0x280, zero         /* vsatp = Bare */

  la t0, hs_ready
  li t1, 1
  amoadd.w.aqrl t2, t1, (t0)
.Lready_spin:
  lw t2, 0(t0)
  li t3, 2
  bne t2, t3, .Lready_spin
  fence r,rw
  li t0, 0x1800
  csrc mstatus, t0
  li t0, 0x8000000000      /* mstatus.MPV */
  csrs mstatus, t0
  csrw mepc, zero          /* guest PC = 0 */
  mret

.align 2
m_trap:
  csrr t0, mcause
  li t1, 8                 /* VU ecall */
  bne t0, t1, fail
  la t0, finished
  li t1, 1
  amoadd.w.aqrl t2, t1, (t0)
  bnez tp, .Lsecondary_wait_verified
.Lfinished_spin:
  lw t2, 0(t0)
  li t3, 2
  bne t2, t3, .Lfinished_spin
  fence r,rw

  la t0, sync_page
  lw t1, 4(t0)
  li t2, 1
  bne t1, t2, fail
  lw t1, 8(t0)
  bne t1, t2, fail
  lw t1, 12(t0)
  bnez t1, fail
  la t0, guest_data_page
  ld t1, 0(t0)
  li t2, 0x67890
  bne t1, t2, fail

  /* Check the complete leaf, not merely A|D. */
  la t0, guest_data_page
  srli t0, t0, 12
  slli t0, t0, 10
  ori t0, t0, 0xd7
  la t1, gpt_l0
  ld t2, 8(t1)
  bne t2, t0, fail

  fence rw,w
  la t0, verified
  li t1, 1
  sw t1, 0(t0)
  j pass
.Lsecondary_wait_verified:
  la t0, verified
.Lverified_spin:
  lw t1, 0(t0)
  beqz t1, .Lverified_spin
  fence r,rw
  j pass

.globl fail
fail:
  j fail
.globl pass
pass:
  j pass

.section .guestcode,"ax",@progbits
.balign 4096
.globl guest_code_page
guest_code_page:
  li t0, 0x2000
  li t1, 1
  amoadd.w.aqrl t2, t1, (t0)
.Lguest_sync:
  lw t2, 0(t0)
  li t3, 2
  bne t2, t3, .Lguest_sync
  fence r,rw
  bnez tp, .Lwriter

  /* Hart 0 first accesses the D=0 translation by loading it. */
  li t0, 0x1000
.globl observer_initial_load
observer_initial_load:
  ld t1, 0(t0)
  bnez t1, .Lguest_error
  fence rw,w
  li t0, 0x2000
  li t1, 1
  sw t1, 4(t0)            /* release load_done */
.Lwait_store_done:
  lw t1, 12(t0)
  bnez t1, .Lguest_exit
  lw t1, 8(t0)
  beqz t1, .Lwait_store_done
  fence r,rw              /* acquire the remote store */

  li t0, 0x1000
.globl observer_readback_load
observer_readback_load:
  ld t1, 0(t0)
  li t2, 0x12345
  bne t1, t2, .Lguest_error
  li t1, 0x67890
.globl observer_store
observer_store:
  sd t1, 0(t0)            /* stale D=0 cache must not lose remote D */
  fence rw,rw
  ecall

.Lwriter:
  li t0, 0x2000
.Lwait_load_done:
  lw t1, 12(t0)
  bnez t1, .Lguest_exit
  lw t1, 4(t0)
  beqz t1, .Lwait_load_done
  fence r,rw
  li t0, 0x1000
  li t1, 0x12345
.globl writer_store
writer_store:
  sd t1, 0(t0)
  fence rw,w
  li t0, 0x2000
  li t1, 1
  sw t1, 8(t0)            /* release store_done */
.Lguest_exit:
  ecall

.Lguest_error:
  li t0, 0x2000
  li t1, 1
  sw t1, 12(t0)
  fence rw,w
  ecall

.section .data,"aw",@progbits
.balign 4096
.globl guest_data_page
guest_data_page:
  .zero 4096
.balign 4096
.globl sync_page
sync_page:
  .zero 4096
.balign 4
tables_ready: .word 0
hs_ready: .word 0
finished: .word 0
verified: .word 0

.section .pagetables,"aw",@nobits
.balign 16384
gpt_root: .skip 16384
.balign 4096
gpt_l1: .skip 4096
.balign 4096
.globl gpt_l0
gpt_l0: .skip 4096
.balign 4096
m_stacks: .skip 8192
