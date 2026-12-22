#include "dirtygen_perf_mc_epoch.h"
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
#include "dirtygen_wp_timing.h"
#endif

#define UART_ADDRESS UINT64_C(0x10000000)
#define LOG_SENTINEL UINT64_C(0xe11e000000000000)
#define VALUE_PREFIX UINT64_C(0x4d43000000000000)

struct dirtygen_perf_mc_epoch_hart_state {
  uint64_t sample;
  uint64_t reserved[7];
};

struct dirtygen_perf_mc_epoch_sync {
  volatile uint64_t pte_generation;
  volatile uint64_t hfence_count;
  volatile uint64_t hfence_release;
  volatile uint64_t reset_count;
  volatile uint64_t resume_generation;
  volatile uint64_t resume_count;
  volatile uint64_t rearm_count;
  uint64_t reserved;
};

_Static_assert(sizeof(struct dirtygen_perf_mc_epoch_hart_state) == 64,
               "epoch MC hart state must occupy one cache line");
_Static_assert(sizeof(struct dirtygen_perf_mc_epoch_sync) == 64,
               "epoch MC synchronization state must occupy one cache line");

static volatile uint64_t boot_ready __attribute__((aligned(64)));
static volatile uint64_t terminal_decision __attribute__((aligned(64)));
static struct dirtygen_perf_mc_epoch_hart_state
    hart_state[DIRTYGEN_PERF_MC_MAX_HARTS] __attribute__((aligned(64)));
static struct dirtygen_perf_mc_epoch_sync epoch_sync
    __attribute__((aligned(64)));
static struct dirtygen_perf_mc_epoch_sample samples[DIRTYGEN_EPOCH_RUNS];
static uint64_t pte_snapshot[DIRTYGEN_EPOCH_TRACKED_PAGES];
#ifdef DIRTYGEN_PERF_MC_ACCESS
static struct dirtygen_mc_fault_record
    fault_records[DIRTYGEN_PERF_MC_MAX_HARTS][DIRTYGEN_EPOCH_RUNS][MC_ACCESS_PAGES]
    __attribute__((aligned(64)));
#else
static uint64_t log_snapshot[DIRTYGEN_PERF_MC_MAX_HARTS * DIRTYGEN_PERF_MC_LOG_CAPACITY];
#endif
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
static volatile uint64_t wp_live_bitmap[DIRTYGEN_WP_BITMAP_WORDS]
    __attribute__((aligned(64)));
static uint64_t wp_clean_ptes[DIRTYGEN_WP_TRACKED_PAGES];
#endif

static volatile uint64_t *barrier_count(void) {
  return (volatile uint64_t *)(uintptr_t)(PERF_MC_SHARED_CONTROL +
                                          PERF_MC_BARRIER_COUNT);
}

static volatile uint64_t *barrier_generation(void) {
  return (volatile uint64_t *)(uintptr_t)(PERF_MC_SHARED_CONTROL +
                                          PERF_MC_BARRIER_GENERATION);
}

static struct dirtygen_perf_mc_command *command(uint64_t hart) {
  return (struct dirtygen_perf_mc_command *)(uintptr_t)(
      PERF_MC_SHARED_CONTROL + PERF_MC_CONTROL_SLOT_BASE +
      hart * PERF_MC_CONTROL_SLOT_STRIDE);
}

#ifdef DIRTYGEN_PERF_MC_RANDOM
/* At -Os an out-of-line address calculation spills trap arguments on every fault. */
__attribute__((always_inline))
#endif
static inline struct dirtygen_perf_mc_epoch_hart_result *result(uint64_t hart,
                                                                uint64_t sample) {
#ifdef DIRTYGEN_PERF_MC_RANDOM
  return (struct dirtygen_perf_mc_epoch_hart_result *)mc_random_result_slot(hart, sample);
#else
  return (struct dirtygen_perf_mc_epoch_hart_result *)(uintptr_t)(
      PERF_MC_RESULT_PAGE(hart) + sample * 512);
#endif
}

#ifdef DIRTYGEN_PERF_MC_ACCESS
static struct dirtygen_mc_rearm_record *rearm_record(uint64_t hart, uint64_t sample) {
#ifdef DIRTYGEN_PERF_MC_RANDOM
  return (struct dirtygen_mc_rearm_record *)(mc_random_result_slot(hart, sample) +
                                             MC_RANDOM_RESULT_BYTES);
#else
  return (struct dirtygen_mc_rearm_record *)(uintptr_t)(
      PERF_MC_RESULT_PAGE(hart) + DIRTYGEN_EPOCH_RUNS * 512) + sample;
#endif
}
#endif

static uint64_t amoadd(volatile uint64_t *address, uint64_t value) {
  uint64_t old;

  __asm__ volatile("amoadd.d.aqrl %0, %2, (%1)"
                   : "=r"(old)
                   : "r"(address), "r"(value)
                   : "memory");
  return old;
}

static void release_store(volatile uint64_t *address, uint64_t value) {
  __asm__ volatile("fence rw,w" ::: "memory");
  *address = value;
}

static uint64_t acquire_load(volatile uint64_t *address) {
  uint64_t value = *address;

  __asm__ volatile("fence r,rw" ::: "memory");
  return value;
}

static void wait_for(volatile uint64_t *address, uint64_t value) {
  while (acquire_load(address) != value) {}
}

static void wait_at_least(volatile uint64_t *address, uint64_t value) {
  while (acquire_load(address) < value) {}
}

static void hs_barrier(void) {
  volatile uint64_t *count = barrier_count();
  volatile uint64_t *generation_address = barrier_generation();
  uint64_t generation = *generation_address;

  if (amoadd(count, 1) == dirtygen_perf_mc_selection.hart_count - 1) {
    *count = 0;
    release_store(generation_address, generation + 1);
  } else {
    wait_for(generation_address, generation + 1);
  }
}

static void zero_words(uint64_t address, uint64_t count) {
  volatile uint64_t *words = (volatile uint64_t *)(uintptr_t)address;

  for (uint64_t index = 0; index < count; ++index)
    words[index] = 0;
}

static uint64_t read_cycle_ordered(void) {
  uint64_t value;

  __asm__ volatile("fence rw,i\n"
                   "csrr %0, cycle\n"
                   "fence i,rw"
                   : "=r"(value) :: "memory");
  return value;
}

#ifndef DIRTYGEN_PERF_WP_TIMING_V2
static uint64_t timing_add(uint64_t left, uint64_t right,
                           uint64_t *errors) {
  uint64_t sum = left + right;

  if (sum < left)
    ++*errors;
  return sum;
}
#endif

static uint64_t read_hdltidx(void) {
  uint64_t value;
  __asm__ volatile("csrr %0, 0x682" : "=r"(value) :: "memory");
  return value;
}

static void write_hdltidx(uint64_t value) {
  __asm__ volatile("csrw 0x682, %0" :: "r"(value) : "memory");
}

static uint64_t read_hdltctl(void) {
  uint64_t value;
  __asm__ volatile("csrr %0, 0x681" : "=r"(value) :: "memory");
  return value;
}

static void write_hdltctl(uint64_t value) {
  __asm__ volatile("csrw 0x681, %0" :: "r"(value) : "memory");
}

static void local_hfence(void) {
  __asm__ volatile(".insn r 0x73, 0x0, 0x31, x0, x0, x0" ::: "memory");
}

static uint64_t read_hpm(uint64_t slot) {
  uint64_t value = 0;

  switch (slot) {
    case 0: __asm__ volatile("csrr %0, hpmcounter3" : "=r"(value)); break;
    case 1: __asm__ volatile("csrr %0, hpmcounter4" : "=r"(value)); break;
    case 2: __asm__ volatile("csrr %0, hpmcounter5" : "=r"(value)); break;
    case 3: __asm__ volatile("csrr %0, hpmcounter6" : "=r"(value)); break;
    default: break;
  }
  return value;
}

static uint64_t harvest_backend(void) {
  return dirtygen_perf_mc_selection.reserved[0];
}

static uint64_t logger_base_control(uint64_t hart) {
  return (PERF_MC_LOG_BUFFER(hart) >> 12) << 10;
}

static uint64_t log_sentinel(uint64_t hart, uint64_t slot) {
  return LOG_SENTINEL ^ (hart << 12) ^ slot;
}

static volatile uint64_t *first_tracked_pte(void) {
  return (volatile uint64_t *)(uintptr_t)(
      PERF_MC_SHARED_L2 + (PERF_MC_TRACKED_GPA >> 12) * 8);
}

static uint64_t tracked_pte_value(uint64_t page) {
  uint64_t flags = PERF_MC_PTE_V | PERF_MC_PTE_R |
                   PERF_MC_PTE_U | PERF_MC_PTE_A;

#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  if (harvest_backend() == DIRTYGEN_WP_BACKEND_SHDLT)
    flags |= PERF_MC_PTE_W;
#else
  flags |= PERF_MC_PTE_W;
#endif

  return (((PERF_MC_TRACKED_DATA + page * 4096) >> 12)
          << PERF_MC_PTE_PPN_SHIFT) | flags;
}

static uint64_t workload_operations(uint64_t hart) {
#ifdef DIRTYGEN_PERF_MC_ACCESS
  (void)hart;
  return DIRTYGEN_PERF_MC_ACCESS_OPERATIONS;
#else
  switch (dirtygen_perf_mc_selection.workload) {
    case DIRTYGEN_PERF_MC_PRIVATE_STRONG: {
      uint64_t harts = dirtygen_perf_mc_selection.hart_count;
      return harts == 1 ? 128 : (harts == 2 ? 64 : 32);
    }
    case DIRTYGEN_PERF_MC_PRIVATE_WEAK:
      return 32;
    case DIRTYGEN_PERF_MC_SAME_PTE:
      return 1;
#ifdef DIRTYGEN_PERF_MC_REPEAT
    case DIRTYGEN_PERF_MC_REPEAT_PRIVATE:
    case DIRTYGEN_PERF_MC_REPEAT_SHARED:
      return dirtygen_perf_mc_repeat_operations;
#endif
    default:
      (void)hart;
      return 0;
  }
#endif
}

static uint64_t workload_first_page(uint64_t hart, uint64_t operations) {
#ifdef DIRTYGEN_PERF_MC_ACCESS
  (void)operations;
  return MC_ACCESS_SHARED ? 0 : hart * MC_ACCESS_PAGES;
#else
#ifdef DIRTYGEN_PERF_MC_REPEAT
  if (dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_REPEAT_PRIVATE)
    return hart;
  if (dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_REPEAT_SHARED)
    return 0;
#endif
  if (dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_SAME_PTE)
    return 0;
  if (operations == 128)
    return hart << 7;
  if (operations == 64)
    return hart << 6;
  return hart << 5;
#endif
}

static uint64_t distinct_dirty_pages(void) {
#ifdef DIRTYGEN_PERF_MC_RANDOM
  return mc_random_total;
#elif defined(DIRTYGEN_PERF_MC_ACCESS)
  return MC_ACCESS_PAGES * (MC_ACCESS_SHARED ? 1 : dirtygen_perf_mc_selection.hart_count);
#else
#ifdef DIRTYGEN_PERF_MC_REPEAT
  if (dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_REPEAT_PRIVATE)
    return dirtygen_perf_mc_selection.hart_count;
#endif
  if (dirtygen_perf_mc_selection.workload ==
      DIRTYGEN_PERF_MC_PRIVATE_STRONG)
    return 128;
  if (dirtygen_perf_mc_selection.workload ==
      DIRTYGEN_PERF_MC_PRIVATE_WEAK)
    return 32 * dirtygen_perf_mc_selection.hart_count;
  return 1;
#endif
}

static void prepare_command(uint64_t hart, uint64_t sample) {
  struct dirtygen_perf_mc_command *out = command(hart);
  uint64_t operations = workload_operations(hart);
  uint64_t first_page = workload_first_page(hart, operations);
  uint64_t data_offset =
#ifdef DIRTYGEN_PERF_MC_ACCESS
      MC_ACCESS_SHARED
#elif defined(DIRTYGEN_PERF_MC_REPEAT)
      (dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_SAME_PTE
       || dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_REPEAT_SHARED)
#else
      dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_SAME_PTE
#endif
          ? hart * 64
          : 0;

  out->base_gpa = PERF_MC_TRACKED_GPA + first_page * 4096 + data_offset;
  out->operations = operations;
#ifdef DIRTYGEN_PERF_MC_ACCESS
  out->stride = MC_ACCESS_UNIQUE ? 4096 : 0;
#elif defined(DIRTYGEN_PERF_MC_REPEAT)
  out->stride = 0;
#else
  out->stride = 4096;
#endif
  out->value = VALUE_PREFIX | (sample << 16) | (hart << 8);
  out->cycle_start = 0;
  out->cycle_end = 0;
  out->instret_start = 0;
  out->instret_end = 0;
}

static void fill_fixture(uint64_t sample) {
  struct dirtygen_perf_mc_epoch_sample *summary = &samples[sample];
  volatile uint64_t *ptes = first_tracked_pte();

#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
#ifndef DIRTYGEN_PERF_MC_ACCESS
  if (harvest_backend() == DIRTYGEN_WP_BACKEND_DIRTY)
#endif
  {
    uint64_t stale[DIRTYGEN_WP_BITMAP_WORDS];

    dirtygen_wp_bitmap_snapshot(wp_live_bitmap, stale);
    if (dirtygen_wp_bitmap_count(stale) != 0)
      summary->status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
  }
#endif
  for (uint64_t page = 0; page < DIRTYGEN_EPOCH_TRACKED_PAGES; ++page) {
    zero_words(PERF_MC_TRACKED_DATA + page * 4096, 512);
    summary->initial_pte_errors += ptes[page] != tracked_pte_value(page);
  }
  __asm__ volatile("fence rw,rw" ::: "memory");
}

void dirtygen_perf_mc_boot(uint64_t hart, const uint8_t *guest,
                           uint64_t guest_bytes) {
  if (hart == 0) {
    dirtygen_perf_mc_build_tables(guest, guest_bytes);
#ifdef DIRTYGEN_PERF_MC_RANDOM
    mc_random_init_oracle();
#endif
    for (uint64_t index = 0; index < DIRTYGEN_PERF_MC_MAX_HARTS; ++index) {
#ifdef DIRTYGEN_PERF_MC_RANDOM
      /* A hart that skips serial rearm never writes its worker record. */
      for (uint64_t s = 0; s < DIRTYGEN_EPOCH_RUNS; ++s)
        zero_words((uintptr_t)rearm_record(index, s),
                   sizeof(struct dirtygen_mc_rearm_record) / sizeof(uint64_t));
#else
      zero_words(PERF_MC_RESULT_PAGE(index), 512);
#endif
      hart_state[index].sample = 0;
      volatile uint64_t *log =
          (volatile uint64_t *)(uintptr_t)PERF_MC_LOG_BUFFER(index);
      for (uint64_t slot = 0; slot < DIRTYGEN_PERF_MC_LOG_CAPACITY; ++slot)
        log[slot] = log_sentinel(index, slot);
    }
    zero_words((uint64_t)(uintptr_t)samples,
               DIRTYGEN_EPOCH_RUNS *
                   (sizeof(samples[0]) / sizeof(uint64_t)));
    zero_words((uint64_t)(uintptr_t)&epoch_sync,
               sizeof(epoch_sync) / sizeof(uint64_t));
    zero_words((uint64_t)(uintptr_t)pte_snapshot,
               sizeof(pte_snapshot) / sizeof(uint64_t));
#ifndef DIRTYGEN_PERF_MC_ACCESS
    zero_words((uint64_t)(uintptr_t)log_snapshot,
               sizeof(log_snapshot) / sizeof(uint64_t));
#endif
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
    dirtygen_wp_bitmap_reset_atomic(wp_live_bitmap);
    for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page)
      wp_clean_ptes[page] = first_tracked_pte()[page];
#endif
    release_store(&boot_ready, 1);
  } else {
    wait_for(&boot_ready, 1);
  }
  write_hdltctl(0);
  write_hdltidx(0);
}

uint64_t dirtygen_perf_mc_root(void) {
  return PERF_MC_SHARED_ROOT;
}

uint64_t dirtygen_perf_mc_prepare_next(uint64_t hart) {
  uint64_t sample = hart_state[hart].sample;
  struct dirtygen_perf_mc_epoch_hart_result *out;
  uint64_t control = 0;

  if (sample >= DIRTYGEN_EPOCH_RUNS)
    return 0;
  __asm__ volatile(".globl dirtygen_perf_mc_epoch_start\n"
                   "dirtygen_perf_mc_epoch_start:\nnop" ::: "memory");
  hs_barrier();
  if (hart == 0)
    fill_fixture(sample);
  hs_barrier();

  out = result(hart, sample);
  zero_words((uint64_t)(uintptr_t)out, sizeof(*out) / sizeof(uint64_t));
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  out->abi_version = DIRTYGEN_WP_EPOCH_ABI_VERSION;
#else
  out->abi_version = DIRTYGEN_EPOCH_ABI_VERSION;
#endif
  out->hart_id = hart;
  out->sample = sample;
  out->warmup = sample == 0;
  out->repetition = sample == 0 ? 0 : sample - 1;
  out->operations = workload_operations(hart);
  prepare_command(hart, sample);

  write_hdltctl(0);
  out->idx_before = read_hdltidx();
  if (out->idx_before != 0)
    out->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
  if (harvest_backend() == DIRTYGEN_EPOCH_SHDLT_LOG)
    control = logger_base_control(hart) | 1;
  write_hdltctl(control);
  if (read_hdltctl() != control) {
    ++out->control_errors;
    out->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_CONTROL;
  }
  hs_barrier();
  for (uint64_t slot = 0; slot < 4; ++slot)
    out->hpm_start[slot] = read_hpm(slot);
  return 1;
}

void dirtygen_perf_mc_record_trap(uint64_t hart, uint64_t scause,
                                  uint64_t sepc, uint64_t stval,
                                  uint64_t htval) {
  uint64_t sample = hart_state[hart].sample;
  struct dirtygen_perf_mc_epoch_hart_result *out = result(hart, sample);
  const struct dirtygen_perf_mc_command *in = command(hart);
  uint64_t expected_control =
      harvest_backend() == DIRTYGEN_EPOCH_SHDLT_LOG
          ? logger_base_control(hart)
          : 0;

  out->cycle_start = in->cycle_start;
  out->cycle_end = in->cycle_end;
  out->workload_cycles = in->cycle_end - in->cycle_start;
  out->instret_start = in->instret_start;
  out->instret_end = in->instret_end;
  out->workload_instret = in->instret_end - in->instret_start;
  if (
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
      harvest_backend() == DIRTYGEN_WP_BACKEND_SHDLT &&
#endif
#ifdef DIRTYGEN_PERF_MC_RANDOM
      out->workload_instret != MC_RANDOM_INSTRET)
#else
      out->workload_instret != 5 * out->operations + 5)
#endif
    out->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_SELECTION;
  out->idx_after = read_hdltidx();
  for (uint64_t slot = 0; slot < 4; ++slot)
    out->hpm_delta[slot] = read_hpm(slot) - out->hpm_start[slot];
  out->scause = scause;
  out->sepc = sepc;
  out->stval = stval;
  out->htval = htval;
  if (scause != PERF_MC_CAUSE_VS_ECALL)
    out->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_CAUSE;
  if (read_hdltctl() != expected_control) {
    ++out->control_errors;
    out->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_CONTROL;
  }
  release_store(&out->done, 1);
}

#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
extern const uint8_t dirtygen_perf_mc_guest_start[];
extern const uint8_t dirtygen_perf_mc_wp_guest_store[];

static void targeted_hfence(uint64_t gpa) {
  uint64_t shifted = gpa >> 2;

  __asm__ volatile("fence rw,w\n"
                   ".insn r 0x73, 0x0, 0x31, x0, %0, x0\n"
                   "fence r,rw"
                   :: "r"(shifted) : "memory");
}

uint64_t dirtygen_perf_mc_wp_trap_dispatch(
    uint64_t hart, struct dirtygen_perf_mc_wp_trap_frame *frame,
    uint64_t scause, uint64_t sepc, uint64_t stval, uint64_t htval) {
  uint64_t sample = hart_state[hart].sample;
  struct dirtygen_perf_mc_epoch_hart_result *out = result(hart, sample);

#if defined(DIRTYGEN_PERF_WP_MEASUREMENT) && !defined(DIRTYGEN_PERF_MC_ACCESS)
  (void)frame;
#endif
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
  if (frame->x[22] != UINT64_C(0x57504d4344495254)) {
    ++out->register_errors;
    out->status |= DIRTYGEN_PERF_MC_WP_STATUS_REGISTER;
  }
#endif
  if (scause == PERF_MC_CAUSE_VS_ECALL) {
    write_hdltctl(read_hdltctl() & ~UINT64_C(1));
    __asm__ volatile("fence rw,rw" ::: "memory");
    dirtygen_perf_mc_record_trap(hart, scause, sepc, stval, htval);
    return 0;
  }
  if (scause == 23 && harvest_backend() == DIRTYGEN_WP_BACKEND_DIRTY) {
    uint64_t gpa = htval != 0 ? htval << 2 : stval;
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
    uint64_t expected_sepc =
        (uint64_t)(uintptr_t)dirtygen_perf_mc_wp_guest_store -
        (uint64_t)(uintptr_t)dirtygen_perf_mc_guest_start;
#endif
    uint64_t limit = PERF_MC_TRACKED_GPA +
                     DIRTYGEN_WP_TRACKED_PAGES * UINT64_C(4096);

#ifdef DIRTYGEN_PERF_MC_ACCESS
    if (out->wp_faults >= MC_ACCESS_PAGES) {
      out->status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
      dirtygen_perf_mc_record_trap(hart, scause, sepc, stval, htval);
      return 0;
    }
#endif
    ++out->wp_faults;
    ++out->retry_count;
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
    if (sepc != expected_sepc) {
      ++out->fault_sepc_errors;
      out->status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
      dirtygen_perf_mc_record_trap(hart, scause, sepc, stval, htval);
      return 0;
    }
#endif
    if (gpa < PERF_MC_TRACKED_GPA || gpa >= limit) {
      ++out->fault_gpa_errors;
      out->status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
      dirtygen_perf_mc_record_trap(hart, scause, sepc, stval, htval);
      return 0;
    }
    uint64_t page = (gpa - PERF_MC_TRACKED_GPA) >> 12;
    volatile uint64_t *pte = &first_tracked_pte()[page];
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
    uint64_t before = *pte;
    uint64_t expected = wp_clean_ptes[page];
    enum dirtygen_wp_pte_state state =
        dirtygen_wp_classify_pte(before, expected);

    if (state == DIRTYGEN_WP_PTE_INVALID) {
      ++out->fault_pte_errors;
      out->status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
      dirtygen_perf_mc_record_trap(hart, scause, sepc, stval, htval);
      return 0;
    }
#else
    uint64_t before;
    enum dirtygen_wp_pte_state state;
#endif
    before = __atomic_fetch_or(
        pte, (uint64_t)PERF_MC_PTE_W | (uint64_t)PERF_MC_PTE_D,
        __ATOMIC_ACQ_REL);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    state = dirtygen_wp_classify_wd_state(before);
#else
    state = dirtygen_wp_classify_pte(before, expected);
#endif
    if (state == DIRTYGEN_WP_PTE_INVALID) {
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
      ++out->fault_pte_state_errors;
#else
      ++out->fault_pte_errors;
#endif
      out->status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
      dirtygen_perf_mc_record_trap(hart, scause, sepc, stval, htval);
      return 0;
    }
    uint64_t first = dirtygen_wp_bitmap_record_atomic(wp_live_bitmap, page);

    if (first != 0)
      ++out->unique_faults;
    else
      ++out->duplicate_faults;
    if (state == DIRTYGEN_WP_PTE_INITIAL)
      ++out->pte_transitions;
    targeted_hfence(gpa & ~UINT64_C(4095));
    ++out->fault_hfences;
#ifdef DIRTYGEN_PERF_MC_ACCESS
    struct dirtygen_mc_fault_record *record =
        &fault_records[hart][sample][out->wp_faults - 1];
    record->page = page;
    record->first = first;
    frame->x[0] = (uintptr_t)record;
#endif
    return 1;
  }
  dirtygen_perf_mc_record_trap(hart, scause, sepc, stval, htval);
  return 0;
}
#endif

static void build_expected_bitmap(
    uint64_t bitmap[DIRTYGEN_EPOCH_BITMAP_WORDS]) {
#ifdef DIRTYGEN_PERF_MC_RANDOM
  for (unsigned w = 0; w < DIRTYGEN_EPOCH_BITMAP_WORDS; ++w)
    bitmap[w] = mc_random_bitmap[w];
#else
  uint64_t distinct = distinct_dirty_pages();

  dirtygen_epoch_zero_bitmap(bitmap);
  for (uint64_t page = 0; page < distinct; ++page)
    dirtygen_epoch_bitmap_add(bitmap, page);
#endif
}

static void compare_bitmap(struct dirtygen_perf_mc_epoch_sample *summary) {
  uint64_t missing[DIRTYGEN_EPOCH_BITMAP_WORDS];
  uint64_t extra[DIRTYGEN_EPOCH_BITMAP_WORDS];

  for (uint64_t word = 0; word < DIRTYGEN_EPOCH_BITMAP_WORDS; ++word) {
    missing[word] = summary->expected_bitmap[word] &
                    ~summary->canonical_bitmap[word];
    extra[word] = summary->canonical_bitmap[word] &
                  ~summary->expected_bitmap[word];
  }
  summary->missing = dirtygen_epoch_bitmap_count(missing);
  summary->extra = dirtygen_epoch_bitmap_count(extra);
}

#ifndef DIRTYGEN_PERF_MC_RANDOM
static uint64_t expected_data_word(uint64_t sample, uint64_t page,
                                   uint64_t word) {
#ifdef DIRTYGEN_PERF_MC_ACCESS
  uint64_t hart = MC_ACCESS_SHARED ? word / 8 : page / MC_ACCESS_PAGES;
  if (hart >= dirtygen_perf_mc_selection.hart_count ||
      (MC_ACCESS_SHARED ? (page >= MC_ACCESS_PAGES || word % 8 != 0) : word != 0))
    return 0;
  uint64_t iteration = MC_ACCESS_UNIQUE ? page % MC_ACCESS_PAGES
                                        : DIRTYGEN_PERF_MC_ACCESS_OPERATIONS - 1;
  return (VALUE_PREFIX | (sample << 16) | (hart << 8)) ^ iteration;
#else
  uint64_t harts = dirtygen_perf_mc_selection.hart_count;
  uint64_t workload = dirtygen_perf_mc_selection.workload;

#ifdef DIRTYGEN_PERF_MC_REPEAT
  uint64_t hart;

  if (workload == DIRTYGEN_PERF_MC_REPEAT_PRIVATE) {
    if (page >= harts || word != 0)
      return 0;
    hart = page;
  } else {
    if (page != 0 || (word & 7) != 0 || word / 8 >= harts)
      return 0;
    hart = word / 8;
  }
  return (VALUE_PREFIX | (sample << 16) | (hart << 8)) ^
         (dirtygen_perf_mc_repeat_operations - 1);
#else
  if (workload == DIRTYGEN_PERF_MC_SAME_PTE) {
    if (page != 0 || (word & 7) != 0 || word / 8 >= harts)
      return 0;
    uint64_t hart = word / 8;
    return VALUE_PREFIX | (sample << 16) | (hart << 8);
  }
  uint64_t operations = workload_operations(0);
  uint64_t distinct = distinct_dirty_pages();
  if (page >= distinct || word != 0)
    return 0;
  uint64_t shift = operations == 128 ? 7 : (operations == 64 ? 6 : 5);
  uint64_t hart = page >> shift;
  uint64_t iteration = page & (operations - 1);
  return (VALUE_PREFIX | (sample << 16) | (hart << 8)) ^ iteration;
#endif
#endif
}
#endif

#if defined(DIRTYGEN_PERF_MC_REPEAT) || defined(DIRTYGEN_PERF_MC_ACCESS)
static uint64_t validate_access_hart(
    uint64_t hart, const struct dirtygen_perf_mc_epoch_hart_result *in) {
  uint64_t status = 0;
#ifdef DIRTYGEN_PERF_MC_ACCESS
#ifdef DIRTYGEN_PERF_MC_RANDOM
  const uint64_t pages = mc_random_distinct[hart];
#else
  const uint64_t pages = MC_ACCESS_PAGES;
#endif
  const uint64_t expected_operations = DIRTYGEN_PERF_MC_ACCESS_OPERATIONS;
  const uint64_t private_page = !MC_ACCESS_SHARED;
#else
  const uint64_t pages = 1;
  const uint64_t expected_operations = dirtygen_perf_mc_repeat_operations;
  const uint64_t private_page =
      dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_REPEAT_PRIVATE;
#endif

  if (in->operations != expected_operations)
    status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_SELECTION;
  if (harvest_backend() == DIRTYGEN_WP_BACKEND_DIRTY) {
    if (in->wp_faults > pages || (private_page && in->wp_faults != pages) ||
        in->wp_faults != in->unique_faults + in->duplicate_faults ||
        in->pte_transitions > in->wp_faults ||
        (private_page && (in->unique_faults != pages ||
                          in->pte_transitions != pages)) ||
        in->fault_hfences != in->wp_faults ||
        in->retry_count != in->wp_faults)
      status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
    if (in->idx_after != 0)
      status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
    for (uint64_t slot = 0; slot < 4; ++slot)
      if (in->hpm_delta[slot] != 0)
        status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_HPM;
  } else {
    if (in->wp_faults != 0 || in->unique_faults != 0 ||
        in->duplicate_faults != 0 || in->pte_transitions != 0 ||
        in->fault_hfences != 0 || in->retry_count != 0)
      status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
    if (in->idx_after > pages || (private_page && in->idx_after != pages))
      status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
    if (in->idx_after != 0 && in->idx_after <= pages) {
      volatile const uint64_t *log =
          (volatile const uint64_t *)(uintptr_t)PERF_MC_LOG_BUFFER(hart);
#ifdef DIRTYGEN_PERF_MC_RANDOM
      for (uint64_t slot = 0; slot < in->idx_after; ++slot) {
        uint64_t offset = log[slot] - PERF_MC_TRACKED_GPA;
        if ((offset & 4095) || !mc_random_visited(hart, offset >> 12))
          status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
      }
#elif defined(DIRTYGEN_PERF_MC_ACCESS)
      uint64_t page = workload_first_page(hart, in->operations);
      uint64_t first = PERF_MC_TRACKED_GPA + page * 4096;
      for (uint64_t slot = 0; slot < in->idx_after; ++slot) {
        uint64_t offset = log[slot] - first;
        if (offset >= pages * 4096 || (offset & 4095) != 0)
          status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
      }
#else
      uint64_t page = workload_first_page(hart, in->operations);
      if (log[0] != PERF_MC_TRACKED_GPA + page * 4096)
        status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
#endif
    }
    if (in->hpm_delta[0] != in->idx_after ||
        in->hpm_delta[1] != in->idx_after ||
#ifdef DIRTYGEN_PERF_MC_ACCESS
        (private_page && in->hpm_delta[3] != 0) ||
#else
        in->hpm_delta[2] > 1 ||
#endif
        in->hpm_delta[2] < in->idx_after ||
        in->hpm_delta[3] != in->hpm_delta[2] - in->idx_after)
      status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_HPM;
  }
  return status;
}
#endif

static void validate_after_rearm(
    uint64_t sample, struct dirtygen_perf_mc_epoch_sample *summary) {
  volatile uint64_t *ptes = first_tracked_pte();

  build_expected_bitmap(summary->expected_bitmap);
  compare_bitmap(summary);
  if (summary->canonical_dirty_pages != summary->distinct_dirty_pages ||
      summary->missing != 0 || summary->extra != 0)
    summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_PTE;
  for (uint64_t page = 0; page < DIRTYGEN_EPOCH_TRACKED_PAGES; ++page) {
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
    summary->pte_errors += ptes[page] != wp_clean_ptes[page];
#else
    summary->pte_errors += ptes[page] != tracked_pte_value(page);
#endif
#ifndef DIRTYGEN_PERF_MC_RANDOM
    volatile uint64_t *data = (volatile uint64_t *)(uintptr_t)(
        PERF_MC_TRACKED_DATA + page * 4096);
    for (uint64_t word = 0; word < 512; ++word)
      summary->data_errors +=
          data[word] != expected_data_word(sample, page, word);
#endif
  }
#ifdef DIRTYGEN_PERF_MC_RANDOM
  (void)sample;
  summary->data_errors += mc_random_data_errors();
#endif
  if (summary->initial_pte_errors != 0 || summary->pte_errors != 0)
    summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_PTE;
  if (summary->data_errors != 0)
    summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_DATA;
}

static void aggregate_harts(uint64_t sample,
                            struct dirtygen_perf_mc_epoch_sample *summary) {
  uint64_t max_local = 0;

  for (uint64_t hart = 0; hart < dirtygen_perf_mc_selection.hart_count;
       ++hart) {
    const struct dirtygen_perf_mc_epoch_hart_result *in =
        result(hart, sample);

    summary->total_operations += in->operations;
    if (in->workload_cycles > max_local)
      max_local = in->workload_cycles;
    summary->idx_before_total += in->idx_before;
    summary->idx_after_total += in->idx_after;
    summary->idx_reset_total += in->idx_reset;
    summary->hpm_d_transitions += in->hpm_delta[0];
    summary->hpm_committed_appends += in->hpm_delta[1];
    summary->hpm_pte_cas_attempts += in->hpm_delta[2];
    summary->hpm_cas_retries += in->hpm_delta[3];
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
    summary->wp_faults += in->wp_faults;
    summary->unique_faults += in->unique_faults;
    summary->duplicate_faults += in->duplicate_faults;
    summary->pte_transitions += in->pte_transitions;
    summary->fault_hfences += in->fault_hfences;
    summary->retry_count += in->retry_count;
    summary->fault_gpa_errors += in->fault_gpa_errors;
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    summary->fault_pte_state_errors += in->fault_pte_state_errors;
#else
    summary->fault_sepc_errors += in->fault_sepc_errors;
    summary->fault_pte_errors += in->fault_pte_errors;
    summary->register_errors += in->register_errors;
#endif
    summary->logger_event_errors += in->logger_event_errors;
#endif
    summary->control_errors += in->control_errors;
    summary->status |= in->status;
#ifdef DIRTYGEN_PERF_MC_ACCESS
    summary->raw_log_entries += in->local_log.raw_log_entries;
    summary->committed_log_entries += in->local_log.committed_log_entries;
    summary->duplicates += in->local_log.duplicates;
    summary->invalid_log_entries += in->local_log.invalid_log_entries;
    summary->reserved_bit_errors += in->local_log.reserved_bit_errors;
    summary->index_errors += in->local_log.index_errors;
#elif defined(DIRTYGEN_PERF_MC_REPEAT)
    summary->status |= validate_access_hart(hart, in);
#endif
    if (in->cycle_end < in->cycle_start ||
        in->cycle_end - in->cycle_start != in->workload_cycles)
      ++summary->timing_errors;
    if (in->done == 0 || in->hfence_done != sample + 1 ||
        in->reset_done != sample + 1)
      ++summary->sync_errors;
  }
  summary->max_local_cycles = max_local;
  if (summary->sync_errors != 0)
    summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_SYNC;
}

#ifdef DIRTYGEN_PERF_MC_ACCESS
/* Keep local timestamps distinct from the seven hart-0 global boundaries. */
static __attribute__((noinline)) void local_stamp(uint64_t *slot) {
  *slot = read_cycle_ordered();
}

static __attribute__((noinline)) void harvest_local_log(
    uint64_t hart, struct dirtygen_perf_mc_epoch_hart_result *out) {
  local_stamp(&out->exit_ready);
  dirtygen_epoch_consume_local_log(
      (volatile const uint64_t *)(uintptr_t)PERF_MC_LOG_BUFFER(hart),
      out->idx_after, DIRTYGEN_PERF_MC_LOG_CAPACITY, PERF_MC_TRACKED_GPA,
      DIRTYGEN_EPOCH_TRACKED_PAGES, wp_live_bitmap, &out->local_log);
}

_Static_assert((PERF_MC_SHARED_L2 + (PERF_MC_TRACKED_GPA >> 12) * 8) % 64 == 0,
               "stripe zero must start at a PTE cache line");

/* Odd publishes the immutable bitmap. Even publishes all PTE writes.
   For one active line the coordinator skips the odd generation entirely. */
static __attribute__((noinline)) void rearm_workers(
    uint64_t hart, uint64_t sample, const uint64_t *bitmap,
    uint64_t backend, uint64_t harts) {
  uint64_t start = sample * 2 + 1;
  uint64_t workers = harts;
  if (hart == 0) {
    epoch_sync.hfence_count = 0;
    epoch_sync.reset_count = 0;
    epoch_sync.resume_count = 0;
    epoch_sync.rearm_count = 0;
    workers = dirtygen_wp_rearm_workers(bitmap, harts);
    if (workers > 1)
      release_store(&epoch_sync.pte_generation, start);
  } else {
    uint64_t generation;
    do {
      generation = acquire_load(&epoch_sync.pte_generation);
    } while (generation < start);
    if (generation != start)
      return;
  }

  struct dirtygen_mc_rearm_record *r = rearm_record(hart, sample);
  r->workers = workers;
  local_stamp(&r->begin);
  dirtygen_wp_rearm_stripe(first_tracked_pte(), DIRTYGEN_WP_TRACKED_PAGES,
                           bitmap, hart, workers, backend, &r->metrics);
  local_stamp(&r->end);
  if (workers > 1) {
    amoadd(&epoch_sync.rearm_count, 1);
    if (hart == 0)
      wait_at_least(&epoch_sync.rearm_count, workers);
  }
}
#endif

static inline __attribute__((always_inline)) void publish_and_hfence(
    uint64_t hart, uint64_t sample, struct dirtygen_perf_mc_epoch_hart_result *out,
    struct dirtygen_perf_mc_epoch_sample *summary,
    uint64_t *t_clear, uint64_t *t_hfence) {
#ifdef DIRTYGEN_PERF_MC_ACCESS
  uint64_t complete = 2 * (sample + 1);
#else
  uint64_t complete = sample + 1;
#endif
  if (hart == 0) {
    *t_clear = read_cycle_ordered();
    release_store(&epoch_sync.pte_generation, complete);
  } else {
    wait_for(&epoch_sync.pte_generation, complete);
  }

#ifdef DIRTYGEN_PERF_MC_ACCESS
  local_stamp(&out->hfence_begin);
#endif
  local_hfence();
#ifdef DIRTYGEN_PERF_MC_ACCESS
  local_stamp(&out->hfence_end);
#endif
  out->hfence_done = sample + 1;
  amoadd(&epoch_sync.hfence_count, 1);
  if (hart == 0) {
    wait_at_least(&epoch_sync.hfence_count,
                  dirtygen_perf_mc_selection.hart_count);
    summary->hfence_acks = epoch_sync.hfence_count;
    *t_hfence = read_cycle_ordered();
    release_store(&epoch_sync.hfence_release, sample + 1);
  } else {
    wait_for(&epoch_sync.hfence_release, sample + 1);
  }
}

void dirtygen_perf_mc_complete(uint64_t hart) {
  uint64_t sample = hart_state[hart].sample;
  struct dirtygen_perf_mc_epoch_hart_result *out = result(hart, sample);
  struct dirtygen_perf_mc_epoch_sample *summary = &samples[sample];
#ifndef DIRTYGEN_PERF_MC_ACCESS
  struct dirtygen_epoch_metrics metrics;
#endif
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  struct dirtygen_wp_rearm_metrics wp_rearm = {0};
#endif
  uint64_t t_quiesce = 0;
  uint64_t t_discover = 0;
  uint64_t t_normalize = 0;
  uint64_t t_clear = 0;
  uint64_t t_hfence = 0;
  uint64_t t_reset = 0;
  uint64_t t_resume = 0;
#ifdef DIRTYGEN_PERF_MC_ACCESS
  /* The terminal trap already froze this hart's INDEX. Peers may still run. */
  if (harvest_backend() == DIRTYGEN_WP_BACKEND_SHDLT &&
      out->scause == PERF_MC_CAUSE_VS_ECALL)
    harvest_local_log(hart, out);
  local_stamp(&out->join_begin);
#else
  uint64_t copied = 0;
  zero_words((uint64_t)(uintptr_t)&metrics,
             sizeof(metrics) / sizeof(uint64_t));
#endif
  hs_barrier();
#ifdef DIRTYGEN_PERF_MC_ACCESS
  local_stamp(&out->join_end);
#endif
  if (hart == 0) {
    summary->sample = sample;
    summary->warmup = sample == 0;
    summary->repetition = sample == 0 ? 0 : sample - 1;
    summary->hart_count = dirtygen_perf_mc_selection.hart_count;
    summary->workload = dirtygen_perf_mc_selection.workload;
    summary->harvest_backend = harvest_backend();
    summary->runtime_mode = dirtygen_perf_mc_selection.baseline;
    summary->tracked_pages = DIRTYGEN_EPOCH_TRACKED_PAGES;
    summary->distinct_dirty_pages = distinct_dirty_pages();
    t_quiesce = read_cycle_ordered();
    summary->quiesce_boundary = t_quiesce;
    summary->hart0_cycle_start = result(0, sample)->cycle_start;
#ifdef DIRTYGEN_PERF_MC_ACCESS
    dirtygen_wp_bitmap_snapshot(wp_live_bitmap, summary->canonical_bitmap);
    t_discover = read_cycle_ordered();
    summary->canonical_dirty_pages =
        dirtygen_wp_bitmap_count(summary->canonical_bitmap);
#else
    if (harvest_backend() == DIRTYGEN_EPOCH_PTE_SCAN_SERIAL) {
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
      /* All workload harts are quiesced.  Preserve the accepted-fault bitmap
         before clearing live state for the next epoch. */
      dirtygen_wp_bitmap_snapshot(wp_live_bitmap,
                                  summary->canonical_bitmap);
#else
      dirtygen_epoch_scan_ptes(first_tracked_pte(),
                               DIRTYGEN_EPOCH_TRACKED_PAGES,
                               pte_snapshot, &metrics);
#endif
    } else {
      for (uint64_t peer = 0;
           peer < dirtygen_perf_mc_selection.hart_count; ++peer) {
        uint64_t count = dirtygen_epoch_copy_log(
            (volatile uint64_t *)(uintptr_t)PERF_MC_LOG_BUFFER(peer),
            result(peer, sample)->idx_after,
            DIRTYGEN_PERF_MC_LOG_CAPACITY, &log_snapshot[copied], &metrics);
        copied += count;
      }
    }
  }
  hs_barrier();
  if (hart == 0) {
    t_discover = read_cycle_ordered();
    if (harvest_backend() == DIRTYGEN_EPOCH_PTE_SCAN_SERIAL) {
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
      metrics.canonical_dirty_pages =
          dirtygen_wp_bitmap_count(summary->canonical_bitmap);
#else
      dirtygen_epoch_normalize_pte_snapshot(
          pte_snapshot, DIRTYGEN_EPOCH_TRACKED_PAGES,
          summary->canonical_bitmap, &metrics);
#endif
    } else {
      dirtygen_epoch_normalize_log(
          log_snapshot, copied, PERF_MC_TRACKED_GPA,
          DIRTYGEN_EPOCH_TRACKED_PAGES, summary->canonical_bitmap, &metrics);
    }
  }
  hs_barrier();
  if (hart == 0) {
#endif
    t_normalize = read_cycle_ordered();
#ifdef DIRTYGEN_PERF_MC_ACCESS
  }
  rearm_workers(hart, sample, summary->canonical_bitmap, harvest_backend(),
                dirtygen_perf_mc_selection.hart_count);
#else
    epoch_sync.hfence_count = 0;
    epoch_sync.reset_count = 0;
    epoch_sync.resume_count = 0;
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
    dirtygen_wp_rearm_from_bitmap(
        first_tracked_pte(), DIRTYGEN_WP_TRACKED_PAGES,
        summary->canonical_bitmap, wp_clean_ptes, harvest_backend(),
        &wp_rearm);
#else
    dirtygen_epoch_rearm_from_bitmap(
        first_tracked_pte(), DIRTYGEN_EPOCH_TRACKED_PAGES,
        summary->canonical_bitmap, &metrics);
#endif
  }
#endif
  publish_and_hfence(hart, sample, out, summary, &t_clear, &t_hfence);

#ifdef DIRTYGEN_PERF_MC_ACCESS
  local_stamp(&out->reset_begin);
#endif
  write_hdltctl(0);
  write_hdltidx(0);
  if (harvest_backend() == DIRTYGEN_EPOCH_SHDLT_LOG)
    write_hdltctl(logger_base_control(hart) | 1);
  out->idx_reset = read_hdltidx();
  if (out->idx_reset != 0) {
    out->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
  }
  uint64_t expected_control =
      harvest_backend() == DIRTYGEN_EPOCH_SHDLT_LOG
          ? logger_base_control(hart) | 1
          : 0;
  if (read_hdltctl() != expected_control) {
    ++out->control_errors;
    out->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_CONTROL;
  }
#ifdef DIRTYGEN_PERF_MC_ACCESS
  local_stamp(&out->reset_end);
#endif
  out->reset_done = sample + 1;
  amoadd(&epoch_sync.reset_count, 1);
  if (hart == 0) {
    wait_at_least(&epoch_sync.reset_count,
                  dirtygen_perf_mc_selection.hart_count);
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
#ifndef DIRTYGEN_PERF_MC_ACCESS
    if (harvest_backend() == DIRTYGEN_WP_BACKEND_DIRTY)
#endif
      dirtygen_wp_bitmap_reset_atomic(wp_live_bitmap);
#endif
    summary->reset_acks = epoch_sync.reset_count;
    t_reset = read_cycle_ordered();
    release_store(&epoch_sync.resume_generation, sample + 1);
  } else {
    wait_for(&epoch_sync.resume_generation, sample + 1);
  }
  amoadd(&epoch_sync.resume_count, 1);
#ifdef DIRTYGEN_PERF_MC_ACCESS
  local_stamp(&out->resume_ack);
#endif
  if (hart == 0) {
    wait_at_least(&epoch_sync.resume_count,
                  dirtygen_perf_mc_selection.hart_count);
    t_resume = read_cycle_ordered();
#ifdef DIRTYGEN_PERF_MC_ACCESS
  }
  /* Validate locally outside the timed epoch, before any guest can resume. */
  hs_barrier();
  out->status |= validate_access_hart(hart, out);
  hs_barrier();
  if (hart == 0) {
#endif
    aggregate_harts(sample, summary);
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
    if (harvest_backend() == DIRTYGEN_WP_BACKEND_DIRTY) {
      struct dirtygen_wp_fault_accounting accounting = {0};
      uint64_t recorded_unique = summary->unique_faults;
      uint64_t recorded_duplicates = summary->duplicate_faults;

      if (dirtygen_wp_account_faults(summary->wp_faults,
                                     summary->canonical_bitmap,
                                     &accounting) == 0 ||
          recorded_unique != accounting.unique_dirty_pages ||
          recorded_duplicates != accounting.duplicate_faults)
        summary->status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
      summary->unique_faults = accounting.unique_dirty_pages;
      summary->duplicate_faults = accounting.duplicate_faults;
    }
#endif
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
    {
      const struct dirtygen_wp_timing_boundaries boundaries = {
          .mode = DIRTYGEN_WP_TIMING_MC,
          .workload_start = summary->hart0_cycle_start,
          .workload_end = result(0, sample)->cycle_end,
          .workload_cycles = summary->max_local_cycles,
          .quiesce = t_quiesce,
          .discover = t_discover,
          .harvest = t_normalize,
          .rearm = t_clear,
          .hfence = t_hfence,
          .backend_reset = t_reset,
          .resume = t_resume,
      };
      struct dirtygen_wp_timing_metrics timing;

      summary->discover_boundary = t_discover;
      summary->harvest_boundary = t_normalize;
      summary->rearm_boundary = t_clear;
      summary->hfence_boundary = t_hfence;
      summary->backend_reset_boundary = t_reset;
      summary->resume_boundary = t_resume;
      summary->timing_errors +=
          dirtygen_wp_timing_calculate(&boundaries, &timing);
      summary->quiesce_cycles = timing.quiesce_cycles;
      summary->discover_cycles = timing.discover_cycles;
      summary->normalize_cycles = timing.normalize_cycles;
      summary->harvest_cycles = timing.harvest_cycles;
      summary->rearm_cycles = timing.rearm_cycles;
      summary->hfence_cycles = timing.hfence_cycles;
      summary->backend_reset_cycles = timing.backend_reset_cycles;
      summary->resume_cycles = timing.resume_cycles;
      summary->pause_cycles = timing.pause_cycles;
      summary->epoch_cycles = timing.epoch_cycles;
    }
#else
    if (t_discover < t_quiesce || t_normalize < t_discover ||
        t_clear < t_normalize || t_hfence < t_clear ||
        t_reset < t_hfence || t_resume < t_reset)
      ++summary->timing_errors;
    summary->discover_cycles = t_discover - t_quiesce;
    summary->normalize_cycles = t_normalize - t_discover;
    summary->clear_d_cycles = t_clear - t_normalize;
    summary->hfence_cycles = t_hfence - t_clear;
    summary->backend_reset_cycles = t_reset - t_hfence;
    summary->resume_cycles = t_resume - t_reset;
    if (t_quiesce < summary->hart0_cycle_start ||
        t_quiesce - summary->hart0_cycle_start <
            summary->max_local_cycles) {
      ++summary->timing_errors;
    } else {
      summary->quiesce_cycles =
          t_quiesce - summary->hart0_cycle_start -
          summary->max_local_cycles;
    }
    summary->harvest_cycles = timing_add(
        timing_add(timing_add(timing_add(summary->discover_cycles,
                                         summary->normalize_cycles,
                                         &summary->timing_errors),
                              summary->clear_d_cycles,
                              &summary->timing_errors),
                   summary->hfence_cycles, &summary->timing_errors),
        summary->backend_reset_cycles, &summary->timing_errors);
    summary->pause_cycles = timing_add(
        timing_add(summary->quiesce_cycles, summary->harvest_cycles,
                   &summary->timing_errors),
        summary->resume_cycles, &summary->timing_errors);
    summary->epoch_cycles = timing_add(summary->max_local_cycles,
                                       summary->pause_cycles,
                                       &summary->timing_errors);
    if (t_resume < summary->hart0_cycle_start ||
        summary->epoch_cycles != t_resume - summary->hart0_cycle_start)
      ++summary->timing_errors;
#endif
    if (summary->timing_errors != 0)
      summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_TIMING;

#ifndef DIRTYGEN_PERF_MC_ACCESS
    summary->pte_entries_scanned = metrics.pte_entries_scanned;
    summary->raw_log_entries = metrics.raw_log_entries;
    summary->committed_log_entries = metrics.committed_log_entries;
    summary->canonical_dirty_pages = metrics.canonical_dirty_pages;
    summary->duplicates = metrics.duplicates;
    summary->invalid_log_entries = metrics.invalid_log_entries;
    summary->reserved_bit_errors = metrics.reserved_bit_errors;
    summary->index_errors = metrics.index_errors;
#endif
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
#ifdef DIRTYGEN_PERF_MC_ACCESS
    const uint64_t workers = rearm_record(0, sample)->workers;
    summary->rearm_acks = epoch_sync.rearm_count;
    if (summary->rearm_acks != (workers > 1 ? summary->hart_count : 0))
      ++summary->sync_errors;
    for (uint64_t peer = 0; peer < summary->hart_count; ++peer) {
      const struct dirtygen_mc_rearm_record *r = rearm_record(peer, sample);
      if (r->workers != (peer < workers ? workers : 0))
        ++summary->sync_errors;
      wp_rearm.pages += r->metrics.pages;
      wp_rearm.missing_bits += r->metrics.missing_bits;
    }
    if (summary->sync_errors)
      summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_SYNC;
#endif
    summary->rearm_pages = wp_rearm.pages;
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    summary->rearm_function_errors =
        wp_rearm.missing_bits + wp_rearm.readback_errors;
#else
    summary->rearm_errors = wp_rearm.missing_bits + wp_rearm.readback_errors;
#endif
    summary->reprotect_pages = wp_rearm.pages;
#else
    summary->rearm_pages = metrics.rearm_pages;
    summary->rearm_errors = metrics.rearm_missing_d +
                            metrics.rearm_readback_errors;
#endif
    if (summary->rearm_pages != summary->canonical_dirty_pages ||
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
        summary->rearm_function_errors != 0)
#else
        summary->rearm_errors != 0)
#endif
      summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_REARM;

    validate_after_rearm(sample, summary);
    if (summary->idx_before_total != 0 || summary->idx_reset_total != 0)
      summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
    if (harvest_backend() == DIRTYGEN_EPOCH_PTE_SCAN_SERIAL) {
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
      if (summary->pte_entries_scanned != 0 ||
          summary->idx_after_total != 0 ||
          summary->raw_log_entries != 0 ||
          summary->committed_log_entries != 0)
        summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
      if (summary->unique_faults != summary->distinct_dirty_pages ||
          summary->wp_faults !=
              summary->unique_faults + summary->duplicate_faults ||
          summary->pte_transitions != summary->distinct_dirty_pages ||
          summary->fault_hfences != summary->wp_faults ||
          summary->retry_count != summary->wp_faults ||
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
          summary->fault_gpa_errors != 0 ||
          summary->fault_pte_state_errors != 0
#else
          summary->fault_gpa_errors != 0 ||
          summary->fault_sepc_errors != 0 ||
          summary->fault_pte_errors != 0 ||
          summary->register_errors != 0
#endif
          )
        summary->status |= DIRTYGEN_PERF_MC_WP_STATUS_FAULT;
#else
      if (summary->pte_entries_scanned != DIRTYGEN_EPOCH_TRACKED_PAGES ||
          summary->idx_after_total != 0 ||
          summary->raw_log_entries != 0 ||
          summary->committed_log_entries != 0)
        summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
#endif
      for (uint64_t peer = 0;
           peer < dirtygen_perf_mc_selection.hart_count; ++peer) {
        volatile uint64_t *log =
            (volatile uint64_t *)(uintptr_t)PERF_MC_LOG_BUFFER(peer);
        for (uint64_t slot = 0; slot < DIRTYGEN_PERF_MC_LOG_CAPACITY;
             ++slot) {
          if (log[slot] != log_sentinel(peer, slot)) {
            summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
            break;
          }
        }
      }
    } else if (summary->pte_entries_scanned != 0 ||
               summary->idx_after_total != summary->distinct_dirty_pages ||
               summary->raw_log_entries != summary->idx_after_total ||
               summary->committed_log_entries != summary->idx_after_total ||
               summary->duplicates != 0 ||
               summary->invalid_log_entries != 0 ||
               summary->reserved_bit_errors != 0 ||
               summary->index_errors != 0) {
      summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG;
    }

#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
    uint64_t expected_d = harvest_backend() == DIRTYGEN_WP_BACKEND_SHDLT
                              ? summary->distinct_dirty_pages
                              : 0;
#else
    uint64_t expected_d = summary->distinct_dirty_pages;
#endif
    uint64_t expected_append =
        harvest_backend() == DIRTYGEN_EPOCH_SHDLT_LOG ? expected_d : 0;
    uint64_t hpm_error = summary->hpm_d_transitions != expected_d ||
                         summary->hpm_committed_appends != expected_append;
    if (
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
        harvest_backend() == DIRTYGEN_WP_BACKEND_DIRTY) {
      hpm_error |= summary->hpm_pte_cas_attempts != 0 ||
                   summary->hpm_cas_retries != 0;
    } else if (
#endif
#ifdef DIRTYGEN_PERF_MC_ACCESS
        MC_ACCESS_SHARED) {
      hpm_error |= summary->hpm_pte_cas_attempts < expected_d ||
                   summary->hpm_cas_retries !=
                       summary->hpm_pte_cas_attempts - expected_d;
#else
#ifdef DIRTYGEN_PERF_MC_REPEAT
        dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_SAME_PTE ||
        dirtygen_perf_mc_selection.workload == DIRTYGEN_PERF_MC_REPEAT_SHARED) {
#else
        dirtygen_perf_mc_selection.workload ==
        DIRTYGEN_PERF_MC_SAME_PTE) {
#endif
      hpm_error |= summary->hpm_pte_cas_attempts < 1 ||
                   summary->hpm_pte_cas_attempts >
                       dirtygen_perf_mc_selection.hart_count ||
                   summary->hpm_cas_retries !=
                       summary->hpm_pte_cas_attempts - 1;
#endif
    } else {
      hpm_error |= summary->hpm_pte_cas_attempts != expected_d ||
                   summary->hpm_cas_retries != 0;
    }
    if (hpm_error)
      summary->status |= DIRTYGEN_PERF_MC_EPOCH_STATUS_HPM;
  }
  hs_barrier();
  __asm__ volatile(".globl dirtygen_perf_mc_epoch_end\n"
                   "dirtygen_perf_mc_epoch_end:\nnop" ::: "memory");
  hart_state[hart].sample = sample + 1;
}

static void putc_mc(char value) {
  *(volatile uint8_t *)(uintptr_t)UART_ADDRESS = (uint8_t)value;
}

static void puts_mc(const char *text) {
  while (*text != '\0')
    putc_mc(*text++);
}

static void puthex_mc(uint64_t value) {
  static const char digits[] = "0123456789abcdef";

  puts_mc("0x");
  for (int shift = 60; shift >= 0; shift -= 4)
    putc_mc(digits[(value >> shift) & 15]);
}

static void field(const char *name, uint64_t value) {
  putc_mc(' ');
  puts_mc(name);
  putc_mc('=');
  puthex_mc(value);
}

#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
#ifdef DIRTYGEN_PERF_MC_ACCESS
#ifdef DIRTYGEN_PERF_MC_RANDOM
#define MC_MEASUREMENT_PREFIX "SHDLT_DIRTYGEN_WP_MC_RANDOM_MEASUREMENT_V1_"
#else
#define MC_MEASUREMENT_PREFIX "SHDLT_DIRTYGEN_WP_MC_ACCESS_MEASUREMENT_V4_"
#endif
static void bitmap_fields(const char *prefix, const uint64_t *bitmap) {
  for (unsigned word = 0; word < DIRTYGEN_EPOCH_BITMAP_WORDS; ++word) {
    putc_mc(' ');
    puts_mc(prefix);
    putc_mc('0' + word);
    putc_mc('=');
    puthex_mc(bitmap[word]);
  }
}
#else
#define MC_MEASUREMENT_PREFIX "SHDLT_DIRTYGEN_WP_MC_EPOCH_MEASUREMENT_V1_"
#endif
static void status_field(const char *name, const char *value) {
  putc_mc(' ');
  puts_mc(name);
  putc_mc('=');
  puts_mc(value);
}
#endif

static const char *workload_name(uint64_t workload) {
#ifdef DIRTYGEN_PERF_MC_RANDOM
  if (workload == MC_RANDOM_ID)
    return MC_RANDOM_NAME;
#endif
#ifdef DIRTYGEN_PERF_MC_ACCESS
  if (workload == DIRTYGEN_PERF_MC_UNIQUE_PRIVATE)
    return "UNIQUE_PRIVATE";
  if (workload == DIRTYGEN_PERF_MC_UNIQUE_SHARED)
    return "UNIQUE_SHARED";
#endif
#if defined(DIRTYGEN_PERF_MC_REPEAT) || defined(DIRTYGEN_PERF_MC_ACCESS)
  if (workload == DIRTYGEN_PERF_MC_REPEAT_PRIVATE)
    return "REPEAT_PRIVATE";
  if (workload == DIRTYGEN_PERF_MC_REPEAT_SHARED)
    return "REPEAT_SHARED";
#endif
  static const char *const names[] = {
      "PRIVATE_STRONG", "PRIVATE_WEAK", "SAME_PTE"};
  return workload <= DIRTYGEN_PERF_MC_SAME_PTE ? names[workload] : "INVALID";
}

static const char *backend_name(uint64_t backend) {
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  return backend == DIRTYGEN_WP_BACKEND_SHDLT ? "SHDLT" : "WP_DIRTY";
#else
  return backend == DIRTYGEN_EPOCH_SHDLT_LOG ? "SHDLT_LOG"
                                             : "PTE_SCAN_SERIAL";
#endif
}

static const char *runtime_name(uint64_t mode) {
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  return mode == DIRTYGEN_PERF_MC_B3 ? "B3" : "B0";
#else
  return mode == DIRTYGEN_PERF_MC_B3 ? "B3" : "B2";
#endif
}

static void emit_hart(
    const struct dirtygen_perf_mc_epoch_hart_result *in) {
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  puts_mc(MC_MEASUREMENT_PREFIX "HART");
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
  puts_mc("SHDLT_DIRTYGEN_WP_MC_EPOCH_V2_HART");
#elif defined(DIRTYGEN_PERF_MC_WP_EPOCH)
  puts_mc("SHDLT_DIRTYGEN_WP_MC_EPOCH_HART");
#else
  puts_mc("SHDLT_DIRTYGEN_PERF_MC_EPOCH_HART");
#endif
  field("sample", in->sample);
  field("hart", in->hart_id);
  field("warmup", in->warmup);
  field("repetition", in->repetition);
  field("operations", in->operations);
  field("cycle_start", in->cycle_start);
  field("cycle_end", in->cycle_end);
  field("workload_cycles", in->workload_cycles);
  field("instret_start", in->instret_start);
  field("instret_end", in->instret_end);
  field("workload_instret", in->workload_instret);
  field("idx_before", in->idx_before);
  field("idx_after", in->idx_after);
  field("idx_reset", in->idx_reset);
  field("d_transitions", in->hpm_delta[0]);
  field("committed_appends", in->hpm_delta[1]);
  field("pte_cas_attempts", in->hpm_delta[2]);
  field("cas_retries", in->hpm_delta[3]);
  field("scause", in->scause);
  field("sepc", in->sepc);
  field("stval", in->stval);
  field("htval", in->htval);
  field("hfence_done", in->hfence_done);
  field("reset_done", in->reset_done);
  field("done", in->done);
  field("control_errors", in->control_errors);
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  field("wp_faults", in->wp_faults);
  field("unique_faults", in->unique_faults);
  field("duplicate_faults", in->duplicate_faults);
  field("pte_transitions", in->pte_transitions);
  field("fault_hfences", in->fault_hfences);
  field("retry_count", in->retry_count);
  field("fault_gpa_errors", in->fault_gpa_errors);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  status_field("fault_sepc_errors", "NOT_COLLECTED");
  field("fault_pte_state_errors", in->fault_pte_state_errors);
  status_field("full_pte_template_errors", "NOT_COLLECTED");
  status_field("register_errors", "NOT_COLLECTED");
#else
  field("fault_sepc_errors", in->fault_sepc_errors);
  field("fault_pte_errors", in->fault_pte_errors);
  field("register_errors", in->register_errors);
#endif
  field("logger_event_errors", in->logger_event_errors);
#endif
#ifdef DIRTYGEN_PERF_MC_ACCESS
  if (harvest_backend() == DIRTYGEN_WP_BACKEND_SHDLT) {
    field("exit_ready", in->exit_ready);
    field("local_entries", in->local_log.committed_log_entries);
  }
  field("join_begin", in->join_begin);
  field("join_end", in->join_end);
  const struct dirtygen_mc_rearm_record *r = rearm_record(in->hart_id, in->sample);
  if (r->workers) {
    field("rearm_begin", r->begin);
    field("rearm_end", r->end);
  } else {
    status_field("rearm_begin", "NOT_APPLICABLE");
    status_field("rearm_end", "NOT_APPLICABLE");
  }
  field("local_rearm_pages", r->metrics.pages);
  field("local_rearm_errors", r->metrics.missing_bits);
  field("hfence_begin", in->hfence_begin);
  field("hfence_end", in->hfence_end);
  field("reset_begin", in->reset_begin);
  field("reset_end", in->reset_end);
  field("resume_ack", in->resume_ack);
#endif
  field("status", in->status);
  putc_mc('\n');
#ifdef DIRTYGEN_PERF_MC_ACCESS
  for (uint64_t i = 0; i < in->wp_faults && i < MC_ACCESS_PAGES; ++i) {
    const struct dirtygen_mc_fault_record *r =
        &fault_records[in->hart_id][in->sample][i];
    puts_mc(MC_MEASUREMENT_PREFIX "FAULT");
    field("sample", in->sample);
    field("hart", in->hart_id);
    field("fault_index", i);
    field("page", r->page);
    field("first", r->first);
    field("fault_cycle_start", r->start);
    field("fault_cycle_end", r->end);
    putc_mc('\n');
  }
#endif
}

static void emit_sample(
    const struct dirtygen_perf_mc_epoch_sample *summary) {
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  puts_mc(MC_MEASUREMENT_PREFIX "SAMPLE");
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
  puts_mc("SHDLT_DIRTYGEN_WP_MC_EPOCH_V2_SAMPLE");
#elif defined(DIRTYGEN_PERF_MC_WP_EPOCH)
  puts_mc("SHDLT_DIRTYGEN_WP_MC_EPOCH_SAMPLE");
#else
  puts_mc("SHDLT_DIRTYGEN_PERF_MC_EPOCH_SAMPLE");
#endif
  field("sample", summary->sample);
  field("warmup", summary->warmup);
  field("repetition", summary->repetition);
  field("hart_count", summary->hart_count);
  puts_mc(" workload=");
  puts_mc(workload_name(summary->workload));
  puts_mc(" harvest_backend=");
  puts_mc(backend_name(summary->harvest_backend));
  puts_mc(" runtime_mode=");
  puts_mc(runtime_name(summary->runtime_mode));
  field("tracked_pages", summary->tracked_pages);
  field("total_operations", summary->total_operations);
#ifdef DIRTYGEN_PERF_MC_ACCESS
  field("pages_per_hart", MC_ACCESS_PAGES);
  field("stores_per_hart", DIRTYGEN_PERF_MC_ACCESS_OPERATIONS);
  status_field("rearm_mode", rearm_record(0, summary->sample)->workers > 1
                                 ? "PARALLEL" : "SERIAL");
  field("rearm_acks", summary->rearm_acks);
#elif defined(DIRTYGEN_PERF_MC_REPEAT)
  field("repeat_operations", dirtygen_perf_mc_repeat_operations);
#endif
  field("distinct_dirty_pages", summary->distinct_dirty_pages);
  field("workload_cycles", summary->max_local_cycles);
  field("hart0_cycle_start", summary->hart0_cycle_start);
  field("quiesce_boundary", summary->quiesce_boundary);
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
  field("discover_boundary", summary->discover_boundary);
  field("harvest_boundary", summary->harvest_boundary);
  field("rearm_boundary", summary->rearm_boundary);
  field("hfence_boundary", summary->hfence_boundary);
  field("backend_reset_boundary", summary->backend_reset_boundary);
  field("resume_boundary", summary->resume_boundary);
#endif
  field("quiesce_cycles", summary->quiesce_cycles);
  field("discover_cycles", summary->discover_cycles);
  field("normalize_cycles", summary->normalize_cycles);
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
  field("rearm_cycles", summary->rearm_cycles);
#else
  field("clear_d_cycles", summary->clear_d_cycles);
#endif
  field("hfence_cycles", summary->hfence_cycles);
  field("backend_reset_cycles", summary->backend_reset_cycles);
  field("resume_cycles", summary->resume_cycles);
  field("harvest_cycles", summary->harvest_cycles);
  field("pause_cycles", summary->pause_cycles);
  field("epoch_cycles", summary->epoch_cycles);
  field("pte_entries_scanned", summary->pte_entries_scanned);
  field("raw_log_entries", summary->raw_log_entries);
  field("committed_log_entries", summary->committed_log_entries);
  field("canonical_dirty_pages", summary->canonical_dirty_pages);
  field("missing", summary->missing);
  field("extra", summary->extra);
  field("duplicates", summary->duplicates);
#ifdef DIRTYGEN_PERF_MC_ACCESS
  bitmap_fields("expected_bitmap", summary->expected_bitmap);
  bitmap_fields("canonical_bitmap", summary->canonical_bitmap);
#else
  field("expected_bitmap0", summary->expected_bitmap[0]);
  field("expected_bitmap1", summary->expected_bitmap[1]);
  field("canonical_bitmap0", summary->canonical_bitmap[0]);
  field("canonical_bitmap1", summary->canonical_bitmap[1]);
#endif
  field("idx_before_total", summary->idx_before_total);
  field("idx_after_total", summary->idx_after_total);
  field("idx_reset_total", summary->idx_reset_total);
  field("hfence_acks", summary->hfence_acks);
  field("reset_acks", summary->reset_acks);
  field("rearm_pages", summary->rearm_pages);
  field("invalid_log_entries", summary->invalid_log_entries);
  field("reserved_bit_errors", summary->reserved_bit_errors);
  field("index_errors", summary->index_errors);
  field("initial_pte_errors", summary->initial_pte_errors);
  field("pte_errors", summary->pte_errors);
  field("data_errors", summary->data_errors);
  field("control_errors", summary->control_errors);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  field("rearm_function_errors", summary->rearm_function_errors);
  status_field("rearm_prestate_errors", "NOT_COLLECTED");
  status_field("rearm_readback_errors", "NOT_COLLECTED");
#else
  field("rearm_errors", summary->rearm_errors);
#endif
  field("timing_errors", summary->timing_errors);
  field("sync_errors", summary->sync_errors);
  field("d_transitions", summary->hpm_d_transitions);
  field("committed_appends", summary->hpm_committed_appends);
  field("pte_cas_attempts", summary->hpm_pte_cas_attempts);
  field("cas_retries", summary->hpm_cas_retries);
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
  field("wp_faults", summary->wp_faults);
  field("unique_faults", summary->unique_faults);
  field("duplicate_faults", summary->duplicate_faults);
  field("pte_transitions", summary->pte_transitions);
  field("fault_hfences", summary->fault_hfences);
  field("retry_count", summary->retry_count);
  field("reprotect_pages", summary->reprotect_pages);
  field("fault_gpa_errors", summary->fault_gpa_errors);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  status_field("fault_sepc_errors", "NOT_COLLECTED");
  field("fault_pte_state_errors", summary->fault_pte_state_errors);
  status_field("full_pte_template_errors", "NOT_COLLECTED");
  status_field("register_errors", "NOT_COLLECTED");
#else
  field("fault_sepc_errors", summary->fault_sepc_errors);
  field("fault_pte_errors", summary->fault_pte_errors);
  field("register_errors", summary->register_errors);
#endif
  field("logger_event_errors", summary->logger_event_errors);
#endif
  field("status", summary->status);
  putc_mc('\n');
}

uint64_t dirtygen_perf_mc_finish(uint64_t hart) {
  if (hart == 0) {
    uint64_t failures = 0;

#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    puts_mc(MC_MEASUREMENT_PREFIX "BEGIN");
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
    puts_mc("SHDLT_DIRTYGEN_WP_MC_EPOCH_V2_BEGIN");
#else
    puts_mc("SHDLT_DIRTYGEN_WP_MC_EPOCH_BEGIN");
#endif
    field("abi", DIRTYGEN_WP_EPOCH_ABI_VERSION);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    puts_mc(" validation_profile=MEASUREMENT");
#ifdef DIRTYGEN_PERF_MC_ACCESS
    field("measurement_schema", 4);
#else
    field("measurement_schema", 1);
#endif
#endif
#else
    puts_mc("SHDLT_DIRTYGEN_PERF_MC_EPOCH_BEGIN");
    field("abi", DIRTYGEN_EPOCH_ABI_VERSION);
#endif
    field("hart_count", dirtygen_perf_mc_selection.hart_count);
    puts_mc(" workload=");
    puts_mc(workload_name(dirtygen_perf_mc_selection.workload));
#ifdef DIRTYGEN_PERF_MC_ACCESS
    field("selection_magic", dirtygen_perf_mc_selection.magic);
    field("rearm_impl", DIRTYGEN_WP_REARM_IMPL);
    field("pages_per_hart", MC_ACCESS_PAGES);
    field("stores_per_hart", DIRTYGEN_PERF_MC_ACCESS_OPERATIONS);
#ifdef DIRTYGEN_PERF_MC_RANDOM
    field("workload_seed", MC_RANDOM_SEED);
    field("sequence_sha256_0", mc_random_digest[0]);
    field("sequence_sha256_1", mc_random_digest[1]);
    field("sequence_sha256_2", mc_random_digest[2]);
    field("sequence_sha256_3", mc_random_digest[3]);
#endif
#elif defined(DIRTYGEN_PERF_MC_REPEAT)
    field("repeat_operations", dirtygen_perf_mc_repeat_operations);
#endif
    puts_mc(" harvest_backend=");
    puts_mc(backend_name(harvest_backend()));
    puts_mc(" runtime_mode=");
    puts_mc(runtime_name(dirtygen_perf_mc_selection.baseline));
    field("tracked_pages", DIRTYGEN_EPOCH_TRACKED_PAGES);
    field("samples", DIRTYGEN_EPOCH_RUNS);
    putc_mc('\n');
    for (uint64_t sample = 0; sample < DIRTYGEN_EPOCH_RUNS; ++sample) {
      emit_sample(&samples[sample]);
      failures += samples[sample].status != 0;
      for (uint64_t peer = 0;
           peer < dirtygen_perf_mc_selection.hart_count; ++peer)
        emit_hart(result(peer, sample));
    }
#ifdef DIRTYGEN_PERF_MC_WP_EPOCH
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    puts_mc(MC_MEASUREMENT_PREFIX "END");
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
    puts_mc("SHDLT_DIRTYGEN_WP_MC_EPOCH_V2_END");
#else
    puts_mc("SHDLT_DIRTYGEN_WP_MC_EPOCH_END");
#endif
#else
    puts_mc("SHDLT_DIRTYGEN_PERF_MC_EPOCH_END");
#endif
    field("samples", DIRTYGEN_EPOCH_RUNS);
    field("failures", failures);
    field("status", failures != 0);
    putc_mc('\n');
    release_store(&terminal_decision, failures != 0 ? 2 : 1);
  } else {
    while (acquire_load(&terminal_decision) == 0) {}
  }
  return acquire_load(&terminal_decision) == 1;
}
