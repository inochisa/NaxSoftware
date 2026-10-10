#include "dirtygen_perf.h"
#include "dirtygen_perf_epoch.h"
#ifdef DIRTYGEN_PERF_RANDOM
#include "dirtygen_perf_random.h"
#endif
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
#include "dirtygen_wp_timing.h"
#endif

#define PUTC_ADDRESS UINT64_C(0x10000000)
#define PUT_HEX_ADDRESS UINT64_C(0x10000008)
#define PAGE_WORDS (RISCV_PGSIZE / sizeof(uint64_t))
#define LOG_SENTINEL UINT64_C(0xe11e000000000000)
#define DATA_SENTINEL UINT64_C(0xa55a000000000000)
#define VALUE_PREFIX UINT64_C(0xd170000000000000)

extern volatile uint64_t dirty_log_buffers[DIRTYGEN_LOG_BUFFER_COUNT]
                                          [DIRTYGEN_LOG_BASE_CAPACITY];
extern volatile uint64_t tracked_data[];
extern volatile uint64_t gpt[3][RISCV_PGSIZE / sizeof(uint64_t)];
extern volatile uint64_t trap_scause[4];

volatile uint64_t dirtygen_perf_collect_start;
volatile uint64_t dirtygen_perf_epoch_start;
volatile uint64_t dirtygen_perf_prepare_cycles;
volatile uint64_t dirtygen_perf_workload_cycles;
volatile uint64_t dirtygen_perf_workload_instret;
volatile uint64_t dirtygen_perf_current_pattern;
volatile uint64_t dirtygen_perf_current_pages;
volatile uint64_t dirtygen_perf_current_operations;
volatile uint64_t dirtygen_perf_current_value_prefix;
volatile uint64_t dirtygen_perf_epoch_workload_start;
volatile uint64_t dirtygen_perf_epoch_workload_end;

static struct dirtygen_perf_epoch_sample samples[DIRTYGEN_EPOCH_RUNS];
static uint64_t pte_snapshot[DIRTYGEN_EPOCH_TRACKED_PAGES];
static uint64_t log_snapshot[DIRTYGEN_LOG_BASE_CAPACITY];
#ifdef DIRTYGEN_PERF_WP_EPOCH
static volatile uint64_t wp_live_bitmap[DIRTYGEN_WP_BITMAP_WORDS]
    __attribute__((aligned(64)));
static uint64_t wp_clean_ptes[DIRTYGEN_WP_TRACKED_PAGES];
#endif
static uint32_t sample_count;
static uint32_t failures;

static inline uint64_t read_cycle_ordered(void) {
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

static inline uint64_t read_hdltctl(void) {
  uint64_t value;
  __asm__ volatile("csrr %0, 0x681" : "=r"(value) :: "memory");
  return value;
}

static inline void write_hdltctl(uint64_t value) {
  __asm__ volatile("csrw 0x681, %0" :: "r"(value) : "memory");
}

static inline uint64_t read_hdltidx(void) {
  uint64_t value;
  __asm__ volatile("csrr %0, 0x682" : "=r"(value) :: "memory");
  return value;
}

static inline void write_hdltidx(uint64_t value) {
  __asm__ volatile("csrw 0x682, %0" :: "r"(value) : "memory");
}

static void local_hfence(void) {
  __asm__ volatile("fence rw,w\n"
                   ".insn r 0x73, 0x0, 0x31, x0, x0, x0\n"
                   "fence r,rw" ::: "memory");
}

static void zero_words(void *object, uint32_t bytes) {
  uint64_t *words = (uint64_t *)object;

  for (uint32_t index = 0; index < bytes / sizeof(uint64_t); ++index)
    words[index] = 0;
}

static uint64_t log_sentinel(uint32_t slot) {
  return LOG_SENTINEL ^ slot;
}

static uint64_t data_sentinel(uint32_t page, uint32_t word) {
  return DATA_SENTINEL ^ ((uint64_t)page << 12) ^ word;
}

static uint64_t make_pte(uint32_t page, uint64_t flags) {
  uint64_t address = (uint64_t)(uintptr_t)&tracked_data[page * PAGE_WORDS];
  return (address >> RISCV_PGSHIFT << PTE_PPN_SHIFT) | flags;
}

static volatile uint64_t *first_tracked_pte(void) {
  uint32_t slot = TRACKED_GPA_BASE >> RISCV_PGSHIFT;
  return &gpt[2][slot];
}

static uint64_t clean_pte(uint32_t page) {
#ifdef DIRTYGEN_PERF_WP_EPOCH
  uint64_t flags = PTE_V | PTE_R | PTE_U | PTE_A;

  if (dirtygen_perf_epoch_selection.harvest_backend ==
      DIRTYGEN_WP_BACKEND_SHDLT)
    flags |= PTE_W;
  return make_pte(page, flags);
#else
  return make_pte(page, PTE_V | PTE_R | PTE_W | PTE_U | PTE_A);
#endif
}

static struct dirtygen_perf_epoch_sample *current_sample(void) {
  return &samples[sample_count];
}

static uint64_t runtime_mode(void) {
#ifdef DIRTYGEN_PERF_WP_EPOCH
  return dirtygen_perf_epoch_selection.harvest_backend ==
                 DIRTYGEN_WP_BACKEND_SHDLT
             ? DIRTYGEN_PERF_BASELINE_B3
             : DIRTYGEN_PERF_BASELINE_B0;
#else
  return dirtygen_perf_epoch_selection.harvest_backend ==
                 DIRTYGEN_EPOCH_SHDLT_LOG
             ? DIRTYGEN_PERF_BASELINE_B3
             : DIRTYGEN_PERF_BASELINE_B2;
#endif
}

static uint64_t logger_base_control(void) {
  return ((uint64_t)(uintptr_t)&dirty_log_buffers[0][0] >> RISCV_PGSHIFT)
         << 10;
}

static void build_expected_bitmap(uint64_t bitmap[DIRTYGEN_EPOCH_BITMAP_WORDS]) {
  dirtygen_epoch_zero_bitmap(bitmap);
#ifdef DIRTYGEN_PERF_RANDOM
  for (uint32_t operation = 0; operation < DIRTYGEN_RANDOM_OPERATIONS;
       ++operation)
    dirtygen_epoch_bitmap_add(bitmap, dirtygen_random_page_ids[operation]);
#else
  for (uint64_t page = 0; page < dirtygen_perf_epoch_selection.pages; ++page)
    dirtygen_epoch_bitmap_add(bitmap, page);
#endif
}

static void compare_bitmap(struct dirtygen_perf_epoch_sample *sample) {
  uint64_t missing[DIRTYGEN_EPOCH_BITMAP_WORDS];
  uint64_t extra[DIRTYGEN_EPOCH_BITMAP_WORDS];

  for (uint64_t word = 0; word < DIRTYGEN_EPOCH_BITMAP_WORDS; ++word) {
    uint64_t expected = sample->expected_bitmap[word];
    uint64_t actual = sample->canonical_bitmap[word];

    missing[word] = expected & ~actual;
    extra[word] = actual & ~expected;
  }
  sample->missing = dirtygen_epoch_bitmap_count(missing);
  sample->extra = dirtygen_epoch_bitmap_count(extra);
}

static void check_clean_ptes(struct dirtygen_perf_epoch_sample *sample) {
  volatile uint64_t *ptes = first_tracked_pte();

  for (uint32_t page = 0; page < DIRTYGEN_EPOCH_TRACKED_PAGES; ++page)
#ifdef DIRTYGEN_PERF_WP_EPOCH
    sample->pte_errors += ptes[page] != wp_clean_ptes[page];
#else
    sample->pte_errors += ptes[page] != clean_pte(page);
#endif
  if (sample->pte_errors != 0)
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_PTE;
}

static void check_data(struct dirtygen_perf_epoch_sample *sample) {
#ifdef DIRTYGEN_PERF_RANDOM
  static volatile uint64_t last_value[DIRTYGEN_RANDOM_TRACKED_PAGES];

  for (uint32_t page = 0; page < DIRTYGEN_RANDOM_TRACKED_PAGES; ++page)
    last_value[page] = 0;

  for (uint32_t operation = 0; operation < DIRTYGEN_RANDOM_OPERATIONS;
       ++operation)
    last_value[dirtygen_random_page_ids[operation]] = operation + 1;
#endif
  for (uint32_t page = 0; page < DIRTYGEN_EPOCH_TRACKED_PAGES; ++page) {
    for (uint32_t word = 0; word < PAGE_WORDS; ++word) {
      uint64_t expected = data_sentinel(page, word);

#ifdef DIRTYGEN_PERF_RANDOM
      if (word == 0 && last_value[page] != 0)
        expected = last_value[page];
#else
      if (word == 0 && sample->pattern == DIRTYGEN_PERF_PATTERN_UNIQUE &&
          page < sample->pages)
        expected = dirtygen_perf_current_value_prefix | page;
      else if (word == 0 &&
               sample->pattern == DIRTYGEN_PERF_PATTERN_REPEAT &&
               page == 0)
        expected = dirtygen_perf_current_value_prefix |
                   (sample->operations - 1);
#endif
      if (tracked_data[page * PAGE_WORDS + word] != expected)
        ++sample->data_errors;
    }
  }
  if (sample->data_errors != 0)
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_DATA;
}

void dirtygen_perf_init(void) {
  sample_count = 0;
  failures = 0;
  zero_words(samples, sizeof(samples));
  zero_words(pte_snapshot, sizeof(pte_snapshot));
  zero_words(log_snapshot, sizeof(log_snapshot));
#ifdef DIRTYGEN_PERF_WP_EPOCH
  dirtygen_wp_bitmap_reset_atomic(wp_live_bitmap);
  for (uint32_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page)
    wp_clean_ptes[page] = first_tracked_pte()[page];
#endif
  write_hdltctl(0);
  write_hdltidx(0);
  for (uint32_t slot = 0; slot < DIRTYGEN_LOG_BASE_CAPACITY; ++slot)
    dirty_log_buffers[0][slot] = log_sentinel(slot);
  __asm__ volatile("fence rw,rw" ::: "memory");
}

void dirtygen_perf_fixture(uint32_t config, uint32_t warmup,
                           uint32_t repetition) {
  struct dirtygen_perf_epoch_sample *sample = current_sample();
  uint64_t run = warmup != 0 ? UINT64_C(0x80) : repetition;

  (void)config;
  write_hdltctl(0);
  zero_words(sample, sizeof(*sample));
  sample->sample = sample_count;
  sample->warmup = warmup;
  sample->repetition = repetition;
  sample->hart_count = 1;
  sample->pattern = dirtygen_perf_epoch_selection.pattern;
  sample->pages = dirtygen_perf_epoch_selection.pages;
  sample->operations = dirtygen_perf_epoch_selection.operations;
  sample->harvest_backend = dirtygen_perf_epoch_selection.harvest_backend;
  sample->runtime_mode = runtime_mode();
  sample->tracked_pages = DIRTYGEN_EPOCH_TRACKED_PAGES;

  dirtygen_perf_current_pattern = sample->pattern;
  dirtygen_perf_current_pages = sample->pages;
  dirtygen_perf_current_operations = sample->operations;
  dirtygen_perf_current_value_prefix =
      VALUE_PREFIX | (sample->pattern << 24) | (run << 16);
  dirtygen_perf_workload_cycles = 0;
  dirtygen_perf_workload_instret = 0;
  dirtygen_perf_epoch_workload_start = 0;
  dirtygen_perf_epoch_workload_end = 0;

  for (uint32_t page = 0; page < DIRTYGEN_EPOCH_TRACKED_PAGES; ++page)
    for (uint32_t word = 0; word < PAGE_WORDS; ++word)
      tracked_data[page * PAGE_WORDS + word] = data_sentinel(page, word);
  __asm__ volatile("fence rw,rw" ::: "memory");
}

void dirtygen_perf_prepare_ptes(void) {
  struct dirtygen_perf_epoch_sample *sample = current_sample();
  volatile uint64_t *ptes = first_tracked_pte();

  /* The startup builds D=0 leaves.  Only the first epoch needs activation
     ordering; later epochs rely exclusively on the preceding bitmap rearm. */
  if (sample_count == 0)
    local_hfence();
  for (uint32_t page = 0; page < DIRTYGEN_EPOCH_TRACKED_PAGES; ++page)
    sample->initial_pte_errors += ptes[page] != clean_pte(page);
  if (sample->initial_pte_errors != 0)
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_INITIAL_PTE;
}

void dirtygen_perf_activate(void) {
  struct dirtygen_perf_epoch_sample *sample = current_sample();
  uint64_t control = 0;

  sample->idx_before = read_hdltidx();
  if (sample->idx_before != 0)
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_INDEX;
  if (sample->harvest_backend == DIRTYGEN_EPOCH_SHDLT_LOG)
    control = logger_base_control() | 1;
  write_hdltctl(control);
  if (read_hdltctl() != control) {
    ++sample->control_errors;
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_CONTROL;
  }
}

void dirtygen_perf_collect(void) {
  struct dirtygen_perf_epoch_sample *sample = current_sample();
  struct dirtygen_epoch_metrics metrics;
#ifdef DIRTYGEN_PERF_WP_EPOCH
  struct dirtygen_wp_rearm_metrics wp_rearm = {0};
  struct dirtygen_wp_fault_accounting wp_accounting = {0};
#endif
  uint64_t t_quiesce;
  uint64_t t_discover;
  uint64_t t_normalize;
  uint64_t t_clear;
  uint64_t t_hfence;
  uint64_t t_reset;
  uint64_t t_resume;
  uint64_t copied = 0;
  uint64_t frozen_control = read_hdltctl();

  zero_words(&metrics, sizeof(metrics));

  sample->actual_cause = trap_scause[0];
  sample->workload_cycle_start = dirtygen_perf_epoch_workload_start;
  sample->workload_cycle_end = dirtygen_perf_epoch_workload_end;
  sample->workload_cycles = dirtygen_perf_workload_cycles;
  sample->workload_instret = dirtygen_perf_workload_instret;

  t_quiesce = read_cycle_ordered();
  sample->idx_after = read_hdltidx();
  if (sample->harvest_backend == DIRTYGEN_EPOCH_PTE_SCAN_SERIAL) {
#ifdef DIRTYGEN_PERF_WP_EPOCH
    /* Fault handlers publish only the live bitmap.  Quiesce makes this
       snapshot immutable evidence for the retained sample. */
    dirtygen_wp_bitmap_snapshot(wp_live_bitmap, sample->canonical_bitmap);
#else
    dirtygen_epoch_scan_ptes(first_tracked_pte(),
                             DIRTYGEN_EPOCH_TRACKED_PAGES,
                             pte_snapshot, &metrics);
#endif
  } else {
    copied = dirtygen_epoch_copy_log(
        &dirty_log_buffers[0][0], sample->idx_after,
        DIRTYGEN_LOG_BASE_CAPACITY, log_snapshot, &metrics);
  }
  t_discover = read_cycle_ordered();

  if (sample->harvest_backend == DIRTYGEN_EPOCH_PTE_SCAN_SERIAL) {
#ifdef DIRTYGEN_PERF_WP_EPOCH
    uint64_t recorded_unique = sample->unique_faults;
    uint64_t recorded_duplicates = sample->duplicate_faults;

    metrics.canonical_dirty_pages =
        dirtygen_wp_bitmap_count(sample->canonical_bitmap);
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
    if (dirtygen_wp_account_faults(sample->wp_faults,
                                   sample->canonical_bitmap,
                                   &wp_accounting) == 0 ||
        recorded_unique != wp_accounting.unique_dirty_pages ||
        recorded_duplicates != wp_accounting.duplicate_faults)
      sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_FAULT;
    sample->unique_faults = wp_accounting.unique_dirty_pages;
    sample->duplicate_faults = wp_accounting.duplicate_faults;
#else
    (void)recorded_unique;
    (void)recorded_duplicates;
#endif
#else
    dirtygen_epoch_normalize_pte_snapshot(
        pte_snapshot, DIRTYGEN_EPOCH_TRACKED_PAGES,
        sample->canonical_bitmap, &metrics);
#endif
  } else {
    dirtygen_epoch_normalize_log(
        log_snapshot, copied, TRACKED_GPA_BASE,
        DIRTYGEN_EPOCH_TRACKED_PAGES, sample->canonical_bitmap, &metrics);
  }
  t_normalize = read_cycle_ordered();

#ifdef DIRTYGEN_PERF_WP_EPOCH
  dirtygen_wp_rearm_from_bitmap(
      first_tracked_pte(), DIRTYGEN_WP_TRACKED_PAGES,
      sample->canonical_bitmap, wp_clean_ptes, sample->harvest_backend,
      &wp_rearm);
#else
  dirtygen_epoch_rearm_from_bitmap(
      first_tracked_pte(), DIRTYGEN_EPOCH_TRACKED_PAGES,
      sample->canonical_bitmap, &metrics);
#endif
  t_clear = read_cycle_ordered();
  local_hfence();
  sample->hfence_acks = 1;
  t_hfence = read_cycle_ordered();

  write_hdltctl(0);
  write_hdltidx(0);
  if (sample->harvest_backend == DIRTYGEN_EPOCH_SHDLT_LOG)
    write_hdltctl(logger_base_control() | 1);
#ifdef DIRTYGEN_PERF_WP_EPOCH
  if (sample->harvest_backend == DIRTYGEN_WP_BACKEND_DIRTY)
    dirtygen_wp_bitmap_reset_atomic(wp_live_bitmap);
#endif
  sample->idx_reset = read_hdltidx();
  sample->reset_acks = 1;
  t_reset = read_cycle_ordered();
  __asm__ volatile("fence rw,rw" ::: "memory");
  t_resume = read_cycle_ordered();

#ifdef DIRTYGEN_PERF_WP_TIMING_V2
  {
    const struct dirtygen_wp_timing_boundaries boundaries = {
        .mode = DIRTYGEN_WP_TIMING_SINGLE,
        .workload_start = sample->workload_cycle_start,
        .workload_end = sample->workload_cycle_end,
        .workload_cycles = sample->workload_cycles,
        .quiesce = t_quiesce,
        .discover = t_discover,
        .harvest = t_normalize,
        .rearm = t_clear,
        .hfence = t_hfence,
        .backend_reset = t_reset,
        .resume = t_resume,
    };
    struct dirtygen_wp_timing_metrics timing;

    sample->quiesce_boundary = t_quiesce;
    sample->discover_boundary = t_discover;
    sample->harvest_boundary = t_normalize;
    sample->rearm_boundary = t_clear;
    sample->hfence_boundary = t_hfence;
    sample->backend_reset_boundary = t_reset;
    sample->resume_boundary = t_resume;
    sample->timing_errors +=
        dirtygen_wp_timing_calculate(&boundaries, &timing);
    sample->quiesce_cycles = timing.quiesce_cycles;
    sample->discover_cycles = timing.discover_cycles;
    sample->normalize_cycles = timing.normalize_cycles;
    sample->harvest_cycles = timing.harvest_cycles;
    sample->rearm_cycles = timing.rearm_cycles;
    sample->hfence_cycles = timing.hfence_cycles;
    sample->backend_reset_cycles = timing.backend_reset_cycles;
    sample->resume_cycles = timing.resume_cycles;
    sample->pause_cycles = timing.pause_cycles;
    sample->epoch_cycles = timing.epoch_cycles;
  }
#else
  if (t_discover < t_quiesce || t_normalize < t_discover ||
      t_clear < t_normalize || t_hfence < t_clear ||
      t_reset < t_hfence || t_resume < t_reset)
    ++sample->timing_errors;
  sample->discover_cycles = t_discover - t_quiesce;
  sample->normalize_cycles = t_normalize - t_discover;
  sample->clear_d_cycles = t_clear - t_normalize;
  sample->hfence_cycles = t_hfence - t_clear;
  sample->backend_reset_cycles = t_reset - t_hfence;
  sample->resume_cycles = t_resume - t_reset;
  if (sample->workload_cycle_end < sample->workload_cycle_start ||
      sample->workload_cycle_end - sample->workload_cycle_start !=
          sample->workload_cycles ||
      t_quiesce < sample->workload_cycle_start ||
      t_quiesce - sample->workload_cycle_start < sample->workload_cycles) {
    ++sample->timing_errors;
  } else {
    sample->quiesce_cycles =
        t_quiesce - sample->workload_cycle_start - sample->workload_cycles;
  }
  sample->harvest_cycles = timing_add(
      timing_add(timing_add(timing_add(sample->discover_cycles,
                                       sample->normalize_cycles,
                                       &sample->timing_errors),
                            sample->clear_d_cycles, &sample->timing_errors),
                 sample->hfence_cycles, &sample->timing_errors),
      sample->backend_reset_cycles, &sample->timing_errors);
  sample->pause_cycles = timing_add(
      timing_add(sample->quiesce_cycles, sample->harvest_cycles,
                 &sample->timing_errors),
      sample->resume_cycles, &sample->timing_errors);
  sample->epoch_cycles = timing_add(sample->workload_cycles,
                                    sample->pause_cycles,
                                    &sample->timing_errors);
  if (t_resume < sample->workload_cycle_start ||
      sample->epoch_cycles != t_resume - sample->workload_cycle_start)
    ++sample->timing_errors;
#endif

#if defined(DIRTYGEN_PERF_WP_EPOCH) && \
    defined(DIRTYGEN_PERF_WP_MEASUREMENT)
  if (sample->harvest_backend == DIRTYGEN_WP_BACKEND_DIRTY) {
    uint64_t recorded_unique = sample->unique_faults;
    uint64_t recorded_duplicates = sample->duplicate_faults;

    if (dirtygen_wp_account_faults(sample->wp_faults,
                                   sample->canonical_bitmap,
                                   &wp_accounting) == 0 ||
        recorded_unique != wp_accounting.unique_dirty_pages ||
        recorded_duplicates != wp_accounting.duplicate_faults)
      sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_FAULT;
    sample->unique_faults = wp_accounting.unique_dirty_pages;
    sample->duplicate_faults = wp_accounting.duplicate_faults;
  }
#endif

  sample->pte_entries_scanned = metrics.pte_entries_scanned;
  sample->raw_log_entries = metrics.raw_log_entries;
  sample->committed_log_entries = metrics.committed_log_entries;
  sample->canonical_dirty_pages = metrics.canonical_dirty_pages;
  sample->duplicates = metrics.duplicates;
  sample->invalid_log_entries = metrics.invalid_log_entries;
  sample->reserved_bit_errors = metrics.reserved_bit_errors;
  sample->index_errors = metrics.index_errors;
#ifdef DIRTYGEN_PERF_WP_EPOCH
  sample->rearm_pages = wp_rearm.pages;
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  sample->rearm_function_errors =
      wp_rearm.missing_bits + wp_rearm.readback_errors;
#else
  sample->rearm_errors = wp_rearm.missing_bits + wp_rearm.readback_errors;
#endif
  sample->reprotect_pages = wp_rearm.pages;
#else
  sample->rearm_pages = metrics.rearm_pages;
  sample->rearm_errors = metrics.rearm_missing_d +
                         metrics.rearm_readback_errors;
#endif

  build_expected_bitmap(sample->expected_bitmap);
#ifdef DIRTYGEN_PERF_RANDOM
  /* The selection describes the 128-page span; this sample records actual D.
     Expected data is inspected only after the timed epoch has ended. */
  sample->pages = dirtygen_epoch_bitmap_count(sample->expected_bitmap);
#endif
  compare_bitmap(sample);
  if (sample->canonical_dirty_pages != sample->pages ||
      sample->missing != 0 || sample->extra != 0)
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_PTE;
  if (sample->rearm_pages != sample->canonical_dirty_pages ||
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
      sample->rearm_function_errors != 0)
#else
      sample->rearm_errors != 0)
#endif
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_REARM;
  if (sample->actual_cause != CAUSE_VIRTUAL_SUPERVISOR_ECALL)
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_CAUSE;
  if (sample->idx_reset != 0)
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_INDEX;

  if (sample->harvest_backend == DIRTYGEN_EPOCH_PTE_SCAN_SERIAL) {
#ifdef DIRTYGEN_PERF_WP_EPOCH
    if (sample->pte_entries_scanned != 0 || sample->idx_before != 0 ||
        sample->idx_after != 0 || sample->raw_log_entries != 0 ||
        sample->committed_log_entries != 0 || frozen_control != 0)
      sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_LOG;
    if (sample->wp_faults != sample->pages ||
        sample->unique_faults != sample->pages ||
        sample->duplicate_faults != 0 ||
        sample->pte_transitions != sample->pages ||
        sample->fault_hfences != sample->wp_faults ||
        sample->retry_count != sample->wp_faults ||
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
        sample->fault_gpa_errors != 0 ||
        sample->fault_pte_state_errors != 0
#ifdef DIRTYGEN_PERF_RANDOM
        || sample->measurement_reserved_fault_sepc_errors != 0
#endif
#else
        sample->fault_gpa_errors != 0 || sample->fault_sepc_errors != 0 ||
        sample->fault_pte_errors != 0 || sample->register_errors != 0
#endif
        )
      sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_FAULT;
#else
    if (sample->pte_entries_scanned != DIRTYGEN_EPOCH_TRACKED_PAGES ||
        sample->idx_before != 0 || sample->idx_after != 0 ||
        sample->raw_log_entries != 0 ||
        sample->committed_log_entries != 0 || frozen_control != 0)
      sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_LOG;
#endif
    for (uint32_t slot = 0; slot < DIRTYGEN_LOG_BASE_CAPACITY; ++slot) {
      if (dirty_log_buffers[0][slot] != log_sentinel(slot)) {
        sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_LOG;
        break;
      }
    }
    if (read_hdltctl() != 0) {
      ++sample->control_errors;
      sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_CONTROL;
    }
  } else {
    if (sample->pte_entries_scanned != 0 || sample->idx_before != 0 ||
        sample->idx_after != sample->pages ||
        sample->raw_log_entries != sample->idx_after ||
        sample->committed_log_entries != sample->idx_after ||
        sample->duplicates != 0 || sample->invalid_log_entries != 0 ||
        sample->reserved_bit_errors != 0 || sample->index_errors != 0 ||
        frozen_control != logger_base_control())
      sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_LOG;
    if (read_hdltctl() != (logger_base_control() | 1)) {
      ++sample->control_errors;
      sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_CONTROL;
    }
  }
  if (sample->timing_errors != 0)
    sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_TIMING;
  check_clean_ptes(sample);
  check_data(sample);
  if (sample->status != 0)
    ++failures;
  ++sample_count;
}

#ifdef DIRTYGEN_PERF_WP_EPOCH
extern const uint8_t dirtygen_perf_guest_unique_store[];
extern const uint8_t dirtygen_perf_guest_repeat_store[];
#ifdef DIRTYGEN_PERF_RANDOM
extern const uint8_t dirtygen_perf_guest_random_store[];
#endif

#if !defined(DIRTYGEN_PERF_WP_MEASUREMENT) || defined(DIRTYGEN_PERF_RANDOM)
static uint64_t guest_code_gpa(const uint8_t *symbol) {
  return (uint64_t)(uintptr_t)symbol & (RISCV_PGSIZE - 1);
}
#endif

static void targeted_hfence(uint64_t gpa) {
  uint64_t shifted = gpa >> 2;

  __asm__ volatile("fence rw,w\n"
                   ".insn r 0x73, 0x0, 0x31, x0, %0, x0\n"
                   "fence r,rw"
                   :: "r"(shifted) : "memory");
}

uint64_t dirtygen_perf_wp_trap_dispatch(
    struct dirtygen_perf_wp_trap_frame *frame, uint64_t scause,
    uint64_t sepc, uint64_t stval, uint64_t htval) {
  struct dirtygen_perf_epoch_sample *sample = current_sample();

  trap_scause[0] = scause;
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
  trap_scause[1] = sepc;
  trap_scause[2] = stval;
  trap_scause[3] = htval;
  if (frame->x[22] != UINT64_C(0x5750444952545931)) {
    ++sample->register_errors;
    sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_REGISTER;
  }
#endif
  if (scause == CAUSE_VIRTUAL_SUPERVISOR_ECALL) {
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    trap_scause[1] = sepc;
    trap_scause[2] = stval;
    trap_scause[3] = htval;
#endif
    write_hdltctl(read_hdltctl() & ~UINT64_C(1));
    __asm__ volatile("fence rw,rw" ::: "memory");
    dirtygen_perf_workload_cycles = frame->x[10];
    dirtygen_perf_workload_instret = frame->x[11];
    dirtygen_perf_epoch_workload_start = frame->x[12];
    dirtygen_perf_epoch_workload_end = frame->x[13];
    return 0;
  }
  if (scause == CAUSE_STORE_GUEST_PAGE_FAULT &&
      sample->harvest_backend == DIRTYGEN_WP_BACKEND_DIRTY) {
    uint64_t gpa = htval != 0 ? htval << 2 : stval;
#ifdef DIRTYGEN_PERF_RANDOM
    uint64_t expected_sepc = guest_code_gpa(dirtygen_perf_guest_random_store);
#elif !defined(DIRTYGEN_PERF_WP_MEASUREMENT)
    uint64_t expected_sepc =
        sample->pattern == DIRTYGEN_PERF_PATTERN_REPEAT
            ? guest_code_gpa(dirtygen_perf_guest_repeat_store)
            : guest_code_gpa(dirtygen_perf_guest_unique_store);
#endif
    uint64_t limit = TRACKED_GPA_BASE +
                     DIRTYGEN_WP_TRACKED_PAGES * (uint64_t)RISCV_PGSIZE;

    ++sample->wp_faults;
    ++sample->retry_count;
#if !defined(DIRTYGEN_PERF_WP_MEASUREMENT) || defined(DIRTYGEN_PERF_RANDOM)
    if (sepc != expected_sepc) {
#ifdef DIRTYGEN_PERF_RANDOM
      ++sample->measurement_reserved_fault_sepc_errors;
#else
      ++sample->fault_sepc_errors;
#endif
      sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_FAULT;
      return 2;
    }
#else
    (void)sepc;
#endif
    if (gpa < TRACKED_GPA_BASE || gpa >= limit) {
      ++sample->fault_gpa_errors;
      sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_FAULT;
      return 2;
    }
    uint64_t page = (gpa - TRACKED_GPA_BASE) >> RISCV_PGSHIFT;
    volatile uint64_t *pte = &first_tracked_pte()[page];
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
    uint64_t expected_base = wp_clean_ptes[page];
    uint64_t before = *pte;
    enum dirtygen_wp_pte_state state =
        dirtygen_wp_classify_pte(before, expected_base);

    if (state == DIRTYGEN_WP_PTE_INVALID) {
      ++sample->fault_pte_errors;
      sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_FAULT;
      return 2;
    }
#else
    uint64_t before;
    enum dirtygen_wp_pte_state state;
#endif
    before = __atomic_fetch_or(pte, UINT64_C(PTE_W) | UINT64_C(PTE_D),
                               __ATOMIC_ACQ_REL);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    state = dirtygen_wp_classify_wd_state(before);
#else
    state = dirtygen_wp_classify_pte(before, expected_base);
#endif
    if (state == DIRTYGEN_WP_PTE_INVALID) {
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
      ++sample->fault_pte_state_errors;
#else
      ++sample->fault_pte_errors;
#endif
      sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_FAULT;
      return 2;
    }
    uint64_t first = dirtygen_wp_bitmap_record_atomic(wp_live_bitmap, page);

    if (first != 0)
      ++sample->unique_faults;
    else
      ++sample->duplicate_faults;
    if (state == DIRTYGEN_WP_PTE_INITIAL)
      ++sample->pte_transitions;
    targeted_hfence(gpa & ~((uint64_t)RISCV_PGSIZE - 1));
    ++sample->fault_hfences;
    return 1;
  }
  ++sample->unexpected_traps;
  sample->status |= DIRTYGEN_PERF_WP_EPOCH_STATUS_CAUSE;
  return 2;
}
#endif

static void putc_perf(char value) {
  *(volatile uint32_t *)(uintptr_t)PUTC_ADDRESS = (uint8_t)value;
}

static void puts_perf(const char *value) {
  while (*value != '\0')
    putc_perf(*value++);
}

static void puthex_perf(uint64_t value) {
  *(volatile uint64_t *)(uintptr_t)PUT_HEX_ADDRESS = value;
}

static void field(const char *name, uint64_t value) {
  putc_perf(' ');
  puts_perf(name);
  puts_perf("=0x");
  puthex_perf(value);
}

#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
static void status_field(const char *name, const char *value) {
  putc_perf(' ');
  puts_perf(name);
  putc_perf('=');
  puts_perf(value);
}
#endif

static const char *backend_name(uint64_t backend) {
#ifdef DIRTYGEN_PERF_WP_EPOCH
  return backend == DIRTYGEN_WP_BACKEND_SHDLT ? "SHDLT" : "WP_DIRTY";
#else
  return backend == DIRTYGEN_EPOCH_SHDLT_LOG ? "SHDLT_LOG"
                                             : "PTE_SCAN_SERIAL";
#endif
}

static const char *pattern_name(uint64_t pattern) {
#ifdef DIRTYGEN_PERF_RANDOM
  if (pattern == DIRTYGEN_RANDOM_PATTERN_UNIFORM)
    return "UNIFORM_RANDOM";
  if (pattern == DIRTYGEN_RANDOM_PATTERN_ROUND_ROBIN_BURST)
    return "ROUND_ROBIN_BURST";
  if (pattern == DIRTYGEN_RANDOM_PATTERN_RANDOM_BURST)
    return "RANDOM_BURST";
#endif
  return pattern == DIRTYGEN_PERF_PATTERN_REPEAT ? "REPEAT" : "UNIQUE";
}

#ifdef DIRTYGEN_PERF_RANDOM
static void emit_random_input_fields(void) {
  static const char *const sha_names[4] = {
      "sequence_sha256_0", "sequence_sha256_1",
      "sequence_sha256_2", "sequence_sha256_3"};
  field("workload_seed", dirtygen_random_input.workload_seed);
  field("simulation_seed", dirtygen_random_input.simulation_seed);
  field("generator_version", dirtygen_random_input.version);
  field("burst_x_min", dirtygen_random_input.burst_min);
  field("burst_x_max", dirtygen_random_input.burst_max);
  for (uint32_t chunk = 0; chunk < 4; ++chunk) {
    uint64_t value = 0;

    for (uint32_t byte = 0; byte < 8; ++byte)
      value |= (uint64_t)dirtygen_random_input.sequence_sha256[chunk * 8 + byte]
               << (byte * 8);
    field(sha_names[chunk], value);
  }
}
#endif

static const char *runtime_name(uint64_t mode) {
#ifdef DIRTYGEN_PERF_WP_EPOCH
  return mode == DIRTYGEN_PERF_BASELINE_B3 ? "B3" : "B0";
#else
  return mode == DIRTYGEN_PERF_BASELINE_B3 ? "B3" : "B2";
#endif
}

static void emit_sample(const struct dirtygen_perf_epoch_sample *sample) {
#ifdef DIRTYGEN_PERF_RANDOM
  puts_perf("SHDLT_DIRTYGEN_H1_RANDOM_EPOCH_V1_SAMPLE");
#elif defined(DIRTYGEN_PERF_WP_MEASUREMENT)
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_MEASUREMENT_V1_SAMPLE");
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_V2_SAMPLE");
#elif defined(DIRTYGEN_PERF_WP_EPOCH)
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_SAMPLE");
#else
  puts_perf("SHDLT_DIRTYGEN_PERF_EPOCH_SAMPLE");
#endif
  field("sample", sample->sample);
  field("warmup", sample->warmup);
  field("repetition", sample->repetition);
  puts_perf(" pattern=");
  puts_perf(pattern_name(sample->pattern));
  puts_perf(" harvest_backend=");
  puts_perf(backend_name(sample->harvest_backend));
  puts_perf(" runtime_mode=");
  puts_perf(runtime_name(sample->runtime_mode));
  field("hart_count", sample->hart_count);
  field("tracked_pages", sample->tracked_pages);
  field("dirty_pages", sample->pages);
  field("operations", sample->operations);
#ifdef DIRTYGEN_PERF_RANDOM
  emit_random_input_fields();
#endif
  field("workload_cycle_start", sample->workload_cycle_start);
  field("workload_cycle_end", sample->workload_cycle_end);
  field("workload_cycles", sample->workload_cycles);
  field("workload_instret", sample->workload_instret);
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
  field("quiesce_boundary", sample->quiesce_boundary);
  field("discover_boundary", sample->discover_boundary);
  field("harvest_boundary", sample->harvest_boundary);
  field("rearm_boundary", sample->rearm_boundary);
  field("hfence_boundary", sample->hfence_boundary);
  field("backend_reset_boundary", sample->backend_reset_boundary);
  field("resume_boundary", sample->resume_boundary);
#endif
  field("quiesce_cycles", sample->quiesce_cycles);
  field("discover_cycles", sample->discover_cycles);
  field("normalize_cycles", sample->normalize_cycles);
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
  field("rearm_cycles", sample->rearm_cycles);
#else
  field("clear_d_cycles", sample->clear_d_cycles);
#endif
  field("hfence_cycles", sample->hfence_cycles);
  field("backend_reset_cycles", sample->backend_reset_cycles);
  field("resume_cycles", sample->resume_cycles);
  field("harvest_cycles", sample->harvest_cycles);
  field("pause_cycles", sample->pause_cycles);
  field("epoch_cycles", sample->epoch_cycles);
  field("pte_entries_scanned", sample->pte_entries_scanned);
  field("raw_log_entries", sample->raw_log_entries);
  field("committed_log_entries", sample->committed_log_entries);
  field("canonical_dirty_pages", sample->canonical_dirty_pages);
  field("missing", sample->missing);
  field("extra", sample->extra);
  field("duplicates", sample->duplicates);
  field("expected_bitmap0", sample->expected_bitmap[0]);
  field("expected_bitmap1", sample->expected_bitmap[1]);
  field("canonical_bitmap0", sample->canonical_bitmap[0]);
  field("canonical_bitmap1", sample->canonical_bitmap[1]);
  field("idx_before", sample->idx_before);
  field("idx_after", sample->idx_after);
  field("idx_reset", sample->idx_reset);
  field("hfence_acks", sample->hfence_acks);
  field("reset_acks", sample->reset_acks);
  field("rearm_pages", sample->rearm_pages);
  field("invalid_log_entries", sample->invalid_log_entries);
  field("reserved_bit_errors", sample->reserved_bit_errors);
  field("index_errors", sample->index_errors);
  field("initial_pte_errors", sample->initial_pte_errors);
  field("pte_errors", sample->pte_errors);
  field("data_errors", sample->data_errors);
  field("control_errors", sample->control_errors);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  field("rearm_function_errors", sample->rearm_function_errors);
  status_field("rearm_prestate_errors", "NOT_COLLECTED");
  status_field("rearm_readback_errors", "NOT_COLLECTED");
#else
  field("rearm_errors", sample->rearm_errors);
#endif
  field("timing_errors", sample->timing_errors);
  field("actual_cause", sample->actual_cause);
#ifdef DIRTYGEN_PERF_WP_EPOCH
  field("wp_faults", sample->wp_faults);
  field("unique_faults", sample->unique_faults);
  field("duplicate_faults", sample->duplicate_faults);
  field("pte_transitions", sample->pte_transitions);
  field("fault_hfences", sample->fault_hfences);
  field("retry_count", sample->retry_count);
  field("reprotect_pages", sample->reprotect_pages);
  field("fault_gpa_errors", sample->fault_gpa_errors);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
#ifdef DIRTYGEN_PERF_RANDOM
  field("fault_sepc_errors", sample->measurement_reserved_fault_sepc_errors);
#else
  status_field("fault_sepc_errors", "NOT_COLLECTED");
#endif
  field("fault_pte_state_errors", sample->fault_pte_state_errors);
  status_field("full_pte_template_errors", "NOT_COLLECTED");
  status_field("register_errors", "NOT_COLLECTED");
#else
  field("fault_sepc_errors", sample->fault_sepc_errors);
  field("fault_pte_errors", sample->fault_pte_errors);
  field("register_errors", sample->register_errors);
#endif
  field("logger_event_errors", sample->logger_event_errors);
#endif
  field("status", sample->status);
  putc_perf('\n');
}

void dirtygen_perf_unexpected(void) {
  struct dirtygen_perf_epoch_sample *sample = current_sample();

  ++sample->unexpected_traps;
  sample->status |= DIRTYGEN_PERF_EPOCH_STATUS_CAUSE;
#ifdef DIRTYGEN_PERF_RANDOM
  puts_perf("SHDLT_DIRTYGEN_H1_RANDOM_EPOCH_V1_ERROR");
#elif defined(DIRTYGEN_PERF_WP_EPOCH)
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_MEASUREMENT_V1_ERROR");
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_V2_ERROR");
#else
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_ERROR");
#endif
#else
  puts_perf("SHDLT_DIRTYGEN_PERF_EPOCH_ERROR");
#endif
  field("sample", sample_count);
  field("scause", trap_scause[0]);
  field("sepc", trap_scause[1]);
  field("stval", trap_scause[2]);
  field("htval", trap_scause[3]);
  putc_perf('\n');
}

uint32_t dirtygen_perf_finish(void) {
  uint32_t status = failures != 0 || sample_count != DIRTYGEN_EPOCH_RUNS;

#ifdef DIRTYGEN_PERF_RANDOM
  puts_perf("SHDLT_DIRTYGEN_H1_RANDOM_EPOCH_V1_BEGIN");
  field("abi", DIRTYGEN_WP_EPOCH_ABI_VERSION);
  puts_perf(" validation_profile=MEASUREMENT");
  field("random_schema", 1);
#elif defined(DIRTYGEN_PERF_WP_EPOCH)
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_MEASUREMENT_V1_BEGIN");
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_V2_BEGIN");
#else
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_BEGIN");
#endif
  field("abi", DIRTYGEN_WP_EPOCH_ABI_VERSION);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  puts_perf(" validation_profile=MEASUREMENT");
  field("measurement_schema", 1);
#endif
#else
  puts_perf("SHDLT_DIRTYGEN_PERF_EPOCH_BEGIN");
  field("abi", DIRTYGEN_EPOCH_ABI_VERSION);
#endif
  puts_perf(" harvest_backend=");
  puts_perf(backend_name(dirtygen_perf_epoch_selection.harvest_backend));
  puts_perf(" runtime_mode=");
  puts_perf(runtime_name(runtime_mode()));
  puts_perf(" pattern=");
  puts_perf(pattern_name(dirtygen_perf_epoch_selection.pattern));
  field("hart_count", 1);
  field("tracked_pages", DIRTYGEN_EPOCH_TRACKED_PAGES);
  field("dirty_pages", dirtygen_perf_epoch_selection.pages);
  field("operations", dirtygen_perf_epoch_selection.operations);
#ifdef DIRTYGEN_PERF_RANDOM
  emit_random_input_fields();
#endif
  field("samples", DIRTYGEN_EPOCH_RUNS);
  putc_perf('\n');
  for (uint32_t index = 0; index < sample_count; ++index)
    emit_sample(&samples[index]);
#ifdef DIRTYGEN_PERF_RANDOM
  puts_perf("SHDLT_DIRTYGEN_H1_RANDOM_EPOCH_V1_END");
#elif defined(DIRTYGEN_PERF_WP_EPOCH)
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_MEASUREMENT_V1_END");
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_V2_END");
#else
  puts_perf("SHDLT_DIRTYGEN_WP_EPOCH_END");
#endif
#else
  puts_perf("SHDLT_DIRTYGEN_PERF_EPOCH_END");
#endif
  field("samples", sample_count);
  field("failures", failures);
  field("status", status);
  putc_perf('\n');
  return status;
}
