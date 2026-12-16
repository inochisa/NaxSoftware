#include <assert.h>
#include <pthread.h>
#include <sanitizer/asan_interface.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>
#include "firmware-aliases.inc"

static struct dirtygen_perf_mc_selection selection;
#define dirtygen_perf_mc_selection selection
static _Alignas(16384) uint64_t root[2048];
static _Alignas(4096) uint64_t l1[512], l2[1024], test_image[512], control[512];
static _Alignas(4096) uint64_t test_data[512][512], logs[4][512], records[4][512];
_Alignas(4096) uint8_t dirtygen_perf_mc_stack_space[16384];
static uint64_t wp_clean_ptes[512];

#undef PERF_MC_SHARED_ROOT
#undef PERF_MC_SHARED_L1
#undef PERF_MC_SHARED_L2
#undef PERF_MC_TRACKED_DATA
#undef PERF_MC_GUEST_IMAGE
#undef PERF_MC_SHARED_CONTROL
#undef PERF_MC_LOG_BUFFER
#undef PERF_MC_RESULT_PAGE
#define PERF_MC_SHARED_ROOT ((uintptr_t)root)
#define PERF_MC_SHARED_L1 ((uintptr_t)l1)
#define PERF_MC_SHARED_L2 ((uintptr_t)l2)
#define PERF_MC_TRACKED_DATA ((uintptr_t)test_data)
#define PERF_MC_GUEST_IMAGE ((uintptr_t)test_image)
#define PERF_MC_SHARED_CONTROL ((uintptr_t)control)
#define PERF_MC_LOG_BUFFER(h) ((uintptr_t)logs[h])
#define PERF_MC_RESULT_PAGE(h) ((uintptr_t)records[h])

static char uart[1024];
static size_t uart_size;
static void putc_mc(char c) {
  assert(uart_size + 1 < sizeof(uart));
  uart[uart_size++] = c;
  uart[uart_size] = 0;
}

static volatile uint64_t wp_live_bitmap[8];

/* Exercise the real dispatch and join with host equivalents of the HS primitives. */
#include "host-sync.inc"
static struct dirtygen_perf_mc_epoch_sync epoch_sync;
#define release_store(addr, val) __atomic_store_n(addr, val, __ATOMIC_RELEASE)
#define acquire_load(addr) __atomic_load_n(addr, __ATOMIC_ACQUIRE)
#define amoadd(addr, val) ((void)__atomic_fetch_add(addr, val, __ATOMIC_ACQ_REL))
static void local_hfence(void);
static uint64_t read_cycle_ordered(void) {
  static _Thread_local uint64_t tick;
  return ++tick;
}
static void local_stamp(uint64_t *slot) {
  *slot = read_cycle_ordered();
}

#include "host-page-table.inc"
#include "firmware-functions.inc"

static void local_hfence(void) {
  for (unsigned p = 0; p < 512; ++p)
    assert(first_tracked_pte()[p] == wp_clean_ptes[p]);
}

static struct dirtygen_perf_mc_epoch_sample *active;
static void *rearm_thread(void *arg) {
  uintptr_t hart = (uintptr_t)arg;
  uint64_t s = active->sample, clear = 0, hfence = 0;
  rearm_workers(hart, s, active->canonical_bitmap, harvest_backend(), selection.hart_count);
  publish_and_hfence(hart, s, result(hart, s), active, &clear, &hfence);
  assert(result(hart, s)->hfence_done == s + 1);
  if (!hart)
    assert(clear > rearm_record(0, s)->end && clear < hfence);
  return NULL;
}

static void mapping(unsigned backend) {
  memset(l2, 0xff, sizeof(l2));
  dirtygen_perf_mc_build_tables(NULL, 0);
  assert(root[0] == ((uintptr_t)l1 >> 12 << 10 | 1));
  for (unsigned p = 0; p < 512; ++p) {
    uint64_t gpa = PERF_MC_TRACKED_GPA + p * 4096;
    uintptr_t table = l1[gpa >> 21] >> 10 << 12;
    uint64_t *pte = (uint64_t *)table + ((gpa >> 12) & 511);
    assert(pte == &first_tracked_pte()[p]);
    uint64_t flags = PERF_MC_PTE_V | PERF_MC_PTE_R | PERF_MC_PTE_U | PERF_MC_PTE_A;
    if (backend == DIRTYGEN_WP_BACKEND_SHDLT)
      flags |= PERF_MC_PTE_W;
    wp_clean_ptes[p] = ((uintptr_t)test_data[p] >> 12 << 10) | flags;
    assert(*pte == wp_clean_ptes[p]);
  }
  assert(l2[16 + 512] == 0);
}

static void epoch(unsigned sample, unsigned harts, unsigned backend) {
  const unsigned unique = selection.workload >= DIRTYGEN_PERF_MC_UNIQUE_PRIVATE;
  const unsigned shared = selection.workload % 2;
  const unsigned n = DIRTYGEN_PERF_MC_ACCESS_OPERATIONS;
  const unsigned pages = unique ? n : 1;
  const unsigned dirty = shared ? pages : harts * pages;
  const unsigned wp = backend == DIRTYGEN_WP_BACKEND_DIRTY;
  struct dirtygen_perf_mc_epoch_sample summary = {.sample = sample, .distinct_dirty_pages = dirty};
  dirtygen_wp_bitmap_reset_atomic(wp_live_bitmap);
  memset(records, 0, sizeof(records));
  memset(test_data, 0, sizeof(test_data));
  assert(distinct_dirty_pages() == dirty);
  for (unsigned k = 0; k < harts; ++k) {
    unsigned h = (k + sample) % harts;
    unsigned first = shared ? 0 : h * pages;
    unsigned offset = shared ? 64 * h : 0;
    prepare_command(h, sample);
    struct dirtygen_perf_mc_command *cmd = command(h);
    assert(cmd->operations == n && cmd->stride == (unique ? 4096 : 0));
    assert(cmd->base_gpa == PERF_MC_TRACKED_GPA + first * 4096 + offset);
    assert(cmd->value == (UINT64_C(0x4d43000000000000) | (sample << 16) | (h << 8)));
    struct dirtygen_perf_mc_epoch_hart_result *r = result(h, sample);
    r->operations = n;
    r->done = 1;
    r->hfence_done = r->reset_done = sample + 1;
    for (unsigned i = 0; i < n; ++i) {
      uint64_t addr = cmd->base_gpa + i * cmd->stride;
      uint64_t p = (addr - PERF_MC_TRACKED_GPA) / 4096;
      test_data[p][(addr % 4096) / 8] = cmd->value ^ i;
      volatile uint64_t *pte = first_tracked_pte() + p;
      if (!(*pte & PERF_MC_PTE_D)) {
        *pte |= PERF_MC_PTE_D | PERF_MC_PTE_W;
        if (wp) {
          assert(dirtygen_wp_bitmap_record_atomic(wp_live_bitmap, p));
          ++r->wp_faults;
          ++r->unique_faults;
          ++r->pte_transitions;
          ++r->retry_count;
          ++r->fault_hfences;
        } else {
          logs[h][r->idx_after++] = addr & ~UINT64_C(4095);
        }
      }
    }
    if (!wp) {
      r->hpm_delta[0] = r->hpm_delta[1] = r->hpm_delta[2] = r->idx_after;
      if (shared && k && sample) {
        ++r->hpm_delta[2];
        ++r->hpm_delta[3];
      }
      __asan_poison_memory_region(logs, sizeof(logs));
      __asan_unpoison_memory_region(logs[h], r->idx_after * sizeof(uint64_t));
      harvest_local_log(h, r);
      local_stamp(&r->join_begin);
      assert(r->join_begin == r->exit_ready + 1);
      assert(r->local_log.committed_log_entries == r->idx_after);
    }
    assert(validate_access_hart(h, r) == 0);
    __asan_unpoison_memory_region(logs, sizeof(logs));
    if (wp && shared && k) {
      struct dirtygen_perf_mc_epoch_hart_result stale = *r;
      stale.wp_faults = stale.duplicate_faults = stale.retry_count = stale.fault_hfences = 1;
      assert(validate_access_hart(h, &stale) == 0);
    }
    if (!wp && r->idx_after) {
      logs[h][0] += pages * 4096;
      assert(validate_access_hart(h, r) & DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG);
      logs[h][0] -= pages * 4096;
    }
    struct dirtygen_perf_mc_epoch_hart_result wrong = *r;
    ++wrong.hpm_delta[3];
    assert(validate_access_hart(h, &wrong) & DIRTYGEN_PERF_MC_EPOCH_STATUS_HPM);
  }
  aggregate_harts(sample, &summary);
  assert(summary.status == 0 && summary.total_operations == harts * n);
  dirtygen_wp_bitmap_snapshot(wp_live_bitmap, summary.canonical_bitmap);
  summary.canonical_dirty_pages = dirtygen_wp_bitmap_count(summary.canonical_bitmap);
  if (wp)
    assert(summary.wp_faults == dirty && summary.pte_transitions == dirty);
  else
    assert(summary.raw_log_entries == dirty && summary.committed_log_entries == dirty &&
           summary.duplicates == 0);
  unsigned workers = dirtygen_wp_rearm_workers(summary.canonical_bitmap, harts);
  assert(workers == (dirty > 8 ? harts : 1));
  pthread_t threads[4];
  active = &summary;
  for (uintptr_t h = 0; h < harts; ++h)
    assert(!pthread_create(&threads[h], NULL, rearm_thread, (void *)h));
  for (unsigned h = 0; h < harts; ++h) {
    assert(!pthread_join(threads[h], NULL));
    const struct dirtygen_mc_rearm_record *r = rearm_record(h, sample);
    unsigned expected = 0;
    for (unsigned p = 0; p < dirty; ++p)
      expected += p / 8 % workers == h;
    assert(r->metrics.pages == expected && !r->metrics.missing_bits);
    assert(r->workers == (h < workers ? workers : 0));
    assert(h < workers ? r->end > r->begin : !r->end && !r->begin);
  }
  active = NULL;
  assert(epoch_sync.rearm_count == (workers > 1 ? harts : 0));
  assert(epoch_sync.pte_generation == 2 * (sample + 1) && summary.hfence_acks == harts);
  validate_after_rearm(sample, &summary);
  assert(summary.status == 0 && summary.canonical_dirty_pages == dirty);
  summary.canonical_bitmap[0] &= ~UINT64_C(1);
  summary.canonical_bitmap[7] |= UINT64_C(1) << 63;
  compare_bitmap(&summary);
  assert(summary.missing == 1 && summary.extra == 1);
  test_data[511][511] ^= 1;
  validate_after_rearm(sample, &summary);
  assert(summary.data_errors == 1);
}

static struct dirtygen_perf_mc_epoch_hart_result local[4];

static void *consume(void *arg) {
  uintptr_t h = (uintptr_t)arg;
  harvest_local_log(h, &local[h]);
  return NULL;
}

static void concurrent_harvest(void) {
  pthread_t workers[4];
  dirtygen_wp_bitmap_reset_atomic(wp_live_bitmap);
  for (uintptr_t h = 0; h < 4; ++h) {
    logs[h][0] = PERF_MC_TRACKED_GPA + h * 4096;
    logs[h][1] = PERF_MC_TRACKED_GPA + 64 * 4096;
    local[h].idx_after = 2;
    assert(!pthread_create(&workers[h], NULL, consume, (void *)h));
  }
  unsigned duplicates = 0;
  for (unsigned h = 0; h < 4; ++h) {
    assert(!pthread_join(workers[h], NULL));
    duplicates += local[h].local_log.duplicates;
    assert(local[h].local_log.committed_log_entries == 2);
    assert(logs[h][0] == PERF_MC_TRACKED_GPA + h * 4096);
    assert(logs[h][1] == PERF_MC_TRACKED_GPA + 64 * 4096);
  }
  assert(duplicates == 3 && wp_live_bitmap[0] == 15 && wp_live_bitmap[1] == 1);
}

static void frozen_prefix(void) {
  const unsigned indices[] = {0, 1, 64, 512, 513};
  for (unsigned i = 0; i < sizeof(indices) / sizeof(indices[0]); ++i) {
    unsigned index = indices[i], count = index > 512 ? 512 : index;
    struct dirtygen_perf_mc_epoch_hart_result r = {.idx_after = index};
    dirtygen_wp_bitmap_reset_atomic(wp_live_bitmap);
    for (unsigned p = 0; p < 512; ++p)
      logs[0][p] = PERF_MC_TRACKED_GPA + 4096 * p;
    __asan_poison_memory_region(logs, sizeof(logs));
    __asan_unpoison_memory_region(logs[0], count * sizeof(uint64_t));
    harvest_local_log(0, &r);
    __asan_unpoison_memory_region(logs, sizeof(logs));
    assert(r.local_log.raw_log_entries == index && r.local_log.committed_log_entries == count);
    assert(r.local_log.index_errors == (index > 512));
    assert(!r.local_log.invalid_log_entries && !r.local_log.duplicates);
    for (unsigned p = 0; p < 512; ++p) {
      assert(logs[0][p] == PERF_MC_TRACKED_GPA + 4096 * p);
      assert(((wp_live_bitmap[p / 64] >> (p % 64)) & 1) == (p < count));
    }
  }
  dirtygen_wp_bitmap_reset_atomic(wp_live_bitmap);
  struct dirtygen_perf_mc_epoch_hart_result bad = {.idx_after = 5};
  logs[0][0] = PERF_MC_TRACKED_GPA | 1;
  logs[0][1] = PERF_MC_TRACKED_GPA | (UINT64_C(1) << 56);
  logs[0][2] = PERF_MC_TRACKED_GPA - 4096;
  logs[0][3] = PERF_MC_TRACKED_GPA + 512 * 4096;
  logs[0][4] = PERF_MC_TRACKED_GPA + 4096;
  harvest_local_log(0, &bad);
  assert(bad.local_log.reserved_bit_errors == 2 && bad.local_log.invalid_log_entries == 4);
  assert(wp_live_bitmap[0] == 2);
  for (unsigned w = 1; w < DIRTYGEN_WP_BITMAP_WORDS; ++w)
    assert(wp_live_bitmap[w] == 0);
}

int main(void) {
  frozen_prefix();
  concurrent_harvest();
  uint64_t bitmap[8] = {0};
  char expected[sizeof(uart)] = {0};
  size_t used = 0;
  for (unsigned word = 0; word < 8; ++word)
    bitmap[word] = UINT64_C(1) << (word * 9);
  for (unsigned kind = 0; kind < 2; ++kind) {
    const char *label = kind ? "canonical_bitmap" : "expected_bitmap";
    bitmap_fields(label, bitmap);
    for (unsigned word = 0; word < 8; ++word)
      used += snprintf(expected + used, sizeof(expected) - used,
                       " %s%u=0x%016" PRIx64, label, word, bitmap[word]);
  }
  assert(strcmp(uart, expected) == 0);
  dirtygen_wp_bitmap_reset_atomic(bitmap);
  assert(!dirtygen_wp_bitmap_record_atomic(bitmap, 512));
  dirtygen_epoch_bitmap_add(bitmap, 512);
  assert(dirtygen_epoch_bitmap_count(bitmap) == 0 && dirtygen_wp_bitmap_count(bitmap) == 0);
  assert(dirtygen_wp_bitmap_record_atomic(bitmap, 511));
  assert(dirtygen_wp_bitmap_count(bitmap) == 1 && !dirtygen_epoch_bitmap_has(bitmap, 512));
  selection.workload = DIRTYGEN_PERF_MC_WORKLOAD;
  for (unsigned h = 1; h <= 4; h *= 2) {
    if (h == 1 && MC_ACCESS_SHARED)
      continue;
    selection.hart_count = h;
    for (unsigned b = 0; b < 2; ++b) {
      selection.reserved[0] = b;
      memset(&epoch_sync, 0, sizeof(epoch_sync));
      mapping(b);
      for (unsigned s = 0; s < 6; ++s)
        epoch(s, h, b);
    }
  }
}
