#include <assert.h>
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

#include "host-page-table.inc"
#include "firmware-functions.inc"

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
  struct dirtygen_perf_mc_epoch_sample summary = {.distinct_dirty_pages = dirty};
  uint64_t live[8] = {0}, copied[512];
  struct dirtygen_epoch_metrics metrics = {0};
  struct dirtygen_wp_rearm_metrics rearm = {0};
  unsigned entries = 0;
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
          assert(dirtygen_wp_bitmap_record_atomic(live, p));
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
      entries += dirtygen_epoch_copy_log(logs[h], r->idx_after, 512,
                                          copied + entries, &metrics);
    }
    assert(validate_access_hart(h, r) == 0);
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
  if (wp) {
    dirtygen_wp_bitmap_snapshot(live, summary.canonical_bitmap);
    summary.canonical_dirty_pages = dirtygen_wp_bitmap_count(summary.canonical_bitmap);
    assert(summary.wp_faults == dirty && summary.pte_transitions == dirty);
  } else {
    dirtygen_epoch_normalize_log(copied, entries, PERF_MC_TRACKED_GPA, 512,
                                 summary.canonical_bitmap, &metrics);
    assert(entries == dirty && metrics.duplicates == 0);
    summary.canonical_dirty_pages = metrics.canonical_dirty_pages;
  }
  dirtygen_wp_rearm_from_bitmap(first_tracked_pte(), 512, summary.canonical_bitmap,
                                wp_clean_ptes, backend, &rearm);
  assert(rearm.pages == dirty && rearm.missing_bits == 0);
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

int main(void) {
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
      mapping(b);
      for (unsigned s = 0; s < 6; ++s)
        epoch(s, h, b);
    }
  }
}
