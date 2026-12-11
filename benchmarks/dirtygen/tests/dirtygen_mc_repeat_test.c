#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "firmware-aliases.inc"

static struct dirtygen_perf_mc_selection selection;
_Static_assert(sizeof(selection) == 64, "selection ABI must not grow");
_Static_assert(sizeof(struct dirtygen_perf_mc_command) == 64,
               "guest command offsets must not change");

/* Only fixed physical storage is replaced; functions come from the firmware. */
#define dirtygen_perf_mc_selection selection
#define dirtygen_perf_mc_repeat_operations operations
#undef PERF_MC_TRACKED_DATA
#define PERF_MC_TRACKED_DATA ((uintptr_t)test_data)
#undef PERF_MC_LOG_BUFFER
#define PERF_MC_LOG_BUFFER(hart) ((uintptr_t)logs[hart])

static uint64_t operations;
static uint64_t test_data[128][512], ptes[128], wp_clean_ptes[128];
static uint64_t log_storage[4], *logs[4];
static struct dirtygen_perf_mc_command commands[4];
static struct dirtygen_perf_mc_epoch_hart_result results[4];

static struct dirtygen_perf_mc_command *command(uint64_t hart) {
  return &commands[hart];
}

static struct dirtygen_perf_mc_epoch_hart_result *result(uint64_t hart,
                                                        uint64_t sample) {
  (void)sample;
  return &results[hart];
}

static volatile uint64_t *first_tracked_pte(void) { return ptes; }

#include "firmware-functions.inc"

static void check_epoch(uint64_t sample) {
  uint64_t harts = selection.hart_count;
  int shared = selection.workload == DIRTYGEN_PERF_MC_REPEAT_SHARED;
  int wp = selection.reserved[0] == DIRTYGEN_WP_BACKEND_DIRTY;
  uint64_t dirty = shared ? 1 : harts;
  struct dirtygen_perf_mc_epoch_sample summary = {
      .distinct_dirty_pages = dirty, .canonical_dirty_pages = dirty,
      .canonical_bitmap = {(UINT64_C(1) << dirty) - 1, 0},
  };

  memset(test_data, 0, sizeof(test_data));
  memset(results, 0, sizeof(results));
  assert(distinct_dirty_pages() == dirty);
  for (uint64_t h = 0; h < harts; ++h) {
    uint64_t page = shared ? 0 : h;
    uint64_t word = shared ? h * 8 : 0;
    prepare_command(h, sample);
    assert(commands[h].operations == operations);
    assert(commands[h].stride == 0);
    assert(commands[h].base_gpa == PERF_MC_TRACKED_GPA + page * 4096 + word * 8);
    assert(commands[h].value == (UINT64_C(0x4d43000000000000) |
                                 (sample << 16) | (h << 8)));
    for (uint64_t i = 0; i < commands[h].operations; ++i) {
      uint64_t address = commands[h].base_gpa + i * commands[h].stride;
      test_data[(address - PERF_MC_TRACKED_GPA) / 4096][(address % 4096) / 8] =
          commands[h].value ^ i;
    }
    assert(test_data[page][word] == (commands[h].value ^ (operations - 1)));
    struct dirtygen_perf_mc_epoch_hart_result *r = &results[h];
    r->operations = operations;
    r->cycle_start = 1000 + h * 10000;
    r->cycle_end = r->cycle_start + 100 + h;
    r->workload_cycles = 100 + h;
    r->done = 1;
    r->hfence_done = r->reset_done = sample + 1;
    logs[h] = NULL;
    if (wp) {
      r->wp_faults = r->fault_hfences = r->retry_count = 1;
      r->unique_faults = !shared || h == harts - 1;
      r->duplicate_faults = 1 - r->unique_faults;
      r->pte_transitions = !shared || h == 0;
    } else {
      r->idx_after = !shared || h == harts - 1;
      r->hpm_delta[0] = r->hpm_delta[1] = r->idx_after;
      r->hpm_delta[2] = 1;
      r->hpm_delta[3] = 1 - r->idx_after;
      if (r->idx_after) {
        logs[h] = &log_storage[h];
        log_storage[h] = PERF_MC_TRACKED_GPA + page * 4096;
      }
    }
    assert(validate_repeat_hart(h, r) == 0);
  }
  aggregate_harts(sample, &summary);
  assert(summary.status == 0);
  assert(summary.total_operations == harts * operations);
  assert(summary.max_local_cycles == 100 + harts - 1);
  assert(summary.idx_after_total == (wp ? 0 : dirty));
  assert(summary.unique_faults == (wp ? dirty : 0));
  assert(summary.pte_transitions == (wp ? dirty : 0));
  assert(summary.hpm_d_transitions == (wp ? 0 : dirty));
  for (uint64_t p = 0; p < 128; ++p) {
    wp_clean_ptes[p] = ptes[p] = (p << 10) | 0x53 | (wp ? 0 : 4);
    for (uint64_t w = 0; w < 512; ++w)
      assert(test_data[p][w] == expected_data_word(sample, p, w));
  }
  validate_after_rearm(sample, &summary);
  assert(summary.status == 0);

  struct dirtygen_perf_mc_epoch_sample bad = summary;
  test_data[127][511] = 1;
  validate_after_rearm(sample, &bad);
  assert(bad.data_errors == 1 && (bad.status & DIRTYGEN_PERF_MC_EPOCH_STATUS_DATA));
  test_data[127][511] = 0;
  bad = summary;
  test_data[0][0] ^= 1;
  validate_after_rearm(sample, &bad);
  assert(bad.data_errors == 1);
  test_data[0][0] ^= 1;
  bad = summary;
  ptes[0] ^= PERF_MC_PTE_D;
  validate_after_rearm(sample, &bad);
  assert(bad.pte_errors == 1 && (bad.status & DIRTYGEN_PERF_MC_EPOCH_STATUS_PTE));
  ptes[0] ^= PERF_MC_PTE_D;
  bad = summary;
  bad.canonical_bitmap[0] ^= 1;
  validate_after_rearm(sample, &bad);
  assert(bad.missing == 1 && bad.status != 0);
  bad = summary;
  bad.canonical_bitmap[1] |= UINT64_C(1) << 63;
  validate_after_rearm(sample, &bad);
  assert(bad.extra == 1 && bad.status != 0);

  struct dirtygen_perf_mc_epoch_hart_result wrong = results[0];
  ++wrong.operations;
  assert(validate_repeat_hart(0, &wrong) & DIRTYGEN_PERF_MC_EPOCH_STATUS_SELECTION);
  wrong = results[0];
  wrong.idx_after = 2;
  assert(validate_repeat_hart(0, &wrong) & DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG);
  wrong = results[0];
  ++wrong.hpm_delta[3];
  assert(validate_repeat_hart(0, &wrong) & DIRTYGEN_PERF_MC_EPOCH_STATUS_HPM);
  wrong = results[0];
  ++wrong.retry_count;
  assert(validate_repeat_hart(0, &wrong) & DIRTYGEN_PERF_MC_WP_STATUS_FAULT);
  if (wp) {
    wrong = results[0];
    wrong.wp_faults = 2;
    assert(validate_repeat_hart(0, &wrong) & DIRTYGEN_PERF_MC_WP_STATUS_FAULT);
    if (!shared) {
      wrong = results[0];
      wrong.unique_faults = wrong.pte_transitions = 0;
      assert(validate_repeat_hart(0, &wrong) & DIRTYGEN_PERF_MC_WP_STATUS_FAULT);
    }
  } else {
    uint64_t winner = shared ? harts - 1 : 0;
    log_storage[winner] += 4096;
    assert(validate_repeat_hart(winner, &results[winner]) &
           DIRTYGEN_PERF_MC_EPOCH_STATUS_LOG);
  }
}

static void check_shared_winners(void) {
  selection.workload = DIRTYGEN_PERF_MC_REPEAT_SHARED;
  operations = 4096;
  for (uint64_t harts = 1; harts <= 4; harts *= 2) {
    selection.hart_count = harts;
    for (uint64_t bitmap_winner = 0; bitmap_winner < harts; ++bitmap_winner)
      for (uint64_t pte_winner = 0; pte_winner < harts; ++pte_winner)
        for (uint64_t h = 0; h < harts; ++h) {
          selection.reserved[0] = DIRTYGEN_WP_BACKEND_DIRTY;
          struct dirtygen_perf_mc_epoch_hart_result r = {
              .operations = operations, .wp_faults = 1, .retry_count = 1,
              .fault_hfences = 1, .unique_faults = h == bitmap_winner,
              .duplicate_faults = h != bitmap_winner,
              .pte_transitions = h == pte_winner,
          };
          assert(validate_repeat_hart(h, &r) == 0);
          if (h != pte_winner) {
            memset(&r, 0, sizeof(r));
            r.operations = operations;
            assert(validate_repeat_hart(h, &r) == 0);
          }
          selection.reserved[0] = DIRTYGEN_WP_BACKEND_SHDLT;
          memset(&r, 0, sizeof(r));
          r.operations = operations;
          r.idx_after = h == pte_winner;
          r.hpm_delta[0] = r.hpm_delta[1] = r.idx_after;
          r.hpm_delta[2] = r.idx_after; /* No competing CAS is also legal. */
          log_storage[h] = PERF_MC_TRACKED_GPA;
          logs[h] = r.idx_after ? &log_storage[h] : NULL;
          assert(validate_repeat_hart(h, &r) == 0);
        }
  }
}

int main(void) {
  const uint64_t counts[] = {1, 8, 128, 4096};
  for (uint64_t h = 1; h <= 4; h *= 2)
    for (uint64_t w = DIRTYGEN_PERF_MC_REPEAT_PRIVATE;
         w <= DIRTYGEN_PERF_MC_REPEAT_SHARED; ++w)
      for (uint64_t b = 0; b < 2; ++b)
        for (unsigned n = 0; n < sizeof(counts) / sizeof(counts[0]); ++n) {
          selection.hart_count = h;
          selection.workload = w;
          selection.reserved[0] = b;
          operations = counts[n];
          for (uint64_t sample = 0; sample < 6; ++sample)
            check_epoch(sample);
        }
  check_shared_winners();
  puts("PASS: 48 selections, 288 epochs, shared winners and negative oracles");
  return 0;
}
