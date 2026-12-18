/* Only the page array is guest-visible. These expected values are HS oracles. */
#define MC_RANDOM_DEFINE_INPUT
#include "dirtygen_perf_mc.h"

#ifdef DIRTYGEN_PERF_MC_NO_TRACKING
#define MC_RANDOM_BACKEND 2
#else
#define MC_RANDOM_BACKEND DIRTYGEN_PERF_WP_BACKEND
#endif

_Static_assert(sizeof(mc_random_ids) == 4096, "random sequences must fit one page");
_Static_assert(PERF_MC_TRACKED_GPA + DIRTYGEN_TRACKING_PAGES * 4096 == MC_RANDOM_IDS_GPA,
               "random inputs overlap or no longer follow the tracked range");
_Static_assert(MC_RANDOM_PAGES * DIRTYGEN_PERF_MC_HARTS <= DIRTYGEN_TRACKING_PAGES,
               "random pool exceeds the tracking range");

__attribute__((section(".perf_mc_selection"), aligned(64), used))
const struct dirtygen_perf_mc_selection dirtygen_perf_mc_selection = {
    .magic = MC_RANDOM_MAGIC,
    .abi_version = DIRTYGEN_PERF_MC_ABI_VERSION,
    .hart_count = DIRTYGEN_PERF_MC_HARTS,
    .workload = MC_RANDOM_ID,
    .baseline = MC_RANDOM_BACKEND == 1 ? DIRTYGEN_PERF_MC_B3 : DIRTYGEN_PERF_MC_B0,
    .runs = DIRTYGEN_PERF_MC_RUNS,
    .reserved = {MC_RANDOM_BACKEND, MC_RANDOM_BACKEND != 2,
                 MC_RANDOM_PAGES, MC_RANDOM_SEED},
};

const uint64_t mc_random_digest[4] = MC_RANDOM_DIGEST;
uint64_t mc_random_bitmap[DIRTYGEN_TRACKING_WORDS];
uint64_t mc_random_distinct[4];
uint64_t mc_random_total;
static uint16_t last[4][MC_RANDOM_PAGES];

void mc_random_init_oracle(void) {
  mc_random_total = 0;
  for (unsigned w = 0; w < DIRTYGEN_TRACKING_WORDS; ++w)
    mc_random_bitmap[w] = 0;
  for (unsigned h = 0; h < DIRTYGEN_PERF_MC_HARTS; ++h) {
    mc_random_distinct[h] = 0;
    for (unsigned p = 0; p < MC_RANDOM_PAGES; ++p)
      last[h][p] = 0;
    for (unsigned i = 0; i < MC_RANDOM_STORES; ++i) {
      unsigned p = mc_random_ids[h][i];
      if (p >= MC_RANDOM_PAGES) {
        /* Bad inputs must fail before any out-of-bounds oracle access. */
        __asm__ volatile("j fail");
        __builtin_unreachable();
      }
      mc_random_distinct[h] += last[h][p] == 0;
      last[h][p] = i + 1;
      unsigned page = p + (MC_RANDOM_SHARED ? 0 : h * MC_RANDOM_PAGES);
      uint64_t bit = UINT64_C(1) << (page & 63);
      mc_random_total += (mc_random_bitmap[page >> 6] & bit) == 0;
      mc_random_bitmap[page >> 6] |= bit;
    }
  }
}

uint64_t mc_random_visited(uint64_t hart, uint64_t page) {
  uint64_t p = page - (MC_RANDOM_SHARED ? 0 : hart * MC_RANDOM_PAGES);
  return p < MC_RANDOM_PAGES && last[hart][p] != 0;
}

/* Check every word, including untouched pages and the gaps between hart slots. */
uint64_t mc_random_data_errors(void) {
  uint64_t errors = 0;
  for (unsigned p = 0; p < DIRTYGEN_TRACKING_PAGES; ++p) {
    volatile const uint64_t *data = (volatile const uint64_t *)(uintptr_t)
        (PERF_MC_TRACKED_DATA + p * UINT64_C(4096));
    for (unsigned slot = 0; slot < 4; ++slot) {
      unsigned h = MC_RANDOM_SHARED ? slot : p / MC_RANDOM_PAGES;
      uint64_t expected = 0;
      if (h < DIRTYGEN_PERF_MC_HARTS && (MC_RANDOM_SHARED ? p < MC_RANDOM_PAGES : slot == 0))
        expected = last[h][p % MC_RANDOM_PAGES];
      errors += data[slot * 8] != expected;
      for (unsigned j = 1; j < 8; ++j)
        errors += data[slot * 8 + j] != 0;
    }
#pragma GCC unroll 16
    for (unsigned w = 32; w < 512; ++w)
      errors += data[w] != 0;
  }
  return errors;
}
