#include "dirtygen_wp_epoch.h"

void dirtygen_wp_zero_bitmap(
    uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS]) {
  for (uint64_t word = 0; word < DIRTYGEN_WP_BITMAP_WORDS; ++word)
    bitmap[word] = 0;
}

uint64_t dirtygen_wp_bitmap_has(
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS], uint64_t page) {
  if (page >= DIRTYGEN_WP_TRACKED_PAGES)
    return 0;
  return (bitmap[page >> 6] >> (page & 63)) & 1;
}

static uint64_t popcount64(uint64_t value) {
  uint64_t count = 0;

  while (value != 0) {
    value &= value - 1;
    ++count;
  }
  return count;
}

uint64_t dirtygen_wp_bitmap_count(
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS]) {
#if DIRTYGEN_WP_BITMAP_WORDS == 2
  return popcount64(bitmap[0]) + popcount64(bitmap[1]);
#else
  uint64_t count = 0;
  for (uint64_t word = 0; word < DIRTYGEN_WP_BITMAP_WORDS; ++word)
    count += popcount64(bitmap[word]);
  return count;
#endif
}

uint64_t dirtygen_wp_bitmap_record_atomic(
    volatile uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS], uint64_t page) {
  uint64_t mask;
  uint64_t previous;

  if (page >= DIRTYGEN_WP_TRACKED_PAGES)
    return 0;
  mask = UINT64_C(1) << (page & 63);
  previous = __atomic_fetch_or(&bitmap[page >> 6], mask, __ATOMIC_ACQ_REL);
  return (previous & mask) == 0;
}

void dirtygen_wp_bitmap_snapshot(
    const volatile uint64_t live[DIRTYGEN_WP_BITMAP_WORDS],
    uint64_t snapshot[DIRTYGEN_WP_BITMAP_WORDS]) {
  for (uint64_t word = 0; word < DIRTYGEN_WP_BITMAP_WORDS; ++word)
    snapshot[word] = __atomic_load_n(&live[word], __ATOMIC_ACQUIRE);
}

void dirtygen_wp_bitmap_reset_atomic(
    volatile uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS]) {
  for (uint64_t word = 0; word < DIRTYGEN_WP_BITMAP_WORDS; ++word)
    __atomic_store_n(&bitmap[word], 0, __ATOMIC_RELEASE);
}

uint64_t dirtygen_wp_account_faults(
    uint64_t faults,
    const uint64_t canonical_bitmap[DIRTYGEN_WP_BITMAP_WORDS],
    struct dirtygen_wp_fault_accounting *accounting) {
  uint64_t unique = dirtygen_wp_bitmap_count(canonical_bitmap);

  accounting->faults = faults;
  accounting->unique_dirty_pages = unique;
  if (faults < unique) {
    accounting->duplicate_faults = 0;
    return 0;
  }
  accounting->duplicate_faults = faults - unique;
  return 1;
}

enum dirtygen_wp_pte_state dirtygen_wp_classify_pte(
    uint64_t pte, uint64_t expected_base) {
  const uint64_t state_mask = DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D;

  if ((expected_base & state_mask) != 0 ||
      (pte & ~state_mask) != expected_base)
    return DIRTYGEN_WP_PTE_INVALID;
  switch (pte & state_mask) {
    case 0:
      return DIRTYGEN_WP_PTE_INITIAL;
    case DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D:
      return DIRTYGEN_WP_PTE_DUPLICATE;
    default:
      return DIRTYGEN_WP_PTE_INVALID;
  }
}

#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
enum dirtygen_wp_pte_state dirtygen_wp_classify_wd_state(uint64_t pte) {
  const uint64_t state_mask = DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D;

  switch (pte & state_mask) {
    case 0:
      return DIRTYGEN_WP_PTE_INITIAL;
    case DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D:
      return DIRTYGEN_WP_PTE_DUPLICATE;
    default:
      return DIRTYGEN_WP_PTE_INVALID;
  }
}
#endif

#ifndef DIRTYGEN_PERF_WP_REARM_OPTIMIZED
static uint64_t first_set_bit(uint64_t value) {
  uint64_t bit = 0;

  while ((value & 1) == 0) {
    value >>= 1;
    ++bit;
  }
  return bit;
}
#endif

#ifdef DIRTYGEN_WP_REARM_TEST_VISIT
extern void dirtygen_wp_rearm_test_visit(uint64_t page);
#define DIRTYGEN_WP_REARM_VISIT(page) dirtygen_wp_rearm_test_visit(page)
#else
#define DIRTYGEN_WP_REARM_VISIT(page) ((void)0)
#endif

#ifdef DIRTYGEN_PERF_MC_ACCESS
/* One bitmap byte describes eight consecutive PTEs in a 64-byte line. */
uint64_t dirtygen_wp_rearm_workers(
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS], uint64_t harts) {
  if (harts == 1)
    return 1;
  uint64_t seen = 0;
  for (uint64_t word = 0; word < DIRTYGEN_WP_BITMAP_WORDS; ++word) {
    uint64_t bits = bitmap[word];
    while (bits) {
      if (bits & 0xff) {
        if (seen)
          return harts;
        seen = 1;
      }
      bits >>= 8;
    }
  }
  return 1;
}

void dirtygen_wp_rearm_stripe(
    volatile uint64_t *ptes, uint64_t tracked_pages,
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS],
    uint64_t hart, uint64_t workers, uint64_t backend,
    struct dirtygen_wp_rearm_metrics *metrics) {
#else
void dirtygen_wp_rearm_from_bitmap(
    volatile uint64_t *ptes, uint64_t tracked_pages,
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS],
    const uint64_t clean_ptes[DIRTYGEN_WP_TRACKED_PAGES], uint64_t backend,
    struct dirtygen_wp_rearm_metrics *metrics) {
#endif
  uint64_t clear_mask;

#ifdef DIRTYGEN_PERF_MC_ACCESS
  if (hart >= workers || (workers != 1 && workers != 2 && workers != 4)) {
    ++metrics->missing_bits;
    return;
  }
#elif defined(DIRTYGEN_PERF_WP_MEASUREMENT)
  (void)clean_ptes;
#endif

  if (backend == DIRTYGEN_WP_BACKEND_DIRTY)
    clear_mask = DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D;
  else if (backend == DIRTYGEN_WP_BACKEND_SHDLT)
    clear_mask = DIRTYGEN_WP_PTE_D;
  else {
    ++metrics->missing_bits;
    return;
  }
  for (uint64_t word = 0; word < DIRTYGEN_WP_BITMAP_WORDS; ++word) {
#ifdef DIRTYGEN_PERF_MC_ACCESS
    uint64_t bits = bitmap[word];
    if (!bits)
      continue;
    for (uint64_t shift = hart * 8; shift < 64; shift += workers * 8) {
      uint64_t pending = (bits >> shift) & 0xff;
      uint64_t in_word = shift;
#else
    {
      uint64_t pending = bitmap[word];
#ifdef DIRTYGEN_PERF_WP_REARM_OPTIMIZED
      uint64_t in_word = 0;
#endif
#endif

      while (pending != 0) {
#ifdef DIRTYGEN_PERF_WP_REARM_OPTIMIZED
        while ((pending & 1) == 0) {
          pending >>= 1;
          ++in_word;
        }
        uint64_t page = word * 64 + in_word;

        pending >>= 1;
        ++in_word;
#else
        uint64_t in_word = first_set_bit(pending);
        uint64_t page = word * 64 + in_word;
        uint64_t bit = UINT64_C(1) << in_word;

        pending &= ~bit;
#endif
        DIRTYGEN_WP_REARM_VISIT(page);
        if (page < tracked_pages && page < DIRTYGEN_WP_TRACKED_PAGES) {
          uint64_t before = ptes[page];
          uint64_t after = before & ~clear_mask;
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
          uint64_t expected_before = clean_ptes[page] | clear_mask;
          if (before != expected_before)
            ++metrics->missing_bits;
#endif
          ptes[page] = after;
#ifndef DIRTYGEN_PERF_WP_MEASUREMENT
          if (ptes[page] != clean_ptes[page])
            ++metrics->readback_errors;
#endif
          ++metrics->pages;
        } else {
          ++metrics->missing_bits;
        }
      }
    }
  }
}
