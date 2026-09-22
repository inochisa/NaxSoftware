#include "dirtygen_wp_epoch.h"

#include <sanitizer/asan_interface.h>
#include <stdint.h>
#include <stdio.h>

static int failures;

#define CHECK(condition)                                                     \
  do {                                                                       \
    if (!(condition)) {                                                      \
      fprintf(stderr, "FAIL:%d: %s\n", __LINE__, #condition);              \
      ++failures;                                                            \
    }                                                                        \
  } while (0)

static uint64_t clean_pte(uint64_t page, uint64_t backend) {
  uint64_t value = UINT64_C(0xabc000000000053) | (page << 10);

  if (backend == DIRTYGEN_WP_BACKEND_SHDLT)
    value |= DIRTYGEN_WP_PTE_W;
  return value;
}

static uint64_t dirty_mask(uint64_t backend) {
  return backend == DIRTYGEN_WP_BACKEND_DIRTY
             ? DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D
             : DIRTYGEN_WP_PTE_D;
}

static uint64_t selected(uint64_t page) {
  return page == 0 || page == 63 || page == 64 || page == 127;
}

static void run_access_test(uint64_t backend) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t before[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {
      UINT64_C(1) | (UINT64_C(1) << 63),
      UINT64_C(1) | (UINT64_C(1) << 63),
  };
  struct dirtygen_wp_rearm_metrics metrics = {0};

  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    clean[page] = clean_pte(page, backend);
    ptes[page] = clean[page] | (selected(page) ? dirty_mask(backend) : 0);
    before[page] = ptes[page];
  }

  /* Each naturally aligned uint64_t occupies one ASan shadow granule, so
   * poisoning every unselected slot catches either a read or a write. */
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    if (!selected(page)) {
      __asan_poison_memory_region(&ptes[page], sizeof(ptes[page]));
      __asan_poison_memory_region(&clean[page], sizeof(clean[page]));
    }
  }

  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, backend, &metrics);

  __asan_unpoison_memory_region(ptes, sizeof(ptes));
  __asan_unpoison_memory_region(clean, sizeof(clean));
  CHECK(metrics.pages == 4);
  CHECK(metrics.missing_bits == 0);
  CHECK(metrics.readback_errors == 0);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page)
    CHECK(ptes[page] == (selected(page) ? clean[page] : before[page]));
}

int main(void) {
  run_access_test(DIRTYGEN_WP_BACKEND_DIRTY);
  run_access_test(DIRTYGEN_WP_BACKEND_SHDLT);
  if (failures != 0)
    return 1;
  puts("dirtygen WP epoch access tests: PASS");
  return 0;
}
