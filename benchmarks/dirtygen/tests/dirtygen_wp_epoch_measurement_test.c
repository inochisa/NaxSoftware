#include "dirtygen_wp_epoch.h"

#include <stdint.h>
#include <stdio.h>

#if defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#endif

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

static void test_wd_only_classification(void) {
  uint64_t unrelated = UINT64_C(0xdeadbeef00001053);

  CHECK(dirtygen_wp_classify_wd_state(unrelated) ==
        DIRTYGEN_WP_PTE_INITIAL);
  CHECK(dirtygen_wp_classify_wd_state(
            unrelated | DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D) ==
        DIRTYGEN_WP_PTE_DUPLICATE);
  CHECK(dirtygen_wp_classify_wd_state(unrelated | DIRTYGEN_WP_PTE_W) ==
        DIRTYGEN_WP_PTE_INVALID);
  CHECK(dirtygen_wp_classify_wd_state(unrelated | DIRTYGEN_WP_PTE_D) ==
        DIRTYGEN_WP_PTE_INVALID);
}

static void test_real_pte_rmw(uint64_t backend) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t before[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {
      UINT64_C(1) | (UINT64_C(1) << 63),
      UINT64_C(1) | (UINT64_C(1) << 63),
  };
  struct dirtygen_wp_rearm_metrics metrics = {0};
  uint64_t mask = dirty_mask(backend);

  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    uint64_t selected = page == 0 || page == 63 || page == 64 || page == 127;

    ptes[page] = clean_pte(page, backend) |
                 (selected ? mask : UINT64_C(0x200));
    before[page] = ptes[page];
  }

#if defined(__SANITIZE_ADDRESS__)
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    uint64_t selected = page == 0 || page == 63 || page == 64 || page == 127;
    if (!selected)
      __asan_poison_memory_region(&ptes[page], sizeof(ptes[page]));
  }
#endif

  /* A NULL template proves that measurement rearm does not consult it. */
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                NULL, backend, &metrics);
#if defined(__SANITIZE_ADDRESS__)
  __asan_unpoison_memory_region(ptes, sizeof(ptes));
#endif
  CHECK(metrics.pages == 4);
  CHECK(metrics.missing_bits == 0);
  CHECK(metrics.readback_errors == 0);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    uint64_t selected = page == 0 || page == 63 || page == 64 || page == 127;
    uint64_t expected = selected ? before[page] & ~mask : before[page];

    CHECK(ptes[page] == expected);
    CHECK((ptes[page] & ~mask) == (before[page] & ~mask));
  }
}

static void test_function_errors_remain(void) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES] = {0};
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {UINT64_C(1) << 7, 0};
  struct dirtygen_wp_rearm_metrics metrics = {0};

  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                NULL, 99, &metrics);
  CHECK(metrics.pages == 0);
  CHECK(metrics.missing_bits == 1);

  metrics = (struct dirtygen_wp_rearm_metrics){0};
  dirtygen_wp_rearm_from_bitmap(ptes, 7, bitmap, NULL,
                                DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
  CHECK(metrics.pages == 0);
  CHECK(metrics.missing_bits == 1);
}

int main(void) {
  test_wd_only_classification();
  test_real_pte_rmw(DIRTYGEN_WP_BACKEND_DIRTY);
  test_real_pte_rmw(DIRTYGEN_WP_BACKEND_SHDLT);
  test_function_errors_remain();
  if (failures != 0)
    return 1;
  puts("dirtygen WP measurement tests: PASS");
  return 0;
}
