#include "dirtygen_wp_epoch.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(condition)                                                     \
  do {                                                                       \
    if (!(condition)) {                                                      \
      fprintf(stderr, "FAIL:%d: %s\n", __LINE__, #condition);              \
      ++failures;                                                            \
    }                                                                        \
  } while (0)

static void test_atomic_bitmap(void) {
  volatile uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {0, 0};
  static const uint64_t pages[] = {0, 63, 64, 127};

  for (uint64_t index = 0; index < sizeof(pages) / sizeof(pages[0]); ++index) {
    CHECK(dirtygen_wp_bitmap_record_atomic(bitmap, pages[index]) == 1);
    CHECK(dirtygen_wp_bitmap_record_atomic(bitmap, pages[index]) == 0);
  }
  CHECK(dirtygen_wp_bitmap_record_atomic(bitmap, 128) == 0);
  CHECK(dirtygen_wp_bitmap_count((const uint64_t *)bitmap) == 4);
  for (uint64_t index = 0; index < sizeof(pages) / sizeof(pages[0]); ++index)
    CHECK(dirtygen_wp_bitmap_has((const uint64_t *)bitmap, pages[index]) == 1);
}

static void test_bitmap_snapshot_and_accounting(void) {
  volatile uint64_t live[DIRTYGEN_WP_BITMAP_WORDS] = {0, 0};
  uint64_t snapshot[DIRTYGEN_WP_BITMAP_WORDS] = {0, 0};
  struct dirtygen_wp_fault_accounting accounting = {0};

  CHECK(dirtygen_wp_bitmap_record_atomic(live, 0) == 1);
  CHECK(dirtygen_wp_bitmap_record_atomic(live, 63) == 1);
  CHECK(dirtygen_wp_bitmap_record_atomic(live, 64) == 1);
  CHECK(dirtygen_wp_bitmap_record_atomic(live, 127) == 1);
  CHECK(dirtygen_wp_bitmap_record_atomic(live, 64) == 0);
  dirtygen_wp_bitmap_snapshot(live, snapshot);
  CHECK(dirtygen_wp_account_faults(7, snapshot, &accounting) == 1);
  CHECK(accounting.faults == 7);
  CHECK(accounting.unique_dirty_pages == 4);
  CHECK(accounting.duplicate_faults == 3);

  dirtygen_wp_bitmap_reset_atomic(live);
  CHECK(dirtygen_wp_bitmap_count((const uint64_t *)live) == 0);
  CHECK(dirtygen_wp_bitmap_count(snapshot) == 4);
  CHECK(dirtygen_wp_account_faults(3, snapshot, &accounting) == 0);
  CHECK(accounting.unique_dirty_pages == 4);
  CHECK(accounting.duplicate_faults == 0);

  snapshot[0] = 0;
  snapshot[1] = 0;
  CHECK(dirtygen_wp_account_faults(0, snapshot, &accounting) == 1);
  CHECK(accounting.unique_dirty_pages == 0);
  CHECK(accounting.duplicate_faults == 0);
}

static void test_pte_classification(void) {
  const uint64_t expected = UINT64_C(0xabc000000000051);

  CHECK(dirtygen_wp_classify_pte(expected, expected) ==
        DIRTYGEN_WP_PTE_INITIAL);
  CHECK(dirtygen_wp_classify_pte(
            expected | DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D, expected) ==
        DIRTYGEN_WP_PTE_DUPLICATE);
  CHECK(dirtygen_wp_classify_pte(expected | DIRTYGEN_WP_PTE_W, expected) ==
        DIRTYGEN_WP_PTE_INVALID);
  CHECK(dirtygen_wp_classify_pte(expected | DIRTYGEN_WP_PTE_D, expected) ==
        DIRTYGEN_WP_PTE_INVALID);
  CHECK(dirtygen_wp_classify_pte(expected ^ UINT64_C(0x400), expected) ==
        DIRTYGEN_WP_PTE_INVALID);
  CHECK(dirtygen_wp_classify_pte(expected, expected | DIRTYGEN_WP_PTE_W) ==
        DIRTYGEN_WP_PTE_INVALID);
}

static void test_rearm(uint64_t clear_mask) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t before[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {
      UINT64_C(1) | (UINT64_C(1) << 63),
      UINT64_C(1) | (UINT64_C(1) << 63),
  };
  struct dirtygen_wp_rearm_metrics metrics = {0};

  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    ptes[page] = UINT64_C(0xabc000000000053) |
                  (page << 10) | DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D;
    before[page] = ptes[page];
  }
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clear_mask, &metrics);
  CHECK(metrics.pages == 4);
  CHECK(metrics.missing_bits == 0);
  CHECK(metrics.readback_errors == 0);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    uint64_t selected = page == 0 || page == 63 || page == 64 || page == 127;
    uint64_t expected = selected ? before[page] & ~clear_mask : before[page];

    CHECK(ptes[page] == expected);
    CHECK((ptes[page] & ~clear_mask) == (before[page] & ~clear_mask));
  }
}

int main(void) {
  test_atomic_bitmap();
  test_bitmap_snapshot_and_accounting();
  test_pte_classification();
  test_rearm(DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D);
  test_rearm(DIRTYGEN_WP_PTE_D);
  if (failures != 0)
    return 1;
  puts("dirtygen WP epoch common tests: PASS");
  return 0;
}
