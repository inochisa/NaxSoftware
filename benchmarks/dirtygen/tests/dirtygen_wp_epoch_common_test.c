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

static void initialize_rearm(uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES],
                             uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES],
                             uint64_t backend) {
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    clean[page] = clean_pte(page, backend);
    ptes[page] = clean[page];
  }
}

static void test_pte_state_transitions(void) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {UINT64_C(1) << 5, 0};

  initialize_rearm(ptes, clean, DIRTYGEN_WP_BACKEND_DIRTY);
  CHECK(dirtygen_wp_classify_pte(ptes[5], clean[5]) ==
        DIRTYGEN_WP_PTE_INITIAL);
  ptes[5] |= DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D;
  CHECK(dirtygen_wp_classify_pte(ptes[5], clean[5]) ==
        DIRTYGEN_WP_PTE_DUPLICATE);
  struct dirtygen_wp_rearm_metrics wp_metrics = {0};
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, DIRTYGEN_WP_BACKEND_DIRTY,
                                &wp_metrics);
  CHECK(ptes[5] == clean[5]);
  CHECK((wp_metrics.pages == 1) && (wp_metrics.missing_bits == 0) &&
        (wp_metrics.readback_errors == 0));

  initialize_rearm(ptes, clean, DIRTYGEN_WP_BACKEND_SHDLT);
  CHECK((ptes[5] & (DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D)) ==
        DIRTYGEN_WP_PTE_W);
  ptes[5] |= DIRTYGEN_WP_PTE_D;
  CHECK((ptes[5] & (DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D)) ==
        (DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D));
  struct dirtygen_wp_rearm_metrics shdlt_metrics = {0};
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, DIRTYGEN_WP_BACKEND_SHDLT,
                                &shdlt_metrics);
  CHECK(ptes[5] == clean[5]);
  CHECK((ptes[5] & (DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D)) ==
        DIRTYGEN_WP_PTE_W);
  CHECK((shdlt_metrics.pages == 1) &&
        (shdlt_metrics.missing_bits == 0) &&
        (shdlt_metrics.readback_errors == 0));
}

static void test_rearm_sparse(uint64_t backend) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t before[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {
      UINT64_C(1) | (UINT64_C(1) << 63),
      UINT64_C(1) | (UINT64_C(1) << 63),
  };
  struct dirtygen_wp_rearm_metrics metrics = {0};
  uint64_t clear_mask = dirty_mask(backend);

  initialize_rearm(ptes, clean, backend);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    uint64_t selected = page == 0 || page == 63 || page == 64 || page == 127;

    if (selected)
      ptes[page] |= clear_mask;
    before[page] = ptes[page];
  }
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, backend, &metrics);
  CHECK(metrics.pages == 4);
  CHECK(metrics.missing_bits == 0);
  CHECK(metrics.readback_errors == 0);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    uint64_t selected = page == 0 || page == 63 || page == 64 || page == 127;
    uint64_t expected = selected ? clean[page] : before[page];

    CHECK(ptes[page] == expected);
    CHECK((ptes[page] & ~clear_mask) == (before[page] & ~clear_mask));
    CHECK(clean[page] == clean_pte(page, backend));
  }
}

static void test_rearm_empty_and_full(void) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t empty[DIRTYGEN_WP_BITMAP_WORDS] = {0, 0};
  uint64_t full[DIRTYGEN_WP_BITMAP_WORDS] = {UINT64_MAX, UINT64_MAX};
  struct dirtygen_wp_rearm_metrics metrics = {0};

  initialize_rearm(ptes, clean, DIRTYGEN_WP_BACKEND_DIRTY);
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, empty,
                                clean, DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
  CHECK(metrics.pages == 0);
  CHECK(metrics.missing_bits == 0);
  CHECK(metrics.readback_errors == 0);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    CHECK(ptes[page] == clean[page]);
    ptes[page] |= dirty_mask(DIRTYGEN_WP_BACKEND_DIRTY);
  }
  metrics = (struct dirtygen_wp_rearm_metrics){0};
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, full,
                                clean, DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
  CHECK(metrics.pages == DIRTYGEN_WP_TRACKED_PAGES);
  CHECK(metrics.missing_bits == 0);
  CHECK(metrics.readback_errors == 0);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page)
    CHECK(ptes[page] == clean[page]);
}

static void test_rearm_rejects_bad_states(void) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {UINT64_C(1) << 7, 0};
  struct dirtygen_wp_rearm_metrics metrics;

  initialize_rearm(ptes, clean, DIRTYGEN_WP_BACKEND_DIRTY);
  ptes[7] |= DIRTYGEN_WP_PTE_W;
  metrics = (struct dirtygen_wp_rearm_metrics){0};
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
  CHECK(metrics.pages == 1);
  CHECK(metrics.missing_bits == 1);
  CHECK(metrics.readback_errors == 0);

  initialize_rearm(ptes, clean, DIRTYGEN_WP_BACKEND_DIRTY);
  ptes[7] |= DIRTYGEN_WP_PTE_D;
  metrics = (struct dirtygen_wp_rearm_metrics){0};
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
  CHECK(metrics.missing_bits == 1);
  CHECK(metrics.readback_errors == 0);

  static const uint64_t drift_masks[] = {
      UINT64_C(1) << 10, /* PPN */
      UINT64_C(1) << 1,  /* permission */
      UINT64_C(1) << 8,  /* RSW */
  };
  for (uint64_t index = 0;
       index < sizeof(drift_masks) / sizeof(drift_masks[0]); ++index) {
    initialize_rearm(ptes, clean, DIRTYGEN_WP_BACKEND_DIRTY);
    ptes[7] |= dirty_mask(DIRTYGEN_WP_BACKEND_DIRTY);
    ptes[7] ^= drift_masks[index];
    metrics = (struct dirtygen_wp_rearm_metrics){0};
    dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                  clean, DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
    CHECK(metrics.missing_bits == 1);
    CHECK(metrics.readback_errors == 1);
    CHECK(ptes[7] == (clean[7] ^ drift_masks[index]));
  }

  initialize_rearm(ptes, clean, DIRTYGEN_WP_BACKEND_SHDLT);
  ptes[7] = clean[7];
  metrics = (struct dirtygen_wp_rearm_metrics){0};
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, DIRTYGEN_WP_BACKEND_SHDLT, &metrics);
  CHECK(metrics.missing_bits == 1);
  CHECK(metrics.readback_errors == 0);
}

static void test_rearm_rejects_range_and_backend(void) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {0, 1};
  struct dirtygen_wp_rearm_metrics metrics = {0};

  initialize_rearm(ptes, clean, DIRTYGEN_WP_BACKEND_DIRTY);
  dirtygen_wp_rearm_from_bitmap(ptes, 64, bitmap, clean,
                                DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
  CHECK(metrics.pages == 0);
  CHECK(metrics.missing_bits == 1);
  CHECK(metrics.readback_errors == 0);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page)
    CHECK(ptes[page] == clean[page]);

  bitmap[0] = 1;
  bitmap[1] = 0;
  metrics = (struct dirtygen_wp_rearm_metrics){0};
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, 2, &metrics);
  CHECK(metrics.pages == 0);
  CHECK(metrics.missing_bits == 1);
  CHECK(metrics.readback_errors == 0);
  CHECK(ptes[0] == clean[0]);
}

static void test_rearm_two_epochs(void) {
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {UINT64_C(1) << 12, 0};

  for (uint64_t backend = DIRTYGEN_WP_BACKEND_DIRTY;
       backend <= DIRTYGEN_WP_BACKEND_SHDLT; ++backend) {
    initialize_rearm(ptes, clean, backend);
    for (uint64_t epoch = 0; epoch < 2; ++epoch) {
      struct dirtygen_wp_rearm_metrics metrics = {0};

      ptes[12] |= dirty_mask(backend);
      dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                    clean, backend, &metrics);
      CHECK(metrics.pages == 1);
      CHECK(metrics.missing_bits == 0);
      CHECK(metrics.readback_errors == 0);
      CHECK(ptes[12] == clean[12]);
    }
  }
}

int main(void) {
  test_atomic_bitmap();
  test_bitmap_snapshot_and_accounting();
  test_pte_classification();
  test_pte_state_transitions();
  test_rearm_sparse(DIRTYGEN_WP_BACKEND_DIRTY);
  test_rearm_sparse(DIRTYGEN_WP_BACKEND_SHDLT);
  test_rearm_empty_and_full();
  test_rearm_rejects_bad_states();
  test_rearm_rejects_range_and_backend();
  test_rearm_two_epochs();
  if (failures != 0)
    return 1;
  puts("dirtygen WP epoch common tests: PASS");
  return 0;
}
