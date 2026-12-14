#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "dirtygen_wp_epoch.h"

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define HAVE_ASAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__)
#define HAVE_ASAN 1
#endif
#ifdef HAVE_ASAN
void __asan_poison_memory_region(void const volatile *addr, size_t size);
void __asan_unpoison_memory_region(void const volatile *addr, size_t size);
#endif

static uint64_t visits[DIRTYGEN_WP_TRACKED_PAGES + 1];
static uint64_t visit_count;

void dirtygen_wp_rearm_test_visit(uint64_t page) {
  assert(visit_count < DIRTYGEN_WP_TRACKED_PAGES + 1);
  visits[visit_count++] = page;
}

static uint64_t clean_pte(uint64_t page, uint64_t backend) {
  uint64_t value = UINT64_C(0x1234500000000043) ^ (page << 10);

  value &= ~(DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D);
  if (backend == DIRTYGEN_WP_BACKEND_SHDLT)
    value |= DIRTYGEN_WP_PTE_W;
  return value;
}

static void set_page(uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS],
                     uint64_t page) {
  bitmap[page >> 6] |= UINT64_C(1) << (page & 63);
}

static void run_pattern(const uint64_t *pages, uint64_t count,
                        uint64_t backend) {
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {0, 0};
  uint64_t before_bitmap[DIRTYGEN_WP_BITMAP_WORDS];
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES];
  uint64_t dirty_mask = backend == DIRTYGEN_WP_BACKEND_DIRTY
                            ? DIRTYGEN_WP_PTE_W | DIRTYGEN_WP_PTE_D
                            : DIRTYGEN_WP_PTE_D;

  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    clean[page] = clean_pte(page, backend);
    ptes[page] = clean[page];
  }
  for (uint64_t index = 0; index < count; ++index) {
    assert(pages[index] < DIRTYGEN_WP_TRACKED_PAGES);
    if (index != 0)
      assert(pages[index - 1] < pages[index]);
    set_page(bitmap, pages[index]);
  }
  memcpy(before_bitmap, bitmap, sizeof(bitmap));
  const uint64_t max_harts =
#ifdef DIRTYGEN_PERF_MC_ACCESS
      4;
#else
      1;
#endif
  for (uint64_t harts = 1; harts <= max_harts; harts *= 2) {
    for (uint64_t index = 0; index < count; ++index)
      ptes[pages[index]] |= dirty_mask;
    uint64_t workers = 1, total = 0;
#ifdef DIRTYGEN_PERF_MC_ACCESS
    workers = dirtygen_wp_rearm_workers(bitmap, harts);
    /* The reference list is sorted. Its endpoints suffice to count >1 line. */
    assert(workers == (count && pages[0] / 8 != pages[count - 1] / 8 ? harts : 1));
#endif
    for (uint64_t h = 0; h < workers; ++h) {
      visit_count = 0;
      struct dirtygen_wp_rearm_metrics metrics = {0};
#ifdef HAVE_ASAN
      __asan_poison_memory_region(clean, sizeof(clean));
      __asan_poison_memory_region(ptes, sizeof(ptes));
      for (uint64_t i = 0; i < count; ++i)
        if (pages[i] / 8 % workers == h)
          __asan_unpoison_memory_region(&ptes[pages[i]], sizeof(uint64_t));
#endif
#ifdef DIRTYGEN_PERF_MC_ACCESS
      dirtygen_wp_rearm_stripe(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                h, workers, backend, &metrics);
#else
      dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                    clean, backend, &metrics);
#endif
#ifdef HAVE_ASAN
      __asan_unpoison_memory_region(ptes, sizeof(ptes));
      __asan_unpoison_memory_region(clean, sizeof(clean));
#endif
      assert(memcmp(bitmap, before_bitmap, sizeof(bitmap)) == 0);
      uint64_t expected = 0;
      for (uint64_t i = 0; i < count; ++i)
        if (pages[i] / 8 % workers == h) {
          assert(expected < visit_count && visits[expected] == pages[i]);
          ++expected;
        }
      assert(visit_count == expected && metrics.pages == expected);
      assert(!metrics.missing_bits && !metrics.readback_errors);
      total += visit_count;
    }
    assert(total == count);
    assert(memcmp(ptes, clean, sizeof(ptes)) == 0);
  }
}

static void run_dense(uint64_t count, uint64_t backend) {
  uint64_t pages[DIRTYGEN_WP_TRACKED_PAGES];

  for (uint64_t page = 0; page < count; ++page)
    pages[page] = page;
  run_pattern(pages, count, backend);
}

static void test_patterns(uint64_t backend) {
  static const uint64_t bit0[] = {0};
  static const uint64_t bit63[] = {63};
  static const uint64_t bit64[] = {64};
  static const uint64_t bit127[] = {127};
  static const uint64_t sparse[] = {0, 63, 64, 127};
  static const uint64_t boundary[] = {60, 61, 62, 63, 64, 65, 66, 67, 68};
  static const uint64_t second_word[] = {65, 93, 127};

  run_pattern(NULL, 0, backend);
  run_pattern(bit0, 1, backend);
  run_pattern(bit63, 1, backend);
  run_pattern(bit64, 1, backend);
  run_pattern(bit127, 1, backend);
  run_pattern(sparse, 4, backend);
  run_pattern(boundary, 9, backend);
  run_pattern(second_word, 3, backend);
  run_dense(1, backend);
  run_dense(8, backend);
  run_dense(32, backend);
  run_dense(64, backend);
  run_dense(128, backend);
#ifdef DIRTYGEN_PERF_MC_ACCESS
  const uint64_t high_line[] = {504, 511};
  const uint64_t sparse_lines[] = {0, 8};
  const uint64_t one_owner[] = {7, 32, 64};
  run_pattern(high_line, 2, backend);
  run_pattern(sparse_lines, 2, backend);
  run_pattern(one_owner, 3, backend);
  static const uint64_t across_words[] = {0, 63, 64, 127, 128, 255, 256, 495, 496, 511};
  run_pattern(across_words, sizeof(across_words) / sizeof(*across_words), backend);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page)
    run_pattern(&page, 1, backend);
  run_dense(2, backend);
  run_dense(4, backend);
  run_dense(16, backend);
  run_dense(256, backend);
  run_dense(512, backend);
#endif
}

static void test_errors(void) {
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {1, 0};
#ifndef DIRTYGEN_PERF_MC_ACCESS
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES] = {0};
#endif
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES] = {0};
  struct dirtygen_wp_rearm_metrics metrics = {0, 0, 0};

  visit_count = 0;
#ifdef DIRTYGEN_PERF_MC_ACCESS
  dirtygen_wp_rearm_stripe(ptes, 512, bitmap, 2, 2, 0, &metrics);
  dirtygen_wp_rearm_stripe(ptes, 512, bitmap, 0, 3, 1, &metrics);
  dirtygen_wp_rearm_stripe(ptes, 512, bitmap, 0, 0, 1, &metrics);
  assert(!visit_count && !metrics.pages && metrics.missing_bits == 3);
  metrics.missing_bits = 0;
  dirtygen_wp_rearm_stripe(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap, 0, 2, 99, &metrics);
#else
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, 99, &metrics);
#endif
  assert(visit_count == 0);
  assert(metrics.pages == 0 && metrics.missing_bits == 1);

  memset(&metrics, 0, sizeof(metrics));
  visit_count = 0;
#ifdef DIRTYGEN_PERF_MC_ACCESS
  dirtygen_wp_rearm_stripe(ptes, 0, bitmap, 0, 4, DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
#else
  dirtygen_wp_rearm_from_bitmap(ptes, 0, bitmap, clean,
                                DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
#endif
  assert(visit_count == 1 && visits[0] == 0);
  assert(metrics.pages == 0 && metrics.missing_bits == 1);
}

int main(void) {
  test_patterns(DIRTYGEN_WP_BACKEND_DIRTY);
  test_patterns(DIRTYGEN_WP_BACKEND_SHDLT);
  test_errors();
  puts("dirtygen WP rearm enumeration test: PASS");
  return 0;
}
