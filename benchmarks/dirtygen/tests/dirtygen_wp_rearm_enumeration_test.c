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
  struct dirtygen_wp_rearm_metrics metrics = {0, 0, 0};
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
    ptes[pages[index]] |= dirty_mask;
  }
  memcpy(before_bitmap, bitmap, sizeof(bitmap));
  visit_count = 0;

#ifdef HAVE_ASAN
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    if (!dirtygen_wp_bitmap_has(bitmap, page)) {
      __asan_poison_memory_region(&ptes[page], sizeof(ptes[page]));
      __asan_poison_memory_region(&clean[page], sizeof(clean[page]));
    }
  }
#endif
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, backend, &metrics);
#ifdef HAVE_ASAN
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    __asan_unpoison_memory_region(&ptes[page], sizeof(ptes[page]));
    __asan_unpoison_memory_region(&clean[page], sizeof(clean[page]));
  }
#endif

  assert(memcmp(bitmap, before_bitmap, sizeof(bitmap)) == 0);
  assert(visit_count == count);
  assert(metrics.pages == count);
  assert(metrics.missing_bits == 0);
  assert(metrics.readback_errors == 0);
  for (uint64_t index = 0; index < count; ++index)
    assert(visits[index] == pages[index]);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page)
    assert(ptes[page] == clean[page]);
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
}

static void test_errors(void) {
  uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS] = {1, 0};
  uint64_t clean[DIRTYGEN_WP_TRACKED_PAGES] = {0};
  uint64_t ptes[DIRTYGEN_WP_TRACKED_PAGES] = {0};
  struct dirtygen_wp_rearm_metrics metrics = {0, 0, 0};

  visit_count = 0;
  dirtygen_wp_rearm_from_bitmap(ptes, DIRTYGEN_WP_TRACKED_PAGES, bitmap,
                                clean, 99, &metrics);
  assert(visit_count == 0);
  assert(metrics.pages == 0 && metrics.missing_bits == 1);

  memset(&metrics, 0, sizeof(metrics));
  visit_count = 0;
  dirtygen_wp_rearm_from_bitmap(ptes, 0, bitmap, clean,
                                DIRTYGEN_WP_BACKEND_DIRTY, &metrics);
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
