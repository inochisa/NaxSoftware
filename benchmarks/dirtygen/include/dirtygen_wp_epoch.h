#ifndef DIRTYGEN_WP_EPOCH_H
#define DIRTYGEN_WP_EPOCH_H

#ifdef DIRTYGEN_PERF_WP_TIMING_V2
#define DIRTYGEN_WP_EPOCH_ABI_VERSION 2
#else
#define DIRTYGEN_WP_EPOCH_ABI_VERSION 1
#endif
#define DIRTYGEN_WP_BACKEND_DIRTY 0
#define DIRTYGEN_WP_BACKEND_SHDLT 1
#define DIRTYGEN_PERF_WP_PROFILE_VALIDATED 0
#define DIRTYGEN_PERF_WP_PROFILE_MEASUREMENT 1
#define DIRTYGEN_WP_REARM_IMPL_LEGACY_SHIFT_RESTART 0
#define DIRTYGEN_WP_REARM_IMPL_MONOTONIC_WORD 1
#define DIRTYGEN_WP_REARM_IMPL_CACHELINE_STRIPED 2
#ifdef DIRTYGEN_PERF_MC_ACCESS
#define DIRTYGEN_WP_REARM_IMPL DIRTYGEN_WP_REARM_IMPL_CACHELINE_STRIPED
#elif defined(DIRTYGEN_PERF_WP_REARM_OPTIMIZED)
#define DIRTYGEN_WP_REARM_IMPL DIRTYGEN_WP_REARM_IMPL_MONOTONIC_WORD
#else
#define DIRTYGEN_WP_REARM_IMPL DIRTYGEN_WP_REARM_IMPL_LEGACY_SHIFT_RESTART
#endif
#include "dirtygen_tracking_capacity.h"
#define DIRTYGEN_WP_BITMAP_WORDS DIRTYGEN_TRACKING_WORDS
#define DIRTYGEN_WP_TRACKED_PAGES DIRTYGEN_TRACKING_PAGES
#define DIRTYGEN_WP_RUNS 6

#ifndef __ASSEMBLER__

#include <stdint.h>

#define DIRTYGEN_WP_PTE_W UINT64_C(0x004)
#define DIRTYGEN_WP_PTE_D UINT64_C(0x080)

struct dirtygen_wp_rearm_metrics {
  uint64_t pages;
  uint64_t missing_bits;
  uint64_t readback_errors;
};

struct dirtygen_wp_fault_accounting {
  uint64_t faults;
  uint64_t unique_dirty_pages;
  uint64_t duplicate_faults;
};

enum dirtygen_wp_pte_state {
  DIRTYGEN_WP_PTE_INVALID = 0,
  DIRTYGEN_WP_PTE_INITIAL = 1,
  DIRTYGEN_WP_PTE_DUPLICATE = 2,
};

void dirtygen_wp_zero_bitmap(
    uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS]);
uint64_t dirtygen_wp_bitmap_has(
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS], uint64_t page);
uint64_t dirtygen_wp_bitmap_count(
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS]);
uint64_t dirtygen_wp_bitmap_record_atomic(
    volatile uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS], uint64_t page);
void dirtygen_wp_bitmap_snapshot(
    const volatile uint64_t live[DIRTYGEN_WP_BITMAP_WORDS],
    uint64_t snapshot[DIRTYGEN_WP_BITMAP_WORDS]);
void dirtygen_wp_bitmap_reset_atomic(
    volatile uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS]);
uint64_t dirtygen_wp_account_faults(
    uint64_t faults,
    const uint64_t canonical_bitmap[DIRTYGEN_WP_BITMAP_WORDS],
    struct dirtygen_wp_fault_accounting *accounting);
enum dirtygen_wp_pte_state dirtygen_wp_classify_pte(
    uint64_t pte, uint64_t expected_base);
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
enum dirtygen_wp_pte_state dirtygen_wp_classify_wd_state(uint64_t pte);
#endif
#ifdef DIRTYGEN_PERF_MC_ACCESS
uint64_t dirtygen_wp_rearm_workers(
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS], uint64_t harts);
void dirtygen_wp_rearm_stripe(
    volatile uint64_t *ptes, uint64_t tracked_pages,
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS],
    uint64_t hart, uint64_t workers, uint64_t backend,
    struct dirtygen_wp_rearm_metrics *metrics);
#else
void dirtygen_wp_rearm_from_bitmap(
    volatile uint64_t *ptes, uint64_t tracked_pages,
    const uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS],
    const uint64_t clean_ptes[DIRTYGEN_WP_TRACKED_PAGES], uint64_t backend,
    struct dirtygen_wp_rearm_metrics *metrics);
#endif

#endif
#endif
