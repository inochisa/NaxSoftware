#include "dirtygen_perf.h"
#include "dirtygen_perf_wp_epoch.h"

#ifndef DIRTYGEN_PERF_WP_BACKEND
#error "DIRTYGEN_PERF_WP_BACKEND must be defined"
#endif
#ifndef DIRTYGEN_PERF_WP_PATTERN
#error "DIRTYGEN_PERF_WP_PATTERN must be defined"
#endif
#ifndef DIRTYGEN_PERF_WP_PAGES
#error "DIRTYGEN_PERF_WP_PAGES must be defined"
#endif
#ifndef DIRTYGEN_PERF_WP_OPERATIONS
#error "DIRTYGEN_PERF_WP_OPERATIONS must be defined"
#endif

_Static_assert(DIRTYGEN_PERF_WP_BACKEND == DIRTYGEN_WP_BACKEND_DIRTY ||
                   DIRTYGEN_PERF_WP_BACKEND == DIRTYGEN_WP_BACKEND_SHDLT,
               "invalid WP epoch backend");
_Static_assert(DIRTYGEN_PERF_WP_PATTERN == DIRTYGEN_PERF_PATTERN_UNIQUE ||
                   DIRTYGEN_PERF_WP_PATTERN == DIRTYGEN_PERF_PATTERN_REPEAT,
               "invalid WP epoch pattern");
_Static_assert(DIRTYGEN_PERF_WP_PAGES >= 1 &&
                   DIRTYGEN_PERF_WP_PAGES <= DIRTYGEN_WP_TRACKED_PAGES,
               "invalid WP epoch page count");
_Static_assert(DIRTYGEN_PERF_WP_OPERATIONS >= 1,
               "invalid WP epoch operation count");
_Static_assert((DIRTYGEN_PERF_WP_PATTERN == DIRTYGEN_PERF_PATTERN_UNIQUE &&
                DIRTYGEN_PERF_WP_OPERATIONS == DIRTYGEN_PERF_WP_PAGES) ||
                   (DIRTYGEN_PERF_WP_PATTERN ==
                        DIRTYGEN_PERF_PATTERN_REPEAT &&
                    DIRTYGEN_PERF_WP_PAGES == 1),
               "WP epoch selection is inconsistent");

__attribute__((section(".perf_wp_epoch_selection"), aligned(64), used))
const struct dirtygen_perf_epoch_selection dirtygen_perf_epoch_selection = {
    .magic = DIRTYGEN_PERF_WP_EPOCH_SELECTION_MAGIC,
    .abi_version = DIRTYGEN_WP_EPOCH_ABI_VERSION,
    .harvest_backend = DIRTYGEN_PERF_WP_BACKEND,
    .pattern = DIRTYGEN_PERF_WP_PATTERN,
    .hart_count = 1,
    .pages = DIRTYGEN_PERF_WP_PAGES,
    .operations = DIRTYGEN_PERF_WP_OPERATIONS,
    .tracked_pages = DIRTYGEN_WP_TRACKED_PAGES,
    .runs = DIRTYGEN_WP_RUNS,
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
    .reserved = {DIRTYGEN_PERF_WP_PROFILE_MEASUREMENT,
                 DIRTYGEN_WP_REARM_IMPL, 0},
#endif
};
