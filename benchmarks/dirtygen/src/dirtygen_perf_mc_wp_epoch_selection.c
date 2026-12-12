#include "dirtygen_perf_mc_wp_epoch.h"

#ifndef DIRTYGEN_PERF_MC_HARTS
#error "DIRTYGEN_PERF_MC_HARTS must be defined"
#endif
#ifndef DIRTYGEN_PERF_MC_WORKLOAD
#error "DIRTYGEN_PERF_MC_WORKLOAD must be defined"
#endif
#ifndef DIRTYGEN_PERF_WP_BACKEND
#error "DIRTYGEN_PERF_WP_BACKEND must be defined"
#endif

_Static_assert(DIRTYGEN_PERF_MC_HARTS == 1 ||
                   DIRTYGEN_PERF_MC_HARTS == 2 ||
                   DIRTYGEN_PERF_MC_HARTS == 4,
               "invalid WP MC hart count");
#ifdef DIRTYGEN_PERF_MC_ACCESS
_Static_assert(DIRTYGEN_PERF_MC_WORKLOAD >= DIRTYGEN_PERF_MC_REPEAT_PRIVATE &&
               DIRTYGEN_PERF_MC_WORKLOAD <= DIRTYGEN_PERF_MC_UNIQUE_SHARED &&
               !(DIRTYGEN_PERF_MC_HARTS == 1 && MC_ACCESS_SHARED),
               "invalid physical MC access selection");
_Static_assert(DIRTYGEN_PERF_MC_ACCESS_OPERATIONS == 1 ||
               DIRTYGEN_PERF_MC_ACCESS_OPERATIONS == 8 ||
               DIRTYGEN_PERF_MC_ACCESS_OPERATIONS == 128 ||
               DIRTYGEN_PERF_MC_ACCESS_OPERATIONS == (MC_ACCESS_UNIQUE ? 32 : 4096),
               "invalid MC access operations per hart");
#elif defined(DIRTYGEN_PERF_MC_REPEAT)
_Static_assert(DIRTYGEN_PERF_MC_WORKLOAD == DIRTYGEN_PERF_MC_REPEAT_PRIVATE ||
                   DIRTYGEN_PERF_MC_WORKLOAD == DIRTYGEN_PERF_MC_REPEAT_SHARED,
               "MC REPEAT requires a repeat workload");
_Static_assert(DIRTYGEN_PERF_MC_REPEAT_OPERATIONS == 1 ||
                   DIRTYGEN_PERF_MC_REPEAT_OPERATIONS == 8 ||
                   DIRTYGEN_PERF_MC_REPEAT_OPERATIONS == 128 ||
                   DIRTYGEN_PERF_MC_REPEAT_OPERATIONS == 4096,
               "MC REPEAT operations must be 1, 8, 128, or 4096");

const uint64_t dirtygen_perf_mc_repeat_operations =
    DIRTYGEN_PERF_MC_REPEAT_OPERATIONS;
#else
_Static_assert(DIRTYGEN_PERF_MC_WORKLOAD >= DIRTYGEN_PERF_MC_PRIVATE_STRONG &&
                   DIRTYGEN_PERF_MC_WORKLOAD <= DIRTYGEN_PERF_MC_SAME_PTE,
               "PREFILLED is not valid for WP epoch");
#endif
_Static_assert(DIRTYGEN_PERF_WP_BACKEND == DIRTYGEN_WP_BACKEND_DIRTY ||
                   DIRTYGEN_PERF_WP_BACKEND == DIRTYGEN_WP_BACKEND_SHDLT,
               "invalid WP MC backend");

__attribute__((section(".perf_mc_selection"), aligned(64), used))
const struct dirtygen_perf_mc_selection dirtygen_perf_mc_selection = {
    .magic = DIRTYGEN_PERF_MC_WP_SELECTION_MAGIC,
    .abi_version = DIRTYGEN_WP_EPOCH_ABI_VERSION,
    .hart_count = DIRTYGEN_PERF_MC_HARTS,
    .workload = DIRTYGEN_PERF_MC_WORKLOAD,
    .baseline = DIRTYGEN_PERF_WP_BACKEND == DIRTYGEN_WP_BACKEND_SHDLT
                    ? DIRTYGEN_PERF_MC_B3
                    : DIRTYGEN_PERF_MC_B0,
    .runs = DIRTYGEN_WP_RUNS,
#ifdef DIRTYGEN_PERF_MC_ACCESS
    .reserved = {DIRTYGEN_PERF_WP_BACKEND, DIRTYGEN_PERF_WP_PROFILE_MEASUREMENT,
                 DIRTYGEN_PERF_MC_ACCESS_OPERATIONS, DIRTYGEN_PERF_MC_TRACKED_PAGES},
#elif defined(DIRTYGEN_PERF_WP_REARM_OPTIMIZED)
    .reserved = {DIRTYGEN_PERF_WP_BACKEND,
                 DIRTYGEN_PERF_WP_PROFILE_MEASUREMENT,
                 DIRTYGEN_WP_REARM_IMPL, 0},
#else
    .reserved = {DIRTYGEN_PERF_WP_BACKEND,
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
                 DIRTYGEN_PERF_WP_PROFILE_MEASUREMENT
#else
                 DIRTYGEN_PERF_WP_PROFILE_VALIDATED
#endif
    },
#endif
};
