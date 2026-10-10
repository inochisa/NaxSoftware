#include "dirtygen_perf_random.h"
#include "dirtygen_perf_wp_epoch.h"
#include "dirtygen_random_input.h"

_Static_assert(DIRTYGEN_RANDOM_INPUT_PATTERN >= DIRTYGEN_RANDOM_PATTERN_UNIFORM &&
                   DIRTYGEN_RANDOM_INPUT_PATTERN <=
                       DIRTYGEN_RANDOM_PATTERN_RANDOM_BURST,
               "invalid random pattern");
_Static_assert(DIRTYGEN_RANDOM_INPUT_SEED == 2 ||
                   DIRTYGEN_RANDOM_INPUT_SEED == 17 ||
                   DIRTYGEN_RANDOM_INPUT_SEED == 101,
               "invalid random workload seed");

__attribute__((section(".perf_random_input"), aligned(8), used))
const struct dirtygen_random_input_descriptor dirtygen_random_input = {
#ifdef DIRTYGEN_PERF_RANDOM_REFERENCE
    .magic = DIRTYGEN_RANDOM_REFERENCE_MAGIC,
#else
    .magic = DIRTYGEN_RANDOM_EPOCH_MAGIC,
#endif
    .version = DIRTYGEN_RANDOM_GENERATOR_VERSION,
    .pattern = DIRTYGEN_RANDOM_INPUT_PATTERN,
    .workload_seed = DIRTYGEN_RANDOM_INPUT_SEED,
    .simulation_seed = 2,
    .tracked_pages = DIRTYGEN_RANDOM_TRACKED_PAGES,
    .operations = DIRTYGEN_RANDOM_OPERATIONS,
    .burst_min = 1,
    .burst_max = 8,
    .sequence_sha256 = DIRTYGEN_RANDOM_INPUT_SHA_BYTES,
};

#ifdef DIRTYGEN_PERF_RANDOM_REFERENCE
const uint32_t dirtygen_perf_isolated_config = 0;
#else
__attribute__((section(".perf_wp_epoch_selection"), aligned(64), used))
const struct dirtygen_perf_epoch_selection dirtygen_perf_epoch_selection = {
    .magic = DIRTYGEN_RANDOM_EPOCH_MAGIC,
    .abi_version = DIRTYGEN_WP_EPOCH_ABI_VERSION,
    .harvest_backend = DIRTYGEN_PERF_WP_BACKEND,
    .pattern = DIRTYGEN_RANDOM_INPUT_PATTERN,
    .hart_count = 1,
    .pages = DIRTYGEN_RANDOM_TRACKED_PAGES,
    .operations = DIRTYGEN_RANDOM_OPERATIONS,
    .tracked_pages = DIRTYGEN_RANDOM_TRACKED_PAGES,
    .runs = DIRTYGEN_WP_RUNS,
    .reserved = {DIRTYGEN_PERF_WP_PROFILE_MEASUREMENT,
                 DIRTYGEN_WP_REARM_IMPL_MONOTONIC_WORD,
                 DIRTYGEN_RANDOM_INPUT_SEED},
};
#endif
