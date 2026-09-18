#include "dirtygen_wp_timing.h"

static void zero_metrics(struct dirtygen_wp_timing_metrics *metrics) {
  metrics->quiesce_cycles = 0;
  metrics->discover_cycles = 0;
  metrics->normalize_cycles = 0;
  metrics->harvest_cycles = 0;
  metrics->rearm_cycles = 0;
  metrics->hfence_cycles = 0;
  metrics->backend_reset_cycles = 0;
  metrics->resume_cycles = 0;
  metrics->pause_cycles = 0;
  metrics->epoch_cycles = 0;
}

uint64_t dirtygen_wp_timing_add(uint64_t left, uint64_t right,
                                uint64_t *errors) {
  uint64_t sum = left + right;

  if (sum < left)
    ++*errors;
  return sum;
}

uint64_t dirtygen_wp_timing_calculate(
    const struct dirtygen_wp_timing_boundaries *boundaries,
    struct dirtygen_wp_timing_metrics *metrics) {
  uint64_t errors = 0;
  uint64_t subtotal;

  zero_metrics(metrics);
  if (boundaries->mode != DIRTYGEN_WP_TIMING_SINGLE &&
      boundaries->mode != DIRTYGEN_WP_TIMING_MC)
    return 1;
  if (boundaries->quiesce > boundaries->discover ||
      boundaries->discover > boundaries->harvest ||
      boundaries->harvest > boundaries->rearm ||
      boundaries->rearm > boundaries->hfence ||
      boundaries->hfence > boundaries->backend_reset ||
      boundaries->backend_reset > boundaries->resume)
    return 1;

  if (boundaries->mode == DIRTYGEN_WP_TIMING_SINGLE) {
    if (boundaries->workload_end < boundaries->workload_start ||
        boundaries->workload_end - boundaries->workload_start !=
            boundaries->workload_cycles ||
        boundaries->quiesce < boundaries->workload_end)
      return 1;
    metrics->quiesce_cycles =
        boundaries->quiesce - boundaries->workload_end;
  } else {
    if (boundaries->quiesce < boundaries->workload_start ||
        boundaries->quiesce - boundaries->workload_start <
            boundaries->workload_cycles)
      return 1;
    metrics->quiesce_cycles =
        boundaries->quiesce - boundaries->workload_start -
        boundaries->workload_cycles;
  }

  metrics->discover_cycles = boundaries->discover - boundaries->quiesce;
  metrics->normalize_cycles = boundaries->harvest - boundaries->discover;
  metrics->harvest_cycles = boundaries->harvest - boundaries->quiesce;
  metrics->rearm_cycles = boundaries->rearm - boundaries->harvest;
  metrics->hfence_cycles = boundaries->hfence - boundaries->rearm;
  metrics->backend_reset_cycles =
      boundaries->backend_reset - boundaries->hfence;
  metrics->resume_cycles = boundaries->resume - boundaries->backend_reset;

  subtotal = dirtygen_wp_timing_add(metrics->quiesce_cycles,
                                    metrics->harvest_cycles, &errors);
  subtotal = dirtygen_wp_timing_add(subtotal, metrics->rearm_cycles, &errors);
  subtotal = dirtygen_wp_timing_add(subtotal, metrics->hfence_cycles, &errors);
  subtotal = dirtygen_wp_timing_add(
      subtotal, metrics->backend_reset_cycles, &errors);
  metrics->pause_cycles = dirtygen_wp_timing_add(
      subtotal, metrics->resume_cycles, &errors);
  metrics->epoch_cycles = dirtygen_wp_timing_add(
      boundaries->workload_cycles, metrics->pause_cycles, &errors);
  if (boundaries->resume < boundaries->workload_start ||
      metrics->epoch_cycles !=
          boundaries->resume - boundaries->workload_start)
    ++errors;
  if (metrics->harvest_cycles != dirtygen_wp_timing_add(
          metrics->discover_cycles, metrics->normalize_cycles, &errors))
    ++errors;
  return errors;
}
