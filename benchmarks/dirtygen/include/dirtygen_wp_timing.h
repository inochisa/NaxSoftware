#ifndef DIRTYGEN_WP_TIMING_H
#define DIRTYGEN_WP_TIMING_H

#include <stdint.h>

#define DIRTYGEN_WP_TIMING_SINGLE 0
#define DIRTYGEN_WP_TIMING_MC 1

struct dirtygen_wp_timing_boundaries {
  uint64_t mode;
  uint64_t workload_start;
  uint64_t workload_end;
  uint64_t workload_cycles;
  uint64_t quiesce;
  uint64_t discover;
  uint64_t harvest;
  uint64_t rearm;
  uint64_t hfence;
  uint64_t backend_reset;
  uint64_t resume;
};

struct dirtygen_wp_timing_metrics {
  uint64_t quiesce_cycles;
  uint64_t discover_cycles;
  uint64_t normalize_cycles;
  uint64_t harvest_cycles;
  uint64_t rearm_cycles;
  uint64_t hfence_cycles;
  uint64_t backend_reset_cycles;
  uint64_t resume_cycles;
  uint64_t pause_cycles;
  uint64_t epoch_cycles;
};

uint64_t dirtygen_wp_timing_add(uint64_t left, uint64_t right,
                                uint64_t *errors);
uint64_t dirtygen_wp_timing_calculate(
    const struct dirtygen_wp_timing_boundaries *boundaries,
    struct dirtygen_wp_timing_metrics *metrics);

#endif
