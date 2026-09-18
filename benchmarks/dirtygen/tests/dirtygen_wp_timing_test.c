#include "dirtygen_wp_timing.h"

#include <stdint.h>
#include <stdio.h>

#define CHECK(condition) do {                                           \
  if (!(condition)) {                                                   \
    fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
            #condition);                                                \
    return 1;                                                           \
  }                                                                     \
} while (0)

static struct dirtygen_wp_timing_boundaries single_boundaries(void) {
  return (struct dirtygen_wp_timing_boundaries){
      .mode = DIRTYGEN_WP_TIMING_SINGLE,
      .workload_start = 100,
      .workload_end = 120,
      .workload_cycles = 20,
      .quiesce = 125,
      .discover = 130,
      .harvest = 137,
      .rearm = 150,
      .hfence = 160,
      .backend_reset = 170,
      .resume = 180,
  };
}

static int test_single_contract(void) {
  struct dirtygen_wp_timing_boundaries boundaries = single_boundaries();
  struct dirtygen_wp_timing_metrics metrics;

  CHECK(dirtygen_wp_timing_calculate(&boundaries, &metrics) == 0);
  CHECK(metrics.quiesce_cycles == 5);
  CHECK(metrics.discover_cycles == 5);
  CHECK(metrics.normalize_cycles == 7);
  CHECK(metrics.harvest_cycles == 12);
  CHECK(metrics.rearm_cycles == 13);
  CHECK(metrics.hfence_cycles == 10);
  CHECK(metrics.backend_reset_cycles == 10);
  CHECK(metrics.resume_cycles == 10);
  CHECK(metrics.pause_cycles == 60);
  CHECK(metrics.epoch_cycles == 80);
  return 0;
}

static int test_mc_contract_and_counter_offsets(void) {
  const uint64_t starts[] = {1000, 9000, 17000, 25000};
  const uint64_t ends[] = {1030, 9050, 17040, 25020};
  uint64_t max_local = 0;
  struct dirtygen_wp_timing_boundaries boundaries;
  struct dirtygen_wp_timing_metrics first;
  struct dirtygen_wp_timing_metrics second;

  for (uint64_t hart = 0; hart < 4; ++hart) {
    uint64_t local = ends[hart] - starts[hart];
    if (local > max_local)
      max_local = local;
  }
  boundaries = (struct dirtygen_wp_timing_boundaries){
      .mode = DIRTYGEN_WP_TIMING_MC,
      .workload_start = starts[0],
      .workload_end = ends[0],
      .workload_cycles = max_local,
      .quiesce = 1060,
      .discover = 1065,
      .harvest = 1072,
      .rearm = 1080,
      .hfence = 1090,
      .backend_reset = 1100,
      .resume = 1110,
  };
  CHECK(dirtygen_wp_timing_calculate(&boundaries, &first) == 0);
  CHECK(first.quiesce_cycles == 10);
  CHECK(first.harvest_cycles == 12);
  CHECK(first.pause_cycles == 60);
  CHECK(first.epoch_cycles == 110);
  CHECK(dirtygen_wp_timing_calculate(&boundaries, &second) == 0);
  CHECK(first.epoch_cycles == second.epoch_cycles);
  CHECK(first.pause_cycles == second.pause_cycles);
  return 0;
}

static int test_zero_length_phases(void) {
  struct dirtygen_wp_timing_boundaries boundaries = {
      .mode = DIRTYGEN_WP_TIMING_SINGLE,
      .workload_start = 100,
      .workload_end = 100,
      .workload_cycles = 0,
      .quiesce = 100,
      .discover = 100,
      .harvest = 100,
      .rearm = 100,
      .hfence = 100,
      .backend_reset = 100,
      .resume = 100,
  };
  struct dirtygen_wp_timing_metrics metrics;

  CHECK(dirtygen_wp_timing_calculate(&boundaries, &metrics) == 0);
  CHECK(metrics.epoch_cycles == 0);
  return 0;
}

static int test_reversed_boundaries(void) {
  struct dirtygen_wp_timing_boundaries boundaries;
  struct dirtygen_wp_timing_metrics metrics;
  uint64_t *ordered[7];

  for (uint64_t stage = 0; stage < 6; ++stage) {
    boundaries = single_boundaries();
    ordered[0] = &boundaries.quiesce;
    ordered[1] = &boundaries.discover;
    ordered[2] = &boundaries.harvest;
    ordered[3] = &boundaries.rearm;
    ordered[4] = &boundaries.hfence;
    ordered[5] = &boundaries.backend_reset;
    ordered[6] = &boundaries.resume;
    *ordered[stage + 1] = *ordered[stage] - 1;
    CHECK(dirtygen_wp_timing_calculate(&boundaries, &metrics) != 0);
  }
  return 0;
}

static int test_workload_underflow_and_add_overflow(void) {
  struct dirtygen_wp_timing_boundaries boundaries = single_boundaries();
  struct dirtygen_wp_timing_metrics metrics;
  uint64_t errors = 0;

  boundaries.quiesce = boundaries.workload_end - 1;
  CHECK(dirtygen_wp_timing_calculate(&boundaries, &metrics) != 0);
  boundaries = single_boundaries();
  boundaries.mode = DIRTYGEN_WP_TIMING_MC;
  boundaries.workload_cycles = boundaries.quiesce -
                               boundaries.workload_start + 1;
  CHECK(dirtygen_wp_timing_calculate(&boundaries, &metrics) != 0);
  CHECK(dirtygen_wp_timing_add(UINT64_MAX, 1, &errors) == 0);
  CHECK(errors == 1);
  return 0;
}

int main(void) {
  CHECK(test_single_contract() == 0);
  CHECK(test_mc_contract_and_counter_offsets() == 0);
  CHECK(test_zero_length_phases() == 0);
  CHECK(test_reversed_boundaries() == 0);
  CHECK(test_workload_underflow_and_add_overflow() == 0);
  puts("dirtygen WP timing tests: PASS");
  return 0;
}
