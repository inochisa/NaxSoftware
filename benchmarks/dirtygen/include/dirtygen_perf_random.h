#ifndef DIRTYGEN_PERF_RANDOM_H
#define DIRTYGEN_PERF_RANDOM_H

#define DIRTYGEN_RANDOM_PATTERN_UNIFORM 2
#define DIRTYGEN_RANDOM_PATTERN_ROUND_ROBIN_BURST 3
#define DIRTYGEN_RANDOM_PATTERN_RANDOM_BURST 4
#define DIRTYGEN_RANDOM_TRACKED_PAGES 128
#define DIRTYGEN_RANDOM_OPERATIONS 512
#define DIRTYGEN_RANDOM_PAGE_IDS_GPA 0x3000
#define DIRTYGEN_RANDOM_PAGE_IDS_BYTES (DIRTYGEN_RANDOM_OPERATIONS * 2)
#define DIRTYGEN_RANDOM_GENERATOR_VERSION 1

#define DIRTYGEN_RANDOM_EPOCH_MAGIC 0x534852414e444f4dULL
#define DIRTYGEN_RANDOM_REFERENCE_MAGIC 0x534852414e445246ULL

#ifndef __ASSEMBLER__
#include <stdint.h>

struct dirtygen_random_input_descriptor {
  uint64_t magic;
  uint32_t version;
  uint32_t pattern;
  uint32_t workload_seed;
  uint32_t simulation_seed;
  uint32_t tracked_pages;
  uint32_t operations;
  uint32_t burst_min;
  uint32_t burst_max;
  uint8_t sequence_sha256[32];
};

_Static_assert(sizeof(struct dirtygen_random_input_descriptor) == 72,
               "random descriptor size changed");
extern const struct dirtygen_random_input_descriptor dirtygen_random_input;
extern const uint16_t dirtygen_random_page_ids[DIRTYGEN_RANDOM_OPERATIONS];
#endif
#endif
