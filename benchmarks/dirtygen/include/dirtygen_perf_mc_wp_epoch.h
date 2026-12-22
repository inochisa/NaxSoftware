#ifndef DIRTYGEN_PERF_MC_WP_EPOCH_H
#define DIRTYGEN_PERF_MC_WP_EPOCH_H

#include "dirtygen_epoch.h"
#include "dirtygen_perf_mc.h"
#include "dirtygen_wp_epoch.h"

#ifdef DIRTYGEN_PERF_MC_ACCESS
#define DIRTYGEN_PERF_MC_WP_SELECTION_MAGIC UINT64_C(0x53484d4341433034)
#elif defined(DIRTYGEN_PERF_WP_MEASUREMENT)
#define DIRTYGEN_PERF_MC_WP_SELECTION_MAGIC UINT64_C(0x534857504d4d3031)
#elif defined(DIRTYGEN_PERF_WP_TIMING_V2)
#define DIRTYGEN_PERF_MC_WP_SELECTION_MAGIC UINT64_C(0x534857504d433032)
#else
#define DIRTYGEN_PERF_MC_WP_SELECTION_MAGIC UINT64_C(0x534857504d433031)
#endif

#define DIRTYGEN_PERF_MC_WP_STATUS_CAUSE (UINT64_C(1) << 0)
#define DIRTYGEN_PERF_MC_WP_STATUS_SELECTION (UINT64_C(1) << 1)
#define DIRTYGEN_PERF_MC_WP_STATUS_PTE (UINT64_C(1) << 2)
#define DIRTYGEN_PERF_MC_WP_STATUS_DATA (UINT64_C(1) << 3)
#define DIRTYGEN_PERF_MC_WP_STATUS_LOG (UINT64_C(1) << 4)
#define DIRTYGEN_PERF_MC_WP_STATUS_CONTROL (UINT64_C(1) << 5)
#define DIRTYGEN_PERF_MC_WP_STATUS_HPM (UINT64_C(1) << 6)
#define DIRTYGEN_PERF_MC_WP_STATUS_REARM (UINT64_C(1) << 7)
#define DIRTYGEN_PERF_MC_WP_STATUS_TIMING (UINT64_C(1) << 8)
#define DIRTYGEN_PERF_MC_WP_STATUS_SYNC (UINT64_C(1) << 9)
#define DIRTYGEN_PERF_MC_WP_STATUS_FAULT (UINT64_C(1) << 10)
#define DIRTYGEN_PERF_MC_WP_STATUS_REGISTER (UINT64_C(1) << 11)

#ifndef __ASSEMBLER__

#include <stdint.h>

#if defined(DIRTYGEN_PERF_MC_REPEAT) || defined(DIRTYGEN_PERF_MC_ACCESS)
#if !defined(DIRTYGEN_PERF_WP_MEASUREMENT) || !defined(DIRTYGEN_PERF_WP_TIMING_V2)
#error "MC access workloads require measurement Timing v2"
#endif
#ifdef DIRTYGEN_PERF_MC_ACCESS
#ifndef DIRTYGEN_PERF_WP_REARM_OPTIMIZED
#error "MC ACCESS V4 requires MONOTONIC_WORD enumeration"
#endif
#ifdef DIRTYGEN_PERF_MC_RANDOM
#define MC_ACCESS_SHARED MC_RANDOM_SHARED
#define MC_ACCESS_PAGES MC_RANDOM_PAGES
#define MC_ACCESS_UNIQUE 0
#define DIRTYGEN_PERF_MC_ACCESS_OPERATIONS MC_RANDOM_STORES
#else
#define MC_ACCESS_SHARED (DIRTYGEN_PERF_MC_WORKLOAD == DIRTYGEN_PERF_MC_REPEAT_SHARED || \
                          DIRTYGEN_PERF_MC_WORKLOAD == DIRTYGEN_PERF_MC_UNIQUE_SHARED)
#define MC_ACCESS_UNIQUE (DIRTYGEN_PERF_MC_WORKLOAD == DIRTYGEN_PERF_MC_UNIQUE_PRIVATE || \
                          DIRTYGEN_PERF_MC_WORKLOAD == DIRTYGEN_PERF_MC_UNIQUE_SHARED)
#define MC_ACCESS_PAGES (MC_ACCESS_UNIQUE ? DIRTYGEN_PERF_MC_ACCESS_OPERATIONS : 1)
#endif
#else
#ifdef DIRTYGEN_PERF_WP_REARM_OPTIMIZED
#error "Standalone MC REPEAT requires legacy rearm"
#endif
extern const uint64_t dirtygen_perf_mc_repeat_operations;
#endif
#endif

struct dirtygen_perf_mc_epoch_hart_result {
  uint64_t abi_version;
  uint64_t status;
  uint64_t done;
  uint64_t hart_id;
  uint64_t sample;
  uint64_t warmup;
  uint64_t repetition;
  uint64_t operations;
  uint64_t cycle_start;
  uint64_t cycle_end;
  uint64_t workload_cycles;
  uint64_t instret_start;
  uint64_t instret_end;
  uint64_t workload_instret;
  uint64_t idx_before;
  uint64_t idx_after;
  uint64_t idx_reset;
  uint64_t hpm_start[4];
  uint64_t hpm_delta[4];
  uint64_t scause;
  uint64_t sepc;
  uint64_t stval;
  uint64_t htval;
  uint64_t hfence_done;
  uint64_t reset_done;
  uint64_t control_errors;
  uint64_t wp_faults;
  uint64_t unique_faults;
  uint64_t duplicate_faults;
  uint64_t pte_transitions;
  uint64_t fault_hfences;
  uint64_t retry_count;
  uint64_t fault_gpa_errors;
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  uint64_t measurement_reserved_fault_sepc_errors;
  uint64_t fault_pte_state_errors;
  uint64_t measurement_reserved_register_errors;
#else
  uint64_t fault_sepc_errors;
  uint64_t fault_pte_errors;
  uint64_t register_errors;
#endif
  uint64_t logger_event_errors;
#ifdef DIRTYGEN_PERF_MC_ACCESS
  struct dirtygen_epoch_metrics local_log;
  uint64_t exit_ready;
  uint64_t reserved_before_join; /* Keep join_begin on its original cache line. */
  uint64_t join_begin;
  uint64_t join_end;
  uint64_t hfence_begin;
  uint64_t hfence_end;
  uint64_t reset_begin;
  uint64_t reset_end;
  uint64_t resume_ack;
  uint64_t reserved[1];
#else
  uint64_t reserved[21];
#endif
};

struct dirtygen_perf_mc_epoch_sample {
  uint64_t sample;
  uint64_t warmup;
  uint64_t repetition;
  uint64_t hart_count;
  uint64_t workload;
  uint64_t harvest_backend;
  uint64_t runtime_mode;
  uint64_t tracked_pages;
  uint64_t total_operations;
  uint64_t distinct_dirty_pages;
  uint64_t max_local_cycles;
  uint64_t hart0_cycle_start;
  uint64_t quiesce_boundary;
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
  uint64_t discover_boundary;
  uint64_t harvest_boundary;
  uint64_t rearm_boundary;
  uint64_t hfence_boundary;
  uint64_t backend_reset_boundary;
  uint64_t resume_boundary;
#endif
  uint64_t quiesce_cycles;
  uint64_t discover_cycles;
  uint64_t normalize_cycles;
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
  uint64_t rearm_cycles;
#else
  uint64_t clear_d_cycles;
#endif
  uint64_t hfence_cycles;
  uint64_t backend_reset_cycles;
  uint64_t resume_cycles;
  uint64_t harvest_cycles;
  uint64_t pause_cycles;
  uint64_t epoch_cycles;
  uint64_t pte_entries_scanned;
  uint64_t raw_log_entries;
  uint64_t committed_log_entries;
  uint64_t canonical_dirty_pages;
  uint64_t missing;
  uint64_t extra;
  uint64_t duplicates;
  uint64_t expected_bitmap[DIRTYGEN_WP_BITMAP_WORDS];
  uint64_t canonical_bitmap[DIRTYGEN_WP_BITMAP_WORDS];
  uint64_t idx_before_total;
  uint64_t idx_after_total;
  uint64_t idx_reset_total;
  uint64_t hfence_acks;
  uint64_t reset_acks;
  uint64_t rearm_pages;
  uint64_t invalid_log_entries;
  uint64_t reserved_bit_errors;
  uint64_t index_errors;
  uint64_t initial_pte_errors;
  uint64_t pte_errors;
  uint64_t data_errors;
  uint64_t control_errors;
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  uint64_t rearm_function_errors;
#else
  uint64_t rearm_errors;
#endif
  uint64_t timing_errors;
  uint64_t sync_errors;
  uint64_t hpm_d_transitions;
  uint64_t hpm_committed_appends;
  uint64_t hpm_pte_cas_attempts;
  uint64_t hpm_cas_retries;
  uint64_t status;
  uint64_t wp_faults;
  uint64_t unique_faults;
  uint64_t duplicate_faults;
  uint64_t pte_transitions;
  uint64_t fault_hfences;
  uint64_t retry_count;
  uint64_t reprotect_pages;
  uint64_t fault_gpa_errors;
#ifdef DIRTYGEN_PERF_WP_MEASUREMENT
  uint64_t measurement_reserved_fault_sepc_errors;
  uint64_t fault_pte_state_errors;
  uint64_t measurement_reserved_register_errors;
#else
  uint64_t fault_sepc_errors;
  uint64_t fault_pte_errors;
  uint64_t register_errors;
#endif
  uint64_t logger_event_errors;
#ifdef DIRTYGEN_PERF_WP_TIMING_V2
#ifdef DIRTYGEN_PERF_MC_ACCESS
  uint64_t rearm_acks;
  uint64_t reserved[54 - 2 * (DIRTYGEN_WP_BITMAP_WORDS - 2)];
#else
  uint64_t reserved[55 - 2 * (DIRTYGEN_WP_BITMAP_WORDS - 2)];
#endif
#else
  uint64_t reserved[61];
#endif
};

#ifdef DIRTYGEN_PERF_MC_ACCESS
struct dirtygen_mc_rearm_record {
  uint64_t begin;
  uint64_t end;
  struct dirtygen_wp_rearm_metrics metrics;
  uint64_t workers;
  uint64_t reserved[2];
};
_Static_assert(sizeof(struct dirtygen_mc_rearm_record) == 64,
               "per-hart rearm record must occupy one cache line");
#ifdef DIRTYGEN_PERF_MC_RANDOM
_Static_assert(sizeof(struct dirtygen_perf_mc_epoch_hart_result) == MC_RANDOM_RESULT_BYTES &&
               DIRTYGEN_EPOCH_RUNS == DIRTYGEN_PERF_MC_RUNS,
               "random epoch and reference must use the same result slots");
#else
_Static_assert(DIRTYGEN_EPOCH_RUNS * (512 + sizeof(struct dirtygen_mc_rearm_record)) <= 4096,
               "per-hart rearm records must fit the result page");
#endif

struct dirtygen_mc_fault_record {
  uint64_t start;
  uint64_t end;
  uint64_t page;
  uint64_t first;
};
_Static_assert(__builtin_offsetof(struct dirtygen_mc_fault_record, start) == 0 &&
               __builtin_offsetof(struct dirtygen_mc_fault_record, end) == 8,
               "trap return stores the two cycle readings at offsets 0 and 8");
#endif

struct dirtygen_perf_mc_wp_trap_frame {
  uint64_t x[32];
};

_Static_assert(sizeof(struct dirtygen_perf_mc_epoch_hart_result) == 512,
               "WP MC hart record must occupy 512 bytes");
_Static_assert(sizeof(struct dirtygen_perf_mc_epoch_sample) == 1024,
               "WP MC summary must occupy 1024 bytes");
_Static_assert(sizeof(struct dirtygen_perf_mc_wp_trap_frame) == 256,
               "WP MC trap frame must occupy 256 bytes");

uint64_t dirtygen_perf_mc_wp_trap_dispatch(
    uint64_t hart, struct dirtygen_perf_mc_wp_trap_frame *frame,
    uint64_t scause, uint64_t sepc, uint64_t stval, uint64_t htval);

#endif
#endif
