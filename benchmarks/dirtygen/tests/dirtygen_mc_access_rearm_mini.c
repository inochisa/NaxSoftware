/* Same HS worker, publication and HFENCE paths as MC ACCESS. No guest or log. */
#include "dirtygen_perf_mc_wp_epoch.c"

const struct dirtygen_perf_mc_selection dirtygen_perf_mc_selection = {
    .hart_count = 2,
};

static volatile uint64_t ready = UINT64_MAX;
static uint64_t bitmap[DIRTYGEN_WP_BITMAP_WORDS];

static uint64_t initial_pte(uint64_t page) {
  /* W and D also serve as canaries on unmarked slots. */
  return ((PERF_MC_TRACKED_DATA >> 12) + page) << 10 | UINT64_C(0x3d7);
}

static uint64_t check_case(uint64_t sample, uint64_t backend, uint64_t dense,
                           uint64_t parallel, uint64_t start, uint64_t clear) {
  const uint64_t mask = backend == DIRTYGEN_WP_BACKEND_DIRTY ? 0x84 : 0x80;
  uint64_t errors = clear <= start || samples[sample].hfence_acks != 2 ||
                    epoch_sync.rearm_count != 2 * parallel ||
                    epoch_sync.pte_generation != 2 * (sample + 1);
  for (uint64_t page = 0; page < DIRTYGEN_WP_TRACKED_PAGES; ++page) {
    uint64_t marked = dense ? page < 128 : page == 8 || page == 15;
    uint64_t expected = initial_pte(page) & ~(marked ? mask : 0);
    errors += first_tracked_pte()[page] != expected;
    errors += dirtygen_wp_bitmap_has(bitmap, page) != marked;
  }
  for (uint64_t h = 0; h < 2; ++h) {
    const struct dirtygen_mc_rearm_record *r = rearm_record(h, sample);
    const struct dirtygen_perf_mc_epoch_hart_result *out = result(h, sample);
    uint64_t pages = parallel ? 64 : h ? 0 : dense ? 128 : 2;
    errors += r->workers != (pages ? 1 + parallel : 0);
    errors += r->metrics.pages != pages || r->metrics.missing_bits;
    errors += out->hfence_done != sample + 1 || out->hfence_end <= out->hfence_begin;
    if (pages)
      errors += r->begin < out->join_end || r->end <= r->begin ||
                r->end > out->hfence_begin;
    else
      errors += r->begin != 0 || r->end != 0;
    if (!h)
      errors += r->begin < start || r->end > clear || clear > out->hfence_begin;
    puts_mc("MC_REARM_MINI_HART");
    field("sample", sample);
    field("hart", h);
    field("pages", r->metrics.pages);
    field("errors", r->metrics.missing_bits);
    if (pages)
      field("local_rearm_cycles", r->end - r->begin);
    else
      status_field("local_rearm_cycles", "NOT_APPLICABLE");
    field("sync_wait_cycles", out->hfence_begin - (pages ? r->end : out->join_end));
    field("hfence_cycles", out->hfence_end - out->hfence_begin);
    putc_mc('\n');
  }
  puts_mc("MC_REARM_MINI_CASE");
  field("sample", sample);
  status_field("backend", backend ? "SHDLT" : "WP_DIRTY");
  status_field("mode", !dense ? "FALLBACK" : parallel ? "PARALLEL" : "SERIAL");
  field("rearm_cycles", clear - start);
  field("rearm_acks", epoch_sync.rearm_count);
  field("hfence_acks", samples[sample].hfence_acks);
  field("errors", errors);
  putc_mc('\n');
  return errors;
}

uint64_t dirtygen_mc_rearm_mini(uint64_t hart) {
  uint64_t errors = 0;
  zero_words(PERF_MC_RESULT_PAGE(hart), 512);
  if (hart == 0) {
    zero_words(PERF_MC_SHARED_CONTROL, 512);
    zero_words((uintptr_t)&epoch_sync, sizeof(epoch_sync) / 8);
    terminal_decision = 0;
    release_store(&ready, 1);
  } else {
    wait_for(&ready, 1);
  }
  for (uint64_t s = 0; s < 6; ++s) {
    uint64_t backend = s >= 3;
    uint64_t dense = s != 0 && s != 3;
    uint64_t parallel = s == 2 || s == 4;
    if (hart == 0) {
      dirtygen_wp_zero_bitmap(bitmap);
      bitmap[0] = dense ? UINT64_MAX : 0x8100;
      bitmap[1] = dense ? UINT64_MAX : 0;
      for (uint64_t i = 0; i < DIRTYGEN_WP_TRACKED_PAGES; ++i)
        first_tracked_pte()[i] = initial_pte(i);
    }
    hs_barrier();
    struct dirtygen_perf_mc_epoch_hart_result *out = result(hart, s);
    local_stamp(&out->join_end);
    uint64_t start = hart == 0 ? read_cycle_ordered() : 0;
    uint64_t clear = 0, hfence = 0;
    /* Only the two dense controls restrict the number of workers. */
    rearm_workers(hart, s, bitmap, backend, dense && !parallel ? 1 : 2);
    publish_and_hfence(hart, s, out, &samples[s], &clear, &hfence);
    if (hart == 0)
      errors += check_case(s, backend, dense, parallel, start, clear);
  }
  if (hart == 0) {
    puts_mc("MC_REARM_MINI_END");
    field("errors", errors);
    putc_mc('\n');
    release_store(&terminal_decision, errors ? 2 : 1);
  } else {
    while (acquire_load(&terminal_decision) == 0) {}
  }
  return acquire_load(&terminal_decision) == 1;
}
