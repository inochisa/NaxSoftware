# SHDLT dirty-epoch Phase 5 report

Recorded: 2026-09-16 (Asia/Shanghai)

Status: **PASS**. The resource-safe architecture campaign completed all 68
fresh processes, 408 raw samples, 340 measured samples and 170 per-repetition
backend pairings. All 34 backend/block groups passed. No Phase-5 diagnostic
trace replay was triggered.

This report compares the existing serial 128-PTE dirty scan with SHDLT logging
over a complete dirty epoch: guest workload, quiesce, discovery, normalization,
rearm, local `HFENCE.GVMA`, backend reset and resume. Performance sign is not a
functional PASS criterion.

## Tested tree and execution

The successful campaign is
`epoch-phase5-full-j3-t10800-20260915`. It ran from
2026-09-15 13:12 to 2026-09-16 18:40 with an operator-requested pause between
the two active periods. The scheduler used at most three pair workers, a
10,800-second host timeout per source, seed 2, DBus ready factor 1.01, zero
memory latency and a two-billion-cycle simulation limit. Each source contains
one warmup and five measured samples. E0 runs scan then log; E1 runs log then
scan. Blocks and each backend pair remain serial.

The actual tested repositories were:

| Repository | Tested working HEAD |
|---|---|
| VexiiRiscv | `1f29cf11971232d967fb8eb5bd47b3d17590ba1c` |
| NaxSoftware | `436c12b00c3e0b2b27774e33f7eb4bb406f22360` plus the four dirty launch-control files recorded in the inputs JSON |
| Spike | `3bb8c37b3a9f0d690fe9726ff942feb4ef0773ae` |
| RVLS | `bf8d5fb95eab316d129f5f45c6f0a499eb0c8a87` |

The complete tested source fingerprint is
`0d9625b93cad3155057e8f183ab52ac779af5a6ed12d41fbcb604852139f6ab0`.
The four launch-control files were subsequently committed without content
changes as `fa09fa3054a89213869bcadb6e29cf8b11727b37`.

The top-level index was intentionally not updated and still records
NaxSoftware `539e82c`, Spike `6bd1623d` and RVLS `b26582b`. A clean checkout at
those gitlinks therefore does not reproduce the tested implementation until
the working submodule revisions are supplied.

## Functional verdict

All samples satisfied the firmware and comparison oracles:

- canonical dirty bitmap equals the workload-derived expected bitmap;
- missing, extra, PTE, data, rearm, timing and synchronization errors are zero;
- scan reads exactly 128 PTEs per sample, with INDEX and logger counts zero;
- log consumes only valid entries in `[0, INDEX)` and resets INDEX correctly;
- SAME_PTE discovers exactly one page;
- every participating hart acknowledges its local `HFENCE.GVMA` and backend
  reset;
- paired backends have matching workload code/timed windows, CPU configuration,
  functional signatures and retired-instruction counts.

The primary campaign intentionally used `trace=disabled`. Its trace status is
therefore `NOT_COLLECTED`, not a fabricated lifecycle PASS. Physical PTE CAS,
MMU-store and logger lifecycle behavior remains covered by the Phase-3 RVLS
smoke and the Phase-4 trace-enabled H4 diagnostic.

## Performance result

The table reports the combined median of ten measured pairings per selection.
`runtime overhead` is `log workload - scan workload`; `harvest saving` is
`scan harvest - log harvest`; `net gain` is `scan epoch - log epoch`. Positive
saving/gain favors SHDLT logging. Speedup is `scan epoch / log epoch`.

| Profile | Harts | Workload | Dirty pages | Runtime overhead | Harvest saving | Net epoch gain | Epoch speedup |
|---|---:|---|---:|---:|---:|---:|---:|
| single | 1 | REPEAT/1 | 1 | 22 | 10,531 | 10,491 | 1.868x |
| single | 1 | REPEAT/8 | 1 | 22 | 10,531 | 10,491 | 1.859x |
| single | 1 | REPEAT/128 | 1 | 22 | 10,531 | 10,490 | 1.717x |
| single | 1 | REPEAT/4096 | 1 | 22 | 10,531 | 10,490 | 1.112x |
| single | 1 | UNIQUE/1 | 1 | 22 | 10,531 | 10,493 | 1.867x |
| single | 1 | UNIQUE/8 | 8 | 176 | 9,278 | 9,084 | 1.595x |
| single | 1 | UNIQUE/32 | 32 | 389 | 5,034 | 4,629 | 1.179x |
| single | 1 | UNIQUE/128 | 128 | 1,241 | -11,990 | -13,249 | 0.805x |
| MC | 1 | PRIVATE_STRONG | 128 | 1,241 | -12,806 | -14,059 | 0.804x |
| MC | 2 | PRIVATE_STRONG | 128 | 885 | -12,135 | -13,008 | 0.805x |
| MC | 4 | PRIVATE_STRONG | 128 | 721 | -11,003 | -11,865 | 0.813x |
| MC | 1 | PRIVATE_WEAK | 32 | 389 | 4,972 | 4,576 | 1.162x |
| MC | 2 | PRIVATE_WEAK | 64 | 509 | -534 | -1,039 | 0.974x |
| MC | 4 | PRIVATE_WEAK | 128 | 677 | -11,165 | -11,707 | 0.815x |
| MC | 1 | SAME_PTE | 1 | 22 | 10,693 | 10,660 | 1.764x |
| MC | 2 | SAME_PTE | 1 | 63 | 10,756 | 10,664 | 1.710x |
| MC | 4 | SAME_PTE | 1 | 77 | 10,498 | 10,449 | 1.646x |

The main observations are:

- A one-page dirty set saves approximately 10.45k--10.66k epoch cycles. The
  result remains positive for UNIQUE/8 and UNIQUE/32.
- PRIVATE_WEAK H2, with 64 dirty pages, is already just beyond the observed
  crossover: log loses 1,039 cycles. All 128-page cases lose about
  11.7k--14.1k cycles.
- REPEAT/4096 still removes about 10.49k fixed epoch cycles, but its much longer
  workload reduces end-to-end speedup to 1.112x.
- SAME_PTE does not require a fixed winning hart or CAS count. Its one-page
  canonical set benefits at every hart count, while synchronization and
  workload overhead reduce speedup from 1.764x at H1 to 1.646x at H4.
- E0 and E1 summary documents are byte-for-byte equivalent after removing only
  the block label. No backend launch-order effect is visible in these data.

These crossover values describe this VexiiRiscv configuration and its serial
128-entry scan. They are not architectural thresholds and must not be used as
SHDLT correctness criteria.

## Preserved history

Phase 3 completed the intended 18-process smoke after restarting the six
sources deferred by a host timeout: 108 raw samples, 90 measured samples and 45
paired measurements. Its architecture and RVLS pairs passed with zero RVLS
mismatch, unclosed lifecycle or final-drain residual.

The Phase-4 four-worker campaign remains recorded as failed. Its three H4 scan
timeouts were replayed independently: PRIVATE_STRONG passed with trace, and
PRIVATE_WEAK and SAME_PTE passed without trace. This established host resource
contention rather than a firmware deadlock.

The first Phase-5 attempt is also retained as failed. It exposed an H1 MC HPM
configuration assumption and was repaired by NaxSoftware commit `436c12b`.
The next campaign reached E1 H4 SAME_PTE scan but exceeded its 7,200-second
host timeout under contention. The identical scan ELF
`e7fbb2a510297f6ac34ceade30321d4ebe3ab371997b5292234993086abdcabc`
then passed alone in 3,246 seconds. The final campaign used a 10,800-second
timeout and completed at three workers without any timeout.

None of these historical failures is rewritten as a PASS; the final result is
a fresh 68-source campaign.

## Regression protection

Final non-simulation regressions passed:

| Check | Result |
|---|---|
| dirtygen Python unit tests | 222/222 PASS |
| common epoch host C test | PASS |
| Phase-1 protected files | 61/61 hashes unchanged |
| frozen RTL manifest | 43/43 entries unchanged |
| old single-hart performance ELF rebuild | 14/14 byte-identical |
| old multi-hart performance ELF rebuild | 40/40 byte-identical |
| top-level gitlinks | unchanged |

The full campaign evidence remains in the ignored directory
`benchmarks/dirtygen/build/campaign/dirtygen-epoch-phase5/epoch-phase5-full-j3-t10800-20260915/`.
The manifest SHA-256 is
`f0d153ce7283312358cd36fbd097f70c0820ecb5fa237d9e2dbfb6e44317812f`;
the complete comparison SHA-256 is
`9c45c486f3afbd973d7280d8137c019505e7b8ab86a0459437544dfa14416778`;
the summary SHA-256 is
`5e510901c155820a4342262e05b7cdeda11cf6764a2b4a9e11f690d01f98c42a`.

Machine-readable provenance and embedded medians are in
`audit/shdlt_dirtygen_epoch_phase5_inputs.json` and
`audit/shdlt_dirtygen_epoch_phase5_results.json`.

## Boundary

This phase did not run the full RVLS matrix, a parallel PTE scan, Linux/KVM,
FPGA or unrelated ISA-extension experiments. It did not modify epoch firmware,
RTL, Spike or RVLS, and it did not update the top-level gitlinks.
