# WP_DIRTY versus SHDLT dirty-epoch final report

Recorded: 2026-09-22 (Asia/Shanghai)

Status: **PASS**. The ABI-v2 architecture campaign completed all 68 primary
fresh processes, 408 raw samples, 340 measured samples, 34 backend/block
groups and 170 per-repetition WP_DIRTY/SHDLT pairings. It also produced 170
`REFERENCE_ONLY` comparisons against the separately frozen NO_TRACKING
runtime. The Stage-11 architecture/RVLS smoke independently passed 24
processes, 144 raw samples, 60 formal backend pairings and 12 cross-mode
backend-signature checks.

Performance sign is not a correctness condition. The numbers below describe
this VexiiRiscv configuration, firmware and memory model; they are not ISA
thresholds.

## Evidence layers

The final verdict keeps the evidence scopes separate:

- Stages 2--8 established the real write-protect fault path, strict PTE-state
  oracle, canonical bitmap and duplicate accounting, common set-bit rearm,
  SHDLT log/lifecycle validation and Timing Contract v2. The final v2 timing
  gate contains 16 sources and 96 samples. Earlier Stage-2/4/5/6 gates remain
  historical artifacts and were not relabelled as Stage-11 measurements.
- Stage 9 produced an independent 17-source, 102-sample NO_TRACKING runtime
  reference. All 17 historical B0 candidates remain rejected because their
  guest contracts are not byte-identical to ABI v2.
- Stage 10's E0 `single UNIQUE/1` canary passed 2 sources, 12 raw samples, 10
  measured samples and 5 formal pairings. It was rechecked offline and was not
  imported into the full campaign.
- Stage 11's successful RVLS smoke is
  `stage11-rvls-smoke-v1-20260920-retry2`: 24 sources, 144 raw samples, 120
  measured samples, 60 formal pairings, 12 architecture/RVLS backend checks
  and 30 architecture-only NO_TRACKING references. RVLS trace checking found
  no mismatch, open lifecycle or final-drain residue.
- The full Stage-11 architecture campaign is
  `stage11-full-architecture-v1-20260920`: 68 sources, 408 raw samples, 340
  measured samples, 34 groups, 170 formal pairings and 170 NO_TRACKING
  references. Primary trace was intentionally disabled; its lifecycle status
  is `NOT_COLLECTED`, not a synthetic PASS.

## Tested implementation and provenance

All 68 performance sources record the same tested revisions and source
fingerprint:

| Repository | Tested working HEAD |
|---|---|
| VexiiRiscv | `1f29cf11971232d967fb8eb5bd47b3d17590ba1c` |
| NaxSoftware | `5de51466300ded17a40dbeb516c1f9a16d79bc97` |
| Spike | `3bb8c37b3a9f0d690fe9726ff942feb4ef0773ae` |
| RVLS | `bf8d5fb95eab316d129f5f45c6f0a499eb0c8a87` |

The tested dirtygen source fingerprint is
`7bf9839302d1e41650966253d06ae33ec0adcbf5d4a093fc270478c2a8797d34`
over 180 files. The complete ignored manifest records every source's ELF,
guest window, timed window, configuration and command hash.

The final aggregate was produced after comparison-only fix `f84e0df`.
That commit does not alter firmware, an ELF, a CPU configuration or any
sample. It fixes cross-reboot ordering validation by using RFC3339 wall time
across Linux boots while retaining monotonic ordering inside a boot. The
evidence commit is the commit containing this report, with subject
`Record WP-vs-SHDLT dirty epoch results`; its hash is reported externally to
avoid a self-referential file hash.

The top-level index intentionally remains at NaxSoftware `539e82c`, Spike
`6bd1623d` and RVLS `b26582b`; no gitlink was updated. A clean top-level
checkout therefore needs the tested submodule revisions supplied separately.

The campaign used architecture mode, seed 2, DBus ready factor 1.01, zero
memory latency, a two-billion-cycle simulation limit and a 7,200-second host
timeout. Each source has one warmup and five measured samples. Backend pairs
are serial; E0 is WP then SHDLT, E1 is SHDLT then WP. The campaign began at
2026-09-20 18:33:28 +08:00 and its final source finished at
2026-09-22 11:33:05 +08:00.

## Correctness verdict

Every primary sample passed the strict ABI-v2 parser and firmware oracles:

- canonical and expected dirty bitmaps match;
- PTE, data, logger, rearm, timing and synchronization errors are zero;
- WP faults use the real trap path, never activate the SHDLT logger and
  preserve the strict clean/dirty PTE-state contract;
- SHDLT accepts only valid committed entries in `[0, INDEX)`;
- common rearm visits exactly the canonical set, preserves full non-target PTE
  state and is followed by every participating hart's local `HFENCE.GVMA`;
- backend reset and resume acknowledgements are complete;
- paired backends have the same guest/timed windows, address layout, CPU
  configuration and canonical functional signature.

For private and UNIQUE workloads, WP reports exactly one first fault per dirty
page and no duplicate. Shared `SAME_PTE` deliberately exposes stale local
translations: H2 has a median 2 faults per canonical page and duplicate ratio
0.5; H4 has 4 faults and duplicate ratio 0.75. Those duplicates are legal,
locally fenced, and do not create extra canonical pages.

## Performance result

Each row is the median of the ten E0+E1 measured pairings for that selection.
`runtime gain`, `pause gain` and `epoch gain` are `WP - SHDLT`, so a positive
number favors SHDLT. NO_TRACKING covers guest workload only and is never used
as a third epoch backend or a PASS condition.

| Profile/config | Dirty pages | NO_TRACKING workload | WP workload | SHDLT workload | WP pause | SHDLT pause | WP epoch | SHDLT epoch | Epoch gain | Speedup |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| single UNIQUE/1 | 1 | 141 | 1,358 | 170 | 1,879 | 2,405 | 3,238 | 2,575 | 662 | 1.257x |
| single UNIQUE/8 | 8 | 827 | 8,834 | 1,059 | 3,482 | 5,259 | 12,316 | 6,318 | 5,999 | 1.950x |
| single UNIQUE/32 | 32 | 3,179 | 34,120 | 3,791 | 15,767 | 21,836 | 49,887 | 25,627 | 24,262 | 1.947x |
| single UNIQUE/128 | 128 | 12,601 | 135,588 | 14,723 | 94,863 | 118,041 | 230,451 | 132,764 | 97,688 | 1.736x |
| single REPEAT/1 | 1 | 120 | 1,322 | 149 | 1,882 | 2,406 | 3,204 | 2,555 | 651 | 1.255x |
| single REPEAT/8 | 1 | 260 | 1,462 | 289 | 1,879 | 2,403 | 3,341 | 2,692 | 649 | 1.241x |
| single REPEAT/128 | 1 | 2,660 | 3,862 | 2,689 | 1,882 | 2,407 | 5,744 | 5,096 | 648 | 1.127x |
| single REPEAT/4096 | 1 | 82,020 | 83,222 | 82,049 | 1,882 | 2,407 | 85,104 | 84,456 | 648 | 1.008x |
| MC H1 PRIVATE_STRONG | 128 | 12,746 | 134,000 | 15,063 | 93,410 | 121,112 | 227,404 | 136,190 | 91,265 | 1.670x |
| MC H2 PRIVATE_STRONG | 128 | 8,231 | 73,499 | 9,309 | 94,815 | 123,136 | 168,350 | 132,386 | 35,880 | 1.271x |
| MC H4 PRIVATE_STRONG | 128 | 5,185 | 38,506 | 5,745 | 95,728 | 124,627 | 134,109 | 130,320 | 3,676 | 1.028x |
| MC H1 PRIVATE_WEAK | 32 | 3,212 | 34,112 | 3,870 | 16,328 | 23,632 | 50,440 | 27,502 | 22,928 | 1.834x |
| MC H2 PRIVATE_WEAK | 64 | 4,114 | 37,220 | 4,749 | 49,317 | 63,817 | 86,488 | 68,566 | 17,990 | 1.263x |
| MC H4 PRIVATE_WEAK | 128 | 5,120 | 38,415 | 5,781 | 95,683 | 124,612 | 134,165 | 130,505 | 3,571 | 1.027x |
| MC H1 SAME_PTE | 1 | 128 | 1,377 | 172 | 3,093 | 3,751 | 4,470 | 3,923 | 540 | 1.138x |
| MC H2 SAME_PTE | 1 | 178 | 1,620 | 249 | 4,007 | 4,848 | 5,628 | 5,099 | 529 | 1.104x |
| MC H4 SAME_PTE | 1 | 199 | 1,820 | 280 | 5,020 | 5,902 | 6,832 | 6,195 | 656 | 1.103x |

The full JSON comparison retains median, min, max, MAD and inclusive IQR for
each metric; the table does not substitute differences of independent
medians for the required per-repetition differences.

The main observations are:

- SHDLT reduces guest workload cost relative to fault-driven WP for every
  selection. For dense UNIQUE and PRIVATE workloads, WP services one fault per
  dirty page, whereas SHDLT stays close to the NO_TRACKING runtime.
- SHDLT has a larger pause in every selection (negative `pause gain`, about
  0.52k to 28.94k cycles), but its workload saving is larger in all 17 tested
  configurations, so every median epoch gain is positive.
- Dense UNIQUE/8 and UNIQUE/32 reach about 1.95x epoch speedup; UNIQUE/128 is
  1.736x. Sparse REPEAT keeps an approximately 1,173-cycle workload advantage,
  but REPEAT/4096 amortizes it to a 1.008x end-to-end speedup.
- PRIVATE_STRONG/WEAK scaling reduces the margin at H4 to about 2.7--2.8%.
  This is an implementation observation dominated by the common pause and
  synchronization cost, not an architecture guarantee.
- SAME_PTE remains favorable at H1/H2/H4 despite legal duplicate WP faults.
  Neither correctness nor performance assumes a fixed CAS winner.

## Preserved interruptions and tool failure

No historical failure was rewritten or deleted:

- the first two Stage-11 smoke directories remain incomplete/failed after
  operator interruptions; the fresh `retry2` campaign is the successful
  24-source smoke used here;
- the full campaign was intentionally frozen with 31/34 pairs complete. Two
  in-flight H4 pairs were killed on operator request. Their partial attempt-1
  artifacts remain outside the active source set; each complete pair was
  rerun from both backends as attempt 2, and the final H4 SAME_PTE pair then
  completed normally;
- after all 34 pairs passed, the first aggregate attempt falsely reported
  `E1 started before the global E0 barrier`. The host had rebooted between
  blocks, so incomparable `CLOCK_MONOTONIC` domains differed by about 50,053
  seconds. Recorded wall time proves the actual barrier: E0 ended at
  2026-09-21 14:23:03.473 +08:00 and E1 began at
  2026-09-21 14:23:04.110 +08:00. The failed manifest is preserved with hash
  `5c30616e...`; fix `f84e0df` added boot-domain-aware validation, and the same
  68 sources then passed strict offline reparse and aggregation.

No TestBench source was silently retried because of a functional failure, and
no diagnostic trace replay was needed for the successful full architecture
campaign.

## Final regression and artifact closure

| Check | Result |
|---|---|
| dirtygen Python tests | 339/339 PASS |
| legacy epoch host-C | PASS |
| WP common-rearm host-C | PASS |
| WP timing host-C | PASS |
| ABI-v2 static ELF audit | 34/34 PASS |
| NO_TRACKING static ELF audit | 17/17 PASS; 17/17 old B0 rejected |
| WP ABI-v1 ELF hashes | 34/34 unchanged |
| old epoch ELF hashes | 34/34 unchanged |
| old performance ELF hashes | 54/54 unchanged |
| Phase-1 protected files | 61/61 unchanged |
| frozen RTL manifest | 43/43 unchanged |
| top-level gitlinks | unchanged |

The ignored full-campaign manifest SHA-256 is
`348c54b51eaddcd22f83074da9f067f92fc89ea10fa4c718abe5d50bb5768291`;
comparison JSON is
`f0aaca442a55c47d6f5db8c324d2a827f997bcf82ae167eed2e15a03d696e460`;
comparison CSV is
`9b2b8f93874c64dacd0da86331f2747b20579662b483fb3893b924a5e2757469`.
Machine-readable provenance and medians are in the adjacent versioned
`audit/` JSON files.

## Boundary

This stage did not run the full RVLS matrix, Linux/KVM, FPGA, parallel PTE
scan, FORCED_CAS or another ISA-extension experiment. It did not modify WP or
SHDLT firmware, VexiiRiscv RTL, Spike, RVLS, the SHDLT draft, old reports or
top-level gitlinks.
