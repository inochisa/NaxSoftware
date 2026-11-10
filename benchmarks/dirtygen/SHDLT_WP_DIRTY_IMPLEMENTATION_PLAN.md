# SHDLT WP_DIRTY baseline implementation plan

Recorded: 2026-09-17 (Asia/Shanghai)

Status: **PLAN ONLY — no implementation or TestBench process has been started.**

This is the runtime checklist for replacing `PTE_SCAN_SERIAL` as the formal
no-SHDLT dirty-logging baseline. It is based on the supplied WP_DIRTY prompt,
the completed Phase 1--6 evidence, and the current source layout at:

| Repository | Work HEAD |
|---|---|
| VexiiRiscv | `1f29cf11971232d967fb8eb5bd47b3d17590ba1c` |
| NaxSoftware | `6457c6baa3be20e1cc38d87d34b0b49d95f533d9` |
| Spike | `3bb8c37b3a9f0d690fe9726ff942feb4ef0773ae` |
| RVLS | `bf8d5fb95eab316d129f5f45c6f0a499eb0c8a87` |

The top-level gitlinks remain unchanged and will not be updated by this work.

## 1. Fixed decisions

- [ ] Stop all `PTE_SCAN_PARALLEL`, scan-scaling, scan-crossover, and scanner-
  optimization work.
- [ ] Retain the old `PTE_SCAN_SERIAL` source, ELF evidence, campaign outputs,
  Phase 5/6 reports, JSON/CSV, and recorded hashes unchanged.
- [ ] Label it only as a historical/exploratory Svadu D-bit scan experiment;
  do not use it as the paper's primary dirty-logging baseline.
- [ ] Make `WP_DIRTY` the formal no-SHDLT dirty-logging baseline.
- [ ] Compare `WP_DIRTY` directly with `SHDLT`; use `NO_TRACKING` only as a
  plain guest-runtime reference.
- [ ] Keep B0--B3 only for SHDLT microarchitectural decomposition.
- [ ] Do not modify SHDLT RTL, SHDLT draft, Spike/RVLS SHDLT replay, buffer-
  boundary tests, historical reports, or top-level gitlinks.
- [ ] Do not commit build products, ELF files, consoles, traces, generated
  comparisons, or campaign directories.

Any README change will be limited to this statement:

```text
PTE_SCAN_SERIAL is a historical exploratory Svadu D-bit scan baseline.
It is not the primary no-SHDLT dirty-logging baseline.
```

Original reports and result documents will not be edited to add that label.

## 2. Baseline freeze before implementation

- [ ] Record the four work HEADs, three top-level gitlinks, dirty files, tool
  versions, and the local ISA/SBI/SHDLT hashes.
- [ ] Reuse the Phase 6 list of 61 protected files and the 43-entry legacy ELF
  manifest.
- [ ] Freeze all 34 old epoch ELF fingerprints and both old epoch parsers.
- [ ] Freeze the 54 older performance ELF hashes.
- [ ] Freeze the Phase 5 manifest, comparison, summary, and Phase 6 audit
  hashes.
- [ ] Build new artifacts only in separate `build/` paths; never overwrite an
  old epoch artifact.
- [ ] After every source/tool milestone, verify old target rebuilds remain
  byte-identical. Any drift is a stop condition.

The current complete audit handoff is
`SHDLT_COMPLETE_AUDIT_HANDOFF.md`; it is context, not a campaign input.

## 3. Independent build profile and ABI

The existing epoch ABI v1 encodes:

```text
0 = PTE_SCAN_SERIAL
1 = SHDLT_LOG
```

It must remain frozen. The WP comparison will use a new magic, UART prefix,
parser schema, ELF name, and output directory. Proposed names are:

```text
targets:
    perf-wp-epoch
    perf-mc-wp-epoch

ELFs:
    build/perf-wp-epoch-v1-.../dirtygen_perf_wp_epoch.elf
    build/perf-mc-wp-epoch-v1-.../dirtygen_perf_mc_wp_epoch.elf

UART prefixes:
    SHDLT_DIRTYGEN_WP_EPOCH_*
    SHDLT_DIRTYGEN_WP_MC_EPOCH_*

new ABI backend IDs:
    0 = WP_DIRTY
    1 = SHDLT
```

This profile will reuse the existing startup, page-table layout, guest workload
assembly, barriers, timing helpers, and bare-metal runtime through compile-time
selection. It will not create a second runtime or alter the old macro paths.

The new result ABI will record, at minimum:

```text
ABI/profile/workload/backend/hart count/sample identity
tracked pages / expected dirty pages / operations
workload cycles / workload instret
quiesce / harvest / rearm / hfence / backend-reset / resume
pause / epoch cycles
WP total, unique, and duplicate faults
per-hart WP faults
WP PTE state transitions and local HFENCE count
SHDLT raw/committed/duplicate/invalid log entries
INDEX before/frozen/reset values
canonical and expected bitmap
missing / extra / PTE / data / timing / synchronization errors
per-hart HFENCE and reset acknowledgment
trap scause/sepc/stval/htval diagnostics
```

The parser must reject the old epoch ABI and vice versa.

## 4. Real WP fault path

### 4.1 Initial PTE state

The same 128-page tracked region and GPA/PTE/data layout will be used by both
backends. Nontracked code, stack, control, page-table alias, bitmap, result, and
logger regions remain writable and D=1.

Backend-specific tracked leaf state is:

```text
WP_DIRTY: W=0, D=0, A=1, valid readable leaf
SHDLT:    W=1, D=0, A=1, valid writable leaf, logger enabled
```

`WP_DIRTY` must receive a real store/AMO guest-page fault (`scause=23`) on the
first store. No artificial delay, fixed cycle charge, oracle-generated event,
PTE scan, or Svadu D transition may substitute for that fault.

### 4.2 Transparent HS trap entry

The current performance trap entries terminate a guest sample at ECALL and do
not preserve a resumable guest context. The WP profile therefore needs a
profile-specific resumable path:

- [ ] Allocate a dedicated HS trap stack per active hart and initialize
  `sscratch` before entering VS.
- [ ] On trap, switch to that stack before using guest registers.
- [ ] Save and restore every guest integer register that the assembly/C helper
  may clobber, including guest `sp`, `ra`, `tp`, temporaries, arguments, and
  saved registers.
- [ ] Do not alter the faulting `sepc`; `sret` must retry the original store.
- [ ] Retain the existing terminal ECALL path for end-of-workload collection.
- [ ] Route all unrecognized traps to the existing hard-failure path with full
  scause/sepc/stval/htval evidence.

The timed workload interval naturally continues while HS handles and returns
from the fault. Therefore its cycle and instret values include trap entry, the
handler, PTE update, local HFENCE, return, and successful store retry.

### 4.3 Fault validation and GPA decoding

The handler will accept a trap only when all of these hold:

- [ ] `scause` is store/AMO guest-page fault 23.
- [ ] `sepc` is one of the actual guest workload store instructions.
- [ ] `htval << 2`, page-aligned, identifies a page in the tracked GPA range.
- [ ] The selected entry is the expected valid G-stage leaf with the expected
  PPN and non-WP bits.
- [ ] The entry is either `W=0,D=0` for the first handler or `W=1,D=1` for a
  legal duplicate fault using a stale W=0 translation.

The exact `htval` and guest-page-fault rules will be rechecked against the
frozen local Hypervisor specification before encoding the oracle. `stval` and
`htval` outside the specified hard fields will remain diagnostic.

### 4.4 Atomic bitmap and PTE update

Multiple harts can fault on one shared PTE. The handler will not use a plain
read/modify/write sequence.

- [ ] Set the live canonical bitmap bit with atomic OR.
- [ ] Set PTE W and D together using one naturally aligned atomic OR of the
  exact `PTE_W | PTE_D` bits, preserving PPN, V/R/X/U/G/A, RSW, PBMT/NAPOT,
  and all other fields.
- [ ] Count `wp_pte_updates` only when the returned old PTE lacked the final
  W=1,D=1 state; separately retain total fault count.
- [ ] Release-publish the PTE update.
- [ ] Execute a GPA-directed local `HFENCE.GVMA` on the faulting hart.
- [ ] Restore the guest context and `sret` to the unchanged `sepc`.

The disassembly checker must prove the atomic PTE operation, release ordering,
GPA-directed local HFENCE, unchanged retry PC, and full register restore.

### 4.5 Runtime versus epoch HFENCE semantics

Two different software updates must not be conflated:

1. **Runtime W=0 to W=1 permission relaxation:** the handler release-publishes
   and fences the faulting hart. A remote hart may legally retain W=0 and take
   a duplicate fault; its own handler then fences that hart. A synchronous
   all-hart barrier inside the fault handler would risk deadlock and would
   suppress the duplicate-fault behavior the test must measure.
2. **Epoch W=1 to W=0 re-protection:** all workload harts are quiesced. Hart 0
   updates PTEs, release-publishes, every relevant hart acquire-observes and
   executes local `HFENCE.GVMA`, and all acknowledge before resume.

This distinction is required by the prompt's duplicate-fault model and the
standard allowance for stale translations after a permission relaxation.
It must be documented in the final report.

## 5. Canonical bitmap and duplicate accounting

The WP live bitmap is produced only by accepted faults. The expected workload
bitmap is not visible to the handler.

At quiesce, hart 0 snapshots the live bitmap into the sample's canonical
bitmap. It then computes:

```text
wp_faults             = sum(per_hart_wp_faults)
wp_unique_dirty_pages = popcount(canonical bitmap)
wp_duplicate_faults   = wp_faults - wp_unique_dirty_pages
duplicate_fault_ratio = duplicate_faults / wp_faults, or null when zero
```

Hard checks include:

- [ ] `wp_faults >= wp_unique_dirty_pages`.
- [ ] Single-hart UNIQUE/REPEAT has exactly one first fault per unique page and
  no fault after that page is locally writable in the same epoch.
- [ ] Multi-hart shared pages may have duplicates, without a fixed winner or
  fixed hart order.
- [ ] Canonical bitmap equals an independently generated expected bitmap only
  after discovery is complete.
- [ ] No PTE scan contributes to WP discovery or the WP canonical bitmap.

## 6. Common dirty-page rearm

The old epoch `dirtygen_epoch_rearm_from_bitmap()` iterates all 128 page
numbers and is part of frozen ABI-v1 ELF files. It will not be changed.

The new profile will add one shared production rearm implementation used by
both WP and SHDLT. It will walk set bits in the canonical bitmap and touch only
those PTEs:

```text
for each set bit:
    read full PTE
    verify expected pre-rearm state
    apply backend clear mask
    write/read back full PTE
```

Backend clear masks are:

```text
WP_DIRTY: clear W and D
SHDLT:    clear D only; retain W
```

The function preserves every other PTE bit. It receives the discovered
canonical bitmap, never the expected bitmap. Host tests will verify sparse
bits, word boundaries, shared PTEs, full 128-page sets, preservation of every
unrelated PTE bit, and no access to unmarked PTEs.

The common epoch flow is:

```text
identical guest workload
    -> all harts quiesce
    -> backend discovery/canonical snapshot
    -> common set-bit rearm
    -> hart 0 release-publishes PTE changes
    -> every participating hart acquire + local HFENCE.GVMA
    -> completion barrier
    -> backend reset and live-bitmap clear
    -> resume barrier
```

The retained sample canonical bitmap is not cleared; only the live next-epoch
state is reset.

## 7. SHDLT side of the new comparison

SHDLT functional semantics remain unchanged:

```text
D=0, W=1, logger enabled
guest store
    -> physical logger attempt
    -> conditional full-PTE update
    -> valid log/INDEX increment only on success
```

At quiesce:

- [ ] Freeze every local logger.
- [ ] Copy only each hart's `[0, INDEX)` range.
- [ ] Validate raw reserved bits before GPA extraction.
- [ ] Construct the canonical bitmap from valid entries only.
- [ ] Exclude superseded physical tail entries.
- [ ] Call the same set-bit rearm/publication/HFENCE/resume implementation as
  WP.
- [ ] Reset INDEX and re-enable the logger only after rearm synchronization.

No SHDLT RTL, Spike/RVLS replay, logger lifecycle, or buffer-boundary behavior
will be changed for this comparison.

## 8. Timing contract

The existing guest payload and store loop bytes must match between WP and
SHDLT. The WP runtime measurement intentionally includes real fault handling.

The new ABI uses:

```text
workload_cycles
quiesce_cycles
harvest_cycles
rearm_cycles
hfence_cycles
backend_reset_cycles
resume_cycles
pause_cycles
epoch_cycles
```

Definitions:

```text
pause = quiesce + harvest + rearm + hfence + backend_reset + resume
epoch = workload + pause
```

For WP, harvest snapshots/counts the already-built bitmap. For SHDLT, harvest
copies/validates `[0, INDEX)` and builds the bitmap. Rearm is separated from
harvest in both backends.

Phase boundaries use ordered cycle reads on hart 0; absolute cycle values from
different harts are never subtracted. The multi-hart workload value remains
the maximum local delta.

The guest payload hash and static guest instruction contract must match across
backends. Total measured `instret` is **not required to match**, because the WP
window legitimately retires HS handler instructions. The comparison records
the difference instead of rejecting it.

Per-fault cycle CSR instrumentation will not be added to the primary
performance image because those reads would perturb the baseline. If later
needed for diagnosis, it must use a separate diagnostic build and must not be
mixed with performance samples.

## 9. NO_TRACKING reference

Before adding any new no-tracking code:

- [ ] Check whether existing B0 single/MC artifacts use the identical guest
  payload, operands, hart count, PTE/GPA/data layout, CPU configuration, and
  timed-window definition needed by the new profile.
- [ ] If they match, import their versioned runtime samples as the
  `NO_TRACKING` reference and record their original provenance.
- [ ] Do not assign pause/epoch metrics to B0 when it did not execute the dirty
  epoch protocol.
- [ ] If they do not match, add only a minimal no-tracking runtime profile with
  W=1,D=1 and the same guest payload; do not design another epoch backend.

The formal paired dirty-tracking verdict remains WP versus SHDLT. NO_TRACKING
answers only how much runtime overhead each mechanism adds to the guest path.

## 10. Parser, runner, and comparison

### 10.1 Parser/oracles

The new parser must reject:

- missing, duplicate, reordered, or unknown sample fields;
- old ABI/prefix/backend input;
- a WP sample without a real store guest-page fault;
- an out-of-range GPA or store PC;
- W=1,D=0 in the WP handler/retry path;
- repeated single-hart faults after the first local permission opening;
- bitmap/PTE/data/rearm/HFENCE/reset/timing errors;
- WP PTE scan or SHDLT logger activity in WP mode;
- SHDLT entries outside `[0, INDEX)`;
- incompatible guest/timed-window/config/source fingerprints; and
- incomplete RVLS trace/drain evidence when RVLS mode is requested.

### 10.2 Paired metrics

For each identical block/profile/workload/hart/value/seed/repetition pair:

```text
runtime_gain = WP workload - SHDLT workload
pause_gain   = WP pause    - SHDLT pause
epoch_gain   = WP epoch    - SHDLT epoch
speedup      = WP epoch    / SHDLT epoch
```

Also report:

```text
cycles per unique dirty page
faults per unique dirty page
duplicate fault ratio
per-hart fault distribution
```

Every delta is computed per repetition before median/min/max/MAD/inclusive-IQR
aggregation. Difference-of-medians is forbidden. A zero denominator produces
null, not a fabricated ratio.

### 10.3 Runner behavior

- [ ] Fresh process for every selection/backend/block.
- [ ] E0 order: WP then SHDLT.
- [ ] E1 order: SHDLT then WP.
- [ ] Unique TestBench `--name` and independent output directory.
- [ ] Complete HEAD/source/ELF/config/command/code-window fingerprint.
- [ ] Fail-fast: stop launching after the first functional failure and let
  already-running jobs exit naturally.
- [ ] Architecture primary runs omit physical trace; the first failure gets
  one identical trace-enabled diagnostic replay.
- [ ] RVLS runs require trace, zero mismatch, closed lifecycle, and empty final
  drain.
- [ ] Safe resume accepts only an identical complete fingerprint.

## 11. Test implementation and execution stages

### Stage 0 — Freeze and compatibility audit

- [ ] Complete every item in section 2.
- [ ] Audit B0 for NO_TRACKING compatibility.
- [ ] Add host tests for atomic bitmap accounting and set-bit PTE rearm.
- [ ] Add compile/disassembly tests for the resumable trap frame.
- [ ] Do not start TestBench.

Gate: all historical hashes and existing tests still pass.

### Stage A — Minimal real WP fault

Implement one test-only selection in the shared runtime:

```text
H1, one tracked page, two stores to the same page, at least two epochs
```

Required proof:

- [ ] First store raises real `scause=23`.
- [ ] Handler derives the page from the fault GPA, not an oracle.
- [ ] Handler atomically sets bitmap and PTE W=1,D=1.
- [ ] Local targeted HFENCE executes.
- [ ] Original store retries at unchanged `sepc` and succeeds.
- [ ] Second same-page store in the same epoch does not fault.
- [ ] End-of-epoch rearm sets W=0,D=0.
- [ ] The next epoch's first store faults again.
- [ ] Guest register sentinels survive fault/return.
- [ ] Logger INDEX and SHDLT physical/architectural logger activity remain zero.

Run architecture mode first with console and diagnostic trace. If it passes,
run the identical RVLS process. Stop immediately on any mismatch or retry
failure; do not start sweep tests.

### Stage B — Single-hart sweep

Build and validate both backends for:

```text
UNIQUE: 1, 8, 32, 128 pages
REPEAT: 1, 8, 128, 4096 stores on one page
```

This is 16 WP/SHDLT ELF selections. First run one E0 architecture sweep and
validate all six samples per process. Confirm one WP fault per unique page,
SHDLT canonical equivalence, retry success, and byte-identical guest/timed
windows. Incorporate NO_TRACKING only after the compatibility decision.

### Stage C — Multi-hart functional sweep

Build and validate:

```text
PRIVATE_STRONG: H1/H2/H4
PRIVATE_WEAK:   H1/H2/H4
SAME_PTE:       H1/H2/H4
```

This is 18 WP/SHDLT ELF selections. Check per-hart/total faults, unique pages,
duplicates, atomic bitmap/PTE behavior, full data oracle, and every-hart epoch
HFENCE/reset acknowledgment. SAME_PTE must produce one canonical page but may
produce more than one fault.

### Stage D — Architecture/RVLS smoke

Use these six configurations:

```text
single UNIQUE/128
single REPEAT/4096
MC PRIVATE_WEAK H2/H4
MC SAME_PTE H2/H4
```

Run both backends in paired architecture and RVLS mode: 24 fresh processes,
144 raw samples. Require equal functional results for each architecture/RVLS
pair, no RVLS mismatch, no SHDLT logger event in WP mode, closed physical
lifecycle, and empty final drain.

If ordinary explicit PTE AMOs and local HFENCE already match in RVLS, do not
change RVLS. Any independent reference-model failure requires a separate
analysis and user-approved repair plan before proceeding.

### Stage E — Full architecture campaign

Only after Stages A--D pass, run the complete matrix:

```text
17 workload configurations
x 2 backends (WP, SHDLT)
x 2 launch-order blocks (E0, E1)
= 68 fresh processes
= 408 raw samples
= 340 measured samples
= 170 per-repetition pairs
```

Use one warmup plus five measured samples, seed 2, the same CPU/TestBench
configuration as Phase 5, primary trace disabled, trace-on-first-failure, a
resource-safe adjustable scheduler, and a host timeout chosen from the proven
Phase 5 H4 durations rather than an architectural threshold.

No performance sign or magnitude is a PASS condition.

### Stage F — Final evidence

- [ ] Generate versioned inputs/results JSON and a WP-vs-SHDLT report.
- [ ] Record actual commands, HEADs, dirty-source hashes, ELF/window hashes,
  toolchain, CPU configuration, raw/paired counts, and ignored output hashes.
- [ ] Record the minimal, single, multi, RVLS, and full-campaign verdicts.
- [ ] Report NO_TRACKING runtime only under its verified provenance.
- [ ] Rehash all old reports, 61 protected files, 43 manifest entries, 54 old
  performance ELFs, 34 old epoch ELFs, and top-level gitlinks.
- [ ] Preserve every failed or timed-out attempt separately.

## 12. Unit and negative regression matrix

Host C tests:

- [ ] atomic add of first and duplicate bitmap bits;
- [ ] set-bit iteration at pages 0, 63, 64, and 127;
- [ ] WP and SHDLT clear masks preserve every unrelated PTE bit;
- [ ] rearm never reads/writes an unmarked PTE;
- [ ] WP initial/handled/rearmed PTE state transitions;
- [ ] duplicate fault accounting and zero-fault ratio handling.

Parser/checker tests:

- [ ] wrong cause, GPA, PC, PTE state, or unchanged `sepc`;
- [ ] missing register-restore evidence;
- [ ] W=1,D=0 WP handler result;
- [ ] handler uses expected bitmap without a fault;
- [ ] repeated H1 fault after local W=1;
- [ ] missing next-epoch fault after re-protect;
- [ ] nonzero WP logger INDEX/event;
- [ ] nonzero WP PTE-scan count;
- [ ] canonical missing/extra page;
- [ ] bad per-hart/total/unique/duplicate arithmetic;
- [ ] absent HFENCE or epoch acknowledgment;
- [ ] mixed ABI, backend, ELF, code window, CPU, seed, or source digest;
- [ ] difference-of-medians substitution;
- [ ] RVLS mismatch, open lifecycle, or final-drain residue;
- [ ] trace-disabled RVLS or mixed trace policy;
- [ ] overwrite and unsafe-resume attempts.

Static/disassembly tests:

- [ ] full resumable trap prologue/epilogue and dedicated HS stack;
- [ ] exact guest store PC range;
- [ ] atomic PTE W|D operation;
- [ ] release before local GPA-targeted HFENCE;
- [ ] retry via unchanged `sepc` and `sret`;
- [ ] copied-code `FENCE.I` remains before guest entry;
- [ ] every epoch participant retains local HFENCE after re-protect;
- [ ] WP/SHDLT guest payload and timed-window hashes match.

## 13. Stop conditions

Archive evidence, analyze, and stop before launching the next stage if:

- the first write does not cause a real G-stage store guest-page fault;
- fault page selection uses a PTE scan or expected workload bitmap;
- the handler changes `sepc`, corrupts a guest register, or cannot retry;
- a single hart repeatedly faults after its local W=1 transition;
- the next epoch does not fault after W=0 re-protection;
- the handler leaves W=1,D=0 or causes a separate Svadu D update;
- concurrent handlers lose bitmap or PTE state;
- WP produces any SHDLT log/INDEX event;
- WP and SHDLT guest payload, layout, workload, hart count, or timed window
  differ;
- canonical dirty sets differ from expected or between backends;
- epoch re-protect lacks release/all-hart-local-HFENCE/completion ordering;
- architecture/RVLS functional evidence differs;
- any old correctness/performance/report hash changes;
- any primary process times out or any fingerprint drifts; or
- cycles are artificially inserted, removed, or corrected to influence the
  result.

A surprising performance result is not a failure and must not be “fixed.”

## 14. Commit structure

After the corresponding gates pass, use these functional commits:

1. `Add write-protect dirty logging performance baseline`

   New ABI/build profiles, resumable WP trap/handler, atomic bitmap/PTE update,
   shared set-bit rearm, SHDLT peer profile, firmware oracles, host/static tests,
   and the minimal README historical note.

2. `Add paired WP-vs-SHDLT dirty epoch comparison`

   Parser, trace checker, fresh-process runner, NO_TRACKING import logic,
   pairing/statistics, scheduler, and Python positive/negative tests.

3. `Record WP-vs-SHDLT dirty epoch results`

   Only the final report and versioned inputs/results JSON. Generated campaign
   products remain ignored.

If Stage A exposes an independent runtime/trap-infrastructure defect, isolate
that correction in one minimal prerequisite commit. Do not mix RTL, Spike, or
RVLS changes into the NaxSoftware feature commits.

## 15. Completion boundary

The stage is complete only when:

- real WP fault/retry/re-protect behavior passes in H1, H2, and H4;
- all single/multi canonical and data oracles pass;
- the architecture/RVLS smoke passes without model changes or has an approved
  separately validated repair;
- the complete paired architecture matrix closes with 68 sources and 170
  measured pairs;
- NO_TRACKING provenance is explicit and not confused with dirty-epoch pause;
- old scan evidence remains byte-for-byte historical;
- all protected hashes and gitlinks remain unchanged; and
- the final report distinguishes architecture correctness, implementation
  diagnostics, and performance observations.

Do not proceed from this stage into parallel PTE scan, Linux/KVM, FPGA, shared
logger buffers, FORCED_CAS, or unrelated ISA-extension experiments.
