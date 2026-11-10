# SHDLT complete audit and next-stage handoff

Recorded: 2026-09-17 (Asia/Shanghai)

Status: **the audited implementation and all completed campaigns pass; repository
integration is not yet complete because the top-level gitlinks still point to
older commits.**

This document is a self-contained handoff for another GPT session. It combines
the normative model, repository layering, defects and repairs, correctness and
performance evidence, Phase 6 provenance audit, remaining limitations, and the
decisions required for the next stage. It does not replace the versioned
phase-specific reports or their machine-readable inputs/results.

## 1. Executive conclusion

Within the tested bare-metal VexiiRiscv/Spike/RVLS scope, no known SHDLT,
Svadu-PTE-update, RVLS replay, buffer-capacity, multi-hart synchronization, or
dirty-epoch correctness blocker remains.

The strongest accepted results are:

- ISA-profile correctness: all corrected smoke, race, CTC, delayed-hart, MC,
  and 12 Spike-minimum checks pass.
- RVLS conditional-PTE replay: all directed mismatch, success, error,
  observer, old-A/new-D, epoch-clear, store-consumption, and final-drain checks
  pass.
- Buffer boundary: all H1 SIZE 0--15 and H2/H4 SIZE 0/9 architecture/RVLS
  pairs pass, including stale-D/full observers and failure atomicity.
- Multi-hart performance: the 108-process, 648-sample Phase 3 architecture
  campaign passes.
- Buffer pressure: all 18 processes and 396 raw samples pass in paired
  architecture/RVLS mode.
- End-to-end dirty epoch: the fresh 68-process architecture campaign passes
  all 408 raw samples, 340 measured samples, 34 backend groups, and 170
  per-repetition pairings.
- Final static/provenance audit: 34/34 ELF fingerprints, 18/18 multi-hart
  `FENCE.I` paths, all local `HFENCE.GVMA` paths, all frozen aggregate hashes,
  61 protected files, and all 43 legacy manifest entries match.
- Latest dirtygen Python regression: 232/232 PASS.

The completed evidence does **not** include a full dirty-epoch RVLS matrix,
Linux/KVM integration, an SBI RFENCE implementation test, FPGA measurement,
parallel PTE scanning, shared logger buffers, FORCED_CAS, nonzero-VMID hardware
coverage, or exhaustive RVWMO interleavings.

No 68-source console replay is required at the current tree. Phase 6 verified
that all per-source parser gates passed, source and aggregate cardinalities
closed, parser/firmware inputs still match, and the recorded aggregate hashes
are unchanged. Re-reading the same console with the same parser would not add
an independent oracle.

## 2. Current repository state

### 2.1 Work heads

| Repository | Branch | Current work HEAD | State before this handoff file |
|---|---|---|---|
| VexiiRiscv | `ext/shdlt` | `1f29cf11971232d967fb8eb5bd47b3d17590ba1c` | clean |
| NaxSoftware | `tmp/shdlt` | `6457c6baa3be20e1cc38d87d34b0b49d95f533d9` | clean |
| Spike | `tmp/shdlt` | `3bb8c37b3a9f0d690fe9726ff942feb4ef0773ae` | clean |
| RVLS | `tmp/shdlt` | `bf8d5fb95eab316d129f5f45c6f0a499eb0c8a87` | clean |

The top-level worktree also contains out-of-scope untracked `.agents/` and
`.codex/` directories. They are not implementation or evidence inputs.

### 2.2 Top-level gitlinks

The top-level index intentionally still records:

| Submodule | Recorded gitlink | Actual work HEAD |
|---|---|---|
| NaxSoftware | `539e82c5476bb4594cfde4b46ab1b60a26dba432` | `6457c6baa3be20e1cc38d87d34b0b49d95f533d9` |
| Spike | `6bd1623d89e1859e32b6547cca4d94045e3a64bc` | `3bb8c37b3a9f0d690fe9726ff942feb4ef0773ae` |
| RVLS | `b26582b9dee53e9fc2d966d16ab460da47e6b1b9` | `bf8d5fb95eab316d129f5f45c6f0a499eb0c8a87` |

Therefore a clean checkout of the top-level commit does not reproduce the
audited implementation. Updating or otherwise publishing these three
submodule revisions is the only clear repository-delivery blocker.

### 2.3 Normative inputs

All standard-model decisions use the local frozen sources:

| Input | Revision/hash |
|---|---|
| RISC-V ISA manual | `e5c0c60fa1fbfcc1d343e314299d15693485f678` |
| RISC-V SBI specification | `8a545effe9b50484ff897d9815d7d9015cdef203` |
| SHDLT draft | RFC v6, SHA-256 `28d3961d752f97338959641407462db0b16d8bc9cc1f4e0d4a7afc961b10bf3f` |

Relevant standard chapters are Supervisor PTE A/D updates, Hypervisor
`HFENCE.GVMA`, Svadu/Svade, RVWMO, Zicsr, Zifencei, and SBI RFENCE. The SHDLT
draft is treated as intentional; naming and deliberately chosen draft
semantics were not “corrected.”

## 3. Required architectural model

### 3.1 Software page-table changes

For a shared G-stage page table, software correctness uses this order:

```text
software writes the PTE
    -> release publication
    -> every accessing hart acquire-observes publication
    -> every accessing hart executes its local HFENCE.GVMA
    -> all harts acknowledge completion
    -> affected accesses may execute
```

An HFENCE issued before the software PTE write does not establish this model.
The tests do not rely on such ordering. Bare-metal tests execute the local
fence on each hart directly, so they do not need SBI RFENCE. In an SBI-managed
system, RFENCE is the mechanism used to request the corresponding remote-hart
operation; an IPI notification alone is not completion.

### 3.2 Hardware A/D changes

Hardware A/D updates are conditional whole-PTE updates. Hardware never clears
A or D. A failed conditional update must retry from the newly observed complete
PTE, so an update based on an old A=0/D=0 value cannot overwrite a remotely
installed D=1 value.

A hardware D update is not a software page-table rewrite. After the producing
hart release-publishes completion, an observing hart may use its older D=0
translation-cache state; the PTE-update algorithm must resolve the conditional
update without inventing a false full-buffer fault. The tests intentionally do
not insert an HFENCE between those hardware-only accesses.

### 3.3 Instruction visibility

Guest code is copied as data and published before execution. Every fetching
hart must execute its own local `FENCE.I`. The final ELF audit proves the
multi-hart `_start` order:

```text
active-hart guard
    -> dirtygen_perf_mc_boot
    -> FENCE.I (0x0000100f)
    -> first guest entry by mret
```

Single-hart epoch firmware does not copy guest code at runtime, so this
requirement is correctly recorded as not applicable there.

### 3.4 SHDLT log semantics

- `INDEX` is the architectural boundary of valid committed log entries.
- A single shared PTE and a fresh D=0 epoch have exactly one effective D=0 to
  D=1 commit and one valid architectural log entry.
- Losing physical logger attempts may end as `pending -> superseded`. They are
  implementation diagnostics and must not enter the architectural log stream
  or increment INDEX.
- Raw reserved bits are validated before GPA extraction.
- No architectural rule requires every hart to issue a CAS, a fixed winner, a
  fixed retry count, or a fixed number of superseded attempts.

### 3.5 Buffer capacity and full faults

For RV64, RFC v6 capacity is:

```text
CAPACITY = 2^(SIZE + 12) / 8 = 1 << (SIZE + 9)
full     = INDEX >= CAPACITY
```

SIZE 0--9 is legal. A full fault occurs only when an otherwise valid guest
store needs a G-stage D transition. It occurs before logger/PTE-CAS side
effects and preserves PTE A/D, guest data, INDEX, log memory, and guards.
`scause=24` and the faulting guest-store `sepc` are hard conditions; draft-
unspecified `stval` and `htval` are diagnostic only.

## 4. Implementation layering

### 4.1 VexiiRiscv

The final hierarchy is:

```text
ea95573f  merged PTW fault-priority base
  3e6a6d22  L1 CAS compare/conditional-write support
  6d2824b5  initial Zacas dependency
  03cf9e87  initial Svadu logic
  49340dc1  WhiteBox real-address correction
  6806b3a6  complete Svadu PTE-CAS trace support       <- ext/svadu
  a7aec1c4  SHDLT functional RTL and capacity fix
  9cdfbbb2  SHDLT logger lifecycle trace
  1f29cf11  SHDLT multi-hart diagnostic counters      <- ext/shdlt
```

The Zacas commit is an implementation dependency used to provide CAS
machinery; Zacas architectural conformance is not part of this audit.

Scope separation was rechecked:

- `ext/svadu` contains generic hart/source/attempt and full
  expected/desired/observed PTE CAS outcomes, with no SHDLT physical logger,
  superseded lifecycle, HDLT CSR, or capacity symbols.
- `a7aec1c4` is functional SHDLT RTL: CSRs, logger FSM, exception propagation,
  feature gating, atomicity, and the fixed capacity calculation.
- `9cdfbbb2` changes only test/probe files and carries the SHDLT physical
  logger lifecycle.
- `1f29cf11` adds observation counters and event ports without changing the
  functional protocol.
- The obsolete identifier `cmdSource` is absent; the shared signal is named
  `source`.

The capacity repair uses a fixed entry-count base followed by a SIZE shift:

```scala
U(1 << (12 - log2Up(entryBytes)), 20 bits) |<< size
```

This prevents the previous four-bit `SIZE + pageShift` wraparound at SIZE
7--9 while retaining `full := counter >= counterSize` and the 20-bit INDEX.

### 4.2 Spike

Current tip:

```text
75246fed  upstream-master merge without the rejected PTE A/D reread
3bb8c37b  mmu: replay externally observed PTE CAS outcomes
```

`simif_t` has optional callbacks for an external PTE-update probe and
compare-exchange terminal. Their default implementation returns false, so
ordinary Spike retains upstream behavior: it does not reread memory or
globally invalidate another hart's PTE cache.

With RVLS attached, a mismatch returns the complete PTE observed by RTL,
updates only the current Spike hart's PTE cache, and restarts the walk without
an architectural store, log entry, or INDEX increment. Success/error checks
full-width expected/desired values and consumes exactly one corresponding
implicit store. The rule is shared by S-, VS-, G-, and nested two-stage walks.

### 4.3 RVLS

The logical layering from `pmp` is:

```text
acec09c  pmp
  cf3ce11  replay implicit MMU-store outcomes
  fce5253  final-drain implicit-store check
  b146a19  failed implicit-store matching
  708dd1e  preserve the primary lock-step failure
  608e232  replay traced PTE CAS outcomes              <- logical Svadu tip
  d11fe02  physical SHDLT logger trace diagnostics
  bf8d5fb  mirror physical logger attempts in memory  <- tmp/shdlt
```

The tree at `608e232` contains no `mmuStorePhysical`, physical-store, HDLTCTL,
or HDLTIDX support. The two later commits are SHDLT-specific trace/mirroring.

The migrated branch tree preserves both logical tips:

```text
project/tmp/svadu  -> 608e232
project/tmp/shdlt  -> bf8d5fb
local tmp/shdlt    -> bf8d5fb
```

There is no separate local `tmp/svadu` checkout branch, but the synchronized
remote-tracking reference makes the exact Svadu tip reachable and preserves
the requested layer boundary. Creating a local tracking branch is optional
checkout convenience, not an integration or evidence requirement.

The RVLS replay priority is:

1. consume a local RTL mismatch/success/error terminal;
2. otherwise use trace-derived remote PTE state;
3. if neither exists, return probe-not-handled without touching `observed`,
   reserving CAS, consuming a store, or synthesizing PTE state.

If execution reaches compare-exchange after case 3, the missing-reservation
check remains a hard failure. A legal pre-CAS buffer/logger fault therefore
passes through, while a genuinely lost RTL CAS cannot be hidden.

### 4.4 NaxSoftware

The principal post-baseline commits are grouped by function:

| Area | Commits |
|---|---|
| Corrected ISA synchronization/oracles | `0afa342`, `fdc4f2d`, `65237e2`, `8615c57` |
| RVLS-gated multi-hart performance | `cc494d9`, `79a619b` |
| Buffer boundary/pressure | `91dcdbd`, `327f692` |
| Dirty-epoch firmware | `dd698e2` |
| Epoch parser/comparison | `349e450`, `4a61cec` |
| Trace-on-failure campaign | `57dab9c` |
| H1 MC HPM correction | `436c12b` |
| Live scheduler throttling | `fa09fa3` |
| Phase 5 evidence | `9df7fc4` |
| Phase 6 audit/evidence | `dc0f03c`, `6457c6b` |

The old correctness/performance ABIs, 43-entry manifest, 52-run entrypoint,
and frozen ELF files were not rewritten by the epoch work.

## 5. Defects found and resolved

| Defect | Classification | Resolution | Retained regression/evidence |
|---|---|---|---|
| CTC/smoke publication and non-volatile polling gaps | Test correctness | Complete init barrier, release/acquire publication, real reload loops | Delayed producer/consumer and disassembly negatives |
| Copied guest code lacked per-hart instruction synchronization | Test correctness | Local `FENCE.I` on every fetching hart | Phase 6 checks all 18 MC ELF paths |
| Duplicate-valid-log oracle accepted multiple effective owners | Test oracle | One global committed entry per empty D=0 epoch; superseded attempts remain legal | CTC/race/MC lifecycle cases |
| Raw log bits masked before validation | Test oracle | Validate original reserved fields before GPA extraction | Negative reserved-bit tests |
| Spike/RVLS modeled mismatch as an architectural store | Reference integration | Full observed-PTE replay with no store/log/INDEX side effect | RVLS PTE-CAS minimum and 24-process gate |
| Old-A update could otherwise overwrite newer D | Reference integration | Retry from complete observed PTE and update current hart cache | old-A/new-D minimum |
| SIZE 7--9 capacity wrapped | RTL | Replace dynamic `SIZE+9` shift amount with fixed-base shift | RV32/RV64 Scala capacity test; H1 66/66 |
| Legal pre-CAS full fault had no RTL CAS terminal | RVLS | Probe returns false when neither local event nor remote state exists | passthrough/direct-drain/compare-after-passthrough tests |
| H1 MC assumed unavailable HPM configuration | Firmware/test | Correct HPM configuration in `436c12b` | Final 68-source fresh campaign |
| Four-worker and 7,200-second failures | Host resources | Preserve failures; independently replay; use three workers and 10,800-second timeout | Final campaign completed with no timeout |

Historical failures remain immutable and are not relabeled PASS.

## 6. Validation chronology and accepted evidence

The project reused phase numbers across related workstreams. The following
table gives the actual evidence sequence rather than relying only on labels.

| Evidence set | Accepted result | Important boundary |
|---|---|---|
| Foundational validation audit | 52/52 directed runs, 52 traces, zero attribution/invariant/RVLS/drain errors | Older pre-rebase implementation snapshot |
| ISA consistency Phase 2 | 42/42 corrected basic selections, 8/8 delay cases, 40/40 MC builds, 18/18 bounded MC, 12/12 Spike minima | RTL used without RVLS comparison in this phase |
| Multi-hart performance Phase 3 | 12/12 architecture/RVLS gate pairs; 108 processes and 648 architecture samples PASS | FORCED_CAS explicitly not required |
| Buffer boundary Phase 4 | H1 66/66 in both modes; H2/H4 8/8 in both modes; four stale-D gates PASS | Includes two repaired, preserved historical failures |
| Buffer pressure Phase 4 | 18 processes, 396 raw samples, all nine architecture/RVLS pairs identical | Three DBus/memory-latency profiles |
| Dirty-epoch Phase 3 smoke | 18 processes, 108 raw, 90 measured, 45 pairings PASS | Architecture plus required RVLS smoke only |
| Dirty-epoch Phase 5 full | 68 processes, 408 raw, 340 measured, 34 groups, 170 pairings PASS | Full matrix is architecture-only, trace disabled |
| Dirty-epoch Phase 6 | 34/34 ELF, 18/18 MC FENCE.I, 168/168 source files, 10/10 aggregate files | Static/provenance audit; no simulation rerun |

## 7. Performance results

Performance values are descriptive measurements of this implementation and
configuration. They are not ISA or SHDLT correctness thresholds.

### 7.1 Multi-hart logging cost

From the Phase 3 B0--B3 campaign:

| Workload | Harts | B0/B1 completion | B2 | B3 | Paired B3-B0 |
|---|---:|---:|---:|---:|---:|
| PRIVATE_STRONG | 2 | 8,169 | 8,458 | 9,354 | 1,147 |
| PRIVATE_STRONG | 4 | 5,089 | 5,248 | 5,913 | 824 |
| PRIVATE_WEAK | 2 | 4,112 | 4,247 | 4,725 | 610 |
| PRIVATE_WEAK | 4 | 5,106 | 5,141 | 5,888 | 760 |
| SAME_PTE | 2 | 177 | 174 | 192 | 14 |
| SAME_PTE | 4 | 206 | 202 | 219 | 10 |

H4 SAME_PTE observed 28 physical attempts for 20 commits across the 20
measured B3 samples, including eight superseded attempts. This is diagnostic
behavior, not an architectural participation requirement.

### 7.2 Buffer-pressure behavior

Architecture medians are `last-slot / exact-full completion /
replace-retry completion`; stale-D is `completion, stores/1000 cycles`.

| Harts | Profile `(ready, latency, seed)` | Main medians | Stale-D/full observers |
|---:|---|---|---|
| 1 | `(1.01,0,2)` | 144 / 1024 / 1219 | n/a |
| 1 | `(0.70,17,3)` | 250 / 1388 / 1688 | n/a |
| 1 | `(0.35,53,7)` | 463 / 2280 / 2715 | n/a |
| 2 | `(1.01,0,2)` | 158 / 1164 / 1384 | 692, 2.890 |
| 2 | `(0.70,17,3)` | 271 / 1655 / 1973 | 1188, 1.684 |
| 2 | `(0.35,53,7)` | 480 / 2635 / 3147 | 2057, 0.972 |
| 4 | `(1.01,0,2)` | 168 / 1210 / 1425 | 849, 4.711 |
| 4 | `(0.70,17,3)` | 305 / 1695 / 2055 | 1355, 2.952 |
| 4 | `(0.35,53,7)` | 528 / 2781 / 3263 | 2381, 1.680 |

Exact-full samples have zero CAS attempts and one log fault. Stale-D samples
have one global CAS, no fault, and no observer false-full exception.

### 7.3 End-to-end dirty epoch

The Phase 5 comparison is serial scan of 128 tracked PTEs versus SHDLT log
harvest. `runtime overhead = log workload - scan workload`, `harvest saving =
scan harvest - log harvest`, and `net gain = scan epoch - log epoch`.
Positive gain favors SHDLT.

| Profile | Harts | Workload | Dirty pages | Runtime overhead | Harvest saving | Net gain | Epoch speedup |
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

Observed conclusions:

- One-page dirty sets save about 10.45k--10.66k epoch cycles.
- UNIQUE/8 and UNIQUE/32 remain favorable.
- PRIVATE_WEAK H2 at 64 dirty pages is slightly beyond the observed crossover.
- All 128-page cases lose roughly 11.7k--14.1k cycles to SHDLT logging versus
  this serial 128-entry scan.
- SAME_PTE benefits at all tested hart counts, but synchronization/workload
  overhead reduces speedup as hart count rises.
- E0 and E1 aggregate summaries are identical after removing only the block
  label; no launch-order effect was observed.

These crossover points apply only to the tested VexiiRiscv implementation and
the current serial scan. They must not be generalized into architectural
thresholds.

## 8. Final Phase 6 provenance closure

The successful campaign source fingerprint is:

```text
0d9625b93cad3155057e8f183ab52ac779af5a6ed12d41fbcb604852139f6ab0
```

The campaign actually tested VexiiRiscv `1f29cf11`, NaxSoftware `436c12b`
plus four recorded dirty launch-control files, Spike `3bb8c37b`, and RVLS
`bf8d5fb`. Those four launch-control files were later committed without content
change as `fa09fa3`.

The final audit ran from NaxSoftware tool commit `dc0f03c` and evidence commit
`6457c6b`. It verified:

- 34/34 ELF, selection, workload-window, timed-window, and `.text.init` hashes;
- 17/17 scan/log backend pairs with equal startup code;
- 18/18 multi-hart active-hart/boot/FENCE.I/guest-entry paths;
- all hart-0 rearm/release/HFENCE and observer acquire/HFENCE paths;
- 68/68 source metadata with zero simulator and parser exit status;
- 168/168 files named by the campaign source fingerprint;
- four Phase 1--4 reports and seven associated inputs/results unchanged from
  baseline `327f692`;
- 61/61 protected files, 43/43 frozen manifest entries, and unchanged top-level
  gitlinks;
- 10/10 Phase 5 manifest/launch/comparison/summary aggregate files; and
- three historical failed manifests still failed and separate.

The main aggregate hashes are:

| Artifact | SHA-256 |
|---|---|
| Phase 5 campaign manifest | `f0d153ce7283312358cd36fbd097f70c0820ecb5fa237d9e2dbfb6e44317812f` |
| Complete comparison JSON | `9c45c486f3afbd973d7280d8137c019505e7b8ab86a0459437544dfa14416778` |
| Summary JSON | `5e510901c155820a4342262e05b7cdeda11cf6764a2b4a9e11f690d01f98c42a` |
| Phase 6 ignored audit JSON | `bd21e274fde85a5c7a9c006dacf843b14361ce6ae51ee8c50f079c118b3186e0` |

## 9. Versioned evidence index

| Evidence | SHA-256 |
|---|---|
| `SHDLT_VALIDATION_AUDIT.md` | `2bd61baa5a4d3692f900cb03a5d04ed26164fdb2f5065db5ee875c05d8b58d9c` |
| `SHDLT_ISA_CONSISTENCY_AUDIT.md` | `e208e14d7e58ef8559a928b0008a264bf14242b0f7f1d73a11dec5d3a498b32c` |
| `SHDLT_DIRTYGEN_PERF_MC_REPORT.md` | `ab59f5945e9669a240c024f1def9cb16ed1b0700bad3e22dc3aa2bfbeac81592` |
| `SHDLT_BUFFER_BOUNDARY_PHASE4_REPORT.md` | `12e23812d025c5938de42f2dc20be1dcd2fcb431d034a427ca0b7653c70809cf` |
| `SHDLT_DIRTY_EPOCH_PHASE5_REPORT.md` | `cee6a4f4b480e90301ae61bc5c24b789fd9797861e35b61ff33a2757b6989065` |
| `SHDLT_DIRTY_EPOCH_PHASE6_FINAL_AUDIT.md` | `fb43b65c832528cfdd4764a5a6325c95e46458d11fdc5b7c6f88e324cc775f4a` |
| Phase 2 ISA inputs/results | `4c0745ef233c0832494d28c92d46d7c2c7c0da6ba27af6cbfa9edecce7edea21` / `a9ce2abcd897d0075eb2b9c801ea2384a9015024e24cdab014ea756405554d65` |
| Phase 3 MC inputs/results | `2f4b631dc77c894eb35b903c96bd31ed34808da9c37d41652269f7a3700c4103` / `6b03624dcd57298e47c7917f5ef5ecc3d9920308f55597b5448f25c5bd732aea` |
| Phase 4 buffer inputs/results | `b765454bbab762eb01da39d739310081810ee8d380a8aaa5217d0386beae15c0` / `24ee5311c4558a03b1a69f8ded631d7416b06b422073eb35e7a569c1cd221032` |
| Phase 5 epoch inputs/results | `ac65dbf8cf06c00e2035d5d4c3f18684f3bf59c5b98777caa13c9868edb692c2` / `b4219bbf70dd8a3fe8f86e1983dcec329cbfb4f73d3476e2b2df566f045f3161` |
| Phase 6 audit inputs/results | `754ba152e727795f2999388dbdb66c172312b45e575b20ffc99bf5500884adff` / `bac27aed3e518487ca5c3c880b16bec7ca9f702c3f524326cffd2e5efc2639a3` |

Full ELF, console, raw trace, generated RTL, and generated comparisons remain
in repository-local ignored `build/` directories. The versioned JSON files
record their locations and hashes.

## 10. Known limits and non-claims

The accepted data does not establish:

- exhaustive RVWMO or cache-coherence interleavings;
- nonzero hardware VMID width or selective-cache-retention capability;
- SBI RFENCE firmware behavior;
- Linux/KVM behavior or userspace ABI;
- FPGA timing/performance;
- full dirty-epoch RVLS coverage beyond the required smoke;
- a performance result for parallel PTE scanning;
- shared logger-buffer behavior;
- a requirement that all harts attempt CAS;
- a fixed CAS winner/retry/superseded distribution; or
- a hardware-independent dirty-set crossover threshold.

The Phase 5 primary matrix intentionally has `trace=disabled`; its lifecycle
status is `NOT_COLLECTED`, not PASS. Physical lifecycle correctness is supported
by the Phase 3 RVLS gate/smoke and Phase 4 trace-enabled evidence.

Only one primary Phase 5 CPU/memory configuration and seed 2 were used. E0/E1
counterbalancing addresses backend launch order, but those ten paired samples
are not claimed as independent statistical samples across hardware or seeds.

## 11. What is actually required next

### 11.1 Required for repository delivery

The minimal next stage should be an integration/publication stage, not another
performance campaign:

1. Use the synchronized RVLS `project/tmp/svadu` reference at `608e232` and
   `project/tmp/shdlt` at `bf8d5fb` to preserve the two-layer merge flow. A
   same-named local tracking branch may be created for convenience but is not
   required.
2. Decide the upstream/target branches for VexiiRiscv `ext/svadu`, VexiiRiscv
   `ext/shdlt`, Spike `tmp/shdlt`, RVLS logical Svadu/SHDLT layers, and
   NaxSoftware `tmp/shdlt`.
3. Update the top-level gitlinks only after those commits are reachable in the
   chosen repositories.
4. Record one integration commit containing only the gitlink movements and an
   integration note; do not fold generated campaign data into it.
5. Verify a clean checkout with submodules can resolve and build all four
   recorded heads.

If integration changes no file content—only refs, ancestry, or gitlinks—the
68-source performance campaign does not need to be rerun. Recheck hashes,
Phase 6 static audit, 232 Python tests, the Spike 12-case default-path minima,
the RVLS PTE-CAS minimum, VexiiRiscv Mill compilation, and
`DirtyLogCapacityTester`.

If a rebase conflict changes functional RTL, Spike/RVLS replay, firmware,
parser, comparison, timed-window code, or any file in the Phase 5 source
fingerprint, treat that as a new tested tree. Run the smallest directed gate
covering the changed behavior first. Repeat the full performance campaign only
when the changed content can affect its functional or timing result.

### 11.2 Optional research directions after integration

Choose these according to the next engineering objective; none is required to
validate the already recorded Phase 5 result:

1. **Full dirty-epoch RVLS matrix** — useful if the goal is reference-model
   coverage for every epoch selection, not needed for the architecture-only
   performance conclusion.
2. **Parallel PTE-scan baseline** — the most relevant next performance study.
   It determines whether SHDLT's observed sparse-set benefit remains when the
   comparator is stronger than a serial 128-entry scan.
3. **Linux/KVM and SBI RFENCE integration** — required before making an OS
   deployment claim. It must validate remote-hart shootdown completion and the
   chosen software ABI, not merely bare-metal local fences.
4. **FPGA measurement** — required before extrapolating simulator cycle
   results to physical frequency, memory latency, or power.
5. **Broader contention/buffer studies** — shared logger buffers, alternate
   capacities, and naturally occurring CAS contention may be studied, but
   FORCED_CAS must not be presented as an architectural requirement.

## 12. Questions for the reviewing GPT

The next reviewer should answer these questions explicitly:

1. Does the evidence support declaring the current bare-metal SHDLT/Svadu/RVLS
   scope complete without replaying the 68 consoles? If not, identify a
   specific independent oracle or a concrete hash/cardinality contradiction.
2. Is top-level gitlink integration the only mandatory remaining delivery task?
3. Should the merge consume the existing RVLS `project/tmp/svadu` reference
   directly, or create an equivalent local tracking branch for convenience?
4. Which target branches should receive each logical layer, and in what order?
5. Which post-integration checks are necessary if commit ancestry changes but
   file trees remain identical?
6. Which optional next experiment best serves the project goal: full RVLS
   epoch coverage, parallel-scan comparison, Linux/KVM, or FPGA?

The reviewer should not reinterpret physical attempt counts, winner identity,
or measured crossover points as ISA requirements, and should not require a
full campaign replay without identifying a changed functional/timing input or
an evidence inconsistency.
