# Standalone G-stage dirtygen

This directory contains a self-contained RV64 bare-metal benchmark for the
VexiiRiscv `Shdlt` G-stage dirty-log extension.  Its firmware and parsers can
be built and audited without another NaxSoftware runtime.  Execution reads explicit user commands; parsing, analysis, and file-integrity
checks are separate invocations.

Current manual commands and matrix coverage are documented in
[experiments/MANUAL_VALIDATION.md](experiments/MANUAL_VALIDATION.md).
Actual command plans and project-root setup are in
[experiments/plans/README.md](experiments/plans/README.md); named directories
are configured once in `experiments/plans/paths.yaml`.
For SAME_PTE and random H1/H2/H4 access, use the
[MC random plan generator and run instructions](experiments/MC_RANDOM_ACCESS.md).
Historical runner commands in old reports describe their recorded commits,
not current executable entrypoints.

**All delivered simulation plans require shared TestBenchServers before `--stage run`.**
Building firmware does not start them. Follow the run manual's Server startup,
READY check, task execution and explicit shutdown steps; a missing socket is not
a firmware failure. The plans reuse eight hardware environments; firmware build remains separate.

## Core correctness-image scope

This list describes the original core image, not every target. MC and random
profiles have their own sections and explicit plans.

- one hart;
- M -> HS -> VS;
- `vsatp=Bare` in the main and Phase-1 suites;
- `vsatp=Sv39` in the Phase-6 implicit guest-store suite;
- `hgatp=Sv39x4`;
- 4 KiB G-stage leaves;
- Svadu enabled through `menvcfg.ADUE` and `henvcfg.ADUE`;
- normal RV64 `SD` stores;
- `HDLTCTL=0x681`, `HDLTIDX=0x682`;
- dirty-log buffer-full exception cause `0x18`.

The images export `pass` and `fail` ELF symbols for simulator termination.  The
correctness image emits dirtygen ABI v5; the independent performance image
emits `SHDLT_DIRTYGEN_PERF` ABI v1 through the VexiiRiscv test UART MMIO
addresses.

## Directory boundary

```text
Makefile                 standalone riscv64-elf build
linker.ld                complete linker script
include/runtime.h        minimal CSR/PTE/privilege definitions
include/dirtygen.h       ABI v5 structures and assembly offsets
include/phase1.h         failure-atomicity directed-test definitions
include/phase6.h         implicit guest-store directed-test definitions
include/dirtygen_perf.h  performance configuration and result ABI
include/dirtygen_epoch.h shared dirty-epoch discovery/rearm data plane
include/dirtygen_perf_epoch.h      single-hart epoch ABI v1
include/dirtygen_perf_mc_epoch.h   multi-hart epoch ABI v1
include/dirty_log_check.h
src/startup.S            reset, M/HS/VS, traps, storage, pass/fail
src/page_table.c         private Sv39x4 construction
src/dirtygen.inc.S       guest workloads and HS trap lifecycle
src/phase1.inc.S         Phase-1 guest workload and trap lifecycle
src/phase6.inc.S         Phase-6 guest workload and trap lifecycle
src/dirtygen_perf.inc.S  timed UNIQUE/REPEAT guest workloads
src/dirtygen.c           descriptors, validation, records, summaries
src/phase1.c             Phase-1 state validation and report
src/phase6.c             Phase-6 page tables, validation, and report
src/dirtygen_perf.c      performance fixture, oracle, and buffered output
src/dirtygen_perf_epoch.c     single-hart dirty-epoch coordinator
src/dirtygen_perf_mc_epoch.c  multi-hart dirty-epoch coordinator
src/dirtygen_epoch.c          shared scan/log normalization and D-bit rearm
src/dirty_log_check.c    exact GPA-set checking
src/dirty_log_random.c   deterministic reference pattern
tools/reporting/core_abi.py ABI v4/v5 parser and validator
tools/reporting/fault_atomicity.py   Phase-1 report validator
tools/reporting/implicit_vs_pte.py   Phase-6 report validator
tools/reporting/perf.py  performance validator and CSV/JSON exporter
tools/campaigns/execute.py  explicit command-plan executor
tools/analysis/perf_compare.py paired B0--B3 comparison and robust statistics
tools/{reporting,campaigns,analysis,audits,inputs,isa,trace,shared}/
                        current tools grouped by use; no old-path wrappers
tests/test_report.py
tests/test_fault_atomicity.py
tests/test_implicit_vs_pte.py
tests/test_perf_report.py
tests/test_perf_campaign.py
tests/test_perf_compare.py
```

No source, header, linker script, or make fragment outside this directory is
used by the build.
All `build/` paths mentioned here or in historical reports denote generated
ELFs, traces, logs, manifests, or analysis output; they are not source inputs.

## Build

The expected compiler prefix is `riscv64-elf`:

```bash
make clean
make
```

The default image contains cases `0:32`.  A smaller audit/smoke image can be
built without editing sources; for example, the two overflow/logger-off
boundary cases are:

```bash
make clean
make CASE_FIRST=30 CASE_LIMIT=32
```

The directed suites use separate build directories and do not change the
32-case image ABI:

```bash
make phase1
make phase6
make perf
make perf-rvls-smoke
make perf-isolated PERF_ISOLATED_CONFIG=12
```

The performance targets produce, respectively:

```text
build/perf/dirtygen_perf.elf
build/perf-rvls-smoke/dirtygen_perf.elf
build/perf-isolated-c12/dirtygen_perf.elf
```

The full image contains 32 configurations and 192 samples.  The smoke image
contains UNIQUE/pages=8 and REPEAT/operations=128 for B0--B3, for 48 samples.
Each configuration has one warmup followed by five measured repetitions.

An isolated image selects exactly one config ID (0--31) and therefore emits
one warmup plus five measured samples without first running another workload
or baseline.  The selected ID is stored in a fixed-size
`.data.perf_selection` object.  It is not compiled into the coordinator or
guest workload, so isolated variants must have identical `.text`,
`.text.init`, workload code, and key symbol addresses; only their selection
data and complete ELF hashes may differ.  Isolated result parsing and
cross-process B0--B3 pairing are separate from the existing full, smoke, and
sensitivity report interface.

Scheduled builds use the same firmware and select only the order in which the
four baselines run within each workload group:

```text
S0: B0 B1 B3 B2
S1: B1 B2 B0 B3
S2: B2 B3 B1 B0
S3: B3 B0 B2 B1
```

The runner supplies `DIRTYGEN_PERF_SCHEDULE_ID=0..3` at compile time and puts
the resulting images in `build/perf-{suite}-s{0..3}/`.  Its `sensitivity`
profile contains only UNIQUE/pages=128 and REPEAT/operations=4096, again for
all four baselines.  Omitting the schedule macro keeps the legacy increasing
config order used by `make perf` and `make perf-rvls-smoke`.

## Performance measurement model

All four baselines run the same guest code, address sequence, page-table
layout, tracked region, and workload values.  They differ only in the initial
G-stage PTE.D value and logger enable state:

| Baseline | Initial PTE.D | Logger |
|----------|--------------:|:------:|
| B0       | 1             | off    |
| B1       | 1             | on     |
| B2       | 0             | off    |
| B3       | 0             | on     |

UNIQUE stores one 64-bit word to each selected 4 KiB page.  REPEAT performs
the selected number of stores to one word on the first page.  Fixture data and
log-buffer sentinel initialization run before all measured intervals.

The VS workload interval is bounded by `rdcycle`/`rdinstret`, contains only the
store loop and its final `fence rw,rw`, and excludes PTE rearm, HFENCE, logger
reset, collection, oracle work, and UART output.  `prepare_cycles` covers PTE
rearm and readback, HFENCE, INDEX reset, and logger programming.
`collect_cycles` begins at the first HS trap instruction and ends after the
logger is frozen and `[0, min(INDEX, 512))` has been copied.  `epoch_cycles`
covers the complete prepare, guest, and collect sequence.  Oracle checks run
after collection, and all records are emitted only after every sample ends.

Outputs are placed under `build/`:

```text
dirtygen.elf
dirtygen.bin
dirtygen.asm
dirtygen.map
```

## VexiiRiscv simulation

Use the explicit build/execution plans in [the run manual](experiments/plans/README.md).
They contain shared-Server client arguments, named environments and per-task trace
policy. Architecture and RVLS are separate tasks, not modes inferred from paths.
The original core correctness image still requires its own explicit configuration
and RVLS; the performance plans do not replace that test.

## Performance reporting and campaign runner

The tracked `input-files.yaml` records paths to frozen evidence and other
external inputs used by the dirtygen tools. It requires PyYAML. Explicit input
arguments override those defaults; output directories are always supplied on
the command line (or derived next to an explicitly selected input).

Parse selected console files and execution records into samples JSON with:

```bash
python3 -m tools.reporting.parse --inputs USER_PLAN.yaml --root /absolute/input/root
make report PARSE_INPUTS=USER_PLAN.yaml PARSE_ROOT=/absolute/input/root
make test-perf
```

The parser independently checks the configuration mapping, sample keys,
PTE.D and log bitmaps, INDEX, data/buffer errors, and firmware status.  It does
not use cycle values or relative performance as correctness predicates.

### Explicit execution plans

Run from this directory, using commands and ordering supplied in a user YAML:

```sh
python3 -m tools.campaigns.execute --stage run --plan USER_PLAN.yaml \
  --root /absolute/command/root --output /absolute/new/execution-state \
  --control /absolute/control.json
```

See [experiments/README.md](experiments/README.md) for the data contract.
After explicit YAML path binding, the executor runs each task's argv, cwd and environment, records
console and exit status, and does not choose a suite or interpret results.
Independent commands use the flat `execution.tasks` list, with concurrency controlled only by
the required control file's `jobs`; there are no backend/mode/block barriers. Supply independent build/output
workspaces and simulator names in the command data when running concurrently.

Required control JSON is `{"jobs": N}`, with any nonnegative integer N.
It is the only task-concurrency setting; plans must not define `execution.jobs`.
Zero, SIGINT or SIGTERM stops new tasks and drains those already running.
A paused run can be continued with the same plan and `--resume`.
The required `--stage build|run` must match `execution.stage`. Explicit
`--rebuild` and `--rerun` archive declared outputs before restarting that stage;
see the run manual for scope, retained ELFs and history-path mapping.
Nonzero exits and timeouts stop new work; failed/running records cannot resume.
There is no automatic retry, diagnostic replay, parsing, hash scan or PASS
inference. Run parsing and analysis explicitly afterwards; handle failures
manually. File lists and hashes belong to the separate file-integrity tool.

Former campaign/ISA execution CLIs are retired and fail with a migration
message. Their remaining importable helpers serve existing offline consumers,
not an alternative execution path. Old suite schedules and commands remain
in Git history; the executor never expands a hidden matrix.

Comparisons consume explicitly selected parser results, independently of execution
and file-integrity checks. From this directory:

```bash
python3 tools/analysis/perf_compare.py \
  --inputs /path/to/perf-pairs.yaml --root /path/to/workspace \
  --output build/selected-perf-comparison
```

The YAML supplies source files, sample selection, repetitions and baseline pairs;
see [the interface and synthetic examples](experiments/README.md#selected-result-analysis).
Warmups are excluded. Each repetition is paired before calculating `B1-B0`,
`B2-B0`, `B3-B2`, `B3-B0`, and `B3-B1`. Median/MAD/inclusive IQR describe those
paired values, not independent baseline medians. Negative or zero deltas are
valid observations, not correctness criteria. Execution ordering and file hashes
are handled by their separate tools, never reconstructed by the comparator.

## Multi-hart performance harness

The independent `dirtygen_perf_mc.elf` harness builds one fresh-process
selection at a time for 1, 2, or 4 harts:

```bash
make perf-mc PERF_MC_HARTS=2 \
  PERF_MC_WORKLOAD=private-weak PERF_MC_BASELINE=3

```

The three workloads are `private-strong`, `private-weak`, and `same-pte`.
Supply build and simulator commands as separate tasks in an explicit execution plan.
Each ELF contains one fixed selection and emits one warmup plus five measured
samples. Every participating hart has a private stack, result page, logger
buffer, and cache-line-sized command slot. Hart 0 owns page-table preparation,
post-run validation, and UART output; barriers and local `HFENCE.GVMA`s remain
outside the guest counter window.

The existing offline MC trace checker uses ABI-v2 HS
sample-epoch symbols to attribute raw physical logger lifecycles to a hart and
sample. A known hart/source/attempt identity owns its terminal event, even if
that event is outside the narrower retired timing window. It never assigns an epoch from `INDEX` or a logger-address
guess. Architectural log entries are only `[0, INDEX)`; for SAME_PTE/B3, a
changed invalid tail slot is accepted only when an exact same-hart/sample
`pending -> superseded` physical event explains its slot, address, and data.
Trace collection, simulator configuration, and fresh-process invocation must
be specified in the execution plan. Parsing and provenance are separate steps.
PREFILLED_SAME_PTE uses a separate image and only accepts 2/4 harts with
B2/B3:

```bash
make perf-mc-prefilled PERF_MC_HARTS=4 PERF_MC_BASELINE=3

```

Before the measured single-store window, every guest hart loads the shared
page and meets at a guest barrier. This increases the opportunity for multiple
harts to retain a local D=0 translation, but does not guarantee that every hart
will issue a PTE CAS. The timed-window bytes remain identical to the ordinary
`same-pte` single-store window. Physical append attempts and superseded writes
are accepted only from the raw tracer; the firmware reports architectural
PTE, INDEX, valid-log and per-hart HPM results. The report classifies each hart
as winner, loser or observer from the measured counters and lifecycle. Metadata
records a separate SHA256 for the exact timed-window bytes.

Selected MC results use the same explicit-input CLI:

```bash
python3 tools/analysis/perf_mc_compare.py \
  --inputs /path/to/mc-pairs.yaml --root /path/to/workspace \
  --output build/selected-mc-comparison
```

Ordinary groups pair B0--B3 by repetition and check per-hart operations/instret.
They report completion-cycle deltas and throughput. Optional scaling references
are named in YAML; no implicit H1/I0 or H2/H4 matrix is imposed. Optional trace
inputs are **generated, separately parsed trace reports**, not raw traces. Missing
physical diagnostics stay null/NOT_COLLECTED.

PREFILLED observations remain separate from ordinary paired performance. YAML
names the observation fields that must match before a B3-B2 delta can be formed
(e.g. attempts, participants and winner); unmatched observations remain present
with a null delta, not a correctness failure. All selected repetitions must exist.
No winner or attempt count is required globally. Existing output directories are
never overwritten. Generated comparison JSON/CSV is not source evidence.

## Dirty-epoch firmware profiles

PTE_SCAN_SERIAL is a historical exploratory Svadu D-bit scan baseline, not the
primary no-SHDLT dirty-logging baseline. Its retired build targets and campaign
commands remain available in the tested Git history (for example, commit
`6457c6baa3be20e1cc38d87d34b0b49d95f533d9`); they are not current tools.
Current WP_DIRTY/SHDLT and random-access workflows are documented below.

### Historical MC and ISA campaigns

The retired phase-based drivers no longer build or execute implicit matrices.
Historical gate sizes, launch orders, and tested commands are recorded in the
corresponding versioned reports. For a new run, explicitly list the desired
build/test commands, trace policy, timeout, workspace and ordering in user
execution data. No historical campaign is automatically adopted or retried.

RVLS callback fixtures and offline protocol checkers remain available as
source/helpers. Their compilation and execution must also be explicit tasks;
they are not launched by the executor as an implicit prerequisite.

## Independent audits

Audits inspect explicitly selected artifacts; they do not reproduce a historical
campaign, verify repository HEADs, build firmware or run a simulator. Historical
results remain in [SHDLT_VALIDATION_AUDIT.md](SHDLT_VALIDATION_AUDIT.md); its
commands belong to its recorded revision, not the current CLI.

From `benchmarks/dirtygen`:

```sh
python3 -m tools.audits.shdlt_validation --inputs /path/to/lifecycles.yaml --root /path/to/trace-root --output /path/to/result.json
python3 -m tools.audits.wp_epoch --inputs /path/to/pairs.yaml --root /path/to/elf-root --output /path/to/static.json
```

The lifecycle report has `scope=PHYSICAL_LIFECYCLE_ONLY`. It is not a complete
correctness, architectural attribution or performance verdict. Use the independent
contention/ISA trace checks for those event relations. File inventory/hash checking
is a separate `tools.audits.files` command. See [experiments/README.md](experiments/README.md)
for the data contracts. Output JSON and experiment traces are generated artifacts;
unit fixtures under `tests/data/` are versioned synthetic inputs.

## Dirty-log buffer boundary coverage

Cases `11:24` exercise the last writable slot, exactly-full fault, recovery,
control sizes 0/1/2, base alignment masking, and chained replacement-buffer
exhaustion.  Cases `30:32` add the two states that distinguish capacity from
the CSR value itself:

- `boundary_overflow_fault`: logging enabled, capacity 512, initial
  `HDLTIDX=513`; the store must fault without appending or changing the index;
- `boundary_log_off_full`: logging disabled, capacity 512, initial
  `HDLTIDX=512`; the store must complete, set PTE.D, preserve the index, and
  produce neither a log entry nor a dirty-log fault.

Each case runs one warmup plus five measured repetitions.  The guest-side
validator checks the final PTE and data in addition to entry, index, bitmap,
fault metadata, and buffer-sentinel invariants.

## Report validation

```bash
python3 -m tools.reporting.parse --inputs USER_PLAN.yaml --root /absolute/input/root
make test-report
```

The report validator supports existing ABI v4 logs and the current ABI v5
epoch records.  A report is accepted only when sample/fault/epoch/summary sets,
GPA bitmaps, PTE state, lifecycle counters, and `DIRTYGEN_END` all agree.

Protocol selection, source identity and sampling expectations belong to the
user's parsing data; see [experiments/README.md](experiments/README.md).
The former per-protocol CLIs are retired. Their decoder functions remain
importable; trace/ELF audits, statistics and file hashes are separate steps.
For WP epoch protocols, firmware status/error fields carry the existing
fault/accounting/rearm/timing checks; the parser does not rerun that software
oracle or convert measurement records through older ABIs.

## Provenance

The benchmark began as an incremental correctness extension of the
NaxSoftware Sv39x4 hypervisor tests.  This package freezes the required pieces
behind a standalone audit boundary and removes all build-time dependency on
that runtime.  The implementation remains covered by the repository MIT
license; see `LICENSE`.
## Historical Phase-2 ISA consistency profile

The corrected smoke/race/CTC suites require `PROFILE=isa`; their default remains
legacy. See [SHDLT_ISA_CONSISTENCY_AUDIT.md](SHDLT_ISA_CONSISTENCY_AUDIT.md).
Do not refresh the old binary manifest or overwrite its ELF files.

The old ISA campaign entrypoints are retired. Select the desired firmware
builds and simulator commands explicitly in execution data, and run the
appropriate parser separately. Do not refresh the historical binary manifest.
MC ABI v2 uses `build/perf-mc-v2-*`, CSR I-class fences and `5*N+5` instret;
ordinary/prefilled timed instruction windows are identical. HS sample epochs
own physical lifecycles; the narrower timed window is only a timing diagnostic.
The v2 comparison tooling rejects v1 input and incompatible timing contracts.
These runs are correctness validation, not a complete performance recollection.

See [the Spike minimal regressions](tests/isa/spike/README.md) for the independent
12-case existing-Spike check. The historical Phase-2 report defines its own
RVLS scope and trace policy; it is not a statement about current integration status.

## H1 random-page and burst measurement

The random workload targets share one guest loop: read a frozen page ID,
calculate its address, and execute an aligned 64-bit store of `i + 1` at offset
zero. The fixed matrix uses one hart, 128 tracked 4 KiB pages, 512 stores,
workload seeds 2/17/101 and simulation seed 2. `UNIFORM_RANDOM` samples pages
independently with replacement. `ROUND_ROBIN_BURST` rotates pages from zero;
`RANDOM_BURST` samples each new segment from every page except the previous one.
Both burst modes draw a fresh integer length in [1,8] and truncate the final
segment. Page switches do not end the dirty epoch.

`perf-wp-random-epoch` selects measurement WP_DIRTY or SHDLT with optimized
common rearm; `perf-wp-random-no-tracking` uses the same guest and sequence as a
`GUEST_WORKLOAD_ONLY / REFERENCE_ONLY` reference. The host generator is SplitMix64
with rejection sampling. Prepare new arrays and independently derived oracles
using [random-inputs](experiments/plans/random-inputs/README.md).
These are generated artifacts under the configured `runs` directory.

The historical recorded architecture matrix has 36 sources and 90 measured WP/SHDLT pairs.
Six compatible E0/seed-2 architecture sources are reused from the 12-process
architecture/RVLS gate; nine NO_TRACKING sources provide 45 original measured
reference observations. RVLS timings do not enter the architecture comparison.
Reference reuse across blocks does not create new random inputs or samples.
The new plans instead list all tasks explicitly and do not import gate samples
automatically. They remain NOT_RUN until actually executed by the user.

Run the directly related offline regressions from this directory:

```sh
make test-h1-random-tools
```

Select parsed results and pair membership in a YAML input document. Analysis does
not replay historical failure closures, consoles, or file-integrity audits:

```sh
python3 tools/analysis/h1_random.py \
  --inputs my-comparison.yaml --root . --output build/comparison-new
```

The comparison reads the selected parsed reports, checks pairing and Timing
Contract v2, and computes differences and ratios per repetition before aggregation.
Blocks and seeds come from the input document, not a fixed historical campaign.
See `experiments/README.md` for the input interface. File/hash inventories belong
to the separate file tool. `summary.json` and CSV/JSON samples are generated artifacts.
UNIFORM_RANDOM requested-burst counts are `null/NOT_APPLICABLE`; actual same-page
runs may exceed one access. Uncollected physical diagnostics remain
`null/NOT_COLLECTED`.
