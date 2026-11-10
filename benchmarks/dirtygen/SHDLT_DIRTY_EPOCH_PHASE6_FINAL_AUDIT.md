# SHDLT dirty-epoch Phase 6 final audit

## Result

Phase 6 passes. The static audit matched all 34 frozen epoch ELF artifacts,
proved the required `FENCE.I` path in all 18 multi-hart ELF files, checked the
software PTE rearm publication and local `HFENCE.GVMA` paths in all 34 files,
and matched all frozen historical and aggregate evidence.

No console was replayed and no performance statistic was recomputed. Each of
the 68 successful sources had already made a zero parser exit code a campaign
gate; all source records share the same complete fingerprint; and the frozen
manifest, comparison, and summary hashes still match. Running the same parser
over the same bytes would repeat the existing oracle rather than add an
independent one. None of the escalation triggers—hash drift, parser drift,
status/exit-code contradiction, or cardinality mismatch—was present.

## Static instruction audit

The read-only audit recalculated every manifest fingerprint, including the ELF,
selection, workload window, timed window, and `.text.init` hashes. Results were
34/34 ELF files and 17/17 backend pairs matched.

For every multi-hart ELF, the actual `_start` disassembly contains this ordered
active-hart path:

1. the active-hart guard;
2. the call to `dirtygen_perf_mc_boot`, which performs guest-code copying and
   page-table initialization;
3. an immediately following `FENCE.I` with encoding `0x0000100f`;
4. guest entry by `mret`.

All 18/18 multi-hart ELF files passed, and each backend pair has identical
startup-code hashes. The 16 single-hart ELF files do not copy guest code at
runtime, so the `FENCE.I` requirement is recorded as `NOT_APPLICABLE`, not as a
missing instruction.

The epoch completion disassembly was also checked against the actual control
flow. On the hart-0 path, the common `rearm_from_bitmap` call precedes the
release publication and the local `HFENCE.GVMA`. On observer paths, the
acquire-poll path converges on that same local HFENCE. The single-hart path
contains its ordered release/HFENCE/acquire sequence. These checks passed for
34/34 ELF files.

The targeted audit suite contains positive coverage and negative cases for a
missing or misplaced `FENCE.I`, a compressed instruction inserted between boot
and `FENCE.I`, missing observer acquire convergence, release before rearm, ELF
hash drift, backend startup drift, and output overwrite. It passed 10/10. The
complete dirtygen Python suite passed 232/232.

## Historical and aggregate evidence

All 68 source records passed both simulator and report gates and carry source
fingerprint `0d9625b93cad3155057e8f183ab52ac779af5a6ed12d41fbcb604852139f6ab0`.
The 168 files named by that fingerprint still match their recorded SHA-256.

The four Phase 1–4 reports and seven associated inputs/results files extracted
from that fingerprint match their campaign-time SHA-256. None changed between
NaxSoftware baseline `327f6928ab4402a2af538aac01847123efbe2dd4` and the
audit tool commit. The 61-file protection snapshot, all 43 frozen manifest
entries, and the three top-level gitlinks also match.

The Phase 5 aggregate remains closed and internally separate from earlier
failures:

| Evidence | Result |
|---|---:|
| Fresh-process sources | 68/68 |
| Raw samples | 408/408 |
| Measured samples | 340/340 |
| Backend groups | 34/34 |
| Per-repetition pairings | 170/170 |
| Aggregate evidence files | 10/10 SHA-256 match |
| Preserved failed campaign manifests | 3/3 still failed |

The preserved failures are the Phase 4 four-worker resource campaign, the
initial Phase 5 H1 HPM-assumption failure, and the later Phase 5 host-resource
timeout. Their manifests retain failed status and are not sources of the final
PASS comparison.

## Reproduction and provenance

The campaign tested VexiiRiscv `1f29cf11971232d967fb8eb5bd47b3d17590ba1c`,
NaxSoftware `436c12b00c3e0b2b27774e33f7eb4bb406f22360` plus its recorded
dirty-source fingerprint, Spike `3bb8c37b3a9f0d690fe9726ff942feb4ef0773ae`, and
RVLS `bf8d5fb95eab316d129f5f45c6f0a499eb0c8a87`. The static audit ran from
NaxSoftware tool commit `dc0f03c21891d46ab27c882d28b04b256bec1887`; the
other repository work heads were unchanged.

From `ext/NaxSoftware/benchmarks/dirtygen`, reproduce the read-only audit with:

```text
python3 tools/audit_dirtygen_epoch_phase6.py \
  --campaign build/campaign/dirtygen-epoch-phase5/epoch-phase5-full-j3-t10800-20260915 \
  --phase5-inputs audit/shdlt_dirtygen_epoch_phase5_inputs.json \
  --phase5-results audit/shdlt_dirtygen_epoch_phase5_results.json \
  --output-dir build/audit/dirtygen-epoch-phase6-static-v4
```

The ignored output hashes are recorded in the Phase 6 inputs and results JSON.
The tool refuses to overwrite an existing output directory, so reproduction
must select a new directory name or first preserve the recorded directory.

## Boundary

This audit did not rebuild ELF files, parse UART consoles, recompute performance
statistics, or start TestBench/RVLS. It did not modify firmware, RTL, Spike,
RVLS, previous reports, historical campaigns, or top-level gitlinks. No new
performance claim is made; Phase 5 remains the performance result, while this
phase closes static instruction and provenance evidence only.

## Script-path provenance

The reproduction command above retains its historical script path. That path
is present at NaxSoftware commit `5df4ef5e4656ba0984bed96095380004f70dcb65`;
purpose-based names start at `f769dece0cbf5a86331fa2952c635bb18f083023`.
These commits locate scripts, not a new test run. The report before this note
remains available in the `f769dec` Git tree.
