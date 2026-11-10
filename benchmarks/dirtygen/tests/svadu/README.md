# Independent Svadu H2 shared-PTE observer fixture

`shared_pte_observer.S` extends the historical H2 shared-PTE A/D fixture with
a deterministic guest handoff:

1. Hart 0 loads a leaf whose G-stage PTE starts with `A=D=0`.
2. Hart 1 acquires that completion, stores `0x12345`, then releases completion.
3. Hart 0 acquires it, loads `0x12345`, then stores `0x67890` to the same page.

The synchronization page has `A=D=1` and is separate from the tested page.
Both harts execute a local `HFENCE.GVMA` after software initializes the shared
page table and before entering the guest. There is no software PTE write or
extra HFENCE between the two guest stores: the intervening D update is made by
hardware. The M-mode oracle requires both guest ECALLs, no guest error, the
complete expected final leaf PTE and final data before either hart can PASS.

The ISA requires an atomic comparison of the complete PTE, retry on mismatch,
and exact D for an explicit store. It does not require a particular CAS winner,
CAS count or mismatch. This fixture records an observed mismatch if there is
one; `NOT_OBSERVED` is not an ISA failure and does not claim that the RTL retry
path was exercised. PMP/PMA PTE-write faults are outside this fixture.

## Current execution boundary

The former all-in-one `tools.isa.svadu_h2_observer` CLI is retired.
Its trace-checking functions remain library helpers; it no longer builds an
ELF, checks branch HEADs or launches architecture/RVLS runs.
Explicit build and simulator commands must be supplied separately to the
[staged executor](../../experiments/README.md). The delivered performance
[plan catalog](../../experiments/plans/catalog.yaml) does not include this
fixture; do not substitute a performance gate for its correctness test.

From the dirtygen directory, run its offline checks with:

```sh
python3 -m unittest tests.svadu.test_shared_pte_observer tests.svadu.test_pmp_pte_fault -v
```

These use synthetic trace fixtures, not a new RTL/RVLS acceptance run.

## G-stage implicit PTE write denied by PMP

`baremetal/hypervisor/slat_VS_39_ad_pmp_fault` isolates the PMP case. A
high-priority R-only PMP entry covers the G-stage leaf-table page; another
entry allows code and target data. A guest store with `A=D=1` first succeeds.
After software resets the leaf and executes `HFENCE.GVMA`, an `A=0` guest
load must trap with load access fault, and an `A=1,D=0` guest store must trap
with store access fault. The M-mode oracle compares the precise guest PC,
complete PTE, and target data. PMP CSR updates are followed by `SFENCE.VMA`
and `HFENCE.GVMA`.

The old `tools.isa.svadu_pmp_pte_fault` CLI is also retired. A new real run
needs explicit build/execution data, followed by independent parsing,
trace checking and file inventory. The source is under NaxSoftware
`baremetal/hypervisor/slat_VS_39_ad_pmp_fault`; it is not part of the
standalone dirtygen performance build.

The trace oracle rejects a successful implicit PTE update or retirement of
either faulting guest instruction. Failed physical attempts are diagnostics,
not a required architectural count; firmware PASS and RVLS final drain remain
hard requirements.

The RTL may report `error=1,updated=1` when a CAS comparison hits but PMP
denies the PTE write. RVLS must preserve those raw bits while treating the
event as a failed, non-committing PTE update.
