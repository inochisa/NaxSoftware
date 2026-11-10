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

Build the independent Svadu Spike and RVLS branches first (the runner checks
their exact HEADs), using the system toolchain:

```sh
make -C ext/riscv-isa-sim/build -j16 MARCH=rv64gc MABI=lp64d RISCV_PATH=/usr RISCV_NAME=riscv64-elf
make -C ext/rvls -B -j16
python3 ext/NaxSoftware/benchmarks/dirtygen/tools/isa/run_svadu_h2_observer.py \
  --output ext/NaxSoftware/benchmarks/dirtygen/build/wp-dirty/svadu-h2-observer-local
```

Run from the VexiiRiscv workspace root. The output directory must not exist.
The runner builds one ELF with `riscv64-elf-gcc`, runs architecture then RVLS
through Mill/TestBench with separate named workspaces, checks the committed
guest access order and PTE-CAS/store relationship, and preserves the ELF,
disassembly, console, trace and `results.json` in the ignored output directory.
Its offline negative tests can be run without simulation:

```sh
python3 -m unittest discover \
  -s ext/NaxSoftware/benchmarks/dirtygen/tests/svadu -p 'test_*.py' -v
```

## G-stage implicit PTE write denied by PMP

`baremetal/hypervisor/slat_VS_39_ad_pmp_fault` isolates the PMP case. A
high-priority R-only PMP entry covers the G-stage leaf-table page; another
entry allows code and target data. A guest store with `A=D=1` first succeeds.
After software resets the leaf and executes `HFENCE.GVMA`, an `A=0` guest
load must trap with load access fault, and an `A=1,D=0` guest store must trap
with store access fault. The M-mode oracle compares the precise guest PC,
complete PTE, and target data. PMP CSR updates are followed by `SFENCE.VMA`
and `HFENCE.GVMA`.

The paired runner requires the independent Svadu Spike/RVLS branches and a
rebuilt RVLS library. It saves the ELF, disassembly, console, raw trace,
commands, hashes, and results in a new ignored directory, refusing overwrite:

```sh
python3 ext/NaxSoftware/benchmarks/dirtygen/tools/isa/run_svadu_pmp_pte_fault.py \
  --output ext/NaxSoftware/benchmarks/dirtygen/build/wp-dirty/svadu-pmp-pte-fault-local
```

The trace oracle rejects a successful implicit PTE update or retirement of
either faulting guest instruction. Failed physical attempts are diagnostics,
not a required architectural count; firmware PASS and RVLS final drain remain
hard requirements.

Both paired runners retain their historical RVLS HEAD as the default. When
testing a rewritten Svadu model, pass its exact commit with
`--expected-rvls-head`; the result also records the loaded `rvls.so` SHA-256.
The RTL may report `error=1,updated=1` when a CAS comparison hits but PMP
denies the PTE write. RVLS must preserve those raw bits while treating the
event as a failed, non-committing PTE update.
