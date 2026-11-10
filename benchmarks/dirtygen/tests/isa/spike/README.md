# Twelve Spike PTE/Svadu acceptance regressions

These are the twelve cases already used in the Spike recheck-removal audit,
now with buildable inputs inside NaxSoftware. No simulator hook is required.
They test ordinary RAM, not concurrent RTL walkers or an SBI implementation.

`pte_rsw.S` is the original source. Build only `FENCED=1` for acceptance:
RV32/RV64 times S/VS/G stages gives six tests. The software RSW write precedes
SFENCE.VMA/HFENCE.VVMA/HFENCE.GVMA, which precedes the affected store.

The remaining six original source files were not retained alongside the
previously executed ELF files. Their inputs here are explicit instruction-word
assembly, with decoded instructions and addresses in comments, recovered from
those ELF files. This is **not** a claim to have recovered the original source.
The fixed linker addresses are essential for their encoded PC-relative
instructions. `fixtures.json` retains the old ELF hashes and hashes of every
loadable section. Compare these section hashes explicitly before accepting a
reconstruction. Non-loadable symbol/attribute sections can differ.
The former scratch directory is not needed to rebuild these inputs.

| Fixture | Contract |
| --- | --- |
| remote-fence-before-access | Shared PTE RSW modification; release request; remote acquire and SFENCE.VMA **before** access; release acknowledgement and acquire inspection |
| hardware-d-shared-a0/a1 | Initial A=0/1; successful load prime, remote hardware D update, then local store; no intervening software PTE modification |
| store-then-load-fault0/fault1 | Hart 0 store before hart 1 load, optionally after hart 1's instruction-page fault; final full PTE retains A and D |
| predirty-a0-load | Initially A=0,D=1; load sets A without clearing D |

Some recovered symbol names (`writer_modify`, `reader_store`) describe older
variants; the instruction comments and the table above define these fixtures.
Do not add unfenced software-PTE-write variants to this acceptance matrix.

The old all-in-one runner was retired and its empty stub removed after
`499097c`. Supply explicit compiler/Spike commands to the independent executor;
record and verify files separately using `tools.audits.files`. See
[the staged workflow](../../../experiments/MANUAL_VALIDATION.md).
HTIF exit zero and the fixture oracle define acceptance; timeout is incomplete
validation. Archived binaries and logs under `build/` are generated artifacts,
not implicit inputs to the current tests.
