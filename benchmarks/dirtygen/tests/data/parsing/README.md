# Console parser fixtures

These versioned files are synthetic protocol examples, not experimental results.
`protocols.json` supplies protocol selection, expected identity/counts and selected
output assertions to the same parser. `firmware-errors.json` selects actual error
fields for failure tests. Random input metadata (including its synthetic digest)
is a fixture, not a newly sampled workload or a claim of file integrity.

Tests never build firmware or run a simulator. File integrity, ELF/trace audits
and performance statistics remain separate operations.
