"""Check the MC guest-copy instruction synchronization at boot."""

import re


class AuditError(RuntimeError):
    pass


def validate_mc_start_disassembly(disassembly: str) -> dict[str, int]:
    match = re.search(
        r"(?m)^[0-9a-f]+ <_start>:\n(?P<body>(?:^(?!\s*$).*$\n?)*)",
        disassembly)
    if match is None:
        raise AuditError("ELF disassembly lacks _start")
    lines = [line for line in match.group(0).splitlines()
             if re.match(r"\s*[0-9a-f]+:\s+[0-9a-f]{4,8}\s+", line)]
    guard = next((i for i, line in enumerate(lines)
                  if "bgeu" in line and "dirtygen_perf_mc_park" in line), None)
    boot = next((i for i, line in enumerate(lines)
                 if "dirtygen_perf_mc_boot" in line), None)
    mret = next((i for i, line in enumerate(lines) if "mret" in line), None)
    fence = next((i for i, line in enumerate(lines)
                  if re.search(r"\b0000100f\b", line)), None)
    if guard is None or boot is None or mret is None or fence is None:
        raise AuditError("_start lacks active-hart guard, boot call, FENCE.I, or guest-entry mret")
    if not guard < boot < fence < mret or fence != boot + 1:
        raise AuditError("_start does not order guard, boot, FENCE.I, and mret")
    return {"guard_instruction": guard, "boot_instruction": boot,
            "fence_i_instruction": fence, "mret_instruction": mret}
