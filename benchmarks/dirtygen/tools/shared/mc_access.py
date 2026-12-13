"""The 64-byte MC ACCESS selection and its per-hart workload contract."""
PREFIX = "SHDLT_DIRTYGEN_WP_MC_ACCESS_MEASUREMENT_V1"
AUDIT_TRACE_FLAG = "--mc-access-audit-trace"
AUDIT_TRACE_FILE = "audit-trace.log"
MAGIC = 0x53484D4341433031
CAPACITY = 512
WORKLOAD_IDS = {"repeat-private": 4, "repeat-shared": 5,
                "unique-private": 6, "unique-shared": 7}


def dimensions(workload, harts, operations):
    if workload not in WORKLOAD_IDS or harts not in (1, 2, 4):
        raise ValueError("invalid MC ACCESS workload or hart count")
    pattern, layout = workload.split("-")
    if harts == 1 and layout == "shared":
        raise ValueError("H1 shared refers to the private physical source")
    # Archived ACCESS v1 reports also used 128 (both patterns) and 4096 (REPEAT).
    if operations not in (1, 2, 4, 8, 16, 32, 64, 128) and not (pattern == "repeat" and operations == 4096):
        raise ValueError("invalid MC ACCESS per-hart parameter")
    pages = operations if pattern == "unique" else 1
    return dict(pattern=pattern.upper(), layout=layout.upper(), pages_per_hart=pages,
                stores_per_hart=operations, total_operations=harts * operations,
                tracked_pages=CAPACITY, distinct_dirty_pages=pages * (harts if layout == "private" else 1))
