"""The 64-byte MC ACCESS selection and its per-hart workload contract."""
WIRE_SCHEMA = 3
PREFIX = f"SHDLT_DIRTYGEN_WP_MC_ACCESS_MEASUREMENT_V{WIRE_SCHEMA}"
AUDIT_TRACE_FLAG = "--mc-access-audit-trace"
AUDIT_TRACE_FILE = "audit-trace.log"
MAGIC = 0x53484D4341433033
REARM = "CACHELINE_STRIPED"
REARM_ID = 2
CAPACITY = 512
WORKLOAD_IDS = {"repeat-private": 4, "repeat-shared": 5,
                "unique-private": 6, "unique-shared": 7}


def dimensions(workload, harts, operations):
    if workload not in WORKLOAD_IDS or harts not in (1, 2, 4):
        raise ValueError("invalid MC ACCESS workload or hart count")
    pattern, layout = workload.split("-")
    if harts == 1 and layout == "shared":
        raise ValueError("H1 shared refers to the private physical source")
    if operations not in (1, 2, 4, 8, 16, 32, 64):
        raise ValueError("invalid MC ACCESS per-hart parameter")
    pages = operations if pattern == "unique" else 1
    return dict(pattern=pattern.upper(), layout=layout.upper(), pages_per_hart=pages,
                stores_per_hart=operations, total_operations=harts * operations,
                tracked_pages=CAPACITY, distinct_dirty_pages=pages * (harts if layout == "private" else 1))
