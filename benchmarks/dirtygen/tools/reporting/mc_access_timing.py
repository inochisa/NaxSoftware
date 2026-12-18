"""MC ACCESS. Only subtract timestamps from the same hart and sample."""

from tools.reporting.wp_epoch import ReportError
from tools.shared.analysis_inputs import summarize
from tools.shared.mc_access import CAPACITY
from tools.inputs import mc_random

LOG_FIELDS = ("exit_ready", "local_entries")
LOCAL_FIELDS = ("join_begin", "join_end", "rearm_begin", "rearm_end",
                "local_rearm_pages", "local_rearm_errors",
                "hfence_begin", "hfence_end", "reset_begin", "reset_end", "resume_ack")
FAULT_FIELDS = ("sample", "hart", "fault_index", "page", "first",
                "fault_cycle_start", "fault_cycle_end")
POLICY = "EXIT_BEFORE_GLOBAL_JOIN"
FAULT_SCOPE = "HS_ENTRY_TO_PRE_SRET"


def local_cycles(sample, hart, wp):
    """Global phases seen by hart 0 subdivide, never extend, its local timeline."""
    h = hart["hart"]
    context = f"sample {sample['sample']} hart {h}"
    phases = ["workload_cycles", "exit_cycles"]
    times = [hart["cycle_start"], hart["cycle_end"]]
    if not wp:
        if hart["local_entries"] != hart["idx_after"]:
            raise ReportError(f"{context} local harvest differs from frozen INDEX")
        times.append(hart["exit_ready"])
        phases.append("local_harvest_cycles")
    times.extend([hart["join_begin"], hart["join_end"]])
    phases.append("join_wait_cycles")
    active = not h or sample["rearm_mode"] == "PARALLEL"
    if active:
        times.extend([hart["rearm_begin"], hart["rearm_end"]])
        phases.extend(["rearm_dispatch_cycles", "local_rearm_cycles"])
    times.extend(hart[k] for k in ("hfence_begin", "hfence_end", "reset_begin", "reset_end", "resume_ack"))
    phases.extend(["rearm_sync_wait_cycles", "local_hfence_cycles", "hfence_sync_cycles",
                   "local_reset_cycles", "reset_resume_wait_cycles"])
    costs = {name: b - a for name, a, b in zip(phases, times[:-1], times[1:], strict=True)}
    if any(value < 0 for value in costs.values()) or costs["workload_cycles"] != hart["workload_cycles"]:
        raise ReportError(f"{context} local boundaries reversed or workload differs")
    if h == 0 and not (
            hart["join_end"] <= sample["quiesce_boundary"] <= sample["harvest_boundary"] <=
            hart["rearm_begin"] < hart["rearm_end"] <= sample["rearm_boundary"] <=
            hart["hfence_begin"] <= hart["hfence_end"] <= sample["hfence_boundary"] <=
            hart["reset_begin"] <= hart["reset_end"] <= sample["backend_reset_boundary"] <=
            hart["resume_ack"] <= sample["resume_boundary"]):
        raise ReportError(f"{context} coordinator/global boundaries differ")
    elapsed = hart["resume_ack"] - hart["cycle_start"]
    if sum(costs.values()) != elapsed:
        raise ReportError(f"{context} local epoch does not close")
    if not active:
        costs.update(rearm_dispatch_cycles=None, local_rearm_cycles=None)
    if wp:
        costs["local_harvest_cycles"] = None
    costs["local_epoch_cycles"] = elapsed
    # Only local counters are available. Compensation for work hidden by peers
    # would require a common time base.
    costs["guest_overlap_cycles"] = None
    return costs


def validate_sample(sample, *, verify=False):
    """Check one FIRST per canonical page, independent of the PTE transition winner."""
    def derived(record, **values):
        if verify:
            for key, value in values.items():
                if key not in record or record[key] != value:
                    raise ReportError(f"sample {sample['sample']} derived {key} differs")
        else:
            record.update(values)

    wp = sample["harvest_backend"] == "WP_DIRTY"
    streams = mc_random.verify_sample(sample) if "sequence_sha256" in sample else None
    pages = sample["pages_per_hart"]
    first_pages = set()
    if len(sample["harts"]) != sample["hart_count"]:
        raise ReportError("incomplete MC ACCESS hart timings")
    harts = sample["hart_count"]
    dirty = {p for p in range(CAPACITY)
             if sample[f"canonical_bitmap{p // 64}"] & (1 << (p % 64))}
    parallel = harts > 1 and len({p // 8 for p in dirty}) > 1
    if (sample.get("rearm_mode") != ("PARALLEL" if parallel else "SERIAL") or
            sample.get("rearm_acks") != (harts if parallel else 0) or
            len(dirty) != sample["canonical_dirty_pages"] or len(dirty) != sample["rearm_pages"]):
        raise ReportError("MC ACCESS rearm mode, acknowledgement or page count differs")
    counts = [0] * harts
    for page in dirty:
        counts[(page // 8) % harts if parallel else 0] += 1
    for h, row in enumerate(sample["harts"]):
        if row["hart"] != h or row["sample"] != sample["sample"]:
            raise ReportError("MC ACCESS hart timing identity differs")
        context = f"sample {sample['sample']} hart {h}"
        if row.get("local_rearm_pages") != counts[h] or row.get("local_rearm_errors") != 0:
            raise ReportError(f"{context} rearm ownership or worker error")
        stamps = ("rearm_begin", "rearm_end")
        status = row.get("collection_status", {})
        if h == 0 or parallel:
            if (any(type(row.get(k)) is not int or k in status for k in stamps)
                    or row["rearm_begin"] >= row["rearm_end"]):
                raise ReportError(f"{context} missing or reversed worker interval")
        else:
            expected = None if verify else "NOT_APPLICABLE"
            if (any(k not in row or row[k] != expected for k in stamps) or
                    verify and any(status.get(k) != "NOT_APPLICABLE" for k in stamps)):
                raise ReportError(f"{context} serial peer cannot report a worker interval")
        derived(row, local_cycles=local_cycles(sample, row, wp))
        events = row["faults"]
        if len(events) != row["wp_faults"] or (not wp and events):
            raise ReportError(f"{context} fault timing count differs")
        if not wp:
            continue
        base = h * pages if sample["workload"].endswith("_PRIVATE") else 0
        previous = row["cycle_start"]
        order = streams[h]["first_visit_order"] if streams else range(base, base + pages)
        rank = {page: i for i, page in enumerate(order)}
        previous_rank = -1
        unique = 0
        for i, event in enumerate(events):
            page, first = event["page"], event["first"]
            start, end = event["fault_cycle_start"], event["fault_cycle_end"]
            if (event["sample"], event["hart"], event["fault_index"]) != (sample["sample"], h, i):
                raise ReportError(f"{context} fault identity/order differs")
            if rank.get(page, -1) <= previous_rank or first not in (0, 1):
                raise ReportError(f"{context} invalid fault page or kind")
            if not previous <= start < end <= row["cycle_end"]:
                raise ReportError(f"{context} fault outside workload or overlapping")
            if first:
                if page in first_pages:
                    raise ReportError(f"{context} repeated FIRST for page {page}")
                first_pages.add(page)
                unique += 1
            previous, previous_rank = end, rank[page]
            derived(event, fault_kind="FIRST" if first else "DUPLICATE", fault_cycles=end - start)
        total = sum(e["fault_cycles"] for e in events)
        if (unique != row["unique_faults"] or len(events)-unique != row["duplicate_faults"] or
                total > row["workload_cycles"] or len(events) != row["retry_count"] or
                len(events) != row["fault_hfences"]):
            raise ReportError(f"{context} fault timing/accounting differs")
        derived(row, wp_fault_cycles_total=total,
                wp_fault_fraction=total / row["workload_cycles"] if row["workload_cycles"] else None,
                wp_fault_cycles_per_faulted_page=total / len(events) if events else None,
                wp_fault_statistics=fault_statistics(events))
    if wp and first_pages != dirty:
        raise ReportError("WP FIRST pages differ from MC ACCESS canonical set")


def fault_statistics(events):
    return {kind: summarize([e["fault_cycles"] for e in events
                             if kind == "ALL" or e["fault_kind"] == kind])
            for kind in ("ALL", "FIRST", "DUPLICATE")}
