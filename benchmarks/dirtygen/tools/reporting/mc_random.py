"""MC random input binding and the independent guest-only B0 wire record."""
from tools.inputs import mc_random as inputs
from tools.reporting import epoch, wp_epoch, wp_measurement

REF = dict(timing_scope="GUEST_WORKLOAD_ONLY", role="REFERENCE_ONLY", epoch_protocol=False)
ID = ("sample", "warmup", "repetition")
HPM = ("d_transitions", "committed_appends", "pte_cas_attempts", "cas_retries")
ERRORS = ("initial_pte_errors", "pte_errors", "data_errors", "buffer_errors", "control_errors")
HART_FIELDS = ("sample", "hart", "warmup", "repetition", "cycle_start", "cycle_end", "workload_cycles",
               "instret_start", "instret_end", "workload_instret", "operations", "idx_before",
               "idx_after", "control_errors", *HPM, "scause", "sepc", "stval", "htval", "done", "status")
SAMPLE_FIELDS = ("sample", "hart_count", "workload", "baseline", "warmup", "repetition",
                 "total_operations", "max_local_cycles", *ERRORS, *HPM, "status")


def reference(stream, expected, dims, streams):
    def records():
        for line in stream:
            pos = line.find("SHDLT_DIRTYGEN_")
            if pos >= 0:
                tag, *fields = line[pos:].split()
                yield tag, epoch.parse_fields(fields, tag)

    iterator = records()

    def take(tag):
        name, fields = next(iterator, (None, {}))
        if name != inputs.REF_PREFIX + "_" + tag:
            raise ValueError(f"NO_TRACKING missing or unexpected {tag}: {name}")
        return fields

    harts = expected["hart_count"]
    identity = dict(hart_count=harts, workload=expected["workload"].upper().replace("-", "_"), baseline="B0")
    begin = take("BEGIN")
    if begin != dict(abi=2, **identity, **inputs.wire_identity(dims), samples=wp_epoch.RUNS):
        raise ValueError("NO_TRACKING selection differs from plan")
    samples = []
    for ordinal in range(wp_epoch.RUNS):
        sample = take("SAMPLE")
        wp_epoch._require_schema({k: v for k, v in sample.items() if k != "baseline"},
                                 tuple(k for k in SAMPLE_FIELDS if k != "baseline"), "NO_TRACKING SAMPLE")
        stamp = dict(sample=ordinal, warmup=int(not ordinal), repetition=max(0, ordinal - 1))
        if (any(sample.get(k) != v for k, v in {**identity, **stamp}.items()) or
                sample["total_operations"] != dims["total_operations"] or
                any(sample[k] for k in (*ERRORS, *HPM, "status"))):
            raise ValueError("NO_TRACKING sample identity, PTE, data, logger or HPM failure")
        rows = []
        for h in range(harts):
            row = take("HART")
            wp_epoch._require_schema(row, HART_FIELDS, "NO_TRACKING HART")
            wanted = dict(stamp, hart=h, scause=10, done=1, operations=inputs.OPERATIONS,
                          workload_instret=inputs.INSTRET)
            if (any(row[k] != v for k, v in wanted.items()) or
                    any(row[k] for k in (*HPM, "idx_before", "idx_after", "control_errors", "status")) or
                    row["instret_end"] - row["instret_start"] != inputs.INSTRET or
                    row["cycle_end"] - row["cycle_start"] != row["workload_cycles"] or
                    not row["workload_cycles"]):
                raise ValueError(f"NO_TRACKING sample {ordinal} hart {h} counter or isolation failure")
            rows.append(row)
        if max(r["workload_cycles"] for r in rows) != sample["max_local_cycles"]:
            raise ValueError("NO_TRACKING runtime is not the maximum local delta")
        # Distinct pages here describe the input. B0 has no canonical bitmap.
        samples.append(dict(sample, **dims, **REF, harts=rows, workload_cycles=sample["max_local_cycles"]))
    end = take("END")
    if end != dict(samples=wp_epoch.RUNS, failures=0, status=0) or next(iterator, None) is not None:
        raise ValueError("NO_TRACKING failed or trailing records")
    return dict(schema="shdlt-dirtygen-mc-random-reference-v1", protocol=inputs.REF_PREFIX,
                status="PASS", profile="mc", workload=expected["workload"], backend="no-tracking",
                hart_count=harts, value=expected["value"], workload_seed=expected["workload_seed"],
                streams=streams, begin=begin, samples=samples, end=end, **REF)


def parse(stream, expected, protocol):
    workload, harts, pages, seed = (expected[k] for k in ("workload", "hart_count", "value", "workload_seed"))
    _, dims, streams, _ = inputs.inputs(workload, harts, pages, seed)
    if expected["sequence_sha256"] != dims["sequence_sha256"]:
        raise ValueError("random plan input digest mismatch")
    if protocol == inputs.REF_PREFIX:
        if (expected["backend"], expected["mode"], expected["block"]) != ("no-tracking", "architecture", "R"):
            raise ValueError("NO_TRACKING requires its own architecture reference block")
        return reference(stream, expected, dims, streams)
    if expected["backend"] not in wp_measurement.BACKENDS or expected["block"] not in ("E0", "E1", "G"):
        raise ValueError("invalid random epoch backend or block")
    document = wp_measurement.parse_console(stream, "mc-random")
    return wp_measurement.validate_console(document, "mc-random", workload, pages, harts,
                                            expected["backend"], workload_seed=seed)
