"""Audit MC measurement identity and parity using the existing trace checker."""
import argparse
from pathlib import Path

from tools.audits.wp_measurement import audit_access_selection, audit_repeat_selection
from tools.shared import mc_access
from tools.inputs import mc_random
from tools.reporting.mc_random import REF
from tools.reporting import mc_access_timing, wp_measurement as report
from tools.reporting.epoch import BAD_MARKERS
from tools.shared.input_files import read
from tools.shared.report_output import write_report


def command_contract(argv):
    names = ("--environment", "--seed", "--fail-after", "--dbus-ready-factor", "--memory-latency")
    return {name: argv[argv.index(name) + 1] for name in names}


def compare_sources(left, right, fields, hart_fields, *, same_backend):
    if "access_identity" in left or "access_identity" in right:
        if left["access_identity"] != right["access_identity"]:
            raise ValueError("MC ACCESS pair selection differs")
        modes = left["mode"], right["mode"]
        if (same_backend and modes != ("architecture", "rvls")) or (not same_backend and modes[0] != modes[1]):
            raise ValueError("MC ACCESS pair mode differs")
    if left["command_contract"] != right["command_contract"]:
        raise ValueError("execution config differs")
    for field in ("workload_sha256", "timed_window_sha256", "layout"):
        if left["selection"][field] != right["selection"][field]:
            raise ValueError(f"ELF {field} differs")
    if same_backend and (left["elf"] != right["elf"] or left["backend"] != right["backend"]):
        raise ValueError("mode pair backend/ELF differs")
    if not same_backend and (left["backend"], right["backend"]) != ("wp-dirty", "shdlt"):
        raise ValueError("backend pair identity differs")
    for a, b in zip(left["samples"], right["samples"], strict=True):
        for field in fields:
            if a[field] != b[field]:
                raise ValueError(f"sample {a['sample']} functional field differs: {field}")
        for ah, bh in zip(a["harts"], b["harts"], strict=True):
            for field in hart_fields:
                if ah[field] != bh[field]:
                    raise ValueError(f"sample {a['sample']} hart functional field differs: {field}")


def audit_trace(source, root, argv, planned, samples, elf):
    name = source["id"]
    access = source.get("protocol") in (mc_access.PREFIX, mc_random.PREFIX, mc_random.REF_PREFIX)
    compact = mc_access.AUDIT_TRACE_FLAG in argv
    full = "--with-rvls-log" in argv
    if (compact and (full or not access)) or "--trace-all" in argv:
        raise ValueError(f"{name}: incompatible trace options")
    trace_enabled = compact or full
    if access and trace_enabled != (source["expected"]["block"] == "G"):
        raise ValueError(f"{name}: MC ACCESS trace policy differs from block")
    for flag in ("--with-rvls-log", mc_access.AUDIT_TRACE_FLAG, "--no-rvls-check"):
        if (flag in argv) != (flag in planned):
            raise ValueError(f"{name}: executed trace/mode differs")
    folder = (root / source["console"]).parent
    trace_path = folder / (mc_access.AUDIT_TRACE_FILE if compact else "tracer.log")
    if (folder / ("tracer.log" if compact else mc_access.AUDIT_TRACE_FILE)).exists():
        raise ValueError(f"{name}: unexpected trace file for selected mode")
    if trace_enabled:
        if (root / argv[argv.index("--trace-output") + 1]).resolve() != trace_path.resolve():
            raise ValueError(f"{name}: trace output differs from source")
        if compact:
            with (root / source["console"]).open() as console:
                for line in console:
                    lower = line.lower()
                    if any(marker in lower for marker in BAD_MARKERS):
                        raise ValueError(f"{name}: simulator diagnostic: {line.strip()}")
        with trace_path.open() as stream:
            trace = report.check_trace(stream, samples, elf)
        if access:
            trace["scope"] = "MC_ACCESS_AUDIT" if compact else "FULL"
    else:
        if "--no-rvls-check" not in argv or trace_path.exists():
            raise ValueError(f"{name}: RVLS requires trace; disabled trace must be absent")
        trace = (dict(status="NOT_COLLECTED", requested=False, generated=False)
                 if source.get("protocol") == mc_random.REF_PREFIX else report.trace_not_collected(samples))
    return trace


def audit(plan, root):
    parsing = read(root / plan["parsing_inputs"])["parsing"]["sources"]
    tasks = {task["id"]: task for task in read(root / plan["execution_inputs"])["execution"]["tasks"]}
    rows = {}
    for source in parsing:
        name = source["id"]
        if name in rows:
            raise ValueError(f"duplicate audit source: {name}")
        samples = read(root / source["output"])
        expected = source["expected"]
        protocol = source.get("protocol", report.MC_PREFIX)
        reference = protocol == mc_random.REF_PREFIX
        random = protocol in (mc_random.PREFIX, mc_random.REF_PREFIX)
        if reference and any(samples.get(k) != v for k, v in REF.items()):
            raise ValueError(f"{name}: invalid reference scope")
        if (samples["status"] != "PASS" or samples["profile"] != "mc" or
                (not reference and samples["validation_profile"] != "measurement")):
            raise ValueError(f"{name}: report profile/status differs")
        for field in ("workload", "value", "hart_count", "backend"):
            if samples[field] != expected[field]:
                raise ValueError(f"{name}: report {field} differs")
        if len(samples["samples"]) != report.RUNS:
            raise ValueError(f"{name}: incomplete report")
        record = read(root / source["execution_record"])
        argv, planned = record["argv"], tasks[name]["argv"]
        if (record["task_id"] != name or record["exit_code"] != 0 or
                record["timed_out"] or record["interrupted"] or not record["ended_at"]):
            raise ValueError(f"{name}: execution incomplete")
        contract = command_contract(argv)
        if contract != command_contract(planned):
            raise ValueError(f"{name}: executed config differs from plan")
        elf = root / argv[argv.index("--load-elf") + 1]
        if elf.resolve() != (root / planned[planned.index("--load-elf") + 1]).resolve():
            raise ValueError(f"{name}: executed ELF differs")
        if protocol not in (report.MC_PREFIX, mc_access.PREFIX) and not random:
            raise ValueError(f"{name}: unsupported MC protocol")
        access = protocol == mc_access.PREFIX or random
        if access:
            if (samples.get("protocol") != protocol or
                    (not reference and samples["begin"].get("measurement_schema") != mc_access.WIRE_SCHEMA) or
                    samples["begin"]["selection_magic"] != (mc_random.MAGIC if random else mc_access.MAGIC)):
                raise ValueError(f"{name}: report wire identity differs")
            for flag in ("--plan", "--name"):
                if argv[argv.index(flag) + 1] != planned[planned.index(flag) + 1]:
                    raise ValueError(f"{name}: executed {flag} differs")
            selection = audit_access_selection(elf, expected)
            if random and any(samples["begin"].get(k) != v for k, v in mc_random.wire_identity(selection).items()):
                raise ValueError(f"{name}: ELF and random input differ")
            if not reference and samples["begin"].get("rearm_impl") != mc_access.REARM_ID:
                raise ValueError(f"{name}: report and ELF rearm implementation differ")
            for sample in samples["samples"]:
                if random and any(sample[k] != selection[k] for k in ("sequence_sha256", "workload_seed")):
                    raise ValueError(f"{name}: random source sequence differs")
                if reference:
                    if any(sample.get(k) != v for k, v in REF.items()) or "epoch_cycles" in sample:
                        raise ValueError(f"{name}: inconsistent reference metrics")
                    continue
                if sample.get("rearm_impl") != selection["rearm_impl"]:
                    raise ValueError(f"{name}: sample and ELF rearm implementation differ")
                mc_access_timing.validate_sample(sample, verify=True)
            mode = "architecture" if "--no-rvls-check" in argv else "rvls"
            binding = dict(source_id=name, block=expected["block"], mode=mode,
                           simulation_seed=int(contract["--seed"]))
            if mode != expected["mode"] or binding["simulation_seed"] != expected["simulation_seed"] or any(
                    row.get(k) != v for row in samples["samples"] for k, v in binding.items()):
                raise ValueError(f"{name}: parsed source/seed/block/mode differs from execution")
        else:
            selection = audit_repeat_selection(elf, expected)
        trace = audit_trace(source, root, argv, planned, samples, elf)
        rows[name] = {"elf": str(elf), "backend": samples["backend"],
                      "selection": selection, "command_contract": contract,
                      "samples": samples["samples"], "trace": trace}
        if access and not reference:
            rows[name].update(access_identity=[protocol, expected["workload"], expected["value"],
                                               expected["hart_count"], expected.get("sequence_sha256"),
                                               expected.get("workload_seed"), expected["block"]],
                              mode=expected["mode"])
    if set(rows) != set(tasks):
        raise ValueError("execution plan and parsed sources differ")
    if any(row["backend"] == "no-tracking" for row in rows.values()):
        def reference_key(row):
            return tuple(row["selection"][k] for k in
                         ("workload", "hart_count", "pages_per_hart", "workload_seed", "sequence_sha256"))
        refs = {reference_key(row): row for row in rows.values() if row["backend"] == "no-tracking"}
        if len(refs) != sum(r["backend"] == "no-tracking" for r in rows.values()):
            raise ValueError("duplicate NO_TRACKING reference")
        for row in rows.values():
            if row["backend"] == "no-tracking":
                continue
            ref = refs.get(reference_key(row))
            if (not ref or row["command_contract"] != ref["command_contract"] or any(
                    row["selection"][k] != ref["selection"][k]
                    for k in ("workload_sha256", "timed_window_sha256", "layout", "input_address"))):
                raise ValueError("incompatible NO_TRACKING execution or guest input")
    pairs = []
    required = {(name, kind) for name, row in rows.items() if "access_identity" in row
                for kind in (("backend", "mode") if row["access_identity"][-1] == "G" else ("backend",))}
    for pair in plan["pairs"]:
        left, right = rows[pair["left"]], rows[pair["right"]]
        if "access_identity" in left:
            for name in (pair["left"], pair["right"]):
                key = (name, pair["kind"])
                if key not in required:
                    raise ValueError(f"unexpected or repeated MC ACCESS pair: {key}")
                required.remove(key)
        if (left["trace"]["status"] != right["trace"]["status"] or
                left["trace"].get("scope") != right["trace"].get("scope")):
            raise ValueError("mixed trace policies in pair")
        compare_sources(left, right, pair["equal_fields"], pair["hart_equal_fields"],
                        same_backend=pair["kind"] == "mode")
        pairs.append({"left": pair["left"], "right": pair["right"],
                      "kind": pair["kind"], "status": "PASS", "samples": report.RUNS})
    if required:
        raise ValueError(f"unpaired MC ACCESS sources: {sorted(required)}")
    return {"status": "PASS", "scope": "MEASUREMENT_ELF_TRACE_AND_FUNCTIONAL_PARITY",
            "sources": {name: {k: v for k, v in row.items() if k != "samples"}
                        for name, row in rows.items()}, "pairs": pairs}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.output.exists() and not args.overwrite:
            raise FileExistsError(f"Report exists: {args.output}; use --overwrite")
        result = audit(read(args.inputs), args.root)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        write_report(args.output, result, overwrite=args.overwrite)
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        parser.exit(1, f"measurement audit: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
