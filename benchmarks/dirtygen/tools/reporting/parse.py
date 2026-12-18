"""Parse explicitly selected console files; execution and trace audits are separate."""

import argparse
from dataclasses import asdict
import io
import json
from pathlib import Path

from yaml import YAMLError

from tools.shared import mc_access
from tools.inputs import mc_random
from tools.reporting import mc_random as random_report
from tools.shared.input_files import read
from tools.shared.report_output import write_report
from tools.reporting import wp_epoch, wp_epoch_timing, wp_measurement, no_tracking, h1_random
from tools.reporting import (buffer_boundary, buffer_mc, core_abi, epoch,
                             fault_atomicity, implicit_vs_pte, perf, perf_mc,
                             shdlt_isa)


WP_PROTOCOLS = {
    epoch.SINGLE_PREFIX: (epoch, "single"),
    epoch.MC_PREFIX: (epoch, "mc"),
    wp_epoch.SINGLE_PREFIX: (wp_epoch, "single"),
    wp_epoch.MC_PREFIX: (wp_epoch, "mc"),
    wp_epoch_timing.SINGLE_PREFIX: (wp_epoch_timing, "single"),
    wp_epoch_timing.MC_PREFIX: (wp_epoch_timing, "mc"),
    wp_measurement.SINGLE_PREFIX: (wp_measurement, "single"),
    mc_access.PREFIX: (wp_measurement, "mc-access"),
    wp_measurement.MC_PREFIX: (wp_measurement, "mc"),
}


def parse_other(stream, protocol, expected):
    """Route the remaining wire protocols without launching ELF/trace audits."""
    if protocol == perf.PREFIX:
        report = perf.parse_lines(stream)
        report.validate(expected["suite"], expected["schedule"], expected.get("config_id"))
        return perf.report_document(report)
    if protocol == perf_mc.PREFIX:
        report = perf_mc.parse_lines(stream)
        report.validate(expected["hart_count"], expected["workload"], expected["baseline"])
        return perf_mc.documents(report)[0]
    if protocol in (buffer_boundary.PREFIX, buffer_mc.PREFIX):
        module = buffer_boundary if protocol == buffer_boundary.PREFIX else buffer_mc
        report = module.parse_lines(stream)
        errors = (report.architecture_errors(expected["hart_count"], expected["profile"],
                                             expected["store_pc"])
                  if module is buffer_boundary else report.architecture_errors(expected["hart_count"]))
        if errors:
            raise ValueError("; ".join(errors))
        key = "selection" if module is buffer_boundary else "sample"
        return {"schema": "shdlt-buffer-boundary-phase4-samples-v1",
                "begin": report.begin, "end": report.end,
                "samples": [dict(row, harts=[hart for hart in report.harts if hart[key] == row[key]])
                            for row in report.samples]}
    if protocol == core_abi.PREFIX:
        report = core_abi.parse_lines(stream)
        report.validate()
        output = io.StringIO()
        core_abi.emit_json(report, output)
        return json.loads(output.getvalue())
    if protocol == fault_atomicity.PREFIX:
        report = fault_atomicity.parse_lines(stream)
        report.validate()
        return asdict(report)
    if protocol in (implicit_vs_pte.PREFIX, implicit_vs_pte.LEVEL_PREFIX):
        report = implicit_vs_pte.parse_lines(stream, profile=(
            "level" if protocol == implicit_vs_pte.LEVEL_PREFIX else "legacy"))
        report.validate()
        return report.as_dict()
    if protocol == "shdlt-isa":
        return shdlt_isa.validate_architecture(stream.read(), expected["family"],
                                              expected["hart_count"], expected["case"])
    raise ValueError(f"unsupported console protocol: {protocol}")


def parse_source(source, root):
    record = read(root / source["execution_record"])
    console = (root / source["console"]).resolve()
    if (record["task_id"] != source["id"] or record["exit_code"] != 0 or
            record["timed_out"] or record["interrupted"] or not record["ended_at"]):
        raise ValueError("execution did not complete successfully for this source")
    if Path(record["console"]).resolve() != console:
        raise ValueError("console differs from execution record")
    protocol, expected = source["protocol"], source["expected"]
    with console.open() as stream:
        if protocol in (mc_random.PREFIX, mc_random.REF_PREFIX):
            samples = random_report.parse(stream, expected, protocol)
        elif protocol in WP_PROTOCOLS:
            module, profile = WP_PROTOCOLS[protocol]
            parsed = module.parse_console(stream, profile)
            samples = module.validate_console(parsed, profile, expected["workload"],
                expected.get("value"), expected["hart_count"], expected["backend"])
        elif protocol == no_tracking.SCHEMA:
            samples = no_tracking.parse_and_validate(stream, expected["profile"],
                expected["workload"], expected.get("value"), expected["hart_count"])
        elif protocol in (h1_random.EPOCH_PREFIX, h1_random.REFERENCE_PREFIX):
            reference = protocol == h1_random.REFERENCE_PREFIX
            frozen = read(root / source["input"])
            samples = h1_random.validate_console(
                h1_random.parse_console(stream, reference=reference), frozen,
                backend=expected.get("backend"), reference=reference)
        else:
            samples = parse_other(stream, protocol, expected)
    if protocol in (mc_access.PREFIX, mc_random.PREFIX, mc_random.REF_PREFIX):
        if protocol != mc_random.REF_PREFIX and expected.get("rearm_impl") != mc_access.REARM:
            raise ValueError("MC ACCESS rearm implementation differs from plan")
        argv = record["argv"]
        mode = "architecture" if "--no-rvls-check" in argv else "rvls"
        seed = int(argv[argv.index("--seed") + 1])
        if source["id"].partition("-")[0] != expected["block"]:
            raise ValueError("MC ACCESS block differs from executed task ID")
        if (mode, seed) != (expected["mode"], expected["simulation_seed"]):
            raise ValueError("execution mode or seed differs from MC ACCESS plan")
        for sample in samples["samples"]:
            sample.update(mode=mode, simulation_seed=seed, block=expected["block"], source_id=source["id"])
    if "warmup" in expected:
        rows = samples["samples"]
        warmup = sum(row["warmup"] == 1 for row in rows)
        if warmup != expected["warmup"] or len(rows) - warmup != expected["measured"]:
            raise ValueError("observed sample counts differ from selected input")
    for field, count in expected.get("record_counts", {}).items():
        if len(samples[field]) != count:
            raise ValueError(f"observed {field} count differs from selected input")
    return samples


def parse_plan(plan, root, *, overwrite=False):
    root = root.resolve()
    sources = plan["sources"]
    if not sources:
        raise ValueError("no sources selected")
    outputs, ids, results = set(), set(), []
    for source in sources:
        output = (root / source["output"]).resolve()
        if source["id"] in ids or output in outputs:
            raise ValueError("duplicate source or output")
        ids.add(source["id"])
        outputs.add(output)
        if output.exists() and not overwrite:
            raise FileExistsError(f"Report exists: {output}; use --overwrite to regenerate")
        if output.is_symlink():
            raise ValueError(f"Refusing to replace symlink: {output}")
    for source in sources:
        try:
            results.append(parse_source(source, root))
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, YAMLError) as error:
            raise ValueError(f"source {source['id']} ({source['console']}): {error}") from error
    # No result is published when any selected source fails parsing.
    for source, result in zip(sources, results):
        output = root / source["output"]
        output.parent.mkdir(parents=True, exist_ok=True)
        write_report(output, result, overwrite=overwrite)
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--overwrite", action="store_true", help="Replace reports after all sources pass parsing")
    args = parser.parse_args(argv)
    try:
        parse_plan(read(args.inputs)["parsing"], args.root, overwrite=args.overwrite)
        return 0
    except (OSError, ValueError, KeyError, TypeError, YAMLError) as error:
        parser.exit(1, f"console parsing: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
