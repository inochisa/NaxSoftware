"""Parse explicitly selected console files; execution and trace audits are separate."""

import argparse
import json
from pathlib import Path

from yaml import YAMLError

from tools.shared.input_files import read
from tools.reporting import wp_epoch, wp_epoch_timing, wp_measurement, no_tracking, h1_random


WP_PROTOCOLS = {
    wp_epoch.SINGLE_PREFIX: (wp_epoch, "single"),
    wp_epoch.MC_PREFIX: (wp_epoch, "mc"),
    wp_epoch_timing.SINGLE_PREFIX: (wp_epoch_timing, "single"),
    wp_epoch_timing.MC_PREFIX: (wp_epoch_timing, "mc"),
    wp_measurement.SINGLE_PREFIX: (wp_measurement, "single"),
    wp_measurement.MC_PREFIX: (wp_measurement, "mc"),
}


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
        if protocol in WP_PROTOCOLS:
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
            raise ValueError(f"unsupported console protocol: {protocol}")
    rows = samples["samples"]
    warmup = sum(row["warmup"] == 1 for row in rows)
    if warmup != expected["warmup"] or len(rows) - warmup != expected["measured"]:
        raise ValueError("observed sample counts differ from selected input")
    return samples


def parse_plan(plan, root):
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
        if output.exists():
            raise FileExistsError(output)
    for source in sources:
        try:
            results.append(parse_source(source, root))
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, YAMLError) as error:
            raise ValueError(f"source {source['id']} ({source['console']}): {error}") from error
    # No result is published when any selected source fails parsing.
    for source, result in zip(sources, results):
        output = root / source["output"]
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x") as stream:
            stream.write(json.dumps(result, indent=2) + "\n")
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        parse_plan(read(args.inputs)["parsing"], args.root)
        return 0
    except (OSError, ValueError, KeyError, TypeError, YAMLError) as error:
        parser.exit(1, f"console parsing: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
