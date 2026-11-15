"""Bind explicitly named ELF symbols into input documents, without running tests."""
import argparse
import copy
import json
from pathlib import Path
import subprocess

from tools.shared.input_files import read
from tools.shared.report_output import write_report


def symbols(elf):
    text = subprocess.check_output(["riscv64-elf-nm", "-n", str(elf)], text=True)
    return {parts[2]: int(parts[0], 16) for line in text.splitlines()
            if len(parts := line.split()) == 3 and parts[1].lower() != "u"}


def bind(plan, root, *, overwrite=False):
    outputs, prepared, cache = set(), [], {}
    for spec in plan["documents"]:
        output = root / spec["output"]
        if output.is_symlink():
            raise ValueError(f"Refusing to replace symlink: {output}")
        output = output.resolve()
        if output in outputs or (output.exists() and not overwrite):
            raise ValueError(f"duplicate or existing output: {output}")
        outputs.add(output)
        document = copy.deepcopy(read(root / spec["template"]))
        for binding in spec["bindings"]:
            elf = root / binding["elf"]
            if elf not in cache:
                cache[elf] = symbols(elf)
            value = cache[elf][binding["symbol"]]
            if "relative_to" in binding:
                value -= cache[elf][binding["relative_to"]]
            target = document
            for key in binding["path"][:-1]:
                target = target[key]
            key = binding["path"][-1]
            if target[key] is not None:
                raise ValueError(f"binding target must be explicit null: {binding['path']}")
            target[key] = value
        prepared.append((output, document))
    for output, document in prepared:
        output.parent.mkdir(parents=True, exist_ok=True)
        write_report(output, document, overwrite=overwrite)
    return [str(path) for path, _ in prepared]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--overwrite", action="store_true",
                        help="Replace generated bindings after all symbols have been resolved")
    args = parser.parse_args()
    try:
        print(json.dumps(bind(read(args.inputs), args.root, overwrite=args.overwrite)))
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ELF input binding: {error}\n")


if __name__ == "__main__":
    main()
