"""Bind explicitly named ELF symbols into input documents, without running tests."""
import argparse
import copy
import json
from pathlib import Path
import subprocess

from tools.shared.input_files import read


def symbols(elf):
    text = subprocess.check_output(["riscv64-elf-nm", "-n", str(elf)], text=True)
    return {parts[2]: int(parts[0], 16) for line in text.splitlines()
            if len(parts := line.split()) == 3 and parts[1].lower() != "u"}


def bind(plan, root):
    outputs, prepared, cache = set(), [], {}
    for spec in plan["documents"]:
        output = (root / spec["output"]).resolve()
        if output in outputs or output.exists():
            raise ValueError(f"duplicate or existing output: {output}")
        outputs.add(output)
        document = copy.deepcopy(read(root / spec["template"]))
        for binding in spec["bindings"]:
            elf = root / binding["elf"]
            if elf not in cache:
                cache[elf] = symbols(elf)
            value = cache[elf][binding["symbol"]]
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
        with output.open("x") as stream:
            json.dump(document, stream, indent=2)
            stream.write("\n")
    return [str(path) for path, _ in prepared]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(bind(read(args.inputs), args.root)))
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ELF input binding: {error}\n")


if __name__ == "__main__":
    main()
