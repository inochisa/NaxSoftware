"""Pack MC ACCESS or SAME_PTE and random gate evidence from the NaxSoftware root."""

import argparse
from pathlib import Path
import sys
import tarfile
import tempfile

if __name__ == "__main__" and not __package__:
    bench = Path.cwd() / "benchmarks/dirtygen"
    if not bench.is_dir():
        sys.exit("Run this script from the NaxSoftware repository root.")
    sys.path.insert(0, str(bench))

from tools.audits.files import sha256
from tools.shared.input_files import path_bindings, read, substitute_paths


def members(paths, *, raw, with_inputs, random_gates=False):
    runs, workspace, plans = (Path(paths[key]) for key in ("runs", "workspace", "plans"))
    suites = ("mc-access-gate", "mc-access-architecture")
    if random_gates:
        from tools.inputs.mc_random import PLAN_ROOT
        plans = Path(substitute_paths(PLAN_ROOT, paths))
        suites = ("mc-same-pte-gate", "mc-random-gate")
    files = {}
    for suite in suites:
        for plan in ("input-files.yaml", "result-files.yaml"):
            inventory = read(plans / suite / plan)["files"]
            for name in [*inventory["inputs"], inventory["manifest"]]:
                path = Path(name)
                if path.is_relative_to(runs / suite):
                    if raw and (path.parent.name == "comparison" or
                                path.name in {"audit.json", "report.json", "result-files.json"}):
                        continue
                    root, member = runs, path.relative_to(runs)
                elif with_inputs and plan == "input-files.yaml":
                    root, member = workspace, "workspace-inputs" / path.relative_to(workspace)
                elif plan == "input-files.yaml":
                    continue
                else:
                    raise ValueError(f"result outside {suite}: {path}")
                if ".." in member.parts or not path.resolve().is_relative_to(root):
                    raise ValueError(f"unsafe archive path: {path}")
                files[member.as_posix()] = path
    return files


def pack(files, output):
    if output.exists():
        raise FileExistsError(f"Archive exists, choose another -o path: {output}")
    missing = [str(path) for path in files.values() if not path.is_file()]
    if missing:
        raise ValueError(f"{len(missing)} missing files (first 5):\n" + "\n".join(missing[:5]))
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        archive = Path(tmp) / output.name
        with tarfile.open(archive, "w:gz", compresslevel=3, dereference=True) as tar:
            for name, path in sorted(files.items()):
                tar.add(path, arcname=name, recursive=False)
        with tarfile.open(archive, "r:gz") as tar:
            if {m.name: m.size for m in tar if m.isfile()} != {
                    name: path.stat().st_size for name, path in files.items()}:
                raise ValueError("Archive contents differ from the selected files.")
        digest = sha256(archive)
        output.hardlink_to(archive)
    print(f"{len(files)} files, {output.stat().st_size} bytes")
    print(f"{digest}  {output.absolute()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--random-gates", action="store_true",
                        help="pack only mc-same-pte-gate and mc-random-gate")
    parser.add_argument("--raw", action="store_true", help="omit post-run analysis and result manifests")
    parser.add_argument("--with-inputs", action="store_true", help="include workspace sources, plans and rvls.so")
    parser.add_argument("-o", "--output", type=Path, help="default: mc-access-audit.tar.gz or mc-random-gates.tar.gz under runs/")
    args = parser.parse_args()
    try:
        paths = path_bindings(Path("benchmarks/dirtygen/experiments/plans/paths.yaml"))
        files = members(paths, raw=args.raw, with_inputs=args.with_inputs, random_gates=args.random_gates)
        filename = "mc-random-gates.tar.gz" if args.random_gates else "mc-access-audit.tar.gz"
        pack(files, args.output or Path(paths["runs"]) / filename)
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"MC ACCESS packing failed: {error}\n")


if __name__ == "__main__":
    main()
