"""Pack MC ACCESS, random gates or the random architecture campaign from the NaxSoftware root."""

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


def members(paths, *, raw, with_inputs, random_gates=False, random_architecture=False):
    runs, workspace, plans = (Path(paths[key]) for key in ("runs", "workspace", "plans"))
    suites = ("mc-access-gate", "mc-access-architecture")
    if random_gates or random_architecture:
        from tools.inputs.mc_random import PLAN_ROOT
        plans = Path(substitute_paths(PLAN_ROOT, paths))
        suites = ("mc-random-architecture",) if random_architecture else ("mc-same-pte-gate", "mc-random-gate")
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


def report_members(directory):
    directory = directory.resolve(strict=True)
    names = ["MC_RANDOM_ACCESS.adoc", "summary.json", "streams.csv", "mc-random-architecture-pairs.csv"]
    # A partial report can have just the formal random matrix, without Gate or V4 data.
    for name in ("mc-same-pte-architecture-pairs.csv", "mc-same-pte-gate-events.csv", "mc-random-gate-events.csv"):
        if (directory / name).exists():
            names.append(name)
    for name in names:
        path = directory / name
        if not path.resolve().is_relative_to(directory):
            raise ValueError(f"unsafe report path: {path}")
        yield f"mc-random-report/{name}", path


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
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--random-gates", action="store_true",
                           help="pack only mc-same-pte-gate and mc-random-gate")
    selection.add_argument("--random-architecture", action="store_true",
                           help="pack the formal random matrix, including NO_TRACKING")
    parser.add_argument("--report-dir", type=Path,
                        help="also include the generated tools.analysis.mc_random report directory")
    parser.add_argument("--raw", action="store_true", help="omit post-run analysis and result manifests")
    parser.add_argument("--with-inputs", action="store_true", help="include workspace sources, plans and rvls.so")
    parser.add_argument("-o", "--output", type=Path, help="default: a campaign-specific .tar.gz under runs/")
    args = parser.parse_args()
    if args.report_dir and (not args.random_architecture or args.raw):
        parser.error("--report-dir requires --random-architecture without --raw")
    try:
        paths = path_bindings(Path("benchmarks/dirtygen/experiments/plans/paths.yaml"))
        files = members(paths, raw=args.raw, with_inputs=args.with_inputs,
                        random_gates=args.random_gates, random_architecture=args.random_architecture)
        if args.report_dir:
            files.update(report_members(args.report_dir))
        filename = "mc-random-gates.tar.gz" if args.random_gates else "mc-access-audit.tar.gz"
        if args.random_architecture:
            filename = "mc-random-architecture.tar.gz"
        pack(files, args.output or Path(paths["runs"]) / filename)
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"MC ACCESS packing failed: {error}\n")


if __name__ == "__main__":
    main()
