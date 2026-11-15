"""Generate or verify file hashes, independently of experiment execution."""

import argparse
import hashlib
import json
from pathlib import Path

from yaml import YAMLError

from tools.shared.input_files import read
from tools.shared.report_output import write_report


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate(plan: Path, root: Path, output: Path | None = None, *, overwrite=False) -> dict:
    selection = read(plan)["files"]
    destination = output if output is not None else root / selection["manifest"]
    if destination.exists() and not overwrite:
        raise FileExistsError(f"Manifest exists: {destination}; use --overwrite to regenerate")
    names = selection["inputs"]
    if not isinstance(names, list) or not names:
        raise ValueError("files.inputs must be a nonempty list of file paths")
    entries = []
    seen = set()
    for name in names:
        path = root / name
        resolved = path.resolve()
        if resolved == destination.resolve() or resolved in seen:
            raise ValueError(f"self-reference or duplicate input: {name}")
        seen.add(resolved)
        entries.append({"path": name, "sha256": sha256(path)})
    document = {"files": entries}
    # Hash all inputs before replacing the selected manifest.
    write_report(destination, document, overwrite=overwrite)
    return document


def verify(manifest: Path, root: Path, field: str = "files") -> dict:
    entries = read(manifest)[field]
    if isinstance(entries, dict):
        entries = [{"path": name, "sha256": digest} for name, digest in entries.items()]
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{field} must be a nonempty file list or path/hash mapping")
    rows = []
    seen = set()
    for entry in entries:
        name, expected = entry["path"], entry["sha256"]
        path = root / name
        if path.resolve() in seen:
            raise ValueError(f"duplicate manifest input: {name}")
        seen.add(path.resolve())
        try:
            actual = sha256(path)
            rows.append({"path": name, "expected": expected, "actual": actual,
                         "status": "MATCH" if actual == expected else "MISMATCH"})
        except OSError as error:
            rows.append({"path": name, "expected": expected, "actual": None,
                         "status": "UNREADABLE", "error": str(error)})
    return {"scope": "FILE_INTEGRITY_ONLY",
            "status": "PASS" if all(row["status"] == "MATCH" for row in rows) else "FAIL",
            "files": rows}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("generate")
    create.add_argument("--inputs", type=Path, required=True)
    create.add_argument("--root", type=Path, required=True)
    create.add_argument("--output", type=Path)
    create.add_argument("--overwrite", action="store_true", help="Replace manifest; this records a new snapshot, not verification")
    check = commands.add_parser("verify")
    check.add_argument("--manifest", type=Path, required=True)
    check.add_argument("--root", type=Path, required=True)
    check.add_argument("--field", default="files", choices=("files", "output_sha256"))
    args = parser.parse_args(argv)
    try:
        if args.command == "generate":
            generate(args.inputs, args.root, args.output, overwrite=args.overwrite)
            return 0
        result = verify(args.manifest, args.root, args.field)
        print(json.dumps(result, indent=2))
        return 0 if result["status"] == "PASS" else 1
    except (OSError, ValueError, KeyError, TypeError, YAMLError) as error:
        parser.exit(1, f"file inventory: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
