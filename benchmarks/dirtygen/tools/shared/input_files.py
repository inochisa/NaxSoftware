"""Read the tracked dirtygen input-file inventory."""

from __future__ import annotations

import argparse
import re
from functools import cache
from pathlib import Path

import yaml


CATALOG = Path(__file__).resolve().parents[2] / "input-files.yaml"


def read(document: Path) -> dict:
    """Read data; optionally bind explicit ${name} paths from a shared YAML file."""
    result = yaml.safe_load(document.read_text(encoding="utf-8"))
    if not isinstance(result, dict):
        raise ValueError(f"expected a YAML mapping: {document}")
    if "paths_file" in result:
        bindings = path_bindings(document.parent / result.pop("paths_file"))
        def expand(item):
            if isinstance(item, str):
                return substitute_paths(item, bindings)
            if isinstance(item, list):
                return [expand(value) for value in item]
            if isinstance(item, dict):
                return {key: expand(value) for key, value in item.items()}
            return item
        result = expand(result)
    return result


def substitute_paths(text: str, bindings: dict[str, str]) -> str:
    def replace(match):
        name = match[1]
        if name not in bindings:
            raise ValueError(f"undefined path binding: {name}")
        return bindings[name]
    return re.sub(r"\$\{([A-Za-z_][A-Za-z_0-9]*)\}", replace, text)


def path_bindings(document: Path) -> dict[str, str]:
    """Relative paths are relative to this file, never the caller's cwd."""
    document = document.resolve()
    bindings = {}
    for name, value in yaml.safe_load(document.read_text(encoding="utf-8"))["paths"].items():
        bindings[name] = str((document.parent / substitute_paths(value, bindings)).resolve())
    return bindings


@cache
def load(catalog: Path = CATALOG) -> dict[str, str | tuple[str, ...]]:
    """Freeze file bindings for this process. A new invocation reloads edits."""
    document = read(catalog)
    if not isinstance(document, dict) or document.get("version") != 1 or not isinstance(document.get("inputs"), dict):
        raise ValueError(f"invalid dirtygen input catalog: {catalog}")
    entries = {}
    for key, entry in document["inputs"].items():
        if isinstance(entry, str) and entry:
            entries[key] = entry
        elif isinstance(entry, list) and entry and all(isinstance(item, str) and item for item in entry):
            entries[key] = tuple(entry)
        else:
            raise ValueError(f"dirtygen input {key!r} has an invalid path/list in {catalog}")
    return entries


def value(key: str, catalog: Path = CATALOG) -> str | tuple[str, ...]:
    try:
        return load(catalog)[key]
    except KeyError as error:
        raise ValueError(f"dirtygen input {key!r} is absent from {catalog}") from error


def path(key: str, root: Path, catalog: Path = CATALOG) -> Path:
    entry = value(key, catalog)
    if not isinstance(entry, str):
        raise ValueError(f"dirtygen input {key!r} is not a path")
    return root / entry


def template(key: str, catalog: Path = CATALOG, **fields: object) -> str:
    entry = value(key, catalog)
    if not isinstance(entry, str):
        raise ValueError(f"dirtygen input {key!r} is not a path template")
    return entry.format(**fields)


def paths(key: str, root: Path, catalog: Path = CATALOG) -> tuple[Path, ...]:
    entry = value(key, catalog)
    if not isinstance(entry, tuple):
        raise ValueError(f"dirtygen input {key!r} is not a path list")
    return tuple(root / item for item in entry)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key")
    parser.add_argument("--paths", type=Path, help="print a named root from a paths YAML")
    arguments = parser.parse_args()
    selected = (path_bindings(arguments.paths)[arguments.key]
                if arguments.paths else value(arguments.key))
    if not isinstance(selected, str):
        parser.error("the selected input is not one path")
    print(selected)
