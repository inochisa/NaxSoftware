"""Read the tracked dirtygen input-file inventory."""

from __future__ import annotations

import argparse
from functools import cache
from pathlib import Path

import yaml


CATALOG = Path(__file__).resolve().parents[2] / "input-files.yaml"


def read(document: Path) -> dict:
    """Read one user-supplied stage document; do not execute or resolve its paths."""
    result = yaml.safe_load(document.read_text(encoding="utf-8"))
    if not isinstance(result, dict):
        raise ValueError(f"expected a YAML mapping: {document}")
    return result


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
    arguments = parser.parse_args()
    selected = value(arguments.key)
    if not isinstance(selected, str):
        parser.error("the selected input is not one path")
    print(selected)
