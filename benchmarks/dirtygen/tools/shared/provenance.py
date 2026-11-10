"""Current WP campaign source, gitlink, and ELF-layout provenance."""

import hashlib
import json
import platform
import subprocess
from pathlib import Path
from typing import Any

from tools.audits import audit_dirtygen_wp_epoch as static_audit
from tools.campaigns import run_dirtygen_wp_epoch_gate as gate


class ProvenanceError(RuntimeError):
    pass


def checked_output(*argv: str, cwd: Path | None = None) -> str:
    try:
        return subprocess.check_output(argv, cwd=cwd, text=True).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise ProvenanceError(f"command failed: {' '.join(argv)}: {error}") from error


def git_head(repo: Path) -> str:
    return checked_output("git", "rev-parse", "HEAD", cwd=repo)


def source_fingerprint(nax: Path) -> dict[str, Any]:
    status = checked_output("git", "status", "--porcelain",
                            "--untracked-files=no", cwd=nax)
    if status:
        raise ProvenanceError("NaxSoftware has tracked modifications")
    names = checked_output("git", "ls-files", "benchmarks/dirtygen", cwd=nax)
    entries = []
    for name in names.splitlines():
        path = nax / name
        if not path.is_file():
            raise ProvenanceError(f"tracked source is missing: {name}")
        entries.append({"path": name, "sha256": gate.sha256(path)})
    encoded = json.dumps(entries, separators=(",", ":"),
                         sort_keys=True).encode()
    return {"digest": hashlib.sha256(encoded).hexdigest(),
            "file_count": len(entries), "files": entries}


def gitlink(repo: Path, path: str) -> str:
    record = checked_output("git", "ls-tree", "HEAD", path, cwd=repo)
    fields = record.split()
    if len(fields) < 3 or fields[1] != "commit":
        raise ProvenanceError(f"missing gitlink {path}")
    return fields[2]


def worktree_provenance(repo: Path) -> dict[str, Any]:
    nax = repo / "ext/NaxSoftware"
    return {
        "heads": {
            "vexiiriscv": git_head(repo),
            "naxsoftware": git_head(nax),
            "spike": git_head(repo / "ext/riscv-isa-sim"),
            "rvls": git_head(repo / "ext/rvls"),
        },
        "gitlinks": {
            path: gitlink(repo, path)
            for path in ("ext/NaxSoftware", "ext/riscv-isa-sim", "ext/rvls")
        },
        "source": source_fingerprint(nax),
        "host": {"platform": platform.platform(),
                 "machine": platform.machine(),
                 "python": platform.python_version()},
    }


def elf_path(dirty: Path, selection: Any) -> Path:
    return dirty / "build" / selection.elf_dir / selection.elf_name


def layout_symbols(elf: Path, profile: str) -> dict[str, int]:
    table = static_audit.symbols(elf)
    names = (("dirtygen_perf_guest_entry", "dirtygen_perf_guest_unique_store",
              "dirtygen_perf_guest_repeat_store", "dirtygen_perf_guest_complete",
              "tracked_data", "guest_slat") if profile == "single" else
             ("dirtygen_perf_mc_guest_start", "dirtygen_perf_mc_wp_guest_store",
              "dirtygen_perf_mc_guest_end"))
    missing = [name for name in names if name not in table]
    if missing:
        raise ProvenanceError(f"ELF lacks layout symbols {missing}: {elf}")
    return {name: table[name] for name in names}
