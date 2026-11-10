"""Shared parallel launch and isolated Mill/Spinal workspaces."""

import concurrent.futures
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from tools.campaigns.run_dirtygen_perf import now, write_metadata


def run_dynamic_batch(batch: list[Any], maximum_jobs: int,
                      stop: threading.Event, run_item: Callable[[Any], None],
                      desired_jobs: Callable[[], int],
                      on_error: Callable[[Any, BaseException], None],
                      poll_seconds: float = 1.0) -> None:
    """Run work with a live 0..maximum launch limit; never cancel active work."""
    next_index = 0
    active: dict[concurrent.futures.Future[None], Any] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=maximum_jobs) as pool:
        while active or next_index < len(batch):
            if stop.is_set() and not active:
                break
            limit = min(maximum_jobs, desired_jobs())
            while not stop.is_set() and next_index < len(batch) and \
                    len(active) < limit:
                item = batch[next_index]
                next_index += 1
                active[pool.submit(run_item, item)] = item
            if active:
                done, _ = concurrent.futures.wait(
                    active, timeout=poll_seconds,
                    return_when=concurrent.futures.FIRST_COMPLETED)
                for future in done:
                    item = active.pop(future)
                    try:
                        future.result()
                    except BaseException as error:
                        stop.set()
                        on_error(item, error)
            elif not stop.is_set() and next_index < len(batch):
                time.sleep(poll_seconds)


def group_environment(repo: Path, root: Path, config: Any,
                      clone_lock: threading.Lock) -> dict[str, str]:
    """Give every concurrently executable config private Sim and Mill state."""
    environment = os.environ.copy()
    environment["SPINALSIM_WORKSPACE"] = str(
        root / "parallel-workspaces" / config.slug)
    clone_parent = root / "parallel-mill-out-v1"
    clone = clone_parent / config.slug
    marker = clone / ".phase4-reflink-complete.json"
    with clone_lock:
        clone_parent.mkdir(parents=True, exist_ok=True)
        if clone.exists() and not marker.is_file():
            raise RuntimeError(f"incomplete Mill output clone: {clone}")
        if not clone.exists():
            source = repo / "out"
            if not (source / "mill-launcher").is_dir():
                raise RuntimeError("cannot clone an incomplete Mill output cache")
            subprocess.run(["cp", "-a", "--reflink=always", str(source), str(clone)],
                           cwd=repo, check=True)
            write_metadata(marker, {"schema": "shdlt-phase4-mill-reflink-v1",
                                    "created_at": now(), "source": str(source)})
    environment["MILL_OUTPUT_DIR"] = str(clone)
    return environment
