"""Bounded parallel dispatch; commands and workspaces are supplied by the caller."""

import concurrent.futures
import threading
import time
from typing import Any, Callable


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
