"""Execute an explicit task list; never interpret experiment results."""

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import threading

from yaml import YAMLError

from tools.campaigns.parallel_workspaces import run_dynamic_batch
from tools.shared.input_files import read


def write_record(path, record):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(record, indent=2) + "\n")
    temporary.replace(path)


def now():
    return datetime.now(timezone.utc).isoformat()


def tasks(plan):
    return [task for block in plan["blocks"] for group in block["groups"]
            for task in group["tasks"]]


def validate(plan, root, output):
    if "jobs" in plan:
        raise ValueError("remove execution.jobs; concurrency is controlled only by --control")
    ids, directories = set(), [output.resolve()]
    for task in tasks(plan):
        if not isinstance(task["id"], str) or not task["id"] or task["id"] in ids:
            raise ValueError("task IDs must be nonempty and unique")
        ids.add(task["id"])
        argv = task["argv"]
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError(f"{task['id']}: argv must be a nonempty string list")
        if not math.isfinite(task["timeout_seconds"]) or task["timeout_seconds"] <= 0:
            raise ValueError(f"{task['id']}: timeout must be positive and finite")
        if not (root / task["cwd"]).is_dir():
            raise ValueError(f"{task['id']}: cwd does not exist")
        if not isinstance(task["env"], dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in task["env"].items()):
            raise ValueError(f"{task['id']}: env must contain string values")
        directory = (root / task["output"]).resolve()
        if any(directory == p or directory in p.parents or p in directory.parents
               for p in directories):
            raise ValueError(f"overlapping output directories: {directory}")
        directories.append(directory)
    if not ids:
        raise ValueError("plan has no tasks")


def execute(plan, root, output, *, control, resume=False):
    root, output = root.resolve(), output.resolve()
    validate(plan, root, output)
    all_tasks = tasks(plan)
    state_path = output / "execution.json"
    if resume:
        state = read(state_path)
        if state["status"] != "paused" or state["plan"] != plan or state["root"] != str(root):
            raise ValueError("resume requires a paused run with the same plan and root")
        # A completed prefix in each group is the only safe continuation.
        earlier_block_pending = False
        for block in plan["blocks"]:
            block_pending = False
            for group in block["groups"]:
                pending = False
                for task in group["tasks"]:
                    row = state["tasks"].get(task["id"])
                    if row is None:
                        pending = True
                        block_pending = True
                    elif earlier_block_pending or pending or row["exit_code"] != 0 or row["timed_out"] or row["interrupted"]:
                        raise ValueError("unsafe resume task state")
                    elif read(root / task["output"] / "execution.json") != row:
                        raise ValueError("execution record differs from run state")
            earlier_block_pending |= block_pending
    else:
        if output.exists():
            raise FileExistsError(output)
        state = {"status": "running", "root": str(root), "plan": plan, "tasks": {}}
    for task in all_tasks:
        if task["id"] not in state["tasks"] and (root / task["output"]).exists():
            raise FileExistsError(root / task["output"])
    if not resume:
        output.mkdir(parents=True, exist_ok=False)
    state["status"] = "running"
    write_record(state_path, state)
    stop, lock = threading.Event(), threading.Lock()
    failures = []

    def limit():
        try:
            desired = read(control)["jobs"]
            if type(desired) is not int or desired < 0:
                raise ValueError("control jobs must be a nonnegative integer")
        except Exception:
            stop.set()
            raise
        if desired == 0:
            stop.set()
        return desired

    def failed(item, error):
        with lock:
            failures.append(str(error))
            stop.set()

    def run_group(group):
        for task in group["tasks"]:
            with lock:
                limit()
                if stop.is_set():
                    return
                if task["id"] in state["tasks"]:
                    continue
                directory = root / task["output"]
                directory.mkdir(parents=True, exist_ok=False)
                row = {"task_id": task["id"], "argv": task["argv"],
                       "cwd": str(root / task["cwd"]), "env": task["env"],
                       "started_at": now(), "ended_at": None, "exit_code": None,
                       "timed_out": False, "interrupted": False,
                       "console": str(directory / "console.log")}
                state["tasks"][task["id"]] = row
                write_record(directory / "execution.json", row)
                write_record(state_path, state)
                stream = (directory / "console.log").open("wb")
                try:
                    process = subprocess.Popen(task["argv"], cwd=row["cwd"],
                        env={**os.environ, **task["env"]}, stdout=stream,
                        stderr=subprocess.STDOUT, start_new_session=True)
                except OSError as error:
                    stream.close()
                    row.update(error=str(error), ended_at=now())
                    write_record(directory / "execution.json", row)
                    write_record(state_path, state)
                    stop.set()
                    failures.append(str(error))
                    return
            try:
                code = process.wait(timeout=task["timeout_seconds"])
            except subprocess.TimeoutExpired:
                row["timed_out"] = True
                # Terminate the entire task, including compiler/simulator children.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                code = process.wait()
            finally:
                stream.close()
            with lock:
                row.update(exit_code=code, ended_at=now())
                write_record(directory / "execution.json", row)
                if code != 0 or row["timed_out"]:
                    stop.set()
                    failures.append(f"{task['id']}: exit={code}, timeout={row['timed_out']}")
                write_record(state_path, state)

    previous = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, lambda *_: stop.set())
    try:
        for block in plan["blocks"]:
            if stop.is_set():
                break
            if not block["groups"]:
                continue
            run_dynamic_batch(block["groups"], len(block["groups"]), stop, run_group,
                              limit, failed, poll_seconds=0.05)
    except Exception as error:
        failed(None, error)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        state["errors"] = failures
        state["status"] = ("failed" if failures else "completed"
                           if len(state["tasks"]) == len(all_tasks) else "paused")
        write_record(state_path, state)
    return state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    try:
        state = execute(read(args.plan)["execution"], args.root, args.output,
                        resume=args.resume, control=args.control)
        print(state["status"])
        return 1 if state["status"] == "failed" else 0
    except (OSError, ValueError, KeyError, TypeError, YAMLError) as error:
        parser.exit(1, f"execution: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
