"""Execute an explicit task list; never interpret experiment results."""

import argparse
import fcntl
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import signal
import shlex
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
    if "tasks" in plan:
        return plan["tasks"]
    return [task for block in plan["blocks"] for group in block["groups"]
            for task in group["tasks"]]


def batches(plan):
    if "tasks" in plan:
        return [[{"tasks": [task]} for task in plan["tasks"]]]
    # Preserve scheduling of paused legacy plans; new plans use independent tasks.
    return [block["groups"] for block in plan["blocks"]]


def output_conflict(stage, path, task_id=None):
    record = path / "execution.json"
    details = "无 execution.json，目录可能是中断后的残留。"
    status = None
    if record.is_file():
        try:
            previous = read(record)
            status = previous.get("status")
            details = (f"旧记录: status={status}, exit_code={previous.get('exit_code')}, "
                       f"ended_at={previous.get('ended_at')}")
            if previous.get("error"):
                details += f"\n旧启动错误: {previous['error']}"
        except (OSError, ValueError, TypeError, YAMLError) as error:
            details = f"旧记录无法读取: {error}；请先检查，不自动覆盖。"
    action = "--rebuild" if stage == "build" else "--rerun"
    remedy = ("状态为running：先确认原执行器/子进程是否仍运行，禁止直接覆盖。"
              if status == "running" else
              f"需要重做时，在同一阶段命令加 {action}，先归档旧输出；不要直接删除目录。")
    if status == "paused":
        remedy = "需要继续时，用相同计划/root加 --resume；不要新建state目录绕过恢复。\n" + remedy
    return FileExistsError(
        f"[OUTPUT_EXISTS] stage={stage}, task={task_id or '(阶段状态目录)'}\n"
        f"路径已存在，为保护旧结果未启动任务：{path}\n{details}\n"
        f"记录：{record}\n日志：{path / 'console.log' if task_id else '见execution.json中的tasks[].console'}\n"
        f"{remedy}\n仅修改 --output 不会改变 YAML 中的 task.output，不能解决任务目录冲突。")


def show_task_failure(stage, row, reason):
    print(f"[{stage}] FAIL task={row['task_id']}: {reason}\n"
          f"  cwd: {row['cwd']}\n  command: {shlex.join(row['argv'])}\n"
          f"  record: {Path(row['console']).parent / 'execution.json'}\n"
          f"  console: {row['console']}", flush=True)
    try:
        with Path(row["console"]).open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - 8192))
            tail = stream.read().decode("utf-8", errors="replace").splitlines()[-30:]
        print("  console tail (最多30行/8KiB):\n" + ("\n".join(tail) or "  (空；进程可能未成功启动)"), flush=True)
    except OSError as error:
        print(f"  console读取失败: {error}", flush=True)


def validate(plan, root, output):
    if ("tasks" in plan) == ("blocks" in plan):
        raise ValueError("execution requires tasks (or legacy blocks), not both")
    if plan["stage"] not in ("build", "run"):
        raise ValueError("execution.stage must be build or run")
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
        timeout = task["timeout_seconds"]
        if not (timeout is None and plan["stage"] == "run") and not (
                type(timeout) in (int, float) and math.isfinite(timeout) and timeout > 0):
            raise ValueError(f"{task['id']}: expected positive finite timeout (or null for run)")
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
    configuration = {path: read(root / path) for path in plan.get("configuration_files", [])}
    if configuration:
        plan = {**plan, "configuration_snapshot": configuration}
    validate(plan, root, output)
    all_tasks = tasks(plan)
    stage = plan["stage"]
    state_path = output / "execution.json"
    if resume:
        state = read(state_path)
        saved_plan = state["plan"]
        flattening = ("blocks" in saved_plan and "tasks" in plan
                      and tasks(saved_plan) == all_tasks
                      and {k: v for k, v in saved_plan.items() if k != "blocks"}
                      == {k: v for k, v in plan.items() if k != "tasks"})
        if state["status"] != "paused" or (saved_plan != plan and not flattening) or state["root"] != str(root):
            raise ValueError(f"[RESUME_REJECTED] {state_path}: status={state['status']}; "
                             "resume requires a paused run with the same plan and root. "
                             f"修复失败原因后重做请使用 {'--rebuild' if stage == 'build' else '--rerun'}，不要修改旧状态伪装成功。")
        # A completed prefix in each group is the only safe continuation.
        earlier_block_pending = False
        for groups in batches(saved_plan):
            block_pending = False
            for group in groups:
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
            raise output_conflict(stage, output)
        state = {"status": "running", "stage": stage, "root": str(root), "plan": plan, "tasks": {}}
    for task in all_tasks:
        if task["id"] not in state["tasks"] and (root / task["output"]).exists():
            raise output_conflict(stage, root / task["output"], task["id"])
    if not resume:
        output.mkdir(parents=True, exist_ok=False)
    elif state["plan"] != plan:
        state.setdefault("schedule_history", []).append({
            "changed_at": now(), "reason": "legacy_groups_to_independent_tasks",
            "plan": state["plan"], "completed_task_ids": list(state["tasks"])})
        state["plan"] = plan
        print(f"[{stage}] SCHEDULE MIGRATED: preserved {len(state['tasks'])} completed tasks; "
              "remaining tasks use flat scheduling", flush=True)
    state["status"] = "running"
    write_record(state_path, state)
    stop, lock = threading.Event(), threading.Lock()
    failures = []
    print(f"[{stage}] {'RESUME' if resume else 'START'} tasks={len(all_tasks)} "
          f"control={control} state={state_path}", flush=True)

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
            print(f"[{stage}] ERROR: {error}", flush=True)

    def run_group(group):
        for task in group["tasks"]:
            with lock:
                limit()
                if stop.is_set():
                    return
                if any(read(root / path) != data for path, data in configuration.items()):
                    raise ValueError("execution configuration changed; stop and review before resuming")
                if task["id"] in state["tasks"]:
                    continue
                directory = root / task["output"]
                directory.mkdir(parents=True, exist_ok=False)
                row = {"stage": stage, "task_id": task["id"], "argv": task["argv"],
                       "cwd": str(root / task["cwd"]), "env": task["env"],
                       "started_at": now(), "ended_at": None, "exit_code": None,
                       "timed_out": False, "interrupted": False,
                       "console": str(directory / "console.log")}
                state["tasks"][task["id"]] = row
                write_record(directory / "execution.json", row)
                write_record(state_path, state)
                print(f"[{stage}] START {task['id']} log={row['console']}", flush=True)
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
                    failures.append(f"{task['id']}: 启动失败: {error}; console={row['console']}")
                    show_task_failure(stage, row, f"进程未成功启动: {error}")
                    return
            try:
                code = process.wait(timeout=task["timeout_seconds"])
            except subprocess.TimeoutExpired:
                row["timed_out"] = True
                stop.set()
                # Socket clients need time to cancel and drain their server-side instance.
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    code = process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    code = process.wait()
                    row['error'] = 'Cancellation not confirmed; inspect server before starting more tasks'
            finally:
                stream.close()
            with lock:
                row.update(exit_code=code, ended_at=now())
                print(f"[{stage}] END {task['id']} exit={code} timeout={row['timed_out']} "
                      f"finished={sum(r['ended_at'] is not None for r in state['tasks'].values())}/{len(all_tasks)}",
                      flush=True)
                write_record(directory / "execution.json", row)
                if code != 0 or row["timed_out"]:
                    stop.set()
                    limit_text = "none" if task["timeout_seconds"] is None else f"{task['timeout_seconds']}s"
                    reason = f"exit={code}, timeout={row['timed_out']}, limit={limit_text}"
                    failures.append(f"{task['id']}: {reason}; console={row['console']}")
                    show_task_failure(stage, row, reason)
                write_record(state_path, state)

    previous = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, lambda *_: stop.set())
    try:
        for groups in batches(plan):
            if stop.is_set():
                break
            if not groups:
                continue
            run_dynamic_batch(groups, len(groups), stop, run_group,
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
        print(f"[{stage}] {state['status'].upper()} state={state_path}", flush=True)
        if failures:
            print(f"[{stage}] 已停止新发射并保留记录。修复原因后，用同阶段命令加 "
                  f"{'--rebuild' if stage == 'build' else '--rerun'} 归档后重做；failed不能 --resume。", flush=True)
    return state


def archive_outputs(plan, root, output, control):
    """Explicit rebuild/rerun preserves old files before reusing the declared paths."""
    scope = output.resolve().parent
    candidates = [output.resolve(), *(root / p for p in plan["restart_paths"])]
    selected = []
    for path in candidates:
        if path.is_symlink():
            raise ValueError(f"refuse to archive a symlink: {path}")
        path = path.resolve()
        if path == scope or not path.is_relative_to(scope) or scope == root.resolve():
            raise ValueError(f"restart path must be below the run directory: {path}")
        if control.resolve().is_relative_to(path):
            raise ValueError(f"restart path contains the control file: {path}")
        if not path.exists():
            continue
        state_file = path / "execution.json" if path.is_dir() else path
        if state_file.name == "execution.json" and state_file.exists():
            if read(state_file).get("status") == "running":
                raise ValueError(f"running state requires manual inspection: {state_file}")
        if path not in selected:
            selected.append(path)
    selected = [p for p in selected if not any(q in p.parents for q in selected)]
    if not selected:
        return
    if (scope / "history").is_symlink():
        raise ValueError("refuse to archive through a history symlink")
    archive = scope / "history" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ") + "-" + plan["stage"])
    archive.mkdir(parents=True, exist_ok=False)
    moves = [{"source": str(p), "archived": str(archive / p.relative_to(scope))} for p in selected]
    write_record(archive / "relocations.json", {"stage": plan["stage"], "moves": moves})
    for move in moves:
        destination = Path(move["archived"])
        destination.parent.mkdir(parents=True, exist_ok=True)
        Path(move["source"]).rename(destination)
        print(f"[{plan['stage']}] ARCHIVE {move['source']} -> {destination}", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--stage", choices=("build", "run"), required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--control", type=Path, required=True)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--resume", action="store_true")
    actions.add_argument("--rebuild", action="store_true", help="archive old build/results and rebuild from scratch")
    actions.add_argument("--rerun", action="store_true", help="archive old run outputs and run again using existing ELFs")
    args = parser.parse_args(argv)
    try:
        plan = read(args.plan)["execution"]
        if plan["stage"] != args.stage:
            raise ValueError("--stage differs from execution.stage")
        if (args.rebuild and args.stage != "build") or (args.rerun and args.stage != "run"):
            raise ValueError("--rebuild requires build; --rerun requires run")
        validate(plan, args.root.resolve(), args.output.resolve())
        jobs = read(args.control)["jobs"]
        if type(jobs) is not int or jobs < 0:
            raise ValueError("control jobs must be a nonnegative integer")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        # Both stages of one family share the lock, including archival/restart.
        with (args.output.parent / ".executor.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError(f"another executor is active in {args.output.parent}") from error
            if args.rebuild or args.rerun:
                print(f"[{args.stage}] {'REBUILD' if args.rebuild else 'RERUN'}", flush=True)
                archive_outputs(plan, args.root.resolve(), args.output, args.control)
            state = execute(plan, args.root, args.output,
                            resume=args.resume, control=args.control)
        return 1 if state["status"] == "failed" else 0
    except (OSError, ValueError, KeyError, TypeError, YAMLError) as error:
        parser.exit(1, f"execution [{args.stage}] {type(error).__name__}: {error}\n"
                       f"plan={args.plan}\nstate={args.output}\ncontrol={args.control}\n")


if __name__ == "__main__":
    raise SystemExit(main())
