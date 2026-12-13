"""Start/drain shared TestBench models, or execute one socket request (no result analysis)."""

import argparse
import base64
import json
import math
import os
from pathlib import Path
import signal
import shlex
import shutil
import socket
import subprocess
import sys
import time

from tools.shared import mc_access
from tools.shared.input_files import read
from tools.campaigns.execute import write_record


def wall_timeout(value):
    if value == "none":
        return None
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("expected positive seconds or none")
    return seconds


def encoded(value):
    return base64.b64encode(value.encode()).decode()


def decoded(value):
    return base64.b64decode(value, validate=True)


def connect(config):
    channel = socket.socket(socket.AF_UNIX)
    channel.settimeout(5)
    try:
        channel.connect(config["socket"])
    except OSError as error:
        channel.close()
        raise RuntimeError(
            f"[SERVER_UNREACHABLE] environment={config['id']} socket={config['socket']}\n"
            f"连接失败: {error}. 本次socket连接未建立。\n"
            f"启动日志（若已启动）: {Path(config['state']) / 'server.log'}"
        ) from error
    except BaseException:
        channel.close()
        raise
    return channel


def send(channel, config, operation, *fields):
    channel.sendall(("\t".join(["V1", operation, encoded(config["id"]), *fields]) + "\n").encode())


def response(stream):
    line = stream.readline()
    if not line:
        raise RuntimeError("Server disconnected without a terminal response; task state is UNKNOWN")
    fields = line.decode().rstrip("\n").split("\t")
    if fields[0] == "ERROR":
        raise RuntimeError(decoded(fields[1]).decode())
    return fields


def control(config, operation, *fields):
    with connect(config) as channel:
        send(channel, config, operation, *fields)
        with channel.makefile("rb") as stream:
            return response(stream)


def run(config, runtime, argv, timeout, trace_output=None):
    name = argv[argv.index("--name") + 1]
    if trace_output is not None and trace_output.exists():
        raise FileExistsError(f"Refusing to overwrite trace: {trace_output}")
    status = control(config, "STATUS")
    if status[0] != "STATUS" or status[2] != "READY":
        raise RuntimeError(f"Server not ready: {status}")
    record = json.loads((Path(config["state"]) / "server.json").read_text())
    if (record["config"] != config or record["runtime"] != runtime
            or record["instance"] != status[1] or not alive(record)):
        raise RuntimeError("Server ownership/configuration changed; restart the planned environment")
    cancelled = False

    def cancel(signum=None, frame=None):
        nonlocal cancelled
        if not cancelled:
            cancelled = True
            answer = control(config, "CANCEL", encoded(name))
            print(f"[server-client] {answer}", file=sys.stderr, flush=True)

    previous = {sig: signal.signal(sig, cancel) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        with connect(config) as channel:
            channel.settimeout(None)
            send(channel, config, "RUN", encoded(name), "none" if timeout is None else str(timeout), *map(encoded, argv))
            with channel.makefile("rb") as stream:
                accepted = response(stream)
                if accepted != ["ACCEPTED", status[1], encoded(name)]:
                    raise RuntimeError(f"Unexpected acceptance: {accepted}")
                while True:
                    fields = response(stream)
                    if fields[0] == "LOG":
                        sys.stdout.buffer.write(decoded(fields[1]))
                        sys.stdout.buffer.flush()
                    elif fields[0] == "DONE":
                        if trace_output is not None:
                            filename = mc_access.AUDIT_TRACE_FILE if mc_access.AUDIT_TRACE_FLAG in argv else "tracer.log"
                            source = Path(config["env"]["SPINALSIM_WORKSPACE"]) / "TestBenchDut" / name / filename
                            if fields[1] == "PASS" or source.exists():
                                trace_output.parent.mkdir(parents=True, exist_ok=True)
                                shutil.move(str(source), str(trace_output))
                        print(f"[server-client] {name}: {fields[1]} {decoded(fields[2]).decode()}",
                              file=sys.stderr, flush=True)
                        return 0 if fields[1] == "PASS" else 1
                    else:
                        raise RuntimeError(f"Unexpected frame: {fields[0]}")
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def alive(record):
    try:
        text = Path(f"/proc/{record['pid']}/stat").read_text()
        fields = text.rsplit(")", 1)[1].split()
        return fields[0] != "Z" and fields[19] == record["start_ticks"]
    except FileNotFoundError:
        return False


def start(config, common):
    directory = Path(config["state"])
    directory.mkdir(parents=True, exist_ok=True)
    receipt = directory / "server.json"
    if receipt.exists() and alive(json.loads(receipt.read_text())):
        raise RuntimeError(f"Server already owned/live: {receipt}; use status")
    # Never unlink an unknown/live socket. A crash requires explicit operator cleanup.
    if Path(config["socket"]).exists():
        raise RuntimeError(f"Socket already exists: {config['socket']}; inspect its owner before removing it")
    argv = [*common["launcher"], "--socket", config["socket"],
            "--environment-id", config["id"], *config["argv"]]
    print(f"[server] START {config['id']} mill_out={config['env']['MILL_OUTPUT_DIR']} "
          f"log={directory / 'server.log'}", flush=True)
    with (directory / "server.log").open("ab") as output:
        process = subprocess.Popen(argv, cwd=common["cwd"],
            env={**os.environ, **common.get("env", {}), **config.get("env", {})},
            stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
    ticks = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    record = {"pid": process.pid, "start_ticks": ticks, "config": config, "runtime": common, "argv": argv}
    write_record(receipt, record)
    deadline = time.monotonic() + common["startup_timeout_seconds"]
    try:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"Server exited {process.returncode}; see {directory / 'server.log'}")
            try:
                reply = control(config, "STATUS")
            except (OSError, RuntimeError):
                time.sleep(0.2)
                continue
            if reply[0] != "STATUS" or reply[2] != "READY":
                raise RuntimeError(f"Unexpected handshake: {reply}")
            record["instance"] = reply[1]
            write_record(receipt, record)
            print(f"[server] READY {config['id']} pid={process.pid} socket={config['socket']}", flush=True)
            return
        raise TimeoutError(f"Server startup timeout; see {directory / 'server.log'}")
    except BaseException:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        raise


def stop(config, timeout):
    receipt = Path(config["state"]) / "server.json"
    record = json.loads(receipt.read_text())
    if not alive(record):
        print(f"[server] STOPPED {config['id']}")
        return
    reply = control(config, "STATUS")
    if reply[1] != record["instance"] or record["config"] != config:
        raise RuntimeError("Server ownership/configuration changed; refusing shutdown")
    print(f"[server] {config['id']} {control(config, 'STOP')}", flush=True)
    deadline = None if timeout is None else time.monotonic() + timeout
    while alive(record):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError(f"Still draining {config['id']}; no process was forcibly killed")
        time.sleep(0.2)
    print(f"[server] STOPPED {config['id']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "status", "stop", "run"))
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--environment")
    parser.add_argument("--timeout", type=wall_timeout, default=21600, help="host wall seconds or none (RUN/STOP)")
    parser.add_argument("--trace-output", type=Path)
    args, argv = parser.parse_known_args()
    if argv[:1] == ["--"]:
        argv = argv[1:]
    plan = read(args.plan)
    configs = plan["servers"]
    if args.environment:
        configs = [next(item for item in configs if item["id"] == args.environment)]
    if args.action == "run":
        if not args.environment or not argv:
            parser.error("run requires --environment and -- TestOptions")
        try:
            return run(configs[0], plan["runtime"], argv, args.timeout, args.trace_output)
        except RuntimeError as error:
            if "[SERVER_UNREACHABLE]" not in str(error):
                raise
            command = ["python3", "-m", "tools.campaigns.servers"]
            raise RuntimeError(
                f"{error}\n先启动本计划的全部Server并等待READY：\n"
                f"  {shlex.join(command + ['start', '--plan', str(args.plan.resolve())])}\n"
                f"然后查询真实socket状态：\n"
                f"  {shlex.join(command + ['status', '--plan', str(args.plan.resolve())])}\n"
                "若执行状态已是failed，不可直接--resume；保留失败记录，使用--rerun归档重做。"
            ) from error
    if argv:
        parser.error(f"unexpected arguments: {argv}")
    for config in configs:
        if args.action == "start":
            start(config, plan["runtime"])
        elif args.action == "stop":
            stop(config, args.timeout)
        else:
            print(config["id"], control(config, "STATUS"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, KeyError, StopIteration) as error:
        print(f"server: {error}", file=sys.stderr)
        sys.exit(1)
