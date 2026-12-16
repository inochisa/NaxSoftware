"""Expand the fixed per-hart MC ACCESS matrix into the manual plan format."""
import argparse
from pathlib import Path

import yaml

from tools.shared import mc_access

PLANS = Path(__file__).resolve().parents[2] / "experiments/plans"


def server_plan(config):
    namespace = "${runs}/" + config["model_namespace"]
    servers = []
    for harts in sorted(config["harts"]):
        name = f"{config['environment_prefix']}-h{harts}"
        state = f"{namespace}/servers/{name}"
        env = {k: v.replace("${namespace}", namespace).replace("{server}", name)
               for k, v in config["server_environment"].items()}
        servers.append(dict(id=name, state=state, socket=f"/tmp/vexii-{name}.sock",
                            argv=[v.replace("{harts}", str(harts)) for v in config["server_arguments"]],
                            env=env))
    runtime = dict(config["server_runtime"])
    return dict(runtime=runtime, servers=servers)


def configurations(config, suite):
    for pattern, make_parameter in config["patterns"].items():
        for n in config["suites"][suite]["per_hart_values"]:
            for harts in config["harts"]:
                for layout in config["layouts"]:
                    if harts != 1 or layout == "private":
                        yield pattern, make_parameter, n, harts, layout


def documents(config, suite):
    impl = config["rearm_impl"]
    if impl != mc_access.REARM:
        raise ValueError(f"MC ACCESS requires {mc_access.REARM} rearm")
    family = f"mc-access-{suite}"
    root, plans = "${runs}/" + family, "${plans}/" + family
    options = config["suites"][suite]
    seed, timeout = config["seed"], config["timeout"]
    comparison_fields = [*config["equal_fields"], "block", "mode", "simulation_seed"]
    builds, tasks, sources, selections, comparisons, pairs, audits = [], [], [], [], [], [], []
    inputs = [*config["source_inputs"], *options.get("input_files", [])]
    outputs = [f"{root}/{file}" for file in ("artifacts.json", "input-files.json", "build-state/execution.json",
               "execution-state/execution.json", "audit.json", "comparison/comparison.json", "comparison/comparison.csv")]
    outputs.extend(f"{root}/comparison/{file}" for file in
                   ("per-hart.csv", "wp-faults.csv", "per-hart-summary.json"))
    for block in options["blocks"]:
        for pattern, make_parameter, n, h, layout in configurations(config, suite):
            workload = f"{pattern}-{layout}"
            dims = mc_access.dimensions(workload, h, n)
            key = f"h{h}-{workload}-{'r' if pattern == 'repeat' else 'p'}{n}"
            names = {}
            for mode in options["modes"]:
                group = f"{block}-{key}-{mode}"
                selection = dict(profile="mc", validation_profile="measurement",
                    rearm_impl=impl, workload=workload, hart_count=h,
                    value=n, mode=mode, block=block, seed=seed, h1_shared_reference=h == 1, **dims)
                for backend in config["orders"][block]:
                    artifact = f"{key}-{backend}"
                    folder = f"{root}/artifacts/striped/{artifact}"
                    elf = f"{folder}/{config['elf_name']}"
                    expected = dict(workload=workload, value=n, hart_count=h,
                                    backend=backend, warmup=1, measured=5, rearm_impl=impl)
                    if block == options["blocks"][0] and mode == options["modes"][0]:
                        builds.append(dict(id="build-" + artifact, cwd="${workspace}",
                            argv=["make", "-C", "${benchmark}", "SUITE=perf-mc-wp-epoch-v2-measurement",
                                  f"BUILD_DIR={folder}", "TOOLCHAIN_PREFIX=riscv64-elf", "PERF_MC_ACCESS=1",
                                  f"PERF_MC_HARTS={h}", f"PERF_MC_WORKLOAD={workload}",
                                  f"{make_parameter}={n}", f"PERF_WP_BACKEND={backend}", "all"],
                            env=config["build_environment"], timeout_seconds=config["build_timeout"],
                            output=f"{root}/build-logs/{artifact}"))
                        selections.append(dict(elf=elf, expected=expected))
                        inputs.append(elf)
                    name = names[backend, mode] = f"{block}-{artifact}-{mode}"
                    run = f"{root}/runs/{name}"
                    report = f"{run}/report.json"
                    record, console = f"{run}/execution.json", f"{run}/console.log"
                    argv = ["python3", "-m", "tools.campaigns.servers", "run",
                            "--plan", f"{plans}/servers.yaml", "--environment",
                            f"{config['environment_prefix']}-h{h}", "--timeout", "none" if timeout is None else str(timeout)]
                    if options["audit_trace"]:
                        trace_path = f"{run}/{mc_access.AUDIT_TRACE_FILE}"
                        argv.extend(["--trace-output", trace_path])
                        outputs.append(trace_path)
                    argv.extend(["--", "--load-elf", elf, *config["runtime_arguments"],
                                 "--seed", str(seed), "--name", f"manual-{family}-{name}", "--no-stdin"])
                    if options["audit_trace"]:
                        argv.append(mc_access.AUDIT_TRACE_FLAG)
                    if mode == "architecture":
                        argv.append("--no-rvls-check")
                    tasks.append(dict(id=name, cwd="${benchmark}", argv=argv, env={},
                                      timeout_seconds=None if timeout is None else timeout + config["timeout_grace"], output=run))
                    meta = dict(block=block, mode=mode, simulation_seed=seed)
                    sources.append(dict(id=name, execution_record=record, console=console,
                        protocol=mc_access.PREFIX, expected=dict(expected, **meta), output=report))
                    comparisons.append(dict(id=name, report=report, samples_path=["samples"],
                        repetitions=list(range(5)), expected=dict(source_id=name, rearm_impl=impl, **meta, **dims,
                            workload=workload.upper().replace("-", "_"), hart_count=h,
                            harvest_backend=backend.upper().replace("-", "_"))))
                    outputs.extend([record, console, report])
                wp, sh = names["wp-dirty", mode], names["shdlt", mode]
                pairs.append(dict(id=group, wp=wp, shdlt=sh, selection=selection,
                                  equal_fields=comparison_fields))
                audits.append(dict(left=wp, right=sh, kind="backend", equal_fields=config["equal_fields"],
                                   hart_equal_fields=config["hart_equal_fields"]))
            if "rvls" in options["modes"]:
                for backend in config["orders"][block]:
                    audits.append(dict(left=names[backend, "architecture"], right=names[backend, "rvls"],
                        kind="mode", equal_fields=config["equal_fields"], hart_equal_fields=config["hart_equal_fields"]))
    run_paths = [f"{root}/{part}" for part in ("runs", "execution-state", "comparison", "audit.json", "result-files.json")]
    build_paths = [f"{root}/{part}" for part in ("artifacts", "build-logs", "build-state", "artifacts.json", "input-files.json")]
    # The executor compares the saved plan on resume. Paths alone do not distinguish firmware versions.
    docs = {"build": dict(execution=dict(stage="build", protocol=mc_access.PREFIX,
                                         restart_paths=build_paths + run_paths, tasks=builds)),
            "execution": dict(execution=dict(stage="run", protocol=mc_access.PREFIX,
                                             configuration_files=[f"{plans}/servers.yaml"],
                                             restart_paths=run_paths, tasks=tasks)),
            "parsing": dict(parsing=dict(sources=sources)),
            "artifacts": dict(protocol=mc_access.PREFIX, selections=selections),
            "audit": dict(parsing_inputs=f"{plans}/parsing.yaml", execution_inputs=f"{plans}/execution.yaml", pairs=audits),
            "comparison": dict(protocol=mc_access.PREFIX, sources=comparisons, pairs=pairs),
            "servers": server_plan(config)}
    inputs.extend(["${plans}/paths.yaml", "${benchmark}/experiments/mc-access.yaml", f"{root}/artifacts.json"])
    inputs.extend(f"{plans}/{doc}.yaml" for doc in [*docs, "input-files", "result-files"])
    docs["input-files"] = dict(files=dict(inputs=inputs, manifest=f"{root}/input-files.json"))
    docs["result-files"] = dict(files=dict(inputs=outputs, manifest=f"{root}/result-files.json"))
    return docs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check the delivered plans against the matrix")
    args = parser.parse_args()
    config = yaml.safe_load((PLANS.parent / "mc-access.yaml").read_text())
    for suite in config["suites"]:
        folder = PLANS / f"mc-access-{suite}"
        for name, document in documents(config, suite).items():
            path = folder / f"{name}.yaml"
            content = "# Generated by tools.inputs.mc_access_plans from ../../mc-access.yaml\n" + yaml.safe_dump(
                dict(paths_file="../paths.yaml", **document), sort_keys=False, width=120)
            if args.check:
                if not path.exists() or path.read_text() != content:
                    parser.exit(1, f"stale MC ACCESS plan: {path}\n")
            else:
                folder.mkdir(exist_ok=True)
                path.write_text(content)


if __name__ == "__main__":
    main()
