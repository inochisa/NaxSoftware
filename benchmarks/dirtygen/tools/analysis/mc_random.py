"""Report the common V4 SAME_PTE endpoints and the MC random paired experiments."""

import argparse
from collections import defaultdict
import json
from pathlib import Path

from tools.analysis import shdlt_contention
from tools.inputs import mc_random as random
from tools.inputs.mc_access_plans import _matrix
from tools.reporting import epoch
from tools.shared import mc_access
from tools.shared.analysis_inputs import summarize, write_csv, write_json
from tools.shared.input_files import read
from tools.shared.report_output import analyze_output


def load(path):
    return json.loads(path.read_text())


def stream_rows(config):
    for key, workload, pages, harts, dims, _, _ in random.configurations(config, "architecture"):
        _, _, local, _ = random.inputs(workload, harts, pages, dims["workload_seed"])
        for hart in local:
            row = dict(input_id=key, hart_count=harts, **dims, hart=hart["hart"],
                       hart_sequence_sha256=hart["sequence_sha256"], visited_pages=hart["visited_pages"],
                       actual_page_switches=hart["actual_page_switches"])
            for field in ("requested_bursts", "executed_bursts", "actual_runs"):
                for stat in ("count", "min", "max", "mean"):
                    row[f"{field}_{stat}"] = (hart[field] or {}).get(stat)
            yield row


def gate_events(folder, name, source):
    """Use the same physical/architectural attribution as the B3 collector."""
    run = folder / "runs" / name
    doc = load(run / "report.json")
    elf = Path(source["elf"])
    # Resolve the original artifact relative to the transferred run, not its build host.
    elf = folder / "artifacts" / Path(*elf.parts[elf.parts.index("artifacts") + 1:])
    harts = doc["hart_count"]
    symbols = epoch.symbol_values(elf, "mc", doc["workload"])
    layout = epoch.trace_layout(symbols, "mc", doc["workload"], harts)
    bounds = dict(start=layout["epoch_start"], end=layout["epoch_end"])
    with (run / mc_access.AUDIT_TRACE_FILE).open() as trace:
        events = shdlt_contention.parse_trace(trace, bounds, harts, len(doc["samples"]))
    samples = []
    for s in doc["samples"]:
        h = [dict(r, idx_delta=r["idx_after"] - r["idx_before"], valid_log_entries=r["local_entries"])
             for r in s["harts"]]
        samples.append(dict(s, baseline=s["runtime_mode"], completion_cycles=s["workload_cycles"], harts=h))
    logs = layout["log_bases"]
    addresses = dict(tracked_gpa=epoch.TRACKED_GPA, log_base=logs[0], tracked_pages=mc_access.CAPACITY,
                     hart_stride=logs[1] - logs[0] if harts > 1 else 0)
    rows = shdlt_contention.summarize({"samples": samples}, events, addresses)
    for row, checked in zip(rows, source["trace"]["samples"], strict=True):
        if (row["valid_log_commits"], row["superseded_physical_writes"]) != (
                checked["committed"], checked["superseded"]):
            raise ValueError(f"{name}: trace and contention summaries disagree")
        row["workload_cycles"] = row.pop("cycles")
        yield dict(source=name, mode=source["mode"], pages_per_hart=doc["value"],
                   workload_seed=doc.get("workload_seed"), **row)


def gate(folder, expected):
    audit = load(folder / "audit.json")
    sources = audit["sources"]
    if audit["status"] != "PASS" or set(sources) != expected:
        raise ValueError(f"{folder}: incomplete gate")
    pairs = {}
    for kind in ("backend", "mode"):
        checks = [pair for pair in audit["pairs"] if pair["kind"] == kind]
        names = [pair[side] for pair in checks for side in ("left", "right")]
        if (len(names) != len(expected) or set(names) != expected or
                any(p["status"] != "PASS" or p["samples"] != 6 for p in checks)):
            raise ValueError(f"{folder}: incomplete {kind} parity")
        pairs[kind + "_pairs"] = len(checks)
    events = []
    for name, source in sources.items():
        if source["trace"]["status"] != "PASS":
            raise ValueError(f"{name}: no passing trace")
        if source["backend"] == "shdlt":
            events.extend(gate_events(folder, name, source))
    return dict(status="PASS", sources=len(sources), **pairs), events, sources


def formal(folder, config, experiment, checked):
    """Consume the verified five paired repetitions in each order, never the gate cycles."""
    comparison = load(folder / "comparison/comparison.json")
    audit = load(folder / "audit.json")
    is_random = experiment == "mc-random"
    protocol = random.PREFIX if is_random else mc_access.PREFIX
    if audit["status"] != "PASS" or comparison["inputs"]["protocol"] != protocol:
        raise ValueError(f"{folder}: invalid audit or protocol")
    groups = {g["key"]: g for g in comparison["groups"]}
    specs = {p["id"]: p for p in comparison["inputs"]["pairs"]}
    if len(groups) != len(comparison["groups"]) or len(specs) != len(comparison["inputs"]["pairs"]):
        raise ValueError("duplicate pair group")
    used, refs = set(), set()
    results, rows = [], []
    for key, workload, pages, harts, dims, _, _ in _matrix(config, "architecture", experiment):
        meta = dict(input_id=key, hart_count=harts, pattern="SAME_PTE", layout=dims["layout"],
                    pages_per_hart=pages, stores_per_hart=dims["stores_per_hart"],
                    total_operations=dims["total_operations"], selectable_pages=1,
                    workload_seed=None, sequence_sha256=None, simulation_seed=config["seed"])
        if is_random:
            meta.update(dims)
        collected, reference_rows = [], []
        for block in config["suites"]["architecture"]["blocks"]:
            pair = f"{block}-{key}-architecture"
            spec, group = specs[pair], groups[pair]
            sel = group["selection"]
            if (sel != spec["selection"] or sel["seed"] != config["seed"] or sel["block"] != block
                    or sel["workload"] != workload or sel["hart_count"] != harts
                    or any(sel[k] != v for k, v in dims.items())):
                raise ValueError(f"{pair}: selection differs")
            refs_by_rep = group["no_tracking_reference"]
            if is_random:
                if len(refs_by_rep) != 5 or spec["reference"] != f"R-{key}-no-tracking-architecture":
                    raise ValueError(f"{pair}: incompatible reference")
                refs.add(spec["reference"])
            for side, backend in (("wp", "wp-dirty"), ("shdlt", "shdlt")):
                name = spec[side]
                source = audit["sources"][name]
                if (name in used or name != f"{block}-{key}-{backend}-architecture" or
                        source["trace"]["status"] != "NOT_COLLECTED"):
                    raise ValueError(f"{pair}: reused or incompatible primary")
                used.add(name)
                previous = checked.get(f"G-{key}-{backend}-architecture")
                if previous and (source["selection"]["elf_sha256"] != previous["selection"]["elf_sha256"]
                                 or source["command_contract"] != previous["command_contract"]):
                    raise ValueError(f"{name}: gate and formal inputs differ")
            measures = group["formal_pairings"]
            if [m["repetition"] for m in measures] != list(range(5)):
                raise ValueError(f"{pair}: measured repetition coverage")
            if not is_random:
                # Original V4 comparisons omit the raw event counts.
                counts = {}
                for side in ("wp", "shdlt"):
                    doc = load(folder / "runs" / spec[side] / "report.json")
                    counts[side] = {r["repetition"]: r for r in doc["samples"] if not r["warmup"]}
            for m in measures:
                d = m["canonical_dirty_pages"]
                if d != dims["distinct_dirty_pages"] or m["epoch_gain"] != m["runtime_gain"] + m["pause_gain"]:
                    raise ValueError(f"{pair}: canonical pages or epoch gain differ")
                data = {f"{side}_{phase}": value for side in ("wp", "shdlt")
                        for phase, value in m[side + "_cycles"].items()}
                data.update(runtime_speedup=m["runtime_speedup"], epoch_speedup=m["speedup"],
                            runtime_gain=m["runtime_gain"], pause_penalty=-m["pause_gain"],
                            epoch_gain=m["epoch_gain"], distinct_dirty_pages=d,
                            dirty_ratio=d / meta["selectable_pages"], first_dirty_fraction=d / meta["total_operations"],
                            wp_faults=sum(m["wp_faults_per_hart"]))
                ref = {}
                if is_random:
                    data.update({f: m[f] for f in ("wp_duplicate_faults", "shdlt_entries",
                                                   "cas_attempts", "cas_retries")})
                    ref = refs_by_rep[m["repetition"]]
                    if (ref["scope"] != "REFERENCE_ONLY" or ref["pass_criterion"]
                            or ref["repetition"] != m["repetition"]):
                        raise ValueError(f"{pair}: invalid reference scope or repetition")
                    reference_rows.append(ref)
                    ref = {"reference_source": spec["reference"], "reference_scope": ref["scope"],
                           **{k: v for k, v in ref.items() if k not in ("scope", "pass_criterion", "repetition")}}
                else:
                    sample = counts["shdlt"][m["repetition"]]
                    data.update(wp_duplicate_faults=counts["wp"][m["repetition"]]["duplicate_faults"],
                                shdlt_entries=sample["committed_log_entries"],
                                cas_attempts=sample["pte_cas_attempts"], cas_retries=sample["cas_retries"])
                collected.append(data)
                rows.append(dict(meta, block=block, repetition=m["repetition"], **data,
                                 wp_source=spec["wp"], shdlt_source=spec["shdlt"],
                                 wp_instret=m["instret"]["wp_per_hart"], shdlt_instret=m["instret"]["shdlt_per_hart"],
                                 physical_prewrite_successes=None, superseded_prewrites=None,
                                 physical_status="NOT_COLLECTED", **ref))
        results.append(dict(meta, metrics={k: summarize([r[k] for r in collected]) for k in collected[0]}))
        if reference_rows:
            baseline = [r["no_tracking_workload_cycles"] for r in reference_rows]
            if baseline[:5] != baseline[5:]:
                raise ValueError(f"{key}: E0/E1 references differ")
            results[-1]["reference_only"] = dict(
                guest_runtime=summarize(baseline[:5]),
                paired={k: summarize([r[k] for r in reference_rows])
                        for k in ("wp_workload_delta", "wp_workload_ratio",
                                  "shdlt_workload_delta", "shdlt_workload_ratio")})
    if is_random and (len(used) + len(refs) != len(audit["sources"]) or
                      set(audit["sources"]) != used | refs or
                      comparison["independent_reference_samples"] != 5 * len(refs) or
                      len(rows) != comparison["formal_pair_count"]):
        raise ValueError("random source or independent reference coverage")
    return results, rows, dict(status="PASS", sources=len(used), pairs=len(rows), references=len(refs))


def across_inputs(results):
    """Give each seed one observation, regardless of references or table reuse."""
    cells = defaultdict(list)
    for r in results:
        cells[r["pattern"], r["layout"], r["hart_count"], r["pages_per_hart"]].append(r)
    for (pattern, layout, harts, m), inputs in cells.items():
        estimates = {}
        for name in inputs[0]["metrics"]:
            statistic = "median" if name.endswith("speedup") else "mean"
            estimates[name] = summarize([r["metrics"][name][statistic] for r in inputs])
        yield dict(pattern=pattern, layout=layout, hart_count=harts, pages_per_hart=m,
                   input_ids=[r["input_id"] for r in inputs], metrics=estimates)


def render(states, cells, config, events):
    lines = ["= SAME_PTE 与多 hart 随机访问", ":lang: zh-CN", "",
             "== 执行与证据", ""]
    for name, state in states.items():
        lines.append("* " + name + " " + "，".join(f"{k}={v}" for k, v in state.items()))
    for family, rows in events.items():
        arch = [r for r in rows if r["mode"] == "architecture" and not r["warmup"]]
        if arch:
            totals = [sum(row[k] for row in arch) for k in
                      ("physical_log_write_successes", "valid_log_commits", "superseded_physical_writes")]
            lines += ["", f"{family} Gate 的 {len(arch)} 个 SHDLT architecture 测量轮观察到 "
                      f"{totals[0]} 次成功预写、{totals[1]} 次有效提交、{totals[2]} 次 superseded。"
                      "RVLS 只作一致性核对。Gate 的事件不外推到正式采样。"]
    lines += ["", "== 正式采样", "",
              "每个输入有 E0、E1 两组，每组去掉一次预热后取 5 对。周期取算术平均。"
              "倍率先逐对计算 WP/SHDLT，再取中位数。随机结果按 seed 等权汇总，"
              "周期和 D 取各输入均值的均值，倍率取各输入中位数的中位数。", "",
              "runtime 为各 hart 实际 workload 周期的最大值。WP 的 HS 处理计入 workload，"
              "故障明细只覆盖 HS 入口至 sret 前。SHDLT 在本 hart 正常退出时直接解码有效前缀，"
              "可能与其他 hart 的 guest 重叠。逐 hart 费用不可相加作为全局暂停。", "",
              "D 为全局实际 dirty 页数。P 为可选页数，PRIVATE 取 H×M，SHARED 取 M。"
              "N 为所有 hart 的 store 数。D/P 表示覆盖率，D/N 表示首次写密度。"
              "固定的 512 页映射上限不参与这两个分母。", ""]
    indexed = {(c["pattern"], c["layout"], c["hart_count"], c["pages_per_hart"]): c for c in cells}

    def table(pattern, layout, pages):
        same = pattern == "SAME_PTE"
        title = pattern if same else pattern + " · " + layout
        body = []
        for h in sorted(config["harts"]):
            for m in pages:
                p = pattern if same or m != 1 else "SINGLE_PAGE_CONTROL"
                key = (p, "PRIVATE" if h == 1 else layout, h, m)
                if key not in indexed:
                    continue
                metrics = indexed[key]["metrics"]
                row = [f"H{h}"]
                if not same:
                    row += [str(m), f"{metrics['distinct_dirty_pages']['mean']:.2f}",
                            f"{metrics['dirty_ratio']['mean']:.1%}", f"{metrics['first_dirty_fraction']['mean']:.2%}"]
                for phase in ("workload", "pause", "epoch"):
                    row += [f"{metrics[b + '_' + phase]['mean']:,.1f}" for b in ("wp", "shdlt")]
                    if phase != "pause":
                        ratio = metrics["runtime_speedup" if phase == "workload" else "epoch_speedup"]["median"]
                        row += ["N/A" if ratio is None else f"{ratio:.3f}×"]
                body.append("|" + " |".join(row))
        if body:
            headings = ["Hart"] + ([] if same else ["M", "D", "D/P", "D/N"])
            headings += ["WP runtime", "SHDLT runtime", "runtime 倍率", "WP pause", "SHDLT pause",
                         "WP epoch", "SHDLT epoch", "epoch 倍率"]
            lines.extend([f"=== {title}", "", '[%header,format="psv"]', "|===",
                          "|" + " |".join(headings), *body, "|===", ""])

    lines += ["SAME_PTE 每个 hart 只写一条独立缓存行，所有 hart 共用一页。"
              "H1 复用 UNIQUE_PRIVATE/P1，H2 和 H4 复用 UNIQUE_SHARED/P1。", ""]
    table("SAME_PTE", "SHARED", [1])
    if any(c["pattern"] != "SAME_PTE" for c in cells):
        lines += ["随机执行器逐 hart 读取 512 个页号，各写 512 次对齐 64 位值。"
                  "H1 两种布局共用一次 PRIVATE 实测。M=1 三个模式共用一份无随机 seed 的单页对照，"
                  "各 H、布局独立采样。", "",
                  "UNIFORM_RANDOM 独立有放回选页。ROUND_ROBIN_BURST 从页 0 循环。"
                  "RANDOM_BURST 每次换到当前页以外的随机页。两种 burst 每段重新抽取 1–8，末段截断。"
                  "不同模式的 D 可能不同，不能仅凭倍率判断局部性或竞争的贡献。", ""]
        for pattern in config["random"]["patterns"]:
            for layout in config["layouts"]:
                table(pattern.upper().replace("-", "_"), layout.upper(),
                      config["suites"]["architecture"]["per_hart_values"])
        lines += ["NO_TRACKING 只给出同输入的 guest 参考。每份参考的 5 个测量样本供两种启动顺序引用一次，"
                  "不重复计入独立样本，不计算其 pause 或 epoch。", ""]
    lines += ["按输入及跨 seed 的统计见 summary.json。逐对实测和 Gate 物理事件分别导出。"
              "输入清单 streams.csv 由生成器计算，不能替代实测 canonical bitmap。"
              "正式运行未采集物理预写或 superseded 计数。", ""]
    return "\n".join(lines)


def analyze(plan, root, output, *, partial=False):
    config = read(root / plan["access_matrix"])
    config["random"] = read(root / plan["random_matrix"])
    output.mkdir()
    write_csv(output / "streams.csv", list(stream_rows(config)))
    results, states, traces = [], {}, {}
    for experiment in ("mc-same-pte", "mc-random"):
        checked = {}
        for suite in ("gate", "architecture"):
            name = f"{experiment}-{suite}"
            folder = root / plan[experiment][suite]
            if partial and not (folder / "comparison/comparison.json").is_file():
                state = folder / "execution-state/execution.json"
                status = load(state)["status"].upper() if state.exists() else "NOT_RUN"
                states[name] = dict(status="PENDING_ANALYSIS" if status == "COMPLETED" else status)
                continue
            if suite == "gate":
                expected = {f"G-{key}-{b}-{mode}" for key, *_ in _matrix(config, "gate", experiment)
                            for b in config["orders"]["G"] for mode in config["suites"]["gate"]["modes"]}
                states[name], traces[name], checked = gate(folder, expected)
                write_csv(output / f"{name}-events.csv", traces[name])
            else:
                stats, pairs, states[name] = formal(folder, config, experiment, checked)
                results.extend(stats)
                write_csv(output / f"{name}-pairs.csv", pairs)
    cells = list(across_inputs(results))
    status = "PASS" if all(s["status"] == "PASS" for s in states.values()) else "INCOMPLETE"
    summary = dict(status=status, stages=states, inputs=results, across_inputs=cells)
    write_json(output / "summary.json", summary)
    (output / "MC_RANDOM_ACCESS.adoc").write_text(render(states, cells, config, traces))
    return summary


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--inputs", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--root", type=Path, default=Path.cwd())
    cli.add_argument("--overwrite", action="store_true")
    cli.add_argument("--partial", action="store_true", help="Show only complete families, label missing results")
    args = cli.parse_args()
    try:
        result = analyze_output(lambda p, r, o: analyze(p, r, o, partial=args.partial),
                                read(args.inputs), args.root, args.output, overwrite=args.overwrite)
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        cli.exit(1, f"MC random report: {error}\n")
    print(result["status"], args.output)


if __name__ == "__main__":
    main()
