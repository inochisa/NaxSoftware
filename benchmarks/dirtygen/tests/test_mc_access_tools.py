"""Exercise the MC ACCESS public parser, trace attribution and manual plans offline."""
import copy
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from tools.analysis import wp_epoch_compare as compare
from tools.audits import wp_measurement as static, wp_measurement_trace
from tools.inputs.mc_access_plans import PLANS
from tools.reporting import epoch, wp_measurement as wire
from tools.reporting.parse import parse_source
from tools.shared import mc_access
from tools.shared.input_files import read
from tests.test_mc_repeat_tools import document
from tests.test_wp_measurement import encode
from tests.test_epoch_report import trace_lines


def access_console(workload, h, n, backend):
    pattern, layout = workload.split("-")
    pages = n if pattern == "unique" else 1
    shared = layout == "shared"
    dirty = pages if shared else h * pages
    doc = document("repeat-" + layout, h, n, backend)
    begin = doc["begin"]
    begin.update(tracked_pages=512, workload=workload.upper().replace("-", "_"),
                 pages_per_hart=pages, stores_per_hart=n, selection_magic=mc_access.MAGIC, rearm_impl=0)
    doc["begin"] = {k: begin[k] for k in wire.ACCESS_BEGIN_FIELDS}
    per_hart = ("wp_faults", "unique_faults", "duplicate_faults", "pte_transitions", "fault_hfences",
                "retry_count", "d_transitions", "committed_appends", "pte_cas_attempts", "cas_retries")
    for row in doc["harts"]:
        for k in (*per_hart, "idx_after"):
            row[k] *= pages
    for i, row in enumerate(doc["samples"]):
        row.update(workload=begin["workload"], tracked_pages=512, pages_per_hart=pages, stores_per_hart=n)
        for k in (*per_hart, "idx_after_total", "raw_log_entries", "committed_log_entries",
                  "canonical_dirty_pages", "distinct_dirty_pages", "rearm_pages", "reprotect_pages"):
            row[k] *= pages
        for word in range(8):
            bits = sum(1 << (p % 64) for p in range(64 * word, min(64 * (word + 1), dirty)))
            for prefix in ("canonical_bitmap", "expected_bitmap"):
                row[prefix + str(word)] = bits
        doc["samples"][i] = {k: row[k] for k in wire.ACCESS_SAMPLE_FIELDS}
    return encode(doc, "mc").replace(wire.MC_PREFIX, mc_access.PREFIX)


def parse(text, workload, h, n, backend):
    return wire.validate_console(wire.parse_console(io.StringIO(text), "mc-access"),
                                 "mc-access", workload, n, h, backend)


def write_source(root, source, console, seed=2):
    path = root / "console.log"
    path.write_text(console)
    (root / "execution.json").write_text(json.dumps(dict(
        argv=["--seed", str(seed), "--no-rvls-check"], task_id=source["id"], exit_code=0,
        console=str(path), timed_out=False, interrupted=False, ended_at="done")))
    return parse_source(dict(source, console="console.log", execution_record="execution.json"), root)


class AccessToolsTest(unittest.TestCase):
    def test_wire_all_physical_selections_and_high_bitmap(self):
        count = 0
        for workload in mc_access.WORKLOAD_IDS:
            for h in (1, 2, 4):
                if h == 1 and workload.endswith("shared"):
                    continue
                for n in (1, 2, 4, 8, 16, 32, 64):
                    for backend in ("wp-dirty", "shdlt"):
                        with self.subTest(workload=workload, n=n, h=h, backend=backend):
                            result = parse(access_console(workload, h, n, backend), workload, h, n, backend)
                            self.assertEqual(result["protocol"], mc_access.PREFIX)
                            for row in result["samples"]:
                                self.assertEqual(row["stores_per_hart"], n)
                                self.assertIsNone(row["register_errors"])
                                self.assertEqual(sum(row[f"canonical_bitmap{i}"].bit_count() for i in range(8)),
                                                 row["distinct_dirty_pages"])
                            count += 1
        self.assertEqual(count, 140)

    def test_wrong_wire_parameter_word_and_timing(self):
        args = ("unique-private", 4, 64, "wp-dirty")
        console = access_console(*args)
        for field, before, after in (("selection_magic", mc_access.MAGIC, 1), ("rearm_impl", 0, 1),
                                    ("pages_per_hart", 64, 32), ("stores_per_hart", 64, 512),
                                    ("canonical_bitmap7", 0, 1),
                                    ("expected_bitmap3", 2**64-1, 0), ("total_operations", 256, 64)):
            with self.subTest(field=field), self.assertRaises(wire.ReportError):
                parse(console.replace(f"{field}={before} ", f"{field}={after} ", 1), *args)
        for bad in (console.replace(" canonical_bitmap7=0 ", " ", 1),
                    console.replace("resume_boundary=", "bad_boundary=", 1),
                    console.replace(mc_access.PREFIX, wire.MC_PREFIX)):
            with self.assertRaises(wire.ReportError):
                parse(bad, *args)
        with self.assertRaises(wire.ReportError):
            wire.parse_console(io.StringIO(console), "mc")
        with self.assertRaises(ValueError):
            mc_access.dimensions("unique-shared", 1, 64)

    def test_elf_rejects_every_selection_field(self):
        expected = dict(workload="unique-private", hart_count=4, value=64, backend="shdlt")
        fields = [mc_access.MAGIC, 2, 4, 6, 3, 6, 1, 1, 64, 512]
        result = static.audit_access_selection_bytes(struct.pack("<6Q4I", *fields), expected)
        self.assertEqual(result["distinct_dirty_pages"], 256)
        self.assertEqual(result["total_operations"], 256)
        for i in range(len(fields)):
            bad = fields.copy()
            bad[i] += 1
            with self.subTest(i=i), self.assertRaises(static.AuditError):
                static.audit_access_selection_bytes(struct.pack("<6Q4I", *bad), expected)

    def test_cross_table_cas_logger_and_hart_attribution(self):
        # Archived P128 geometry exercises the second leaf table in this synthetic trace only.
        samples = parse(access_console("unique-private", 4, 128, "shdlt"), "unique-private", 4, 128, "shdlt")
        layout = dict(harts=4, epoch_start=0x100, epoch_end=0x200, timed_start=0x10, timed_end=0x20,
                      pte_base=0x81005080, tracked_physical=0x81200000, log_bases=[0x82010000+h*0x800000 for h in range(4)])
        pages = (495, 496, 511)
        lines = []
        for i, row in enumerate(samples["samples"]):
            for word in range(8):
                row[f"canonical_bitmap{word}"] = sum(1 << (p % 64) for p in pages if p//64 == word)
            for k in ("pte_cas_attempts", "committed_log_entries", "committed_appends"):
                row[k] = len(pages)
            for h, hart in enumerate(row["harts"]):
                for k in ("pte_cas_attempts", "committed_appends", "idx_after"):
                    hart[k] = len(pages) if h == 3 else 0
                lines += [f"rv commit {h} {pc:016x} 00000013" for pc in (0x100, 0x10)]
            for slot, page in enumerate(pages):
                clean = ((0x81200000 // 4096 + page) << 10) | 0x57
                address = layout["pte_base"] + page*8
                log = layout["log_bases"][3] + slot*8
                gpa = epoch.TRACKED_GPA + page*4096
                identity = f"3 1 {i*3+slot}"
                physical = f"rv mmu physical-store {identity} 20 {log:016x} 8 {gpa:016x} 0"
                lines += [physical+" pending",
                          f"rv mmu pte-cas {identity} 21 {address:016x} 8 {clean:016x} {clean|128:016x} {clean:016x} 0 1",
                          physical+" committed", f"rv mmu store 3 {log:016x} 8 {gpa:016x} 0",
                          f"rv mmu store 3 {address:016x} 8 {clean|128:016x} 0"]
            for h in range(4):
                lines += [f"rv commit {h} {pc:016x} 00000013" for pc in (0x20, 0x200)]
        def check(records):
            with patch.object(epoch, "symbol_values", return_value={}), patch.object(epoch, "trace_layout", return_value=dict(layout)):
                return wire.check_trace(iter(records), samples, Path("fixture.elf"))
        self.assertEqual(check(lines)["totals"]["committed"], 18)
        for before, after in (("81006078", "81006080"), ("81006000", "81005ff8"),
                              ("physical-store 3 1", "physical-store 2 1"),
                              ("pte-cas 3 1", "pte-cas 2 1"), ("0000000000200000", "00000000001ff000"),
                              ("83810008", "83810000"), (" committed", " pending")):
            with self.subTest(before=before), self.assertRaises(RuntimeError):
                check([line.replace(before, after) for line in lines])
        with self.assertRaises(RuntimeError):
            check(lines + ["RVLS MISMATCH"])

    def test_shared_superseded_and_formal_trace_status(self):
        args = ("repeat-shared", 2, 8, "shdlt")
        samples = parse(access_console(*args), *args)
        layout = dict(harts=2, epoch_start=0x100, epoch_end=0x200, timed_start=0x10, timed_end=0x20,
                      pte_base=0x81005080, tracked_physical=0x81200000, log_bases=[0x82010000, 0x82810000])
        with patch.object(epoch, "symbol_values", return_value={}), patch.object(epoch, "trace_layout", return_value=layout):
            trace = wire.check_trace(iter(trace_lines(samples, "shdlt-log", layout, 1)), samples, Path("fixture.elf"))
        self.assertEqual(trace["totals"]["superseded"], 6)
        self.assertEqual(trace["slot_coverage"][0]["harts"][1]["committed_slots"], [])
        self.assertEqual(wire.trace_not_collected(samples)["status"], "NOT_COLLECTED")

    def test_compact_gate_trace_and_archived_full_trace(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            console = root / "console.log"
            console.write_text("")
            source = dict(id="task", protocol=mc_access.PREFIX, expected=dict(block="G"), console=str(console))
            args = ("unique-private", 1, 1, "wp-dirty")
            samples = parse(access_console(*args), *args)
            layout = dict(harts=1, epoch_start=0x100, epoch_end=0x200, timed_start=0x10, timed_end=0x20)
            records = "".join(f"rv commit 0 {pc:016x} 00000013\n" for _ in samples["samples"]
                              for pc in (0x100, 0x10, 0x20, 0x200))
            def audit(argv, planned=None):
                return wp_measurement_trace.audit_trace(source, root, argv, argv if planned is None else planned,
                                                        samples, root/"fixture.elf")
            with patch.object(epoch, "symbol_values", return_value={}), patch.object(epoch, "trace_layout", return_value=layout):
                raw = root/"tracer.log"
                raw.write_text(records)
                full = ["--with-rvls-log", "--trace-output", str(raw)]
                self.assertEqual(audit(full)["scope"], "FULL")
                path = root/"audit-trace.log"
                compact = ["--mc-access-audit-trace", "--trace-output", str(path)]
                with self.assertRaisesRegex(ValueError, "unexpected trace"):
                    audit(compact)
                raw.rename(path)
                self.assertEqual(audit(compact)["scope"], "MC_ACCESS_AUDIT")
                with self.assertRaisesRegex(ValueError, "trace/mode"):
                    audit(compact, full)
                with self.assertRaisesRegex(ValueError, "incompatible"):
                    audit(compact + ["--with-rvls-log"])
                console.write_text("RVLS mismatch\n")
                with self.assertRaisesRegex(ValueError, "RVLS mismatch"):
                    audit(compact)
                console.write_text("")
                path.write_text(records + "rv mmu store 0 0000000081005080 8 0 0\n")
                with self.assertRaisesRegex(RuntimeError, "WP backend emitted"):
                    audit(compact)

    def test_formal_parse_through_comparison(self):
        folder = PLANS / "mc-access-architecture"
        plan = read(folder / "comparison.yaml")
        plan["pairs"] = plan["pairs"][:1]
        plan["sources"] = plan["sources"][:2]
        parsing = read(folder / "parsing.yaml")["parsing"]["sources"][:2]
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for source, spec in zip(parsing, plan["sources"], strict=True):
                e = source["expected"]
                console = access_console(e["workload"], e["hart_count"], e["value"], e["backend"])
                report = write_source(root, source, console)
                spec["report"] = source["id"] + ".json"
                (root / spec["report"]).write_text(json.dumps(report))
                with self.assertRaisesRegex(ValueError, "seed"):
                    write_source(root, source, console, seed=17)
            comparison = compare.analyze(plan, root, root/"good")
            self.assertEqual(comparison["formal_pair_count"], 5)
            self.assertIn("pages_per_hart", (root/"good/comparison.csv").read_text().splitlines()[0])
            for mutation in ("block", "source", "duplicate", "warmup", "repetition", "rearm_cycles"):
                with self.subTest(mutation=mutation):
                    bad = copy.deepcopy(plan)
                    if mutation == "block":
                        bad["pairs"][0]["selection"]["block"] = "E1"
                    elif mutation == "source":
                        bad["sources"][1]["report"] = bad["sources"][0]["report"]
                    elif mutation == "duplicate":
                        bad["pairs"].append(dict(bad["pairs"][0], id="duplicate"))
                    else:
                        spec = bad["sources"][0]
                        doc = json.loads((root/spec["report"]).read_text())
                        doc["samples"][1][mutation] += 1
                        spec["report"] = "bad.json"
                        (root/spec["report"]).write_text(json.dumps(doc))
                    with self.assertRaises(ValueError):
                        compare.analyze(bad, root, root/"bad")

    def test_audit_binds_report_execution_and_backend_pair(self):
        folder = PLANS / "mc-access-architecture"
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            sources = read(folder/"parsing.yaml")["parsing"]["sources"][:2]
            tasks = read(folder/"execution.yaml")["execution"]["tasks"][:2]
            audit = read(folder/"audit.yaml")["pairs"][:1]
            plan = dict(parsing_inputs="sources.json", execution_inputs="tasks.json", pairs=audit)
            for source, task in zip(sources, tasks, strict=True):
                name = source["id"]
                run = root/name
                run.mkdir()
                source.update(output=str(run/"report.json"), console=str(run/"console.log"),
                              execution_record=str(run/"execution.json"))
                e = source["expected"]
                console = access_console(e["workload"], e["hart_count"], e["value"], e["backend"])
                Path(source["console"]).write_text(console)
                Path(source["execution_record"]).write_text(json.dumps(dict(task_id=name, argv=task["argv"],
                    console=source["console"], exit_code=0, interrupted=False, timed_out=False, ended_at="done")))
                Path(source["output"]).write_text(json.dumps(parse_source(source, root)))
            (root/"sources.json").write_text(json.dumps(dict(parsing=dict(sources=sources))))
            (root/"tasks.json").write_text(json.dumps(dict(execution=dict(tasks=tasks))))
            with patch.object(wp_measurement_trace, "audit_access_selection", return_value=dict(
                    layout={}, workload_sha256="guest", timed_window_sha256="timed")):
                result = wp_measurement_trace.audit(plan, root)
                self.assertTrue(all(r["trace"]["status"] == "NOT_COLLECTED" for r in result["sources"].values()))
                for invalid in ([], audit*2):
                    with self.assertRaises(ValueError):
                        wp_measurement_trace.audit(dict(plan, pairs=invalid), root)
                output = Path(sources[1]["output"])
                doc = json.loads(output.read_text())
                doc["samples"][1]["block"] = "E1"
                output.write_text(json.dumps(doc))
                with self.assertRaisesRegex(ValueError, "block"):
                    wp_measurement_trace.audit(plan, root)

    def test_delivered_matrices(self):
        for suite, builds, runs, modes in (("gate", 40, 80, 40), ("architecture", 140, 280, 0)):
            folder = PLANS / ("mc-access-"+suite)
            tasks = read(folder/"execution.yaml")["execution"]["tasks"]
            compile_tasks = read(folder/"build.yaml")["execution"]["tasks"]
            self.assertEqual(len(compile_tasks), builds)
            self.assertTrue(all("PERF_MC_ACCESS=1" in task["argv"] for task in compile_tasks))
            workspace = Path(read(folder/"servers.yaml")["runtime"]["cwd"])
            inputs = read(folder/"input-files.yaml")["files"]["inputs"]
            self.assertEqual(inputs.count(str(workspace/"ext/rvls/build/apps/rvls.so")), int(suite == "gate"))
            ids = [t["id"] for t in tasks]
            self.assertEqual(len(set(ids)), runs)
            self.assertFalse(any("h1-unique-shared" in k or "h1-repeat-shared" in k for k in ids))
            sources = read(folder/"parsing.yaml")["parsing"]["sources"]
            self.assertEqual(ids, [s["id"] for s in sources])
            planned = read(folder/"artifacts.yaml")["selections"]
            self.assertEqual(len(planned), builds)
            values = (1, 64) if suite == "gate" else (1, 2, 4, 8, 16, 32, 64)
            for workload in mc_access.WORKLOAD_IDS:
                selected = {s["expected"]["value"] for s in planned if s["expected"]["workload"] == workload}
                self.assertEqual(selected, set(values))
            self.assertEqual({s["elf"] for s in planned}, {t["argv"][t["argv"].index("--load-elf")+1] for t in tasks})
            if suite == "gate":
                self.assertIn("h4-unique-private-p64", ids[0])
                evidence = read(folder/"result-files.yaml")["files"]["inputs"]
                self.assertEqual({str(Path(t["output"]) / "audit-trace.log") for t in tasks},
                                 {p for p in evidence if p.endswith(".log") and not p.endswith("/console.log")})
            for task, source in zip(tasks, sources, strict=True):
                argv = task["argv"]
                self.assertIsNone(task["timeout_seconds"])
                self.assertEqual(argv[argv.index("--timeout")+1], "none")
                self.assertEqual(argv[argv.index("--fail-after")+1], "2000000000")
                self.assertNotIn("--with-rvls-log", argv)
                self.assertEqual("--mc-access-audit-trace" in argv, suite == "gate")
                self.assertEqual("--trace-output" in argv, suite == "gate")
                self.assertEqual("--no-rvls-check" in argv, source["expected"]["mode"] == "architecture")
            audit = read(folder/"audit.yaml")["pairs"]
            self.assertEqual(sum(p["kind"] == "mode" for p in audit), modes)
            pairs = read(folder/"comparison.yaml")["pairs"]
            self.assertEqual(len(pairs), runs//2)
            for pair in pairs:
                self.assertEqual(ids.index(pair["wp"]) < ids.index(pair["shdlt"]), pair["selection"]["block"] != "E1")
