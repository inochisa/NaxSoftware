"""Exercise the MC ACCESS public parser, trace attribution and manual plans offline."""
import copy
import csv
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
from tools.reporting import epoch, mc_access_timing, mc_rearm_mini, wp_epoch, wp_measurement as wire
from tools.reporting.parse import parse_source
from tools.shared import mc_access
from tools.shared.input_files import read
from tests.test_mc_repeat_tools import document
from tests.test_wp_measurement import encode
from tests.test_epoch_report import trace_lines


def access_console(workload, h, n, backend, **winners):
    pattern, layout = workload.split("-")
    pages = n if pattern == "unique" else 1
    shared = layout == "shared"
    dirty = pages if shared else h * pages
    parallel = h > 1 and dirty > 8
    doc = document("repeat-" + layout, h, n, backend, **winners)
    begin = doc["begin"]
    begin.update(tracked_pages=512, workload=workload.upper().replace("-", "_"),
                 pages_per_hart=pages, stores_per_hart=n, selection_magic=mc_access.MAGIC,
                 measurement_schema=mc_access.WIRE_SCHEMA, rearm_impl=2)
    doc["begin"] = {k: begin[k] for k in wire.ACCESS_BEGIN_FIELDS}
    per_hart = ("wp_faults", "unique_faults", "duplicate_faults", "pte_transitions", "fault_hfences",
                "retry_count", "d_transitions", "committed_appends", "pte_cas_attempts", "cas_retries")
    for row in doc["harts"]:
        for k in (*per_hart, "idx_after"):
            row[k] *= pages
        row["cycle_end"] += 1000
        row["workload_cycles"] += 1000
        end = row["cycle_end"]
        status = row.pop("status")
        if backend == "shdlt":
            row.update(exit_ready=end+1, local_entries=row["idx_after"])
        active = row["hart"] == 0 or parallel
        row.update(join_begin=end+3, join_end=end+4,
                   rearm_begin=end+20 if active else "NOT_APPLICABLE",
                   rearm_end=end+22 if active else "NOT_APPLICABLE",
                   local_rearm_pages=sum(p // 8 % (h if parallel else 1) == row["hart"] for p in range(dirty)),
                   local_rearm_errors=0, hfence_begin=end+25, hfence_end=end+26,
                   reset_begin=end+31, reset_end=end+32, resume_ack=end+39, status=status)
    for i, row in enumerate(doc["samples"]):
        row.update(workload=begin["workload"], tracked_pages=512, pages_per_hart=pages, stores_per_hart=n,
                   rearm_mode="PARALLEL" if parallel else "SERIAL", rearm_acks=h if parallel else 0)
        for k in (*per_hart, "idx_after_total", "raw_log_entries", "committed_log_entries",
                  "canonical_dirty_pages", "distinct_dirty_pages", "rearm_pages", "reprotect_pages"):
            row[k] *= pages
        for word in range(8):
            bits = sum(1 << (p % 64) for p in range(64 * word, min(64 * (word + 1), dirty)))
            for prefix in ("canonical_bitmap", "expected_bitmap"):
                row[prefix + str(word)] = bits
        row["workload_cycles"] += 1000
        row["quiesce_cycles"] += 10
        row["pause_cycles"] += 10
        row["epoch_cycles"] += 1010
        for field in wire.v2.BOUNDARY_FIELDS:
            row[field] += 1010
        doc["samples"][i] = {k: row[k] for k in wire.ACCESS_SAMPLE_FIELDS}
    text = encode(doc, "mc")
    lines = []
    harts = iter(doc["harts"])
    for line in text.replace(wire.MC_PREFIX, mc_access.PREFIX).splitlines():
        lines.append(line)
        if line.startswith(mc_access.PREFIX + "_HART"):
            row = next(harts)
            for i in range(row["wp_faults"]):
                page = i if shared else row["hart"] * pages + i
                start = row["cycle_start"] + 2 + i*10
                lines.append(f"{mc_access.PREFIX}_FAULT sample={row['sample']} hart={row['hart']} "
                             f"fault_index={i} page={page} first={int(i < row['unique_faults'])} "
                             f"fault_cycle_start={start} fault_cycle_end={start+5}")
    return "\n".join(lines) + "\n"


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
    def test_h2_rearm_diagnostic(self):
        records = []
        for s, mode in enumerate(("FALLBACK", "SERIAL", "PARALLEL", "FALLBACK", "PARALLEL", "SERIAL")):
            backend = "WP_DIRTY" if s < 3 else "SHDLT"
            counts = (64, 64) if mode == "PARALLEL" else (2 if mode == "FALLBACK" else 128, 0)
            for h, count in enumerate(counts):
                cost = "0x30" if count else "NOT_APPLICABLE"
                records.append(f"MC_REARM_MINI_HART sample={s} hart={h} pages={count} errors=0 "
                               f"local_rearm_cycles={cost} sync_wait_cycles=5 hfence_cycles=4")
            records.append(f"MC_REARM_MINI_CASE sample={s} backend={backend} mode={mode} "
                           f"rearm_cycles=64 rearm_acks={2 if counts[1] else 0} hfence_acks=2 errors=0")
        records += ["MC_REARM_MINI_END errors=0", "[server-client] mini: PASS "]
        text = "\n".join(records)
        cases = mc_rearm_mini.parse(text)["cases"]
        self.assertEqual(len(cases), 6)
        self.assertIsNone(cases[0]["harts"][1]["local_rearm_cycles"])
        for before, after in ((records[1], ""), (records[0], records[0] + "\n" + records[0]),
                              ("NOT_APPLICABLE", "0"), ("pages=64", "pages=63"),
                              ("rearm_acks=2", "rearm_acks=1"), ("hfence_acks=2", "hfence_acks=1"),
                              ("END errors=0", "END errors=1"), ("PASS", "FAIL")):
            with self.subTest(before=before), self.assertRaises(epoch.ReportError):
                mc_rearm_mini.parse(text.replace(before, after, 1))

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
                                self.assertEqual(row["rearm_impl"], "CACHELINE_STRIPED")
                                self.assertEqual(row["stores_per_hart"], n)
                                self.assertIsNone(row["register_errors"])
                                self.assertEqual(sum(row[f"canonical_bitmap{i}"].bit_count() for i in range(8)),
                                                 row["distinct_dirty_pages"])
                            count += 1
        self.assertEqual(count, 140)

    def test_wrong_wire_parameter_word_and_timing(self):
        args = ("unique-private", 4, 64, "wp-dirty")
        console = access_console(*args)
        for field, before, after in (("selection_magic", mc_access.MAGIC, 1), ("rearm_impl", 2, 1),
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
        for workload in mc_access.WORKLOAD_IDS:
            for value in (128, 4096):
                with self.assertRaises(ValueError):
                    mc_access.dimensions(workload, 4, value)

    def test_parallel_ack_includes_workers_without_pages(self):
        args = ("unique-private", 4, 4, "wp-dirty")
        text = access_console(*args)
        sample = parse(text, *args)["samples"][0]
        self.assertEqual((sample["rearm_mode"], sample["rearm_acks"]), ("PARALLEL", 4))
        self.assertEqual([h["local_rearm_pages"] for h in sample["harts"]], [8, 8, 0, 0])
        for hart in sample["harts"]:
            times = hart["local_cycles"]
            self.assertEqual(times["local_rearm_cycles"], 2)
            self.assertEqual(times["rearm_sync_wait_cycles"], 3)
            self.assertEqual(times["local_epoch_cycles"], 1049)
        for before, after in (("rearm_mode=PARALLEL", "rearm_mode=SERIAL"),
                              ("rearm_acks=4", "rearm_acks=2"),
                              ("local_rearm_pages=8", "local_rearm_pages=7"),
                              ("local_rearm_errors=0", "local_rearm_errors=1"),
                              ("rearm_begin=1130", "rearm_begin=1128"),
                              ("rearm_end=1132", "rearm_end=1135"),
                              ("rearm_end=21132", "rearm_end=21130"),
                              ("rearm_begin=21130", "rearm_begin=NOT_APPLICABLE")):
            with self.subTest(before=before), self.assertRaises(wire.ReportError):
                self.assertIn(before, text)
                parse(text.replace(before, after, 1), *args)

    def test_serial_peer_has_wait_only(self):
        args = ("repeat-private", 4, 8, "shdlt")
        text = access_console(*args)
        sample = parse(text, *args)["samples"][0]
        self.assertEqual((sample["rearm_mode"], sample["rearm_acks"]), ("SERIAL", 0))
        peer = sample["harts"][1]
        self.assertEqual(peer["local_cycles"]["rearm_sync_wait_cycles"], 21)
        self.assertIsNone(peer["local_cycles"]["local_rearm_cycles"])
        self.assertIsNone(peer["rearm_begin"])
        self.assertEqual(peer["collection_status"]["rearm_begin"], "NOT_APPLICABLE")
        mc_access_timing.validate_sample(sample, verify=True)
        del peer["collection_status"]["rearm_begin"]
        with self.assertRaises(wire.ReportError):
            mc_access_timing.validate_sample(sample, verify=True)
        for before, after in (("rearm_begin=NOT_APPLICABLE", "rearm_begin=0"),
                              ("local_rearm_pages=0", "local_rearm_pages=1"),
                              ("rearm_acks=0", "rearm_acks=4")):
            with self.subTest(before=before), self.assertRaises(wire.ReportError):
                self.assertIn(before, text)
                parse(text.replace(before, after, 1), *args)

    def test_hart_local_clock_and_fault_records(self):
        args = ("unique-shared", 2, 4, "wp-dirty")
        text = access_console(*args, bitmap_winner=1, transition_winner=0)
        h0, h1 = parse(text, *args)["samples"][0]["harts"]
        self.assertEqual(h0["wp_fault_statistics"]["DUPLICATE"]["count"], 4)
        self.assertEqual(h1["wp_fault_statistics"]["FIRST"]["count"], 4)
        self.assertEqual(h0["wp_fault_cycles_total"], 20)
        self.assertEqual(h1["wp_fault_cycles_per_faulted_page"], 5)
        self.assertEqual(h1["wp_fault_fraction"], 20 / 1010)
        for hart in (h0, h1):
            self.assertEqual(hart["local_cycles"]["local_epoch_cycles"], 1049)
            self.assertIsNone(hart["local_cycles"]["local_harvest_cycles"])
            self.assertIsNone(hart["local_cycles"]["guest_overlap_cycles"])
        idle = parse(access_console(*args, contenders={0}), *args)["samples"][0]["harts"][1]
        self.assertEqual(idle["wp_fault_cycles_total"], 0)
        self.assertIsNone(idle["wp_fault_statistics"]["ALL"]["mean"])
        self.assertIsNone(idle["wp_fault_cycles_per_faulted_page"])
        for before, after in (("fault_index=0", "fault_index=1"), ("first=0", "first=1"),
                              ("page=1 first", "page=0 first"), ("page=0 first", "page=4 first"),
                              ("fault_cycle_end=107", "fault_cycle_end=102"),
                              ("fault_cycle_end=107", "fault_cycle_end=113"),
                              ("fault_cycle_start=102", "fault_cycle_start=99"),
                              ("fault_cycle_end=137", "fault_cycle_end=1111"),
                              ("join_end=1114", "join_end=1112"),
                              ("resume_ack=1149", "resume_ack=1156"),
                              ("_FAULT sample=0 hart=0", "_FAULT sample=0 hart=1")):
            with self.subTest(before=before, after=after), self.assertRaises(wire.ReportError):
                parse(text.replace(before, after, 1), *args)
        event = next(line for line in text.splitlines(True) if "_FAULT " in line)
        for bad in (text.replace(event, "", 1), text.replace(event, event*2, 1)):
            with self.assertRaises(wire.ReportError):
                parse(bad, *args)

    def test_local_prefix_and_version_isolation(self):
        args = ("unique-shared", 2, 4, "shdlt")
        text = access_console(*args)
        owner, other = parse(text, *args)["samples"][0]["harts"]
        self.assertEqual((owner["local_entries"], other["local_entries"]), (4, 0))
        for hart in (owner, other):
            self.assertEqual(hart["local_cycles"]["local_harvest_cycles"], 2)
            self.assertEqual(hart["local_cycles"]["local_epoch_cycles"], 1049)
            self.assertNotIn("copy_end", hart)
        self.assertNotIn("wp_fault_cycles_total", owner)
        for bad in (text.replace("local_entries=4", "local_entries=3", 1),
                    text.replace("exit_ready=1111", "exit_ready=1114", 1),
                    text.replace("local_entries=4", "copy_end=1112 local_entries=4", 1),
                    text.replace("hfence_begin=1135", "hfence_begin=1133", 1),
                    text.replace(mc_access.PREFIX, mc_access.PREFIX[:-1] + "3"),
                    text.replace(str(mc_access.MAGIC), str(0x53484D4341433033)),
                    text.replace("measurement_schema=4", "measurement_schema=3")):
            self.assertNotEqual(bad, text)
            with self.assertRaises(wire.ReportError):
                parse(bad, *args)

    def test_elf_rejects_every_selection_field(self):
        expected = dict(workload="unique-private", hart_count=4, value=64, backend="shdlt")
        fields = [mc_access.MAGIC, 2, 4, 6, 3, 6, 1, 1, 64, 512]
        result = static.audit_access_selection_bytes(struct.pack("<6Q4I", *fields), expected)
        self.assertEqual(result["distinct_dirty_pages"], 256)
        self.assertEqual(result["total_operations"], 256)
        for i in range(len(fields)):
            bad = fields.copy()
            bad[i] += -1 if i == 0 else 1
            with self.subTest(i=i), self.assertRaises(static.AuditError):
                static.audit_access_selection_bytes(struct.pack("<6Q4I", *bad), expected)

    def test_cross_table_cas_logger_and_hart_attribution(self):
        # Exercise the leaf boundary directly, beyond the active 256-page workload.
        args = ("unique-private", 4, 64, "shdlt")
        samples = parse(access_console(*args), *args)
        layout = dict(harts=4, epoch_start=0x100, epoch_end=0x200, timed_start=0x10, timed_end=0x20,
                      tracked_pages=512, hart_ranges=[range(0), range(0), range(0), range(495, 512)],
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
            trace = epoch.check_trace(iter(records), samples, "shdlt-log", layout)
            wp_epoch.validate_shdlt_slot_coverage(trace, samples, layout)
            return trace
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
        with self.assertRaisesRegex(wp_epoch.ReportError, "protocol"):
            wire.check_trace(iter(()), dict(samples, protocol="obsolete"), Path("fixture.elf"))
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
            records = "".join(f"rv commit 0 {pc:016x} 00000013\n" +
                              ("rv trap 0 0 23\n" if pc == 0x10 else "")
                              for _ in samples["samples"] for pc in (0x100, 0x10, 0x20, 0x200))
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
                raw.write_text(records.replace("rv trap 0 0 23\n", "", 1))
                with self.assertRaisesRegex(RuntimeError, "trace faults"):
                    audit(full)
                raw.write_text(records)
                raw.rename(path)
                trace = audit(compact)
                self.assertEqual(trace["scope"], "MC_ACCESS_AUDIT")
                self.assertEqual(trace["wp_faults_by_sample_hart"], [[1]] * 6)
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
            with self.assertRaisesRegex(compare.ComparisonError, "protocol"):
                compare.analyze(dict(plan, protocol="obsolete"), root, root/"bad-version")
            self.assertEqual(comparison["formal_pair_count"], 5)
            self.assertEqual(comparison["rearm_impl"], "CACHELINE_STRIPED")
            group = comparison["groups"][0]
            self.assertEqual(group["formal_pairings"][0]["rearm_mode"], "SERIAL")
            self.assertEqual(group["formal_pairings"][0]["rearm_acks"], 0)
            self.assertEqual(group["summary"]["wp-dirty_rearm_cycles"]["median"], 5)
            self.assertEqual(group["summary"]["shdlt_rearm_cycles_per_dirty_page"]["median"], 5 / 4)
            self.assertIn("pages_per_hart", (root/"good/comparison.csv").read_text().splitlines()[0])
            out = root / "good"
            stats = json.loads((out/"per-hart-summary.json").read_text())
            with (out/"per-hart.csv").open() as stream:
                rows = list(csv.DictReader(stream))
            with (out/"wp-faults.csv").open() as stream:
                events = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 10 * e["hart_count"])
            self.assertEqual(stats["hart_sample_count"], len(rows))
            self.assertEqual(stats["fault_count"], len(events))
            self.assertEqual(stats["rearm_impl"], "CACHELINE_STRIPED")
            for field in ("local_discover_cycles", "local_normalize_cycles"):
                self.assertNotIn(field, rows[0])
                self.assertNotIn(field, stats["groups"][0]["metrics"])
            for row in rows:
                self.assertEqual(row["local_harvest_cycles"], "2" if row["backend"] == "SHDLT" else "")
                active = row["hart"] == "0"
                self.assertEqual(row["local_rearm_status"], "COLLECTED" if active else "NOT_APPLICABLE")
                self.assertEqual(row["local_rearm_cycles"], "2" if active else "")
            self.assertEqual({r["rearm_impl"] for r in rows + events}, {"CACHELINE_STRIPED"})
            self.assertEqual(len(events), 5 * e["hart_count"] * e["value"])
            self.assertEqual({row["sample"] for row in events}, set("12345"))
            self.assertTrue(all(row["fault_cycles"] == "5" for row in events))
            for mutation in ("block", "source", "protocol", "duplicate", "warmup", "repetition", "rearm_cycles",
                             "wp_fault_cycles_total", "fault_cycles", "local_cycles",
                             "selection_impl", "rearm_impl", "rearm_acks", "local_rearm_pages"):
                with self.subTest(mutation=mutation):
                    bad = copy.deepcopy(plan)
                    if mutation == "block":
                        bad["pairs"][0]["selection"]["block"] = "E1"
                    elif mutation == "selection_impl":
                        bad["pairs"][0]["selection"]["rearm_impl"] = "LEGACY_SHIFT_RESTART"
                    elif mutation == "source":
                        bad["sources"][1]["report"] = bad["sources"][0]["report"]
                    elif mutation == "duplicate":
                        bad["pairs"].append(dict(bad["pairs"][0], id="duplicate"))
                    else:
                        spec = bad["sources"][0]
                        doc = json.loads((root/spec["report"]).read_text())
                        sample = doc["samples"][1]
                        hart = sample["harts"][0]
                        if mutation == "protocol":
                            doc["protocol"] = mc_access.PREFIX[:-1] + "3"
                        elif mutation in ("wp_fault_cycles_total", "local_rearm_pages"):
                            hart[mutation] += 1
                        elif mutation == "fault_cycles":
                            hart["faults"][0][mutation] += 1
                        elif mutation == "local_cycles":
                            hart[mutation]["local_epoch_cycles"] += 1
                        elif mutation == "rearm_impl":
                            sample[mutation] = "LEGACY_SHIFT_RESTART"
                        else:
                            sample[mutation] += 1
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
                    layout={}, workload_sha256="guest", timed_window_sha256="timed",
                    rearm_impl="CACHELINE_STRIPED")):
                result = wp_measurement_trace.audit(plan, root)
                self.assertTrue(all(r["trace"]["status"] == "NOT_COLLECTED" for r in result["sources"].values()))
                for invalid in ([], audit*2):
                    with self.assertRaises(ValueError):
                        wp_measurement_trace.audit(dict(plan, pairs=invalid), root)
                output = Path(sources[1]["output"])
                doc = json.loads(output.read_text())
                doc["begin"]["rearm_impl"] = 0
                output.write_text(json.dumps(doc))
                with self.assertRaisesRegex(ValueError, "rearm"):
                    wp_measurement_trace.audit(plan, root)
                doc["begin"]["rearm_impl"] = 2
                doc["samples"][1]["block"] = "E1"
                output.write_text(json.dumps(doc))
                with self.assertRaisesRegex(ValueError, "block"):
                    wp_measurement_trace.audit(plan, root)

    def test_delivered_matrices(self):
        for suite, builds, runs, modes in (("gate", 40, 80, 40), ("architecture", 140, 280, 0)):
            folder = PLANS / ("mc-access-"+suite)
            run = read(folder/"execution.yaml")["execution"]
            build = read(folder/"build.yaml")["execution"]
            self.assertEqual(run["protocol"], mc_access.PREFIX)
            self.assertEqual(build["protocol"], mc_access.PREFIX)
            tasks, compile_tasks = run["tasks"], build["tasks"]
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
            self.assertTrue(all("/artifacts/striped/" in s["elf"] for s in planned))
            self.assertEqual({s["expected"]["rearm_impl"] for s in planned + sources},
                             {"CACHELINE_STRIPED"})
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
