"""Host firmware oracles and the physical identities of the MC access matrix."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from tests.test_mc_repeat_firmware import BENCH, TARGET, write_host_fixture
from tools.audits import wp_epoch, wp_measurement, wp_rearm_optimized as rearm


WORKLOADS = {"repeat-private": 4, "repeat-shared": 5, "unique-private": 6, "unique-shared": 7}


VALUES = (1, 2, 4, 8, 16, 32, 64)


def make_commands(workload, harts, value, backend):
    parameter = "PERF_MC_UNIQUE_PAGES" if workload.startswith("unique") else "PERF_MC_REPEAT_OPERATIONS"
    return subprocess.check_output([
        "make", "--no-print-directory", "-Bn", TARGET, "PERF_MC_ACCESS=1",
        f"PERF_MC_HARTS={harts}", f"PERF_MC_WORKLOAD={workload}",
        f"{parameter}={value}", f"PERF_WP_BACKEND={backend}",
    ], cwd=BENCH, text=True)


class McAccessFirmwareTest(unittest.TestCase):
    def test_rearm_machine_code(self):
        with tempfile.TemporaryDirectory() as directory:
            obj = Path(directory) / "rearm.o"
            command = next(line for line in make_commands("unique-private", 4, 64, "shdlt").splitlines()
                           if " -c src/dirtygen_wp_epoch.c " in line)
            argv = shlex.split(command)
            argv[argv.index("-o") + 1] = str(obj)
            subprocess.run(argv, cwd=BENCH, check=True)
            text = subprocess.check_output(["riscv64-elf-objdump", "-d",
                "--disassemble=dirtygen_wp_rearm_stripe", obj], text=True)
            result = rearm.audit_monotonic_rearm_block(text, mc_access=True)
            self.assertEqual(result["bitmap_words"], 8)
            self.assertNotIn("work_model", result)
            for old, new in ((",512", ",128"), (",132", ",128"), ("srli", "sll"),
                             ("addi\ta2,a2,8", "addi\ta2,a2,16"), ("bnez", "beqz"),
                             (",a3,0x3", ",a3,0x2"), (",a4,0x3", ",a4,0x4"),
                             ("zext.b", "mv"), ("sd\ta5,0(a6)", "sd\ta5,8(a6)")):
                with self.subTest(old=old), self.assertRaises(rearm.AuditError):
                    self.assertIn(old, text)
                    rearm.audit_monotonic_rearm_block(text.replace(old, new, 1), mc_access=True)

    def test_direct_log_machine_code(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["make", "-s", TARGET, "PERF_MC_ACCESS=1", "PERF_MC_HARTS=4",
                            "PERF_MC_WORKLOAD=unique-shared", "PERF_MC_UNIQUE_PAGES=64",
                            "PERF_WP_BACKEND=shdlt", f"BUILD_DIR={directory}"], cwd=BENCH, check=True)
            elf, = Path(directory).glob("*.elf")
            audit = wp_epoch.audit_shdlt_epoch(elf, "mc", local=True)
            self.assertEqual(audit["reset"]["copy_log_sites"], 0)
            self.assertEqual(audit["discovery_control_flow"]["log_load_sites"], 1)
            text = wp_epoch.disassembly(elf)
            for func, substitutions in (
                ("harvest_local_log", [("0x17", "0x16"), ("120(a1)", "112(a1)"),
                                       ("<local_stamp>", "<dirtygen_epoch_copy_log>")]),
                ("dirtygen_epoch_consume_local_log", [
                    ("bgeu\ta2,", "bltu\ta2,"), ("ld\ta1,0(a4)", "ld\ta1,8(a4)"),
                    ("ld\ta1,0(a4)", "ld\ta1,0(a4)\nld\ta1,0(a4)"),
                    ("bltu\ta1,", "nop"), ("<dirtygen_wp_bitmap_record_atomic>", "<other>")]),
            ):
                block = wp_epoch.symbol_block(text, func)
                for before, after in substitutions:
                    with self.subTest(before=before, after=after), self.assertRaises(wp_epoch.AuditError):
                        wp_epoch.audit_local_log(text.replace(block, block.replace(before, after, 1)))

    def test_worker_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["make", "-s", TARGET, "PERF_MC_ACCESS=1", "PERF_MC_HARTS=2",
                            "PERF_MC_WORKLOAD=unique-private", "PERF_MC_UNIQUE_PAGES=64",
                            "PERF_WP_BACKEND=wp-dirty", f"BUILD_DIR={directory}"],
                           cwd=BENCH, check=True)
            elf, = Path(directory).glob("*.elf")
            text = wp_epoch.disassembly(elf)
            complete = wp_epoch.function_disassembly(elf, "dirtygen_perf_mc_complete")
            worker = wp_epoch.symbol_block(text, "rearm_workers")
            wp_measurement.audit_access_workers(text, complete)
            for before, after in (("amoadd.d.aqrl", "amoadd.d"), ("fence\trw,w", "nop"),
                                  ("<local_stamp>", "<other>"), ("beq\ts1,a5,", "bne\ts1,a5,"),
                                  ("ld\ta5,48(s3)", "ld\ta5,8(s3)")):
                bad = text.replace(worker, worker.replace(before, after, 1))
                with self.subTest(before=before), self.assertRaises(
                        (wp_epoch.AuditError, wp_measurement.AuditError)):
                    wp_measurement.audit_access_workers(bad, complete)
            with self.assertRaises((wp_epoch.AuditError, wp_measurement.AuditError)):
                wp_measurement.audit_access_workers(text, complete.replace("fence\tr,rw", "nop"))

    def test_mapping_workload_accounting_and_rearm(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            write_host_fixture(temp, ("command", "result", "first_tracked_pte", "puts_mc",
                                      "puthex_mc", "bitmap_fields", "harvest_local_log", "wait_for",
                                      "wait_at_least", "rearm_record", "rearm_workers", "publish_and_hfence"))
            epoch = (BENCH / "src/dirtygen_perf_mc_epoch.c").read_text()
            start = epoch.index("struct dirtygen_perf_mc_epoch_sync {")
            (temp / "host-sync.inc").write_text(epoch[start:epoch.index("\n};", start) + 3])
            table = (BENCH / "src/dirtygen_perf_mc_page_table.c").read_text()
            # Use the host's full fence for the two RISC-V assembly fences.
            table = table.replace('__asm__ volatile("fence rw,rw" ::: "memory")',
                                  '__atomic_thread_fence(__ATOMIC_SEQ_CST)')
            (temp / "host-page-table.inc").write_text(table)
            executable = temp / "access-test"
            for name, identity in WORKLOADS.items():
                for value in VALUES:
                    with self.subTest(workload=name, value=value):
                        subprocess.run([
                            *shlex.split(os.environ.get("HOST_CC", "cc")), "-std=c11",
                            "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                            "-pthread", "-no-pie",
                            "-fno-sanitize-recover=all", "-Iinclude", "-I" + str(temp),
                            "-DDIRTYGEN_PERF_MC_ACCESS", "-DDIRTYGEN_PERF_MC_WP_EPOCH",
                            "-DDIRTYGEN_PERF_WP_MEASUREMENT", "-DDIRTYGEN_PERF_WP_TIMING_V2",
                            "-DDIRTYGEN_PERF_WP_REARM_OPTIMIZED",
                            f"-DDIRTYGEN_PERF_MC_WORKLOAD={identity}",
                            f"-DDIRTYGEN_PERF_MC_ACCESS_OPERATIONS={value}",
                            "tests/dirtygen_mc_access_test.c", "src/dirtygen_epoch.c",
                            "src/dirtygen_wp_epoch.c", "-o", str(executable),
                        ], cwd=BENCH, check=True)
                        subprocess.run([str(executable)], check=True, timeout=30)

    def test_physical_selections_and_h1_aliases(self):
        destinations = set()
        for name, identity in WORKLOADS.items():
            for value in VALUES:
                for backend in ("wp-dirty", "shdlt"):
                    for harts in (1, 2, 4):
                        with self.subTest(workload=name, value=value, backend=backend, harts=harts):
                            commands = make_commands(name, harts, value, backend)
                            if harts == 1 and name.endswith("shared"):
                                self.assertEqual(commands, make_commands(
                                    name.replace("shared", "private"), harts, value, backend))
                                continue
                            compile_line = next(line for line in commands.splitlines()
                                                if " -c src/dirtygen_perf_mc_wp_epoch.c " in line)
                            argv = shlex.split(compile_line)
                            flags = [arg for arg in argv[:argv.index("-c")]
                                     if arg not in ("-MMD", "-MP")]
                            self.assertIn(f"-DDIRTYGEN_PERF_MC_WORKLOAD={identity}", flags)
                            self.assertIn(f"-DDIRTYGEN_PERF_MC_HARTS={harts}", flags)
                            self.assertIn(f"-DDIRTYGEN_PERF_MC_ACCESS_OPERATIONS={value}", flags)
                            self.assertIn("-DDIRTYGEN_PERF_WP_REARM_OPTIMIZED", flags)
                            self.assertIn("access-striped-", argv[-1])
                            subprocess.run([*flags, "-fsyntax-only", "src/dirtygen_perf_mc_wp_epoch.c",
                                            "src/dirtygen_perf_mc_wp_epoch_selection.c",
                                            "src/dirtygen_perf_mc_page_table.c",
                                            "src/dirtygen_epoch.c", "src/dirtygen_wp_epoch.c"],
                                           cwd=BENCH, check=True)
                            destinations.add(Path(argv[-1]).parent)
        self.assertEqual(len(destinations), 140)

    def test_invalid_parameters(self):
        result = subprocess.run([
            *shlex.split(os.environ.get("HOST_CC", "cc")), "-fsyntax-only", "-Iinclude",
            "-DDIRTYGEN_PERF_MC_ACCESS", "-DDIRTYGEN_PERF_WP_TIMING_V2",
            "-DDIRTYGEN_PERF_WP_MEASUREMENT", "-include", "dirtygen_perf_mc_wp_epoch.h",
            "-x", "c", "/dev/null"], cwd=BENCH, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires MONOTONIC_WORD", result.stderr)
        for arguments in [
            ["PERF_MC_WORKLOAD=unique-private", "PERF_MC_UNIQUE_PAGES=1", "PERF_WP_BACKEND=unknown"],
            ["PERF_MC_WORKLOAD=unique-private", "PERF_MC_UNIQUE_PAGES=1", "PERF_MC_HARTS=3"],
            ["PERF_MC_WORKLOAD=unique-private"], ["PERF_MC_WORKLOAD=private-weak"],
            ["PERF_MC_WORKLOAD=unique-shared", "PERF_MC_UNIQUE_PAGES=4096"],
            ["PERF_MC_WORKLOAD=unique-private", "PERF_MC_UNIQUE_PAGES=128"],
            ["PERF_MC_WORKLOAD=unique-private", "PERF_MC_UNIQUE_PAGES=1", "PERF_MC_REPEAT_OPERATIONS=8"],
            ["PERF_MC_WORKLOAD=repeat-shared", "PERF_MC_REPEAT_OPERATIONS=128"],
            ["PERF_MC_WORKLOAD=repeat-private", "PERF_MC_REPEAT_OPERATIONS=4096"],
            ["PERF_MC_WORKLOAD=repeat-private", "PERF_MC_REPEAT_OPERATIONS=1", "PERF_MC_UNIQUE_PAGES=1"],
        ]:
            with self.subTest(arguments=arguments):
                result = subprocess.run(["make", "-n", TARGET, "PERF_MC_ACCESS=1", *arguments],
                                        cwd=BENCH, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
