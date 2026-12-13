"""Host firmware oracles and the physical identities of the MC access matrix."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from tests.test_mc_repeat_firmware import BENCH, TARGET, write_host_fixture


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
    def test_mapping_workload_accounting_and_rearm(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            write_host_fixture(temp, ("command", "result", "first_tracked_pte", "puts_mc",
                                      "puthex_mc", "bitmap_fields"))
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
                            "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=undefined",
                            "-fno-sanitize-recover=all", "-Iinclude", "-I" + str(temp),
                            "-DDIRTYGEN_PERF_MC_ACCESS", "-DDIRTYGEN_PERF_MC_WP_EPOCH",
                            "-DDIRTYGEN_PERF_WP_MEASUREMENT", "-DDIRTYGEN_PERF_WP_TIMING_V2",
                            f"-DDIRTYGEN_PERF_MC_WORKLOAD={identity}",
                            f"-DDIRTYGEN_PERF_MC_ACCESS_OPERATIONS={value}",
                            "tests/dirtygen_mc_access_test.c", "src/dirtygen_epoch.c",
                            "src/dirtygen_wp_epoch.c", "-o", str(executable),
                        ], cwd=BENCH, check=True)
                        subprocess.run([str(executable)], check=True)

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
                            self.assertNotIn("-DDIRTYGEN_PERF_WP_REARM_OPTIMIZED", flags)
                            subprocess.run([*flags, "-fsyntax-only", "src/dirtygen_perf_mc_wp_epoch.c",
                                            "src/dirtygen_perf_mc_wp_epoch_selection.c",
                                            "src/dirtygen_perf_mc_page_table.c",
                                            "src/dirtygen_epoch.c", "src/dirtygen_wp_epoch.c"],
                                           cwd=BENCH, check=True)
                            destinations.add(Path(argv[-1]).parent)
        self.assertEqual(len(destinations), 140)

    def test_invalid_parameters(self):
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
