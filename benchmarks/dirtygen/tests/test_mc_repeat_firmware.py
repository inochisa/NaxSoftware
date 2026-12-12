"""Exercise firmware C directly; no simulator or new Python workload model."""

import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest


BENCH = Path(__file__).resolve().parents[1]
TARGET = "perf-mc-wp-epoch-v2-measurement"


def write_host_fixture(temp, extra_functions=()):
    source = (BENCH / "src/dirtygen_perf_mc_epoch.c").read_text()
    names = (*extra_functions, "harvest_backend", "workload_operations",
             "workload_first_page", "distinct_dirty_pages", "prepare_command",
             "build_expected_bitmap", "compare_bitmap", "expected_data_word",
             "validate_access_hart", "validate_after_rearm", "aggregate_harts")
    functions = []
    for name in names:
        start = re.search(rf"^static [^\n]+\b{name}\(", source, re.M).start()
        end = source.index("\n}", start) + 2
        functions.append(source[start:end])
    aliases = (BENCH / "src/dirtygen_perf_mc_wp_epoch.c").read_text().split(
        '#include "dirtygen_perf_mc_epoch.c"')[0]
    (temp / "firmware-aliases.inc").write_text(aliases)
    (temp / "firmware-functions.inc").write_text(
        re.search(r"^#define VALUE_PREFIX .*", source, re.M)[0] + "\n" +
        "\n".join(functions))


class RepeatFirmwareTest(unittest.TestCase):
    def test_production_commands_data_bitmap_and_hart_oracles(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            write_host_fixture(temp)
            executable = temp / "repeat-test"
            subprocess.run([
                *shlex.split(os.environ.get("HOST_CC", "cc")),
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=all",
                "-DDIRTYGEN_PERF_MC_WP_EPOCH", "-DDIRTYGEN_PERF_WP_MEASUREMENT",
                "-DDIRTYGEN_PERF_WP_TIMING_V2", "-DDIRTYGEN_PERF_MC_REPEAT",
                "-Iinclude", "-I" + str(temp),
                "tests/dirtygen_mc_repeat_test.c", "src/dirtygen_epoch.c",
                "-o", str(executable),
            ], cwd=BENCH, check=True)
            subprocess.run([str(executable)], check=True)

    def test_make_matrix_has_distinct_identity_and_legacy_rearm(self):
        directories = set()
        for workload, identity in (("repeat-private", 4), ("repeat-shared", 5)):
            for harts in (1, 2, 4):
                for operations in (1, 8, 128, 4096):
                    for backend in ("wp-dirty", "shdlt"):
                        with self.subTest(workload=workload, harts=harts,
                                          operations=operations, backend=backend):
                            text = subprocess.check_output([
                                "make", "--no-print-directory", "-n", TARGET,
                                f"PERF_MC_WORKLOAD={workload}", f"PERF_MC_HARTS={harts}",
                                f"PERF_MC_REPEAT_OPERATIONS={operations}",
                                f"PERF_WP_BACKEND={backend}",
                            ], cwd=BENCH, text=True)
                            directory = f"build/{TARGET}-h{harts}-{workload}-r{operations}-{backend}"
                            self.assertIn(directory, text)
                            self.assertIn(f"-DDIRTYGEN_PERF_MC_WORKLOAD={identity}", text)
                            self.assertIn(f"-DDIRTYGEN_PERF_MC_REPEAT_OPERATIONS={operations}", text)
                            self.assertNotIn("-DDIRTYGEN_PERF_WP_REARM_OPTIMIZED", text)
                            compile_line = next(line for line in text.splitlines()
                                                if line.startswith("riscv64-elf-gcc "))
                            argv = shlex.split(compile_line)
                            flags = [arg for arg in argv[:argv.index("-c")]
                                     if arg not in ("-MMD", "-MP")]
                            subprocess.run([
                                *flags, "-fsyntax-only", "src/dirtygen_perf_mc_wp_epoch.c",
                                "src/dirtygen_perf_mc_wp_epoch_selection.c",
                                "src/dirtygen_perf_mc_page_table.c",
                            ], cwd=BENCH, check=True)
                            directories.add(directory)
        self.assertEqual(len(directories), 48)

    def test_make_rejects_missing_invalid_or_ignored_operations(self):
        cases = [
            (TARGET, "repeat-private", None),
            (TARGET, "repeat-shared", "0"),
            (TARGET, "repeat-private", "7"),
            (TARGET, "repeat-private", "1 8"),
            (TARGET, "same-pte", "8"),
            ("perf-mc-wp-epoch", "repeat-private", "8"),
            ("perf-mc-wp-epoch-v2", "repeat-private", "8"),
            (TARGET + "-rearm-opt", "repeat-shared", "8"),
        ]
        for target, workload, operations in cases:
            with self.subTest(target=target, workload=workload, operations=operations):
                argv = ["make", "--no-print-directory", "-n", target,
                        f"PERF_MC_WORKLOAD={workload}"]
                if operations is not None:
                    argv.append(f"PERF_MC_REPEAT_OPERATIONS={operations}")
                result = subprocess.run(argv, cwd=BENCH, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("PERF_MC_REPEAT_OPERATIONS", result.stderr)

    def test_selection_rejects_wrong_profile_workload_and_parameters(self):
        common = ["riscv64-elf-gcc", "-fsyntax-only", "-Iinclude",
                  "-DDIRTYGEN_PERF_MC_WP_EPOCH", "-DDIRTYGEN_PERF_MC_REPEAT"]
        valid = {"DIRTYGEN_PERF_WP_MEASUREMENT": 1,
                 "DIRTYGEN_PERF_WP_TIMING_V2": 1,
                 "DIRTYGEN_PERF_MC_HARTS": 2,
                 "DIRTYGEN_PERF_MC_WORKLOAD": 4,
                 "DIRTYGEN_PERF_WP_BACKEND": 0,
                 "DIRTYGEN_PERF_MC_REPEAT_OPERATIONS": 128}
        cases = [("DIRTYGEN_PERF_MC_HARTS", 3),
                 ("DIRTYGEN_PERF_MC_WORKLOAD", 0),
                 ("DIRTYGEN_PERF_MC_WORKLOAD", 3),
                 ("DIRTYGEN_PERF_WP_BACKEND", 2),
                 ("DIRTYGEN_PERF_MC_REPEAT_OPERATIONS", 0),
                 ("DIRTYGEN_PERF_MC_REPEAT_OPERATIONS", 7),
                 ("DIRTYGEN_PERF_WP_MEASUREMENT", None),
                 ("DIRTYGEN_PERF_WP_TIMING_V2", None),
                 ("DIRTYGEN_PERF_WP_REARM_OPTIMIZED", 1)]
        for name, value in cases:
            with self.subTest(field=name, value=value):
                defines = dict(valid)
                defines[name] = value
                argv = common + [f"-D{k}={v}" for k, v in defines.items() if v is not None]
                result = subprocess.run(
                    argv + ["src/dirtygen_perf_mc_wp_epoch_selection.c"],
                    cwd=BENCH, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("error:", result.stderr)


if __name__ == "__main__":
    unittest.main()
