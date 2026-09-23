from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path


TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent / "tools"
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(TOOLS))

import analyze_dirtygen_wp_cost_attribution as attribution
import dirtygen_wp_epoch_compare as compare
from test_dirtygen_wp_epoch_compare import pair_item


def loaded_pair() -> dict:
    pair = {backend: pair_item(backend)
            for backend in ("wp-dirty", "shdlt")}
    pair["wp-dirty"]["metadata"].update(
        {"profile": "single", "workload": "unique", "value": 8})
    pair["shdlt"]["metadata"].update(
        {"profile": "single", "workload": "unique", "value": 8})
    return pair


def allowlist_fixture(root: Path) -> tuple[dict, dict]:
    pairs, frozen = [], []
    ordinal = 0
    for block in ("E0", "E1"):
        order = (["wp-dirty", "shdlt"] if block == "E0"
                 else ["shdlt", "wp-dirty"])
        for value in attribution.VALUES:
            key = f"architecture:{block}:single:h1:unique:{value}"
            sources, frozen_sources = [], []
            for backend in order:
                base = {
                    "backend": backend,
                    "report": str(root / f"{ordinal}-{backend}.report"),
                    "console": str(root / f"{ordinal}-{backend}.console"),
                    "elf": str(root / f"{ordinal}-{backend}.elf"),
                    "report_sha256": f"report-{ordinal}-{backend}",
                    "console_sha256": f"console-{ordinal}-{backend}",
                    "elf_sha256": f"elf-{ordinal}-{backend}",
                    "source_fingerprint": "source",
                    "configuration_fingerprint": "config",
                    "workload_sha256": f"workload-{value}",
                    "timed_window_sha256": "timed",
                }
                sources.append(copy.deepcopy(base))
                frozen_sources.append(copy.deepcopy(base))
            pairs.append({"key": key, "block": block, "value": value,
                          "launch_order": order, "status": "passed",
                          "sources": sources})
            frozen.append({"pair_key": key, "block": block, "value": value,
                           "launch_order": order, "status": "passed",
                           "sources": frozen_sources})
            ordinal += 1
    manifest = {"schema": compare.CAMPAIGN_SCHEMA, "status": "passed",
                "selection_set": "full-architecture", "pairs": pairs}
    subset = {"pairs": frozen}
    return manifest, subset


class CostAttributionPairingTest(unittest.TestCase):
    def test_valid_pair_excludes_warmup_and_checks_identities(self) -> None:
        pair = loaded_pair()
        official = compare.compare_pair(pair)
        rows = attribution.pair_cost_rows(pair, official)
        self.assertEqual([row["repetition"] for row in rows], list(range(5)))
        self.assertTrue(all(row["metrics"]["epoch_gain"] ==
                            row["metrics"]["runtime_gain"] -
                            row["metrics"]["pause_penalty"] for row in rows))
        self.assertTrue(all(row["wp-dirty"]["timing_checks"][
                            "pause_equals_phase_sum"] for row in rows))
        self.assertIsNone(rows[0]["wp-dirty"]["uncollected_diagnostics"][
            "physical_attempts"])
        self.assertEqual(rows[0]["shdlt"]["uncollected_diagnostics"][
            "status"], "NOT_COLLECTED")

    def test_missing_backend_is_rejected(self) -> None:
        pair = loaded_pair()
        with self.assertRaisesRegex(attribution.AttributionError,
                                    "exactly two backends"):
            attribution.pair_cost_rows(
                {"wp-dirty": pair["wp-dirty"]}, compare.compare_pair(pair))

    def test_duplicate_or_missing_repetition_is_rejected(self) -> None:
        for replacement in (0, 7):
            with self.subTest(replacement=replacement):
                pair = loaded_pair()
                official = compare.compare_pair(pair)
                samples = pair["wp-dirty"]["report"]["samples"]["samples"]
                samples[2]["repetition"] = replacement
                with self.assertRaises(attribution.AttributionError):
                    attribution.pair_cost_rows(pair, official)

    def test_timing_identity_mismatch_is_rejected(self) -> None:
        pair = loaded_pair()
        official = compare.compare_pair(pair)
        sample = pair["wp-dirty"]["report"]["samples"]["samples"][1]
        sample["harvest_cycles"] += 1
        with self.assertRaisesRegex(attribution.AttributionError,
                                    "harvest timing identity"):
            attribution.pair_cost_rows(pair, official)

    def test_missing_phase_is_null_not_zero(self) -> None:
        pair = loaded_pair()
        official = compare.compare_pair(pair)
        sample = pair["wp-dirty"]["report"]["samples"]["samples"][1]
        del sample["discover_cycles"]
        rows = attribution.pair_cost_rows(pair, official)
        self.assertIsNone(rows[0]["wp-dirty"]["cycles"]["discover"])
        self.assertIn("wp-dirty.discover_cycles",
                      rows[0]["wp-dirty"]["unavailable_fields"])
        self.assertFalse(rows[0]["wp-dirty"]["timing_checks"][
            "harvest_equals_discover_plus_normalize"])

    def test_backend_contract_mismatch_is_rejected(self) -> None:
        pair = loaded_pair()
        official = compare.compare_pair(pair)
        pair["shdlt"]["metadata"]["configuration_fingerprint"] = "drift"
        with self.assertRaises(compare.ComparisonError):
            compare.compare_pair(pair)
        with self.assertRaises(attribution.AttributionError):
            attribution.pair_cost_rows(pair, official)

    def test_formal_comparison_mismatch_is_rejected(self) -> None:
        pair = loaded_pair()
        official = copy.deepcopy(compare.compare_pair(pair))
        official[0]["runtime_gain"] += 1
        with self.assertRaisesRegex(attribution.AttributionError,
                                    "formal comparison"):
            attribution.pair_cost_rows(pair, official)


class CostAttributionStatisticsTest(unittest.TestCase):
    def test_paired_ratio_median_is_not_ratio_of_medians(self) -> None:
        wp = [100, 100, 100, 1000, 1000]
        shdlt = [10, 50, 100, 100, 500]
        rows = []
        for left, right in zip(wp, shdlt):
            rows.append({
                "wp-dirty": {"cycles": {"workload": left},
                              "counts": {}, "unavailable_fields": []},
                "shdlt": {"cycles": {"workload": right},
                           "counts": {}, "unavailable_fields": []},
                "metrics": {"runtime_speedup": left / right},
            })
        summary = attribution._summary(rows)
        paired = summary["metrics"]["metrics.runtime_speedup"]["median"]
        independent = (compare.summarize(wp)["median"] /
                       compare.summarize(shdlt)["median"])
        self.assertEqual(paired, 2.0)
        self.assertEqual(independent, 1.0)


class CostAttributionAllowlistTest(unittest.TestCase):
    def test_report_and_elf_identity_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for field in ("report_sha256", "elf_sha256"):
                with self.subTest(field=field):
                    manifest, subset = allowlist_fixture(root)
                    manifest["pairs"][0]["sources"][0][field] = "drift"
                    with self.assertRaisesRegex(attribution.AttributionError,
                                                field):
                        attribution._allowlisted_pairs(
                            manifest, subset, root)

    def test_source_window_and_configuration_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for field in ("source_fingerprint", "configuration_fingerprint",
                          "workload_sha256", "timed_window_sha256"):
                with self.subTest(field=field):
                    manifest, subset = allowlist_fixture(root)
                    manifest["pairs"][0]["sources"][0][field] = "drift"
                    with self.assertRaisesRegex(attribution.AttributionError,
                                                field):
                        attribution._allowlisted_pairs(
                            manifest, subset, root)

    def test_existing_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with self.assertRaisesRegex(attribution.AttributionError,
                                        "refusing to overwrite"):
                attribution.write_outputs(
                    output, {}, {}, "", Path("freeze"), Path("campaign"))


if __name__ == "__main__":
    unittest.main()
