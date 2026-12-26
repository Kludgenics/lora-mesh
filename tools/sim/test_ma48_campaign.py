"""Unit tests for tools/sim/run_ma48_campaign.py (`MA-48`)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_ma48_campaign as camp  # noqa: E402


class TestMa48CampaignStats(unittest.TestCase):
    def test_paired_differences_preserves_missing_pairs(self) -> None:
        res = camp.paired_differences([10.0, None, 15.0, 20.0], [8.0, 5.0, None, 14.0])
        self.assertEqual(res["n_total"], 4)
        self.assertEqual(res["n_valid"], 2)
        self.assertEqual(res["n_missing"], 2)
        self.assertEqual(res["diffs"], [2.0, 6.0])

        with self.assertRaises(ValueError):
            camp.paired_differences([1.0], [1.0, 2.0])

    def test_bootstrap_ci_is_deterministic_and_bounded(self) -> None:
        vals = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
        a = camp.bootstrap_ci_mean(vals, n_boot=1000, seed=1234)
        b = camp.bootstrap_ci_mean(vals, n_boot=1000, seed=1234)
        self.assertEqual(a, b)
        self.assertAlmostEqual(a["mean"], 3.5)
        self.assertLessEqual(a["ci_lo"], a["mean"])
        self.assertGreaterEqual(a["ci_hi"], a["mean"])

        empty = camp.bootstrap_ci_mean([])
        self.assertIsNone(empty["mean"])
        self.assertIsNone(empty["ci_lo"])

        single = camp.bootstrap_ci_mean([7.5])
        self.assertEqual(single["ci_lo"], 7.5)
        self.assertEqual(single["ci_hi"], 7.5)

    def test_right_censored_summary_retains_unfinished_and_suppresses_unsupported_p95(self) -> None:
        all_none = camp.summarize_numeric_with_censoring([None, None])
        self.assertEqual(all_none["total_n"], 2)
        self.assertEqual(all_none["observed_n"], 0)
        self.assertEqual(all_none["censored_n"], 2)
        self.assertIsNone(all_none["p50"])
        self.assertIsNone(all_none["p95"])

        # 20% censored (>5%) -> p95 must be unavailable (None), while censored_n stays explicit.
        high_censor = camp.summarize_numeric_with_censoring([10, 20, 30, 40, None])
        self.assertEqual(high_censor["total_n"], 5)
        self.assertEqual(high_censor["observed_n"], 4)
        self.assertEqual(high_censor["censored_n"], 1)
        self.assertAlmostEqual(high_censor["completion_pct"], 80.0)
        self.assertIsNotNone(high_censor["p50"])
        self.assertIsNone(high_censor["p95"])

        # 0% censored -> p95 available.
        full = camp.summarize_numeric_with_censoring([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertEqual(full["censored_n"], 0)
        self.assertIsNotNone(full["p95"])
        self.assertAlmostEqual(full["p95"], 9.55, places=2)

    def test_extract_worst_squad_handles_values_and_none(self) -> None:
        self.assertIsNone(camp.extract_worst_squad(None)["delivery_pct"])
        sc = {
            "extended_metrics": {
                "squad_ttc50": {
                    "worst_squad_delivery_pct": 62.5,
                    "squads": [
                        {"squad_id": 1, "delivery_pct": 85.0, "never_half_fraction": 0.0, "censored_messages": 0, "total_messages": 4},
                        {"squad_id": 2, "delivery_pct": 62.5, "never_half_fraction": 0.25, "censored_messages": 1, "total_messages": 4},
                        {"squad_id": 3, "delivery_pct": None, "never_half_fraction": None, "censored_messages": 0, "total_messages": 0},
                    ],
                }
            }
        }
        worst = camp.extract_worst_squad(sc)
        self.assertEqual(worst["squad_id"], 2)
        self.assertEqual(worst["delivery_pct"], 62.5)
        self.assertEqual(worst["censored_messages"], 1)

    def test_manifest_digest_integrity_check_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f = root / "raw" / "seed_42.json"
            f.parent.mkdir(parents=True)
            f.write_text('{"ok": true}\n', encoding="utf-8")
            digest = camp.sha256_file(f)
            m = root / "manifest.json"
            m.write_text(
                json.dumps({"file_sha256": {"raw/seed_42.json": digest}}),
                encoding="utf-8",
            )
            ok, errs = camp.verify_manifest_digests(m, root)
            self.assertTrue(ok)
            self.assertEqual(errs, [])

            f.write_text('{"ok": false}\n', encoding="utf-8")
            ok2, errs2 = camp.verify_manifest_digests(m, root)
            self.assertFalse(ok2)
            self.assertTrue(any("sha256 mismatch" in e for e in errs2))

    def test_phase0_decision_gates_separate_stress_and_require_matched_baseline(self) -> None:
        # Case 1: stress-case gains alone must NOT authorize XOR coding.
        stats_defer = {
            "terrain_regions": {
                "austin_us915": {
                    "modes": {
                        "scoped_bursty": {
                            "stress_case": False,
                            "iblt_profile_enabled_any": True,
                            "protocols": {
                                "anchor_beaconed": {
                                    "metrics": {
                                        "wasted_rx_pct": {"mean": 22.0},
                                        "irrelevant_app_bytes": {"mean": 4000.0},
                                    },
                                    "repair_opportunities": {
                                        "n_seeds": 2,
                                        "total_disjoint_omniscient_pairs": 10,
                                        "total_disjoint_feedback_pairs": 0,
                                        "feedback_net_savings_us": {
                                            "low": {"mean": 0.0},
                                            "baseline": {"mean": 0.0},
                                            "high": {"mean": 0.0},
                                        },
                                    },
                                }
                            },
                        },
                        "clustered_common_obs": {
                            "stress_case": True,
                            "iblt_profile_enabled_any": True,
                            "protocols": {
                                "anchor_beaconed": {
                                    "metrics": {
                                        "wasted_rx_pct": {"mean": 20.0},
                                        "irrelevant_app_bytes": {"mean": 3000.0},
                                    },
                                    "repair_opportunities": {
                                        "n_seeds": 2,
                                        "total_disjoint_omniscient_pairs": 50,
                                        "total_disjoint_feedback_pairs": 20,
                                        "feedback_net_savings_us": {
                                            "low": {"mean": 50000.0},
                                            "baseline": {"mean": 40000.0},
                                            "high": {"mean": 30000.0},
                                        },
                                    },
                                }
                            },
                        },
                    }
                }
            }
        }
        d1 = camp.evaluate_phase0_decisions(stats_defer)
        self.assertEqual(
            d1["phase_0a_filtered_iblt"]["recommendation"],
            "AUTHORIZE_FILTERED_IBLT_PHASE0A",
        )
        self.assertTrue(
            d1["phase_0a_filtered_iblt"]["default_profile_already_enables_unfiltered_iblt"]
        )
        self.assertEqual(
            d1["phase_0b_xor_index_coding"]["recommendation"],
            "DEFER_XOR_INSUFFICIENT_NON_STRESS_ACTIONABLE_SAVINGS",
        )
        self.assertEqual(
            d1["phase_0b_xor_index_coding"]["stress_anchor_feedback_pairs"], 20
        )

        # Case 2: positive non-stress savings across all 3 profiles still requires filtered-uncoded baseline.
        stats_pass = json.loads(json.dumps(stats_defer))
        stats_pass["terrain_regions"]["austin_us915"]["modes"]["scoped_bursty"]["protocols"][
            "anchor_beaconed"
        ]["metrics"]["wasted_rx_pct"]["mean"] = 5.0
        stats_pass["terrain_regions"]["austin_us915"]["modes"]["scoped_bursty"]["protocols"][
            "anchor_beaconed"
        ]["repair_opportunities"] = {
            "n_seeds": 2,
            "total_disjoint_omniscient_pairs": 20,
            "total_disjoint_feedback_pairs": 6,
            "feedback_net_savings_us": {
                "low": {"mean": 12000.0, "n": 1},
                "baseline": {"mean": 8000.0, "n": 1},
                "high": {"mean": 2000.0, "n": 1},
            },
        }
        d2 = camp.evaluate_phase0_decisions(stats_pass)
        self.assertEqual(
            d2["phase_0a_filtered_iblt"]["recommendation"],
            "DEFER_FILTERED_IBLT_LOW_WASTE",
        )
        self.assertEqual(
            d2["phase_0b_xor_index_coding"]["recommendation"],
            "RUN_FILTERED_UNCODED_MATCHED_BASELINE_BEFORE_XOR",
        )
        self.assertAlmostEqual(
            d2["phase_0b_xor_index_coding"]["non_stress_anchor_fb_net_us_baseline"],
            8000.0,
        )

        # Case 3: low raw WastedRx% masked by high unknown_bytes must NOT hide high known_app_irrelevant_pct.
        stats_masked = json.loads(json.dumps(stats_pass))
        ab_m = stats_masked["terrain_regions"]["austin_us915"]["modes"]["scoped_bursty"]["protocols"][
            "anchor_beaconed"
        ]["metrics"]
        ab_m["wasted_rx_pct"] = {"mean": 4.5}
        ab_m["known_app_irrelevant_pct"] = {"mean": 75.4}
        ab_m["unknown_share_pct"] = {"mean": 91.0}
        d3 = camp.evaluate_phase0_decisions(stats_masked)
        self.assertEqual(
            d3["phase_0a_filtered_iblt"]["recommendation"],
            "AUTHORIZE_FILTERED_IBLT_PHASE0A",
        )
        self.assertTrue(d3["phase_0a_filtered_iblt"]["unknown_bytes_masking_detected"])
        self.assertAlmostEqual(
            d3["phase_0a_filtered_iblt"]["max_anchor_known_app_irrelevant_pct_scoped_or_replay"],
            75.4,
        )

    def test_report_never_averages_regions_and_retains_negative_results(self) -> None:
        stats = {
            "terrain_regions": {
                "austin_us915": {"modes": {}},
                "hill_eu868": {"modes": {}},
            },
            "decisions": camp.evaluate_phase0_decisions({"terrain_regions": {}}),
        }
        manifest = {
            "git_commit": "abc1234",
            "generated_utc": "2026-12-24T20:00:00+00:00",
            "seeds": [42, 43],
            "binary_path": "/tmp/mesh-sim",
            "data_root": "/home/matthias/Play/lora-mesh",
            "total_wall_s": 12.5,
            "workers": 4,
            "failures": [],
        }
        md = camp.render_decision_report(stats, manifest, Path("/tmp/campaign"))
        self.assertIn("austin_us915", md)
        self.assertIn("hill_eu868", md)
        self.assertIn("NEVER averaged together", md)
        self.assertIn("filtered_uncoded", md)
        self.assertIn("reconcile_mode = rateless_iblt", md)


if __name__ == "__main__":
    unittest.main()
