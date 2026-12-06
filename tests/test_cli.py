"""Exercise the offline checker through its command line."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


class CliTests(unittest.TestCase):
    def run_cli(self, zone, inventory, *options):
        return subprocess.run(
            [sys.executable, "-m", "dns_guard", str(zone), str(inventory), *options],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def snapshots(self):
        return (
            json.loads((FIXTURES / "zone.json").read_text()),
            json.loads((FIXTURES / "inventory.json").read_text()),
        )

    def reconcile(self, zone, inventory, *options):
        with tempfile.TemporaryDirectory() as temporary_dir:
            directory = Path(temporary_dir)
            zone_path = directory / "zone.json"
            inventory_path = directory / "inventory.json"
            zone_path.write_text(json.dumps(zone), encoding="utf-8")
            inventory_path.write_text(json.dumps(inventory), encoding="utf-8")
            return self.run_cli(zone_path, inventory_path, *options)

    def records(self, result):
        return {item["name"]: item for item in json.loads(result.stdout)["records"]}

    def test_reports_distinct_statuses_and_preserves_evidence(self):
        result = self.run_cli(FIXTURES / "zone.json", FIXTURES / "inventory.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["zone"], "example.test")
        self.assertEqual(report["zone_observed_at"], "2026-01-01T00:00:00Z")
        self.assertEqual(report["inventory_observed_at"], "2026-01-01T00:05:00Z")
        self.assertEqual(
            {name: item["status"] for name, item in self.records(result).items()},
            {
                "example.test": "matched",
                "app.example.test": "matched",
                "old.example.test": "inventory_mismatch",
                "partial.example.test": "insufficient_inventory",
                "external.example.test": "intentional_external",
                "unscoped.example.test": "insufficient_inventory",
            },
        )

    def test_target_in_different_scope_does_not_count_as_a_match(self):
        zone, inventory = self.snapshots()
        inventory["scopes"][1]["targets"].append(
            {"type": "CNAME", "target": "retired.assets.example.test"}
        )
        result = self.reconcile(zone, inventory)
        finding = self.records(result)["old.example.test"]
        self.assertEqual(finding["status"], "inventory_mismatch")
        self.assertEqual(finding["inventory_scope"], "production")

    def test_inventory_snapshot_outside_window_cannot_raise_mismatch(self):
        zone, inventory = self.snapshots()
        inventory["observed_at"] = "2026-01-02T00:00:01Z"
        result = self.reconcile(zone, inventory, "--fail-on-mismatch")
        self.assertEqual(result.returncode, 0, result.stderr)
        finding = self.records(result)["old.example.test"]
        self.assertEqual(finding["status"], "insufficient_inventory")
        self.assertEqual(finding["reason"], "snapshot_skew")

    def test_inventory_without_expected_scope_cannot_raise_mismatch(self):
        zone, inventory = self.snapshots()
        inventory["scopes"] = []
        result = self.reconcile(zone, inventory, "--fail-on-mismatch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.records(result)["old.example.test"]["reason"], "scope_missing")

    def test_observed_match_survives_incomplete_scoped_inventory(self):
        zone, inventory = self.snapshots()
        inventory["scopes"][0]["complete"] = False
        result = self.reconcile(zone, inventory)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.records(result)["app.example.test"]["status"], "matched")
        self.assertEqual(self.records(result)["old.example.test"]["status"], "insufficient_inventory")

    def test_accepts_wildcard_owner_and_normalizes_ipv6(self):
        zone, inventory = self.snapshots()
        zone["records"] = [
            {"name": "*.example.test", "type": "AAAA", "target": "2001:0db8::1",
             "inventory_scope": "production"}
        ]
        inventory["scopes"][0]["targets"] = [{"type": "AAAA", "target": "2001:db8::1"}]
        result = self.reconcile(zone, inventory)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.records(result)["*.example.test"]
        self.assertEqual((record["target"], record["status"]), ("2001:db8::1", "matched"))

    def test_rejects_out_of_zone_owner(self):
        zone, inventory = self.snapshots()
        zone["records"][0]["name"] = "example.test.other.test"
        result = self.reconcile(zone, inventory)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("outside the declared zone", result.stderr)

    def test_rejects_string_completeness_and_accepts_null_mx(self):
        zone, inventory = self.snapshots()
        inventory["scopes"][0]["complete"] = "false"
        result = self.reconcile(zone, inventory)
        self.assertEqual(result.returncode, 2)
        self.assertIn("complete must be a boolean", result.stderr)

        inventory = self.snapshots()[1]
        zone["records"] = [{"name": "@", "type": "MX", "target": ".", "external": True}]
        result = self.reconcile(zone, inventory)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.records(result)["example.test"]["status"], "intentional_external")

    def test_sarif_contains_only_mismatches_and_exit_policy_is_opt_in(self):
        result = self.run_cli(
            FIXTURES / "zone.json", FIXTURES / "inventory.json",
            "--format", "sarif", "--fail-on-mismatch",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["version"], "2.1.0")
        run = report["runs"][0]
        self.assertEqual(len(run["results"]), 1)
        finding = run["results"][0]
        self.assertEqual(finding["ruleId"], run["tool"]["driver"]["rules"][0]["id"])
        self.assertEqual(finding["properties"]["name"], "old.example.test")
        self.assertEqual(finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "zone.json")


if __name__ == "__main__":
    unittest.main()
