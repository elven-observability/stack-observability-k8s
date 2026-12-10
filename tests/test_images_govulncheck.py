"""Collector release tests for the pinned streamed Govulncheck JSON protocol."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("images_release_go", ROOT / "scripts/images-release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)

VERSION = "1.9.0"
CONFIG = {"protocol_version": "v1.0.0", "scanner_name": "govulncheck", "scanner_version": "v" + VERSION,
          "scan_mode": "binary", "scan_level": "symbol", "db": "https://vuln.go.dev"}
INVENTORY = {"SBOM": {"modules": [{"path": "example.net/fixture"}], "roots": ["example.net/fixture"]}}


def finding(**fields):
    return {"finding": {"osv": "GO-2000-0001", "trace": [{"module": "example.net/fixture", **fields}]}}


class GoBinaryFindingTests(unittest.TestCase):
    def report(self, *messages, tail=""):
        with tempfile.TemporaryDirectory(prefix="elven-govulncheck-test-") as folder:
            path = Path(folder) / "govulncheck.json"
            path.write_text("\n".join(json.dumps(msg, indent=2) for msg in messages) + "\n" + tail)
            return release.go_binary_findings(path, VERSION)

    def test_zero_finding_binary_reports_and_advisories_without_symbols(self):
        self.assertEqual(self.report({"config": CONFIG}, INVENTORY), set())
        self.assertEqual(self.report({"config": CONFIG}, INVENTORY, {"osv": {"id": "GO-2000-0001"}},
                                     finding(), finding(package="example.net/fixture/module")),
                         set())

    def test_symbol_findings_are_deduplicated_not_hidden_by_json_exit_code(self):
        issue = finding(package="example.net/fixture/module", function="f")
        self.assertEqual(self.report({"config": CONFIG}, INVENTORY, finding(), issue, issue), {"GO-2000-0001"})

    def test_rejects_missing_truncated_unexpected_or_malformed_streams(self):
        for testcase in [(), ({"config": CONFIG},), (INVENTORY,),
                         ({"config": CONFIG}, INVENTORY, INVENTORY),
                         ({"config": CONFIG | {"scan_mode": "source"}}, INVENTORY),
                         ({"config": CONFIG | {"scan_level": "module"}}, INVENTORY),
                         ({"config": CONFIG | {"db": "https://example.net"}}, INVENTORY),
                         ({"config": CONFIG | {"scanner_version": "v1.0.0"}}, INVENTORY),
                         ({"config": CONFIG}, INVENTORY, {"undefined": {}}),
                         ({"config": CONFIG}, INVENTORY, finding(function="f")),
                         ({"config": CONFIG}, INVENTORY, {"finding": {"osv": "GO-2000-0001", "trace": []}}),
                         ({"config": CONFIG}, {"SBOM": {"modules": [], "roots": []}})]:
            with self.subTest(testcase=testcase), self.assertRaises(ValueError):
                self.report(*testcase)
        with self.assertRaisesRegex(ValueError, "truncated"):
            self.report({"config": CONFIG}, INVENTORY, tail='{"finding": {')
