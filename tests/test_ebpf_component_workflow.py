"""Exact eBPF binary audit and protected component release contract."""
import importlib.util
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ebpf_component_release", ROOT / "scripts/images-release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class EbpfWorkflowTests(unittest.TestCase):
    def setUp(self):
        file = ROOT / ".github" / "workflows" / "ebpf-image.yaml"
        self.workflow = yaml.load(file.read_text(), Loader=yaml.BaseLoader)
        self.build, self.native, self.publish = (self.workflow["jobs"][name] for name in ("build-scan", "native", "publish"))

    def test_first_party_pr_is_same_sha_and_cannot_publish(self):
        self.assertEqual(self.workflow["on"]["push"]["tags"], ["v1.[0-9]+.[0-9]+-ebpf.1"])
        self.assertIn("images/ebpf/**", self.workflow["on"]["pull_request"]["paths"])
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", self.build["if"])
        self.assertIn("github.event_name == 'push'", self.publish["if"])
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        for job in (self.build, self.native):
            self.assertNotIn("environment", job)
            self.assertNotIn("id-token", json.dumps(job))
            self.assertNotIn("secrets.", json.dumps(job))
            checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
            self.assertEqual(checkout["with"]["ref"], "${{ github.event.pull_request.head.sha || github.sha }}")
            self.assertEqual(checkout["with"]["persist-credentials"], "false")

    def test_trivy_path_is_ready_before_scanning_and_only_success_exports_oci(self):
        steps = self.build["steps"]
        install, = (i for i, step in enumerate(steps) if "images-install-trivy.py" in step.get("run", ""))
        scan, = (i for i, step in enumerate(steps) if "images-release.py scan --component beyla" in step.get("run", ""))
        self.assertLess(install, scan)
        command = steps[scan]["run"]
        self.assertLess(command.index("command -v trivy"), command.index("images-release.py scan"))
        self.assertLess(command.index("docker load"), command.index("govulncheck --component beyla"))
        self.assertIn("sha256sum --check -", command)
        diagnostic = next(step for step in steps if step.get("with", {}).get("name") == "elven-ebpf-scan-diagnostics")
        self.assertEqual(diagnostic["if"], "failure()")
        self.assertIn("beyla.*.govulncheck.json", diagnostic["with"]["path"])
        self.assertIn("beyla.*.vulnerabilities.json", diagnostic["with"]["path"])
        self.assertNotIn(".oci.tar", diagnostic["with"]["path"])
        artifact = next(step for step in steps if step.get("with", {}).get("name") == "elven-ebpf-oci")
        self.assertNotIn("if", artifact)
        self.assertEqual(artifact["with"]["if-no-files-found"], "error")

    def test_native_checks_exact_architectures_and_publish_rechecks_both(self):
        self.assertEqual(self.native["strategy"]["matrix"]["include"], [
            {"runner": "ubuntu-24.04", "arch": "amd64"}, {"runner": "ubuntu-24.04-arm", "arch": "arm64"},
        ])
        script = next(step["run"] for step in self.native["steps"] if "ELVEN_SOURCE_SHA" in step.get("env", {}))
        for guard in (".revision == $source", "sha256sum --check -", ".highCriticalCount == 0",
                      ".symbolTableFunctionCount", ".symbolFindingCount == 0", "elven-validate-config",
                      "--pull=never", "--network none", "--cap-drop ALL", "exclude_otel_instrumented_services: true"):
            self.assertIn(guard, script)
        self.assertEqual(self.publish["needs"], ["build-scan", "native"])
        self.assertEqual(self.publish["environment"], release.ENVIRONMENT)
        for guard in ("required_reviewers", "for arch in amd64 arm64", ".image == $image",
                      "images-release.py publish --component beyla", "--certificate-github-workflow-sha"):
            self.assertIn(guard, json.dumps(self.publish))
        artifact = next(step["with"] for step in self.publish["steps"]
                        if step.get("with", {}).get("name") == "elven-ebpf-publication")
        self.assertEqual(set(artifact["path"].splitlines()), {
            "artifacts/images/release.json", "artifacts/images/ebpf-index.json", "artifacts/images/ebpf.sigstore.json",
        })

    def test_publisher_stages_both_native_receipts_outside_clean_checkout(self):
        steps = self.publish["steps"]
        download, = (i for i, step in enumerate(steps) if step.get("with", {}).get("pattern") == "elven-ebpf-native-*")
        receipt_check, = (i for i, step in enumerate(steps) if "for arch in amd64 arm64" in step.get("run", ""))
        login, = (i for i, step in enumerate(steps) if step.get("uses", "").startswith("docker/login-action@"))
        self.assertLess(download, receipt_check)
        self.assertLess(receipt_check, login)
        receiver = steps[download]["with"]["path"]
        self.assertEqual(receiver, "${{ runner.temp }}/elven-ebpf-native")
        check_script = steps[receipt_check]["run"]
        self.assertIn('"$RUNNER_TEMP/elven-ebpf-native/elven-ebpf-native-$arch/native-receipt.json"', check_script)
        self.assertIn('test -z "$(git status --porcelain)"', check_script)

        with TemporaryDirectory(prefix="elven-publisher-clean-staging-") as folder:
            fixture = Path(folder)
            checkout = fixture / "checkout"
            runner_temp = fixture / "runner temp"
            checkout.mkdir()
            subprocess.run(["git", "init", "--quiet", str(checkout)], check=True)
            receipts = Path(receiver.replace("${{ runner.temp }}", str(runner_temp)))
            self.assertFalse(receipts.resolve().is_relative_to(checkout.resolve()))
            for arch in ("amd64", "arm64"):
                artifact = receipts / f"elven-ebpf-native-{arch}" / "native-receipt.json"
                artifact.parent.mkdir(parents=True)
                artifact.write_text('{"status":"passed"}\n')
            result = subprocess.run(["git", "-C", str(checkout), "status", "--porcelain"], check=True,
                                    text=True, capture_output=True)
            self.assertEqual(result.stdout, "")


class EbpfBinaryAuditTests(unittest.TestCase):
    def run_fixture(self, folder, *, wrong_arch=False, missing_report=False):
        root = Path(folder)
        archive = root / "beyla.oci.tar"
        archive.write_bytes(b"synthetic OCI input")
        image = {"archive": archive.name, "archiveSha256": release.sha256(archive),
                 "tag": release.APPROVED_REPOSITORIES["beyla"] + ":v1.0.5-ebpf.1", "digest": "sha256:" + "a" * 64,
                 "platforms": ["linux/amd64", "linux/arm64"]}
        manifest = {"images": {"beyla": image}}
        lock = {"tools": {"govulncheck": "1.9.0"}, "images": {"beyla": {"sourceBuild": {"goImage": "pinned-test-go"}}}}
        self.calls = []
        self.scanner = None

        def docker(argv, **_):
            self.calls.append(argv)
            if argv[1] == "create":
                return ("a" if "linux/amd64" in argv else "b") * 64
            if argv[1] == "cp":
                machine = 62 if wrong_arch or argv[2].startswith("a") else 183
                Path(argv[3]).write_bytes(bytes.fromhex("7f454c46020101") + bytes(11) + machine.to_bytes(2, "little"))

        def scanner(argv, **_):
            self.scanner = argv
            self.assertIn("pinned-test-go", argv)
            shell = argv[-1]
            self.assertIn("go tool nm", shell)
            self.assertIn('go:func.*', shell)
            self.assertIn('runtime.main', shell)
            mount = next(part for part in argv if part.startswith("type=bind,source=") and part.endswith(",target=/out"))
            reports = Path(mount.removeprefix("type=bind,source=").removesuffix(",target=/out"))
            for arch in (["amd64"] if missing_report else ["amd64", "arm64"]):
                prefix = reports / f"linux-{arch}"
                prefix.with_suffix(".status").write_text("0\n")
                prefix.with_suffix(".symbols").write_text("2\n")
                prefix.with_suffix(".json").write_text(json.dumps({"config": {
                    "protocol_version": "v1.0.0", "scanner_name": "govulncheck", "scanner_version": "v1.9.0",
                    "scan_mode": "binary", "scan_level": "symbol", "db": "https://vuln.go.dev",
                }}) + "\n" + json.dumps({"SBOM": {"modules": [{"path": "test"}], "roots": ["test"]}}))
            return subprocess.CompletedProcess(argv, 0)

        with (patch.object(release, "evidence", return_value=root),
              patch.object(release, "load_manifest", return_value=manifest),
              patch.object(release, "run", side_effect=docker),
              patch.object(release.subprocess, "run", side_effect=scanner)):
            release.govulncheck(SimpleNamespace(component="beyla"), lock)
        return json.loads((root / "release.json").read_text())["images"]["beyla"]["govulncheck"]

    def test_both_shipping_elves_are_extracted_without_execution_or_pull(self):
        with TemporaryDirectory() as folder:
            reports = self.run_fixture(folder)
        self.assertEqual(set(reports), {"linux/amd64", "linux/arm64"})
        self.assertNotEqual(reports["linux/amd64"]["binarySha256"], reports["linux/arm64"]["binarySha256"])
        self.assertEqual([argv[1] for argv in self.calls], ["create", "cp", "rm", "create", "cp", "rm"])
        for command in (self.calls[0], self.calls[3]):
            self.assertIn("--pull=never", command)
            self.assertIn("/beyla", command)
        self.assertTrue(all(report["status"] == "passed" for report in reports.values()))

    def test_wrong_elf_arch_and_missing_report_fail_closed(self):
        with TemporaryDirectory() as folder, self.assertRaisesRegex(ValueError, "ELF does not match linux/arm64"):
            self.run_fixture(folder, wrong_arch=True)
        self.assertIsNone(self.scanner)
        with TemporaryDirectory() as folder, self.assertRaisesRegex(ValueError, "missing reports"):
            self.run_fixture(folder, missing_report=True)


if __name__ == "__main__":
    unittest.main()
