"""Contract for the independently protected Collector image publication."""
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest import mock

import yaml


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("collector_component_release", ROOT / "scripts/images-release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


def workflow(name):
    return yaml.load((ROOT / ".github" / "workflows" / name).read_text(), Loader=yaml.BaseLoader)


class CollectorComponentWorkflowTests(unittest.TestCase):
    def test_isolated_tag_and_unprivileged_architecture_gates(self):
        definition = workflow("collector-image.yaml")
        self.assertEqual(definition["on"]["push"], {"tags": ["v1.[0-9]+.[0-9]+-collector.1"]})
        self.assertIn("processor/elvenprivacyprocessor/**", definition["on"]["pull_request"]["paths"])
        self.assertIn(".github/workflows/collector-image.yaml", definition["on"]["pull_request"]["paths"])
        self.assertEqual(definition["permissions"], {"contents": "read"})
        build, native = (definition["jobs"][name] for name in ("build-scan", "native"))
        for job in (build, native):
            self.assertNotIn("permissions", job)
            self.assertNotIn("environment", job)
            self.assertNotIn("secrets.", json.dumps(job))
        self.assertEqual(native["needs"], "build-scan")
        self.assertEqual(native["strategy"]["matrix"]["include"], [
            {"runner": "ubuntu-24.04", "arch": "amd64"},
            {"runner": "ubuntu-24.04-arm", "arch": "arm64"},
        ])
        self.assertIn("images-release.py scan --component collector", json.dumps(build))
        self.assertIn("images-release.py govulncheck --component collector", json.dumps(build))
        self.assertIn("tests/privacy-runtime.py --image", json.dumps(native))
        self.assertIn("sha256sum --check -", json.dumps(native))

    def test_scanner_path_is_installed_in_prior_step_and_failure_reports_stay_diagnostic(self):
        steps = workflow("collector-image.yaml")["jobs"]["build-scan"]["steps"]
        installer = [i for i, step in enumerate(steps) if "images-install-trivy.py" in step.get("run", "")]
        scan = [i for i, step in enumerate(steps) if "images-release.py scan --component collector" in step.get("run", "")]
        self.assertEqual((len(installer), len(scan)), (1, 1))
        self.assertLess(installer[0], scan[0])
        self.assertIn("command -v trivy", steps[scan[0]]["run"])
        diagnostics = next(step for step in steps if step.get("with", {}).get("name") == "elven-collector-scan-diagnostics")
        self.assertEqual(diagnostics["if"], "failure()")
        self.assertIn("artifacts/images/collector.*.vulnerabilities.json", diagnostics["with"]["path"])
        self.assertIn("artifacts/images/collector.*.govulncheck.json", diagnostics["with"]["path"])
        self.assertNotIn(".oci.tar", diagnostics["with"]["path"])
        publication = next(step for step in steps if step.get("with", {}).get("name") == "elven-collector-oci")
        self.assertNotIn("if", publication)
        self.assertEqual(publication["with"]["if-no-files-found"], "error")

    def test_collector_keeps_prometheus_scraping_without_discovery_security_debt(self):
        component = ROOT / "images" / "collector"
        builder = yaml.safe_load((component / "builder-config.yaml").read_text())
        self.assertIn({"gomod": "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/prometheusreceiver v0.165.0"},
                      builder["receivers"])
        recipe = (component / "Dockerfile").read_text()
        self.assertNotIn("remove_all_sd", recipe)
        self.assertIn("go list -deps .", recipe)
        self.assertIn("-ldflags='-buildid='", recipe)
        self.assertNotIn("-ldflags='-s", recipe)
        for package in ("github.com/prometheus/prometheus/discovery/kubernetes",
                        "github.com/prometheus/prometheus/discovery/file",
                        "github.com/prometheus/prometheus/discovery/http"):
            self.assertIn(f"grep -Fx '{package}'", recipe)
        for package in ("github.com/aws/aws-sdk-go/service/s3/s3crypto", "golang.org/x/crypto/openpgp"):
            self.assertIn(package, recipe)
        locks = release.lock_data()["images"]["collector"]["sourceBuild"]["securityOverrides"]
        for module, minimum in {"golang.org/x/net": "0.64.0", "golang.org/x/crypto": "0.61.0"}.items():
            self.assertEqual(locks[module], minimum)
            self.assertIn(f"{module} => {module} v{minimum}", builder["replaces"])

    def test_exact_first_party_pull_request_qualifies_without_publication(self):
        jobs = workflow("collector-image.yaml")["jobs"]
        build, native, publish = (jobs[name] for name in ("build-scan", "native", "publish"))
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", build["if"])
        self.assertIn("github.event_name == 'pull_request'", build["if"])
        self.assertIn("github.event_name == 'push'", publish["if"])
        self.assertIn("startsWith(github.ref, 'refs/tags/v1.')", publish["if"])
        self.assertNotIn("pull_request", json.dumps(publish))
        for job in (build, native):
            checkout = next(step for step in job["steps"] if "actions/checkout@" in step.get("uses", ""))
            self.assertEqual(checkout["with"]["ref"], "${{ github.event.pull_request.head.sha || github.sha }}")
            self.assertEqual(checkout["with"]["persist-credentials"], "false")
            self.assertNotIn("secrets.", json.dumps(job))
            self.assertNotIn("id-token", json.dumps(job))
        scope = next(step for step in build["steps"] if "ELVEN_PR_SHA" in step.get("env", {}))
        self.assertIn('test "$(git rev-parse HEAD)" = "$ELVEN_PR_SHA"', scope["run"])
        self.assertIn("ELVEN_COLLECTOR_VERSION=1.0.1-dev", scope["run"])
        self.assertIn("git merge-base --is-ancestor HEAD refs/remotes/origin/main", scope["run"])
        acceptance = next(step for step in native["steps"] if "ELVEN_SOURCE_SHA" in step.get("env", {}))
        self.assertIn('test "$(git rev-parse HEAD)" = "$ELVEN_SOURCE_SHA"', acceptance["run"])
        self.assertIn('.revision == $source', acceptance["run"])
        self.assertIn('.symbolTableFunctionCount | type == "number" and . > 0', acceptance["run"])

    def test_publish_gates_identity_and_exact_artifact_contract(self):
        publish = workflow("collector-image.yaml")["jobs"]["publish"]
        self.assertEqual(publish["needs"], ["build-scan", "native"])
        self.assertEqual(publish["environment"], release.ENVIRONMENT)
        self.assertEqual(publish["permissions"]["id-token"], "write")
        steps = publish["steps"]
        reviewers = next(i for i, step in enumerate(steps) if "required_reviewers" in step.get("run", ""))
        login = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("docker/login-action@"))
        self.assertLess(reviewers, login)
        self.assertTrue(any("images-release.py publish --component collector" in step.get("run", "") for step in steps))
        signer = next(step["run"] for step in steps if "cosign sign-blob" in step.get("run", ""))
        for guard in ("hashlib.sha256(content).hexdigest()", "cosign verify-blob", "--certificate-identity",
                      "--certificate-github-workflow-sha", "bundleSha256", "sourceRevision",
                      "attestations:{subjectDigest:"):
            self.assertIn(guard, signer)
        artifacts = next(step["with"] for step in steps if step.get("with", {}).get("name") == "elven-collector-publication")
        self.assertEqual(set(artifacts["path"].splitlines()), {
            "artifacts/images/release.json",
            "artifacts/images/publication.json",
            "artifacts/images/gateway-collector-index.json",
            "artifacts/images/gateway-collector.sigstore.json",
        })
        distribution = workflow("images.yaml")
        self.assertIn("!v1.*-collector.*", distribution["on"]["push"]["tags"])
        self.assertIn("!contains(github.ref, '-collector.')", distribution["jobs"]["publish"]["if"])


class CollectorPublisherTests(unittest.TestCase):
    def setUp(self):
        self.version = "v1.0.2"
        self.workflow, self.ref = release.release_signing_source(self.version, "collector")
        self.scope = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": release.REPOSITORY, "GITHUB_REF": self.ref,
                      "GITHUB_WORKFLOW_REF": f"{release.REPOSITORY}/{self.workflow}@{self.ref}"}

    def test_collector_version_and_previous_signing_sources(self):
        self.assertEqual((self.workflow, self.ref), (".github/workflows/collector-image.yaml", "refs/tags/v1.0.2-collector.1"))
        self.assertEqual(release.image_tag(release.APPROVED_REPOSITORIES["collector"], self.version, "collector"),
                         "docker.io/elvenobservability/elven-collector:v1.0.2")
        self.assertEqual(release.release_signing_source(self.version, "beyla"),
                         (release.EBPF_WORKFLOW, "refs/tags/v1.0.2-ebpf.1"))
        self.assertEqual(release.release_signing_source(self.version, "all"),
                         (release.WORKFLOW, "refs/tags/v1.0.2"))
        with self.assertRaises(ValueError):
            release.release_signing_source("v1.0.2-collector.1", "collector")

    def test_wrong_scope_is_rejected_before_contacting_github(self):
        for overrides in ({"GITHUB_REF": "refs/tags/v1.0.2"},
                          {"GITHUB_WORKFLOW_REF": f"{release.REPOSITORY}/{release.WORKFLOW}@{self.ref}"},
                          {"GITHUB_REPOSITORY": "someone/fork"}, {"GITHUB_ACTIONS": "false"}):
            with self.subTest(overrides=overrides), mock.patch.dict(os.environ, self.scope | overrides, clear=True):
                with mock.patch.object(release, "run") as gh, self.assertRaises(ValueError):
                    release.assert_release_environment(self.version, "collector")
                gh.assert_not_called()

    def test_exact_context_also_requires_protected_environment(self):
        with mock.patch.dict(os.environ, self.scope, clear=True):
            with mock.patch.object(release, "run", return_value='{"protection_rules":[]}'):
                with self.assertRaisesRegex(ValueError, "Configure required reviewers"):
                    release.assert_release_environment(self.version, "collector")
            protection = {"protection_rules": [{"type": "required_reviewers", "reviewers": [{}]}]}
            with mock.patch.object(release, "run", return_value=json.dumps(protection)) as gh:
                release.assert_release_environment(self.version, "collector")
                gh.assert_called_once_with(["gh", "api", f"repos/{release.REPOSITORY}/environments/{release.ENVIRONMENT}"],
                                           capture=True)


if __name__ == "__main__":
    unittest.main()
