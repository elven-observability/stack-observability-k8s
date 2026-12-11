#!/usr/bin/env python3
"""Build, scan, verify and promote pinned Elven OCI wrappers; never deploy Kubernetes."""
import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ATTESTATION_SPEC = importlib.util.spec_from_file_location("elven_exact_attestations", ROOT / "scripts/images-attestations.py")
ATTESTATIONS = importlib.util.module_from_spec(ATTESTATION_SPEC)
ATTESTATION_SPEC.loader.exec_module(ATTESTATIONS)
LOCK = ROOT / "versions.lock.json"
REPOSITORY = "elven-observability/stack-observability-k8s"
WORKFLOW = ".github/workflows/images.yaml"
EBPF_WORKFLOW = ".github/workflows/ebpf-image.yaml"
COLLECTOR_WORKFLOW = ".github/workflows/collector-image.yaml"
ENVIRONMENT = "elven-distribution-release"
IDENTITY_RE = r"^https://github\.com/elven-observability/stack-observability-k8s/\.github/workflows/images\.yaml@refs/tags/v1\.[0-9]+\.[0-9]+$"
BUILD_TYPE = "https://elvenobservability.com/attestations/build/v1"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
VERSION = re.compile(r"v?1\.[0-9]+\.[0-9]+(?:-dev)?\Z")
APPROVED_REPOSITORIES = {
    "collector": "docker.io/elvenobservability/elven-collector",
    "beyla": "docker.io/elvenobservability/elven-ebpf",
    "alloy": "docker.io/elvenobservability/elven-profiler",
}


def verification_diagnostic(stderr):
    """Classify errors without echoing headers, credentials, URLs or payloads."""
    diagnostic = (stderr or "").lower()
    markers = []
    for label, terms in (
        ("registry_rate_limit", ("toomanyrequests", "too many requests")),
        ("registry_authentication", ("unauthorized", "authentication required")),
        ("registry_denied", ("denied", "forbidden")),
        ("manifest_missing", ("manifest_unknown", "name_unknown")),
        ("network_timeout", ("context deadline exceeded", "timed out", "i/o timeout")),
        ("network_transport", ("connection reset", "connection refused", "unexpected eof")),
        ("tls_validation", ("x509", "certificate signed by unknown authority", "tls handshake")),
        ("signature_or_attestation_missing", ("no matching signatures", "no matching attestations")),
        ("signer_identity", ("certificate identity", "certificate oidc issuer")),
    ):
        if any(term in diagnostic for term in terms):
            markers.append(label)
    codes = re.findall(r"(?:status(?: code)?|http(?:/[0-9.]+)?)[:\s]+([45][0-9]{2})\b", diagnostic)
    return ",".join([*markers, *("http_" + code for code in sorted(set(codes)))]) or "details_suppressed"


def run(command, capture=False, **kwargs):
    tool = Path(str(command[0])).name
    verb = str(command[1]) if len(command) > 1 else ""
    readonly = ((tool == "cosign" and verb in ("version", "verify", "verify-attestation"))
                or (tool == "crane" and verb in ("digest", "config", "manifest", "validate")))
    if readonly and "timeout" not in kwargs:
        kwargs["timeout"] = 180
    try:
        result = subprocess.run(command, text=True, capture_output=capture, **kwargs)
    except subprocess.TimeoutExpired:
        state = "read-only verification" if readonly else "completion UNKNOWN"
        raise RuntimeError(f"Command timed out: {tool} {verb}; {state}. Output suppressed.") from None
    if result.returncode:
        diagnostic = "; " + verification_diagnostic(result.stderr) if readonly and capture else ""
        raise RuntimeError(f"Command failed (exit {result.returncode}): {tool} {verb}{diagnostic}")
    return result.stdout.strip() if capture else None


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def source_ref(image):
    source = image["upstream"]
    return f"{source['repository']}:{source['tag']}@{source['digest']}"


def lock_data():
    lock = json.loads(LOCK.read_text())
    if lock.get("schemaVersion") != 1 or set(lock.get("images", {})) != {"collector", "beyla", "alloy"}:
        raise ValueError("Unrecognized image lock schema/components")
    for name, image in lock["images"].items():
        source = image["upstream"]
        if not DIGEST.fullmatch(source["digest"]) or source["tag"] == "latest":
            raise ValueError(f"{name}: immutable upstream image required")
        if image["distribution"]["repository"] != APPROVED_REPOSITORIES[name]:
            raise ValueError(f"{name}: repository must match its approved Elven runtime identity")
        if source_ref(image) not in (ROOT / image["dockerfile"]).read_text():
            raise ValueError(f"{name}: Dockerfile and image lock disagree")
        if image.get("sourceBuild"):
            recipe = image["sourceBuild"]
            if recipe["goImage"] not in (ROOT / image["dockerfile"]).read_text():
                raise ValueError(f"{name}: Go toolchain pin differs between Dockerfile and lock")
            if not (ROOT / recipe["manifest"]).is_file():
                raise ValueError(f"{name}: missing minimal component build manifest")
            for patch in recipe.get("patches", []):
                path = ROOT / patch["path"]
                if (not path.resolve().is_relative_to((ROOT / image["dockerfile"]).parent.resolve())
                        or path.is_symlink() or not path.is_file()
                        or sha256(path) != patch.get("sha256")):
                    raise ValueError(f"{name}: source patch differs from the approved immutable build input")
        digest = image["distribution"].get("digest")
        if digest is not None and not DIGEST.fullmatch(digest):
            raise ValueError(f"{name}: invalid distribution digest")
        if image["distribution"].get("status") == "verified":
            if not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", image["distribution"].get("tag", "")):
                raise ValueError(f"{name}: an exact stable signing tag is required")
            ATTESTATIONS.validate_policy(image["distribution"].get("attestations"), digest,
                                         BUILD_TYPE, lock["distribution"]["platforms"])
    if not re.fullmatch(r"docker.io/docker/buildkit-syft-scanner@sha256:[0-9a-f]{64}", lock["tools"]["sbomScanner"]):
        raise ValueError("The SBOM generator must be locked by digest")
    return lock


def components(args, lock):
    return list(lock["images"]) if args.component == "all" else [args.component]


def evidence(args):
    directory = args.evidence_dir.resolve()
    if not directory.is_relative_to(ROOT / "artifacts"):
        raise ValueError("Evidence must remain in this repository's ignored artifacts/ directory")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def git_state():
    revision = run(["git", "rev-parse", "HEAD"], capture=True, cwd=ROOT)
    epoch = run(["git", "show", "-s", "--format=%ct", "HEAD"], capture=True, cwd=ROOT)
    dirty = bool(run(["git", "status", "--porcelain"], capture=True, cwd=ROOT))
    return revision, epoch, dirty


def load_manifest(directory):
    return json.loads((directory / "release.json").read_text())


def build_input_files(image):
    """Hash copied local Go modules as well as their builder recipe and notices."""
    files = [ROOT / "versions.lock.json", ROOT / "images/licenses/APACHE-2.0.txt",
             *sorted((ROOT / image["dockerfile"]).parent.rglob("*"))]
    for relative in image.get("sourceBuild", {}).get("localModules", []):
        if not isinstance(relative, str):
            raise ValueError("Local source modules must be repository-relative paths")
        module = (ROOT / relative).resolve()
        if not module.is_relative_to(ROOT.resolve()) or not module.is_dir():
            raise ValueError("Local source modules must exist inside this repository")
        for path in sorted(module.rglob("*")):
            if not path.is_file():
                continue
            name = path.name.upper()
            allowed = (path.suffix == ".go" or path.name in ("go.mod", "go.sum")
                       or name.startswith(("LICENSE", "LICENCE", "NOTICE", "COPYING", "README")))
            if not allowed:
                continue
            if not path.resolve().is_relative_to(module):
                raise ValueError("Local source input escapes its declared module")
            files.append(path)
    return sorted(set(path for path in files if path.is_file()))


def verify_local_license_origins(inventory, image):
    """A local processor must carry its own verified copyright/license texts."""
    verified = []
    for relative in image.get("sourceBuild", {}).get("localModules", []):
        folder = (ROOT / relative).resolve()
        if not folder.is_relative_to(ROOT.resolve()):
            raise ValueError("Local license source escapes repository")
        declaration = re.search(r"^module\s+(\S+)\s*$", (folder / "go.mod").read_text(), re.MULTILINE)
        if not declaration:
            raise ValueError("Local source module has no canonical Go module identity")
        module = declaration.group(1)
        notices = [path.name for path in folder.iterdir() if path.is_file()
                   and path.name.upper().startswith(("LICENSE", "LICENCE", "NOTICE"))]
        if not any(name.upper().startswith(("LICENSE", "LICENCE")) for name in notices):
            raise ValueError("Local source module is missing a distributable license")
        for name in notices:
            if not any(entry.get("Module") == module and entry.get("Origin") == "elven-source"
                       and entry.get("File") == name for entry in inventory):
                raise ValueError(f"Local source license/notice omitted from Collector image: {module}/{name}")
        verified.append(module)
    return verified


@contextlib.contextmanager
def evidence_lock(args):
    # Avoid associating one build's scan with an archive concurrently rebuilt
    # by another local process. Linux/macOS publisher tooling only.
    with (evidence(args) / ".release.lock").open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def build(args, lock):
    if not VERSION.fullmatch(args.version):
        raise ValueError("Use v1.x.y for a release, or 1.x.y-dev for local verification")
    platforms = args.platform.split(",")
    if not platforms or not set(platforms) <= set(lock["distribution"]["platforms"]):
        raise ValueError("Supported build platforms: linux/amd64,linux/arm64")
    directory = evidence(args)
    revision, epoch, dirty = git_state()
    manifest_path = directory / "release.json"
    if manifest_path.exists():
        manifest = load_manifest(directory)
        if manifest["version"] != args.version or manifest["revision"] != revision:
            raise ValueError("Use a fresh evidence directory for a different source revision/version")
    else:
        manifest = {"version": args.version, "revision": revision, "sourceDateEpoch": int(epoch),
                    "dirtySource": dirty, "builtAt": now(), "publicationStatus": "not-published", "images": {}}
    created = dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc).isoformat()
    env = {**os.environ, "SOURCE_DATE_EPOCH": epoch, "BUILDX_METADATA_PROVENANCE": "max"}
    for name in components(args, lock):
        image = lock["images"][name]
        context_files = build_input_files(image)
        input_hashes = {str(path.relative_to(ROOT)): sha256(path) for path in context_files if path.is_file()}
        recipe_digest = sha256(ROOT / image["sourceBuild"]["manifest"]) if image.get("sourceBuild") else None
        archive, metadata = directory / f"{name}.oci.tar", directory / f"{name}.metadata.json"
        tag = image_tag(image['distribution']['repository'], args.version, args.component)
        command = ["docker", "buildx", "build", "--file", image["dockerfile"], "--platform", args.platform,
                   "--tag", tag, "--build-arg", f"VERSION={args.version}", "--build-arg", f"REVISION={revision}",
                   "--build-arg", f"CREATED={created}", "--build-arg", f"SOURCE_DATE_EPOCH={epoch}",
                   "--build-arg", f"UPSTREAM_IMAGE={source_ref(image)}", "--provenance=mode=max",
                   "--attest", f"type=sbom,generator={lock['tools']['sbomScanner']}",
                   "--metadata-file", str(metadata),
                   "--output", f"type=oci,dest={archive},rewrite-timestamp=true", "."]
        run(command, cwd=ROOT, env=env)
        after_hashes = {str(path.relative_to(ROOT)): sha256(path) for path in build_input_files(image)}
        if after_hashes != input_hashes:
            raise ValueError(f"{name}: build inputs changed during execution; retry before claiming source provenance")
        build_metadata = json.loads(metadata.read_text())
        digest = build_metadata.get("containerimage.digest", "")
        provenance = {key: value for key, value in build_metadata.items() if key.startswith("buildx.build.provenance")}
        if not DIGEST.fullmatch(digest) or not provenance or not all(provenance.values()):
            raise ValueError(f"{name}: BuildKit did not produce digest and provenance")
        manifest["images"][name] = {"archive": archive.name, "archiveSha256": sha256(archive),
                                    "metadata": metadata.name, "metadataSha256": sha256(metadata),
                                    "digest": digest, "tag": tag, "platforms": platforms,
                                    "upstream": source_ref(image), "scans": {},
                                    "sourceBuild": image.get("sourceBuild"),
                                    "recipeSha256": recipe_digest, "inputsSha256": input_hashes}
        write_json(manifest_path, manifest)
        print(f"Built {name}: {digest}; OCI archive, SBOM and BuildKit provenance recorded; not published.")


def scan(args, lock):
    directory = evidence(args)
    manifest = load_manifest(directory)
    scan_env = {key: value for key, value in os.environ.items() if not key.startswith("TRIVY_")}
    scanner = json.loads(run(["trivy", "version", "--format", "json"], capture=True, env=scan_env))
    if scanner.get("Version") != lock["tools"]["trivy"]:
        raise ValueError("Use the Trivy version recorded in versions.lock.json")
    failed = []
    for name in components(args, lock):
        image = manifest["images"][name]
        archive = directory / image["archive"]
        if sha256(archive) != image["archiveSha256"]:
            raise ValueError(f"{name}: archive checksum changed after build")
        # Trivy reads an OCI layout directory, not a BuildKit OCI tar archive.
        with tempfile.TemporaryDirectory(prefix="elven-scan-", dir=directory) as folder:
            unpack_layout(archive, folder, image["digest"])
            for platform in image["platforms"]:
                suffix = platform.replace("/", "-")
                report, sbom = directory / f"{name}.{suffix}.vulnerabilities.json", directory / f"{name}.{suffix}.spdx.json"
                common = ["trivy", "image", "--input", folder, "--platform", platform, "--scanners", "vuln",
                          "--config", "/dev/null", "--ignorefile", "/dev/null", "--ignore-unfixed=false"]
                run(common + ["--format", "json", "--output", str(report)], env=scan_env)
                report_data = json.loads(report.read_text())
                vulnerabilities = [v for result in report_data.get("Results", []) for v in result.get("Vulnerabilities", [])
                                   if v.get("Severity") in ("HIGH", "CRITICAL")]
                run(common + ["--format", "spdx-json", "--output", str(sbom)], env=scan_env)
                if sha256(archive) != image["archiveSha256"]:
                    raise ValueError(f"{name}: OCI bytes changed during scan; discard stale results")
                database = json.loads(run(["trivy", "version", "--format", "json"], capture=True, env=scan_env)).get("VulnerabilityDB", {})
                updated = database.get("UpdatedAt")
                if not updated or dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(updated.replace("Z", "+00:00")) > dt.timedelta(hours=48):
                    raise ValueError("Missing or stale vulnerability DB metadata; scan cannot pass")
                image["scans"][platform] = {"status": "failed" if vulnerabilities else "passed",
                    "scanner": f"trivy/{scanner['Version']}", "scannedAt": now(),
                    "database": database,
                    "report": report.name, "reportSha256": sha256(report), "sbom": sbom.name,
                    "sbomSha256": sha256(sbom), "highCriticalCount": len(vulnerabilities)}
                write_json(directory / "release.json", manifest)
                print(f"{name} {platform}: HIGH/CRITICAL={len(vulnerabilities)}; full report and SPDX saved.")
                if vulnerabilities:
                    failed.append(f"{name}/{platform}")
    if failed:
        raise ValueError("Release blocked by HIGH/CRITICAL vulnerabilities: " + ", ".join(failed))


def go_binary_findings(report, version):
    """Read the pinned govulncheck JSON protocol, not its findings-agnostic exit code."""
    if report.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("Govulncheck report exceeds its size limit")
    decoder = json.JSONDecoder()
    whitespace = re.compile(r"\s*")
    data = report.read_text().lstrip()
    start = 0
    config_seen = sbom_seen = False
    findings = set()
    try:
        while start < len(data):
            record, end = decoder.raw_decode(data, start)
            if type(record) is not dict or len(record) != 1:
                raise ValueError("Expected exactly one Govulncheck message per JSON object")
            name, payload = next(iter(record.items()))
            if type(payload) is not dict or (not config_seen and name != "config"):
                raise ValueError("Govulncheck report is missing its initial configuration")
            if name == "config":
                expected = {"protocol_version": "v1.0.0", "scanner_name": "govulncheck",
                            "scanner_version": "v" + version, "scan_mode": "binary",
                            "scan_level": "symbol", "db": "https://vuln.go.dev"}
                if config_seen or any(payload.get(key) != value for key, value in expected.items()):
                    raise ValueError("Unexpected Govulncheck binary-symbol scanner identity or configuration")
                config_seen = True
            elif name == "SBOM":
                if (sbom_seen or not isinstance(payload.get("modules"), list) or not payload["modules"]
                        or not isinstance(payload.get("roots"), list) or not payload["roots"]):
                    raise ValueError("Unexpected or incomplete Govulncheck artifact inventory")
                sbom_seen = True
            elif name == "finding":
                advisory, trace = payload.get("osv"), payload.get("trace")
                if (not isinstance(advisory, str) or not advisory or not isinstance(trace, list)
                        or len(trace) != 1 or type(trace[0]) is not dict):
                    raise ValueError("Malformed Govulncheck binary finding")
                frame = trace[0]
                if any(not isinstance(frame.get(key, ""), str) for key in ("module", "package", "function")):
                    raise ValueError("Malformed Govulncheck binary finding frame")
                if not frame.get("module") or (frame.get("function") and not frame.get("package")):
                    raise ValueError("Incomplete Govulncheck binary finding frame")
                # Match govulncheck's text-mode gate for a symbol scan: a
                # module/package advisory alone does not prove symbol presence.
                if frame.get("function"):
                    findings.add(advisory)
            elif name not in ("osv", "progress"):
                raise ValueError("Unknown Govulncheck JSON message")
            start = whitespace.match(data, end).end()
    except json.JSONDecodeError:
        raise ValueError("Malformed or truncated Govulncheck JSON report") from None
    if not config_seen or not sbom_seen:
        raise ValueError("Incomplete Govulncheck report or missing SBOM")
    return findings


def govulncheck(args, lock):
    directory = evidence(args)
    manifest = load_manifest(directory)
    # Historical distribution/SDK callers audit the Collector by default;
    # the separately protected eBPF release explicitly opts into its own audit.
    component = "collector" if args.component == "all" else args.component
    binary = {"collector": "/elven-collector", "beyla": "/beyla"}.get(component)
    if not binary:
        raise ValueError("Binary vulnerability auditing is supported for Collector and Beyla")
    image = manifest["images"][component]
    if sha256(directory / image["archive"]) != image["archiveSha256"]:
        raise ValueError(f"{component}: OCI changed after build")
    version = lock["tools"]["govulncheck"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("govulncheck must be an explicit stable version")
    image_ref = image["tag"] + "@" + image["digest"]
    with tempfile.TemporaryDirectory(prefix="elven-go-audit-", dir=directory) as folder:
        inputs, output = Path(folder) / "inputs", Path(folder) / "output"
        inputs.mkdir(mode=0o755)
        output.mkdir(mode=0o777)
        output.chmod(0o777)  # disposable reports only, no production credentials
        names = []
        binary_hashes = {}
        license_bundles = {}
        for platform in image["platforms"]:
            name = platform.replace("/", "-")
            names.append(name)
            container = run(["docker", "create", "--pull=never", "--platform", platform,
                             "--entrypoint", binary, image_ref, "--version"], capture=True)
            if not re.fullmatch(r"[0-9a-f]{64}", container):
                raise ValueError("Unexpected disposable container identity")
            try:
                run(["docker", "cp", f"{container}:{binary}", str(inputs / name)])
                if component == "collector":
                    license_bundles[platform] = audit_collector_licenses(directory, inputs, container, name,
                                                                       image_ref, image)
            finally:
                run(["docker", "rm", container], capture=True)
            if component == "beyla":
                with (inputs / name).open("rb") as executable:
                    header = executable.read(20)
                machine = {"linux/amd64": 62, "linux/arm64": 183}.get(platform)
                if (header[:7] != b"\x7fELF\x02\x01\x01" or machine is None
                        or int.from_bytes(header[18:20], "little") != machine):
                    raise ValueError(f"beyla: extracted ELF does not match {platform}")
            (inputs / name).chmod(0o444)
            binary_hashes[platform] = sha256(inputs / name)
        script = (f"go install golang.org/x/vuln/cmd/govulncheck@v{version} || exit 1; result=0; "
                  + "for platform in " + " ".join(names) + "; do "
                  # A stripped Go ELF causes govulncheck to fall back to all
                  # symbols from the advisory for an affected module. Assert
                  # the exact shipping binary carries real text symbols.
                  + 'if ! go tool nm "/target/$platform" > /tmp/elven-symbols || '
                  + ' ! awk \'$3 == "go:func.*" { funcs=1 } $2 == "T" || $2 == "t" { count++; '
                  + 'if ($3 == "main.main") main=1; if ($3 == "runtime.main") runtime=1 } '
                  + 'END { if (!funcs || !main || !runtime || !count) exit 1; print count }\' '
                  + '/tmp/elven-symbols > "/out/$platform.symbols"; then '
                  + 'echo "Missing Go text symbols on $platform" >&2; result=1; continue; fi; '
                  + '/tmp/gopath/bin/govulncheck -mode=binary -json "/target/$platform" > "/out/$platform.json"; '
                  + 'status=$?; printf "%s\\n" "$status" > "/out/$platform.status"; '
                  + 'if [ "$status" -ne 0 ]; then result=1; fi; done; exit "$result"')
        command = ["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,exec,size=1024m", "-e", "GOMAXPROCS=2", "-e", "GOGC=50",
            "-e", "GOPROXY=https://proxy.golang.org", "-e", "GOSUMDB=sum.golang.org", "-e", "GOTOOLCHAIN=local",
            "-e", "GOCACHE=/tmp/cache", "-e", "GOPATH=/tmp/gopath", "-e", "GOTELEMETRY=off",
            "-e", "GOVULNDB=https://vuln.go.dev", "--mount", f"type=bind,source={inputs.resolve()},target=/target,readonly",
            "--mount", f"type=bind,source={output.resolve()},target=/out",
            lock["images"][component]["sourceBuild"]["goImage"], "sh", "-c", script]
        log_name = "govulncheck-tool.log" if component == "collector" else "beyla.govulncheck-tool.log"
        with (directory / log_name).open("w") as log:
            result = subprocess.run(command, text=True, stdout=log, stderr=subprocess.STDOUT)
        image["govulncheck"] = {}
        if component == "collector":
            image["licenseBundles"] = license_bundles
        failed = []
        for platform in image["platforms"]:
            name = platform.replace("/", "-")
            report = directory / f"{component}.{name}.govulncheck.json"
            source, status, symbols = (output / f"{name}.{suffix}" for suffix in ("json", "status", "symbols"))
            if any(not path.is_file() for path in (source, status, symbols)):
                continue
            shutil.copyfile(source, report)
            code = int(status.read_text().strip())
            symbol_count = int(symbols.read_text().strip())
            finding_count = None
            error = None
            if symbol_count <= 0:
                error = "missing Go text symbol evidence"
            elif code == 0:
                try:
                    finding_count = len(go_binary_findings(report, version))
                    if finding_count:
                        error = f"{finding_count} binary-symbol findings"
                except (OSError, ValueError) as failure:
                    error = str(failure)
            else:
                error = f"scanner exited with code {code}"
            if error:
                failed.append(f"{platform}: {error}")
            image["govulncheck"][platform] = {"status": "failed" if error else "passed", "exitCode": code,
                "symbolFindingCount": finding_count, "symbolTableFunctionCount": symbol_count,
                "tool": "govulncheck/" + version, "mode": "binary-symbol-analysis-not-native-execution",
                "scannedAt": now(), "binarySha256": binary_hashes[platform], "report": report.name,
                "reportSha256": sha256(report), "image": image_ref}
        if sha256(directory / image["archive"]) != image["archiveSha256"]:
            raise ValueError(f"{component}: OCI changed during the binary audit; discard stale results")
        write_json(directory / "release.json", manifest)
        if failed or result.returncode or len(image["govulncheck"]) != len(image["platforms"]):
            raise ValueError("Go vulnerability analysis failed or found vulnerable symbols: "
                             + ("; ".join(failed) if failed else "missing reports or tool failure"))
        print("govulncheck binary-symbol analysis passed for: " + ", ".join(image["platforms"]))


def audit_collector_licenses(directory, inputs, container, name, image_ref, image):
    notices = inputs / (name + "-licenses")
    run(["docker", "cp", container + ":/usr/share/licenses/elven-collector/dependencies", str(notices)])
    inventory_path = notices / "MANIFEST.json"
    inventory = json.loads(inventory_path.read_text())
    modules = set()
    for entry in inventory:
        module_name = (entry["Module"] + "@" + entry["Version"]).replace("/", "__").replace("\\", "__").replace(":", "_")
        member = (notices / module_name / entry["File"]).resolve()
        if not member.is_relative_to(notices.resolve()) or sha256(member) != entry["SHA256"]:
            raise ValueError("Collector dependency license text does not match its inventory")
        modules.add(entry["Module"])
    if len(inventory) < 10 or len(modules) < 10 or "go-stdlib" not in modules:
        raise ValueError("Collector dependency license bundle is incomplete")
    local_modules = verify_local_license_origins(inventory, image)
    report = directory / f"collector.{name}.licenses.json"
    shutil.copyfile(inventory_path, report)
    return {"status": "passed", "image": image_ref, "verifiedNoticeCount": len(inventory),
            "modulesWithNotices": len(modules), "localSourceModules": local_modules,
            "report": report.name, "reportSha256": sha256(report)}


def image_tag(repository, version, component):
    # eBPF uses a distinct registry suffix. The Collector-only workflow keeps
    # the stable Collector tag consumed by the gateway; tags are immutable.
    return f"{repository}:{version}" + ("-ebpf.1" if component == "beyla" and version.startswith("v") else "")


def release_signing_source(version, component):
    if not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", version):
        raise ValueError("Use an exact v1.x.y component or distribution version")
    if component == "all":
        return WORKFLOW, f"refs/tags/{version}"
    if component == "beyla":
        return EBPF_WORKFLOW, f"refs/tags/{version}-ebpf.1"
    if component == "collector":
        return COLLECTOR_WORKFLOW, f"refs/tags/{version}-collector.1"
    raise ValueError("No standalone publication is authorized for this component")


def assert_release_environment(version, component="all"):
    workflow, ref = release_signing_source(version, component)
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
            or os.environ.get("GITHUB_REF") != ref
            or (component != "all" and os.environ.get("GITHUB_WORKFLOW_REF") != f"{REPOSITORY}/{workflow}@{ref}")):
        raise ValueError("Publication requires this repository's matching protected tagged release workflow")
    rules = json.loads(run(["gh", "api", f"repos/{REPOSITORY}/environments/{ENVIRONMENT}"], capture=True))
    if not any(rule.get("type") == "required_reviewers" and rule.get("reviewers") for rule in rules.get("protection_rules", [])):
        raise ValueError(f"Configure required reviewers on environment {ENVIRONMENT}; unprotected/auto-created environments cannot publish")


@contextlib.contextmanager
def anonymous_registry():
    # A release must be pullable without borrowing the publisher's Docker PAT.
    with tempfile.TemporaryDirectory(prefix="elven-anonymous-registry-") as folder:
        Path(folder, "config.json").write_text('{"auths":{}}\n')
        yield {**os.environ, "DOCKER_CONFIG": folder}


def verify_image(reference, version=None, policy=None, *, component="all"):
    if not isinstance(reference, str) or "@" not in reference:
        raise ValueError("Signature verification requires an immutable image reference")
    digest = reference.rsplit("@", 1)[1]
    if policy is None:
        approved = next((image["distribution"] for image in lock_data()["images"].values()
                         if image["distribution"].get("repository", "") + "@"
                         + str(image["distribution"].get("digest")) == reference), None)
        if approved is None or approved.get("status") != "verified":
            raise ValueError("Exact signed-predicate hashes are missing from the promoted lock")
        policy = approved.get("attestations")
        version = version or approved.get("tag")
    ATTESTATIONS.validate_policy(policy, digest, BUILD_TYPE)
    tool = json.loads(run(["cosign", "version", "--json"], capture=True))
    if tool.get("gitVersion") != "v" + lock_data()["tools"]["cosign"]:
        raise ValueError("Use the Cosign version pinned in versions.lock.json")
    if version is None:
        identity = IDENTITY_RE
    else:
        workflow, ref = release_signing_source(version, component)
        identity = "^" + re.escape(f"https://github.com/{REPOSITORY}/{workflow}@{ref}") + "$"
    expected = ["--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
                "--certificate-identity-regexp", identity]
    with anonymous_registry() as env:
        run(["cosign", "verify", *expected, reference], capture=True, env=env)
        for attestation in ("spdxjson", BUILD_TYPE):
            output = run(["cosign", "verify-attestation", *expected, "--type", attestation, reference], capture=True, env=env)
            kind = ATTESTATIONS.SPDX_TYPE if attestation == "spdxjson" else BUILD_TYPE
            ATTESTATIONS.verify_predicates(output, policy, digest, kind, BUILD_TYPE)


def unpack_layout(archive_path, folder, expected_digest):
    with tarfile.open(archive_path) as archive:
        archive.extractall(folder, filter="data")
    # OCI archives contain an outer layout index pointing to the actual image
    # index. Push that exact inner index, not an extra index around the image.
    blob = Path(folder) / "blobs/sha256" / expected_digest.removeprefix("sha256:")
    raw = blob.read_bytes()
    if "sha256:" + hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError("OCI manifest content does not match the BuildKit digest")
    if not json.loads(raw).get("manifests"):
        raise ValueError("Expected an OCI image index with native SBOM/provenance descriptors")
    (Path(folder) / "index.json").write_bytes(raw)


def remote_tag_state(tag, expected_digest, result):
    """Classify a crane digest result without treating lookup failures as absence."""
    if not DIGEST.fullmatch(expected_digest):
        raise ValueError(f"{tag}: invalid expected publication digest")
    if result.returncode == 0:
        digest = result.stdout.strip()
        if not DIGEST.fullmatch(digest):
            raise RuntimeError(f"{tag}: registry returned an invalid digest; publication blocked")
        if digest != expected_digest:
            raise ValueError(f"{tag}: immutable release tag already identifies a different digest")
        return "existing"

    diagnostic = "\n".join((result.stdout or "", result.stderr or ""))
    # These failures never prove tag absence, including a misleading missing-tag
    # marker embedded in an authentication, transport, or upstream error.
    failed_lookup = re.search(
        r"\b(?:UNAUTHORIZED|DENIED|FORBIDDEN|TOOMANYREQUESTS|TLS|X509|TIMEOUT)\b"
        r"|\b(?:401|403|408|429|5[0-9]{2})\b"
        r"|timed out|connection (?:refused|reset)|no such host|unexpected EOF",
        diagnostic, re.IGNORECASE)
    manifest_unknown = re.search(r"\bMANIFEST_UNKNOWN\b", diagnostic)
    # A bare '404' or 'not found' can come from a proxy, login endpoint, or local
    # file. Only an explicit registry manifest request with HTTP 404 is absent.
    manifest_404 = re.search(
        r"\b(?:GET|HEAD)\s+https?://[^\s]+/manifests/[^\s]+:\s*"
        r"(?:unexpected status code\s+)?404(?:\s|:|$)", diagnostic)
    if not failed_lookup and (manifest_unknown or manifest_404):
        return "missing"
    raise RuntimeError(f"{tag}: registry lookup did not confirm tag absence; publication blocked")


def preflight_remote_tags(images):
    """Check the complete release before allowing its first registry mutation."""
    existing, errors = set(), []
    for name, image in images.items():
        try:
            result = subprocess.run(["crane", "digest", image["tag"]],
                                    text=True, capture_output=True, check=False)
            if remote_tag_state(image["tag"], image["digest"], result) == "existing":
                existing.add(name)
        except (OSError, ValueError, RuntimeError) as error:
            errors.append(f"{name}: {error}")
    if errors:
        raise ValueError("Immutable release tag preflight failed: " + "; ".join(errors))
    return existing


def publish(args, lock):
    directory = evidence(args)
    manifest = load_manifest(directory)
    assert_release_environment(manifest["version"], args.component)
    revision, _, dirty = git_state()
    if manifest["dirtySource"] or dirty or manifest["revision"] != revision:
        raise ValueError("Publication requires clean, unchanged release sources")
    if set(manifest["images"]) != set(components(args, lock)):
        raise ValueError("The release must contain exactly the requested distribution or standalone component")
    # Validate every component before publishing any component.
    for name, image in manifest["images"].items():
        if image.get("tag") != image_tag(lock["images"][name]["distribution"]["repository"], manifest["version"], args.component):
            raise ValueError(f"{name}: unexpected publication repository or release tag")
        if set(image["platforms"]) != set(lock["distribution"]["platforms"]):
            raise ValueError(f"{name}: both supported platforms must be built and scanned")
        for file_key, checksum_key in (("archive", "archiveSha256"), ("metadata", "metadataSha256")):
            if sha256(directory / image[file_key]) != image[checksum_key]:
                raise ValueError(f"{name}: evidence checksum mismatch")
        for platform in image["platforms"]:
            entry = image["scans"].get(platform, {})
            if entry.get("status") != "passed" or entry.get("highCriticalCount") != 0:
                raise ValueError(f"{name}: missing/pending/failed vulnerability gate for {platform}")
            if entry.get("scanner") != f"trivy/{lock['tools']['trivy']}":
                raise ValueError(f"{name}: scan used an unapproved scanner version")
            age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(entry["scannedAt"])
            db_age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(entry["database"]["UpdatedAt"].replace("Z", "+00:00"))
            if age > dt.timedelta(hours=24) or db_age > dt.timedelta(hours=48):
                raise ValueError(f"{name}: approval outlived fresh scan evidence; rerun build/scan before publication")
            for key in ("report", "sbom"):
                if sha256(directory / entry[key]) != entry[key + "Sha256"]:
                    raise ValueError(f"{name}: scan evidence checksum mismatch")
        if name == "collector":
            for platform in image["platforms"]:
                licenses = image.get("licenseBundles", {}).get(platform, {})
                if (licenses.get("status") != "passed" or licenses.get("image") != image["tag"] + "@" + image["digest"]
                        or licenses.get("verifiedNoticeCount", 0) < 10
                        or sha256(directory / licenses["report"]) != licenses["reportSha256"]):
                    raise ValueError("Collector requires a verified dependency license payload from the exact OCI image")
                if image.get("sourceBuild", {}).get("localModules"):
                    verify_local_license_origins(json.loads((directory / licenses["report"]).read_text()), image)
        if name == "collector" or (name == "beyla" and args.component == "beyla"):
            for platform in image["platforms"]:
                go_audit = image.get("govulncheck", {}).get(platform, {})
                version = lock["tools"]["govulncheck"]
                if (go_audit.get("status") != "passed" or go_audit.get("tool") != "govulncheck/" + version
                        or type(go_audit.get("exitCode")) is not int or go_audit["exitCode"] != 0
                        or type(go_audit.get("symbolFindingCount")) is not int or go_audit["symbolFindingCount"] != 0):
                    raise ValueError(f"{name}: requires successful current govulncheck symbol analysis on both binaries")
                if name == "beyla" and (type(go_audit.get("symbolTableFunctionCount")) is not int
                        or go_audit["symbolTableFunctionCount"] <= 0
                        or type(go_audit.get("binarySha256")) is not str
                        or not re.fullmatch(r"[0-9a-f]{64}", go_audit.get("binarySha256", ""))
                        or go_audit.get("mode") != "binary-symbol-analysis-not-native-execution"
                        or go_audit.get("report") != f"beyla.{platform.replace('/', '-')}.govulncheck.json"):
                    raise ValueError("beyla: missing exact binary and symbol table evidence")
                if go_audit.get("image") != image["tag"] + "@" + image["digest"]:
                    raise ValueError(f"{name}: Go audit does not identify this exact OCI image")
                age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(go_audit["scannedAt"])
                if age > dt.timedelta(hours=24) or (name == "beyla" and age < -dt.timedelta(minutes=5)):
                    raise ValueError(f"{name}: Go audit is stale; rerun before publication")
                audit_report = directory / go_audit["report"]
                if sha256(audit_report) != go_audit["reportSha256"]:
                    raise ValueError(f"{name}: govulncheck report checksum mismatch")
                if go_binary_findings(audit_report, version):
                    raise ValueError(f"{name}: govulncheck report contains vulnerable symbols")
    policies = {name: ATTESTATIONS.evidence_policy(directory, image, BUILD_TYPE,
                                                  lock["distribution"]["platforms"])
                for name, image in manifest["images"].items()}
    existing = preflight_remote_tags(manifest["images"])
    for name, image in manifest["images"].items():
        if name not in existing:
            with tempfile.TemporaryDirectory(prefix="elven-oci-", dir=directory) as folder:
                unpack_layout(directory / image["archive"], folder, image["digest"])
                run(["crane", "push", "--index", folder, image["tag"]])
        repository = lock["images"][name]["distribution"]["repository"]
        digest = run(["crane", "digest", image["tag"]], capture=True)
        if digest != image["digest"]:
            raise ValueError(f"{name}: registry digest does not match the scanned OCI artifact; do not promote")
        reference = f"{repository}@{digest}"
        with anonymous_registry() as env:
            for platform in image["platforms"]:
                run(["crane", "validate", "--platform", platform, "--remote", reference], env=env)
        run(["cosign", "sign", "--yes", reference])
        for entry in image["scans"].values():
            run(["cosign", "attest", "--yes", "--type", "spdxjson", "--predicate", str(directory / entry["sbom"]), reference])
        run(["cosign", "attest", "--yes", "--type", BUILD_TYPE, "--predicate", str(directory / image["metadata"]), reference])
        verify_image(reference, manifest["version"], policies[name], component=args.component)
        image["attestations"] = policies[name]
        image["publicationStatus"] = "verified"
        workflow, ref = release_signing_source(manifest["version"], args.component)
        image["signatureIdentity"] = f"https://github.com/{REPOSITORY}/{workflow}@{ref}"
        write_json(directory / "release.json", manifest)
        print(f"Published and signature/attestation verified: {reference}")
    manifest["publicationStatus"] = "verified"
    write_json(directory / "release.json", manifest)


def promote(args, lock):
    directory = evidence(args)
    manifest = load_manifest(directory)
    if manifest.get("publicationStatus") != "verified":
        raise ValueError("No verified publication exists; never invent Elven digests")
    if set(manifest["images"]) != set(lock["images"]):
        raise ValueError("Promotion requires the complete three-image distribution")
    for name, image in manifest["images"].items():
        source = lock["images"][name]
        reference = f"{source['distribution']['repository']}@{image['digest']}"
        with anonymous_registry() as env:
            if run(["crane", "digest", reference], capture=True, env=env) != image["digest"]:
                raise ValueError(f"{name}: public registry content missing or inconsistent")
        policy = ATTESTATIONS.evidence_policy(directory, image, BUILD_TYPE, lock["distribution"]["platforms"])
        if image.get("attestations") != policy:
            raise ValueError("Published attestation policy differs from approved local evidence")
        verify_image(reference, manifest["version"], policy)
        for platform in lock["distribution"]["platforms"]:
            with anonymous_registry() as env:
                config = json.loads(run(["crane", "config", "--platform", platform, reference], capture=True, env=env))
            labels = config.get("config", {}).get("Labels", {})
            upstream_label = "org.elvenobservability.ca-source.digest" if source.get("sourceBuild") else "org.opencontainers.image.base.digest"
            if (labels.get(upstream_label) != source["upstream"]["digest"]
                    or labels.get("org.opencontainers.image.revision") != manifest["revision"]):
                raise ValueError(f"{name}: unexpected upstream/source revision for {platform}")
        source["distribution"].update({"digest": image["digest"], "tag": manifest["version"],
                                      "status": "verified", "verifiedAt": now(), "sourceRevision": manifest["revision"],
                                      "attestations": policy})
    lock["distribution"].update({"publicationStatus": "verified", "version": manifest["version"].removeprefix("v")})
    output = directory / "versions.promoted.lock.json"
    write_json(output, lock)
    print(f"Verified promotion candidate: {output}. Review and commit lock/chart changes; no customer deployment performed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "build", "scan", "govulncheck", "publish", "verify", "promote"])
    parser.add_argument("--component", choices=["all", "collector", "beyla", "alloy"], default="all")
    parser.add_argument("--version", default="1.0.1-dev")
    parser.add_argument("--platform", default="linux/arm64", help="Explicit local architecture; release requires both linux/amd64,linux/arm64")
    parser.add_argument("--evidence-dir", type=Path, default=ROOT / "artifacts/images")
    args = parser.parse_args()
    lock = lock_data()
    for command in ("docker",) if args.command == "build" else ():
        if not shutil.which(command):
            raise ValueError(f"Missing required tool: {command}")
    if args.command == "check":
        print("Image lock/Dockerfiles consistent; Elven publication status: " + lock["distribution"]["publicationStatus"])
    elif args.command == "verify":
        for name in components(args, lock):
            image = lock["images"][name]["distribution"]
            if not image.get("digest") or image.get("status") != "verified":
                raise ValueError(f"{name}: no promoted Elven image; production installation is blocked. Locked upstream images are for explicit --development-images laboratory use only")
            verify_image(f"{image['repository']}@{image['digest']}", image.get("tag"), image.get("attestations"))
            print(f"Verified {name}: signature, SPDX and build metadata attestations")
    else:
        with evidence_lock(args):
            {"build": build, "scan": scan, "govulncheck": govulncheck, "publish": publish, "promote": promote}[args.command](args, lock)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, json.JSONDecodeError) as error:
        sys.exit(str(error))
