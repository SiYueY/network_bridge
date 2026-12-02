"""Assemble a non-qualified portable candidate from uv and trusted native inputs."""

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
DDS_ROUTER_SOURCE_COMMIT = "736f282ea798e999a987654ed0f1c2d97fe55237"
DDS_ROUTER_CI_RUN = 46833283453
DDS_ROUTER_BUILD_BASELINE = "Ubuntu 22.04"
DDS_ROUTER_QUALIFIED_TARGETS = ("Ubuntu 22.04", "Ubuntu 24.04")
FAST_DDS_VERSION = "2.14.7"
LATEST_FAST_DDS_2_14_PATCH = "2.14.7"
LATEST_DDS_ROUTER_RELEASE = "3.5.4"
LATEST_DDS_ROUTER_FAST_DDS = "3.6.2"
SECURITY_REVIEW_DATE = "2026-12-02"


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            value.update(chunk)
    return value.hexdigest()


def run(*argv: str) -> None:
    subprocess.run(argv, cwd=ROOT, check=True)


def console(module: str, function: str) -> str:
    return f"""#!/usr/bin/python3 -I
import sys
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from {module} import {function}
raise SystemExit({function}())
"""


def build(args: argparse.Namespace) -> None:
    # Import only our fixed artifact validation, not development-site dependencies.
    import sys

    sys.path.insert(0, str(ROOT))
    from network_bridge import __version__
    from network_bridge.dds.access import verify_artifact

    if subprocess.check_output(
        ("git", "status", "--porcelain"), cwd=ROOT, text=True
    ).strip():
        raise SystemExit("Commit reviewed source changes before assembly.")
    source_head = subprocess.check_output(
        ("git", "rev-parse", "HEAD"), cwd=ROOT, text=True
    ).strip()
    tracked = (
        subprocess.check_output(
            ("git", "ls-files", "-z", "--", "network_bridge"), cwd=ROOT
        )
        .decode()
        .split("\0")
    )

    dest = args.output.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    final = dest / "network-bridge"
    archive = dest / "network-bridge.zip"
    if final.exists() or archive.exists():
        raise SystemExit("Output already exists; choose a new directory.")
    with tempfile.TemporaryDirectory(prefix=".nb-build-", dir=dest) as tmp:
        work = Path(tmp)
        release = work / "network-bridge"
        package = release / "network_bridge"
        for name in filter(None, tracked):
            source = ROOT / name
            target = release / name
            if source.is_symlink() or not source.is_file():
                raise SystemExit(f"Invalid tracked source: {name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        vendor = package / "site-packages"
        requirements = work / "requirements.txt"
        with requirements.open("w") as stream:
            subprocess.run(
                (
                    "uv",
                    "export",
                    "--locked",
                    "--default-index",
                    "https://pypi.org/simple",
                    "--no-dev",
                    "--no-emit-project",
                    "--format",
                    "requirements-txt",
                ),
                cwd=ROOT,
                check=True,
                stdout=stream,
            )
        expected_packages = {
            re.sub(r"[-_.]+", "-", line.split("==", 1)[0]).lower()
            for line in requirements.read_text().splitlines()
            if line
            and not line[0].isspace()
            and not line.startswith("#")
            and "==" in line
        }
        command = [
            "uv",
            "pip",
            "install",
            "--target",
            str(vendor),
            "--default-index",
            "https://pypi.org/simple",
            "--python",
            "/usr/bin/python3",
            "--no-deps",
            "--require-hashes",
            "--only-binary",
            ":all:",
            "--link-mode",
            "copy",
            "-r",
            str(requirements),
        ]
        if args.wheels:
            command.extend(
                ("--offline", "--no-index", "--find-links", str(args.wheels.resolve()))
            )
        run(*command)
        packages = {}
        installed = {}
        for distribution in importlib.metadata.distributions(path=[str(vendor)]):
            name = distribution.metadata["Name"]
            wheel = distribution.read_text("WHEEL")
            if wheel is None or "Root-Is-Purelib: true" not in wheel:
                raise SystemExit(f"Non-pure Python dependency: {name}")
            key = re.sub(r"[-_.]+", "-", name).lower()
            if key in installed:
                raise SystemExit(f"Duplicate normalized dependency: {name}")
            installed[key] = distribution.version
            packages[name] = distribution.version
        if set(installed) != expected_packages:
            raise SystemExit(
                "Installed runtime dependency closure differs from uv export: "
                f"expected={sorted(expected_packages)} installed={sorted(installed)}"
            )
        compiled = [
            path
            for path in vendor.rglob("*")
            if path.is_file() and path.suffix.lower() in {".so", ".pyd", ".dylib"}
        ]
        if compiled:
            raise SystemExit(
                "Compiled runtime dependency found: "
                + ", ".join(str(path.relative_to(vendor)) for path in compiled[:5])
            )
        direct = {
            "Textual": "8.2.8",
            "sshuttle": "2.0.0",
            "proxy.py": "2.4.10",
            "ruamel.yaml": "0.19.1",
        }
        for name, version in direct.items():
            key = re.sub(r"[-_.]+", "-", name).lower()
            if installed.get(key) != version:
                raise SystemExit(
                    f"Missing or unexpected direct runtime dependency: {name}"
                )
        bin_dir = vendor / "bin"
        if bin_dir.exists():
            shutil.rmtree(bin_dir)
        bin_dir.mkdir()
        for name, module, function in (
            ("sshuttle", "sshuttle.cmdline", "main"),
            ("proxy", "proxy", "entry_point"),
        ):
            path = bin_dir / name
            path.write_text(console(module, function))
            path.chmod(0o755)
        for path in vendor.rglob("__pycache__"):
            shutil.rmtree(path)
        # Collect license files from the installed locked wheels and independent
        # reviewed input archive (proxy.py wheel omits the upstream license).
        licenses = release / "LICENSES"
        license_input = args.licenses.resolve()
        licenses.mkdir()
        shutil.copytree(license_input / "ddsrouter", licenses / "ddsrouter")
        shutil.copytree(
            license_input / "python" / "proxy.py",
            licenses / "python" / "proxy.py",
        )
        for distribution in importlib.metadata.distributions(path=[str(vendor)]):
            for relative in distribution.files or ():
                if any(
                    part.lower().startswith(("license", "copying", "notice", "authors"))
                    for part in relative.parts
                ):
                    source = vendor / relative
                    if source.is_file() and source.resolve().is_relative_to(vendor):
                        target = (
                            licenses
                            / "installed"
                            / distribution.metadata["Name"]
                            / relative
                        )
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(source, target)
        if not (licenses / "python/proxy.py/LICENSE").is_file():
            raise SystemExit("Missing upstream proxy.py license input.")
        routers = package / "tools/ddsrouter"
        routers.mkdir(parents=True)
        artifacts = []
        for machine, arch in (("x86_64", "amd64"), ("aarch64", "arm64")):
            source = args.routers.resolve() / f"ddsrouter-2.3.0-{arch}.AppImage"
            sha = verify_artifact(source, machine)
            shutil.copy2(source, routers / source.name)
            artifacts.append(
                {
                    "name": source.name,
                    "arch": arch,
                    "version": "2.3.0",
                    "build_os": DDS_ROUTER_BUILD_BASELINE,
                    "qualified_target_os": list(DDS_ROUTER_QUALIFIED_TARGETS),
                    "source_commit": DDS_ROUTER_SOURCE_COMMIT,
                    "ci_run": DDS_ROUTER_CI_RUN,
                    "declared_fastdds_version": FAST_DDS_VERSION,
                    "sha256": sha,
                    "provenance": (
                        "DDS-Router CI built natively on Ubuntu 22.04 and "
                        "qualified the exact artifact on Ubuntu 22.04/24.04"
                    ),
                }
            )
        launcher = release / "network-bridge"
        launcher.write_text("""#!/bin/bash
set -euo pipefail
root="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd -P)"
exec /usr/bin/python3 -I -B -c 'import sys; from pathlib import Path; root=Path(sys.argv.pop(1)); sys.path[:0]=[str(root),str(root/"network_bridge/site-packages")]; from network_bridge.__main__ import main; raise SystemExit(main())' "$root" "$@"
""")
        launcher.chmod(0o755)
        shutil.copy2(ROOT / "README.md", release / "README.md")
        shutil.copy2(ROOT / "LICENSE", release / "LICENSE")
        files = {
            str(p.relative_to(release)): {"sha256": digest(p), "size": p.stat().st_size}
            for p in sorted(release.rglob("*"))
            if p.is_file()
        }
        manifest = {
            "schema_version": 1,
            "version": __version__,
            "status": "development-candidate",
            "source_head": source_head,
            "uv_lock_sha256": digest(ROOT / "uv.lock"),
            "dependency_registry": "https://pypi.org/simple",
            "dependencies": packages,
            "security_review_date": SECURITY_REVIEW_DATE,
            "dds_security_review": {
                "fixed_router_version": "2.3.0",
                "fixed_router_status": "EOL",
                "fixed_fastdds_version": FAST_DDS_VERSION,
                "latest_fastdds_2_14_patch": LATEST_FAST_DDS_2_14_PATCH,
                "latest_router_release": LATEST_DDS_ROUTER_RELEASE,
                "latest_router_fastdds": LATEST_DDS_ROUTER_FAST_DDS,
                "distribution_decision": (
                    "blocked_pending_explicit_eol_risk_acceptance_or_qualified_migration"
                ),
                "sources": [
                    "https://github.com/eProsima/DDS-Router/releases",
                    "https://github.com/eProsima/Fast-DDS/releases",
                    "https://github.com/eProsima/Fast-DDS/blob/master/RELEASE_SUPPORT.md",
                ],
            },
            "artifacts": artifacts,
            "files": files,
            "limitations": [
                "Transparent TCP disabled; ordinary-user sudo/NAT qualification pending",
                "Network Bridge end-to-end Ubuntu 24.04/real target ARM64, "
                "Wi-Fi/mixed-path, and field qualification pending",
                "DDS distribution is blocked: fixed DDS Router 2.3.0 is EOL and "
                "receives no further bugfixes or security updates. Its pinned Fast DDS "
                "2.14.7 is the current latest 2.14 LTS patch. Require explicit Router "
                "EOL risk acceptance or migrate to a supported Router and requalify "
                "the required middleware/platform matrix before distribution",
            ],
        }
        (release / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        sums = [f"{data['sha256']}  {name}" for name, data in files.items()]
        sums.append(f"{digest(release / 'manifest.json')}  manifest.json")
        (release / "SHA256SUMS").write_text("\n".join(sums) + "\n")
        run("bash", "-n", str(launcher))
        subprocess.run(("./network-bridge", "--version"), cwd=release, check=True)
        zpath = work / archive.name
        with ZipFile(zpath, "w", ZIP_DEFLATED) as output:
            for path in sorted(release.rglob("*")):
                if path.is_file():
                    output.write(path, str(path.relative_to(work)))
        size = sum(p.stat().st_size for p in release.rglob("*") if p.is_file())
        if (
            subprocess.check_output(
                ("git", "status", "--porcelain"), cwd=ROOT, text=True
            ).strip()
            or subprocess.check_output(
                ("git", "rev-parse", "HEAD"), cwd=ROOT, text=True
            ).strip()
            != source_head
        ):
            raise SystemExit("Source changed during assembly.")
        os.rename(release, final)
        os.rename(zpath, archive)
        print(
            f"Candidate: {final} | uncompressed {size} bytes | ZIP {archive.stat().st_size} bytes"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--routers",
        type=Path,
        required=True,
        help="Independently trusted two-architecture inputs",
    )
    parser.add_argument(
        "--licenses",
        type=Path,
        required=True,
        help="Reviewed upstream license input directory",
    )
    parser.add_argument(
        "--wheels",
        type=Path,
        help="Optional local wheel cache; verified against uv lock",
    )
    build(parser.parse_args())


if __name__ == "__main__":
    main()
