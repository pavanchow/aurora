#!/usr/bin/env python3
"""Generate a CycloneDX JSON SBOM for Aurora release files.

The package graph comes from cargo metadata for both Cargo workspaces: the
host-tested workspace in Cargo.toml and the kernel crate that it excludes. The
release files are hashed directly from the output directory. Only the Python
standard library is used; cargo must be available on PATH.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid
from urllib.parse import quote


REPO_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_URL = "https://github.com/pavanchow/aurora"
KERNEL_TARGET = "aarch64-unknown-none-softfloat"
TOOL_NAME = "aurora-generate-sbom"
TOOL_VERSION = "1.0.0"
SPEC_VERSION = "1.5"

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
CHECKSUM_LINE = re.compile(r"^([0-9a-fA-F]{64})\s+[* ]?(.+)$")


class SbomError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def relative_to_root(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def run_cargo_metadata(manifest: Path) -> dict:
    cmd = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--manifest-path",
        str(manifest),
    ]
    # Use the exact lockfile when it is present. A fresh checkout has no tracked
    # kernel/Cargo.lock, so do not make --locked a hard requirement.
    if manifest.parent.joinpath("Cargo.lock").is_file():
        cmd.append("--locked")
    try:
        result = subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError as exc:
        raise SbomError("cargo was not found on PATH") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise SbomError(
            "cargo metadata failed for {}:\n{}".format(manifest, detail)
        )
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise SbomError(
            "cargo metadata returned invalid JSON for {}: {}".format(manifest, exc)
        ) from exc


def package_purl(package: dict) -> str:
    return "pkg:cargo/{}@{}".format(
        quote(package["name"], safe=""), quote(package["version"], safe="")
    )


def component_type(package: dict) -> str:
    kinds = {
        kind for target in package.get("targets", []) for kind in target.get("kind", [])
    }
    if "bin" in kinds:
        return "application"
    if "lib" in kinds or "rlib" in kinds:
        return "library"
    return "library"


def license_entries(package: dict):
    value = (package.get("license") or "").strip()
    if not value:
        return None
    if re.fullmatch(r"[A-Za-z0-9.+-]+", value):
        return [{"license": {"id": value}}]
    return [{"expression": value}]


def package_component(package: dict, scopes: set) -> dict:
    target_names = []
    for target in package.get("targets", []):
        kinds = "/".join(target.get("kind", [])) or "unknown"
        target_names.append("{}:{}".format(target["name"], kinds))

    properties = [
        {"name": "aurora:scope", "value": ", ".join(sorted(scopes))},
        {
            "name": "cargo:manifest",
            "value": relative_to_root(Path(package["manifest_path"])),
        },
        {"name": "cargo:targets", "value": ", ".join(target_names)},
        {"name": "cargo:edition", "value": package.get("edition") or ""},
    ]
    if package.get("source"):
        properties.append({"name": "cargo:source", "value": package["source"]})
    if package.get("features"):
        properties.append(
            {
                "name": "cargo:available-features",
                "value": ", ".join(sorted(package["features"])),
            }
        )

    component = {
        "type": component_type(package),
        "bom-ref": package_purl(package),
        "name": package["name"],
        "version": package["version"],
        "purl": package_purl(package),
        "properties": properties,
    }
    if package.get("description"):
        component["description"] = package["description"]
    licenses = license_entries(package)
    if licenses:
        component["licenses"] = licenses
    if package.get("repository"):
        component["externalReferences"] = [
            {"type": "vcs", "url": package["repository"]}
        ]
    checksum = package.get("checksum") or ""
    if HEX64.fullmatch(checksum):
        component["hashes"] = [
            {"alg": "SHA-256", "content": checksum.lower()}
        ]
    return component


def discover_packages(metadata_parts):
    """Return package components, scopes by bom-ref, and dependency edges."""
    package_components = {}
    scopes_by_ref = {}
    edges = {}

    for label, metadata in metadata_parts:
        workspace_members = set(metadata.get("workspace_members", []))
        id_to_ref = {}
        for package in metadata.get("packages", []):
            ref = package_purl(package)
            id_to_ref[package["id"]] = ref
            if label == "kernel":
                scope = "kernel" if package["id"] in workspace_members else "dependency"
            else:
                scope = (
                    "workspace" if package["id"] in workspace_members else "dependency"
                )
            scopes_by_ref.setdefault(ref, set()).add(scope)
            if ref not in package_components:
                package_components[ref] = package

        resolve = metadata.get("resolve") or {}
        for node in resolve.get("nodes", []):
            ref = id_to_ref.get(node.get("id"))
            if ref is None:
                continue
            edges.setdefault(ref, set()).update(
                id_to_ref[dep]
                for dep in node.get("dependencies", [])
                if dep in id_to_ref
            )

    components_by_ref = {
        ref: package_component(package, scopes_by_ref[ref])
        for ref, package in package_components.items()
    }
    for ref in edges:
        edges[ref] = {dep for dep in edges[ref] if dep in components_by_ref}
    return components_by_ref, scopes_by_ref, edges


def source_date_epoch() -> str:
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw:
        try:
            moment = datetime.datetime.fromtimestamp(
                int(raw), tz=datetime.timezone.utc
            )
        except (ValueError, OverflowError) as exc:
            raise SbomError("SOURCE_DATE_EPOCH is not a valid Unix timestamp") from exc
    else:
        # Make a clean checkout deterministic without requiring the caller to
        # export SOURCE_DATE_EPOCH. Fall back to the wall clock outside git.
        git = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "log", "-1", "--format=%ct"],
            check=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        raw = git.stdout.strip() if git.returncode == 0 else ""
        if not raw:
            moment = datetime.datetime.now(tz=datetime.timezone.utc)
            return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        try:
            moment = datetime.datetime.fromtimestamp(int(raw), tz=datetime.timezone.utc)
        except (ValueError, OverflowError) as exc:
            raise SbomError("git commit timestamp is not a valid Unix timestamp") from exc
    return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def git_source_properties() -> list:
    try:
        head = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except FileNotFoundError:
        return []
    if head.returncode != 0:
        return []
    properties = [
        {"name": "aurora:source-commit", "value": head.stdout.strip()}
    ]
    try:
        status = subprocess.run(
            [
                "git",
                "-C",
                str(REPO_ROOT),
                "status",
                "--porcelain",
                "--untracked-files=no",
            ],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except FileNotFoundError:
        return properties
    if status.returncode == 0:
        properties.append(
            {
                "name": "aurora:source-dirty",
                "value": "true" if status.stdout.strip() else "false",
            }
        )
    return properties


def find_kernel_package(metadata: dict) -> dict:
    kernel_manifest = (REPO_ROOT / "kernel" / "Cargo.toml").resolve()
    for package in metadata.get("packages", []):
        if Path(package["manifest_path"]).resolve() == kernel_manifest:
            return package
    raise SbomError("cargo metadata did not include kernel/Cargo.toml")


def artifact_components(dist: Path, version: str):
    expected = [
        (
            "aurora-kernel-v{}-aarch64.elf".format(version),
            "kernel-elf",
            "aarch64 bare-metal kernel ELF",
        ),
        (
            "aurora-v{}-qemu-aarch64.tar.gz".format(version),
            "qemu-bundle",
            "QEMU wrapper, kernel ELF, LICENSE and README",
        ),
        (
            "aurora-v{}-raspi4b-selftest.img".format(version),
            "raspi4-selftest-raw-image",
            "experimental Raspberry Pi 4B raw kernel8.img (raspi4-hw-selftest build)",
        ),
    ]
    components = []
    hashes = {}
    for name, role, description in expected:
        path = dist / name
        if not path.is_file():
            raise SbomError("release artifact not found: {}".format(path))
        digest = sha256_file(path)
        hashes[name] = digest
        components.append(
            {
                "type": "file",
                "bom-ref": "file:{}".format(name),
                "name": name,
                "version": version,
                "description": description,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": [
                    {"name": "aurora:artifact-role", "value": role},
                    {
                        "name": "aurora:size-bytes",
                        "value": str(path.stat().st_size),
                    },
                ],
            }
        )
    return components, hashes


def read_checksums(path: Path) -> dict:
    try:
        lines = path.read_text().splitlines()
    except OSError as exc:
        raise SbomError("could not read checksum file {}: {}".format(path, exc)) from exc
    checksums = {}
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        match = CHECKSUM_LINE.fullmatch(line)
        if not match:
            raise SbomError(
                "{}:{} is not a SHA-256 checksums line".format(path, number)
            )
        checksums[match.group(2)] = match.group(1).lower()
    return checksums


def update_checksums(path: Path, output: Path, output_digest: str, hashes: dict):
    checksums = read_checksums(path)
    for name, digest in hashes.items():
        if name not in checksums:
            raise SbomError(
                "{} does not list the release artifact {!r}".format(path, name)
            )
        if checksums[name] != digest:
            raise SbomError(
                "{} does not match the current bytes of {!r}".format(path, name)
            )

    try:
        name = os.path.relpath(output, path.parent).replace(os.sep, "/")
    except ValueError as exc:
        raise SbomError("could not compute the SBOM path for the checksum file") from exc
    kept = [
        line
        for line in path.read_text().splitlines()
        if not (
            CHECKSUM_LINE.fullmatch(line)
            and CHECKSUM_LINE.fullmatch(line).group(2) == name
        )
    ]
    kept.append("{}  {}".format(output_digest, name))
    path.write_text("\n".join(kept) + "\n")
    return name


def tool_version(name: str) -> str:
    try:
        result = subprocess.run(
            [name, "--version"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    except FileNotFoundError:
        return "unavailable"
    if result.returncode != 0:
        return "unavailable"
    return result.stdout.strip().splitlines()[0] if result.stdout.strip() else "unavailable"


def make_document(
    version: str,
    kernel_package: dict,
    package_components: dict,
    scopes_by_ref: dict,
    edges: dict,
    artifacts: list,
    timestamp: str,
) -> dict:
    root_ref = "pkg:github/pavanchow/aurora@v{}".format(version)
    root_properties = [
        {"name": "aurora:release-tag", "value": "v{}".format(version)},
        {"name": "aurora:kernel-target", "value": KERNEL_TARGET},
        {"name": "aurora:cargo-manifests", "value": "Cargo.toml, kernel/Cargo.toml"},
        {"name": "aurora:rustc", "value": tool_version("rustc")},
        {"name": "aurora:cargo", "value": tool_version("cargo")},
    ]
    root_properties.extend(git_source_properties())
    root_component = {
        "type": "application",
        "bom-ref": root_ref,
        "name": "aurora",
        "version": version,
        "description": kernel_package.get("description")
        or "Aurora aarch64 operating-system kernel",
        "purl": root_ref,
        "externalReferences": [{"type": "vcs", "url": REPOSITORY_URL}],
        "properties": root_properties,
    }
    licenses = license_entries(kernel_package)
    if licenses:
        root_component["licenses"] = licenses

    components = sorted(
        package_components.values(), key=lambda item: (item["name"], item["version"])
    )
    components.extend(sorted(artifacts, key=lambda item: item["name"]))

    root_dependencies = sorted(
        {
            ref
            for ref, scopes in scopes_by_ref.items()
            if scopes.intersection({"workspace", "kernel"})
        }
        | {artifact["bom-ref"] for artifact in artifacts}
    )
    dependencies = []
    dependencies.append({"ref": root_ref, "dependsOn": root_dependencies})
    for ref in sorted(package_components):
        dependencies.append(
            {"ref": ref, "dependsOn": sorted(edges.get(ref, set()))}
        )
    for artifact in artifacts:
        dependencies.append(
            {"ref": artifact["bom-ref"], "dependsOn": []}
        )

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "lifecycles": [{"phase": "build"}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                    }
                ]
            },
            "component": root_component,
        },
        "components": components,
        "dependencies": dependencies,
    }
    serial_input = json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    document["serialNumber"] = "urn:uuid:{}".format(
        uuid.uuid5(
            uuid.NAMESPACE_URL, "{}/sbom/{}".format(REPOSITORY_URL, serial_input)
        )
    )
    return document


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate Aurora's CycloneDX release SBOM"
    )
    parser.add_argument(
        "--dist",
        type=Path,
        default=REPO_ROOT / "dist",
        help="directory containing the packaged ELF and QEMU tarball (default: dist)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="SBOM path (default: <dist>/aurora-v<version>-sbom.cdx.json)",
    )
    parser.add_argument(
        "--checksums",
        type=Path,
        help="optional SHA256SUMS file to add the SBOM checksum to",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    dist = args.dist.resolve()
    if not dist.is_dir():
        raise SbomError("distribution directory not found: {}".format(dist))

    root_metadata = run_cargo_metadata(REPO_ROOT / "Cargo.toml")
    kernel_metadata = run_cargo_metadata(REPO_ROOT / "kernel" / "Cargo.toml")
    kernel_package = find_kernel_package(kernel_metadata)
    version = kernel_package["version"]
    output = (
        args.output.resolve()
        if args.output is not None
        else dist / "aurora-v{}-sbom.cdx.json".format(version)
    )
    if not output.parent.is_dir():
        raise SbomError("SBOM output directory does not exist: {}".format(output.parent))
    if output.exists() and not output.is_file():
        raise SbomError("SBOM output path is not a regular file: {}".format(output))

    package_components, scopes_by_ref, edges = discover_packages(
        [("workspace", root_metadata), ("kernel", kernel_metadata)]
    )
    artifacts, hashes = artifact_components(dist, version)
    timestamp = source_date_epoch()
    document = make_document(
        version,
        kernel_package,
        package_components,
        scopes_by_ref,
        edges,
        artifacts,
        timestamp,
    )
    data = (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    sbom_digest = hashlib.sha256(data).hexdigest()
    checksum_path = args.checksums.resolve() if args.checksums is not None else None
    if checksum_path is not None and not checksum_path.is_file():
        raise SbomError("checksum file not found: {}".format(checksum_path))

    output.write_bytes(data)
    if checksum_path is not None:
        # update_checksums validates every existing artifact entry before it
        # replaces the SBOM entry, so a stale checksum file is not modified.
        update_checksums(checksum_path, output, sbom_digest, hashes)

    print("wrote {} ({} bytes)".format(output, len(data)))
    print("sha256  {}".format(sbom_digest))
    print(
        "{} cargo packages, {} release artifacts".format(
            len(package_components), len(artifacts)
        )
    )
    if checksum_path is not None:
        print("updated {}".format(checksum_path))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SbomError as error:
        print("error: {}".format(error), file=sys.stderr)
        sys.exit(1)
