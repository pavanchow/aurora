#!/usr/bin/env python3
"""Verify release step ordering, execute dispatch guards, and check draft byte comparisons."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from textwrap import dedent

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / ".github" / "workflows" / "release.yml").read_text()


def need(name: str) -> int:
    at = TEXT.find(name)
    if at < 0:
        raise AssertionError(f"missing release step: {name}")
    return at


def dispatch_guards():
    guard = need("Require the matching dispatch tag")
    checkout = need("uses: actions/checkout")
    assert guard < checkout < need("Require checkout of the dispatched commit") < need("Install the pinned Rust")
    assert TEXT.count("TAG:") == 1 and "TAG: ${{ inputs.tag }}" in TEXT
    assert "ref: ${{ github.ref }}" in TEXT
    assert '"$GITHUB_SHA^{commit}"' in TEXT and '"refs/tags/$TAG^{commit}"' in TEXT
    script = dedent(TEXT[guard:checkout].split("run: |\n", 1)[1].split("      - ")[0])
    for tag, ref, ok in [
        ("v1.2.3", "refs/tags/v1.2.3", True),
        ("v1.2.3", "refs/heads/v1.2.3", False),
        ("v1.2.3", "refs/tags/v1.2.4", False),
        ("v1x2x3", "refs/tags/v1x2x3", False),
        ("v1.2.3\n", "refs/tags/v1.2.3\n", False),
        ("", "refs/tags/", False),
    ]:
        result = subprocess.run(["bash", "-c", script], env={"TAG": tag, "GITHUB_REF": ref})
        assert (result.returncode == 0) == ok, (tag, ref)
    print("release dispatch: matching tag accepted, 5 invalid references rejected")


def download_checks():
    names = [
        "aurora-kernel-v1.2.3-aarch64.elf",
        "aurora-v1.2.3-qemu-aarch64.tar.gz",
        "aurora-v1.2.3-raspi4b-selftest.img",
        "aurora-v1.2.3-sbom.cdx.json",
    ]

    def populate(directory, data=b"test"):
        manifest = b""
        for name in names:
            content = data + name.encode()
            (directory / name).write_bytes(content)
            manifest += f"{sha256(content).hexdigest()}  {name}\n".encode()
        (directory / "SHA256SUMS").write_bytes(manifest)
        return sha256(manifest).hexdigest()

    with TemporaryDirectory() as root:
        local, remote = Path(root) / "dist", Path(root) / "download"
        local.mkdir()
        remote.mkdir()
        expected = populate(local)
        populate(remote)

        def check(ok):
            args = [sys.executable, ROOT / "scripts/verify-release-assets.py", "v1.2.3", local, remote]
            result = subprocess.run(args, capture_output=True, text=True)
            assert result.returncode == (0 if ok else 1), result.stderr
            if ok:
                assert result.stdout.strip() == expected

        check(True)
        for name in [*names, "SHA256SUMS"]:
            (remote / name).write_bytes(b"changed")
            check(False)
            populate(remote)
        populate(remote, b"different but consistent")
        check(False)
        populate(remote)
        (remote / "extra").touch()
        check(False)
        (remote / "extra").unlink()
        (remote / names[0]).unlink()
        check(False)
        (remote / names[0]).symlink_to(local / names[0])
        check(False)
    print("release downloads: exact copy accepted, 9 invalid asset sets rejected")


def other_workflows():
    workflows = ROOT / ".github/workflows"
    container = (workflows / "container.yml").read_text().split("\n  smoke:\n", 1)[1]
    for marker in ("arch: arm64, runner: ubuntu-24.04-arm", "arch: amd64, runner: ubuntu-24.04",
                   "runs-on: ${{ matrix.runner }}", "PLATFORM: linux/${{ matrix.arch }}",
                   "platforms: ${{ env.PLATFORM }}", "needs.build.outputs.digest",
                   'docker pull --platform "$PLATFORM" "$image"', "'{{.Os}}/{{.Architecture}}'",
                   'docker run --platform "$PLATFORM"', "-> 42", "powering off"):
        assert marker in container, marker
    cross = (workflows / "cross-host.yml").read_text()
    assert "runs-on: ubuntu-24.04-arm\n" in cross and "runs-on: ubuntu-24.04\n" in cross
    assert cross.count("./scripts/check-reproducible-release.sh") == 2
    assert "needs.x86.outputs.fingerprint" in cross
    assert '[[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]]' in cross
    assert 'grep -Fx "fingerprint=$EXPECTED"' in cross
    pin = next(line for line in TEXT.splitlines() if line.startswith("  RUST_TOOLCHAIN:"))
    assert pin in cross
    print("release workflow policy: native smoke and cross-host comparison configured")


def disambiguator():
    import runpy
    normalize = runpy.run_path(str(ROOT / "scripts/release-rustc.py"))["normalize"]
    kernel = ["rustc", "--crate-name", "aurora_kernel", "--crate-type", "bin"]
    for suffix in ("one", "two"):
        assert normalize(kernel + ["-C", "metadata=" + suffix]) == kernel + ["-C", "metadata=aurora_kernel"]
    assert normalize(["rustc", "-vV"]) == ["rustc", "-vV"]
    for flags in ([], ["--extern", "extra", "-C", "metadata=a"], ["-C", "metadata=a"] * 2):
        try:
            normalize(kernel + flags)
        except SystemExit:
            continue
        raise AssertionError("unexpected release compiler flags")
    print("release metadata: two host identities normalized, three unsupported forms rejected")


def main() -> None:
    disambiguator()
    dispatch_guards()
    download_checks()
    other_workflows()
    dispatch, jobs = need("workflow_dispatch:"), need("\njobs:\n")
    trigger = TEXT[:jobs]
    assert "  release:" not in trigger, "release workflow must not listen for release: published"
    assert "inputs.tag" in trigger, "manual dispatch must name the tag input"

    draft, build = need("Require an existing draft release"), need("Build the default release artifact")
    attest, attach = need("Attest the release files with GitHub OIDC"), need("Attach artifacts to the draft")
    verify, publish = need("Verify the draft has exactly the five release assets"), need("Publish the immutable release")
    assert dispatch < jobs <= draft < build < attest < attach < verify < publish
    assert "workflow_dispatch" in TEXT[:jobs]

    initial = TEXT[draft:build]
    for token in ("gh release view", "isDraft", 'test "$draft" = "true"'):
        assert token in initial, "initial draft check is missing its guard"
    attach_step = TEXT[attach:verify]
    assert "gh release view" in attach_step and "isDraft" in attach_step, (
        "attach step must re-check isDraft after the build window"
    )
    assert 'test "$draft" = "true"' in attach_step, "attach re-check must fail closed"
    verify_step = TEXT[verify:publish]
    assert "gh release view" in verify_step and "isDraft" in verify_step, (
        "verification step must confirm the release is still a draft"
    )

    download = need('gh release download "$TAG" --dir "$downloaded"')
    compare = need('python3 scripts/verify-release-assets.py "$TAG" dist "$downloaded"')
    assert verify < download < compare < publish
    for step in (attach_step, verify_step):
        assert 'git fetch --no-tags origin "refs/tags/$TAG"' in step
        assert "FETCH_HEAD^{commit}" in step
    before_attach, after_attach = TEXT[:attach], TEXT[attach:verify]
    assert "--clobber" not in before_attach, "--clobber must only be used for draft uploads"
    assert after_attach.count("--clobber") == 1, "exactly one draft-clobber upload is allowed"
    tail = TEXT[publish:]
    for forbidden in ("gh release upload", "--clobber", "repos/", "assets"):
        assert forbidden not in tail, f"no release mutation after publish: {forbidden}"
    assert 'gh release edit "$TAG" --draft=false' in tail, "publish must be the draft=false edit"
    print("release workflow policy: all cases passed")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as exc:
        print(f"release workflow policy: FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
