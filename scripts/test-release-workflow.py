#!/usr/bin/env python3
"""Static policy checks for the manual immutable-release workflow.

These are intentionally text checks: the security property is step ordering,
which YAML shape alone cannot express. They run in the host CI job so a future
workflow edit cannot silently restore upload-after-publish or drop the draft
recheck before --clobber.
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / ".github" / "workflows" / "release.yml").read_text()


def need(name: str) -> int:
    at = TEXT.find(name)
    if at < 0:
        raise AssertionError(f"missing release step: {name}")
    return at


def main() -> None:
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
