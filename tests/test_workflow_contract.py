"""Structural contracts for the reusable verify workflow.

These are text assertions on purpose: the workflow is the shipped artifact and
there is no runtime here without a licensed runner and a real repo.
"""

from __future__ import annotations

import pytest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "verify.yml"


def _text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def test_readme_caller_example_is_valid_yaml():
    import re

    yaml = pytest.importorskip("yaml")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```yaml\n(.*?)```", readme, re.DOTALL)
    assert blocks, "README must carry a caller-contract YAML example"
    for block in blocks:
        doc = yaml.safe_load(block)
        assert isinstance(doc, dict)
        # PyYAML (YAML 1.1) reads the `on:` key as boolean True; GitHub's
        # parser reads it as the string "on". Accept either, at top level.
        assert ("on" in doc) or (True in doc), "example must declare triggers at the top level"
        assert "jobs" in doc and "verify" in doc["jobs"]
        job = doc["jobs"]["verify"]
        assert "on" not in job and True not in job, "triggers do not belong inside the job"


def test_fork_pull_requests_are_refused_before_checkout():
    text = _text()
    guard = text.index("Refuse fork pull requests")
    checkout = text.index("Check out the verify action")
    assert guard < checkout
    assert "github.event.pull_request.head.repo.full_name != github.repository" in text


def test_license_key_stays_in_the_exchange_step():
    import re

    text = _text()
    # A job-level env entry (6-space indent) would hand the key to every step,
    # including the verifier.
    assert not re.search(r"^ {6}LICENSE_CI_KEY:", text, re.MULTILINE)
    assert text.count("LICENSE_CI_KEY: ${{ secrets.TERACLAW_LICENSE_CI_KEY }}") == 2
    # The verifier step inherits only the license file, not the key.
    verify = text.split("Run the verifier", 1)[1].split("Upload the receipt", 1)[0]
    assert "LICENSE_CI_KEY" not in verify


def test_the_verifier_never_receives_a_github_token():
    text = _text()
    verify = text.split("Run the verifier", 1)[1].split("Upload the receipt", 1)[0]
    assert "GITHUB_TOKEN" not in verify


def test_write_token_is_scoped_to_the_post_job():
    text = _text()
    head, post = text.split("post-check:", 1)
    assert "checks: write" not in head
    assert "checks: write" in post


def test_the_check_is_derived_from_the_signed_receipt():
    text = _text()
    post = text.split("post-check:", 1)[1]
    assert "--receipt" in post
    assert "--head-sha" in post
    # The receipt signature anchors on the pinned caller key, never on the
    # key embedded in the (attacker-writable) receipt envelope.
    assert "--trusted-public-key" in post
    assert "receipt_public_key_b64" in text
    assert "TERACLAW_RECEIPT_SIGNING_KEY_B64" in text
    assert "pinned trusted key" in (ROOT / "post_check.py").read_text(encoding="utf-8")
    # A workspace check.json must never be the source of the check.
    assert "check.json" not in post
    script = (ROOT / "post_check.py").read_text(encoding="utf-8")
    assert "--file" not in script
    assert "not the event head" in script


def test_signing_key_is_raw_bytes_and_checks_drop_privileges():
    text = _text()
    # The engine loader (security.keyring_client) reads the raw 32-byte seed
    # straight from TERACLAW_INSTANCE_KEY_PATH. A JSON identity document
    # there silently breaks signing (loader returns None).
    materialize = text.split("Materialize receipt signing key", 1)[1].split(
        "Run the verifier", 1
    )[0]
    assert "write_bytes(raw)" in materialize
    assert "install_id" not in materialize
    # Key custody: root-owned 0600 file ALONE in its own 0700 directory;
    # verifier runs via sudo as root with checks dropped to tverify. The
    # data dir (scratch trees) stays traversable (0711) so dropped checks
    # can open absolute paths — the key's own dir is the protection.
    assert "sudo chown -R root:root" in materialize
    assert "useradd" in materialize and "tverify" in materialize
    assert "TERACLAW_VERIFY_DROP_USER=tverify" in text
    assert "teraclaw-signing/instance_key" in text
    assert 'sudo chmod 711 "$TERACLAW_DATA_DIR"' in materialize
    assert 'sudo chmod 700 "$(dirname "$TERACLAW_INSTANCE_KEY_PATH")"' in materialize
    # sudo would replace PATH with secure_path; the runner PATH (toolcache
    # dirs from setup actions) must be passed through explicitly.
    assert 'sudo env PATH="$PATH"' in text
    assert "Probe dropped-user tool access (advisory)" in text
    # Old runners must be refused, not silently run checks as root.
    assert "Require privilege-dropping runner" in text


def test_license_exchange_keeps_secrets_out_of_the_workspace():
    text = _text()
    exchange = text.split("Exchange the CI key for a signed license", 1)[1].split(
        "Check out the code under test", 1
    )[0]
    # The exchange response (license + presigned runner URLs) must not land
    # in the workspace at default umask where dropped checks could read it.
    assert "-o response.json" not in exchange
    assert "mktemp" in exchange
    assert 'trap \'rm -f "$response_file"\' EXIT' in exchange
    assert "> license.json" not in exchange
    assert 'teraclaw-signing/license.json' in exchange
    assert 'chmod 600 "$RUNNER_TEMP/teraclaw-signing/license.json"' in exchange
    # The verifier reads the license from the root-only signing directory.
    assert '--license-file "$RUNNER_TEMP/teraclaw-signing/license.json"' in text


def test_runner_download_host_is_restricted():
    text = _text()
    assert "*.r2.cloudflarestorage.com" in text
    assert "runner_download_host must be an R2 storage host" in text


def test_workflow_metadata_never_uses_pull_request_target():
    assert "pull_request_target" not in _text()


def test_actions_are_pinned_to_full_commit_shas():
    import re

    for ref in re.findall(r"uses:\s*(\S+)", _text()):
        if ref.startswith("./"):
            continue
        assert re.search(r"@[0-9a-f]{40}$", ref), f"unpinned action: {ref}"
