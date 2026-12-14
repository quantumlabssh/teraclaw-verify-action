# TeraClaw verify action

> **Not released for production.** The only published tag is `v0.1.0`, and it
> is a **staging** identity. `v0.1.1` does not exist yet. Do not point a
> production branch-protection check at this action until the hardening branch
> is merged, a runner for the release commit is downloadable through the licence
> gate, the identity is flipped to production, and the tag is created once.
> Tags are immutable under the repository ruleset.

Public reusable Level 2 runner for TeraClaw merge-queue receipts.

This repository is intentionally small. The caller supplies the pinned runner
SHA-256, architecture, signer identity, R2 download host, and a `license:ci`
dashboard key. Each run exchanges the key for a fresh signed v2 CI license and
short-lived presigned runner URLs, verifies the runner bundle, runs the
verifier **in a job with no GitHub token and no `checks: write`**, then verifies
the signed receipt in a second job and posts the GitHub check from that receipt.

## Caller contract (staging only)

> Do **not** pin `v0.1.0` in a production branch-protection check. Use the
> release tag that exists after the hardened workflow has one real
> end-to-end run; this example uses a placeholder until then.

```yaml
on: [merge_group, pull_request]
jobs:
  verify:
    permissions:
      contents: read
      checks: write
    uses: quantumlabssh/teraclaw-verify-action/.github/workflows/verify.yml@<release tag, e.g. v0.1.1>
    with:
      head_sha: ${{ github.event.merge_group.head_sha || github.sha }}
      base_ref: ${{ github.event.merge_group.base_ref || format('refs/heads/{0}', github.event.pull_request.base.ref) }}
      base_sha: ${{ github.event.merge_group.base_sha || github.event.pull_request.base.sha }}
      scope: ${{ github.event.merge_group.head_sha && 'merge_group' || 'pr_merge' }}
      repository_id: ${{ github.event.repository.id }}
      runner_sha256: <published sha256>
      runner_arch: x86_64
      runner_download_host: <account>.r2.cloudflarestorage.com
      runner_source_commit: <private repo commit recorded at release>
      runner_signer_workflow: quantumlabssh/teraclaw/.github/workflows/release-verify-runner.yml@<full release ref, e.g. refs/heads/main or refs/tags/v0.9.16>
      runner_source_repository_id: <private repo numeric id>
      workflow_tag: <release tag, e.g. v0.1.1>
      receipt_public_key_b64: <pinned Ed25519 public key, base64>
    secrets:
      TERACLAW_LICENSE_CI_KEY: ${{ secrets.TERACLAW_LICENSE_CI_KEY }}
      TERACLAW_RECEIPT_SIGNING_KEY_B64: ${{ secrets.TERACLAW_RECEIPT_SIGNING_KEY_B64 }}
```

Generate one receipt keypair per caller repository and keep the halves
paired (the private half as the secret above, never in the workflow file;
the public half as the input):

```bash
python3 - <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
key = Ed25519PrivateKey.generate()
print("secret  TERACLAW_RECEIPT_SIGNING_KEY_B64 =", base64.b64encode(key.private_bytes_raw()).decode())
print("input   receipt_public_key_b64 =", base64.b64encode(key.public_key().public_bytes_raw()).decode())
PY
```

Treat the private half as disposable: rotate it (and the pinned public
input together) if a verify job is ever suspected compromised.

Key custody in the verify job: the key is materialized as the raw 32-byte
seed at `TERACLAW_INSTANCE_KEY_PATH` (the format the engine's
`security.keyring_client` loader consumes) in its own root-only directory
(0600 file, 0700 directory), separate from the data directory. The data
directory is root-owned but 0711 (traversable, not listable) because the
scratch trees live there and dropped checks open absolute paths inside it —
the key's own directory, not the data directory's mode, protects the key.
The verifier process runs as root via `sudo` (with the runner `PATH`
passed through explicitly, since sudo otherwise substitutes
`secure_path`) so it alone can sign, and every setup/check subprocess
drops to the unprivileged `tverify` user (`TERACLAW_VERIFY_DROP_USER`,
Linux-only, fail‑closed in the engine; `user=`/`group=` spawn kwargs, no
`preexec_fn`) — code under test runs as a different uid and cannot read
the key to forge a receipt. After each check the engine kills any
remaining `tverify` processes, and the prepared-tree pool is disabled
while dropping privileges (a pooled `.git` written by checks could plant
a git filter driver for the root engine's pool `git status`). This
requires a runner built with drop‑user support; the workflow probes
`run --help` for `TERACLAW_VERIFY_DROP_USER` and refuses older runners
rather than running checks as root. An advisory probe step reports
whether `tverify` can execute the runner's toolchains (`python3`,
`node`, `pnpm`, `cargo`, …) — confirm it is clean on the rehearsal run.
Residual: the root engine process parses untrusted tree metadata
(policy, lockfiles) — that surface is trusted‑code‑review scope, not
something key custody can fix.

Create the key in the TeraClaw account console: **Settings → License →
CI credential** (Complete plan only). The key has the `license:ci` scope, is
bound to the account, and can be revoked without rotating the runner.

## Trust rules

- The reusable workflow repo must be public, or private in the same
  organization/enterprise with access granted.
- Pin the caller to a tag and publish the workflow commit for that tag. The
  verifier requires the certificate `job_workflow_sha`, not just the tag.
  `workflow_tag` is a caller input; it is not the trust anchor, so never point
  a caller at `@main`.
- The `license:ci` key is exposed only to the exchange step. The verifier
  process receives the resulting signed license file and never the key or the
  GitHub token. The verifier job has `contents: read` only; `checks: write`
  lives in the post-check job.
- The runner tarball is hash-checked and its Sigstore bundle is verified before
  execution. A wrong hash or an unexpected signer refuses to run.
- The runner and bundle are served from a private bucket through short-lived
  presigned URLs returned by the license exchange. The download host must end
  in `.r2.cloudflarestorage.com`; the release replaces that suffix check with
  the exact account host. Redirects are refused.
- The `license:ci` key is exchanged for a signed `kind: ci` document bound to
  the caller's numeric `repository_id`. A missing, expired, revoked, or
  wrong-repository license posts `action_required` and fails the job.
- The check run is built from the signed receipt, not from a workspace file.
  `post-check` verifies the DSSE signature against the pinned
  `receipt_public_key_b64` — never against the key embedded in the receipt
  envelope, which anyone able to write `receipt.json` could mint — and the
  in-toto types, requires the receipt subject `gitCommit` to equal the
  event's head SHA and the receipt to be bound to this `repository` /
  numeric `repository_id`, and derives the conclusion from
  `predicate.assurance`. Only `verified` is `success`; `weak`, `capped`,
  and `accepted` are `action_required`; `failed` is `failure`. A missing
  receipt is `action_required`, never `neutral`. A workspace `check.json`
  is ignored.
- The action does not cache a license across runs. A teraclaw.org outage fails
  the run instead of reusing an old document.

## What the privilege drop means for your policy

Checks run as the unprivileged `tverify` user, not the runner user:

- **No service can outlive its step.** After every setup/check step the engine
  kills any remaining `tverify` processes. A setup step that starts a server
  in the background (`npm start &`) will **not** still be running for later
  HTTP checks — run the server and its probe inside one check command, or
  use a check type that starts what it needs.
- **No Docker.** `tverify` is deliberately not in the `docker` group, so
  checks that need a Docker daemon will fail.
- **Home is a scratch home**, not the runner user's: tools that cache under
  `$HOME/.cargo` / `$HOME/.cache` start cold per run (the runner `PATH` is
  passed through, so toolcache binaries still resolve if traversable).

## Self-hosted runners

This workflow mutates the host: it creates the `tverify` system user,
`chown`s the signing/data directories to root, and `chmod 711`s the job
user's home directory for traversal. That is fine on ephemeral
GitHub-hosted runners. On a persistent self-hosted runner these changes
stay after the job — use a dedicated/isolated runner is therefore
recommended (the workflow still assumes passwordless `sudo` and
`useradd`).

## Rehearsal checklist (first run on a rebuilt runner)

The drop path, directory traversal, and toolchain access need one real
Linux run to confirm:

- The advisory probe step prints no `::warning::tverify cannot execute …`
  lines for the tools your policy uses.
- A policy check that opens an absolute path under the data directory
  (e.g. `test -r "$TERACLAW_DATA_DIR/verify/…"`-style paths the tools
  construct internally) passes — pytest/node/pnpm/cargo all do this.
- The receipt posts `success` with the pinned key, i.e. signing worked
  with checks running as `tverify`.

## Staging — not released

`quantumlabssh/teraclaw-verify-action` has **no production identity** yet. The
only tag is `v0.1.0`, and its entry in the private engine's
`verify_action_identities.json` is `environment: staging`. Production receipt
verification refuses it. Do not use it as a required check.

Release order (owner-controlled):

1. Merge the hardening branch.
2. Build and sign a runner for the release commit; make it downloadable through
   the licence gate.
3. Append the emitted `runner-signer-*.json` to the engine's `runner_signers`
   list and pin the source commit + SHA-256.
4. Update the identity to the exact workflow commit and `environment:
   production`.
5. Create `v0.1.1` **once**, after all of the above. Never move or delete it.

Do not accept an arbitrary `v*` tag without a matching signer record.
