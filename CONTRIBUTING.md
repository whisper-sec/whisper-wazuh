# Contributing to whisper-wazuh

Thanks for contributing! The integration is shipping — a per-alert enrichment connector,
an on-demand investigation CLI, and the install/release tooling. If you're new here, read
[docs/architecture.md](docs/architecture.md) for how it all fits together, then skim
[docs/whisper-to-wazuh-mapping.md](docs/whisper-to-wazuh-mapping.md) for the field-level detail.

## Branching model

We use a Git Flow style with two long-lived branches:

- **`main`** — release-only, always stable. Protected.
- **`develop`** — default integration branch; all feature work merges here first. Protected.

Day-to-day work happens on short-lived branches cut from `develop`:

```
develop ──┬─► feat/<short-name>   ─► PR ─► develop
          ├─► fix/<short-name>    ─► PR ─► develop
          └─► docs/<short-name>   ─► PR ─► develop
```

Releases flow `develop` → `main` via a PR.

Suggested branch prefixes: `feat/`, `fix/`, `docs/`, `chore/`, `refactor/`, `test/`.

## Workflow

1. Find or open an issue describing the change. Work is tracked under the
   [milestones](https://github.com/whisper-sec/whisper-wazuh/milestones).
2. Branch off `develop`: `git checkout develop && git pull && git checkout -b feat/my-change`.
3. Make focused commits (see commit style below).
4. Open a PR **targeting `develop`** (never push directly — protected branches reject it).
5. Resolve all review conversations; CI must be green (ruff lint + format, pytest on 3.10 and 3.12).
6. Squash or merge per the PR; delete the branch after merge.

## Branch protection (what to expect)

Both `main` and `develop` are protected:

- Direct pushes are rejected — changes must go through a pull request.
- Force-pushes and branch deletion are blocked.
- All review conversations must be resolved before merge.
- Stale approvals are dismissed when new commits are pushed.
- Neither `main` nor `develop` requires an approving review yet.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>: <short summary>

<optional body explaining the why>
```

Common types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`.

## Dev setup

The connector is **stdlib-only Python** (targets 3.10, the version Wazuh 4.14 ships) and
POSIX-sh install scripts — no runtime dependencies. You only need dev tooling to lint and test:

```bash
# the versions and files CI installs, checked by hash
pip install --require-hashes --only-binary :all: -r .github/requirements/requirements-lint.txt
pip install --require-hashes --only-binary :all: -r .github/requirements/requirements-test.txt
ruff check . && ruff format --check . && pytest -q
pytest tests/contract                  # optional: the live graph and MCP server, not part of CI
```

Run that before you open a PR — it's exactly what CI runs. `ruff` is configured in
[pyproject.toml](pyproject.toml) (py310, line length 110, single quotes).

To exercise the integration against a real stack, there's a single-node Wazuh (manager + indexer +
dashboard) under [`dev/`](dev/). `make help` lists every target; `make dev-up` brings the stack up
and `make dev-whisper-smoke` runs a quick connector check. See [dev/README.md](dev/README.md).

## Dependencies of the pipeline

Actions in `.github/workflows/` are pinned by commit, Python packages by hash and the images of the 4.x
dev stack by digest. Dependabot proposes updates every week. `.github/dependabot.yml` lists what it does
not cover. The head of each file in `.github/requirements/` has the command that writes it again.

After a new nfpm version in `release.yml`, build both packages and install them for real, the `.rpm` in
the Wazuh manager image and the `.deb` in a Debian or Ubuntu image.

## Releasing

Releases are tagged on `main`, as `vX.Y.Z`. The tag must match `CONNECTOR_VERSION` in
`integrations/whisper/whisper_client.py`, and its commit must be on `main`, or the release workflow
stops. The workflow builds the tarball, the `.deb` and the `.rpm`, signs a build attestation for each file
and creates the GitHub release.

## Code style

Match the surrounding code. Keep the connector dependency-free (stdlib only) so it runs on an
unmodified manager, and keep the shell scripts POSIX `sh` (they run under `dash`/`busybox`) — the
test suite parses them with `sh -n` to enforce it.

## Reporting issues

Open a GitHub issue with enough context to reproduce or act on it. Report a security problem
[privately](https://github.com/whisper-sec/whisper-wazuh/security/advisories/new), not in a public issue.

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).