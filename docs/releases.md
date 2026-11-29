# Versioning and releases

VulnFlow **1.0.0**, dated **2026-11-29**, is the first stable release and the complete feature baseline for the 1.x series. The frontend and backend share one product version. This version is independent of the `/api/v1` URL and database migration revision numbers.

Use `MAJOR.MINOR.PATCH`:

| Change | Example from 1.0.0 | Command |
|---|---|---|
| Bug fixes, security fixes, or a periodic maintenance batch with no new features | 1.0.1 | `make release BUMP=patch` |
| New features that preserve compatibility | 1.1.0 | `make release BUMP=minor` |
| Breaking changes requiring migration or changes to existing integrations | 2.0.0 | `make release BUMP=major` |

For periodic releases, choose the bump by the changes included: a monthly batch containing a new feature is a minor release. Time passing alone does not require a new version. Each release records its date in the changelog.

## Prepare a release

1. During development, add user-facing notes under `## [Unreleased]` in [CHANGELOG.md](../CHANGELOG.md), grouped under Added, Changed, Fixed, or Security as appropriate.
2. When the batch is ready, run `make release BUMP=minor` (or `patch` / `major`). Python 3.12+ is required. Without Make, run `python3 scripts/release.py minor` from the repository root. On Windows, `py -3 scripts/release.py minor` also works with Python 3.12+.
3. Review the diff. The command updates `backend/app/__init__.py`, `backend/pyproject.toml`, the project's entry in `backend/uv.lock`, and `frontend/package.json`. It moves the pending notes into a dated release and leaves an empty Unreleased section for future work. No dependencies are upgraded. Empty releases or inconsistent versions are refused.
4. Run `make version-check`, `python3 -m unittest discover -s scripts`, `make lint`, `make typecheck`, `make test`, and `cd frontend && pnpm build`. CI also checks version consistency and exercises the release tool.
5. Commit the reviewed release files, then add an annotated tag to that release commit, for example:

   ```bash
   git tag -a v1.1.0 -m "VulnFlow 1.1.0"
   git push origin main
   git push origin v1.1.0
   ```

   For the initial stable baseline, use `v1.0.0` after committing the baseline. Tags identify exact source snapshots; version preparation does not create commits, tags, pushes, or deployments.
6. Rebuild and deploy using the usual Docker or offline installation workflow. A running installation keeps its existing version until it is upgraded. The sidebar, sign-in page, and `/api/health` report the API version; `/api/v1/meta` and the development OpenAPI schema use the same value.

`backend/app/__init__.py` owns the runtime version, including backup manifests. Use the release command to update its packaging mirrors together. To check without modifying files, run `make version-check` or `python3 scripts/release.py --check`.
