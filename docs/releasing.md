# Releasing (issues #43 and #44)

Releases are published to PyPI by GitHub Actions ([`release.yml`](../.github/workflows/release.yml))
with [trusted publishing](https://docs.pypi.org/trusted-publishers/): PyPI trusts this
repository's workflow directly, so no API token is stored anywhere.

The workflow builds the package once, checks it with `twine check --strict`, installs the
wheel on Windows, macOS and Linux (Python 3.11 and the latest) and runs it there, and only
then publishes:

| How it starts | Where it publishes |
|---|---|
| Actions > Release > Run workflow | [TestPyPI](https://test.pypi.org/p/zero-token-guard), to try it |
| Publishing a GitHub release with a tag `vX.Y.Z` | [PyPI](https://pypi.org/p/zero-token-guard). The tag must match the package version. |

## One-time setup (done by the repository owner)

1. **PyPI.** Sign in at <https://pypi.org>, open *Your account > Publishing*, and add a
   *pending publisher*:
   - PyPI project name: `zero-token-guard`
   - Owner: `1Paul2`
   - Repository name: `zero-token-guard`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
2. **TestPyPI.** The same at <https://test.pypi.org> (it is a separate account), with the
   environment name `testpypi`.
3. **GitHub.** In the repository, open *Settings > Environments* and create two
   environments, `pypi` and `testpypi`. For `pypi`, add yourself under *Required reviewers*:
   then a release waits for your approval before anything is published. Do not limit
   `testpypi` to `main` under *Deployment branches*: pre-releases are published from a
   `release/...` branch (allow `release/*` if you limit it).

A pending publisher becomes a normal one after the first upload. Nothing else needs a secret.

## Trying a version on TestPyPI

TestPyPI, like PyPI, accepts each version only once. Use a pre-release version that has not
been uploaded yet, such as `0.1.0rc1`.

The pre-release version lives only on a branch, so `main` and `dev` keep the real version.
Trusted publishing checks the repository, the workflow file and the environment, not the
branch, so a run from any branch can publish to TestPyPI.

1. Make a branch `release/<version>` from `dev` that only sets `__version__` in
   `src/zero_token_guard/__init__.py`, and push it. Do not merge it.
   (`release/0.1.0rc1` is ready for the first release.)
2. Run *Actions > Release > Run workflow*, with that branch under *Use workflow from*.
3. Install it from TestPyPI on each system. The package has no dependencies, so TestPyPI is
   the only index needed:

   ```bash
   pip install --index-url https://test.pypi.org/simple/ zero-token-guard==0.1.0rc1
   zero-token-guard --version
   zero-token-guard doctor
   ```

## Publishing a release

1. In a pull request to `dev`:
   - set `__version__` in `src/zero_token_guard/__init__.py` (for example `0.1.0`);
   - add the version to [`CHANGELOG.md`](../CHANGELOG.md), with the date.
2. Merge `dev` into `main` with a pull request, as usual.
3. Create the release from `main`, with the tag `v` + the version and the changelog section
   as its notes:

   ```bash
   gh release create v0.1.0 --target main --title "v0.1.0" --notes-file notes.md
   ```

4. The workflow publishes it to PyPI (after your approval, if the `pypi` environment
   requires it). Then check on Windows, macOS and Linux:

   ```bash
   pip install zero-token-guard
   zero-token-guard --version
   ```

A version can never be uploaded twice to PyPI, even after it is deleted. If something is
wrong, fix it and release the next version (`0.1.1`).

## Known limits

- The PyPI page shows `README.md`. Its relative links (`docs/rules.md`) and the demo image
  only work on GitHub; on PyPI, the *Homepage* link in the sidebar leads to the repository.
