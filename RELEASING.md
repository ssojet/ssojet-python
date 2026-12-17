# Releasing

Releases are published to [PyPI](https://pypi.org/project/ssojet/) by
`.github/workflows/release.yml` when a `v*` tag is pushed. Publishing uses
PyPI trusted publishing (OIDC); no API token is stored anywhere.

## One-time setup

1. **GitHub environment.** In this repository: Settings, Environments, New
   environment, name `pypi`. Optionally add required reviewers and limit it to
   tags matching `v*`.
2. **PyPI trusted publisher.** Signed in to PyPI as an owner, open
   Account settings, Publishing, "Add a new pending publisher" (the project
   does not exist yet; after the first release, manage it under the project's
   Publishing settings instead) and enter:

   | Field | Value |
   |---|---|
   | PyPI Project Name | `ssojet` |
   | Owner | `ssojet` |
   | Repository name | `ssojet-python` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

## Releasing a version

1. Set the version in `src/ssojet/_version.py` and update `CHANGELOG.md`, in a
   pull request. Merge it to `main`.
2. Tag the merged commit on `main` and push the tag:

   ```sh
   git checkout main && git pull
   git tag v0.1.0 && git push origin v0.1.0
   ```

The workflow fails without publishing if the tag (minus the `v`) differs from
the package version, or if the tests fail.
