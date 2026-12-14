# Releasing zipherd

Releases are driven by `version` in `Cargo.toml`. When a commit that changes
it lands on `main` and CI passes on that commit, the
[Release workflow](.github/workflows/release.yml) publishes `vX.Y.Z`:

- Linux x86_64 and aarch64 tarballs, built from that commit on Ubuntu 22.04
  (glibc 2.35 or newer), each holding the binary, `zipherd.rev`, the
  licences, README, CHANGELOG and the systemd files;
- `install.sh` and `SHA256SUMS` covering all of them;
- build provenance attestations for the tarballs and `install.sh`
  (`gh attestation verify <file> --repo atmospherelabs-dev/zipher-server`);
- release notes from the version's `CHANGELOG.md` section, or notes
  generated from the merged pull requests when there is none;
- the container image `ghcr.io/atmospherelabs-dev/zipherd:X.Y.Z` (plus
  `:X.Y` and `:latest` for a regular release), with its own attestation.

Publishing the release creates the tag on that exact commit. Nothing is
released from a pull request, from another branch, or from a commit whose CI
failed, and nothing that exists is changed: the workflow stops if the tag,
the release or the image tag already exists, and it refuses a version that
is not newer than the latest release.

## Repository settings (once)

- **Environment `release`** (Settings → Environments; the publish job
  creates it on first use): set its deployment branches to `main` only, and
  optionally add required reviewers so each release waits for an approval.
- **Tag ruleset** (Settings → Rules → Rulesets → New tag ruleset) for
  `v*`: restrict updates and deletions, so a published tag cannot be moved
  or removed. Leave creation allowed: publishing the release creates it.
- **Immutable releases** (Settings → General → Releases): once published, a
  release's assets and tag cannot change.
- **Branch protection on `main`**: pull requests and the CI checks `check`
  and `packaging` required, since every commit there can become a release.
- After the first release, make the `zipherd` container package public
  (the organization's Packages → zipherd → Package settings).

## Cut a release

1. On a branch, set `version` in `Cargo.toml` and run `cargo check` so
   `Cargo.lock` follows.
2. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`
   and start a new empty `## [Unreleased]` above it. The section's body
   becomes the release notes.
3. Open a pull request, get it reviewed, and merge it once CI is green.
4. CI runs again on `main`; when it passes, the Release workflow runs.
   Follow it under Actions → Release. It takes as long as a release build
   of both architectures.

A version with a suffix (`X.Y.Z-rc.1`) is published as a pre-release: not
marked latest, not picked by `install.sh` without `--version`, and its image
gets only the `:X.Y.Z-rc.1` tag.

Commits that do not change the version release nothing.

## When it does not publish

- **CI failed on the version bump commit** and passed after a fix on a later
  commit: run Actions → Release → Run workflow on `main`. It releases main's
  head if CI passed on it and its version has no release yet.
- **A transient failure in the workflow** (runner, network): re-run the
  failed jobs. If it stopped after creating a draft release, delete that
  draft first (Releases → the draft → Delete); a draft has no tag.
- **Only the image job failed:** re-run it; the release is already out and
  the job reuses the same binaries. The image builds reproducibly, so if an
  earlier attempt pushed it but failed to attest it, the re-run checks the
  pushed digest is the one it builds and attests it; any other image under
  the tag stops the job.

## Hotfix

Fixes go through `main` like any change: branch from `main`, fix, bump the
patch version (`X.Y.Z+1`) and add a changelog section, open a pull request
and merge it. When `main` already holds unreleased changes you do not want
to ship yet, revert or hold them back on `main` first (or keep them off
`main` until the hotfix is out); releases are made from `main` only.

## Never

- Push, move or delete a `v*` tag by hand, or edit a published release's
  assets. A bad release gets a new version that fixes it.
- Build a release locally and upload it.
