# Changelog

Notable changes to zipherd. A release's notes on GitHub are its section here
(see [RELEASING.md](RELEASING.md)); versions follow [Semantic
Versioning](https://semver.org/).

## [Unreleased]

### Added

- Versioned releases: Linux x86_64 and aarch64 tarballs with SHA256SUMS and
  build provenance attestations, published when a version bump merges to
  `main`.
- `install.sh`, a hardened systemd unit (`contrib/systemd/`) and a container
  image (`contrib/docker/`, `ghcr.io/atmospherelabs-dev/zipherd`).
