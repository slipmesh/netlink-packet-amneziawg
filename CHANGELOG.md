# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and follows [Semantic Versioning](https://semver.org/).

## [0.2.1] - 2026-12-21

### Build system 🛠️

- Raise the minor version for a breaking change before 1.0 (#20)
- Update rust crate env_logger to 0.11.12 (#22)
- Update rust crate getrandom to 0.4.4 (#23)
- Update rust crate env_logger to 0.11.13 (#25)
- Update rust crate tokio to 1.54.2 (#26)
- Update pin-project-lite to 0.2.19 and serde to 1.0.230 (#29)
- Update rust crate tokio to 1.55.0 (#30)

### CI/CD ⚙️

- Open the release PR as the organisation's ci app (#18)
- Move the shared workflows to v4.0.2 (#21)
- Move the shared workflows to v4.0.3 (#24)
- Call the shared workflows from SvarogLab/.github v4.0.0 (#31)

### Changed 🔧

- Move the wire format tests into tests/ (#17)
- Emit the attributes shared with WireGuard through one arm (#28)

### Tests ✅

- Cover every parameter, peer flag, split dump and a working link on the module (#16)

## [0.2.0] - 2026-11-16

### Breaking changes 💥

- Give each range attribute one variant that holds a range (#14)

### Build system 🛠️

- Keep renovate from raising the minimum a consumer takes (#5)
- Update rust crate base64 to 0.23.1 (#4)
- Update rust crate futures to 0.3.34 (#7)
- Update rust crate nix to 0.31.3 (#9)
- Update rust crate tokio to 1.54.1 (#10)
- Update rust crate env_logger to 0.11.11 (#6)
- Update rust crate getrandom to 0.4.3 (#8)
- Update rust crate nix to 0.32.0 (#11)

### Miscellaneous 🧹

- Add the cargo-deny policy (#12)
- Put breaking changes in a changelog section of their own (#13)

## [0.1.0] - 2026-11-04

### Added ✨

- Build the amneziawg netlink packets on netlink-packet-wireguard (#1)

### CI/CD ⚙️

- Run the checks and release through the shared workflows (#2)

### Miscellaneous 🧹

- Initial commit
