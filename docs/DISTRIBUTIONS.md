# Distribution compatibility

## Status matrix

Distribution detection reads `/etc/os-release`. `panicreset.host.detect_host_facts()` additionally reports read-only observations about candidate package managers, systemd presence, a known display-manager service link, existing PAM files, `cryptsetup` availability, and known boot-configuration paths. These are presence checks only: they do not prove which authentication stack is active, whether a disk is encrypted, or whether the boot configuration is trustworthy. Detection does not imply package installation, PAM compatibility, or support.

| Distribution | Detection | Packaging metadata | Native package build / integration test | Support status |
|---|---|---|---|---|
| Arch Linux | Implemented | `PKGBUILD` | Pending local clean-build validation | Unsupported / unverified |
| Debian | Implemented | `debian/` | Not run | Unsupported / unverified |
| Ubuntu | Implemented | Debian metadata candidate | Not run | Unsupported / unverified |
| Fedora | Implemented | `rpm/panicreset.spec` | Not run | Unsupported / unverified |
| openSUSE | Implemented | Documentation only | Not run | Unsupported / unverified |
| Linux Mint | Implemented | Debian metadata candidate | Not run | Unsupported / unverified |

No distribution is currently supported. The project is not ready for system-wide installation.

## Packaging notes

- Arch: `PKGBUILD` now pins the exact upstream source commit used for version 0.2.0 rather than following the moving `master` branch. It uses a VCS source, for which makepkg's checksum is skipped; the immutable commit reference provides source revision pinning. This is still a packaging recipe awaiting a clean native Arch build, install test, and removal test.
- Debian: metadata uses `pybuild` and the PEP 517 backend. A native Debian build still needs to confirm the build-dependency names and test execution.
- Ubuntu and Linux Mint: Debian metadata is a starting point only; versions of Python, `dh-python`, and dependency packages vary by release.
- Fedora: the RPM spec uses Fedora's Python pyproject macros and assumes a version tag exists. No native build has been verified.
- openSUSE: no spec file or native build exists.

## Required validation before changing status

For each distribution and supported release: build in a clean VM or container from a pinned source revision; install; verify CLI and Python imports; inspect file ownership and modes; test upgrade, uninstall, and rollback; check package dependency resolution; run the test suite; and validate the actual PAM/display-manager stack if integration is ever added. A distro is supported only after the exact matrix is recorded with reproducible logs.
