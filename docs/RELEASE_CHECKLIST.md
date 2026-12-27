# Release validation checklist

This checklist is for a maintainer preparing a test release. Completing it does not constitute a security audit or prove suitability for safety-critical data.

## Source and metadata

- [ ] Confirm the release commit and tag point to the intended source tree.
- [ ] Confirm `pyproject.toml`, `src/panicreset/__init__.py`, README, and package metadata agree on the version.
- [ ] Build both sdist and wheel from a clean checkout.
- [ ] Run `twine check` against both artifacts.
- [ ] Install the wheel into a fresh virtual environment and test `panicreset --help`, `panicreset --version`, and all documented commands.
- [ ] Verify the source archive contains the required package files, license, and metadata.

## Functional tests

- [ ] Run the complete pytest suite.
- [ ] Test enrollment with disposable credentials and a temporary XDG config/data directory.
- [ ] Test normal and duress credential behavior only with disposable test data.
- [ ] Test file encryption/decryption round trips with disposable files.
- [ ] Test wrong passwords, corrupted ciphertext, corrupted configuration, symlinks, restrictive permissions, existing output paths, and interrupted writes.
- [ ] Verify that source files remain unchanged after encryption and that no output is overwritten.
- [ ] Verify that uninstalling the package leaves user data untouched.

- [ ] Verify credential-format v1-to-v2 migration with disposable test credentials.
- [ ] Verify persisted Argon2id wrapping parameters survive process restart and password change.

## Host and packaging validation

- [ ] Build the Arch package in a clean Arch VM using `makepkg -s`.
- [ ] Inspect package contents before installation with `bsdtar -tf ./*.pkg.tar.zst`.
- [ ] Install only inside a disposable VM and verify the installed command and dependencies.
- [ ] Remove the package and verify that user configuration and encrypted files remain.
- [ ] Do not claim Debian, Ubuntu, Fedora, openSUSE, or Mint support until each native build/install/upgrade/removal path is independently tested.

## Security boundary

- [ ] Do not connect this project to PAM, display-manager authentication, boot hooks, privileged system services, partition tools, or device-wide destructive operations.
- [ ] Do not use valuable or irreplaceable data for testing.
- [ ] Treat the emergency state as application-level key revocation, not guaranteed erasure.
- [ ] Obtain an independent security review before making safety-critical claims.

## Current release status

PanicReset 0.2.1 is an experimental user-space CLI and library. It is testable with disposable files and credentials, but it is not a complete login-integrated or full-device protection product. No Linux distribution is currently declared supported.
