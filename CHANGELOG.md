# Changelog

## 0.2.0 - 2026-12-28

- Replace the single-password prototype with distinct Argon2id normal and duress credentials.
- Add a random vault key wrapped by a key derived from the normal credential.
- Add an atomic emergency-state transition that removes the current wrapped-key envelope.
- Add AES-256-GCM byte encryption through an application-managed vault API.
- Add CLI file encryption/decryption for owner-private regular files, bounded to 256 MiB, with atomic no-overwrite output creation.
- Add private no-follow filesystem helpers, cross-process locking, atomic writes, and structured audit events.
- Add Linux distribution detection and initial Debian/RPM packaging metadata.
- Add security, architecture, threat-model, PAM, distribution, recovery, and contribution documentation.
- Add a no-overwrite atomic file-creation primitive and hard-link rejection for credential replacement.
- Explicitly leave PAM, automatic whole-home protection, secure erasure, device destruction, recovery bypass, and native distribution integration incomplete.

## 0.1.1 - 2026-12-27

- Local single-password Argon2id hashing and CLI management.
- Correct source package layout and add basic security regression tests.

## 0.1.0 - 2026-12-27

- Initial local password configuration prototype.
