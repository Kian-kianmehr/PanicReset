# Security policy

## Reporting a vulnerability

Please do not disclose exploitable vulnerabilities, credentials, real sensitive data, or personal threat details in public issues. Use GitHub private vulnerability reporting for this repository when available, or contact the maintainer privately through the repository profile.

A useful report includes the affected commit or release, Python and distribution versions, the relevant configuration (with secrets removed), reproducible steps using disposable test data, and an assessment of confidentiality, integrity, or availability impact.

## Scope

Security-sensitive areas include Argon2id configuration, key wrapping, emergency-state transitions, vault encryption, symlink-safe filesystem access, permission checks, atomic persistence, and audit logging.

PAM, display-manager, systemd, full-disk encryption, secure deletion, and distribution installation integration are not currently implemented. Reports should not assume those protections exist.

## Safe testing

Do not test destructive operations on a real host or with valuable data. This project intentionally contains no whole-disk destruction command. Use unit tests, disposable containers, and disposable VMs for system-level experiments.

## Security guarantees

PanicReset is experimental and has not undergone independent security review. Emergency-state activation removes the current wrapped vault-key envelope; it is not a guarantee of secure erasure, plausible deniability, or protection against root, same-UID process inspection, backups, snapshots, swap, or previously unlocked processes.
