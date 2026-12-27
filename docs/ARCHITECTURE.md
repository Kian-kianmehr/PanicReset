# Architecture

## Scope

PanicReset 0.2.0 is a user-space Python library and CLI. Its trusted computing base is the Python runtime, `argon2-cffi`, `cryptography`, the Linux kernel/filesystem, the current user account, and the application files. The code does not execute privileged commands or edit system authentication configuration.

## Components

- `auth.py`: enrollment, dual Argon2id verification, password changes, lockout metadata, and the emergency state transition.
- `crypto.py`: Argon2id derivation and AES-256-GCM key wrapping / authenticated encryption.
- `vault.py`: caller-facing byte API that only obtains the vault key after a normal authentication.
- `fileio.py`: bounded file-level encryption/decryption; reads private regular files and creates new output files without replacement.
- `state.py`: explicit accepted/rejected/emergency state values.
- `secureio.py`: no-follow directory traversal, owner/mode/link-count checks, atomic replacement and no-overwrite creation, `fsync`, and cross-process locking.
- `logger.py`: structured event logging with a fixed event allowlist and no credential outcome or role.
- `distro.py`: read-only parser for `/etc/os-release`.
- `host.py`: read-only observations of candidate package managers, systemd, display-manager service links, existing PAM files, `cryptsetup`, and boot paths. These hints never trigger system changes.
- `main.py`: interactive CLI; passwords are never command-line arguments. `encrypt` and `decrypt` operate on individual private files and never delete the source.

## Enrollment and key lifecycle

1. Enrollment requires distinct normal and duress passphrases, each at least 12 characters.
2. Each passphrase is stored only as an Argon2id PHC hash.
3. A random 256-bit vault key is generated.
4. The vault key is wrapped with AES-256-GCM. The wrapping key is derived from the normal passphrase using Argon2id with a fresh 16-byte salt. The credential record stores the nonce, salt, and wrapped key, not the unwrapped vault key.
5. Vault operations verify both credential hashes under the configuration lock. Only a normal credential in `ready` state unwraps the vault key.
6. A duress credential causes one atomic configuration replacement: state becomes `emergency` and the wrapped-key fields become null. The directory is fsynced after rename. Future library unlocks fail closed.

The state transition is one file replacement to avoid an intermediate configuration in which the emergency flag and key envelope can disagree. Before replacement completes, the old ready configuration may remain. After successful replacement and directory `fsync`, the new state is intended to survive ordinary process termination and filesystem crash recovery, subject to the filesystem and storage hardware honoring durability semantics.

## Ciphertext format

Vault byte strings are encoded as a four-byte format marker (`PRV1`), a fresh 96-bit nonce, then AES-256-GCM ciphertext and authentication tag. The marker, nonce, and caller-supplied associated data are authenticated. Applications should bind stable object identifiers (not mutable filenames alone) as associated data.

## Concurrency and filesystem behavior

Credential operations use an advisory `flock` on a private lock file. Credential replacements use a temporary file in the same directory, `fsync` the file, rename atomically, then `fsync` the containing directory. Paths are walked from `/` with `O_NOFOLLOW`; final files are opened with `O_NOFOLLOW` and checked for type, owner, and permissions.

File encryption reads at most 256 MiB into memory. Output creation writes and fsyncs a same-directory temporary file, links it to the destination only if that name does not already exist, removes the temporary name, and fsyncs the directory. Existing output paths are never replaced. These checks reduce symlink and partial-write hazards. They do not defend against a malicious same-UID process racing the application, root, kernel compromise, malicious filesystems, or storage hardware that violates flush guarantees.

## Emergency-state semantics

`emergency` means PanicReset has removed the active wrapped-key envelope from the current credential file and its own vault API will no longer return the key. It does not imply that ciphertext is physically erased or that all copies of the key have disappeared. Existing processes may have key material in memory; prior config backups can contain the envelope; application binaries can be modified; and root can bypass this process-level gate.

No full-device wipe, `cryptsetup` command, partition-table edit, bootloader change, or PAM hook is implemented.

## Future integration gates

Before a privileged or PAM integration is considered, it needs a separate reviewed design for authentication ordering, `authselect`/PAM stack management, display-manager coverage, state storage accessible before user sessions, rollback, recovery, rate limiting, service failure behavior, and test coverage on each target distribution. Such a component must be optional, fail closed without locking out normal system administration, and must never mutate host authentication files without explicit backup and transactional rollback.
