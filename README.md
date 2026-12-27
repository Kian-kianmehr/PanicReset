# PanicReset

PanicReset is an experimental Linux command-line project for separate normal and duress credentials and an application-managed encrypted-data vault. It is being developed for people who may face coercive access to a computer, including journalists, activists, researchers, and people at risk of persecution.

**Security status: experimental; not ready to protect a user's safety-critical data.** The current release implements a local credential engine and a library API for data that an application explicitly encrypts through PanicReset. It does not integrate with PAM, a display manager, systemd, Linux disk encryption, or arbitrary home-directory files. Do not rely on it as a complete emergency-response mechanism.

## What is implemented

- Separate normal and duress password hashes using Argon2id.
- Both hashes are checked during each authentication attempt. Passwords are never accepted as command-line arguments and are not written to logs.
- A randomly generated 256-bit vault key, wrapped with AES-256-GCM using a key derived from the normal password with Argon2id. The wrapping KDF parameters are stored with the credential record, bounded on load, and retained across password changes; version-1 records are migrated using the original default parameters on their next write.
- A duress authentication atomically records an emergency state and removes the active wrapped-key envelope from the credential configuration. The normal credential can no longer unlock the application-managed vault after that transition.
- Authenticated encryption for byte strings explicitly passed to the `Vault` API.
- CLI file encryption and decryption for private, owner-owned input files up to 256 MiB; outputs are created with mode `0600` and are never overwritten.
- Owner-only configuration, key-envelope, lock, and audit-log files; no-follow path traversal checks; same-directory atomic replacement; file and directory `fsync`; cross-process credential locking; and bounded invalid-attempt backoff.
- Read-only distribution and host-integration-surface detection for package managers, systemd, display managers, PAM files, disk-encryption tooling, and boot paths.
- Unit tests for authentication, emergency transitions, vault encryption, symlinks, permissions, failed atomic writes, and concurrent calls.

The project intentionally does **not** implement full-device destruction, partition/bootloader modification, secure deletion, PAM authentication, automatic file migration, or a recovery bypass.

## Threat model

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). The design aims to prevent an ordinary application workflow from reopening data after a duress credential has been accepted. It does not defend against an attacker who already has root access, a same-UID process that can inspect application memory, modified application binaries, kernel compromise, backups of the pre-emergency credential file, snapshots, swap/hibernation copies, or forensic recovery of storage.

The emergency transition is **logical key revocation**: the active wrapped key is removed from the current configuration and future PanicReset vault unlocks fail closed. It is not a verified cryptographic erase of every copy. Ordinary file deletion does not guarantee secure erasure, particularly on SSDs, copy-on-write filesystems, snapshots, and cloud-backed storage.

## Installation

The Python package can be installed in a user-owned virtual environment:

```bash
python3 -m venv ~/.venvs/panicreset
~/.venvs/panicreset/bin/python -m pip install --upgrade pip
~/.venvs/panicreset/bin/python -m pip install .
~/.venvs/panicreset/bin/panicreset --help
```

Python 3.12 or newer is required. The CLI is designed for Linux. It does not require root and should not be run with `sudo` for ordinary local use.

For development:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q
ruff check .
mypy src/panicreset
python -m build --sdist --wheel
python -m twine check dist/*
```

The repository also provides `scripts/install.sh` and `scripts/uninstall.sh` for an already activated virtual environment. Before running the installer, ensure that the environment has `setuptools` and `wheel` (`python -m pip install setuptools wheel`). These scripts operate only on that environment: installation does not edit PAM or system configuration, and uninstallation deliberately leaves user configuration and encrypted data untouched. For OS packages, use the native package manager's normal install and removal workflow after validating the package in a clean distribution environment.

## Enrollment and CLI behavior

Enroll two distinct, strong passphrases (12 characters minimum):

```bash
panicreset setup
```

The CLI prompts for a normal password and a separate duress password twice. The passwords are entered interactively, not as command-line arguments. Upgrading from 0.1.1 does not migrate or delete the older `password.hash`; the new credential store is `credentials.json`, and the old hash is left untouched for the user to handle separately.

Verify either credential:

```bash
panicreset verify
```

Both accepted credentials produce the same ordinary success message. A normal credential authenticates without changing the state. A duress credential moves the credential store to the persistent `emergency` state and removes the active vault-key envelope. Subsequent normal authentication cannot unlock the vault. The CLI does not display the credential role in the success message or audit log.

Change the normal password:

```bash
panicreset change-password
```

This operation requires the current normal password, re-wraps the same vault key, and leaves the duress credential unchanged. Entering the duress credential during this operation triggers the emergency transition instead. There is intentionally no `reset` command that silently restores an emergency-locked vault.

Encrypt and decrypt individual private files:

```bash
panicreset encrypt ~/private/notes.txt ~/private/notes.txt.prv
panicreset decrypt ~/private/notes.txt.prv ~/private/notes-restored.txt
```

The input must be an owner-owned regular file with mode `0600` or stricter and no symbolic-link path components. The destination must not already exist. Encryption does not delete the plaintext source; verify the ciphertext and manage the original, backups, and snapshots according to your threat model. Files larger than 256 MiB are rejected. The command prompts for the normal passphrase and never accepts it as an argument.

Check whether a configuration is readable without disclosing its emergency state:

```bash
panicreset status
```

## Using the encrypted-data API

The current API encrypts bytes supplied by the calling application. It does not automatically find, move, encrypt, or delete files.

```python
import getpass
from pathlib import Path

from panicreset.auth import Authentication
from panicreset.vault import Vault

credentials = Authentication(
    Path.home() / ".config/panicreset/credentials.json"
)
vault = Vault(credentials)

ciphertext = vault.encrypt_bytes(
    b"sensitive research notes",
    password=getpass.getpass("Normal passphrase: "),
    associated_data=b"notes/record-1",
)
# Persist ciphertext only. The caller is responsible for a safe file-write path.

plaintext = vault.decrypt_bytes(
    ciphertext,
    password=getpass.getpass("Normal passphrase: "),
    associated_data=b"notes/record-1",
)
```

Do not put real passwords in source code. Obtain them through a secure prompt or secret-handling mechanism. Avoid plaintext temporary files, backups, logs, swap, and crash dumps. A production integration must include a reviewed storage layer and handle key lifetime in memory; Python cannot guarantee zeroization of all key copies.

## Configuration and logs

Default locations:

- Credentials and wrapped vault-key envelope: `~/.config/panicreset/credentials.json` (or `$XDG_CONFIG_HOME/panicreset/credentials.json`).
- Cross-process lock: `~/.config/panicreset/.credentials.lock`.
- Structured audit log: `~/.local/share/panicreset/audit.jsonl` (or `$XDG_DATA_HOME/panicreset/audit.jsonl`).

The application-owned directories are enforced as mode `0700`; private files are mode `0600`. The audit log records fixed event identifiers and timestamps, not credential roles, passwords, user input, or authentication outcomes. These local controls do not protect against root or another process running as the same user.

## Linux distributions and integration status

Read-only detection recognizes Arch Linux, Debian, Ubuntu, Fedora-family systems, openSUSE, and Linux Mint. Detection is not installation or integration support.

| Distribution | Detection | Package configuration | PAM integration | Verified support |
|---|---:|---:|---:|---:|
| Arch Linux | Implemented | PKGBUILD present | Not implemented | No |
| Debian | Implemented | `debian/` metadata present | Not implemented | No |
| Ubuntu | Implemented | Debian metadata; not tested on Ubuntu | Not implemented | No |
| Fedora | Implemented | RPM spec present | Not implemented | No |
| openSUSE | Implemented | Documentation only | Not implemented | No |
| Linux Mint | Implemented | Debian metadata; not tested on Mint | Not implemented | No |

No distribution is currently declared supported. Packaging metadata has not yet been built in native clean distribution environments. See [docs/DISTRIBUTIONS.md](docs/DISTRIBUTIONS.md).

## Known limitations and recovery

- PAM and display-manager integration are not implemented. This means the normal/duress model is not invoked during operating-system login.
- Only bytes explicitly encrypted by the `Vault` API are protected by this layer. Existing plaintext files remain plaintext unless another application encrypts them before storage.
- A caller that has already unlocked the vault may retain a data-key copy in process memory after another process activates emergency state.
- Removing the wrapped-key envelope from the current config is not secure erasure. Older copies, backups, snapshots, filesystem journals, swap, hibernation images, or storage-controller remapping may retain information sufficient for recovery.
- The current emergency state has no in-product recovery path. Restoring a pre-emergency copy of the credential configuration may restore access and therefore defeats the intended revocation model.
- This project has not undergone independent security review, formal verification, or hostile-environment testing.

Review [docs/RECOVERY.md](docs/RECOVERY.md) before enrollment. Do not use valuable data until an independently reviewed storage integration exists.

## Security reporting

Please do not publish exploitable vulnerabilities, credentials, or personal threat details in public issues. Use GitHub's private vulnerability reporting for this repository when available, or contact the maintainer privately through the repository profile. Include the affected commit, environment, minimal reproduction, and impact without sharing real sensitive data.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Changes to authentication, key handling, file I/O, or state transitions require focused tests and explicit documentation of security assumptions.

## License

MIT. See [LICENSE](LICENSE).
