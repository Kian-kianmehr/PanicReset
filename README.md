# PanicReset

PanicReset is a small Linux CLI for setting, verifying, and changing a local password. Passwords are stored as Argon2id hashes under the user's XDG configuration directory.

> **Scope and safety:** this release is a local password-configuration tool only. It does not implement a duress password, panic trigger, data lockdown, encryption, secure deletion, account recovery, or PAM/login-manager integration. Do not rely on it as an emergency-response or anti-coercion security system.

## Requirements

- Linux
- Python 3.12+
- `argon2-cffi`

## Install from source

```bash
git clone https://github.com/Kian-kianmehr/PanicReset.git
cd PanicReset
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
```

## Commands

- `panicreset setup` — create the local password (prompts twice).
- `panicreset verify` — verify the password interactively.
- `panicreset change-password` — change it after verifying the current password.
- `panicreset status` — report whether a password file exists.
- `panicreset --help` — show command help.

The password is never accepted as a command-line argument, to avoid exposing it in shell history or process listings.

## Storage

- Hash: `$XDG_CONFIG_HOME/panicreset/password.hash` (defaults to `~/.config/panicreset/password.hash`).
- Log: `$XDG_DATA_HOME/panicreset/panicreset.log` (defaults to `~/.local/share/panicreset/panicreset.log`).

PanicReset creates the configuration directory with owner-only permissions and writes the hash via a same-directory temporary file and atomic replacement. Back up or remove these files yourself; the application does not provide recovery or secure erasure.

## Tests

```bash
python -m pip install -e '.[dev]'
python -m pytest -q
```

## Arch Linux

A PKGBUILD is provided. Build it in a clean Arch build environment and verify the resulting package before installing it. The PKGBUILD currently tracks the development branch until a versioned release tag is created; it is not an official Arch repository package.

## Security reporting

Please do not publish exploitable vulnerabilities in public issues. Contact the maintainer privately through GitHub.

## License

MIT. See [LICENSE](LICENSE).
