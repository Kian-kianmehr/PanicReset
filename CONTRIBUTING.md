# Contributing

Thank you for helping improve PanicReset. The project is security-sensitive and intentionally favors correct, narrowly scoped behavior over feature count.

## Development setup

- Linux and Python 3.12 or newer.
- Create a virtual environment and run `python -m pip install -e '.[dev]'`.
- Run `python -m pytest -q`, `ruff check .`, and `mypy src/panicreset` before submitting changes.
- Build with `python -m build --sdist --wheel` and validate with `python -m twine check dist/*`.

## Security-sensitive changes

Changes to credentials, KDF parameters, key wrapping, vault formats, filesystem operations, permissions, lockouts, or emergency transitions must include focused regression tests and an architecture/threat-model update. Avoid introducing shell commands or privileged operations. Never add a destructive operation to a PAM or login hook.

Do not log passwords, credential roles, vault keys, or sensitive paths supplied by users. Do not accept secrets in command-line arguments or environment variables. Keep public error messages generic where credential roles could otherwise be disclosed.

## Testing rules

Use temporary directories and disposable test fixtures. Simulate failed writes by monkeypatching filesystem calls; do not pull power on a real host. System integration tests must run in a disposable VM or container. Never test destructive behavior on a developer's computer.

## Compatibility

Do not mark a distribution supported based only on package metadata or `/etc/os-release` detection. Record a clean native build, install, upgrade, removal, rollback, and integration test for each claimed release.

## Commits

Prefer small, descriptive commits. Explain behavior changes, security assumptions, failure modes, and known limitations in the commit message or accompanying documentation.
