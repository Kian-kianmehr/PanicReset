# PanicReset

**PanicReset** is a Linux command-line utility for managing an emergency authentication configuration.

## Features

- Secure password hashing using Argon2.
- Password setup and confirmation.
- Password verification.
- Password changes with current-password verification.
- Configuration and application logging.
- XDG Base Directory support.
- Atomic password-hash file updates.

## Requirements

- Linux
- Python 3.12 or newer
- `argon2-cffi`

## Installation

### Install from source

Clone the repository:

```bash
git clone https://github.com/Kian-kianmehr/PanicReset.git
cd PanicReset
```

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install the application:

```bash
python -m pip install .
```

## Usage

### Configure PanicReset

```bash
panicreset setup
```

You will be prompted to enter and confirm a password.

### Check configuration status

```bash
panicreset status
```

### Change the password

```bash
panicreset change-password
```

The current password must be provided before a new password can be configured.

## Data Locations

PanicReset follows the XDG Base Directory specification.

| File | Default location |
|---|---|
| Configuration | `~/.config/panicreset/` |
| Password hash | `~/.config/panicreset/password.hash` |
| Application logs | `~/.local/share/panicreset/panicreset.log` |

The `XDG_CONFIG_HOME` and `XDG_DATA_HOME` environment variables can override these locations.

## Security

- Passwords are hashed using Argon2 rather than stored in plaintext.
- The password hash file is created with restrictive file permissions.
- Password updates use an atomic file replacement strategy.
- Passwords are not intentionally written to application logs.

**Important:** PanicReset's current implementation manages authentication configuration. It does not encrypt disks, erase files, integrate with the Linux login manager, or provide a disk-wiping mechanism.

## Development

Install development dependencies:

```bash
python -m pip install pytest
```

Run the test suite:

```bash
pytest -v
```

## License

License information will be added before the first public release.