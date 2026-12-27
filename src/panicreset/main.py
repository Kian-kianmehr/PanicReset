"""Command-line interface for PanicReset's local credential and vault model."""

from __future__ import annotations

import argparse
import getpass
import sys

from panicreset import __version__
from panicreset.auth import Authentication
from panicreset.config import CREDENTIALS_FILE, LOCK_FILE
from panicreset.logger import get_logger


def get_authentication() -> Authentication:
    return Authentication(CREDENTIALS_FILE, lock_path=LOCK_FILE)


def setup() -> int:
    logger = get_logger()
    logger.info("credentials.enrollment_attempted")
    normal = getpass.getpass("Normal password: ")
    normal_confirmation = getpass.getpass("Confirm normal password: ")
    duress = getpass.getpass("Duress password: ")
    duress_confirmation = getpass.getpass("Confirm duress password: ")
    if normal != normal_confirmation or duress != duress_confirmation:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    try:
        get_authentication().setup(normal, duress)
    except FileExistsError:
        print("PanicReset is already configured.", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("Configuration failed. Check the private configuration directory.", file=sys.stderr)
        return 1
    print("PanicReset configured. No PAM or system-login integration was installed.")
    return 0


def verify() -> int:
    password = getpass.getpass("Password: ")
    get_logger().info("authentication.attempted")
    accepted = get_authentication().authenticate(password)
    if accepted:
        # The same ordinary response is used for both accepted credentials.
        print("Authentication successful.")
        return 0
    print("Authentication failed or unavailable.", file=sys.stderr)
    return 1


def change_password() -> int:
    logger = get_logger()
    logger.info("credentials.change_attempted")
    old_password = getpass.getpass("Current password: ")
    new_password = getpass.getpass("New normal password: ")
    confirmation = getpass.getpass("Confirm new normal password: ")
    if new_password != confirmation:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    try:
        changed = get_authentication().change_password(old_password, new_password)
    except ValueError:
        print("Password change failed.", file=sys.stderr)
        return 1
    if changed:
        print("Password changed successfully.")
        return 0
    print("Password change failed.", file=sys.stderr)
    return 1


def status() -> int:
    configured = get_authentication().is_configured()
    print(f"PanicReset: {'Configured' if configured else 'Not configured or unavailable'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="panicreset",
        description=(
            "Manage local PanicReset credentials and the application-managed encrypted-data model. "
            "This does not integrate with PAM or lock arbitrary system files."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("command", nargs="?", choices=("setup", "verify", "change-password", "status"))
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return {
        "setup": setup,
        "verify": verify,
        "change-password": change_password,
        "status": status,
    }[args.command]()


if __name__ == "__main__":
    raise SystemExit(main())
