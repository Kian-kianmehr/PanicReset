"""Command-line interface for PanicReset's local password configuration."""

import argparse
import getpass
import sys

from panicreset.auth import Authentication
from panicreset.config import PASSWORD_FILE
from panicreset.logger import get_logger


def get_authentication() -> Authentication:
    return Authentication(PASSWORD_FILE)


def setup() -> int:
    logger = get_logger()
    auth = get_authentication()
    if PASSWORD_FILE.exists():
        print("PanicReset is already configured.")
        return 1
    password = getpass.getpass("Set password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if not password:
        print("Password cannot be empty.", file=sys.stderr)
        return 1
    if password != confirmation:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    try:
        auth.setup_password(password)
    except (OSError, ValueError) as error:
        print(f"Configuration failed: {error}", file=sys.stderr)
        logger.error("Password configuration failed")
        return 1
    print("PanicReset configured successfully.")
    logger.info("Password configured successfully")
    return 0


def verify() -> int:
    if not PASSWORD_FILE.exists():
        print("PanicReset is not configured.", file=sys.stderr)
        return 1
    password = getpass.getpass("Password: ")
    if get_authentication().verify_password(password):
        print("Authentication successful.")
        return 0
    print("Authentication failed.", file=sys.stderr)
    get_logger().warning("Password verification failed")
    return 1


def change_password() -> int:
    logger = get_logger()
    if not PASSWORD_FILE.exists():
        print("PanicReset is not configured.", file=sys.stderr)
        return 1
    old_password = getpass.getpass("Current password: ")
    new_password = getpass.getpass("New password: ")
    confirmation = getpass.getpass("Confirm new password: ")
    if not new_password:
        print("Password cannot be empty.", file=sys.stderr)
        return 1
    if new_password != confirmation:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    try:
        if get_authentication().change_password(old_password, new_password):
            print("Password changed successfully.")
            logger.info("Password changed successfully")
            return 0
    except (OSError, ValueError) as error:
        print(f"Password change failed: {error}", file=sys.stderr)
        logger.error("Password change failed")
        return 1
    print("Authentication failed.", file=sys.stderr)
    logger.warning("Password change authentication failed")
    return 1


def status() -> int:
    configured = PASSWORD_FILE.is_file() and not PASSWORD_FILE.is_symlink()
    print(f"PanicReset: {'Configured' if configured else 'Not configured'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="panicreset",
        description="Manage a local PanicReset password configuration. This does not trigger a duress or data-protection action.",
    )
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
