import argparse
import getpass
import sys

from panicreset.config import PASSWORD_FILE
from panicreset.auth import Authentication
from panicreset.logger import get_logger


def get_authentication():
    return Authentication(PASSWORD_FILE)


def setup():
    logger = get_logger()
    auth = get_authentication()

    if PASSWORD_FILE.exists():
        print("PanicReset is already configured.")
        return 1

    password = getpass.getpass("Set password: ")
    confirmation = getpass.getpass("Confirm password: ")

    if not password:
        print("Password cannot be empty.")
        return 1

    if password != confirmation:
        print("Passwords do not match.")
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


def change_password():
    logger = get_logger()
    auth = get_authentication()

    if not PASSWORD_FILE.exists():
        print("PanicReset is not configured.")
        return 1

    old_password = getpass.getpass("Current password: ")
    new_password = getpass.getpass("New password: ")
    confirmation = getpass.getpass("Confirm new password: ")

    if not new_password:
        print("Password cannot be empty.")
        return 1

    if new_password != confirmation:
        print("Passwords do not match.")
        return 1

    try:
        if auth.change_password(old_password, new_password):
            print("Password changed successfully.")
            logger.info("Password changed successfully")
            return 0

    except (OSError, ValueError) as error:
        print(f"Password change failed: {error}", file=sys.stderr)
        logger.error("Password change failed")
        return 1

    print("Authentication failed.")
    logger.warning("Password change authentication failed")
    return 1


def status():
    if PASSWORD_FILE.exists():
        print("PanicReset: Configured")
    else:
        print("PanicReset: Not configured")

    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="panicreset",
        description="Emergency data protection utility"
    )

    parser.add_argument(
        "command",
        choices=["setup", "change-password", "status"]
    )

    args = parser.parse_args()

    commands = {
        "setup": setup,
        "change-password": change_password,
        "status": status,
    }

    return commands[args.command]()


if __name__ == "__main__":
    sys.exit(main())