"""Read-only observations about a Linux host's integration surface.

This module does not interpret file contents as authorization and never mutates
PAM, systemd, display-manager, bootloader, or disk-encryption configuration.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from panicreset.distro import Distribution, detect_distribution


@dataclass(frozen=True, slots=True)
class HostFacts:
    distribution: Distribution
    package_manager: str | None
    systemd_present: bool
    display_manager: str | None
    existing_pam_files: tuple[str, ...]
    cryptsetup_present: bool
    existing_boot_paths: tuple[str, ...]


def _first_available(commands: tuple[str, ...], which: Callable[[str], str | None]) -> str | None:
    for command in commands:
        if which(command):
            return command
    return None


def detect_host_facts(
    root: Path = Path("/"),
    *,
    which: Callable[[str], str | None] = shutil.which,
) -> HostFacts:
    """Return best-effort filesystem/tool observations without running commands."""
    root = Path(root)
    distro = detect_distribution(root / "etc" / "os-release")
    package_manager = _first_available(("pacman", "apt-get", "dnf", "zypper"), which)

    systemd_present = (root / "run" / "systemd" / "system").is_dir()
    manager_link = root / "etc" / "systemd" / "system" / "display-manager.service"
    display_manager: str | None = None
    try:
        target = Path(manager_link.readlink())
        candidate = target.name.removesuffix(".service")
        if candidate in {"gdm", "gdm3", "sddm", "lightdm", "greetd", "lxdm"}:
            display_manager = candidate
    except OSError:
        pass

    pam_candidates = {
        Distribution.ARCH: ("etc/pam.d/system-login", "etc/pam.d/system-auth"),
        Distribution.DEBIAN: ("etc/pam.d/common-auth", "etc/pam.d/login"),
        Distribution.UBUNTU: ("etc/pam.d/common-auth", "etc/pam.d/login"),
        Distribution.LINUX_MINT: ("etc/pam.d/common-auth", "etc/pam.d/login"),
        Distribution.FEDORA: (
            "etc/pam.d/system-auth",
            "etc/pam.d/password-auth",
            "etc/authselect/authselect.conf",
        ),
        Distribution.OPENSUSE: ("etc/pam.d/common-auth", "etc/pam.d/login"),
        Distribution.UNKNOWN: ("etc/pam.d/login",),
    }[distro]
    existing_pam_files = tuple(
        f"/{relative}" for relative in pam_candidates if (root / relative).is_file()
    )

    boot_candidates = (
        "boot/grub/grub.cfg",
        "etc/default/grub",
        "boot/loader/entries",
        "efi/EFI",
        "boot/efi/EFI",
    )
    existing_boot_paths = tuple(
        f"/{relative}" for relative in boot_candidates if (root / relative).exists()
    )

    return HostFacts(
        distribution=distro,
        package_manager=package_manager,
        systemd_present=systemd_present,
        display_manager=display_manager,
        existing_pam_files=existing_pam_files,
        cryptsetup_present=bool(which("cryptsetup")),
        existing_boot_paths=existing_boot_paths,
    )
