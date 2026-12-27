"""Read-only Linux distribution detection; this module does not modify the host."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path


class Distribution(StrEnum):
    ARCH = "arch"
    DEBIAN = "debian"
    UBUNTU = "ubuntu"
    FEDORA = "fedora"
    OPENSUSE = "opensuse"
    LINUX_MINT = "linuxmint"
    UNKNOWN = "unknown"


def parse_os_release(content: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        if key and key.replace("_", "").isalnum():
            values[key] = value
    return values


def detect_distribution(os_release: Path = Path("/etc/os-release")) -> Distribution:
    try:
        data = parse_os_release(os_release.read_text(encoding="utf-8"))
    except (OSError, UnicodeError):
        return Distribution.UNKNOWN
    distro_id = data.get("ID", "").lower()
    id_like = data.get("ID_LIKE", "").lower().split()
    if distro_id in {"linuxmint", "mint"}:
        return Distribution.LINUX_MINT
    if distro_id == "ubuntu":
        return Distribution.UBUNTU
    if distro_id == "debian":
        return Distribution.DEBIAN
    if distro_id in {"fedora", "rhel", "centos"}:
        return Distribution.FEDORA
    if distro_id in {"opensuse", "opensuse-leap", "opensuse-tumbleweed", "suse"} or "opensuse" in id_like or "suse" in id_like:
        return Distribution.OPENSUSE
    if distro_id in {"arch", "manjaro", "endeavouros"} or "arch" in id_like:
        return Distribution.ARCH
    return Distribution.UNKNOWN
