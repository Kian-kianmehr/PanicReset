from pathlib import Path

from panicreset.distro import Distribution
from panicreset.host import detect_host_facts


def test_host_detection_is_read_only_and_reports_observations(tmp_path: Path):
    (tmp_path / "etc/pam.d").mkdir(parents=True)
    (tmp_path / "etc/systemd/system").mkdir(parents=True)
    (tmp_path / "etc/default").mkdir(parents=True)
    (tmp_path / "run/systemd/system").mkdir(parents=True)
    (tmp_path / "boot/grub").mkdir(parents=True)
    (tmp_path / "etc/os-release").write_text("ID=ubuntu\n")
    (tmp_path / "etc/pam.d/common-auth").write_text("# fixture only\n")
    (tmp_path / "etc/default/grub").write_text("# fixture only\n")
    (tmp_path / "boot/grub/grub.cfg").write_text("# fixture only\n")
    (tmp_path / "etc/systemd/system/display-manager.service").symlink_to(
        "/usr/lib/systemd/system/gdm.service"
    )

    tools = {"apt-get": "/usr/bin/apt-get", "cryptsetup": "/usr/bin/cryptsetup"}
    facts = detect_host_facts(tmp_path, which=lambda command: tools.get(command))

    assert facts.distribution is Distribution.UBUNTU
    assert facts.package_manager == "apt-get"
    assert facts.systemd_present is True
    assert facts.display_manager == "gdm"
    assert facts.existing_pam_files == ("/etc/pam.d/common-auth",)
    assert facts.cryptsetup_present is True
    assert "/etc/default/grub" in facts.existing_boot_paths
    assert "/boot/grub/grub.cfg" in facts.existing_boot_paths
    assert not (tmp_path / "etc/pam.d/common-auth").read_text().startswith("PanicReset")


def test_host_detection_does_not_infer_missing_tools_or_paths(tmp_path: Path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/os-release").write_text("ID=unknown\n")
    facts = detect_host_facts(tmp_path, which=lambda _command: None)
    assert facts.distribution is Distribution.UNKNOWN
    assert facts.package_manager is None
    assert facts.systemd_present is False
    assert facts.display_manager is None
    assert facts.existing_pam_files == ()
    assert facts.cryptsetup_present is False
    assert facts.existing_boot_paths == ()
