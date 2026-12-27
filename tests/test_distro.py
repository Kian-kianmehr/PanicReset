from panicreset.distro import Distribution, detect_distribution, parse_os_release


def test_parse_os_release_quotes_and_comments():
    values = parse_os_release('# comment\nID="ubuntu"\nID_LIKE="debian"\nNAME=Ubuntu')
    assert values["ID"] == "ubuntu"
    assert values["ID_LIKE"] == "debian"


def test_distribution_detection(tmp_path):
    samples = {
        "arch": ("ID=arch\n", Distribution.ARCH),
        "debian": ("ID=debian\n", Distribution.DEBIAN),
        "ubuntu": ("ID=ubuntu\n", Distribution.UBUNTU),
        "fedora": ("ID=fedora\n", Distribution.FEDORA),
        "opensuse": ("ID=opensuse-tumbleweed\n", Distribution.OPENSUSE),
        "mint": ("ID=linuxmint\n", Distribution.LINUX_MINT),
    }
    for name, (content, expected) in samples.items():
        path = tmp_path / f"{name}-os-release"
        path.write_text(content)
        assert detect_distribution(path) is expected


def test_missing_os_release_is_unknown(tmp_path):
    assert detect_distribution(tmp_path / "missing") is Distribution.UNKNOWN
