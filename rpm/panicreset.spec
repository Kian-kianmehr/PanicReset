Name:           panicreset
Version:        0.2.0
Release:        1%{?dist}
Summary:        Local duress-credential and encrypted-data protection primitives
License:        MIT
URL:            https://github.com/Kian-kianmehr/PanicReset
Source0:        %{url}/archive/refs/tags/v%{version}.tar.gz
BuildArch:      noarch
BuildRequires:  python3-devel
BuildRequires:  pyproject-rpm-macros
BuildRequires:  python3dist(setuptools)
Requires:       python3
Requires:       python3dist(argon2-cffi) >= 23.1.0
Requires:       python3dist(cryptography) >= 42.0.0

%description
PanicReset is an experimental Linux command-line application providing
Argon2id credential verification and an application-managed encrypted-data
model. It does not install PAM configuration or protect arbitrary files.

%prep
%autosetup -n PanicReset-%{version}

%generate_buildrequires
%pyproject_buildrequires -r

%build
%pyproject_wheel

%install
%pyproject_install
%pyproject_save_files panicreset

%check
PYTHONPATH=src %{python3} -m pytest -q

%files -f %{pyproject_files}
%license LICENSE
%doc README.md docs/ARCHITECTURE.md docs/THREAT_MODEL.md
