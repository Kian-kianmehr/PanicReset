# PAM integration status and design constraints

## Current status

PAM integration is **not implemented**. PanicReset does not install a PAM module, edit `/etc/pam.d/*`, modify `system-auth`, `password-auth`, `common-auth`, use `pam_exec`, or change a display-manager configuration. The `panicreset` command is not consulted during operating-system login.

No PAM adapter is declared supported, and no host authentication file should be edited by hand to call this prototype.

## Why it is deferred

A login hook is security-critical. Incorrect control flags or module ordering can lock out all users, skip mandatory authentication modules, expose credential material, or create a login path that behaves differently across display managers and distributions. A Python CLI invoked from a privileged PAM stack also needs carefully specified stdin handling, environment handling, privilege separation, timeouts, audit behavior, and failure semantics.

The current per-user configuration path is not a system-wide pre-session state store. It is not suitable as a PAM authority without a separate privileged service and a narrow IPC protocol.

## Requirements before implementation

- A threat-reviewed PAM module or helper with no passwords in argv, environment variables, or logs.
- A fixed, audited module ordering and documented behavior for `required`, `requisite`, `sufficient`, and `optional` controls.
- No blind overwrite of PAM files. Backups must be created and verified before changes; writes must be transactional; uninstall must restore only files that still match the installed version.
- Distribution-specific detection for Debian/Ubuntu/Mint, Fedora with authselect, Arch, and openSUSE; do not assume common-auth paths exist.
- A privileged service boundary that does not expose vault key material to PAM.
- Timeouts, lockout behavior, service failure policy, and a tested recovery route for ordinary login.
- Integration tests in disposable VMs/containers, followed by manual test matrices for supported display managers and text consoles.
- A signed package and an independently reviewable release process.

Until these conditions are met, PAM remains explicitly incomplete.
