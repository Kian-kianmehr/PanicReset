# Threat model

## Intended context

The project is intended to explore a duress credential for users who may be pressured to unlock a computer. The safety objective is to make information explicitly encrypted by an application-managed vault unavailable through that vault's normal unlock path after a duress credential is accepted.

This is not a guarantee that a coercer cannot recover data or detect that an emergency transition occurred.

## Assets

- Normal and duress credential verifiers.
- The random vault key and its encrypted key envelope.
- Ciphertexts created by the `Vault` API.
- Configuration integrity and the persistent emergency state.
- User privacy in command output and audit logs.

## Attacker capabilities considered

The design considers an attacker who can inspect ordinary user-visible CLI output, read public project files, interrupt a process, cause ordinary process crashes, and attempt malformed configuration or symlink paths. It includes tests for interrupted file replacement and concurrent library authentication.

## Out of scope / not defended against

- Root, kernel, hypervisor, firmware, or physical hardware compromise.
- A malicious process running as the same UID, including process-memory inspection or ptrace where permitted.
- A coercer who can modify the binary, Python environment, PAM stack, kernel, or boot chain.
- Data already copied, exported, backed up, indexed, synchronized, screenshotted, cached, or included in snapshots.
- Swap, hibernation, crash dumps, filesystem journals, copy-on-write snapshots, SSD remapping, wear leveling, and forensic recovery.
- Credential disclosure through a compromised keyboard, display manager, remote session, clipboard, or input method.
- Denial of service, hardware failure, malicious storage firmware, and power-loss behavior beyond the unit-level atomic-write simulation.
- Plausible deniability. The emergency state and its effects may be discoverable by filesystem or configuration inspection.

## Security properties aimed for

1. Passwords are not stored in plaintext or accepted in command-line arguments.
2. Normal and duress credentials use Argon2id hashes and both verifiers are checked per attempt.
3. The vault key is random and encrypted under a key derived from the normal passphrase.
4. A duress attempt makes the current application credential record enter `emergency` atomically and removes the active wrapped key.
5. The library refuses future vault operations after emergency state activation.
6. Configuration and log paths avoid symlink traversal and use restrictive file permissions.
7. A failed atomic replacement should leave the previously committed configuration intact.

## Residual risk

The key envelope is only removed from the current configuration. Filesystem-level deletion or replacement does not prove that earlier blocks are unrecoverable. Any backup that contains the previous envelope can restore access. A process that already unwrapped the vault key can continue to use its in-memory copy. Therefore this release should not be treated as a finished coercion-resistance product.

## Safe-use recommendation

Do not rely on PanicReset as the only protection for sensitive data. Use independently reviewed full-disk encryption, keep recovery material under separate control, minimize plaintext copies, and test recovery procedures in a non-sensitive environment. A coercive-access threat model may require operational and legal safety planning beyond software controls.
