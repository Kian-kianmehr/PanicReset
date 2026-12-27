# Enrollment and recovery considerations

## Before enrollment

PanicReset 0.2.1 has no recovery bypass after the emergency state transition. Before enrolling, understand that a duress authentication removes the active wrapped-vault-key envelope from the current configuration. Data encrypted only with that envelope may become permanently unavailable through the application.

Test with disposable data first. Do not enroll on a machine containing irreplaceable files until the storage design, backups, recovery process, and consequences have been independently reviewed.

## Normal maintenance

The `change-password` command re-wraps the existing vault key under a new normal password and retains the duress verifier. Back up sensitive data using an independently designed process before changing credentials. The program does not export the vault key or generate recovery codes.

## After emergency activation

There is no supported in-product recovery operation. The emergency state is intentionally persistent, and `setup` refuses to overwrite an existing credential file. Reinstalling the package does not clear the state.

Restoring a previous copy of `credentials.json` may restore the wrapped key and defeat the intended revocation. A backup strategy that retains this file must therefore be treated as a deliberate recovery-versus-duress tradeoff, not as a neutral backup.

## What this does not recover

PanicReset cannot recover a lost normal password, ciphertext without its vault key, corrupted encrypted data, or data whose wrapped-key envelope has been removed. Replacing a device, reinstalling the OS, or deleting files does not establish that old data has been securely erased.

## Future work

A production recovery design would need a threat-reviewed recovery authority (for example, a separately controlled recovery key), clear disclosure that recovery copies weaken emergency revocation, tamper-resistant enrollment, and audited restore tests. No recovery key mechanism is implemented in this release.
