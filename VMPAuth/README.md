# VMPAuth

A standalone local-first authentication and laws-acceptance plugin for the VMP Paper server.

## Target environment

- Java 25
- Paper 26.2 (target API build 135)
- Java Edition clients supported by the installed ViaVersion stack
- Bedrock Edition clients supported by Geyser/Floodgate
- Floodgate is a required runtime dependency for the Bedrock forms.
- The plugin targets Paper 26.2; it does not make every server version compatible.

## Features in this development branch

- Separate Java inventory GUI and native Bedrock Floodgate forms.
- Registration requires an administrator-issued, username-bound, expiring, one-time invitation.
- Invitation and password-recovery codes are stored only as SHA-256 hashes and consumed atomically with the related database change.
- Players can change their password after verifying the current password, log out manually, or recover an account with a one-time administrator-issued reset code.
- Standard AuthMe SQLite accounts using its SHA256 scheme can be imported read-only and upgraded to Argon2id after the player's first successful login.
- Password confirmation and login are required; every new connection must authenticate again.
- A per-connection token prevents an old asynchronous login/form response from authenticating a later reconnect.
- Unauthenticated players cannot move, chat, run ordinary commands, interact, build, drop/pick up items, switch hand items, or damage entities.
- Laws agreement is stored by UUID and version. A new laws version requires a new agreement.
- Bounded background worker queue; menu/account reads, password hashing, and invite database operations stay off the Paper main thread.
- Five failed password attempts trigger a temporary lockout; the counter starts fresh after the cooldown expires.
- Configurable authentication timeout and periodic reminders for players who have not logged in.
- Optional local denylist for weak passwords, plus basic rejection of repeated and ascending/descending character sequences.
- In-game invitation and password-reset commands require a successful authenticated session and the admin permission. Codes are issued only in-game so they do not get printed into server console logs. Manual backups and AuthMe imports may also be run from console.
- No session is remembered after disconnect.

## Registration invitations

A logged-in in-game administrator issues a one-time invitation with:

    /vmpauth invite <player> [hours]

The default lifetime is 24 hours; the allowed range is 1–168 hours. The generated code is shown only to the command sender, is bound to the exact Minecraft username (case-insensitive), and is consumed in the same SQLite transaction that creates the account. Only its SHA-256 hash is stored. Send the code to the intended player through a trusted private channel; never post it publicly. Issuing another code for the same username replaces the previous unused invitation.

**Offline-mode limitation:** an invitation reduces drive-by account claiming, but it does not cryptographically prove a player's identity. If an attacker obtains the intended player's private code or convinces an administrator to issue a code for the wrong person, they may claim that username. A supported online-mode/proxy authentication design is still the stronger identity solution.

## Password change and account recovery

- /vmpauth password asks for the current password, then the new password twice. The stored hash is replaced with Argon2id and failed-login counters are cleared.
- /vmpauth logout ends the current authenticated session and returns the player to the login menu.
- /vmpauth reset <player> [hours] lets a logged-in administrator create a one-time recovery code for an existing account. The default lifetime is four hours; the allowed range is 1–72 hours. The administrator must send the code privately.
- A player selects the recovery item in the Java login menu, or types /vmpauth recover on Bedrock, then enters the code and chooses a new password. The code is consumed in the same SQLite transaction as the password update; it cannot be reused.
- Recovery is administrator-assisted because the selected design stores no email address and sends no data to an external service.

## AuthMe account import

The migration command is /vmpauth import-authme [file.db]. It reads plugins/AuthMe/authme.db by default; an optional filename must be a .db file directly inside plugins/AuthMe.

1. Stop and disable/remove AuthMe, then restart with VMPAuth and Floodgate only. Never run the two authentication plugins together.
2. Keep an untouched copy of the AuthMe SQLite database before importing.
3. From server console, run /vmpauth import-authme. Supply the optional filename if your SQLite file has another name.
4. Review the imported, skipped and unsupported counts. The source AuthMe file is opened in query-only mode and is never changed by VMPAuth.
5. Standard AuthMe $SHA$ SHA256 accounts are imported for Java offline-mode usernames. Their old hashes are verified at the first login and immediately upgraded to Argon2id. Imported accounts must accept the current VMP laws.
6. Bedrock/Floodgate accounts and hashes using other algorithms are not imported by this converter. Do not assume they were migrated; create their VMP accounts through the normal invitation process.

The importer expects the standard authme table and username/password columns, and uses realname when available. regdate and lastlogin are optional. It skips unsupported hash formats and invalid Java usernames. Since offline UUIDs are name-derived, a player whose offline-mode name changed may not map to the old account UUID. This import process does not prove player identity or fix offline-mode name impersonation.

## Password protection

- Passwords are stored only as Argon2id hashes with an independent random 16-byte salt.
- Default Argon2id costs: 19,456 KiB memory, 2 iterations, 1 lane.
- The current minimum password length is 12 characters; maximum is 64.
- Passwords are never written to the plugin logs or stored in the SQLite database as plaintext.
- Java players currently submit the password/invitation as a chat message that VMPAuth cancels before normal broadcasting. VMPAuth does not broadcast or log it, but other plugins that listen to cancelled chat events could still inspect it. A native Paper dialog input should replace this before treating the Java input path as fully private.

The Argon2id defaults meet the minimum parameter set in the OWASP Password Storage guidance. Benchmark the parameters on the actual host before production because password hashing intentionally consumes CPU and memory.

## Data stored locally

VMPAuth stores only authentication-related records:
- Player UUID and current username
- Username-bound registration invitation hashes and expiration times
- Password-reset code hashes and expiration times
- Argon2id password hashes, or a temporary imported AuthMe SHA256 hash until the player's first successful login
- Registration and last-login timestamps
- Failed-login count and temporary lockout timestamp
- Accepted laws version and acceptance timestamp

It does not store IP addresses, chat history, inventories, worlds, Bedrock XUIDs, email addresses, or data from other plugins.

## Local-only backup

- SQLite account database only; no worlds or other plugin data.
- AES-256-GCM authenticated encryption with a random 32-byte local key.
- Key file: plugins/VMPAuth/backup.key.
- Encrypted backups: plugins/VMPAuth/backups/*.vmpabk.
- A verified backup is created at startup, then every 10 minutes, and after account registration, password reset, or laws acceptance.
- Default retention: 144 backup files.
- Each new backup is decrypted and checked with SQLite PRAGMA integrity_check before it is published.
- The SQLite file, backup key, backup folder, and temporary snapshot files use owner-only POSIX permissions where the hosting filesystem supports them; verify host ACLs on non-POSIX storage.
- Backups are always encrypted; there is no setting to disable encryption.
- On startup, a missing/corrupt database is restored only from an authenticated backup that passes integrity check. If no valid backup exists, the plugin stops instead of silently creating an empty account database.

The backup key and encrypted backups are both stored on the same hosting filesystem because this branch is configured as local-only. This protects against some database-file corruption, but it cannot protect against loss of the entire hosting storage or an administrator who can read both the key and backup files. Do not delete backup.key; without it, old backups cannot be decrypted. If the live database is healthy but the key is lost, the plugin creates a new key and warns that old backups are no longer usable.

## Build and automated checks

The workflow .github/workflows/vmpauth-build.yml builds this module with Java 25. On a successful GitHub Actions run, download the artifact named VMPAuth; it contains VMPAuth.jar.

GitHub Actions runs 10 JUnit tests covering Argon2id hashing, AuthMe SHA256 verification, invitation and reset-code binding/expiry/single-use behavior, duplicate usernames, AuthMe SQLite import, and encrypted-backup restore. These are isolated tests; they do not replace testing the plugin inside a real Paper/Floodgate server.

## Deployment warning

This branch is under development and has not been verified on a live server. Do not install it on the production VMP server yet, and do not run it alongside AuthMe. Test it on a separate Paper server first. The importer has unit tests, but has not yet been run against your actual AuthMe database. Keep the original AuthMe SQLite file unchanged and backed up until the real migration is verified.

## Pre-deployment test checklist

Run these checks on a disposable Paper server with Floodgate installed, never on the live VMP server:

1. Start the server and confirm VMPAuth enables without errors.
2. Test registration using an in-game admin invitation, password confirmation and laws acceptance.
3. Disconnect and reconnect; verify the password is required.
4. Test that an invitation cannot be reused and an expired invitation is rejected.
5. Test password change with a correct and incorrect current password.
6. Test manual logout and one-time password recovery, including code expiry and reuse rejection.
7. Import a copy of an AuthMe SQLite test database with the documented SHA256 sample; confirm an imported Java account upgrades to Argon2id on first login.
8. Run /vmpauth backup now, stop the test server, and verify recovery from a copied test backup.
9. Repeat registration and login using a Bedrock test account through Floodgate.

Do not copy production account databases into a test environment. Do not deploy alongside AuthMe. A successful Maven build alone is not proof that these runtime checks passed.
