# VMPAuth

A standalone local-first authentication and laws-acceptance plugin for the VMP Paper server.

## Target environment

- Java 25
- Paper 26.2 (tested target API: build 135)
- Java Edition clients supported by the installed ViaVersion stack
- Bedrock Edition clients supported by Geyser/Floodgate
- Floodgate is a required runtime dependency for the Bedrock forms.
- The plugin targets Paper 26.2; it does not make every server version compatible.

## Features in this development branch

- Separate Java inventory GUI and native Bedrock Floodgate forms.
- Registration requires an administrator-issued, username-bound, expiring, one-time invitation.
- Invitation codes are stored only as SHA-256 hashes and consumed atomically with account creation.
- Password confirmation and login are required; every new connection must authenticate again.
- A per-connection token prevents an old async login/form response from authenticating a later reconnect.
- Unauthenticated players cannot move, chat, run ordinary commands, interact, build, drop/pick up items, switch hand items, or damage entities.
- Laws agreement is stored by UUID and version. A new laws version requires a new agreement.
- Bounded background worker queue; menu/account reads, password hashing, and invite database operations stay off the Paper main thread.
- Five failed password attempts trigger a temporary lockout; the counter starts fresh after the cooldown expires.
- Configurable authentication timeout and periodic reminders for players who have not logged in.
- Optional local denylist for weak passwords, plus basic rejection of repeated and ascending/descending character sequences.
- Admin invitation and manual-backup commands require both a successful authenticated session and the admin permission when used in-game. Console use remains available to server operators.
- No session is remembered after disconnect.

## Registration invitations

New accounts cannot be created by an arbitrary first visitor. An administrator or console issues a one-time invitation with:

`/vmpauth invite <player> [hours]`

The default lifetime is 24 hours; the allowed range is 1–168 hours. The generated code is shown only to the command sender, is bound to the exact Minecraft username (case-insensitive), and is consumed in the same SQLite transaction that creates the account. Only its SHA-256 hash is stored. Send the code to the intended player through a trusted private channel; never post it publicly. Issuing another code for the same username replaces the previous unused invitation.

**Offline-mode limitation:** an invitation reduces drive-by account claiming, but it does not cryptographically prove a player's identity. If an attacker can convince an administrator to issue a code for the wrong person, or obtains the intended player's private code, they may claim that username. A supported online-mode/proxy authentication design is still the stronger identity solution.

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
- Username-bound registration invitation hashes and expiration times (never the plaintext codes)
- Argon2id password hash
- Registration and last-login timestamps
- Failed-login count and temporary lockout timestamp
- Accepted laws version and acceptance timestamp

It does not store IP addresses, chat history, inventories, worlds, Bedrock XUIDs, or data from other plugins.

## Local-only backup

- SQLite account database only; no worlds or other plugin data.
- AES-256-GCM authenticated encryption with a random 32-byte local key.
- Key file: `plugins/VMPAuth/backup.key`.
- Encrypted backups: `plugins/VMPAuth/backups/*.vmpabk`.
- A verified backup is created at startup, then every 10 minutes, and after account registration or laws acceptance.
- Default retention: 144 backup files.
- Each new backup is decrypted and checked with SQLite `PRAGMA integrity_check` before it is published.
- The SQLite file, backup key, backup folder, and temporary snapshot files use owner-only POSIX permissions where the hosting filesystem supports them; verify host ACLs on non-POSIX storage.
- Backups are always encrypted; there is no setting to disable encryption.
- On startup, a missing/corrupt database is restored only from an authenticated backup that passes integrity check. If no valid backup exists, the plugin stops instead of silently creating an empty account database.

The backup key and encrypted backups are both stored on the same hosting filesystem because this branch is configured as local-only. This protects against some database-file corruption, but it cannot protect against loss of the entire hosting storage or an administrator who can read both the key and backup files. Do not delete `backup.key`; without it, old backups cannot be decrypted. If the live database is healthy but the key is lost, the plugin creates a new key and warns that old backups are no longer usable.

## Build

The workflow `.github/workflows/vmpauth-build.yml` builds this module with Java 25. On a successful GitHub Actions run, download the artifact named `VMPAuth`; it contains `VMPAuth.jar`.

## Automated checks

GitHub Actions runs JUnit tests for Argon2id hashing, invitation binding/expiry/single-use behavior, duplicate usernames, and encrypted-backup restore. These are isolated unit tests; they do not replace testing the plugin inside a real Paper/Floodgate server.

## Deployment warning

This branch is under development and has not been verified on a live server. Do not install it on the production VMP server yet, and do not run it alongside AuthMe. Test it on a separate Paper server first. The invitation flow and account creation transaction must pass the build and an isolated end-to-end test before deployment. There is no AuthMe account migration in this version; keep the AuthMe SQLite database unchanged until a migration is implemented and tested.

## Pre-deployment test checklist

Run these checks on a disposable Paper server with Floodgate installed, never on the live VMP server:

1. Start the server and confirm VMPAuth enables without errors.
2. Run `/vmpauth invite TestPlayer` from console and confirm one code is returned.
3. Join as `TestPlayer`, submit the invitation, set and confirm a password, then accept the laws.
4. Disconnect and reconnect; verify the password is required.
5. Attempt a second registration with the consumed invitation; it must fail.
6. Create a second invitation with a short expiry and verify it is rejected after expiry.
7. Run `/vmpauth backup now`, stop the test server, and verify a clean restart and recovery from a deliberately copied test backup.
8. Repeat registration and login using a Bedrock test account through Floodgate.

Do not copy production account databases into a test environment. Do not deploy alongside AuthMe. A successful Maven build alone is not proof that these runtime checks passed.
