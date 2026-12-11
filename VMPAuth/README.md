# VMPAuth

A standalone authentication and laws-acceptance plugin for the VMP Paper server.

## Target environment

- Java 25
- Paper 26.2 API
- Java Edition clients through Paper
- Bedrock Edition clients through Floodgate forms
- ViaVersion and Geyser handle supported client protocol compatibility; this plugin does not replace them.

## Local data policy

VMPAuth stores only:
- Player UUID and current player name
- Argon2id password hash (never the original password)
- Registration and last-login timestamps
- Failed-login counter and temporary lockout
- Accepted laws version and acceptance timestamp

It does not need to store player IP addresses, Bedrock XUIDs, inventories, worlds, chat history, or data from other plugins. It has no remote telemetry or automatic cloud upload.

## Local backup plan

Backups are stored under the plugin data folder in an encrypted local-only format. The encryption key is generated locally and kept separately from the backup files. Backup files use authenticated AES-GCM encryption. The database uses SQLite and is snapshotted only after a checkpoint while VMPAuth database operations are synchronized.

The key and backups are still files on the hosting provider's storage. A hosting administrator with filesystem access may be able to access both; local encryption is not protection against a fully privileged server or host attacker. Copy the key and backups to a separately controlled safe location only if off-host disaster recovery is later required.

## Important deployment warning

Do not install this alongside AuthMe yet. VMPAuth is being developed and tested on a separate Git branch. Keep the current AuthMe data untouched until a tested migration plan exists. Test with a second server first.

## Build

The GitHub Actions workflow builds this module using Java 25. The resulting artifact is named VMPAuth.jar.
