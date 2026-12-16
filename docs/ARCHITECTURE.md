# VMP Next — Architecture

## Core approach

VMP is a Paper server plus a custom Java plugin. We are not writing a Minecraft game engine. Paper handles the game protocol, world simulation, and plugin API; VMPCore implements VMP-specific systems.

## Cross-play

- Paper is the Java server.
- Geyser translates Bedrock client traffic so Bedrock players can join the Java server.
- Floodgate provides Bedrock identity integration where configured.
- The hosting network must provide a reachable UDP path for Bedrock traffic. A public TCP-only endpoint is not enough.

## Custom modules

1. Core configuration and permissions integration.
2. Player profile and join flow.
3. Rank display, TAB list, nametags, and scoreboard.
4. Lobby navigation and server selector.
5. Economy and shop integration.
6. Claims, moderation, audit logging, and rollback integration.
7. Crates and progression systems.
8. Cross-play compatibility checks and Bedrock-friendly menus.

Modules should be isolated, configurable, and disabled safely when optional dependencies are missing.

## Development rules

- Do not commit server worlds, player data, database files, secrets, or generated server JARs.
- Never store passwords, tokens, or private keys in GitHub.
- Test each module on a disposable local server before a production deployment.
- Back up the world before changing Minecraft/Paper versions.
- Prefer supported Paper APIs; avoid NMS unless a feature truly requires it.

## Milestones

- [x] Create an isolated `vmp-next` development branch.
- [x] Document architecture and hosting requirements.
- [ ] Verify the current VMPCore build against the pinned Paper API.
- [ ] Add automated build artifacts.
- [ ] Implement module registry and configuration validation.
- [ ] Test Paper + Geyser + Floodgate cross-play locally.
- [ ] Select a host that meets the resource, persistence, and UDP requirements.
- [ ] Deploy only after a successful backup/restore test.
