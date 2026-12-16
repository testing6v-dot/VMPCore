# VMP Network — Next

A custom Minecraft Java server built on Paper, with Bedrock cross-play through Geyser and Floodgate.

## Project goals

- Keep the server engine on Paper; build VMP-specific gameplay and administration as a maintained plugin.
- Support Java and Bedrock clients through Geyser/Floodgate.
- Keep configuration, plugin source, and deployment definitions in Git.
- Keep live world data, player data, credentials, and backups out of Git.
- Build the custom plugin automatically with GitHub Actions.

## Repository layout

- `src/`: VMPCore Java plugin source.
- `docs/ARCHITECTURE.md`: system design and implementation phases.
- `docs/HOSTING.md`: hosting requirements and deployment constraints.
- `.github/workflows/build-vmp.yml`: Java build workflow.

## Build

Requires JDK 25 and Maven:

```bash
mvn -B -DskipTests package
```

The plugin JAR is produced under `target/VMPCore.jar`.

## Current status

The existing VMPCore rank, TAB-list, and scoreboard foundation is preserved. The `vmp-next` branch is the isolated development line; `main` remains unchanged.
