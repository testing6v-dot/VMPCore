# Hosting requirements

## Minimum requirements for a real VMP deployment

- Persistent storage for the world and plugin data.
- Enough memory for Paper, Java, Geyser, Floodgate, and the chosen plugins. A 0.5 GB container is not a realistic target for a stable community server.
- A public Java TCP connection.
- A working Bedrock UDP path (direct UDP support or a compatible UDP tunnel).
- A way to make and restore backups.
- No automatic sleep while players expect the server to be online.

## Railway assessment

Railway's Free plan currently provides $5 of monthly usage credit, up to 1 vCPU and 0.5 GB RAM per service, a 0.5 GB volume, and services sleep after 5–10 minutes without outbound traffic. This is useful for experiments, but not a dependable always-on Minecraft host.

Railway's public TCP Proxy exposes TCP. Bedrock cross-play needs UDP reachability. A separate UDP tunnel can bridge that networking gap, but it does not solve the Free plan's small memory/storage budget or sleeping behavior.

Do not create a paid Railway resource or enable billing without the account owner's explicit decision.

## Deployment policy

- Keep the Git repository as the source of truth for code and configuration templates.
- Keep world files and runtime data on persistent storage, never in Git.
- Keep secrets in the host's secret/environment-variable manager.
- Pin the Minecraft/Paper version instead of blindly following latest.
- Validate Java and Bedrock joins before inviting players.
- Verify that backups can actually be restored.

## Current decision

No production host is selected yet. We will not label the server "free 24/7" until a provider's current limits prove that it can meet the requirements above.
