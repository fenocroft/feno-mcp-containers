# feno-mcp-containers

A host-side stdio MCP server for rootless Podman, Docker, and Docker Compose containers. It uses the engine's Docker-compatible API over a Unix socket. The socket stays on the host; do not mount it into a `feno-croft` sandbox.

## Build and configure

```sh
cargo build --release --locked
cargo test --locked
./target/release/feno-mcp-containers --tools-json
```

`--tools-json` prints the four tool definitions as a JSON array without opening a socket or reading configuration.

| Environment variable | Meaning |
| --- | --- |
| `CONTAINER_HOST` | Absolute socket path or `unix:///absolute/path`. Defaults to `$XDG_RUNTIME_DIR/podman/podman.sock`. Set `unix:///var/run/docker.sock` explicitly for standard Docker, or use your rootless Docker socket. TCP and SSH endpoints are unsupported. |
| `CONTAINERS_ALLOW_RESTART_GLOBS` | Comma-separated, case-sensitive globs matched against canonical container names. Empty or unset disables every restart. |
| `CONTAINERS_CURSOR_KEY` | Optional secret of at least 32 bytes. Use a stable, randomly generated value to resume event cursors across plugin restarts. If unset, cursors are valid only for the current plugin process. |

Run the plugin as the `fenod` user, with access to the chosen host socket. For rootless Podman, the user's `podman.socket` systemd unit must be available. Access to a rootful Docker socket carries host privileges.

Example `fenod.toml` excerpts (merge the agent tables into an existing agent):

```toml
[mcp_plugins.containers]
transport = "stdio"
command = "/usr/bin/feno-mcp-containers"
env_passthrough = ["XDG_RUNTIME_DIR", "CONTAINER_HOST", "CONTAINERS_ALLOW_RESTART_GLOBS"]
call_timeout_ms = 45000
max_output_bytes = 65536

[mcp_plugins.containers.env_from_host]
CONTAINERS_CURSOR_KEY = "FENO_CONTAINERS_CURSOR_KEY"

[[agents.mcp]]
plugin = "containers"
expose_tools = ["list_containers", "inspect_container", "container_logs", "restart_container"]
readonly_tools = ["list_containers", "inspect_container", "container_logs"]

[agents.policy]
require_approval = ["mcp.containers.restart_container"]

[[agents.mcp_events]]
plugin = "containers"
event = "container.died"
arguments = { name_glob = "myapp-*", ignore_zero_exit = true }
delivery = "push"
max_run_mode = "readonly"
```

Set `FENO_CONTAINERS_CURSOR_KEY` or omit its mapping. For read-only deployment, leave the restart allowlist empty and omit `restart_container` from `expose_tools`. Before enabling restarts, configure `require_approval` as above. `fenod` is the approval authority: the plugin's stdio interface is for trusted host callers and accepts no approval flag from tool arguments.

## Tools

| Tool | Inputs and result |
| --- | --- |
| `list_containers` | `all` defaults to `false`; `filter_name` is an optional name glob. Returns up to 100 containers with IDs, names, images, state, health, exit codes, restart counts, port mappings, and an `immutable` flag. |
| `inspect_container` | `name_or_id` accepts a name, full ID, or unique short ID. Returns state including `OOMKilled`, healthcheck history, mounts, resource limits, and `env` entries such as `DATABASE_URL=[REDACTED]`. |
| `container_logs` | `name_or_id`, optional `since` (Unix timestamp or RFC 3339), `tail_lines` (default 100, max 300), and `stderr_only` (default `false`). Returns `logs` and `truncated`; log text is capped at 16 KiB and scrubbed for common credential formats. TTY output has no separable stderr. |
| `restart_container` | `name_or_id`. The plugin checks the engine-resolved canonical name and labels, matches the canonical name against the restart allowlist, and sends the restart request using the full container ID. `fenod` must approve the call. |

Containers named `feno-*` or labeled `dev.fenocroft.managed=true` are immutable and their logs are unavailable through this plugin, including when addressed by aliases or IDs. The engine API does not offer an atomic check-and-restart operation; identify managed containers by label at creation to preserve protection across externally initiated renames.

## SEP-3415 events

Both events support `events/stream` (live engine `/events`) and `events/poll` (bounded replay). The first subscription without a cursor starts at the current time.

| Event | Filters |
| --- | --- |
| `container.died` | Optional `name_glob`; `ignore_zero_exit` defaults to `true`. |
| `container.unhealthy` | Optional `name_glob`. |

Replay is subject to the engine's event retention and the requested age (capped at one hour). Docker keeps only its most recent engine events; refresh state with the read tools after a replay gap. Tests use temporary Unix sockets and synthetic Docker/Podman responses, including the restart test.
