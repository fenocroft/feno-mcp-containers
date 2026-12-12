mod engine;
mod events;
mod logs;

use std::{env, sync::LazyLock, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use engine::{Engine, EngineStatus, socket_path};
use feno_plugin_sdk::{ToolPlugin, events::CursorCodec};
use futures_util::{StreamExt, TryStreamExt, stream};
use globset::{Glob, GlobMatcher};
use regex::Regex;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

const MANAGED_LABEL: &str = "dev.fenocroft.managed";
const CONTAINER_LIST_LIMIT: usize = 100;

pub struct Containers {
    engine: Engine,
    restart: Vec<GlobMatcher>,
    cursors: CursorCodec,
}

impl Containers {
    pub fn from_env() -> Result<Self> {
        let host = match env::var("CONTAINER_HOST") {
            Ok(host) => host,
            Err(env::VarError::NotPresent) => {
                env::var("XDG_RUNTIME_DIR").context(
                    "set XDG_RUNTIME_DIR for rootless Podman or set CONTAINER_HOST explicitly",
                )? + "/podman/podman.sock"
            }
            Err(error) => return Err(error).context("invalid CONTAINER_HOST"),
        };
        let restart = optional_env("CONTAINERS_ALLOW_RESTART_GLOBS")?;
        let cursor_key = optional_env("CONTAINERS_CURSOR_KEY")?;
        let mut random_key = [0; 32];
        let key = match cursor_key.as_deref() {
            Some(key) => key.as_bytes(),
            None => {
                getrandom::fill(&mut random_key)
                    .map_err(|_| anyhow::anyhow!("could not generate event cursor key"))?;
                &random_key
            }
        };
        Self::new(&host, restart.as_deref().unwrap_or_default(), key)
    }

    pub fn new(host: &str, restart_globs: &str, cursor_key: &[u8]) -> Result<Self> {
        let path = socket_path(host)?;
        let restart = restart_globs
            .split(',')
            .map(str::trim)
            .filter(|pattern| !pattern.is_empty())
            .map(compile_glob)
            .collect::<Result<_>>()
            .context("invalid CONTAINERS_ALLOW_RESTART_GLOBS")?;
        Ok(Self {
            engine: Engine::new(path)?,
            restart,
            cursors: CursorCodec::new(cursor_key)?.scoped(path.as_os_str().as_encoded_bytes()),
        })
    }

    async fn inspect(&self, target: &str) -> Result<Value> {
        self.engine.json(&["containers", target, "json"], &[]).await
    }

    async fn list(&self, args: ListArgs) -> Result<Value> {
        let filter = args.filter_name.as_deref().map(compile_glob).transpose()?;
        let all = if args.all { "true" } else { "false" };
        let summaries: Vec<Value> = self
            .engine
            .json(&["containers", "json"], &[("all", all)])
            .await?;
        let candidates: Vec<_> = summaries
            .into_iter()
            .filter(|summary| {
                filter.as_ref().is_none_or(|filter| {
                    summary["Names"].as_array().is_some_and(|names| {
                        names.iter().filter_map(Value::as_str).any(|name| {
                            normalize_name(name).is_ok_and(|name| filter.is_match(name))
                        })
                    })
                })
            })
            .take(CONTAINER_LIST_LIMIT + 1)
            .collect();
        let truncated = candidates.len() > CONTAINER_LIST_LIMIT;
        let filter = filter.as_ref();
        let containers: Vec<_> = stream::iter(candidates.into_iter().take(CONTAINER_LIST_LIMIT))
            .map(|summary| async move {
                let id = full_id(summary["Id"].as_str())?;
                let inspect = match self.inspect(id).await {
                    Ok(inspect) => inspect,
                    Err(error) if error.downcast_ref::<EngineStatus>()
                        .is_some_and(|status| status.0 == StatusCode::NOT_FOUND) => return Ok(None),
                    Err(error) => return Err(error),
                };
                let identity = Identity::from_inspect(&inspect)?;
                ensure!(identity.id == id, "container engine returned a mismatched ID");
                if filter.is_some_and(|filter| !filter.is_match(identity.name)) {
                    return Ok(None);
                }
                let ports: Vec<_> = items(&summary["Ports"], 64)
                    .map(|port| fields(port, &["IP", "PrivatePort", "PublicPort", "Type"]))
                    .collect();
                Ok(Some(json!({
                    "id": id, "name": identity.name, "immutable": identity.immutable,
                    "image": scalar(&summary["Image"]), "state": scalar(&inspect["State"]["Status"]),
                    "health": scalar(&health(&inspect)["Status"]),
                    "exit_code": inspect["State"]["ExitCode"].as_i64(),
                    "restart_count": inspect["RestartCount"].as_u64(), "ports": ports,
                })))
            })
            .buffered(8)
            .try_collect()
            .await?;
        Ok(json!({
            "containers": containers.into_iter().flatten().collect::<Vec<_>>(),
            "truncated": truncated,
        }))
    }

    async fn restart(&self, target: &str) -> Result<Value> {
        if protected_name(target) || self.restart.is_empty() {
            bail!("PERMISSION_DENIED: container restart is disabled or target is protected");
        }
        let inspect = self.inspect(target).await?;
        let identity = Identity::from_inspect(&inspect).map_err(|_| {
            anyhow::anyhow!("PERMISSION_DENIED: container identity could not be verified")
        })?;
        // Authorize only the engine's canonical name. Send the immutable ID, never the alias.
        if identity.immutable || !self.restart.iter().any(|glob| glob.is_match(identity.name)) {
            bail!("PERMISSION_DENIED: container is protected or outside the restart allowlist");
        }
        // fenod applies `require_approval` before invoking this mutating tool.
        self.engine
            .request(
                Method::POST,
                &["containers", identity.id, "restart"],
                &[],
                Some(Duration::from_secs(30)),
            )
            .await?;
        Ok(json!({"id": identity.id, "name": identity.name, "restarted": true}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    #[serde(default)]
    all: bool,
    filter_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetArgs {
    name_or_id: String,
}

#[feno_plugin_sdk::async_trait]
impl ToolPlugin for Containers {
    fn tools(&self) -> Vec<Value> {
        tools()
    }

    async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "list_containers" => self.list(parse_args(arguments)?).await,
            "inspect_container" => {
                let args: TargetArgs = parse_args(arguments)?;
                inspection(&self.inspect(normalize_name(&args.name_or_id)?).await?)
            }
            "container_logs" => self.logs(parse_args(arguments)?).await,
            "restart_container" => {
                let args: TargetArgs = parse_args(arguments)?;
                self.restart(normalize_name(&args.name_or_id)?).await
            }
            _ => bail!("unknown container tool"),
        }
    }
}

pub fn tools() -> Vec<Value> {
    fn tool(name: &str, description: &str, properties: Value, target: bool, read: bool) -> Value {
        let required = if target { vec!["name_or_id"] } else { vec![] };
        json!({
            "name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties,
                "required": required, "additionalProperties": false},
            "annotations": {"readOnlyHint": read}
        })
    }
    vec![
        tool(
            "list_containers",
            "List container status and ports.",
            json!({
                "all": {"type": "boolean"}, "filter_name": {"type": "string", "description": "Name glob"}
            }),
            false,
            true,
        ),
        tool(
            "inspect_container",
            "Inspect state, mounts, limits and redacted environment names.",
            json!({"name_or_id": {"type": "string"}}),
            true,
            true,
        ),
        tool(
            "container_logs",
            "Read up to 300 lines or 16 KiB of redacted logs.",
            json!({
                "name_or_id": {"type": "string"},
                "since": {"type": "string", "description": "Unix timestamp or RFC 3339"},
                "tail_lines": {"type": "integer", "minimum": 0, "maximum": 300},
                "stderr_only": {"type": "boolean"}
            }),
            true,
            true,
        ),
        tool(
            "restart_container",
            "Restart an allowlisted container with fenod approval.",
            json!({"name_or_id": {"type": "string"}}),
            true,
            false,
        ),
    ]
}

struct Identity<'a> {
    id: &'a str,
    name: &'a str,
    immutable: bool,
}

impl<'a> Identity<'a> {
    fn from_inspect(inspect: &'a Value) -> Result<Self> {
        let id = full_id(inspect["Id"].as_str())?;
        let name = normalize_name(inspect["Name"].as_str().unwrap_or_default())?;
        let config = inspect["Config"]
            .as_object()
            .context("missing container configuration")?;
        let managed = match config.get("Labels") {
            None | Some(Value::Null) => false,
            Some(Value::Object(labels)) => match labels.get(MANAGED_LABEL) {
                None => false,
                Some(Value::String(value)) => value.trim().eq_ignore_ascii_case("true"),
                Some(_) => bail!("invalid container protection label"),
            },
            Some(_) => bail!("invalid container label map"),
        };
        Ok(Self {
            id,
            name,
            immutable: protected_name(name) || managed,
        })
    }
}

fn inspection(inspect: &Value) -> Result<Value> {
    let identity = Identity::from_inspect(inspect)?;
    let env: Vec<_> = items(&inspect["Config"]["Env"], 256)
        .filter_map(Value::as_str)
        .filter_map(|entry| entry.split_once('=').map(|(key, _)| key))
        .filter(|key| {
            !key.is_empty()
                && key.len() <= 128
                && key
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        })
        .map(|key| format!("{key}=[REDACTED]"))
        .collect();
    let mounts: Vec<_> = items(&inspect["Mounts"], 64)
        .map(|mount| {
            fields(
                mount,
                &["Type", "Name", "Source", "Destination", "RW", "Propagation"],
            )
        })
        .collect();
    let health = health(inspect);
    let log: Vec<_> = items(&health["Log"], 10)
        .map(|entry| fields(entry, &["Start", "End", "ExitCode", "Output"]))
        .collect();
    Ok(json!({
        "id": identity.id, "name": identity.name, "immutable": identity.immutable,
        "image": scalar(&inspect["Config"]["Image"]),
        "state": fields(&inspect["State"], &[
            "Status", "Running", "Paused", "Restarting", "OOMKilled", "Dead",
            "ExitCode", "StartedAt", "FinishedAt",
        ]),
        "restart_count": inspect["RestartCount"].as_u64(),
        "health": {"status": scalar(&health["Status"]),
            "failing_streak": health["FailingStreak"].as_u64(), "log": log},
        "mounts": mounts,
        "resource_limits": fields(&inspect["HostConfig"], &[
            "Memory", "MemoryReservation", "MemorySwap", "NanoCpus", "CpuShares",
            "CpuPeriod", "CpuQuota", "CpusetCpus", "CpusetMems", "PidsLimit", "BlkioWeight",
        ]),
        "env": env,
    }))
}

fn health(inspect: &Value) -> &Value {
    let state = &inspect["State"];
    if state["Health"].is_object() {
        &state["Health"]
    } else {
        &state["Healthcheck"]
    }
}

fn items(value: &Value, limit: usize) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten().take(limit)
}

fn fields(value: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .filter_map(|key| Some(((*key).to_owned(), scalar(value.get(key)?))))
        .collect()
}

fn scalar(value: &Value) -> Value {
    match value {
        Value::String(text) => {
            let redacted = redact_secrets(text);
            json!(&redacted[..redacted.floor_char_boundary(1024)])
        }
        Value::Number(_) | Value::Bool(_) => value.clone(),
        _ => Value::Null,
    }
}

fn redact_secrets(text: &str) -> String {
    static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(\b(?:[a-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)|database_url|redis_url)["']?[ \t]*[:=][ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^ \t\r\n,;"']+)"#,
        ).expect("valid credential regex")
    });
    static URI_CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)([a-z][a-z0-9+.-]*://)[^/@\s:"'<>]+:[^/@\s"'<>]+@"#)
            .expect("valid URI credential regex")
    });
    static BASIC_AUTH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(authorization["']?[ \t]*:[ \t]*["']?basic[ \t]+)[a-z0-9+/=]+"#)
            .expect("valid Basic auth regex")
    });
    let text = feno_plugin_sdk::redact_secrets(text);
    let text = BASIC_AUTH.replace_all(&text, "${1}[REDACTED]");
    let text = URI_CREDENTIAL.replace_all(&text, "${1}[REDACTED]@");
    CREDENTIAL.replace_all(&text, "${1}[REDACTED]").into_owned()
}

fn normalize_name(value: &str) -> Result<&str> {
    let name = value.strip_prefix('/').unwrap_or(value);
    ensure!(
        name.len() <= 255
            && name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
        "invalid container name or ID"
    );
    Ok(name)
}

fn protected_name(name: &str) -> bool {
    name.starts_with("feno-")
}

fn full_id(value: Option<&str>) -> Result<&str> {
    value
        .filter(|id| id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()))
        .context("missing or invalid canonical container ID")
}

fn compile_glob(pattern: &str) -> Result<GlobMatcher> {
    ensure!(
        !pattern.is_empty() && pattern.len() <= 256,
        "invalid name glob length"
    );
    Glob::new(pattern)
        .map(|glob| glob.compile_matcher())
        .context("invalid name glob")
}

fn parse_args<T: DeserializeOwned>(value: Value) -> Result<T> {
    ensure!(value.is_object(), "arguments must be an object");
    serde_json::from_value(value).map_err(|_| anyhow::anyhow!("invalid arguments"))
}

fn optional_env(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("invalid {name}")),
    }
}
