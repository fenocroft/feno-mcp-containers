use anyhow::{Context, Result, bail, ensure};
use chrono::DateTime;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Containers, Identity,
    engine::{READ_TIMEOUT, read_prefix},
    normalize_name, redact_secrets,
};

const MAX_LINES: usize = 300;
const MAX_OUTPUT: usize = 16 * 1024;
const MAX_WIRE: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LogsArgs {
    name_or_id: String,
    since: Option<String>,
    tail_lines: Option<usize>,
    #[serde(default)]
    stderr_only: bool,
}

impl Containers {
    pub(crate) async fn logs(&self, args: LogsArgs) -> Result<Value> {
        let target = normalize_name(&args.name_or_id)?;
        let since = args.since.as_deref().map(since_param).transpose()?;
        let inspect = self.inspect(target).await?;
        let identity = Identity::from_inspect(&inspect)?;
        ensure!(
            !identity.immutable,
            "PERMISSION_DENIED: protected container logs are unavailable"
        );
        let tty = inspect["Config"]["Tty"]
            .as_bool()
            .context("missing container TTY state")?;
        ensure!(
            !tty || !args.stderr_only,
            "stderr is merged with stdout for TTY containers"
        );

        let tail = args.tail_lines.unwrap_or(100).min(MAX_LINES);
        if tail == 0 {
            return Ok(json!({"logs": "", "truncated": false}));
        }
        let tail_param = tail.to_string();
        let stdout = if args.stderr_only { "false" } else { "true" };
        let mut query = vec![
            ("stdout", stdout),
            ("stderr", "true"),
            ("tail", tail_param.as_str()),
            ("follow", "false"),
        ];
        if let Some(since) = &since {
            query.push(("since", since));
        }
        let response = self
            .engine
            .request(
                Method::GET,
                &["containers", identity.id, "logs"],
                &query,
                Some(READ_TIMEOUT),
            )
            .await?;
        let (wire, wire_truncated) = read_prefix(response, MAX_WIRE).await?;
        let mut content = if tty {
            wire
        } else {
            demux(&wire, args.stderr_only, wire_truncated)?
        };
        if wire_truncated {
            // Discard the final partial line before redaction so a cut token cannot escape.
            content.truncate(
                content
                    .iter()
                    .rposition(|byte| *byte == b'\n')
                    .map_or(0, |i| i + 1),
            );
        }

        let text = redact_secrets(&String::from_utf8_lossy(&content));
        let end_without_newline = text.strip_suffix('\n').unwrap_or(&text);
        let start = end_without_newline
            .rmatch_indices('\n')
            .nth(tail - 1)
            .map_or(0, |(i, _)| i + 1);
        let text = &text[start..];
        let truncated = wire_truncated || start > 0 || text.len() > MAX_OUTPUT;
        Ok(json!({
            "logs": &text[..text.floor_char_boundary(MAX_OUTPUT)],
            "truncated": truncated,
        }))
    }
}

fn since_param(value: &str) -> Result<String> {
    ensure!(value.len() <= 64, "invalid since length");
    if let Ok(date) = DateTime::parse_from_rfc3339(value) {
        ensure!(
            date.timestamp() >= 0,
            "since must be at or after the Unix epoch"
        );
        return Ok(format!(
            "{}.{:09}",
            date.timestamp(),
            date.timestamp_subsec_nanos()
        ));
    }
    let (seconds, fraction) = value.split_once('.').unwrap_or((value, "0"));
    ensure!(
        !seconds.is_empty()
            && seconds.bytes().all(|c| c.is_ascii_digit())
            && seconds.parse::<i64>().is_ok()
            && (1..=9).contains(&fraction.len())
            && fraction.bytes().all(|c| c.is_ascii_digit()),
        "since must be a Unix timestamp or RFC 3339 date",
    );
    Ok(value.to_owned())
}

fn demux(mut wire: &[u8], stderr_only: bool, truncated: bool) -> Result<Vec<u8>> {
    let mut content = Vec::new();
    while !wire.is_empty() {
        let Some(header) = wire.first_chunk::<8>() else {
            ensure!(truncated, "incomplete container log frame header");
            break;
        };
        ensure!(
            header[1..4] == [0, 0, 0],
            "invalid container log frame header"
        );
        if header[0] != 1 && header[0] != 2 {
            bail!("container engine returned an unsupported log stream");
        }
        let length = u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize;
        wire = &wire[8..];
        let Some((payload, rest)) = wire.split_at_checked(length) else {
            ensure!(truncated, "incomplete container log frame");
            break;
        };
        if !stderr_only || header[0] == 2 {
            content.extend_from_slice(payload);
        }
        wire = rest;
    }
    Ok(content)
}
