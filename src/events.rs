use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use feno_plugin_sdk::events::{
    CursorCodec, EventDescriptor, EventOccurrence, EventStreamSink, EventsPollPage,
    McpEventDeliveryMode, Sep3415Error, Sep3415EventSource,
};
use globset::GlobMatcher;
use reqwest::{Method, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, macros::format_description};

use crate::engine::READ_TIMEOUT;
use crate::{Containers, MANAGED_LABEL, compile_glob, full_id, normalize_name, protected_name};

const NS_PER_MS: u64 = 1_000_000;
const NS_PER_SEC: u64 = 1_000_000_000;
const MAX_REPLAY_MS: u64 = 3_600_000;
const MAX_RECORD_SIZE: usize = 64 * 1024;
const MAX_POLL_RECORDS: usize = 512;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterArgs {
    name_glob: Option<String>,
    ignore_zero_exit: Option<bool>,
}

struct Filter {
    name: &'static str,
    container: Option<GlobMatcher>,
    ignore_zero_exit: bool,
    codec: CursorCodec,
}

impl Filter {
    fn new(base: &CursorCodec, name: &str, args: &Value) -> Result<Self, Sep3415Error> {
        let args: FilterArgs = serde_json::from_value(args.clone())
            .map_err(|_| Sep3415Error::invalid_params("invalid container event filter"))?;
        let name = match name {
            "container.died" => "container.died",
            "container.unhealthy" if args.ignore_zero_exit.is_none() => "container.unhealthy",
            _ => {
                return Err(Sep3415Error::invalid_params(
                    "unknown event or invalid filter",
                ));
            }
        };
        let ignore_zero_exit = args.ignore_zero_exit.unwrap_or(true);
        let container = args
            .name_glob
            .as_deref()
            .map(compile_glob)
            .transpose()
            .map_err(|_| Sep3415Error::invalid_params("invalid container name glob"))?;
        let scope = json!([name, args.name_glob, ignore_zero_exit]).to_string();
        Ok(Self {
            name,
            container,
            ignore_zero_exit,
            codec: base.scoped(scope),
        })
    }

    fn occurrence(&self, record: &Value, timestamp: u64) -> Option<Observed> {
        if record["Type"].as_str()? != "container" {
            return None;
        }
        let action = record["Action"]
            .as_str()
            .or_else(|| record["status"].as_str())?;
        let actor = &record["Actor"];
        let attrs = &actor["Attributes"];
        let id = full_id(actor["ID"].as_str().or_else(|| record["id"].as_str())).ok()?;
        let name = normalize_name(attrs["name"].as_str()?).ok()?;
        if self
            .container
            .as_ref()
            .is_some_and(|glob| !glob.is_match(name))
            || protected_name(name)
            || attrs[MANAGED_LABEL]
                .as_str()
                .is_some_and(|label| label.trim().eq_ignore_ascii_case("true"))
        {
            return None;
        }
        let exit_code = match self.name {
            "container.died" if matches!(action, "die" | "died" | "exited") => {
                let code = [&attrs["exitCode"], &attrs["containerExitCode"]]
                    .into_iter()
                    .find_map(|value| value.as_i64().or_else(|| value.as_str()?.parse().ok()));
                if self.ignore_zero_exit && code == Some(0) {
                    return None;
                }
                code
            }
            "container.unhealthy"
                if action == "health_status: unhealthy"
                    || (action == "health_status"
                        && (record["HealthStatus"].as_str() == Some("unhealthy")
                            || attrs["health_status"].as_str() == Some("unhealthy"))) =>
            {
                None
            }
            _ => return None,
        };
        let identity = json!([self.name, timestamp, id, name, exit_code]).to_string();
        let event_id = format!("{:x}", Sha256::digest(identity.as_bytes()));
        let event_time =
            OffsetDateTime::from_unix_timestamp_nanos(i64::try_from(timestamp).ok()?.into())
                .ok()?;
        let event_time = event_time
            .format(format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
            ))
            .ok()?;
        let mut data = json!({"id": id, "name": name});
        if self.name == "container.died" {
            data["exit_code"] = json!(exit_code);
        } else {
            data["health"] = json!("unhealthy");
        }
        Some(Observed {
            mark: Mark {
                ns: timestamp,
                id: event_id.clone(),
            },
            occurrence: EventOccurrence {
                event_id,
                name: self.name.to_owned(),
                data,
                cursor: None,
                timestamp: event_time,
            },
        })
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Mark {
    ns: u64,
    id: String,
}

impl Mark {
    fn at(ns: u64) -> Self {
        Self {
            ns,
            id: String::new(),
        }
    }

    fn encode(&self, codec: &CursorCodec) -> Result<String, Sep3415Error> {
        codec.encode(
            self.ns / NS_PER_MS,
            &format!("{}:{}", self.ns % NS_PER_MS, self.id),
        )
    }

    fn decode(codec: &CursorCodec, cursor: &str) -> Result<Self, Sep3415Error> {
        let cursor = codec.decode(cursor)?;
        let (sub_ms, id) = cursor
            .last_id
            .split_once(':')
            .ok_or(Sep3415Error::InvalidCursor)?;
        let sub_ms: u64 = sub_ms.parse().map_err(|_| Sep3415Error::InvalidCursor)?;
        let ns = cursor
            .ts_ms
            .checked_mul(NS_PER_MS)
            .and_then(|ms| ms.checked_add(sub_ms))
            .filter(|&ns| ns <= i64::MAX as u64 && sub_ms < NS_PER_MS)
            .ok_or(Sep3415Error::InvalidCursor)?;
        Ok(Self {
            ns,
            id: id.to_owned(),
        })
    }

    fn replay_floor(self, now: u64, max_age_ms: Option<u64>) -> (Self, bool) {
        let age = max_age_ms.unwrap_or(MAX_REPLAY_MS).min(MAX_REPLAY_MS);
        let earliest = now.saturating_sub(age * NS_PER_MS);
        if self.ns < earliest {
            (Self::at(earliest), true)
        } else {
            (self, false)
        }
    }
}

struct Observed {
    mark: Mark,
    occurrence: EventOccurrence,
}

#[feno_plugin_sdk::async_trait]
impl Sep3415EventSource for Containers {
    fn descriptors(&self) -> Vec<EventDescriptor> {
        [
            ("container.died", "A container exited.", json!({
                "name_glob": {"type": "string", "maxLength": 256},
                "ignore_zero_exit": {"type": "boolean", "default": true}
            })),
            ("container.unhealthy", "A container became unhealthy.", json!({
                "name_glob": {"type": "string", "maxLength": 256}
            })),
        ].into_iter().map(|(name, description, properties)| EventDescriptor {
            name: name.to_owned(), description: description.to_owned(),
            input_schema: json!({"type": "object", "properties": properties, "additionalProperties": false}),
            delivery: vec![McpEventDeliveryMode::Push, McpEventDeliveryMode::Poll],
        }).collect()
    }

    async fn poll_events(
        &self,
        name: &str,
        args: &Value,
        cursor: Option<&str>,
        max_age_ms: Option<u64>,
        limit: usize,
    ) -> Result<EventsPollPage, Sep3415Error> {
        let filter = Filter::new(&self.cursors, name, args)?;
        let now = now_ns()?;
        let Some(cursor) = cursor else {
            return Ok(EventsPollPage::bootstrap(
                Mark::at(now).encode(&filter.codec)?,
            ));
        };
        let (start, mut truncated) =
            Mark::decode(&filter.codec, cursor)?.replay_floor(now, max_age_ms);
        // The small overlap accounts for Podman's floating point timestamp parser.
        let end = now.saturating_sub(NS_PER_MS);
        if start.ns >= end {
            let mut page = EventsPollPage::bootstrap(start.encode(&filter.codec)?);
            page.truncated = truncated;
            return Ok(page);
        }
        let response = self.event_feed(start.ns, Some(end)).await?;
        let mut feed = EventFeed::new(response);
        let mut candidates = Vec::new();
        let mut last_seen = start.ns;
        let mut count = 0;
        while count < MAX_POLL_RECORDS {
            let Some(record) = feed.next().await? else {
                break;
            };
            count += 1;
            let Some(ns) = timestamp(&record).filter(|&ns| ns <= end) else {
                continue;
            };
            last_seen = last_seen.max(ns);
            if let Some(event) = filter
                .occurrence(&record, ns)
                .filter(|event| event.mark > start)
            {
                candidates.push(event);
            }
        }
        // Docker's engine event ring retains at most 256 entries.
        truncated |= count >= 256;
        candidates.sort_unstable_by(|a, b| a.mark.cmp(&b.mark));
        candidates.dedup_by(|a, b| a.mark == b.mark);
        let limit = limit.clamp(1, 100);
        let hit_scan_limit = count == MAX_POLL_RECORDS;
        let mut has_more = candidates.len() > limit || hit_scan_limit;
        let mut events = Vec::new();
        let start_ns = start.ns;
        let mut next = start;
        for mut event in candidates.into_iter().take(limit) {
            event.occurrence.cursor = Some(event.mark.encode(&filter.codec)?);
            next = event.mark;
            events.push(event.occurrence);
        }
        if hit_scan_limit && events.len() < limit && last_seen > next.ns {
            next = Mark::at(last_seen);
        }
        // If the entire scan was overlap, avoid a continuation that cannot make progress.
        if !has_more || (events.is_empty() && next.ns == start_ns) {
            next = Mark::at(end);
            has_more = false;
        }
        Ok(EventsPollPage {
            events,
            cursor: Some(next.encode(&filter.codec)?),
            has_more,
            truncated,
            next_poll_ms: Some(1_000),
        })
    }

    async fn stream_events(
        &self,
        name: &str,
        args: &Value,
        cursor: Option<&str>,
        max_age_ms: Option<u64>,
        sink: EventStreamSink,
    ) -> Result<(), Sep3415Error> {
        let filter = Filter::new(&self.cursors, name, args)?;
        let now = now_ns()?;
        let (mut mark, mut truncated) = match cursor {
            Some(cursor) => Mark::decode(&filter.codec, cursor)?.replay_floor(now, max_age_ms),
            None => (Mark::at(now), false),
        };
        sink.active(mark.encode(&filter.codec)?).await?;
        let response = self.event_feed(mark.ns, None).await?;
        let mut feed = EventFeed::new(response);
        loop {
            let record = tokio::select! {
                _ = sink.closed() => return Ok(()),
                record = feed.next() => record?,
            };
            let Some(record) = record else { break };
            let Some(ns) = timestamp(&record) else {
                continue;
            };
            if let Some(mut event) = filter
                .occurrence(&record, ns)
                .filter(|event| event.mark > mark)
            {
                event.occurrence.cursor = Some(event.mark.encode(&filter.codec)?);
                sink.emit(event.occurrence, truncated).await?;
                mark = event.mark;
                truncated = false;
            }
        }
        Err(Sep3415Error::upstream(
            "container engine event stream ended",
        ))
    }
}

impl Containers {
    async fn event_feed(&self, start: u64, end: Option<u64>) -> Result<Response> {
        let since = engine_time(start.saturating_sub(NS_PER_MS));
        let until = end.map(|end| engine_time(end + 1_000));
        let mut query = vec![
            ("since", since.as_str()),
            ("filters", r#"{"type":["container"]}"#),
        ];
        if let Some(until) = &until {
            query.extend([("until", until.as_str()), ("stream", "false")]);
        }
        self.engine
            .request(Method::GET, &["events"], &query, end.map(|_| READ_TIMEOUT))
            .await
    }
}

struct EventFeed {
    response: Response,
    chunk: Bytes,
}

impl EventFeed {
    fn new(response: Response) -> Self {
        Self {
            response,
            chunk: Bytes::new(),
        }
    }

    async fn next(&mut self) -> Result<Option<Value>> {
        let mut line = Vec::new();
        loop {
            if self.chunk.is_empty() {
                match self.response.chunk().await {
                    Ok(Some(chunk)) => self.chunk = chunk,
                    Ok(None) if line.is_empty() => return Ok(None),
                    Ok(None) => break,
                    Err(_) => bail!("container engine event response interrupted"),
                }
            }
            let newline = self.chunk.iter().position(|byte| *byte == b'\n');
            let n = newline.map_or(self.chunk.len(), |index| index + 1);
            ensure!(
                line.len() + n <= MAX_RECORD_SIZE,
                "container engine event exceeds size limit"
            );
            line.extend_from_slice(&self.chunk.split_to(n));
            if newline.is_some() {
                if line.iter().all(u8::is_ascii_whitespace) {
                    line.clear();
                } else {
                    break;
                }
            }
        }
        Ok(Some(serde_json::from_slice(&line).map_err(|_| {
            anyhow::anyhow!("invalid container engine event JSON")
        })?))
    }
}

fn timestamp(record: &Value) -> Option<u64> {
    record["timeNano"]
        .as_u64()
        .filter(|&value| value > 0)
        .or_else(|| record["time"].as_u64()?.checked_mul(NS_PER_SEC))
}

fn engine_time(ns: u64) -> String {
    format!("{}.{:09}", ns / NS_PER_SEC, ns % NS_PER_SEC)
}

fn now_ns() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_nanos()
        .try_into()?)
}
