use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use feno_mcp_containers::{Containers, tools};
use feno_plugin_sdk::{
    ToolPlugin,
    events::{Sep3415Error, Sep3415EventSource},
    testing,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    task::JoinHandle,
};

const FENO_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const APP_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LABELED_ID: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const KEY: &[u8] = b"only used by synthetic fixtures; 32 bytes minimum";

struct Mock {
    dir: TempDir,
    requests: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

struct Reply {
    status: &'static str,
    headers: &'static str,
    body: Vec<u8>,
}

impl Reply {
    fn body(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: "200 OK",
            headers: "",
            body: body.into(),
        }
    }

    fn json(data: Value) -> Self {
        Self::body(serde_json::to_vec(&data).unwrap())
    }

    fn status(status: &'static str) -> Self {
        Self {
            status,
            headers: "",
            body: Vec::new(),
        }
    }
}

impl Mock {
    fn start(respond: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("engine.sock")).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::clone(&requests);
        let respond = Arc::new(respond);
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let state = Arc::clone(&state);
                let respond = Arc::clone(&respond);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    while !raw.ends_with(b"\r\n\r\n") {
                        let mut chunk = [0; 2048];
                        let n = socket.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                    }
                    let first = std::str::from_utf8(&raw).unwrap().lines().next().unwrap();
                    let request = first.strip_suffix(" HTTP/1.1").unwrap();
                    state.lock().unwrap().push(request.to_owned());
                    let reply = respond(request);
                    let head = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                        reply.status,
                        reply.body.len(),
                        reply.headers,
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&reply.body).await;
                });
            }
        });
        Self {
            dir,
            requests,
            task,
        }
    }

    fn plugin(&self, allow: &str) -> Containers {
        Containers::new(
            &format!("unix://{}/engine.sock", self.dir.path().display()),
            allow,
            KEY,
        )
        .unwrap()
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn inspect(id: &str, name: &str, labels: Value) -> Value {
    json!({
        "Id": id, "Name": name, "RestartCount": 3,
        "Config": {
            "Labels": labels, "Env": ["POSTGRES_PASSWORD=supersecret", "RUST_LOG=info"],
            "Cmd": ["also-secret"], "Image": "example/test:latest", "Tty": false
        },
        "State": {"Status": "exited", "OOMKilled": true, "ExitCode": 137,
            "Health": {"Status": "unhealthy", "Log": [{"ExitCode": 1,
                "Output": "Authorization: Bearer sk-ant-api03-secret123"}]}},
        "Mounts": [{"Source": "/srv/test", "Destination": "/data", "RW": true}],
        "HostConfig": {"Memory": 12345, "PidsLimit": 20}
    })
}

#[tokio::test]
async fn scrubs_environment_and_blocks_protected_names_ids_and_labels() {
    let mock = Mock::start(|request| {
        if request == format!("GET /containers/{LABELED_ID}/json") {
            Reply::json(inspect(
                LABELED_ID,
                "/apparently-safe",
                json!({"dev.fenocroft.managed": "true"}),
            ))
        } else if request.starts_with("GET /containers/") && request.ends_with("/json") {
            Reply::json(inspect(
                FENO_ID,
                "/feno-core-maintainer-primary",
                json!(null),
            ))
        } else {
            Reply::status("500 Unexpected")
        }
    });
    let plugin = mock.plugin("*");
    let result = plugin
        .call("inspect_container", json!({"name_or_id": FENO_ID}))
        .await
        .unwrap();
    assert_eq!(
        result["env"],
        json!(["POSTGRES_PASSWORD=[REDACTED]", "RUST_LOG=[REDACTED]"])
    );
    assert_eq!(result["immutable"], true);
    assert_eq!(result["state"]["OOMKilled"], true);
    assert_eq!(result["mounts"][0]["Destination"], "/data");
    assert_eq!(result["resource_limits"]["Memory"], 12345);
    assert!(
        result["health"]["log"][0]["Output"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );
    for secret in ["supersecret", "also-secret", "sk-ant-api03-secret123"] {
        assert!(!result.to_string().contains(secret));
    }
    for name in [
        "feno-core-maintainer-primary",
        "/feno-core-maintainer-primary",
        FENO_ID,
        &FENO_ID[..12],
        "friendly-alias",
        LABELED_ID,
    ] {
        assert!(
            plugin
                .call("restart_container", json!({"name_or_id": name}))
                .await
                .unwrap_err()
                .to_string()
                .contains("PERMISSION_DENIED"),
            "{name}"
        );
    }
    assert!(
        plugin
            .call("container_logs", json!({"name_or_id": LABELED_ID}))
            .await
            .unwrap_err()
            .to_string()
            .contains("PERMISSION_DENIED")
    );
    assert!(
        mock.requests()
            .iter()
            .all(|line| line.starts_with("GET ") && line.ends_with("/json"))
    );
}

#[tokio::test]
async fn authorizes_only_canonical_name_and_posts_only_to_full_id() {
    let mock = Mock::start(|request| match request {
        "GET /containers/friendly/json" | "GET /containers/friendly-alias/json" => {
            Reply::json(inspect(APP_ID, "/db-primary", json!({})))
        }
        "GET /containers/db-malformed/json" => Reply::json(inspect(
            APP_ID,
            "/db-malformed",
            json!({"dev.fenocroft.managed": true}),
        )),
        _ if request == format!("POST /containers/{APP_ID}/restart") => {
            Reply::status("204 No Content")
        }
        _ => Reply::status("500 Unexpected"),
    });
    let args = json!({"name_or_id": "friendly"});
    assert!(
        mock.plugin("")
            .call("restart_container", args.clone())
            .await
            .is_err()
    );
    assert!(mock.requests().is_empty());
    assert!(
        mock.plugin("friendly*")
            .call("restart_container", args.clone())
            .await
            .is_err()
    );
    let plugin = mock.plugin("other-*, db-*");
    assert!(
        plugin
            .call("restart_container", json!({"name_or_id": "db-malformed"}))
            .await
            .is_err()
    );
    assert!(
        plugin
            .call(
                "restart_container",
                json!({"name_or_id": "friendly", "approved": true})
            )
            .await
            .is_err()
    );
    let result = plugin.call("restart_container", args).await.unwrap();
    assert_eq!(result["restarted"], true);
    assert_eq!(
        mock.requests()
            .iter()
            .filter(|request| request.starts_with("POST "))
            .collect::<Vec<_>>(),
        [&format!("POST /containers/{APP_ID}/restart")]
    );
}

#[tokio::test]
async fn rejects_url_injection_and_does_not_follow_redirects() {
    for host in [
        "tcp://localhost:2375",
        "http://localhost",
        "unix://remote/engine.sock",
        "unix:////engine.sock",
        "unix:///engine.sock?x=1",
        "unix:///%2fengine.sock",
        "relative.sock",
    ] {
        assert!(Containers::new(host, "", KEY).is_err(), "{host}");
    }
    let mock = Mock::start(|_| Reply {
        status: "307 Temporary Redirect",
        headers: "Location: http://elsewhere/containers/json\r\n",
        body: b"must-not-appear".to_vec(),
    });
    let plugin = mock.plugin("*");
    for name in [
        ".",
        "..",
        "//db",
        "db/more",
        "db%2fjson",
        "db?all=true",
        "db#x",
        "db\\json",
        "https://localhost",
        "db\nX-Test: injected",
    ] {
        assert!(
            plugin
                .call("restart_container", json!({"name_or_id": name}))
                .await
                .is_err(),
            "{name}"
        );
    }
    assert!(
        plugin
            .call(
                "container_logs",
                json!({"name_or_id": "db", "since": "1&follow=true"})
            )
            .await
            .is_err()
    );
    assert!(mock.requests().is_empty());
    let error = plugin
        .call("inspect_container", json!({"name_or_id": "db"}))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("307"));
    assert!(!error.contains("must-not-appear"));
    assert_eq!(mock.requests(), ["GET /containers/db/json"]);
}

#[tokio::test]
async fn lists_filtered_containers_with_ports_and_enriched_state() {
    let mock = Mock::start(|request| {
        if request == "GET /containers/json?all=true" {
            Reply::json(json!([
                {"Id": APP_ID, "Names": ["/db-primary"], "Image": "postgres:17",
                    "Ports": [{"PrivatePort": 5432, "PublicPort": 15432, "Type": "tcp"}]},
                {"Id": FENO_ID, "Names": ["/feno-sandbox"]},
            ]))
        } else if request == format!("GET /containers/{APP_ID}/json") {
            Reply::json(inspect(APP_ID, "/db-primary", json!({})))
        } else {
            Reply::status("500 Unexpected")
        }
    });
    let result = mock
        .plugin("")
        .call(
            "list_containers",
            json!({"all": true, "filter_name": "db-*"}),
        )
        .await
        .unwrap();
    let containers = result["containers"].as_array().unwrap();
    assert_eq!(containers.len(), 1);
    let db = &containers[0];
    assert_eq!(db["name"], "db-primary");
    assert_eq!(db["image"], "postgres:17");
    assert_eq!(db["health"], "unhealthy");
    assert_eq!(db["exit_code"], 137);
    assert_eq!(db["restart_count"], 3);
    assert_eq!(db["ports"][0]["PublicPort"], 15432);
}

fn frame(stream: u8, payload: &str, content: &mut Vec<u8>) {
    content.extend_from_slice(&[stream, 0, 0, 0]);
    content.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    content.extend_from_slice(payload.as_bytes());
}

#[tokio::test]
async fn applies_log_stream_filter_redaction_and_both_limits() {
    let mock = Mock::start(|request| {
        if request == "GET /containers/db/json" {
            Reply::json(inspect(APP_ID, "/db", json!({})))
        } else if request
            == format!(
                "GET /containers/{APP_ID}/logs?stdout=false&stderr=true&tail=300&follow=false&since=1767225600.000000000"
            )
        {
            let mut wire = Vec::new();
            frame(1, "do not expose stdout\n", &mut wire);
            frame(2, "old\n", &mut wire);
            frame(
                2,
                "Authorization: Bearer synthetic-api-token POSTGRES_PASSWORD=test-password\n",
                &mut wire,
            );
            frame(2, &"test\n".repeat(299), &mut wire);
            Reply::body(wire)
        } else if request
            == format!(
                "GET /containers/{APP_ID}/logs?stdout=true&stderr=true&tail=100&follow=false"
            )
        {
            let mut wire = Vec::new();
            frame(2, &"🦀".repeat(5000), &mut wire);
            Reply::body(wire)
        } else {
            Reply::status("500 Unexpected")
        }
    });
    let plugin = mock.plugin("");
    let value = plugin.call("container_logs", json!({
        "name_or_id": "db", "stderr_only": true, "since": "2026-01-01T00:00:00Z", "tail_lines": 999
    })).await.unwrap();
    let text = value["logs"].as_str().unwrap();
    assert_eq!(text.lines().count(), 300);
    assert!(text.contains("[REDACTED]"));
    for not_present in ["synthetic-api-token", "test-password", "stdout", "old"] {
        assert!(!text.contains(not_present));
    }
    assert_eq!(value["truncated"], true);
    let value = plugin
        .call("container_logs", json!({"name_or_id": "db"}))
        .await
        .unwrap();
    assert_eq!(value["logs"].as_str().unwrap().len(), 16 * 1024);
    assert_eq!(value["truncated"], true);
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn death(time: u64, action: &str, name: &str, code: &str) -> Value {
    json!({"Type": "container", "Action": action, "Actor": {
        "ID": APP_ID, "Attributes": {"name": name, "containerExitCode": code, "secret": "never return"}
    }, "timeNano": time})
}

fn ndjson(events: &[Value]) -> String {
    events.iter().map(|event| format!("{event}\n")).collect()
}

#[tokio::test]
async fn polls_deltas_with_authenticated_cursors_pagination_and_filters() {
    let records = Arc::new(Mutex::new(Vec::<Value>::new()));
    let source = Arc::clone(&records);
    let mock = Mock::start(move |request| {
        assert!(request.starts_with("GET /events?since=") && request.contains("&until="));
        Reply::body(ndjson(&source.lock().unwrap()))
    });
    let plugin = mock.plugin("");
    let filter = json!({"name_glob": "db-*"});
    let bootstrap = plugin
        .poll_events("container.died", &filter, None, None, 1)
        .await
        .unwrap();
    assert!(bootstrap.events.is_empty());
    assert!(mock.requests().is_empty());
    let time = now_ns();
    records.lock().unwrap().extend([
        death(time.saturating_sub(1_000_000_000), "die", "db-history", "1"),
        death(time, "die", "db-ok", "0"),
        death(time + 1, "died", "db-failed", "1"),
        death(time + 2, "die", "frontend", "1"),
        death(time + 3, "die", "db-oom", "137"),
    ]);
    tokio::time::sleep(Duration::from_millis(5)).await;
    let cursor = bootstrap.cursor.as_deref();
    let page = plugin
        .poll_events("container.died", &filter, cursor, None, 1)
        .await
        .unwrap();
    assert_eq!(
        page.events[0].data,
        json!({"id": APP_ID, "name": "db-failed", "exit_code": 1})
    );
    let timestamp = &page.events[0].timestamp;
    let (_, fraction) = timestamp.split_once('.').unwrap();
    assert_eq!(fraction, &format!("{:09}Z", (time + 1) % 1_000_000_000));
    let parsed =
        time::OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339)
            .unwrap();
    assert_eq!(parsed.unix_timestamp_nanos(), i128::from(time + 1));
    assert!(page.has_more);
    let next = plugin
        .poll_events("container.died", &filter, page.cursor.as_deref(), None, 1)
        .await
        .unwrap();
    assert_eq!(next.events[0].data["name"], "db-oom");
    assert!(!next.has_more);
    let empty = plugin
        .poll_events("container.died", &filter, next.cursor.as_deref(), None, 1)
        .await
        .unwrap();
    assert!(empty.events.is_empty());
    for (args, cursor) in [(&filter, Some("tampered")), (&json!({}), cursor)] {
        let error = plugin
            .poll_events("container.died", args, cursor, None, 1)
            .await
            .unwrap_err();
        assert!(matches!(error, Sep3415Error::InvalidCursor));
    }
}

#[tokio::test]
async fn streams_native_podman_and_docker_unhealthy_events_over_mcp() {
    let mock = Mock::start(|request| {
        assert!(request.starts_with("GET /events?since=") && !request.contains("&until="));
        let time = now_ns();
        let record = |time, action, status, name| {
            json!({
                "Type": "container", "Action": action, "HealthStatus": status, "Actor": {
                    "ID": APP_ID, "Attributes": {"name": name, "private": "never return"}
                }, "timeNano": time
            })
        };
        Reply::body(ndjson(&[
            record(time, "health_status", "healthy", "db-1"),
            record(time + 1, "health_status", "unhealthy", "db-1"),
            record(time + 2, "health_status: unhealthy", "", "db-2"),
            record(time + 3, "health_status: unhealthy", "", "web"),
        ]))
    });
    let mut mcp = testing::spawn_tools_events(mock.plugin(""));
    mcp.initialize().await.unwrap();
    mcp.send(&json!({
        "jsonrpc": "2.0", "id": 9, "method": "events/stream",
        "params": {"name": "container.unhealthy", "arguments": {"name_glob": "db-*"},
            "_meta": {"capabilities": {"extensions": {"io.modelcontextprotocol/events": {}}}}}
    }))
    .await
    .unwrap();
    let (active, names) = tokio::time::timeout(Duration::from_secs(3), async {
        let mut active = false;
        let mut names = Vec::new();
        while let Some(message) = mcp.recv().await.unwrap() {
            match message["method"].as_str() {
                Some("notifications/events/active") => {
                    active = message["params"]["cursor"].is_string();
                }
                Some("notifications/events/event") => {
                    let data = &message["params"]["occurrence"]["data"];
                    assert_eq!(data["health"], "unhealthy");
                    assert!(data.get("private").is_none());
                    names.push(data["name"].as_str().unwrap().to_owned());
                    if names.len() == 2 {
                        break;
                    }
                }
                _ => {}
            }
        }
        (active, names)
    })
    .await
    .unwrap();
    assert!(active);
    assert_eq!(names, ["db-1", "db-2"]);
    mcp.shutdown().await.unwrap();
}

#[test]
fn offline_schema_is_an_array_under_budget() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_feno-mcp-containers"))
        .env_clear()
        .env("CONTAINER_HOST", "invalid")
        .arg("--tools-json")
        .output()
        .unwrap();
    assert!(output.status.success());
    let schemas: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(schemas, tools());
    assert_eq!(schemas.len(), 4);
    assert_eq!(
        schemas
            .iter()
            .filter(|tool| tool["annotations"]["readOnlyHint"] == false)
            .count(),
        1
    );
    testing::assert_tools_token_budget(&schemas, 650);
}
