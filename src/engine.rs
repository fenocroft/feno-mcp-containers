use std::{path::Path, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Method, Response, Url};
use serde::de::DeserializeOwned;

pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(10);
const JSON_LIMIT: usize = 2 * 1024 * 1024;

pub(crate) fn socket_path(value: &str) -> Result<&Path> {
    let path = value.strip_prefix("unix://").unwrap_or(value);
    ensure!(
        path.starts_with('/')
            && !path.starts_with("//")
            && path.len() > 1
            && !path.ends_with('/')
            && !path.contains(['?', '#', '%', '\\'])
            && !path.chars().any(char::is_control),
        "CONTAINER_HOST must be an absolute Unix socket path or unix:///path"
    );
    Ok(Path::new(path))
}

pub(crate) struct Engine(Client);

impl Engine {
    pub(crate) fn new(path: &Path) -> Result<Self> {
        Ok(Self(
            Client::builder()
                .unix_socket(path)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .connect_timeout(READ_TIMEOUT)
                .build()?,
        ))
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        body_timeout: Option<Duration>,
    ) -> Result<Response> {
        let mut url = Url::parse("http://localhost/").expect("fixed engine origin");
        url.path_segments_mut()
            .expect("fixed hierarchical engine origin")
            .pop_if_empty()
            .extend(segments);
        let mut request = self.0.request(method, url).query(query);
        if let Some(timeout) = body_timeout {
            request = request.timeout(timeout);
        }
        let response = tokio::time::timeout(body_timeout.unwrap_or(READ_TIMEOUT), request.send())
            .await
            .context("container engine request timed out")?
            .map_err(|_| anyhow::anyhow!("container engine request failed"))?;
        if !response.status().is_success() {
            bail!(EngineStatus(response.status()));
        }
        Ok(response)
    }

    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T> {
        let response = self
            .request(Method::GET, segments, query, Some(READ_TIMEOUT))
            .await?;
        let (body, truncated) = read_prefix(response, JSON_LIMIT).await?;
        ensure!(!truncated, "container engine JSON exceeds size limit");
        serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("invalid container engine JSON"))
    }
}

#[derive(Debug)]
pub(crate) struct EngineStatus(pub(crate) reqwest::StatusCode);

impl std::fmt::Display for EngineStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "container engine returned HTTP {}", self.0.as_u16())
    }
}

impl std::error::Error for EngineStatus {}

pub(crate) async fn read_prefix(mut response: Response, limit: usize) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("container engine response interrupted"))?
    {
        let remaining = limit - body.len();
        if chunk.len() > remaining {
            body.extend_from_slice(&chunk[..remaining]);
            return Ok((body, true));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}
