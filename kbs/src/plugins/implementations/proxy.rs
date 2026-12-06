// Copyright (c) 2026 by The Trustee Authors.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use std::{collections::HashMap, time::Duration};

use actix_web::http::Method;
use anyhow::{Context, Result, ensure};
use reqwest::{Client, StatusCode, Url, redirect};
use serde::Deserialize;
use serde_json::Value;

use crate::plugins::plugin_manager::{ClientPlugin, PluginError, PluginResult};

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxyUpstream {
    pub name: String,
    pub endpoint: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub upstreams: Vec<ProxyUpstream>,
    #[serde(default = "default_encrypt_response")]
    pub encrypt_response: bool,
    #[serde(default = "default_upstream_timeout_seconds")]
    pub upstream_timeout_seconds: u64,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
}

fn default_encrypt_response() -> bool {
    true
}

fn default_upstream_timeout_seconds() -> u64 {
    30
}

fn default_max_response_bytes() -> usize {
    8 * 1024 * 1024
}

pub struct Proxy {
    upstreams: HashMap<String, Url>,
    client: Client,
    encrypt_response: bool,
    max_response_bytes: usize,
}

fn parse_origin(endpoint: &str) -> Result<Url> {
    let url = Url::parse(endpoint).context("invalid proxy endpoint")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "proxy endpoint must contain only an HTTP(S) scheme, host, and optional port"
    );
    Ok(url)
}

impl TryFrom<ProxyConfig> for Proxy {
    type Error = anyhow::Error;

    fn try_from(config: ProxyConfig) -> Result<Self> {
        ensure!(
            !config.upstreams.is_empty(),
            "proxy upstreams list is empty"
        );
        let mut upstreams = HashMap::new();
        for ProxyUpstream { name, endpoint } in config.upstreams {
            ensure!(
                !name.trim().is_empty() && !name.contains('/') && name != "." && name != "..",
                "invalid proxy upstream name {name:?}: expected a single path segment"
            );
            let origin = parse_origin(&endpoint)
                .with_context(|| format!("invalid endpoint for proxy upstream {name:?}"))?;
            ensure!(
                !upstreams.contains_key(&name),
                "duplicate proxy upstream name {name:?}"
            );
            upstreams.insert(name, origin);
        }
        ensure!(
            config.upstream_timeout_seconds > 0 && config.max_response_bytes > 0,
            "upstream_timeout_seconds and max_response_bytes must be greater than zero"
        );
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(config.upstream_timeout_seconds))
            .build()?;
        Ok(Self {
            upstreams,
            client,
            encrypt_response: config.encrypt_response,
            max_response_bytes: config.max_response_bytes,
        })
    }
}

impl Proxy {
    fn request_url(&self, path: &[&str], query: &HashMap<String, String>) -> PluginResult<Url> {
        let (name, path) = path.split_first().ok_or_else(|| {
            PluginError::NotFound("proxy upstream name missing from request path".into())
        })?;
        let origin = self
            .upstreams
            .get(*name)
            .ok_or_else(|| PluginError::NotFound(format!("unknown proxy upstream {name:?}")))?;
        if path.iter().any(|part| matches!(*part, "." | "..")) {
            return Err(anyhow::anyhow!("dot segments are not allowed in proxy paths").into());
        }
        let mut url = origin.clone();
        // Append the same decoded segments that KBS authorized, keeping the configured origin.
        url.path_segments_mut()
            .expect("validated HTTP origin")
            .extend(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }
}

#[async_trait::async_trait]
impl ClientPlugin for Proxy {
    async fn handle(
        &self,
        body: &[u8],
        query: &HashMap<String, String>,
        path: &[&str],
        method: &Method,
        _init_data: Option<&Value>,
        _trustee_extensions: &HashMap<String, Value>,
    ) -> PluginResult<Vec<u8>> {
        let url = self.request_url(path, query)?;
        let method = reqwest::Method::from_bytes(method.as_str().as_bytes())
            .context("invalid upstream request method")?;
        let mut response = self
            .client
            .request(method, url)
            .body(body.to_vec())
            .send()
            .await
            .context("upstream request failed")?;

        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(PluginError::NotFound("upstream resource not found".into()));
        }
        if !status.is_success() {
            return Err(anyhow::anyhow!("upstream returned {status}").into());
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.context("reading upstream body")? {
            if chunk.len() > self.max_response_bytes - body.len() {
                return Err(anyhow::anyhow!(
                    "upstream response exceeds max_response_bytes ({})",
                    self.max_response_bytes
                )
                .into());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn validate_auth(
        &self,
        _body: &[u8],
        _query: &HashMap<String, String>,
        _path: &[&str],
        _method: &Method,
    ) -> PluginResult<bool> {
        // This plugin has no admin endpoint
        Ok(false)
    }

    async fn encrypted(
        &self,
        _body: &[u8],
        _query: &HashMap<String, String>,
        _path: &[&str],
        _method: &Method,
    ) -> PluginResult<bool> {
        Ok(self.encrypt_response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    #[rstest]
    #[case("file:///tmp/service")]
    #[case("https://user:password@backend.example")]
    #[case("https://backend.example/api")]
    #[case("https://backend.example/?key=value")]
    #[case("https://backend.example/#fragment")]
    fn rejects_invalid_upstream(#[case] url: &str) {
        assert!(parse_origin(url).is_err());
    }

    #[rstest]
    #[case(json!({}))]
    #[case(json!({"upstream_url": "http://old"}))]
    #[case(json!({"upstream_url": "http://old", "upstreams": [{"name": "web", "endpoint": "https://web"}]}))]
    fn rejects_invalid_config_fields(#[case] value: Value) {
        assert!(serde_json::from_value::<ProxyConfig>(value).is_err());
    }

    #[rstest]
    #[case(json!({"upstreams": []}))]
    #[case(json!({"upstreams": [{"name": "web", "endpoint": "http://one"}, {"name": "web", "endpoint": "http://two"}]}))]
    #[case(json!({"upstreams": [{"name": "", "endpoint": "http://web"}]}))]
    #[case(json!({"upstreams": [{"name": "team/web", "endpoint": "http://web"}]}))]
    #[case(json!({"upstreams": [{"name": "..", "endpoint": "http://web"}]}))]
    #[case(json!({"upstreams": [{"name": "web", "endpoint": "https://backend.example/private"}]}))]
    fn rejects_invalid_routing_config(#[case] value: Value) {
        let config = serde_json::from_value::<ProxyConfig>(value).unwrap();
        assert!(Proxy::try_from(config).is_err());
    }

    #[rstest]
    #[case::default("", true)]
    #[case::disabled("encrypt_response = false", false)]
    #[case::enabled("encrypt_response = true", true)]
    #[tokio::test]
    async fn response_encryption_follows_config(
        #[case] setting: &str,
        #[case] expected: bool,
    ) -> Result<()> {
        let config: ProxyConfig = toml::from_str(&format!(
            "upstreams = [{{ name = 'web', endpoint = 'https://web.example.com' }}]\n{setting}"
        ))?;
        let proxy = Proxy::try_from(config)?;
        for method in [Method::GET, Method::POST, Method::PUT, Method::DELETE] {
            assert_eq!(
                proxy
                    .encrypted(&[], &HashMap::new(), &["web"], &method)
                    .await?,
                expected,
                "{method}"
            );
        }
        Ok(())
    }

    #[test]
    fn named_upstream_strips_only_the_name() -> Result<()> {
        let config = serde_json::from_value::<ProxyConfig>(json!({
            "upstreams": [{"name": "web", "endpoint": "https://backend.example:8443"}]
        }))?;
        let proxy = Proxy::try_from(config)?;
        let query = HashMap::from([("message".into(), "hello & goodbye".into())]);
        let url = proxy.request_url(&["web", "docs", "chapter 1", ""], &query)?;
        assert_eq!(
            url.as_str(),
            "https://backend.example:8443/docs/chapter%201/?message=hello+%26+goodbye"
        );
        assert_eq!(proxy.request_url(&["web"], &query)?.path(), "/");
        assert_eq!(proxy.request_url(&["web", ""], &query)?.path(), "/");
        assert!(proxy.request_url(&["web", ".."], &query).is_err());
        assert!(matches!(
            proxy.request_url(&[], &query),
            Err(PluginError::NotFound(_))
        ));
        assert!(matches!(
            proxy.request_url(&["index.html"], &query),
            Err(PluginError::NotFound(_))
        ));
        Ok(())
    }
}
