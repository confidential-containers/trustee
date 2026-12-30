// Copyright (c) 2026 by Trustee Contributors.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

//! SPIRE plugin.
//!
//! Provides SPIFFE SVIDs to attested workloads via the SPIRE Delegated
//! Identity API.
//!
//! This plugin integrates with an existing SPIRE agent/server.
//! The plugin provides selectors to the SPIRE agent and gets an SVID
//! in return.
//!
//! Selectors are derived from validated-identifiers, which are extracted
//! from hw evidence and init-data plaintext in the attestation service policy.
//! Selectors can match existing k8s selectors or be issued as Trustee-specific
//! selectors.
//!
//! - `GET x509-svid`: an X.509-SVID for the calling workload.
//! - `GET x509-bundles`: the current X.509 trust bundle(s).
//! - `GET jwt-svid?audience=<audience>`: JWT-SVID(s) for the calling workload/audience
//! - `GET jwt-bundles`: the current JWT trust bundle(s)
//!
//! See `kbs/docs/plugins/spire.md` for setup and configuration details.

use std::collections::HashMap;

use actix_web::http::Method;
use anyhow::{Context, Error, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spire_api::selectors::Selector;
use spire_api::{DelegateAttestationRequest, DelegatedIdentityClient};
use tracing::{debug, error, warn};

use crate::plugins::plugin_manager::{ClientPlugin, PluginResult};

fn default_k8s_selector_prefix() -> String {
    "k8s".to_string()
}

fn default_trustee_selector_prefix() -> String {
    "trustee".to_string()
}

// Pod-level selector key names that are provided by the SPIRE
// workload attestor. Plugin handles these selectors specially.
const KNOWN_K8S_SELECTOR_KEYS: &[&str] = &[
    "ns",
    "ns-label",
    "sa",
    "node-name",
    "pod-label",
    "pod-owner",
    "pod-owner-uid",
    "pod-uid",
    "pod-name",
    "pod-image",
    "pod-image-count",
    "pod-init-image",
    "pod-init-image-count",
];

fn default_attested_selector_value() -> String {
    "true".to_string()
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SpirePluginConfig {
    /// Filesystem path to the SPIRE Agent admin (Delegated Identity API)
    /// Unix domain socket, e.g. `/run/spire/sockets/admin.sock`.
    pub admin_socket_path: String,

    /// Value used for the always-added `trustee:<value>` marker selector.
    #[serde(default = "default_attested_selector_value")]
    pub attested_selector_value: String,

    /// SPIRE selector type used for `validated_identifiers` keys that match a
    /// selector name SPIRE's built-in k8s workload attestor actually produces
    /// (see `KNOWN_K8S_SELECTOR_KEYS`). By default, this will produce some
    /// selectors that are identical to what the k8s attestor would produce.
    /// If this is not desirable, specify your own selector type.
    #[serde(default = "default_k8s_selector_prefix")]
    pub k8s_selector_prefix: String,

    /// Selector type for selectors that are not provided by the SPIRE k8s
    /// workload attestor. These are Trustee-specific selectors. By default
    /// the type is "trustee".
    #[serde(default = "default_trustee_selector_prefix")]
    pub trustee_selector_prefix: String,
}

impl TryFrom<SpirePluginConfig> for SpirePlugin {
    type Error = Error;

    fn try_from(config: SpirePluginConfig) -> Result<Self> {
        Ok(SpirePlugin {
            admin_socket_path: config.admin_socket_path,
            attested_selector_value: config.attested_selector_value,
            k8s_selector_prefix: config.k8s_selector_prefix,
            trustee_selector_prefix: config.trustee_selector_prefix,
        })
    }
}

/// SPIRE plugin object.
#[derive(Debug)]
pub struct SpirePlugin {
    admin_socket_path: String,
    attested_selector_value: String,
    k8s_selector_prefix: String,
    trustee_selector_prefix: String,
}

#[derive(Debug, Serialize)]
pub struct SpireSvidResponse {
    pub spiffe_id: String,
    /// DER-encoded X.509 certificate chain, leaf first.
    pub cert_chain: Vec<Vec<u8>>,
    /// DER-encoded PKCS#8 private key.
    pub private_key: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct SpireX509BundlesResponse {
    /// Map of trust domain names to DER x509 trust bundles
    pub bundles: HashMap<String, Vec<Vec<u8>>>,
}

#[derive(Debug, Serialize)]
pub struct SpireJwtSvid {
    pub spiffe_id: String,
    /// The serialized JWT token.
    pub token: String,
    /// Usage hint to disambiguate which SVID to use
    pub hint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SpireJwtBundlesResponse {
    /// Map of trust domain names to a JWKS document (`{"keys": [...]}`).
    pub bundles: HashMap<String, Value>,
}

fn parse_selector(
    key: &str,
    value: &Value,
    k8s_prefix: &str,
    trustee_prefix: &str,
) -> Option<Selector> {
    let selector_type = if KNOWN_K8S_SELECTOR_KEYS.contains(&key) {
        k8s_prefix
    } else {
        trustee_prefix
    };

    // Parse as string without quotes
    let value = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        // Nested identifiers are not supported.
        Value::Null | Value::Array(_) | Value::Object(_) => return None,
    };

    Some(Selector::Generic((
        selector_type.to_string(),
        format!("{key}:{value}"),
    )))
}

/// Turns `ear.trustee.identifiers/validated` object into SPIRE
/// selectors.
fn selectors_from_validated_identifiers(
    validated: &Value,
    attested_selector_value: &str,
    k8s_prefix: &str,
    trustee_prefix: &str,
) -> Vec<Selector> {
    let mut selectors = Vec::new();

    if let Value::Object(map) = validated {
        for (key, value) in map {
            match value {
                // If we find an array, make a selector for each element.
                Value::Array(items) => {
                    selectors.extend(
                        items.iter().filter_map(|item| {
                            parse_selector(key, item, k8s_prefix, trustee_prefix)
                        }),
                    );
                }
                value => selectors.extend(parse_selector(key, value, k8s_prefix, trustee_prefix)),
            }
        }
    }

    // Add the default selector, which is always present.
    selectors.push(Selector::Generic((
        trustee_prefix.to_string(),
        attested_selector_value.to_string(),
    )));

    selectors
}

impl SpirePlugin {
    fn selectors_for_request(
        &self,
        trustee_extensions: &HashMap<String, Value>,
    ) -> Result<Vec<Selector>> {
        let validated_identifiers = trustee_extensions
            .get("ear.trustee.identifiers")
            .and_then(|identifiers| identifiers.get("validated"))
            .context("No validated identifiers found")?;

        Ok(selectors_from_validated_identifiers(
            validated_identifiers,
            &self.attested_selector_value,
            &self.k8s_selector_prefix,
            &self.trustee_selector_prefix,
        ))
    }

    async fn connect(&self) -> Result<DelegatedIdentityClient> {
        let endpoint = format!("unix://{}", self.admin_socket_path);

        DelegatedIdentityClient::connect_to(&endpoint)
            .await
            .inspect_err(|e| {
                error!(
                    admin_socket_path = %self.admin_socket_path,
                    endpoint = %endpoint,
                    error = %e,
                    "SPIRE plugin: failed to connect to the SPIRE Agent admin socket"
                );
            })
            .context("Failed to connect to the SPIRE Agent admin socket")
    }

    async fn fetch_svid(&self, selectors: Vec<Selector>) -> Result<SpireSvidResponse> {
        debug!(?selectors, "SPIRE plugin: fetching X.509-SVID");

        let client = self.connect().await?;

        let svid = client
            .fetch_x509_svid(DelegateAttestationRequest::Selectors(selectors.clone()))
            .await
            .inspect_err(|e| {
                error!(
                    ?selectors,
                    error = %e,
                     "failed to fetch an X.509-SVID from the SPIRE Agent"
                );
            })
            .context("Failed to fetch an X.509-SVID from the SPIRE Agent")?;

        Ok(SpireSvidResponse {
            spiffe_id: svid.spiffe_id().to_string(),
            cert_chain: svid
                .cert_chain()
                .iter()
                .map(|cert| cert.as_bytes().to_vec())
                .collect(),
            private_key: svid.private_key().as_bytes().to_vec(),
        })
    }

    /// Fetches the current trust bundle(s) - own trust domain plus any
    /// federated ones - with no selectors (see `SpireX509BundlesResponse`).
    async fn fetch_bundles(&self) -> Result<SpireX509BundlesResponse> {
        debug!("SPIRE plugin: fetching X.509 trust bundles");
        let client = self.connect().await?;

        let bundle_set = client
            .fetch_x509_bundles()
            .await
            .inspect_err(|e| {
                error!(
                    error = %e,
                    "SPIRE plugin: failed to fetch X.509 trust bundles from the SPIRE Agent"
                );
            })
            .context("Failed to fetch X.509 trust bundles from the SPIRE Agent")?;

        let bundles = bundle_set
            .iter()
            .map(|(trust_domain, bundle)| {
                let der_authorities = bundle
                    .authorities()
                    .iter()
                    .map(|cert| cert.as_bytes().to_vec())
                    .collect();
                (trust_domain.to_string(), der_authorities)
            })
            .collect();

        Ok(SpireX509BundlesResponse { bundles })
    }

    /// Fetches JWT-SVID(s) for the given selectors and (single) audience.
    ///
    /// SPIRE may return more than one SVID if multiple registration entries
    /// match the selectors. A hint may be provided to distinguish them.
    async fn fetch_jwt_svids(
        &self,
        selectors: Vec<Selector>,
        audience: &str,
    ) -> Result<Vec<SpireJwtSvid>> {
        debug!(?selectors, audience, "SPIRE plugin: fetching JWT-SVID(s)");

        let client = self.connect().await?;

        let svids = client
            .fetch_jwt_svids(
                &[audience],
                DelegateAttestationRequest::Selectors(selectors.clone()),
            )
            .await
            .inspect_err(|e| {
                error!(
                    ?selectors,
                    audience,
                    error = %e,
                    "failed to fetch a JWT-SVID from the SPIRE Agent"
                );
            })
            .context("Failed to fetch a JWT-SVID from the SPIRE Agent")?;

        Ok(svids
            .into_iter()
            .map(|svid| SpireJwtSvid {
                spiffe_id: svid.spiffe_id().to_string(),
                token: svid.token().to_string(),
                hint: svid.hint().map(str::to_string),
            })
            .collect())
    }

    /// Fetches the current JWT trust bundle(s) - own trust domain plus any
    /// federated ones - as JWKS documents keyed by trust domain.
    async fn fetch_jwt_bundles(&self) -> Result<SpireJwtBundlesResponse> {
        debug!("SPIRE plugin: fetching JWT trust bundles");
        let client = self.connect().await?;

        let bundle_set = client
            .fetch_jwt_bundles()
            .await
            .inspect_err(|e| {
                error!(
                    error = %e,
                    "SPIRE plugin: failed to fetch JWT trust bundles from the SPIRE Agent"
                );
            })
            .context("Failed to fetch JWT trust bundles from the SPIRE Agent")?;

        let bundles = bundle_set
            .iter()
            .map(|(trust_domain, bundle)| {
                let keys = bundle
                    .jwt_authorities()
                    .map(|authority| {
                        serde_json::from_slice::<Value>(authority.jwk_json())
                            .context("failed to parse JWT authority JWK JSON")
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok((trust_domain.to_string(), json!({ "keys": keys })))
            })
            .collect::<Result<HashMap<_, _>>>()?;

        Ok(SpireJwtBundlesResponse { bundles })
    }
}

#[async_trait::async_trait]
impl ClientPlugin for SpirePlugin {
    async fn handle(
        &self,
        _body: &[u8],
        query: &HashMap<String, String>,
        path: &[&str],
        method: &Method,
        _init_data: Option<&Value>,
        trustee_extensions: &HashMap<String, Value>,
    ) -> PluginResult<Vec<u8>> {
        if method.as_str() != "GET" {
            return Err(anyhow!("Illegal HTTP method. Only GET is supported").into());
        }

        debug!(?path, "SPIRE plugin: handling request");

        match path {
            ["x509-svid"] => {
                let selectors = self.selectors_for_request(trustee_extensions)?;
                let response = self.fetch_svid(selectors).await?;
                Ok(serde_json::to_vec(&response).context("failed to serialize SVID")?)
            }
            ["x509-bundles"] => {
                let response = self.fetch_bundles().await?;
                Ok(serde_json::to_vec(&response).context("failed to serialize bundles")?)
            }
            ["jwt-svid"] => {
                let selectors = self.selectors_for_request(trustee_extensions)?;

                let audience = query
                    .get("audience")
                    .map(String::as_str)
                    .filter(|a| !a.trim().is_empty())
                    .context("missing or empty `audience` query parameter")?;

                let response = self.fetch_jwt_svids(selectors, audience).await?;
                Ok(serde_json::to_vec(&response).context("failed to serialize JWT-SVID")?)
            }
            ["jwt-bundles"] => {
                let response = self.fetch_jwt_bundles().await?;
                Ok(serde_json::to_vec(&response).context("failed to serialize JWT bundles")?)
            }
            _ => {
                warn!(?path, "SPIRE plugin: request to unsupported path");
                Err(anyhow!("Illegal path. Only x509/JWT SVIDs and bundles are supported.").into())
            }
        }
    }

    async fn validate_auth(
        &self,
        _body: &[u8],
        _query: &HashMap<String, String>,
        _path: &[&str],
        _method: &Method,
    ) -> PluginResult<bool> {
        // There is no admin interface.
        Ok(false)
    }

    async fn encrypted(
        &self,
        _body: &[u8],
        _query: &HashMap<String, String>,
        _path: &[&str],
        _method: &Method,
    ) -> PluginResult<bool> {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn as_generic_tuples(selectors: Vec<Selector>) -> Vec<(String, String)> {
        let mut rendered: Vec<(String, String)> = selectors
            .into_iter()
            .map(|s| match s {
                Selector::Generic(tuple) => tuple,
                other => panic!("unexpected selector variant: {other:?}"),
            })
            .collect();
        rendered.sort();
        rendered
    }

    fn tuples(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut rendered: Vec<(String, String)> = pairs
            .iter()
            .map(|(t, v)| (t.to_string(), v.to_string()))
            .collect();
        rendered.sort();
        rendered
    }

    #[rstest]
    #[case::unknown_keys_are_typed_trustee(
        json!({
            "container_images": ["bitnami/nginx:latest"],
            "container_uids": [1001, 65535],
            "single_value": "hello",
        }),
        "true",
        "k8s",
        "trustee",
        &[
            ("trustee", "container_images:bitnami/nginx:latest"),
            ("trustee", "container_uids:1001"),
            ("trustee", "container_uids:65535"),
            ("trustee", "single_value:hello"),
            ("trustee", "true"),
        ],
    )]
    #[case::known_k8s_selector_keys_are_typed_k8s(
        json!({
            "ns": "default",
            "sa": "my-service-account",
            "pod-uid": ["11111111-1111-1111-1111-111111111111"],
        }),
        "true",
        "k8s",
        "trustee",
        &[
            ("k8s", "ns:default"),
            ("k8s", "sa:my-service-account"),
            ("k8s", "pod-uid:11111111-1111-1111-1111-111111111111"),
            ("trustee", "true"),
        ],
    )]
    #[case::pod_image_array_yields_one_selector_per_image(
        json!({
            "pod-image": ["bitnami/nginx:latest", "docker.io/envoyproxy/envoy-alpine:v1.16.0"],
            "pod-image-count": 2,
        }),
        "true",
        "k8s",
        "trustee",
        &[
            ("k8s", "pod-image:bitnami/nginx:latest"),
            ("k8s", "pod-image:docker.io/envoyproxy/envoy-alpine:v1.16.0"),
            ("k8s", "pod-image-count:2"),
            ("trustee", "true"),
        ],
    )]
    #[case::mixed_known_and_unknown_keys_get_different_selector_types(
        json!({"ns": "default", "custom_claim": "some-value"}),
        "true",
        "k8s",
        "trustee",
        &[
            ("k8s", "ns:default"),
            ("trustee", "custom_claim:some-value"),
            ("trustee", "true"),
        ],
    )]
    #[case::configurable_attested_selector_value(
        json!(null),
        "prod-kbs",
        "k8s",
        "trustee",
        &[("trustee", "prod-kbs")],
    )]
    #[case::configurable_selector_prefixes(
        json!({"ns": "default", "custom_claim": "some-value"}),
        "true",
        "kubernetes",
        "attested-by-trustee",
        &[
            ("kubernetes", "ns:default"),
            ("attested-by-trustee", "custom_claim:some-value"),
            ("attested-by-trustee", "true"),
        ],
    )]
    #[case::missing_validated_identifiers_yields_only_the_marker_selector(
        json!(null),
        "true",
        "k8s",
        "trustee",
        &[("trustee", "true")],
    )]
    #[case::non_object_validated_identifiers_yields_only_the_marker_selector(
        json!(["not", "an", "object"]),
        "true",
        "k8s",
        "trustee",
        &[("trustee", "true")],
    )]
    #[case::null_and_nested_values_are_skipped(
        json!({
            "ignored_null": null,
            "ignored_nested": {"a": "b"},
            "kept": "value",
        }),
        "true",
        "k8s",
        "trustee",
        &[("trustee", "kept:value"), ("trustee", "true")],
    )]
    fn rendered_selectors(
        #[case] validated: serde_json::Value,
        #[case] attested_selector_value: &str,
        #[case] k8s_selector_prefix: &str,
        #[case] trustee_selector_prefix: &str,
        #[case] expected: &[(&str, &str)],
    ) {
        let rendered = as_generic_tuples(selectors_from_validated_identifiers(
            &validated,
            attested_selector_value,
            k8s_selector_prefix,
            trustee_selector_prefix,
        ));
        assert_eq!(rendered, tuples(expected));
    }

    fn plugin() -> SpirePlugin {
        SpirePlugin {
            admin_socket_path: "/nonexistent".to_string(),
            attested_selector_value: "true".to_string(),
            k8s_selector_prefix: "k8s".to_string(),
            trustee_selector_prefix: "trustee".to_string(),
        }
    }

    #[rstest]
    #[case::missing_extensions(HashMap::new())]
    #[case::identifiers_extension_without_validated(HashMap::from([(
        "ear.trustee.identifiers".to_string(),
        json!({}),
    )]))]
    #[tokio::test]
    async fn x509_svid_request_without_validated_identifiers_is_rejected(
        #[case] trustee_extensions: HashMap<String, Value>,
    ) {
        let err = plugin()
            .handle(
                &[],
                &HashMap::new(),
                &["x509-svid"],
                &Method::GET,
                None,
                &trustee_extensions,
            )
            .await
            .expect_err("expected an error when validated identifiers are missing");

        assert!(err.to_string().contains("No validated identifiers found"));
    }

    #[rstest]
    #[case::missing_extensions(HashMap::new())]
    #[case::identifiers_extension_without_validated(HashMap::from([(
        "ear.trustee.identifiers".to_string(),
        json!({}),
    )]))]
    #[tokio::test]
    async fn jwt_svid_request_without_validated_identifiers_is_rejected(
        #[case] trustee_extensions: HashMap<String, Value>,
    ) {
        let query = HashMap::from([("audience".to_string(), "my-service".to_string())]);

        let err = plugin()
            .handle(
                &[],
                &query,
                &["jwt-svid"],
                &Method::GET,
                None,
                &trustee_extensions,
            )
            .await
            .expect_err("expected an error when validated identifiers are missing");

        assert!(err.to_string().contains("No validated identifiers found"));
    }

    #[rstest]
    #[case::missing_audience(HashMap::new())]
    #[case::empty_audience(HashMap::from([("audience".to_string(), "   ".to_string())]))]
    #[tokio::test]
    async fn jwt_svid_request_without_audience_is_rejected(#[case] query: HashMap<String, String>) {
        let trustee_extensions = HashMap::from([(
            "ear.trustee.identifiers".to_string(),
            json!({"validated": {}}),
        )]);

        let err = plugin()
            .handle(
                &[],
                &query,
                &["jwt-svid"],
                &Method::GET,
                None,
                &trustee_extensions,
            )
            .await
            .expect_err("expected an error when the audience query parameter is missing or empty");

        assert!(err.to_string().contains("audience"));
    }
}
