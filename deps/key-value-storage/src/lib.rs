// Copyright (c) 2025 by Alibaba.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

//! A key-value storage interface and implementations.

use async_trait::async_trait;
use serde::Deserialize;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::warn;

pub mod error;
pub use error::{KeyValueStorageError, Result};

pub mod memory;

#[cfg(feature = "postgres")]
pub mod postgres;

#[cfg(feature = "redis")]
pub mod redis;

pub mod local_json;

pub mod local_fs;

pub mod provider;
pub use provider::{KvStorageProvider, StorageProvider};

#[derive(Default)]
pub struct SetParameters {
    /// Whether to overwrite the existing value.
    pub overwrite: bool,

    /// How long the entry lives before it expires. The type is a `Duration`, so
    /// the caller picks the unit. Backends may round it up to whole
    /// milliseconds. An overwrite replaces the previous TTL, and `None` means
    /// the entry never expires; so does a TTL too large for the backend to
    /// represent. Every backend must honor it.
    pub ttl: Option<Duration>,
}

#[derive(PartialEq, Debug)]
pub enum SetResult {
    Inserted,
    AlreadyExists,
}

#[async_trait]
pub trait KeyValueStorage: Send + Sync {
    /// Set a value for a key.
    async fn set(&self, key: &str, value: &[u8], parameters: SetParameters) -> Result<SetResult>;

    /// List all keys.
    async fn list(&self) -> Result<Vec<String>>;

    /// Get a value for a key.
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;

    /// Delete a value for a key.
    /// Return the deleted value if it exists.
    async fn delete(&self, key: &str) -> Result<Option<Vec<u8>>>;
}

pub type KeyValueStorageInstance = Arc<dyn KeyValueStorage>;

#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq)]
pub enum KeyValueStorageType {
    #[default]
    #[serde(alias = "memory")]
    Memory,
    #[serde(alias = "local_json")]
    LocalJson,
    #[serde(alias = "local_fs")]
    LocalFs,
    #[serde(alias = "postgres")]
    Postgres,
    #[serde(alias = "redis")]
    Redis,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq)]
#[serde(default)]
pub struct KeyValueStorageStructConfig {
    #[cfg(feature = "postgres")]
    pub postgres: Option<postgres::Config>,
    #[cfg(feature = "redis")]
    pub redis: Option<redis::Config>,
    pub local_json: Option<local_json::Config>,
    pub local_fs: Option<local_fs::Config>,
}

impl KeyValueStorageStructConfig {
    /// Convert the configuration to a client with the given namespace.
    ///
    /// The namespace is used to interpreted by the concrete backend, e.g.
    /// the PostgreSQL backend will use the namespace as the table name.
    pub async fn to_client_with_namespace(
        &self,
        r#type: KeyValueStorageType,
        namespace: &str,
    ) -> Result<Arc<dyn KeyValueStorage>> {
        match r#type {
            #[cfg(feature = "postgres")]
            KeyValueStorageType::Postgres => {
                let config =
                    self.postgres
                        .as_ref()
                        .ok_or(KeyValueStorageError::InvalidConfiguration {
                            message: "PostgreSQL configuration is required".to_string(),
                        })?;
                Ok(Arc::new(postgres::PostgresClient::new(config.clone(), namespace).await?) as _)
            }
            #[cfg(not(feature = "postgres"))]
            KeyValueStorageType::Postgres => Err(KeyValueStorageError::InvalidConfiguration {
                message: "PostgreSQL storage support is not enabled".to_string(),
            }),
            #[cfg(feature = "redis")]
            KeyValueStorageType::Redis => {
                let config =
                    self.redis
                        .as_ref()
                        .ok_or(KeyValueStorageError::InvalidConfiguration {
                            message: "Redis configuration is required".to_string(),
                        })?;
                Ok(Arc::new(redis::RedisClient::new(config.clone(), namespace).await?) as _)
            }
            #[cfg(not(feature = "redis"))]
            KeyValueStorageType::Redis => Err(KeyValueStorageError::InvalidConfiguration {
                message: "Redis storage support is not enabled".to_string(),
            }),
            KeyValueStorageType::LocalJson => {
                let config =
                    self.local_json
                        .as_ref()
                        .ok_or(KeyValueStorageError::InvalidConfiguration {
                            message: "Local JSON configuration is required".to_string(),
                        })?;
                Ok(Arc::new(local_json::LocalJson::new(config.clone(), namespace)?) as _)
            }
            KeyValueStorageType::LocalFs => {
                let config =
                    self.local_fs
                        .as_ref()
                        .ok_or(KeyValueStorageError::InvalidConfiguration {
                            message: "Local FS configuration is required".to_string(),
                        })?;
                Ok(Arc::new(local_fs::LocalFs::new(config.clone(), namespace)?) as _)
            }
            KeyValueStorageType::Memory => {
                Ok(Arc::new(memory::MemoryKeyValueStorage::default()) as _)
            }
            // Reachable only when a backend's cargo feature is disabled.
            #[allow(unreachable_patterns)]
            other => Err(KeyValueStorageError::InvalidConfiguration {
                message: format!("storage type {other:?} is not enabled in this build"),
            }),
        }
    }

    pub fn replace_base_dir(&mut self, base_dir: &Path) {
        if let Some(config) = self.local_fs.as_mut() {
            config.dir_path = replace_base_dir(Path::new(&config.dir_path), base_dir)
                .to_string_lossy()
                .into_owned()
        };
        if let Some(config) = self.local_json.as_mut() {
            config.file_dir_path = replace_base_dir(Path::new(&config.file_dir_path), base_dir)
                .to_string_lossy()
                .into_owned()
        };
    }
}

/// Unified storage backend configuration
#[derive(Debug, Clone, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct StorageBackendConfig {
    // Note: this field is aiming to serving all the persistent storages in KBS.
    /// Storage backend type
    pub storage_type: KeyValueStorageType,

    /// Backend-specific configuration
    pub backends: KeyValueStorageStructConfig,
}

/// Wall-clock Unix time in milliseconds, for backends whose expiry outlives the
/// process.
pub(crate) fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// When an entry set now with `ttl` expires, or `None` if that is too far away
/// to represent (the entry never expires).
pub(crate) fn expires_at_millis(ttl: Duration) -> Option<u64> {
    let at = u64::try_from(ttl.as_nanos().div_ceil(1_000_000))
        .ok()
        .and_then(|millis| now_millis().checked_add(millis));
    if at.is_none() {
        warn!(
            ?ttl,
            "TTL too large to represent, the entry will never expire"
        );
    }
    at
}

/// Check if the key is valid.
///
/// The key is valid if it only contains ASCII alphanumeric characters, `-`, `_`, `.`, `/` or `:`.
/// `/` and `:` are what a reference value URI such as `rvps:///coco/kata/tdx/rtmr0:latest` needs.
/// No spaces and other special characters are allowed to prevent SQL injection.
pub(crate) fn is_valid_key(key: &str) -> bool {
    key.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':'))
}

/// replace_base_dir replaces the leading `/opt/confidential-containers/` in the path with a new base path.
///
/// This behavior is a compromise to set the base directory at runtime and workaround the hardcoded paths all around the codebase.
/// replace_base_dir will become obsolete when it's possible to set the base directory at runtime project-wide.
fn replace_base_dir(path: &Path, new_base: &Path) -> PathBuf {
    let old_base = "/opt/confidential-containers/";
    if let Ok(suffix) = path.strip_prefix(old_base) {
        new_base.join(suffix)
    } else if path.starts_with("/") {
        path.to_path_buf()
    } else {
        new_base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_valid_key() {
        // Reference value URIs are used as keys verbatim, see rvps/docs/reference-value-uri.md.
        for key in [
            "key",
            "repo/type/tag",
            "rvps:///org/project/component",
            "rvps:///coco/kata/tdx/rtmr0:latest",
            "rvps:///confidential-containers/kata/measurements:v0.18.0",
        ] {
            assert!(is_valid_key(key), "{key:?} should be valid");
        }
        for key in ["a b", "a'b", "a\"b", "a;b", "a\\b", "a\nb", "a*b", "a%b"] {
            assert!(!is_valid_key(key), "{key:?} should be invalid");
        }
    }

    #[test]
    fn test_key_value_storage_config() {
        let config = r#"
[postgres]
db = "test"
username = "test"
password = "test"
port = 5432
host = "localhost"

[redis]
url = "redis://127.0.0.1:6379"

[local_json]
file_dir_path = "/opt/confidential-containers/storage/local_json"

[local_fs]
dir_path = "/opt/confidential-containers/storage/local_fs"
        "#;
        let config: KeyValueStorageStructConfig = toml::from_str(config).unwrap();
        #[cfg(feature = "postgres")]
        assert_eq!(config.postgres.as_ref().unwrap().db, "test");
        #[cfg(feature = "redis")]
        assert_eq!(config.redis.as_ref().unwrap().url, "redis://127.0.0.1:6379");
        assert_eq!(
            config.local_json.as_ref().unwrap().file_dir_path,
            "/opt/confidential-containers/storage/local_json"
        );
        assert_eq!(
            config.local_fs.as_ref().unwrap().dir_path,
            "/opt/confidential-containers/storage/local_fs"
        );
    }
}
