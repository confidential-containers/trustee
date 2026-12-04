// Copyright (c) 2023 by Alibaba.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

//! This Error type helps to work with Actix-web

use std::fmt::Write;

use actix_web::{HttpResponse, ResponseError, body::BoxBody};
use kbs_types::ErrorInformation;
use strum::AsRefStr;
use thiserror::Error;
use tracing::error;

const ERROR_TYPE_PREFIX: &str = "https://github.com/confidential-containers/kbs/errors";

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Error, AsRefStr, Debug)]
pub enum Error {
    #[error("failed to initialize [admin] configuration: {0}")]
    AdminAuthInitialization(#[from] crate::admin::Error),

    #[error("admin access denied for endpoint {endpoint}: {source}")]
    AdminAuthAccess {
        #[source]
        source: crate::admin::Error,
        endpoint: String,
    },

    #[cfg(feature = "as")]
    #[error("Attestation error: {0}")]
    AttestationError(#[from] crate::attestation::Error),

    #[error("HTTP initialization failed")]
    HTTPFailed {
        #[source]
        source: anyhow::Error,
    },

    #[error("HTTPS initialization failed")]
    HTTPSFailed {
        #[source]
        source: anyhow::Error,
    },

    #[error("Request path {path} is invalid")]
    InvalidRequestPath { path: String },

    #[error("JWE failed")]
    JweError {
        #[source]
        source: anyhow::Error,
    },

    #[error("PluginManager initialization failed")]
    PluginManagerInitialization {
        #[source]
        source: anyhow::Error,
    },

    #[error("Plugin {plugin_name} not found")]
    PluginNotFound { plugin_name: String },

    #[error("Plugin internal error")]
    PluginInternalError {
        #[source]
        source: anyhow::Error,
    },

    #[error("Access denied by policy")]
    PolicyDeny,

    #[error("Reference value not found with id `{id}`")]
    ReferenceValueNotFound { id: String },

    #[error("Resource not found")]
    ResourceNotFound { detail: String },

    #[error("Failed to parse policy: {source}")]
    ParsePolicyError {
        #[source]
        source: anyhow::Error,
    },

    #[error("Policy engine error: {0}")]
    PolicyEngineError(#[from] policy_engine::PolicyError),

    #[error("RVPS configuration failed: {message}")]
    RvpsError { message: String },

    #[error("Serialize/Deserialize failed")]
    SerdeError(#[from] serde_json::Error),

    #[error("Storage backend initialization failed: {source}")]
    StorageBackendInitialization {
        #[source]
        source: key_value_storage::KeyValueStorageError,
    },

    #[error("Attestation Token not found")]
    TokenNotFound,

    #[error("Token Verifier error")]
    TokenVerifierError(#[from] crate::token::Error),

    #[error("Prometheus error")]
    PrometheusError {
        #[from]
        source: prometheus::Error,
    },
}

impl From<crate::plugins::PluginError> for Error {
    fn from(e: crate::plugins::PluginError) -> Self {
        match e {
            crate::plugins::PluginError::NotFound(detail) => Error::ResourceNotFound { detail },
            crate::plugins::PluginError::Internal(source) => Error::PluginInternalError { source },
        }
    }
}

impl ResponseError for Error {
    fn error_response(&self) -> HttpResponse {
        let mut detail = String::new();

        // The write macro here will only raise error when OOM of the string.
        write!(&mut detail, "{}", self).expect("Failed to write error");
        let info = ErrorInformation {
            error_type: format!("{ERROR_TYPE_PREFIX}/{}", self.as_ref()),
            detail,
        };

        // All the fields inside the ErrorInfo are printable characters, so this
        // error cannot happen.
        // A test covering all the possible error types are given to ensure this.
        let body = serde_json::to_string(&info).expect("Failed to serialize error");

        // Per the KBS protocol, errors should yield 401, 403 or 404 responses
        let mut res = match self {
            Error::InvalidRequestPath { .. }
            | Error::PluginNotFound { .. }
            | Error::ReferenceValueNotFound { .. }
            | Error::ResourceNotFound { .. } => HttpResponse::NotFound(),
            Error::PolicyDeny => HttpResponse::Forbidden(),
            _ => HttpResponse::Unauthorized(),
        };

        error!("{self:?}");

        res.body(BoxBody::new(body))
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use rstest::rstest;

    use super::Error;

    #[rstest]
    #[case(Error::InvalidRequestPath{path: "test".into()}, StatusCode::NOT_FOUND)]
    #[case(Error::PluginNotFound{plugin_name: "test".into()}, StatusCode::NOT_FOUND)]
    #[case(Error::ReferenceValueNotFound{id: "test".into()}, StatusCode::NOT_FOUND)]
    #[case(Error::ResourceNotFound{detail: "test".into()}, StatusCode::NOT_FOUND)]
    #[case(Error::PolicyDeny, StatusCode::FORBIDDEN)]
    #[case(Error::TokenNotFound, StatusCode::UNAUTHORIZED)]
    fn into_error_response(#[case] err: Error, #[case] expected: StatusCode) {
        let res = actix_web::ResponseError::error_response(&err);
        assert_eq!(res.status(), expected);
    }
}
