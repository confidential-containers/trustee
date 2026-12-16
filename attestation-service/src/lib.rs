//! Attestation Service
//!
//! # Features
//! - `rvps-grpc`: The AS will connect a remote RVPS.

pub mod config;
pub mod ear_token;
pub mod rvps;
use crate::rvps::RvpsClient;

use base64::Engine;
pub use kbs_types::{Attestation, HashAlgorithm, Tee};
use key_value_storage::KeyValueStorageError;
pub use serde_json::Value;

use anyhow::{Context, Result, anyhow, bail};
use config::Config;
use jsonwebtoken::jwk::JwkSet;
use key_value_storage::StorageProvider;
use rvps::RvpsError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;
use tracing::{debug, info, warn};
use verifier::{InitDataHash, ReportData, TeeEvidenceParsedClaim};

use crate::ear_token::EarAttestationTokenBroker;

pub const AS_POLICY_STORAGE_NAMESPACE: &str = "attestation_service_policy";

fn serialize_canon_json<T: Serialize>(value: T) -> Result<Vec<u8>> {
    Ok(serde_json_canonicalizer::to_vec(&value)?)
}

pub type TeeEvidence = serde_json::Value;
pub type TeeClass = String;

/// Tee Claims are the output of the verifier plus some metadata
/// that identifies the TEE type and class.
#[derive(Debug, Serialize)]
pub struct TeeClaims {
    tee: Tee,
    tee_class: TeeClass,
    claims: TeeEvidenceParsedClaim,
    init_data_claims: serde_json::Value,
    runtime_data_claims: serde_json::Value,
}

/// Runtime Data used to check the binding relationship with report data
/// in Evidence
#[derive(Debug)]
pub enum RuntimeData {
    /// This will be used as the expected runtime data to check against
    /// the one inside evidence.
    Raw(Vec<u8>),

    /// Runtime data in a JSON map. CoCoAS will rearrange each layer of the
    /// data JSON object in dictionary order by key, then serialize and output
    /// it into a compact string, and perform hash calculation on the whole
    /// to check against the one inside evidence.
    Structured(Value),
}

#[derive(Error, Debug)]
pub enum ServiceError {
    #[error("io error: {0}")]
    IO(#[from] std::io::Error),
    #[error("Create rvps failed: {0}")]
    Rvps(#[source] RvpsError),
    #[error(transparent)]
    Anyhow(#[from] anyhow::Error),
    #[error(transparent)]
    KeyValueStorage(#[from] KeyValueStorageError),
}

/// Initdata defined in
/// <https://github.com/confidential-containers/trustee/blob/47d7a2338e0be76308ac19be5c0c172c592780aa/kbs/docs/initdata.md>
#[derive(Debug, Deserialize, Serialize)]
pub struct Initdata {
    pub version: String,
    pub algorithm: HashAlgorithm,
    pub data: HashMap<String, String>,
}

/// Init Data used to check the binding relationship with report data
/// in Evidence
#[derive(Debug)]
pub enum InitDataInput {
    /// This will be used as the expected init data to check against
    /// the one inside evidence.
    Digest(Vec<u8>),

    /// Init data TOML. CoCoAS will perform hash calculation on the whole
    /// to check against the one inside evidence.
    ///
    /// After the verification, the `.data` field of init data field will
    /// be included inside the token claims.
    Toml(String),
}

/// A VerificationRequest contains hw evidence that the AS will verify along with some
/// metadata required for verification.
///
pub struct VerificationRequest {
    /// TEE evidence bytes. This might not be the raw hardware evidence bytes. Definitions
    /// are in `verifier` crate.
    pub evidence: TeeEvidence,
    /// concrete TEE type
    pub tee: Tee,
    /// These data field will be used to check against the counterpart inside the evidence.
    /// The concrete way of checking is decide by the enum type. If this parameter is set `None`, the comparation
    /// will not be performed.
    pub runtime_data: Option<RuntimeData>,
    /// The hash algorithm that is used to calculate the digest of `runtime_data`.
    pub runtime_data_hash_algorithm: HashAlgorithm,
    /// These data field will be used to check against the counterpart inside the evidence.
    /// The concrete way of checking is decide by the enum type. If this parameter is set `None`, the comparation
    /// will not be performed.
    pub init_data: Option<InitDataInput>,
}

pub struct AttestationService {
    config: Config,
    rvps: RvpsClient,
    token_broker: EarAttestationTokenBroker,
    storage_provider: Arc<dyn StorageProvider>,
}

impl AttestationService {
    /// Create a new Attestation Service instance.
    ///
    /// `storage_provider` mints the namespaces this service (and its verifiers
    /// and RVPS) need. The caller owns it, so the AS can share a provider with
    /// a co-located KBS or get a dedicated one in the standalone binaries.
    pub async fn new(
        config: Config,
        storage_provider: Arc<dyn StorageProvider>,
    ) -> Result<Self, ServiceError> {
        info!(
            backend_type = ?config.storage_backend.storage_type,
            "Attestation Service storage backend"
        );

        let rvps = rvps::initialize_rvps_client(
            &config.rvps_config,
            storage_provider.clone(),
            config.storage_backend.storage_type,
        )
        .await
        .map_err(ServiceError::Rvps)?;

        let policy_storage = storage_provider
            .get_or_register_with_type(
                AS_POLICY_STORAGE_NAMESPACE,
                config.storage_backend.storage_type,
            )
            .await
            .context("initialize policy storage")?;
        let token_broker =
            EarAttestationTokenBroker::new(config.attestation_token_broker.clone(), policy_storage)
                .await?;

        Ok(Self {
            config,
            rvps,
            token_broker,
            storage_provider,
        })
    }

    /// Set Attestation Verification Policy.
    pub async fn set_policy(&mut self, policy_id: String, policy: String) -> Result<()> {
        let policy_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(policy)?;
        let policy = String::from_utf8(policy_bytes)?;
        self.token_broker.set_policy(policy_id, policy).await?;
        Ok(())
    }

    /// Get Attestation Verification Policy List.
    /// Returns a list of policy identifiers.
    pub async fn list_policies(&self) -> Result<Vec<String>> {
        self.token_broker
            .list_policies()
            .await
            .context("Cannot List Policy")
    }

    /// Get a single Policy content.
    pub async fn get_policy(&self, policy_id: String) -> Result<String> {
        self.token_broker
            .get_policy(policy_id)
            .await
            .context("Cannot Get Policy")
    }

    /// Get token verification key set in JWK Set format.
    pub fn get_token_signer_jwks(&self) -> Result<JwkSet> {
        self.token_broker
            .get_jwks()
            .context("Cannot Get Token Signer JWK Set")
    }

    /// Evaluate Attestation Evidence.
    /// Issue an attestation results token which contain TCB status and TEE public key.
    /// An evaluation can cover one more pieces of TEE Evidence which represent the TCB.
    /// The results will be combined into one attestation token.
    /// For more information, see the definition of VerificationRequest above.
    pub async fn evaluate(
        &self,
        verification_requests: Vec<VerificationRequest>,
        policy_ids: Vec<String>,
    ) -> Result<String> {
        let mut tee_claims: Vec<TeeClaims> = vec![];

        if verification_requests.is_empty() {
            bail!("No verification requests provided.")
        }

        for verification_request in verification_requests {
            let verifier = verifier::to_verifier(
                &verification_request.tee,
                self.config.clone().verifier_config,
                self.storage_provider.clone(),
            )
            .await?;

            let (report_data, runtime_data_claims) = parse_runtime_data(
                verification_request.runtime_data,
                &verification_request.runtime_data_hash_algorithm,
            )
            .context("parse runtime data")?;

            let report_data = match &report_data {
                Some(data) => ReportData::Value(data),
                None => ReportData::NotProvided,
            };

            let (init_data, init_data_claims) =
                parse_init_data(verification_request.init_data).context("parse init data")?;

            let init_data_hash = match &init_data {
                Some(data) => InitDataHash::Value(data),
                None => InitDataHash::NotProvided,
            };

            let claims = verifier
                .evaluate(verification_request.evidence, &report_data, &init_data_hash)
                .await
                .map_err(|e| anyhow!("Verifier evaluate failed: {e:?}"))?;

            // A verifier that cannot bind init-data to the evidence did not
            // verify it, so its claims must not appear in the token.
            let init_data_claims =
                bound_init_data_claims(verifier.binds_init_data(), init_data_claims);

            for (claims_from_tee_evidence, tee_class) in claims {
                info!(
                    tee =? verification_request.tee,
                    tee_class = tee_class,
                    "Verifier/endorsement check passed.",
                );

                debug!(
                    "claims = {}, initdata claims = {}, runtime claims = {}",
                    serde_json::to_string(&claims_from_tee_evidence)?,
                    serde_json::to_string(&init_data_claims)?,
                    serde_json::to_string(&runtime_data_claims)?,
                );
                tee_claims.push(TeeClaims {
                    tee: verification_request.tee,
                    tee_class,
                    claims: claims_from_tee_evidence,
                    init_data_claims: init_data_claims.clone(),
                    runtime_data_claims: runtime_data_claims.clone(),
                });
            }
        }

        let attestation_results_token = self
            .token_broker
            .issue(tee_claims, policy_ids, Some(self.rvps.clone()))
            .await?;
        Ok(attestation_results_token)
    }

    /// Register a new reference value
    pub async fn register_reference_value(&mut self, message: &str) -> Result<()> {
        self.rvps
            .lock()
            .await
            .verify_and_extract(message)
            .await
            .context("register reference value")
    }

    /// Query Reference Values
    pub async fn query_reference_value(&self, reference_value_id: &str) -> Result<Option<Value>> {
        self.rvps
            .lock()
            .await
            .query_reference_value(reference_value_id)
            .await
            .context("query reference values")
    }

    /// List all registered reference value IDs
    pub async fn list_reference_values(&self) -> Result<Vec<String>> {
        self.rvps
            .lock()
            .await
            .list_reference_values()
            .await
            .context("list reference values")
    }

    /// Delete a reference value by id
    pub async fn delete_reference_value(&self, reference_value_id: &str) -> Result<bool> {
        self.rvps
            .lock()
            .await
            .delete_reference_value(reference_value_id)
            .await
            .context("delete reference value")
    }

    pub async fn generate_supplemental_challenge(
        &self,
        tee: Tee,
        tee_parameters: String,
    ) -> Result<String> {
        let verifier = verifier::to_verifier(
            &tee,
            self.config.clone().verifier_config,
            self.storage_provider.clone(),
        )
        .await?;
        verifier
            .generate_supplemental_challenge(tee_parameters)
            .await
    }
}

/// Get the expected runtime data and potential claims due to the given input
/// and the hash algorithm
fn parse_runtime_data(
    data: Option<RuntimeData>,
    hash_algorithm: &HashAlgorithm,
) -> Result<(Option<Vec<u8>>, Value)> {
    match data {
        Some(value) => match value {
            RuntimeData::Raw(raw) => Ok((Some(raw), Value::Null)),
            RuntimeData::Structured(structured) => {
                // by default serde_json will enforence the alphabet order for keys
                let hash_materials =
                    serialize_canon_json(&structured).context("parse JSON structured data")?;
                let digest = hash_algorithm.digest(&hash_materials);
                Ok((Some(digest), structured))
            }
        },
        None => Ok((None, Value::Null)),
    }
}

/// Get the expected init data and potential claims due to the given input
/// and the hash algorithm
/// Init-data claims for the token: the parsed claims when the verifier bound
/// the init-data to the hardware evidence, none otherwise.
fn bound_init_data_claims(bound: bool, claims: Value) -> Value {
    if bound {
        return claims;
    }
    if !claims.is_null() {
        warn!(
            "This TEE does not bind init-data to its evidence;              leaving the init-data claims out of the token."
        );
    }
    Value::Null
}

fn parse_init_data(data: Option<InitDataInput>) -> Result<(Option<Vec<u8>>, Value)> {
    match data {
        Some(value) => match value {
            InitDataInput::Digest(raw) => Ok((Some(raw), Value::Null)),
            InitDataInput::Toml(structured) => {
                let initdata = toml::from_str::<Initdata>(&structured)
                    .context("parse TOML structured data")?;
                let digest = initdata.algorithm.digest(&structured.into_bytes());

                let mut claims = serde_json::to_value(initdata.data)?;

                // Transform certain claims from toml to json if they exist and are toml.
                if let Value::Object(ref mut map) = claims {
                    for key in ["cdh.toml", "aa.toml"] {
                        if let Some(Value::String(toml_str)) = map.get(key).cloned()
                            && let Ok(toml_value) = toml::from_str::<toml::Value>(&toml_str)
                            && let Ok(json_value) = serde_json::to_value(toml_value)
                        {
                            map.insert(key.to_string(), json_value);
                        }
                    }

                    // If there is a policy rego file, replace the full policy file
                    // with some claims extracted from the file.
                    if let Some(Value::String(rego_str)) = map.get("policy.rego").cloned()
                        && let Some(policy_data) = extract_policy_data(&rego_str)
                    {
                        // Since we found some policy claims, remove the original
                        // policy rego from the claims.
                        map.remove("policy.rego");
                        map.insert("agent_policy_claims".to_string(), policy_data);
                    }
                }
                Ok((Some(digest), claims))
            }
        },
        None => Ok((None, Value::Null)),
    }
}

/// Extract the 'policy_data' JSON from a rego policy file.
/// Ideally the runtime will separate the policy and the
/// policy data. Until then, do this workaround.
///
/// Assume that the policy_data is the last thing in the rego file.
fn extract_policy_data(rego_content: &str) -> Option<Value> {
    // Find where policy_data is declared.
    let start_pattern = "policy_data := {";
    let start_idx = rego_content.find(start_pattern)?;

    let json_start = start_idx + start_pattern.len() - 1;
    let json_str = &rego_content[json_start..];

    serde_json::from_str(json_str).ok()
}

#[cfg(test)]
mod tests {
    use assert_json_diff::assert_json_eq;
    use rstest::rstest;
    use serde_json::{Value, json};

    use crate::{HashAlgorithm, RuntimeData, bound_init_data_claims};

    #[rstest]
    #[case(true, json!({"aa.toml": {"k": "v"}}), json!({"aa.toml": {"k": "v"}}))]
    #[case(true, Value::Null, Value::Null)]
    #[case(false, json!({"aa.toml": {"k": "v"}}), Value::Null)]
    #[case(false, Value::Null, Value::Null)]
    fn init_data_claims_only_when_bound(
        #[case] bound: bool,
        #[case] claims: Value,
        #[case] expected: Value,
    ) {
        assert_json_eq!(bound_init_data_claims(bound, claims), expected);
    }

    #[rstest]
    #[case(Some(RuntimeData::Raw(b"aaaaa".to_vec())), Some(b"aaaaa".to_vec()), HashAlgorithm::Sha384, Value::Null)]
    #[case(None, None, HashAlgorithm::Sha384, Value::Null)]
    #[case(Some(RuntimeData::Structured(json!({"b": 1, "a": "test", "c": {"d": "e"}}))), Some(hex::decode(b"e71ce8e70d814ba6639c3612ebee0ff1f76f650f8dbb5e47157e0f3f525cd22c4597480a186427c813ca941da78870c3").unwrap()), HashAlgorithm::Sha384, json!({"b": 1, "a": "test", "c": {"d": "e"}}))]
    fn parse_runtimedata_json_binding(
        #[case] input: Option<RuntimeData>,
        #[case] expected_data: Option<Vec<u8>>,
        #[case] hash_algorithm: HashAlgorithm,
        #[case] expected_claims: Value,
    ) {
        let (data, data_claims) =
            crate::parse_runtime_data(input, &hash_algorithm).expect("parse failed");
        assert_eq!(data, expected_data);
        assert_json_eq!(data_claims, expected_claims);
    }
}
