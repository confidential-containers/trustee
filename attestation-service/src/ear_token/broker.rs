// Copyright (c) 2024 IBM
//
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context, Error, Result, anyhow, bail};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ear::{Algorithm, Appraisal, Ear, Extensions, RawValue, RawValueKind, VerifierID};
use jsonwebtoken::jwk::{self, JwkSet};
use key_value_storage::KeyValueStorageInstance;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use policy_engine::rego::RegorusExtension;
use policy_engine::{PolicyEngine, rego::Regorus};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

use crate::ear_token::EarTokenConfiguration;
use crate::rvps::RvpsClient;
use crate::{TeeClaims, ear_token::claims::TransformedClaims};

/// The policy claim that will hold trust claims.
pub const TRUST_CLAIMS_RULE: &str = "data.policy.trust_claims";
/// The policy claim that will hold extensions.
pub const EXTENSIONS_RULE: &str = "data.policy.extensions";

/// Decode a hex string into bytes.
fn hex_param(value: &regorus::Value) -> Result<Vec<u8>> {
    Ok(hex::decode(value.as_string()?.as_ref())?)
}

/// Build the `sha256_extend` policy extension.
///
/// It takes two hex-encoded strings, `old` and `digest`, and returns the hex-encoded
/// SHA-256 of their concatenation, like a TPM PCR extend.
fn sha256_extend_extension() -> RegorusExtension {
    RegorusExtension {
        name: "sha256_extend".to_string(),
        id: 2,
        extension: Box::new(|params: Vec<regorus::Value>| {
            if params.len() != 2 {
                bail!("sha256_extend extension requires exactly two parameters");
            }
            let old = hex_param(&params[0])
                .context("sha256_extend extension parameter `old` must be a hex string")?;
            let digest = hex_param(&params[1])
                .context("sha256_extend extension parameter `digest` must be a hex string")?;
            let extended = Sha256::new().chain_update(old).chain_update(digest);
            Ok(regorus::Value::from(hex::encode(extended.finalize())))
        }),
    }
}

pub struct EarAttestationTokenBroker {
    config: EarTokenConfiguration,
    private_key: EcKey<Private>,
    cert_url: Option<String>,
    cert_chain: Option<Vec<X509>>,
    policy_engine: PolicyEngine<Regorus>,
}

impl EarAttestationTokenBroker {
    pub async fn new(
        config: EarTokenConfiguration,
        storage: KeyValueStorageInstance,
    ) -> Result<Self> {
        let policy_engine = PolicyEngine::<Regorus>::new(storage);

        let default_cpu_policy = include_str!("ear_default_policy_cpu.rego");

        policy_engine
            .set_policy("default_cpu", default_cpu_policy, false)
            .await?;

        let default_gpu_policy = include_str!("ear_default_policy_gpu.rego");

        policy_engine
            .set_policy("default_gpu", default_gpu_policy, false)
            .await?;

        let default_switch_policy = include_str!("ear_default_policy_switch.rego");

        policy_engine
            .set_policy("default_switch", default_switch_policy, false)
            .await?;

        let default_ppcie_policy = include_str!("ear_default_policy_ppcie.rego");

        policy_engine
            .set_policy("default_ppcie", default_ppcie_policy, false)
            .await?;

        if config.signer.is_none() {
            info!(
                "No Token Signer key in config file, create an ephemeral key and without CA pubkey cert"
            );
            return Ok(Self {
                private_key: generate_ec_keys()?.0,
                config,
                cert_url: None,
                cert_chain: None,
                policy_engine,
            });
        }

        let signer = config.signer.clone().unwrap();
        let pem_data = std::fs::read(&signer.key_path)
            .map_err(|e| anyhow!("Read Token Signer private key failed: {:?}", e))?;
        let private_key = EcKey::private_key_from_pem(&pem_data)?;
        // Refuse an unsupported curve at start.
        signing_params(&private_key)?;

        let cert_chain = signer
            .cert_path
            .as_ref()
            .map(|cert_path| -> Result<Vec<X509>> {
                let pem_cert_chain = std::fs::read_to_string(cert_path)
                    .map_err(|e| anyhow!("Read Token Signer cert file failed: {:?}", e))?;
                X509::stack_from_pem(pem_cert_chain.as_bytes())
                    .map_err(|_| anyhow!("Invalid PEM certificate chain"))
            })
            .transpose()?;

        Ok(Self {
            config,
            private_key,
            cert_url: signer.cert_url,
            cert_chain,
            policy_engine,
        })
    }
}

/// Extensions that will be added to the attestation token.
#[derive(Debug, Deserialize)]
pub struct TokenExtension {
    pub name: String,
    pub key: i32,
    pub value: Value,
}

#[derive(Debug)]
pub struct EvaluationResult {
    pub trust_claims: Value,
    /// Extensions to be added to the attestation token.
    pub extensions: Vec<TokenExtension>,
    pub policy_hash: String,
}

impl EarAttestationTokenBroker {
    pub async fn issue(
        &self,
        all_tee_claims: Vec<TeeClaims>,
        policy_ids: Vec<String>,
        rvps_client: Option<RvpsClient>,
    ) -> Result<String> {
        if policy_ids.len() > 1 {
            warn!("EAR token only accepts the first policy. The rest will be ignored.");
        }

        if policy_ids.is_empty() {
            bail!("No policy is given for EAR token generation.");
        }

        let mut tee_class_indices: HashMap<String, u8> = HashMap::new();
        let mut submods = BTreeMap::new();

        // Create an appraisal for each device
        for tee_claims in all_tee_claims {
            let mut appraisal = Appraisal::new();

            let transformed_claims = TransformedClaims::new(
                tee_claims.claims,
                tee_claims.init_data_claims.clone(),
                tee_claims.runtime_data_claims.clone(),
                tee_claims.tee,
                self.config.verbose_token,
            )?;

            let tcb_claims_json = transformed_claims.policy_input_json()?;

            // There is a policy for each tee class.
            // The cpu tee class is loaded as the default.
            let policy_id = format!("{}_{}", policy_ids[0], tee_claims.tee_class);
            let mut extensions = vec![sha256_extend_extension()];
            if let Some(ref rvps_client) = rvps_client {
                let rvps_client = rvps_client.clone();
                let extension = RegorusExtension {
                    name: "query_reference_value".to_string(),
                    id: 1,
                    extension: Box::new(move |params: Vec<regorus::Value>| {
                        if params.len() != 1 {
                            bail!("query_reference_value extension requires exactly one parameter");
                        }
                        let id = params[0]
                            .as_string()
                            .context("query_reference_value extension parameter must be a string")?
                            .to_string();
                        debug!("query reference value from RVPS: {id}");
                        let rvps_client = rvps_client.clone();
                        let reference_value_id = params[0].as_string()?.to_string();
                        // Policy evaluation runs on tokio's blocking pool, so it is
                        // safe to block_on the RVPS query here without starving
                        // runtime workers that drive the gRPC connection pool.
                        let result = tokio::runtime::Handle::current()
                            .block_on(async move {
                                tokio::time::timeout(Duration::from_secs(10), async {
                                    rvps_client
                                        .lock()
                                        .await
                                        .query_reference_value(&reference_value_id)
                                        .await
                                })
                                .await
                                .map_err(|e| {
                                    anyhow!("Get Reference Value from RVPS timeout: {e:?}")
                                })?
                            })
                            .map_err(|e| anyhow!("Get Reference Value from RVPS failed: {e:?}"))?;

                        match result {
                            Some(v) => {
                                let json_value = serde_json::to_value(v)?;
                                let value: regorus::Value = serde_json::from_value(json_value)?;
                                Ok(value)
                            }
                            None => {
                                warn!(
                                    "No reference value found for the given id: {id}, use NULL as the returned value"
                                );
                                Ok(regorus::Value::Null)
                            }
                        }
                    }),
                };

                extensions.push(extension);
            }

            let policy_results = self
                .policy_engine
                .evaluate_rego(
                    None,
                    tcb_claims_json,
                    &policy_id,
                    vec![TRUST_CLAIMS_RULE.to_string(), EXTENSIONS_RULE.to_string()],
                    extensions,
                )
                .await?;

            match policy_results
                .eval_rules_result
                .get(TRUST_CLAIMS_RULE)
                .with_context(|| {
                    format!(
                        "Trust claims rule {TRUST_CLAIMS_RULE} not found for policy {policy_id}"
                    )
                })? {
                Some(value) => {
                    let trust_claims =
                        value.as_object().context("Trust claims is not an object")?;
                    for (k, v) in trust_claims {
                        let claim_value = v.as_i64().context("Trust claim value not number")?;
                        debug!("Trust claim: {}: {}", k, claim_value);

                        appraisal
                            .trust_vector
                            .mut_by_name(k)
                            .unwrap()
                            .set(claim_value as i8);
                    }
                }
                None => {
                    warn!(
                        "No trust claims found by enforcing policy {policy_id}, set all TrustVector claims to 0"
                    );
                    appraisal.trust_vector.set_all(0);
                }
            }

            if !appraisal.trust_vector.any_set() {
                bail!("At least one policy claim must be set.");
            }

            // Set extensions from policy result
            let mut extensions = Extensions::new();
            let extension_claims = policy_results
                .eval_rules_result
                .get(EXTENSIONS_RULE)
                .context("Extensions rule not found")?
                .as_ref()
                .cloned()
                .unwrap_or(json!([]));

            let extension_claims =
                serde_json::from_value::<Vec<TokenExtension>>(extension_claims.clone())?;
            for extension in extension_claims {
                let extension_value: RawValue =
                    serde_json::from_str(&serde_json::to_string(&extension.value)?)?;

                extensions.register(&extension.name, extension.key, extension_value.kind())?;
                extensions.set_by_name(&extension.name, extension_value)?;
            }

            appraisal.extensions = extensions;

            appraisal.attester_claims = transformed_claims.attester_claims()?.into_raw_map()?;
            appraisal.verifier_claims = transformed_claims.verifier_claims().into_raw_map()?;
            appraisal.policy_ids = vec![format!(
                "{}@sha384:{}",
                policy_ids[0], policy_results.policy_hash
            )];
            appraisal.update_status_from_trust_vector();

            if let Some(index) = tee_class_indices.get_mut(&tee_claims.tee_class) {
                *index += 1;
            } else {
                tee_class_indices.insert(tee_claims.tee_class.clone(), 0);
            }

            let submod_name = format!(
                "{}{}",
                tee_claims.tee_class,
                // We know this key will exist because of the logic above.
                tee_class_indices.get(&tee_claims.tee_class).unwrap()
            );
            submods.insert(submod_name, appraisal);
        }

        let iat = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("System clock is before the Unix epoch")?
            .as_secs();
        let iat = i64::try_from(iat)?;
        let exp = self
            .config
            .duration_min
            .checked_mul(60)
            .and_then(|secs| iat.checked_add(secs))
            .ok_or(anyhow!("Token expiration overflow."))?;

        let mut extensions = Extensions::new();
        extensions.register("iss", 1, RawValueKind::String)?;
        extensions.set_by_name("iss", RawValue::String(self.config.issuer_name.clone()))?;

        let mut ear = Ear {
            profile: self.config.profile_name.clone(),
            iat,
            vid: VerifierID {
                build: self.config.build_name.clone(),
                developer: self.config.developer_name.clone(),
            },
            raw_evidence: None,
            nonce: None,
            submods,
            extensions,
            exp: Some(exp),
            status: None,
            topology: None,
        };

        ear.status = Some(ear.most_severe_submod_status());

        debug!(ear =? ear, "Unsigned EAR Token");

        let (algorithm, _, _) = signing_params(&self.private_key)?;
        let mut jwt_header = ear::new_jwt_header(&algorithm)?;
        jwt_header.jwk = Some(self.pubkey_jwk()?);

        let pkey = PKey::from_ec_key(self.private_key.clone())?;
        let private_key_bytes = pkey.private_key_to_pem_pkcs8()?;

        let signed_ear = ear.sign_jwt_pem_with_header(&jwt_header, &private_key_bytes)?;

        Ok(signed_ear)
    }

    pub async fn set_policy(&self, policy_id: String, policy: String) -> Result<()> {
        self.policy_engine
            .set_policy(&policy_id, &policy, true)
            .await
            .map_err(Error::from)
    }

    pub async fn list_policies(&self) -> Result<Vec<String>> {
        self.policy_engine
            .list_policies()
            .await
            .map_err(Error::from)
    }

    pub async fn get_policy(&self, policy_id: String) -> Result<String> {
        self.policy_engine
            .get_policy(&policy_id)
            .await
            .map_err(Error::from)
    }

    pub fn get_jwks(&self) -> Result<JwkSet> {
        Ok(JwkSet {
            keys: vec![self.pubkey_jwk()?],
        })
    }
}

impl EarAttestationTokenBroker {
    fn pubkey_jwk(&self) -> Result<jwk::Jwk> {
        let chain = self
            .cert_chain
            .as_ref()
            .map(|certs| -> Result<Vec<String>> {
                let mut chain = vec![];
                for cert in certs {
                    let der = cert.to_der()?;
                    chain.push(STANDARD.encode(der));
                }
                Ok(chain)
            })
            .transpose()?;

        let (_, key_algorithm, curve) = signing_params(&self.private_key)?;

        let common = jwk::CommonParameters {
            key_algorithm: Some(key_algorithm),
            x509_url: self.cert_url.clone(),
            x509_chain: chain,
            ..Default::default()
        };

        let public_key = self.private_key.public_key();
        let group = self.private_key.group();

        let mut ctx = BigNumContext::new()?;
        let mut x = BigNum::new()?;
        let mut y = BigNum::new()?;
        public_key.affine_coordinates_gfp(group, &mut x, &mut y, &mut ctx)?;

        // RFC 7518 requires fixed-length coordinate octet strings (32 bytes for P-256,
        // 48 bytes for P-384).
        let field_size = group.degree().div_ceil(8);

        let algorithm = jwk::AlgorithmParameters::EllipticCurve(jwk::EllipticCurveKeyParameters {
            key_type: jwk::EllipticCurveKeyType::EC,
            curve,
            x: URL_SAFE_NO_PAD.encode(x.to_vec_padded(field_size as i32)?),
            y: URL_SAFE_NO_PAD.encode(y.to_vec_padded(field_size as i32)?),
        });

        let jwk = jwk::Jwk { common, algorithm };

        Ok(jwk)
    }
}

/// The JWS algorithm, the JWK algorithm and the JWK curve that belong to a signing key.
/// The token is ES256 for a P-256 key and ES384 for a P-384 key.
fn signing_params(
    key: &EcKey<Private>,
) -> Result<(Algorithm, jwk::KeyAlgorithm, jwk::EllipticCurve)> {
    match key.group().curve_name() {
        Some(Nid::X9_62_PRIME256V1) => Ok((
            Algorithm::ES256,
            jwk::KeyAlgorithm::ES256,
            jwk::EllipticCurve::P256,
        )),
        Some(Nid::SECP384R1) => Ok((
            Algorithm::ES384,
            jwk::KeyAlgorithm::ES384,
            jwk::EllipticCurve::P384,
        )),
        _ => bail!("Only P-256 and P-384 attestation token signing keys are supported"),
    }
}

fn generate_ec_keys() -> Result<(EcKey<Private>, Vec<u8>, Vec<u8>)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_key = EcKey::generate(&group)?;
    let pkey = PKey::from_ec_key(ec_key.clone())?;

    Ok((
        ec_key,
        pkey.private_key_to_pem_pkcs8()?,
        pkey.public_key_to_pem()?,
    ))
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::DecodingKey;
    use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve};
    use kbs_types::Tee;
    use key_value_storage::{KeyValueStorageStructConfig, KeyValueStorageType, SetParameters};
    use serde_json::json;
    use std::io::Write;
    use tempfile::NamedTempFile;

    use crate::{AS_POLICY_STORAGE_NAMESPACE, TeeClaims, ear_token::TokenSignerConfig};

    use super::*;

    fn eval_sha256_extend(policy: &str, input: &str) -> regorus::Value {
        let mut engine = regorus::Engine::new();
        let ext = sha256_extend_extension();
        engine
            .add_extension(ext.name, ext.id, ext.extension)
            .unwrap();
        engine
            .add_policy("".to_string(), policy.to_string())
            .unwrap();
        engine.set_input_json(input).unwrap();
        engine.eval_rule("data.policy.out".to_string()).unwrap()
    }

    /// The result is the SHA-256 of the concatenated bytes: "a" || "bc" is "abc".
    #[test]
    fn test_sha256_extend_extension() {
        let out = eval_sha256_extend(
            "package policy\nout := sha256_extend(hex.encode(\"a\"), hex.encode(\"bc\"))",
            "{}",
        );
        assert_eq!(
            out.as_string().unwrap().as_ref(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// PCR[8] = SHA256(pcr8_base || SHA256(init-data)), with an arbitrary non-zero base.
    #[test]
    fn test_sha256_extend_extension_pcr8() {
        let out = eval_sha256_extend(
            "package policy\nout := sha256_extend(input.base, input.init_data_digest)",
            &json!({
                // Bytes 0x00..0x1f.
                "base": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                // SHA256("init-data")
                "init_data_digest": "d61c6a7f2f8d5bdb3b2d573e434c2b15c8a4babd11bb288b08be3534566ba3ee",
            })
            .to_string(),
        );
        assert_eq!(
            out.as_string().unwrap().as_ref(),
            "2b08e35daa2aee3d0d3f1bfdae7a43251faedaf43e2d488db2a068fb66d2c461"
        );
    }

    #[test]
    fn test_sha256_extend_extension_rejects_bad_params() {
        let mut extend = sha256_extend_extension().extension;
        assert!(extend(vec![regorus::Value::from("00"), regorus::Value::from("zz")]).is_err());
        assert!(extend(vec![regorus::Value::from("00")]).is_err());
    }

    /// Evaluates the `hardware` trust claim of the default CPU policy for the
    /// given SNP claims. `reference_values` stands in for the RVPS: an id that
    /// is not in it yields NULL, like a reference value that was never set.
    fn eval_default_cpu_policy_snp_hardware(claims: Value, reference_values: Value) -> i64 {
        let mut engine = regorus::Engine::new();
        let ext = RegorusExtension {
            name: "query_reference_value".to_string(),
            id: 1,
            extension: Box::new(move |params: Vec<regorus::Value>| {
                let id = params[0].as_string()?;
                match reference_values.get(id.as_ref()) {
                    Some(v) => Ok(regorus::Value::from_json_str(&v.to_string())?),
                    None => Ok(regorus::Value::Null),
                }
            }),
        };
        engine
            .add_extension(ext.name, ext.id, ext.extension)
            .unwrap();
        engine
            .add_policy(
                "".to_string(),
                include_str!("ear_default_policy_cpu.rego").to_string(),
            )
            .unwrap();
        engine
            .set_input_json(&json!({ "snp": claims }).to_string())
            .unwrap();
        engine
            .eval_rule("data.policy.hardware".to_string())
            .unwrap()
            .as_i64()
            .unwrap()
    }

    // The `hardware` trust claim is 2 if the hardware and firmware were
    // recognized, and 97 (the default) if they were not.
    const HARDWARE_RECOGNIZED: i64 = 2;
    const HARDWARE_NOT_RECOGNIZED: i64 = 97;

    /// SNP claims of a processor before Venice, which reports a boot loader
    /// and a microcode SVN in its TCB.
    fn pre_venice_snp_claims() -> Value {
        json!({
            "generation": "Genoa",
            "reported_tcb_bootloader": 3,
            "reported_tcb_microcode": 15,
            "reported_tcb_fmc": null,
            "reported_tcb_snp": 8,
            "reported_tcb_tee": 1,
        })
    }

    fn pre_venice_snp_reference_values() -> Value {
        json!({
            "snp_bootloader": [3],
            "snp_microcode": [15],
            "snp_snp_svn": [8],
            "snp_tee_svn": [1],
        })
    }

    /// SNP claims of a Venice processor, which reports neither a boot loader
    /// nor a microcode SVN in its TCB, but an FMC SVN.
    fn venice_snp_claims() -> Value {
        json!({
            "generation": "Venice",
            "reported_tcb_bootloader": null,
            "reported_tcb_microcode": null,
            "reported_tcb_fmc": 5,
            "reported_tcb_snp": 8,
            "reported_tcb_tee": 1,
        })
    }

    fn venice_snp_reference_values() -> Value {
        json!({
            "snp_fmc": [5],
            "snp_snp_svn": [8],
            "snp_tee_svn": [1],
        })
    }

    #[test]
    fn test_default_policy_snp_hardware_pre_venice() {
        assert_eq!(
            eval_default_cpu_policy_snp_hardware(
                pre_venice_snp_claims(),
                pre_venice_snp_reference_values()
            ),
            HARDWARE_RECOGNIZED
        );
    }

    #[test]
    fn test_default_policy_snp_hardware_venice() {
        assert_eq!(
            eval_default_cpu_policy_snp_hardware(
                venice_snp_claims(),
                venice_snp_reference_values()
            ),
            HARDWARE_RECOGNIZED
        );

        // Each of the three SVNs is compared on its own.
        for claim in ["reported_tcb_fmc", "reported_tcb_snp", "reported_tcb_tee"] {
            let mut claims = venice_snp_claims();
            claims[claim] = json!(99);
            assert_eq!(
                eval_default_cpu_policy_snp_hardware(claims, venice_snp_reference_values()),
                HARDWARE_NOT_RECOGNIZED,
                "{claim} is not a reference value"
            );
        }

        // The rule is only for Venice, whatever the other claims look like.
        for generation in [json!("Milan"), json!("Genoa"), json!("Turin"), json!(null)] {
            let mut claims = venice_snp_claims();
            claims["generation"] = generation.clone();
            assert_eq!(
                eval_default_cpu_policy_snp_hardware(claims, venice_snp_reference_values()),
                HARDWARE_NOT_RECOGNIZED,
                "generation {generation}"
            );
        }

        // The pre-Venice reference values do not recognize a Venice processor.
        assert_eq!(
            eval_default_cpu_policy_snp_hardware(
                venice_snp_claims(),
                pre_venice_snp_reference_values()
            ),
            HARDWARE_NOT_RECOGNIZED
        );
    }

    #[tokio::test]
    async fn test_issue_ear_ephemeral_key() {
        // use default config with no signer.
        // this will sign the token with an ephemeral key.
        let config = EarTokenConfiguration::default();

        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, AS_POLICY_STORAGE_NAMESPACE)
            .await
            .unwrap();
        storage
            .set(
                "ear_no_rv_policy_cpu.rego",
                include_bytes!("../../tests/coco-as/policy/opa/ear_no_rv_policy_cpu.rego"),
                SetParameters {
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let broker = EarAttestationTokenBroker::new(config, storage)
            .await
            .unwrap();

        let _token = broker
            .issue(
                vec![TeeClaims {
                    tee: Tee::Sample,
                    tee_class: "cpu".to_string(),
                    claims: json!({"claim": "claim1"}),
                    runtime_data_claims: json!({"runtime_data": "111"}),
                    init_data_claims: json!({"initdata": "111"}),
                }],
                vec!["ear_no_rv_policy".into()],
                None,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_issue_and_validate_ear() {
        let (_pkey, private_key_bytes, public_key_bytes) = generate_ec_keys().unwrap();
        let mut private_key_file = NamedTempFile::new().unwrap();
        private_key_file.write_all(&private_key_bytes).unwrap();

        let signer = TokenSignerConfig {
            key_path: private_key_file.path().to_str().unwrap().to_string(),
            cert_url: None,
            cert_path: None,
        };

        let config = EarTokenConfiguration {
            signer: Some(signer),
            ..Default::default()
        };
        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, AS_POLICY_STORAGE_NAMESPACE)
            .await
            .unwrap();
        storage
            .set(
                "ear_no_rv_policy_cpu.rego",
                include_bytes!("../../tests/coco-as/policy/opa/ear_no_rv_policy_cpu.rego"),
                SetParameters {
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let broker = EarAttestationTokenBroker::new(config, storage)
            .await
            .unwrap();
        let token = broker
            .issue(
                vec![TeeClaims {
                    tee: Tee::Sample,
                    tee_class: "cpu".to_string(),
                    claims: json!({"claim": "claim1"}),
                    runtime_data_claims: json!({"runtime_data": "111"}),
                    init_data_claims: json!({"initdata": "111"}),
                }],
                vec!["ear_no_rv_policy".into()],
                None,
            )
            .await
            .unwrap();

        let public_key = DecodingKey::from_ec_pem(&public_key_bytes).unwrap();

        let ear = Ear::from_jwt(&token, jsonwebtoken::Algorithm::ES256, &public_key).unwrap();
        ear.validate().unwrap();
    }

    /// A P-384 signer gives an ES384 token whose header JWK names the same curve.
    #[tokio::test]
    async fn test_issue_ear_with_p384_signer() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut private_key_file = NamedTempFile::new().unwrap();
        private_key_file
            .write_all(&pkey.private_key_to_pem_pkcs8().unwrap())
            .unwrap();

        let config = EarTokenConfiguration {
            signer: Some(TokenSignerConfig {
                key_path: private_key_file.path().to_str().unwrap().to_string(),
                cert_url: None,
                cert_path: None,
            }),
            ..Default::default()
        };
        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, AS_POLICY_STORAGE_NAMESPACE)
            .await
            .unwrap();
        storage
            .set(
                "ear_no_rv_policy_cpu.rego",
                include_bytes!("../../tests/coco-as/policy/opa/ear_no_rv_policy_cpu.rego"),
                SetParameters {
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let broker = EarAttestationTokenBroker::new(config, storage)
            .await
            .unwrap();
        let token = broker
            .issue(
                vec![TeeClaims {
                    tee: Tee::Sample,
                    tee_class: "cpu".to_string(),
                    claims: json!({"claim": "claim1"}),
                    runtime_data_claims: json!({"runtime_data": "111"}),
                    init_data_claims: json!({"initdata": "111"}),
                }],
                vec!["ear_no_rv_policy".into()],
                None,
            )
            .await
            .unwrap();

        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!(header.alg, jsonwebtoken::Algorithm::ES384);
        let jwk = header.jwk.unwrap();
        assert_eq!(jwk.common.key_algorithm, Some(jwk::KeyAlgorithm::ES384));
        match &jwk.algorithm {
            AlgorithmParameters::EllipticCurve(ec) => {
                assert_eq!(ec.curve, EllipticCurve::P384);
                assert_eq!(URL_SAFE_NO_PAD.decode(&ec.x).unwrap().len(), 48);
                assert_eq!(URL_SAFE_NO_PAD.decode(&ec.y).unwrap().len(), 48);
            }
            other => panic!("unexpected key type: {other:?}"),
        }

        let public_key = DecodingKey::from_ec_pem(&pkey.public_key_to_pem().unwrap()).unwrap();
        let ear = Ear::from_jwt(&token, jsonwebtoken::Algorithm::ES384, &public_key).unwrap();
        ear.validate().unwrap();
    }

    /// A curve that is not P-256 or P-384 is refused when the broker starts.
    #[tokio::test]
    async fn test_unsupported_signer_curve_is_refused() {
        let group = EcGroup::from_curve_name(Nid::SECP521R1).unwrap();
        let pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut private_key_file = NamedTempFile::new().unwrap();
        private_key_file
            .write_all(&pkey.private_key_to_pem_pkcs8().unwrap())
            .unwrap();

        let config = EarTokenConfiguration {
            signer: Some(TokenSignerConfig {
                key_path: private_key_file.path().to_str().unwrap().to_string(),
                cert_url: None,
                cert_path: None,
            }),
            ..Default::default()
        };
        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, AS_POLICY_STORAGE_NAMESPACE)
            .await
            .unwrap();

        let err = EarAttestationTokenBroker::new(config, storage)
            .await
            .err()
            .expect("a P-521 signer must be refused");
        assert!(
            err.to_string().contains("Only P-256 and P-384"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_policy_id_digest() {
        let (_pkey, private_key_bytes, public_key_bytes) = generate_ec_keys().unwrap();
        let mut private_key_file = NamedTempFile::new().unwrap();
        private_key_file.write_all(&private_key_bytes).unwrap();
        let config = EarTokenConfiguration {
            signer: Some(TokenSignerConfig {
                key_path: private_key_file.path().to_str().unwrap().to_string(),
                cert_url: None,
                cert_path: None,
            }),
            ..Default::default()
        };
        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, AS_POLICY_STORAGE_NAMESPACE)
            .await
            .unwrap();
        let broker = EarAttestationTokenBroker::new(config, storage)
            .await
            .unwrap();
        let public_key = DecodingKey::from_ec_pem(&public_key_bytes).unwrap();

        let policy = include_str!("../../tests/coco-as/policy/opa/ear_no_rv_policy_cpu.rego");
        let mut ids = vec![];
        for policy in [policy.to_string(), format!("{policy}\n# changed\n")] {
            broker
                .set_policy("ear_no_rv_policy_cpu".into(), policy.clone())
                .await
                .unwrap();
            let token = broker
                .issue(
                    vec![TeeClaims {
                        tee: Tee::Sample,
                        tee_class: "cpu".to_string(),
                        claims: json!({"claim": "claim1"}),
                        runtime_data_claims: json!({"runtime_data": "111"}),
                        init_data_claims: json!({"initdata": "111"}),
                    }],
                    vec!["ear_no_rv_policy".into()],
                    None,
                )
                .await
                .unwrap();
            let ear = Ear::from_jwt(&token, jsonwebtoken::Algorithm::ES256, &public_key).unwrap();

            let digest = hex::encode(sha2::Sha384::digest(policy.as_bytes()));
            assert_eq!(
                ear.submods["cpu0"].policy_ids,
                vec![format!("ear_no_rv_policy@sha384:{digest}")]
            );
            ids.push(ear.submods["cpu0"].policy_ids.clone());
        }
        assert_ne!(ids[0], ids[1]);
    }

    #[tokio::test]
    async fn test_get_jwks() {
        let config = EarTokenConfiguration::default();
        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, AS_POLICY_STORAGE_NAMESPACE)
            .await
            .unwrap();
        let broker = EarAttestationTokenBroker::new(config, storage)
            .await
            .unwrap();

        let jwks = broker.get_jwks().unwrap();
        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(
            jwks.keys[0].common.key_algorithm,
            Some(jwk::KeyAlgorithm::ES256)
        );
        match &jwks.keys[0].algorithm {
            AlgorithmParameters::EllipticCurve(ec) => {
                assert_eq!(ec.curve, EllipticCurve::P256);
                let x = URL_SAFE_NO_PAD.decode(&ec.x).unwrap();
                let y = URL_SAFE_NO_PAD.decode(&ec.y).unwrap();
                assert_eq!(x.len(), 32, "x coordinate must be 32 bytes for P-256");
                assert_eq!(y.len(), 32, "y coordinate must be 32 bytes for P-256");
            }
            other => panic!("unexpected key type: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_get_jwks_matches_fixture() {
        let signer = TokenSignerConfig {
            key_path: "tests/fixtures/jwk/signing-key.pem".to_string(),
            cert_url: None,
            cert_path: Some("tests/fixtures/jwk/cert-chain.pem".to_string()),
        };

        let config = EarTokenConfiguration {
            signer: Some(signer),
            ..Default::default()
        };
        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, AS_POLICY_STORAGE_NAMESPACE)
            .await
            .unwrap();
        let broker = EarAttestationTokenBroker::new(config, storage)
            .await
            .unwrap();

        let jwks = broker.get_jwks().unwrap();
        let expected: JwkSet =
            serde_json::from_str(include_str!("../../tests/fixtures/jwk/expected-jwks.json"))
                .unwrap();

        assert_eq!(jwks, expected);
    }
}
