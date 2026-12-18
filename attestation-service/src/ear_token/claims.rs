// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use ear::RawValue;
use kbs_types::Tee;
use serde::Serialize;
use serde_json::Value;
use serde_variant::to_variant_name;
use verifier::{DataBindingStatus, VerificationResult};

/// EAR draft-04 verifier-authority claims (`ear_verifier_claims`).
///
/// Wire shape (absent optionals omitted):
/// ```json
/// {
///   "runtime_data": { },
///   "init_data": { }
/// }
/// ```
#[derive(Debug, Default, Clone, PartialEq, Serialize)]
pub struct VerifierClaims {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_data: Option<Value>,
}

impl VerifierClaims {
    pub fn into_raw_map(self) -> Result<BTreeMap<String, RawValue>> {
        to_raw_map(&self)
    }
}

/// EAR draft-04 attester-authority claims (`ear_attester_claims`).
///
/// Wire shape (absent optionals omitted):
/// ```json
/// {
///   "tee": "<tee-name>",
///   "claims": { },
///   "report_data": "<raw>",
///   "init_data": "<raw>"
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AttesterClaims {
    #[serde(skip_serializing_if = "Option::is_none")]
    init_data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_data: Option<String>,
    tee: String,
    claims: Value,
}

impl AttesterClaims {
    pub fn into_raw_map(self) -> Result<BTreeMap<String, RawValue>> {
        to_raw_map(&self)
    }
}

/// Intermediate claim set produced from verifier output.
///
/// Holds domain data as [`Value`]. Callers choose the serialization target:
/// - [`Self::policy_input_json`] — legacy flat layout for OPA
/// - [`Self::attester_claims`] / [`Self::verifier_claims`] — EAR-04 maps
#[derive(Debug, Clone)]
pub struct TransformedClaims {
    init_data: Option<String>,
    report_data: Option<String>,
    init_data_claims: Option<Value>,
    runtime_data_claims: Option<Value>,
    /// Hardware / TCB claims with `init_data` / `report_data` removed.
    tee_claims: Value,
    tee: Tee,
}

impl TransformedClaims {
    /// Split verifier output into attester raw strings and verifier-parsed JSON.
    ///
    /// 1. Keep raw `init_data` / `report_data` strings when present, independently
    ///    of the binding status reported by the verifier.
    /// 2. Keep non-null parsed claims only when their corresponding binding status
    ///    is `Bound`, regardless of whether the raw claims are present. Strip
    ///    `additional-evidence` from runtime claims when `verbose` is false.
    /// 3. Remaining claims stay under the TEE name in policy input, and under
    ///    `claims` (with `tee` set) on the issued EAR token.
    ///
    /// AS supplies `Value::Null` for parsed claims when only a digest (or raw
    /// bytes) was supplied and there was no plaintext to parse. Those are dropped
    /// so that consumers see an absent key rather than an explicit `null`.
    pub fn new(
        verification_result: VerificationResult,
        init_data_claims: Value,
        mut runtime_data_claims: Value,
        tee: Tee,
        verbose: bool,
    ) -> Result<Self> {
        let VerificationResult {
            claims: mut input_claims,
            init_data_binding,
            report_data_binding,
            ..
        } = verification_result;
        let mut init_data = None;
        let mut report_data = None;

        if let Some(claims_map) = input_claims.as_object_mut() {
            if let Some(value) = claims_map.remove("init_data") {
                init_data = Some(
                    value
                        .as_str()
                        .context("init_data claim must be a string")?
                        .to_string(),
                );
            }

            if let Some(value) = claims_map.remove("report_data") {
                report_data = Some(
                    value
                        .as_str()
                        .context("report_data claim must be a string")?
                        .to_string(),
                );
            }
        }

        // When attesting environments with lots of devices, the additional
        // evidence can create a token that is very large. This can overwhelm
        // the header size limitation of some http servers (including the KBS).
        // If verbose is false, don't include the additional evidence.
        if !verbose {
            runtime_data_claims
                .as_object_mut()
                .and_then(|map| map.remove("additional-evidence"));
        }

        let parsed_init_data = (matches!(init_data_binding, DataBindingStatus::Bound)
            && !init_data_claims.is_null())
        .then_some(init_data_claims);
        let parsed_runtime_data = (matches!(report_data_binding, DataBindingStatus::Bound)
            && !runtime_data_claims.is_null())
        .then_some(runtime_data_claims);

        Ok(Self {
            init_data,
            report_data,
            init_data_claims: parsed_init_data,
            runtime_data_claims: parsed_runtime_data,
            tee_claims: input_claims,
            tee,
        })
    }

    /// Legacy flat JSON for the OPA policy engine.
    ///
    /// Keys: `<tee>`, optional `init_data` / `init_data_claims`, optional
    /// `report_data` / `runtime_data_claims`.
    pub fn policy_input_json(&self) -> Result<String> {
        #[derive(Serialize)]
        struct PolicyInput<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            init_data: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            init_data_claims: Option<&'a Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            report_data: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            runtime_data_claims: Option<&'a Value>,
            #[serde(flatten)]
            tee: BTreeMap<&'a str, &'a Value>,
        }

        let tee_name = to_variant_name(&self.tee)?;
        let mut tee = BTreeMap::new();
        tee.insert(tee_name, &self.tee_claims);

        serde_json::to_string(&PolicyInput {
            init_data: self.init_data.as_deref(),
            init_data_claims: self.init_data_claims.as_ref(),
            report_data: self.report_data.as_deref(),
            runtime_data_claims: self.runtime_data_claims.as_ref(),
            tee,
        })
        .map_err(Into::into)
    }

    /// Attester-authority claims for `appraisal.attester_claims`.
    pub fn attester_claims(&self) -> Result<AttesterClaims> {
        let tee_name = to_variant_name(&self.tee)?.to_string();

        Ok(AttesterClaims {
            init_data: self.init_data.clone(),
            report_data: self.report_data.clone(),
            tee: tee_name,
            claims: self.tee_claims.clone(),
        })
    }

    /// Verifier-authority claims for `appraisal.verifier_claims`.
    pub fn verifier_claims(&self) -> VerifierClaims {
        VerifierClaims {
            init_data: self.init_data_claims.clone(),
            runtime_data: self.runtime_data_claims.clone(),
        }
    }
}

fn to_raw_map<T: Serialize>(value: &T) -> Result<BTreeMap<String, RawValue>> {
    Ok(serde_json::from_value(serde_json::to_value(value)?)?)
}

#[cfg(test)]
mod tests {
    use assert_json_diff::assert_json_eq;
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    #[test]
    fn test_transform_claims() {
        let json = json!({
            "ccel": {
                "kernel": "5b7aa6572f649714ff00b6a2b9170516a068fd1a0ba72aa8de27574131d454e6396d3bfa1727d9baf421618a942977fa",
                "kernel_parameters": {
                    "console": "hvc0",
                    "root": "/dev/vda1",
                    "rw": ""
                }
            },
            "quote": {
                "header":{
                    "version": "0400",
                    "att_key_type": "0200",
                    "tee_type": "81000000",
                    "reserved": "00000000",
                    "vendor_id": "939a7233f79c4ca9940a0db3957f0607",
                    "user_data": "d099bfec0a477aa85a605dceabf2b10800000000"
                },
                "body":{
                    "mr_config_id": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                    "mr_owner": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                    "mr_owner_config": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                    "mr_td": "705ee9381b8633a9fbe532b52345e8433343d2868959f57889d84ca377c395b689cac1599ccea1b7d420483a9ce5f031",
                    "mrsigner_seam": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                    "report_data": "7c71fe2c86eff65a7cf8dbc22b3275689fd0464a267baced1bf94fc1324656aeb755da3d44d098c0c87382f3a5f85b45c8a28fee1d3bdb38342bf96671501429",
                    "seam_attributes": "0000000000000000",
                    "td_attributes": "0100001000000000",
                    "mr_seam": "2fd279c16164a93dd5bf373d834328d46008c2b693af9ebb865b08b2ced320c9a89b4869a9fab60fbe9d0c5a5363c656",
                    "tcb_svn": "03000500000000000000000000000000",
                    "xfam": "e742060000000000"
                }
            },
            "report_data": "7c71fe2c86eff65a7cf8dbc22b3275689fd0464a267baced1bf94fc1324656aeb755da3d44d098c0c87382f3a5f85b45c8a28fee1d3bdb38342bf96671501429",
            "init_data": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        });

        let init_data_claims = Value::String("".to_string());
        let runtime_data_claims = Value::String("".to_string());
        let transformed = TransformedClaims::new(
            VerificationResult {
                claims: json,
                tee_class: "cpu".to_string(),
                init_data_binding: DataBindingStatus::Bound,
                report_data_binding: DataBindingStatus::Bound,
            },
            init_data_claims,
            runtime_data_claims,
            Tee::Tdx,
            true,
        )
        .expect("transform failed");

        let expected_policy_input = json!({
            "tdx": {
                "ccel": {
                    "kernel": "5b7aa6572f649714ff00b6a2b9170516a068fd1a0ba72aa8de27574131d454e6396d3bfa1727d9baf421618a942977fa",
                    "kernel_parameters": {
                        "console": "hvc0",
                        "root": "/dev/vda1",
                        "rw": ""
                    }
                },
                "quote": {
                    "header":{
                        "version": "0400",
                        "att_key_type": "0200",
                        "tee_type": "81000000",
                        "reserved": "00000000",
                        "vendor_id": "939a7233f79c4ca9940a0db3957f0607",
                        "user_data": "d099bfec0a477aa85a605dceabf2b10800000000"
                    },
                    "body":{
                        "mr_config_id": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                        "mr_owner": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                        "mr_owner_config": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                        "mr_td": "705ee9381b8633a9fbe532b52345e8433343d2868959f57889d84ca377c395b689cac1599ccea1b7d420483a9ce5f031",
                        "mrsigner_seam": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                        "report_data": "7c71fe2c86eff65a7cf8dbc22b3275689fd0464a267baced1bf94fc1324656aeb755da3d44d098c0c87382f3a5f85b45c8a28fee1d3bdb38342bf96671501429",
                        "seam_attributes": "0000000000000000",
                        "td_attributes": "0100001000000000",
                        "mr_seam": "2fd279c16164a93dd5bf373d834328d46008c2b693af9ebb865b08b2ced320c9a89b4869a9fab60fbe9d0c5a5363c656",
                        "tcb_svn": "03000500000000000000000000000000",
                        "xfam": "e742060000000000"
                    }
                }
            },
            "report_data": "7c71fe2c86eff65a7cf8dbc22b3275689fd0464a267baced1bf94fc1324656aeb755da3d44d098c0c87382f3a5f85b45c8a28fee1d3bdb38342bf96671501429",
            "init_data": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "runtime_data_claims": "",
            "init_data_claims": ""
        });

        let policy_input: Value =
            serde_json::from_str(&transformed.policy_input_json().unwrap()).unwrap();
        assert_json_eq!(expected_policy_input, policy_input);

        let attester = transformed
            .attester_claims()
            .unwrap()
            .into_raw_map()
            .unwrap();
        assert_eq!(
            attester.get("report_data"),
            Some(&RawValue::String(
                "7c71fe2c86eff65a7cf8dbc22b3275689fd0464a267baced1bf94fc1324656aeb755da3d44d098c0c87382f3a5f85b45c8a28fee1d3bdb38342bf96671501429"
                    .to_string()
            ))
        );
        assert_eq!(attester.get("tee"), Some(&RawValue::String("tdx".into())));
        assert!(attester.contains_key("claims"));
        assert!(!attester.contains_key("tdx"));
        assert!(attester.contains_key("init_data"));
        assert!(!attester.contains_key("init_data_claims"));
        assert!(!attester.contains_key("runtime_data_claims"));

        let verifier = transformed.verifier_claims().into_raw_map().unwrap();
        assert_eq!(
            verifier.get("init_data"),
            Some(&RawValue::String("".into()))
        );
        assert_eq!(
            verifier.get("runtime_data"),
            Some(&RawValue::String("".into()))
        );
    }

    #[test]
    fn test_bound_digest_only_claims_are_omitted() {
        // Digest-only init-data and raw report-data can be bound without
        // plaintext to parse, so both parsed claims arrive as `Value::Null`.
        let json = json!({
            "report_data": "7c71fe2c86eff65a7cf8dbc22b3275689fd0464a267baced1bf94fc1324656ae",
            "init_data": "0000000000000000000000000000000000000000000000000000000000000000",
            "svn": "1"
        });

        let transformed = TransformedClaims::new(
            VerificationResult {
                claims: json,
                tee_class: "cpu".to_string(),
                init_data_binding: DataBindingStatus::Bound,
                report_data_binding: DataBindingStatus::Bound,
            },
            Value::Null,
            Value::Null,
            Tee::Sample,
            true,
        )
        .unwrap();

        let policy_input: Value =
            serde_json::from_str(&transformed.policy_input_json().unwrap()).unwrap();
        let policy_input = policy_input.as_object().unwrap();
        assert!(!policy_input.contains_key("init_data_claims"));
        assert!(!policy_input.contains_key("runtime_data_claims"));
        // The raw attester values are still reported.
        assert!(policy_input.contains_key("init_data"));
        assert!(policy_input.contains_key("report_data"));

        let verifier = transformed.verifier_claims().into_raw_map().unwrap();
        assert!(!verifier.contains_key("init_data"));
        assert!(!verifier.contains_key("runtime_data"));

        let attester = transformed
            .attester_claims()
            .unwrap()
            .into_raw_map()
            .unwrap();
        assert!(attester.contains_key("init_data"));
        assert!(attester.contains_key("report_data"));
        assert_eq!(
            attester.get("tee"),
            Some(&RawValue::String("sample".into()))
        );
        assert!(attester.contains_key("claims"));
        assert!(!attester.contains_key("sample"));
    }

    #[rstest]
    fn test_parsed_claims_follow_binding_status(
        #[values(
            DataBindingStatus::Bound,
            DataBindingStatus::Unsupported,
            DataBindingStatus::NotProvided
        )]
        init_data_binding: DataBindingStatus,
        #[values(
            DataBindingStatus::Bound,
            DataBindingStatus::Unsupported,
            DataBindingStatus::NotProvided
        )]
        report_data_binding: DataBindingStatus,
        #[values(false, true)] include_raw_claims: bool,
        #[values(false, true)] include_init_plaintext: bool,
        #[values(false, true)] include_runtime_plaintext: bool,
    ) {
        let init_data_claims = if include_init_plaintext {
            json!({"init": "value"})
        } else {
            Value::Null
        };
        let runtime_data_claims = if include_runtime_plaintext {
            json!({"runtime": "value"})
        } else {
            Value::Null
        };
        let expected_init = (matches!(init_data_binding, DataBindingStatus::Bound)
            && include_init_plaintext)
            .then_some(init_data_claims.clone());
        let expected_runtime = (matches!(report_data_binding, DataBindingStatus::Bound)
            && include_runtime_plaintext)
            .then_some(runtime_data_claims.clone());
        let claims = if include_raw_claims {
            json!({"svn": "1", "init_data": "raw-init", "report_data": "raw-report"})
        } else {
            json!({"svn": "1"})
        };
        let transformed = TransformedClaims::new(
            VerificationResult {
                claims,
                tee_class: "cpu".to_string(),
                init_data_binding,
                report_data_binding,
            },
            init_data_claims,
            runtime_data_claims,
            Tee::Sample,
            true,
        )
        .unwrap();

        let expected_verifier = VerifierClaims {
            init_data: expected_init.clone(),
            runtime_data: expected_runtime.clone(),
        };
        assert_eq!(transformed.verifier_claims(), expected_verifier);
        let wire_claims = transformed.verifier_claims().into_raw_map().unwrap();
        assert_eq!(
            wire_claims.contains_key("init_data"),
            expected_init.is_some()
        );
        assert_eq!(
            wire_claims.contains_key("runtime_data"),
            expected_runtime.is_some()
        );

        let policy: Value =
            serde_json::from_str(&transformed.policy_input_json().unwrap()).unwrap();
        assert_eq!(policy.get("init_data_claims"), expected_init.as_ref());
        assert_eq!(policy.get("runtime_data_claims"), expected_runtime.as_ref());
        assert_eq!(policy["sample"], json!({"svn": "1"}));
        let attester = serde_json::to_value(transformed.attester_claims().unwrap()).unwrap();
        assert_eq!(attester["tee"], "sample");
        assert_eq!(attester["claims"], json!({"svn": "1"}));
        for (key, raw) in [("init_data", "raw-init"), ("report_data", "raw-report")] {
            let expected_raw = include_raw_claims.then(|| Value::String(raw.into()));
            assert_eq!(policy.get(key), expected_raw.as_ref());
            assert_eq!(attester.get(key), expected_raw.as_ref());
        }
    }

    #[rstest]
    #[case::compact(false)]
    #[case::verbose(true)]
    fn test_bound_runtime_claims_respect_verbose_without_raw_claims(#[case] verbose: bool) {
        let mut expected_runtime = json!({
            "key": "value",
            "additional-evidence": [{"evidence": "device"}],
        });
        let transformed = TransformedClaims::new(
            VerificationResult {
                claims: json!({"svn": "1"}),
                tee_class: "cpu".to_string(),
                init_data_binding: DataBindingStatus::Bound,
                report_data_binding: DataBindingStatus::Bound,
            },
            json!({}),
            expected_runtime.clone(),
            Tee::Sample,
            verbose,
        )
        .unwrap();
        if !verbose {
            expected_runtime
                .as_object_mut()
                .unwrap()
                .remove("additional-evidence");
        }
        let verifier = transformed.verifier_claims();
        assert_eq!(verifier.init_data, Some(json!({})));
        assert_eq!(verifier.runtime_data, Some(expected_runtime.clone()));
        let policy: Value =
            serde_json::from_str(&transformed.policy_input_json().unwrap()).unwrap();
        assert_eq!(policy["init_data_claims"], json!({}));
        assert_eq!(policy["runtime_data_claims"], expected_runtime);
    }
}
