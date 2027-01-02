// Copyright (c) 2025 by Alibaba.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;

use key_value_storage::KeyValueStorageInstance;
use regorus::Extension;
use serde_json::Value;
use tracing::{info, instrument};

use crate::{EngineTrait, EvaluationResult, PolicyEngine, PolicyError, Result};

/// The rule to evaluate the policy.
/// Note that only the result of this rule will be returned.
pub const EVAL_RULE: &str = "data.policy.result";

pub struct RegorusExtension {
    pub name: String,
    pub id: u8,
    pub extension: Box<dyn Extension + Send + Sync>,
}

#[derive(Debug, Clone, Default)]
pub struct Regorus {}

impl EngineTrait for Regorus {
    fn policy_suffix() -> &'static str {
        ".rego"
    }
    fn check_policy_format(policy: &str) -> Result<()> {
        let mut engine = regorus::Engine::new();
        engine
            .add_policy("".to_string(), policy.to_string())
            .map_err(PolicyError::LoadPolicyFailed)?;
        Ok(())
    }
}

impl Regorus {
    /// The inputs to an policy engine. Inspired by OPA, we divided the inputs
    /// into three parts:
    /// - `data`: static data that will help to enforce the policy.
    /// - `input`: dynamic data that will help to enforce the policy.
    /// - `policy`: the policy to be enforced.
    #[instrument(skip_all, name = "Regorus")]
    pub async fn evaluate(
        &self,
        data: Option<String>,
        input: String,
        policy: String,
        eval_rules: Vec<String>,
        extensions: Vec<RegorusExtension>,
    ) -> Result<EvaluationResult> {
        // Regorus evaluation is synchronous. Extensions may block on async work
        // (e.g. RVPS queries via Handle::block_on). Run on the blocking pool so
        // those calls do not occupy a tokio worker and starve the runtime.

        tokio::task::spawn_blocking(move || {
            Self::evaluate_sync(data, input, policy, eval_rules, extensions)
        })
        .await
        .map_err(|e| PolicyError::EvalPolicyFailed(e.into()))?
    }

    fn evaluate_sync(
        data: Option<String>,
        input: String,
        policy: String,
        eval_rules: Vec<String>,
        extensions: Vec<RegorusExtension>,
    ) -> Result<EvaluationResult> {
        let mut engine = regorus::Engine::new();

        let policy_hash = {
            use sha2::Digest;
            let mut hasher = sha2::Sha384::new();
            hasher.update(&policy);
            let hex = hasher.finalize().to_vec();
            hex::encode(hex)
        };

        // Add policy as data
        // Note that the first parameter is named "path", which is used to identify the policy
        // in a same regorus::Engine instance. Now we only have one policy support thus we do not
        // need to specify different paths for different policies. Thus we use an empty string here.
        engine
            .add_policy("".to_string(), policy)
            .map_err(PolicyError::LoadPolicyFailed)?;

        if let Some(data) = data {
            let data = regorus::Value::from_json_str(&data)
                .map_err(PolicyError::JsonSerializationFailed)?;

            engine
                .add_data(data)
                .map_err(PolicyError::LoadReferenceDataFailed)?;
        }

        engine
            .set_input_json(&input)
            .map_err(PolicyError::SetInputDataFailed)?;

        for extension in extensions {
            engine
                .add_extension(extension.name.clone(), extension.id, extension.extension)
                .map_err(|e| PolicyError::AddRegorusExtensionFailed {
                    name: extension.name,
                    id: extension.id,
                    source: e,
                })?;
        }

        let eval_rules_result = eval_rules
            .iter()
            .map(|rule| {
                let value = match engine.eval_rule(rule.clone()) {
                    Ok(r) => Some(r),
                    // Extensions claim is optional.
                    Err(e) if e.to_string().contains("not a valid rule path") => {
                        info!("No claim {rule} found in policy.");
                        None
                    }
                    Err(e) => return Err(PolicyError::EvalPolicyFailed(e)),
                };
                if let Some(value) = value {
                    let value = serde_json::to_value(value)
                        .map_err(|e| PolicyError::JsonSerializationFailed(e.into()))?;
                    Ok((rule.clone(), Some(value)))
                } else {
                    Ok((rule.clone(), None))
                }
            })
            .collect::<Result<HashMap<String, Option<Value>>>>()?;

        Ok(EvaluationResult {
            eval_rules_result,
            policy_hash,
        })
    }
}

impl PolicyEngine<Regorus> {
    pub fn new(storage: KeyValueStorageInstance) -> Self {
        let engine = Regorus::default();
        Self { storage, engine }
    }

    pub async fn evaluate_rego(
        &self,
        data: Option<String>,
        input: String,
        policy_id: &str,
        eval_rules: Vec<String>,
        extensions: Vec<RegorusExtension>,
    ) -> Result<EvaluationResult> {
        let policy = self.get_policy(policy_id).await?;
        self.engine
            .evaluate(data, input, policy, eval_rules, extensions)
            .await
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde_json::json;
    use std::fs;

    #[tokio::test]
    async fn test_gpu_image_sample_policy() {
        use crate::rego::Regorus;

        let image = "registry.example.org/inference@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let input = json!({"submods": {
            "cpu0": {
                "ear_status": "affirming",
                "ear_attester_claims": {"tee": "tdx"},
                "ear.trustee.identifiers": {
                    "validated": {"pod-image": [image], "pod-image-count": 1}
                }
            },
            "gpu0": {
                "ear_status": "affirming",
                "ear_attester_claims": {"tee": "nvidia"}
            }
        }});
        let resource = json!({
            "plugin": "resource",
            "resource-path": ["example", "inference", "input"],
            "query": {}
        });
        let allowed = async |claims: &serde_json::Value, data: &serde_json::Value| {
            let rule = "data.policy.allow";
            let result = Regorus::default()
                .evaluate(
                    Some(data.to_string()),
                    claims.to_string(),
                    include_str!("../../../../kbs/sample_policies/gpu_image.rego").into(),
                    vec![rule.to_string()],
                    vec![],
                )
                .await
                .unwrap();
            result.eval_rules_result[rule]
                .as_ref()
                .unwrap()
                .as_bool()
                .unwrap()
        };

        assert!(allowed(&input, &resource).await);
        for name in ["cpu0", "gpu0"] {
            let mut missing = input.clone();
            missing["submods"].as_object_mut().unwrap().remove(name);
            assert!(!allowed(&missing, &resource).await, "missing {name}");
            let mut wrong_type = input.clone();
            wrong_type["submods"][name]["ear_attester_claims"]["tee"] = json!("sample");
            assert!(!allowed(&wrong_type, &resource).await);
            let mut changed = input.clone();
            changed["submods"][name]["ear_status"] = json!("warning");
            assert!(!allowed(&changed, &resource).await);
            changed["submods"][name]
                .as_object_mut()
                .unwrap()
                .remove("ear_status");
            assert!(!allowed(&changed, &resource).await);
        }
        let mut changed = input.clone();
        changed["submods"]["gpu1"] = input["submods"]["gpu0"].clone();
        assert!(!allowed(&changed, &resource).await);
        let mut changed = input.clone();
        let ids = &mut changed["submods"]["cpu0"]["ear.trustee.identifiers"];
        ids["unvalidated"] = ids["validated"].take();
        assert!(!allowed(&changed, &resource).await);
        for (images, count) in [
            (json!(["registry.example.org/inference:latest"]), 1),
            (json!([image.replace("0123", "4321")]), 1),
            (json!([image, image]), 1),
            (json!([image]), 2),
        ] {
            let mut changed = input.clone();
            changed["submods"]["cpu0"]["ear.trustee.identifiers"]["validated"] =
                json!({"pod-image": images, "pod-image-count": count});
            assert!(
                !allowed(&changed, &resource).await,
                "{images} count={count}"
            );
        }
        let mut other = resource.clone();
        other["resource-path"][2] = json!("another");
        assert!(!allowed(&input, &other).await);
        let mut other = resource.clone();
        other["query"] = json!({"version": "alternate"});
        assert!(!allowed(&input, &other).await);
        let mut other = resource.clone();
        other["plugin"] = json!("other");
        assert!(!allowed(&input, &other).await);
    }

    #[rstest]
    #[case(
    "test_data/policy_1.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["my_repo", "Alice", "key"],
        "query": {}
    }),
    "Alice",
    1,
    true
)]
    #[case(
    "test_data/policy_1.rego",
    json!({
        "plugin": "another-plugin",
        "resource-path": ["my_repo", "Alice", "key"],
        "query": {}
    }),
    "Alice",
    1,
    false
)]
    #[case(
    "test_data/policy_4.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["my_repo", "Alice", "key"],
        "query": {}
    }),
    "Alice",
    1,
    true
)]
    #[case(
    "test_data/policy_1.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["my_repo", "Alice", "key"],
        "query": {}
    }),
    "Bob",
    1,
    false
)]
    #[case(
    "test_data/policy_3.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["my_repo", "Alice", "key"],
        "query": {}
    }),
    "Alice",
    1,
    false
)]
    #[case(
    "test_data/policy_5.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["myrepo", "secret", "secret"],
        "query": {}
    }),
    "n",
    2,
    false
)]
    #[case(
    "test_data/policy_5.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["myrepo", "secret", "secret1"],
        "query": {}
    }),
    "n",
    1,
    false
)]
    #[case(
    "test_data/policy_5.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["myrepo", "secret", "secret2"],
        "query": {}
    }),
    "n",
    2,
    false
)]
    #[case(
    "test_data/policy_5.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["myrepo", "secret", "secret2"],
        "query": {}
    }),
    "n",
    2,
    false
)]
    #[case(
    "test_data/policy_5.rego",
    json!({
        "plugin": "resource",
        "resource-path": ["myrepo", "secret", "secret3"],
        "query": {}
    }),
    "n",
    3,
    false
)]
    #[case("test_data/policy_5.rego", json!({
        "plugin": "resource",
        "resource-path": ["a", "b", "secret2"],
        "query": {}
    }), "n", 3, false)]
    #[case("test_data/policy_5.rego", json!({
        "plugin": "abc",
        "resource-path": [],
        "query": {}
    }), "n", 3, false)]
    #[tokio::test]
    async fn test_kbs_policy_evaluate(
        #[case] policy_path: &str,
        #[case] data: serde_json::Value,
        #[case] input_name: &str,
        #[case] input_svn: u64,
        #[case] expected: bool,
    ) {
        use crate::rego::Regorus;

        let input = format!(
            r#"
{{
    "submods": {{
        "cpu0": {{
            "ear_trustworthiness_vector": {{
                "executables": 2,
                "hardware": 3
            }},
            "ear_attester_claims": {{
                "tee": "sample",
                "claims": {{
                    "productId": "{input_name}",
                    "svn": {input_svn}
                }}
            }}
        }}
    }}
}}
        "#
        );

        let data = data.to_string();
        let policy = fs::read_to_string(policy_path).unwrap();
        let engine = Regorus::default();
        let result = engine
            .evaluate(
                Some(data),
                input,
                policy,
                vec!["data.policy.allow".to_string()],
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            result
                .eval_rules_result
                .get("data.policy.allow")
                .unwrap()
                .as_ref()
                .unwrap()
                .as_bool()
                .unwrap(),
            expected
        );
    }
}
