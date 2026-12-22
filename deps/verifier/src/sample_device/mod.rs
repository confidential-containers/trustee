// Copyright (c) 2025 IBM
//
// SPDX-License-Identifier: Apache-2.0
//

use tracing::instrument;
extern crate serde;
use self::serde::{Deserialize, Serialize};
use super::*;
use async_trait::async_trait;
use serde_json::json;

#[derive(Serialize, Deserialize, Debug)]
struct SampleDeviceEvidence {
    svn: String,

    #[serde(default = "String::default")]
    report_data: String,
}

#[derive(Debug, Default)]
pub struct SampleDeviceVerifier {}

#[async_trait]
impl Verifier for SampleDeviceVerifier {
    #[instrument(skip_all, name = "Sample Device")]
    async fn evaluate(
        &self,
        evidence: TeeEvidence,
        expected_report_data: &ReportData,
        expected_init_data_hash: &InitDataHash,
    ) -> Result<Vec<VerificationResult>> {
        let tee_evidence = serde_json::from_value::<SampleDeviceEvidence>(evidence)
            .context("Deserialize Quote failed.")?;

        let report_data =
            crate::sample::verify_report_data(expected_report_data, &tee_evidence.report_data)
                .context("Evidence's identity verification error.")?;

        let claims = parse_tee_evidence(&tee_evidence);
        Ok(vec![VerificationResult {
            claims,
            eventlog: None,
            init_data: expected_init_data_hash.unsupported(),
            report_data,
            tee_class: "gpu".to_string(),
        }])
    }
}

// Dump the TCB status from the quote.
// Example: CPU SVN, RTMR, etc.
fn parse_tee_evidence(quote: &SampleDeviceEvidence) -> serde_json::Value {
    json!({
        "svn": quote.svn,
    })
}
