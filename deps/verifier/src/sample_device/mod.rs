// Copyright (c) 2025 IBM
//
// SPDX-License-Identifier: Apache-2.0
//

use tracing::{debug, instrument};
extern crate serde;
use self::serde::{Deserialize, Serialize};
use super::*;
use async_trait::async_trait;
use base64::Engine;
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

        verify_tee_evidence(expected_report_data, expected_init_data_hash, &tee_evidence)
            .await
            .context("Evidence's identity verification error.")?;

        let claims = parse_tee_evidence(&tee_evidence)?;
        Ok(vec![VerificationResult {
            claims,
            tee_class: "gpu".to_string(),
            init_data_binding: match expected_init_data_hash {
                InitDataHash::Value(_) => DataBindingStatus::Unsupported,
                InitDataHash::NotProvided => DataBindingStatus::NotProvided,
            },
            report_data_binding: match expected_report_data {
                ReportData::Value(_) => DataBindingStatus::Bound,
                ReportData::NotProvided => DataBindingStatus::NotProvided,
            },
        }])
    }
}

async fn verify_tee_evidence(
    expected_report_data: &ReportData<'_>,
    _expected_init_data_hash: &InitDataHash<'_>,
    evidence: &SampleDeviceEvidence,
) -> Result<()> {
    // Verify the TEE Hardware signature. (Null for sample device)

    // Emulate the report data.
    if let ReportData::Value(expected_report_data) = expected_report_data {
        debug!("Check the binding of REPORT_DATA.");
        let ev_report_data = base64::engine::general_purpose::STANDARD
            .decode(&evidence.report_data)
            .context("base64 decode report data for sample evidence")?;
        if *expected_report_data != ev_report_data {
            bail!("REPORT_DATA is different from that in Sample Quote");
        }
    }

    Ok(())
}

// Dump the TCB status from the quote.
// Example: CPU SVN, RTMR, etc.
fn parse_tee_evidence(quote: &SampleDeviceEvidence) -> Result<TeeEvidenceParsedClaim> {
    let claims_map = json!({
        "svn": quote.svn,
        "report_data": quote.report_data,
    });

    Ok(claims_map as TeeEvidenceParsedClaim)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case(false, false)]
    #[case(false, true)]
    #[case(true, false)]
    #[case(true, true)]
    #[tokio::test]
    async fn reports_binding_status(
        #[case] provide_report_data: bool,
        #[case] provide_init_data: bool,
    ) {
        let report = b"report";
        let report_data = if provide_report_data {
            ReportData::Value(report)
        } else {
            ReportData::NotProvided
        };
        let init_data = if provide_init_data {
            InitDataHash::Value(b"init")
        } else {
            InitDataHash::NotProvided
        };
        let evidence = json!({
            "svn": "1",
            "report_data": base64::engine::general_purpose::STANDARD.encode(report),
        });
        let results = SampleDeviceVerifier::default()
            .evaluate(evidence, &report_data, &init_data)
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result.tee_class, "gpu");
        assert_eq!(
            matches!(result.init_data_binding, DataBindingStatus::Unsupported),
            provide_init_data
        );
        assert_eq!(
            matches!(result.init_data_binding, DataBindingStatus::NotProvided),
            !provide_init_data
        );
        assert_eq!(
            matches!(result.report_data_binding, DataBindingStatus::Bound),
            provide_report_data
        );
        assert_eq!(
            matches!(result.report_data_binding, DataBindingStatus::NotProvided),
            !provide_report_data
        );
    }

    #[tokio::test]
    async fn rejects_report_data_mismatch() {
        let evidence = json!({
            "svn": "1",
            "report_data": base64::engine::general_purpose::STANDARD.encode(b"actual"),
        });
        assert!(
            SampleDeviceVerifier::default()
                .evaluate(
                    evidence,
                    &ReportData::Value(b"expected"),
                    &InitDataHash::NotProvided,
                )
                .await
                .is_err()
        );
    }
}
