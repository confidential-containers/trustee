use tracing::{debug, instrument, warn};
extern crate serde;
use self::serde::{Deserialize, Serialize};
use super::*;
use async_trait::async_trait;
use base64::Engine;
use serde_json::json;

#[derive(Serialize, Deserialize, Debug)]
struct SampleTeeEvidence {
    svn: String,

    #[serde(default = "String::default")]
    report_data: String,
}

#[derive(Debug, Default)]
pub struct Sample {}

#[async_trait]
impl Verifier for Sample {
    #[instrument(skip_all, name = "Sample")]
    async fn evaluate(
        &self,
        evidence: TeeEvidence,
        expected_report_data: &ReportData,
        expected_init_data_hash: &InitDataHash,
    ) -> Result<Vec<VerificationResult>> {
        let tee_evidence = serde_json::from_value::<SampleTeeEvidence>(evidence)
            .context("Deserialize Quote failed.")?;

        verify_tee_evidence(expected_report_data, expected_init_data_hash, &tee_evidence)
            .await
            .context("Evidence's identity verification error.")?;

        let mut claims = parse_tee_evidence(&tee_evidence)?;

        // To test features based on init-data, add the init-data hash
        // to the claims even though we have no way of verifying it.
        if let InitDataHash::Value(hash) = expected_init_data_hash {
            let hash = base64::engine::general_purpose::STANDARD.encode(hash);
            if let Some(obj) = claims.as_object_mut() {
                obj.insert("init_data".to_string(), json!(hash));
            }
        }

        let res = VerificationResult {
            claims,
            tee_class: "cpu".to_string(),
            init_data_binding: match expected_init_data_hash {
                InitDataHash::Value(_) => DataBindingStatus::Unsupported,
                InitDataHash::NotProvided => DataBindingStatus::NotProvided,
            },
            report_data_binding: match expected_report_data {
                ReportData::Value(_) => DataBindingStatus::Bound,
                ReportData::NotProvided => DataBindingStatus::NotProvided,
            },
        };

        Ok(vec![res])
    }
}

async fn verify_tee_evidence(
    expected_report_data: &ReportData<'_>,
    expected_init_data_hash: &InitDataHash<'_>,
    evidence: &SampleTeeEvidence,
) -> Result<()> {
    // Verify the TEE Hardware signature. (Null for sample TEE)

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

    if let InitDataHash::Value(_) = expected_init_data_hash {
        warn!("Sample verifier does not check init-data.");
    }

    Ok(())
}

// Dump the TCB status from the quote.
// Example: CPU SVN, RTMR, etc.
fn parse_tee_evidence(quote: &SampleTeeEvidence) -> Result<TeeEvidenceParsedClaim> {
    let claims_map = json!({
        "svn": quote.svn,
        "report_data": quote.report_data,

        // Generally TCB claims should originate from the attester.
        "launch_digest": "abcde",

        // TCB Claims can be any type supported by serde_json
        "platform_version": {
            "major": 1,
            "minor": 4,
        },

        // An example of a claim representing the platform configuration.
        // The sample platform is in a sense only for debugging.
        // This claim will always be set to false and is only for testing.
        "debug": false,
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
        let results = Sample::default()
            .evaluate(evidence, &report_data, &init_data)
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result.tee_class, "cpu");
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
            Sample::default()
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
