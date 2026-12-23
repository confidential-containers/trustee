use tracing::{instrument, warn};
extern crate serde;
use self::serde::{Deserialize, Serialize};
use super::*;
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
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

        let report_data = verify_report_data(expected_report_data, &tee_evidence.report_data)
            .context("Evidence's identity verification error.")?;

        let init_data = match expected_init_data_hash {
            InitDataHash::Value(hash) => {
                warn!("Sample verifier does not check init-data.");
                VerifiedData::Bound(STANDARD.encode(hash))
            }
            InitDataHash::NotProvided => VerifiedData::NotProvided,
        };
        let res = VerificationResult {
            claims: parse_tee_evidence(&tee_evidence),
            eventlog: None,
            init_data,
            report_data,
            tee_class: "cpu".to_string(),
        };

        Ok(vec![res])
    }
}

pub(super) fn verify_report_data(expected: &ReportData<'_>, encoded: &str) -> Result<VerifiedData> {
    let ReportData::Value(expected) = expected else {
        return Ok(VerifiedData::NotProvided);
    };
    let actual = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .context("base64 decode report data for sample evidence")?;
    if *expected != actual {
        bail!("REPORT_DATA is different from that in Sample Quote");
    }
    Ok(VerifiedData::Bound(STANDARD.encode(actual)))
}

// Dump the TCB status from the quote.
// Example: CPU SVN, RTMR, etc.
fn parse_tee_evidence(quote: &SampleTeeEvidence) -> serde_json::Value {
    json!({
        "svn": quote.svn,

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
    })
}
