// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tracing::{debug, instrument};

use super::intel_dcap::{
    QcnlConfig,
    collateral::build_quote_collateral,
    collateral_service::CollateralService,
    ecdsa_quote_verification, extend_using_custom_claims,
    pck::parse_platform_info,
    quote::{Quote, parse_quote},
};
use super::{DataBindingStatus, TeeEvidence, TeeEvidenceParsedClaim, VerificationResult, Verifier};
use super::{InitDataHash, ReportData, regularize_data};

mod claims;

#[derive(Debug, Serialize, Deserialize)]
struct SgxEvidence {
    // Base64 encoded SGX quote.
    quote: String,
}

#[derive(Debug, Default)]
pub struct SgxVerifier {
    config: QcnlConfig,
}

impl SgxVerifier {
    pub(crate) fn new(config: Option<QcnlConfig>) -> Self {
        Self {
            config: config.unwrap_or_default(),
        }
    }
}

#[async_trait]
impl Verifier for SgxVerifier {
    #[instrument(skip_all, name = "Intel SGX")]
    async fn evaluate(
        &self,
        evidence: TeeEvidence,
        expected_report_data: &ReportData,
        expected_init_data_hash: &InitDataHash,
    ) -> Result<Vec<VerificationResult>> {
        let tee_evidence =
            serde_json::from_value::<SgxEvidence>(evidence).context("Deserialize Quote failed.")?;

        debug!("evidence: {}", serde_json::to_string(&tee_evidence)?);

        let pcs = self.config.pcs()?;
        let claims = verify_evidence(
            expected_report_data,
            expected_init_data_hash,
            tee_evidence,
            &pcs,
        )
        .await
        .context("SGX Verifier")?;

        Ok(vec![VerificationResult {
            claims,
            tee_class: "cpu".to_string(),
            init_data_binding: match expected_init_data_hash {
                InitDataHash::Value(_) => DataBindingStatus::Bound,
                InitDataHash::NotProvided => DataBindingStatus::NotProvided,
            },
            report_data_binding: match expected_report_data {
                ReportData::Value(_) => DataBindingStatus::Bound,
                ReportData::NotProvided => DataBindingStatus::NotProvided,
            },
        }])
    }
}

async fn verify_evidence(
    expected_report_data: &ReportData<'_>,
    expected_init_data_hash: &InitDataHash<'_>,
    evidence: SgxEvidence,
    pcs: &impl CollateralService,
) -> Result<TeeEvidenceParsedClaim> {
    if evidence.quote.is_empty() {
        bail!("SGX Quote is empty.");
    }

    let quote_bin = base64::engine::general_purpose::STANDARD.decode(evidence.quote)?;

    let quote = parse_quote(&quote_bin)?;

    let platform_info = parse_platform_info(quote.cert_data().qe_certification_data.certificates)?;

    let collateral = build_quote_collateral(
        platform_info.fmspc,
        platform_info.is_platform_ca,
        quote.tee_type(),
        pcs,
    )
    .await?;

    let custom_claims = ecdsa_quote_verification(&quote_bin, Some(collateral))
        .context("Evidence's identity verification error.")?;
    let (report_data, config_id) = match &quote {
        Quote::V3 { body, .. } => (body.report_data, body.config_id),
        _ => bail!("expected SGX quote (v3), got non-SGX quote"),
    };
    if let ReportData::Value(expected_report_data) = expected_report_data {
        debug!("Check the binding of REPORT_DATA.");
        let expected_report_data = regularize_data(expected_report_data, 64, "REPORT_DATA", "SGX");
        if expected_report_data != report_data {
            bail!("REPORT_DATA is different from that in SGX Quote");
        }
    }

    if let InitDataHash::Value(expected_init_data_hash) = expected_init_data_hash {
        debug!("Check the binding of CONFIGID.");
        let expected_init_data_hash =
            regularize_data(expected_init_data_hash, 64, "CONFIGID", "SGX");
        if expected_init_data_hash != config_id {
            bail!("CONFIGID is different from that in SGX Quote");
        }
    }

    let mut claim = claims::generate_parsed_claims(&quote, &platform_info)?;
    extend_using_custom_claims(&mut claim, custom_claims)?;

    Ok(claim)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use std::fs;

    #[rstest]
    #[case("./test_data/occlum_quote.dat")]
    fn test_parse_sgx_quote(#[case] quote_dir: &str) {
        let quote_bin = fs::read(quote_dir).expect("read quote");
        let quote = parse_quote(&quote_bin);

        assert!(quote.is_ok());
        let parsed_quote = format!("{}", quote.unwrap());
        let _ = fs::write("./test_data/parse_sgx_quote_output.txt", parsed_quote);
    }

    #[ignore]
    #[rstest]
    #[tokio::test]
    #[case("./test_data/occlum_quote.dat")]
    async fn test_verify_sgx_quote(#[case] quote_dir: &str) {
        let quote_bin = fs::read(quote_dir).unwrap();
        let res = ecdsa_quote_verification(quote_bin.as_slice(), None);
        assert!(res.is_ok());
    }
}
