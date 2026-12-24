// Copyright (C) Copyright Confidential Containers Project Authors.
//
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::*;
use async_trait::async_trait;
use az_cvm_vtpm::vtpm::Quote as VtpmQuote;
use base64::{Engine, engine::general_purpose};
use hex;
use openssl::pkey::PKey;
use serde::Deserialize;
use serde_json::{self, json};
use std::result::Result::Ok;
use tracing::{debug, instrument};
use tss_esapi::structures::Signature;
use tss_esapi::traits::UnMarshall;

use super::*;
use crate::init_data_event::{check_init_data_event, has_init_data_event};
use crate::tpm_eventlog::verify_eventlog;
use eventlog::CcEventLog;

const INITDATA_PCR: usize = 8;
const TPM_REPORT_DATA_SIZE: usize = 32;
// The full 24-PCR requirement must not be relaxed without implementing
// proper PCR slot mapping (see az_snp_vtpm for reference).
const PCR_COUNT: usize = 24;
const MAX_EVIDENCE_VERSION: u32 = 1;

// TPM evidence format as sent by the TPM attester
#[derive(Deserialize, Debug)]
pub struct Evidence {
    /// Evidence format version. Attesters that predate it send none, which reads as 0.
    #[serde(default)]
    pub version: u32,
    pub ak_public: String,
    pub tpm_quote: Quote,
    /// Base64-encoded runtime eventlog (AAEL). Attesters that predate it send none.
    pub cc_eventlog: Option<String>,
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct TpmVerifierConfig {}

// The TPM quote with string-encoded fields for JSON serialization
#[derive(Deserialize, Debug)]
pub struct Quote {
    pub signature: String, // base64 encoded
    pub message: String,   // base64 encoded
    pub pcrs: Vec<String>, // hex-encoded strings
}

impl Quote {
    fn to_quote(&self) -> Result<VtpmQuote> {
        // Extract raw signature bytes from the marshalled TSS signature
        // Attester marshals the entire Signature struct, but az_cvm_vtpm expects raw bytes
        let raw_signature_bytes = self.extract_raw_signature_bytes()?;

        // Decode the attestation message
        let message = general_purpose::STANDARD
            .decode(&self.message)
            .context("Failed to decode message from base64")?;

        // Parse PCR values from hex strings to byte arrays
        let pcrs = self.parse_pcr_values()?;

        // Construct Quote with the corrected signature format
        let quote_data = serde_json::json!({
            "signature": raw_signature_bytes,
            "message": message,
            "pcrs": pcrs
        });

        serde_json::from_value::<VtpmQuote>(quote_data)
            .context("Failed to construct Quote from parsed data")
    }

    fn extract_raw_signature_bytes(&self) -> Result<Vec<u8>> {
        let signature_marshalled = general_purpose::STANDARD
            .decode(&self.signature)
            .context("Failed to decode signature from base64")?;

        let tss_signature = Signature::unmarshall(&signature_marshalled)
            .context("Failed to unmarshal TSS signature")?;

        match tss_signature {
            Signature::RsaSsa(rsa_sig) => Ok(rsa_sig.signature().to_vec()),
            _ => bail!("Unsupported signature type, expected RSA-SSA"),
        }
    }

    fn parse_pcr_values(&self) -> Result<Vec<[u8; 32]>> {
        let mut pcrs = Vec::new();
        for pcr_str in &self.pcrs {
            if pcr_str.len() != 64 {
                bail!(
                    "PCR should be 64 hex characters (32 bytes), got {}",
                    pcr_str.len()
                );
            }
            let pcr_bytes = hex::decode(pcr_str)
                .with_context(|| format!("Failed to decode PCR from hex: {}", pcr_str))?;
            if pcr_bytes.len() != 32 {
                bail!("PCR should be exactly 32 bytes, got {}", pcr_bytes.len());
            }
            let pcr_array: [u8; 32] = pcr_bytes
                .try_into()
                .map_err(|_| anyhow!("PCR must be exactly 32 bytes"))?;
            pcrs.push(pcr_array);
        }
        Ok(pcrs)
    }
}

#[derive(Debug, Default)]
pub struct TpmVerifier {}

fn verify_signature(quote: &VtpmQuote, ak_public: &str) -> Result<()> {
    let pub_bytes = general_purpose::STANDARD
        .decode(ak_public)
        .context("Base64 decode of AK public failed")?;

    let ak_pub = PKey::public_key_from_der(&pub_bytes).context("Failed to parse AK public key")?;

    quote
        .verify_signature(&ak_pub)
        .context("TPM quote signature verification failed")?;

    debug!("TPM quote signature is valid.");
    Ok(())
}

fn verify_pcrs(quote: &VtpmQuote) -> Result<()> {
    quote
        .verify_pcrs()
        .context("Digest of PCRs does not match digest in Quote")?;
    debug!("PCR verification completed successfully");
    Ok(())
}

/// Verify that the quote covers the full SHA-256 PCR bank.
///
/// The claims are derived from the PCR values by position, which is only
/// unambiguous if the quote's selection covers the whole bank. A value list of
/// the full size can only match the signed PCR digest if the digest was computed
/// over the full selection as well, so checking the number of values is enough.
///
/// This check must not be removed without implementing proper PCR slot mapping
/// from the quote's selection bitmask (see `az_snp_vtpm::extend_claim` for reference).
fn verify_pcr_count(quote: &VtpmQuote) -> Result<()> {
    let count = quote.pcrs_sha256().count();
    if count != PCR_COUNT {
        bail!("TPM quote must contain {PCR_COUNT} PCR values, got {count}");
    }

    debug!("TPM quote contains the full PCR bank ({PCR_COUNT} values)");
    Ok(())
}

fn verify_nonce(quote: &VtpmQuote, expected_report_data: &[u8]) -> Result<()> {
    let nonce = quote.nonce()?;

    debug!(
        "Expected report_data ({} bytes): {}",
        expected_report_data.len(),
        hex::encode(expected_report_data)
    );
    debug!(
        "Quote nonce ({} bytes): {}",
        nonce.len(),
        hex::encode(&nonce)
    );

    // TPM attester pads report_data to 32 bytes, so we need to pad expected_report_data the same way
    let mut padded_expected = expected_report_data.to_vec();
    padded_expected.resize(TPM_REPORT_DATA_SIZE, 0);

    if nonce == padded_expected {
        debug!("TPM report_data verification completed successfully");
        Ok(())
    } else {
        debug!("Nonce and padded expected are different");
        bail!("TPM quote nonce doesn't match expected report_data")
    }
}

/// Check that the initdata is bound to the quote.
///
/// AA binds it with an `InitData` event in the eventlog. Attesters that predate the event
/// extended PCR 8 with the digest instead, so that is checked when the eventlog has no such
/// event. `ccel` must have been replayed against the quote.
///
/// Returns the digest if an event bound it.
fn verify_init_data<'a>(
    expected: &InitDataHash<'a>,
    quote: &VtpmQuote,
    ccel: Option<&CcEventLog>,
) -> Result<Option<&'a [u8]>> {
    let InitDataHash::Value(expected_init_data_hash) = *expected else {
        debug!("No expected value, skipping init_data verification");
        return Ok(None);
    };

    if let Some(ccel) = ccel.filter(|ccel| has_init_data_event(&ccel.log)) {
        debug!("Check the InitData event in the eventlog");
        check_init_data_event(&ccel.log, expected_init_data_hash)?;
        return Ok(Some(expected_init_data_hash));
    }

    debug!("Check the binding of PCR{INITDATA_PCR}");

    // AA extends the PCR with the first 32 bytes of the initdata digest:
    // sha256(0x00 * 32 || digest[..32])
    let truncated = expected_init_data_hash
        .first_chunk::<32>()
        .context("initdata digest is shorter than 32 bytes")?;
    let mut input = [0u8; 64];
    input[32..].copy_from_slice(truncated);
    let digest = openssl::sha::sha256(&input);

    let pcrs: Vec<&[u8; 32]> = quote.pcrs_sha256().collect();
    if &digest != pcrs[INITDATA_PCR] {
        bail!("TPM PCR[{INITDATA_PCR}] doesn't match expected initdata hash");
    }
    Ok(None)
}

fn extend_claim(claim: &mut TeeEvidenceParsedClaim, quote: &VtpmQuote) -> Result<()> {
    let serde_json::Value::Object(map) = claim else {
        bail!("failed to extend the claim, not an object");
    };
    let pcrs: Vec<&[u8; 32]> = quote.pcrs_sha256().collect();
    for (i, pcr) in pcrs.iter().enumerate() {
        map.insert(
            format!("pcr{:02}", i),
            serde_json::Value::String(hex::encode(pcr)),
        );
    }
    Ok(())
}

#[async_trait]
impl Verifier for TpmVerifier {
    #[instrument(skip_all, name = "TPM")]
    async fn evaluate(
        &self,
        evidence: TeeEvidence,
        expected_report_data: &ReportData,
        expected_init_data_hash: &InitDataHash,
    ) -> Result<Vec<(TeeEvidenceParsedClaim, TeeClass)>> {
        let guest_ev = serde_json::from_value::<Evidence>(evidence)
            .context("Failed to deserialize TPM Evidence")?;

        if guest_ev.version > MAX_EVIDENCE_VERSION {
            bail!(
                "Unsupported TPM evidence version {}, expected at most {MAX_EVIDENCE_VERSION}",
                guest_ev.version
            );
        }

        let quote = guest_ev
            .tpm_quote
            .to_quote()
            .context("Failed to convert quote from string format")?;

        let ak_public = guest_ev.ak_public;

        // 1. Verify the quote signature using the (now trusted) AK pubkey
        verify_signature(&quote, &ak_public)?;

        // 2. Verify the quote covers the full PCR bank
        verify_pcr_count(&quote)?;

        // 3. Verify PCRs
        verify_pcrs(&quote)?;

        // 4. Verify nonce/report data
        if let ReportData::Value(report_data) = expected_report_data {
            verify_nonce(&quote, report_data)?;
        }

        // 5. Replay the eventlog, if any, against the PCRs verified above
        let pcrs: Vec<&[u8; 32]> = quote.pcrs_sha256().collect();
        let ccel = verify_eventlog(guest_ev.cc_eventlog.as_deref(), &pcrs)?;

        // 6. Verify init data hash
        let event_init_data = verify_init_data(expected_init_data_hash, &quote, ccel.as_ref())?;

        // 7. Parse claims
        let mut claims = parse_tee_evidence(&quote, &ak_public);
        // PCR 8 does not hold the initdata when an event binds it.
        if let Some(digest) = event_init_data {
            claims["init_data"] = hex::encode(digest).into();
        }
        extend_claim(&mut claims, &quote)?;
        crate::extend_eventlog_claim(&mut claims, ccel)?;

        Ok(vec![(claims, "cpu".to_string())])
    }
}

pub fn parse_tee_evidence(quote: &VtpmQuote, ak_public: &str) -> TeeEvidenceParsedClaim {
    let pcrs: Vec<&[u8; 32]> = quote.pcrs_sha256().collect();
    let claims_map = json!({
        "init_data": hex::encode(pcrs[INITDATA_PCR]),
        "report_data": hex::encode(quote.nonce().unwrap_or_default()),
        "ak_public": ak_public,
    });
    claims_map as TeeEvidenceParsedClaim
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    const TPM_EVIDENCE: &[u8] = include_bytes!("../../test_data/tpm_evidence.json");

    #[test]
    fn test_deserialize_tpm_evidence_fixture() {
        // Test that we can deserialize the TPM evidence fixture
        // This ensures the fixture format is correct and won't break during refactoring
        let tpm_evidence = serde_json::from_slice::<Evidence>(TPM_EVIDENCE)
            .expect("Failed to deserialize TPM Evidence");

        // Verify the evidence has the expected structure
        assert!(
            !tpm_evidence.ak_public.is_empty(),
            "AK public key should not be empty"
        );
        assert_eq!(tpm_evidence.tpm_quote.pcrs.len(), 24, "Should have 24 PCRs");
        assert!(
            !tpm_evidence.tpm_quote.signature.is_empty(),
            "Signature should not be empty"
        );
        assert!(
            !tpm_evidence.tpm_quote.message.is_empty(),
            "Message should not be empty"
        );

        // Verify we can convert to Quote format
        let quote = tpm_evidence
            .tpm_quote
            .to_quote()
            .expect("Should be able to convert quote to internal format");

        // Verify PCRs can be accessed
        let pcrs: Vec<&[u8; 32]> = quote.pcrs_sha256().collect();
        assert_eq!(pcrs.len(), 24, "Quote should contain 24 PCRs");
    }

    #[test]
    fn test_parse_tee_evidence() {
        // Test the parse_tee_evidence function with a real quote
        let tpm_evidence = serde_json::from_slice::<Evidence>(TPM_EVIDENCE)
            .expect("Failed to deserialize TPM Evidence");
        let quote = tpm_evidence
            .tpm_quote
            .to_quote()
            .context("Failed to convert quote from string format")
            .unwrap();

        let claims = parse_tee_evidence(&quote, &tpm_evidence.ak_public);

        // Verify claims contain expected fields
        assert!(
            claims.get("init_data").is_some(),
            "Claims should contain init_data"
        );
        assert!(
            claims.get("report_data").is_some(),
            "Claims should contain report_data"
        );
        assert!(
            claims.get("ak_public").is_some(),
            "Claims should contain ak_public"
        );

        // Verify the values are hex-encoded strings
        let init_data = claims.get("init_data").unwrap().as_str().unwrap();
        let report_data = claims.get("report_data").unwrap().as_str().unwrap();
        assert_eq!(
            init_data.len(),
            64,
            "init_data should be 64 hex chars (32 bytes)"
        );
        assert_eq!(
            report_data.len(),
            128,
            "report_data should be 128 hex chars (64 bytes)"
        );
    }

    #[test]
    fn test_verify_init_data_of_any_length() {
        let tpm_evidence = serde_json::from_slice::<Evidence>(TPM_EVIDENCE)
            .expect("Failed to deserialize TPM Evidence");
        let quote = tpm_evidence.tpm_quote.to_quote().unwrap();

        // Neither matches the fixture's PCR8, and neither may panic.
        for len in [16, 48] {
            let digest = vec![0xaa; len];
            verify_init_data(&InitDataHash::Value(&digest), &quote, None).unwrap_err();
        }
    }

    // Evidence from a GCP vTPM after AA recorded two events in PCR 23.
    const TPM_EVIDENCE_EVENTLOG: &str = include_str!("../../test_data/tpm_evidence_eventlog.json");
    const EVENTLOG_REPORT_DATA: &[u8] = b"hello";

    async fn evaluate(
        evidence: TeeEvidence,
        report_data: &ReportData<'_>,
    ) -> Result<TeeEvidenceParsedClaim> {
        evaluate_with_init_data(evidence, report_data, &InitDataHash::NotProvided).await
    }

    async fn evaluate_with_init_data(
        evidence: TeeEvidence,
        report_data: &ReportData<'_>,
        init_data: &InitDataHash<'_>,
    ) -> Result<TeeEvidenceParsedClaim> {
        let mut claims = TpmVerifier::default()
            .evaluate(evidence, report_data, init_data)
            .await?;
        Ok(claims.remove(0).0)
    }

    // Evidence from a GCP vTPM after AA recorded the InitData event for initdata with this
    // SHA-256 digest, and one more event, in PCR 23. PCR 8 holds boot loader measurements.
    const TPM_EVIDENCE_INITDATA: &str = include_str!("../../test_data/tpm_evidence_initdata.json");
    const INITDATA_DIGEST: &str =
        "6b3f88eb1477cf4d187aafec4ed818fdc87e8aa9bce7b3e53cd3413cbfe83ecd";

    #[rstest]
    #[case::matching_digest(INITDATA_DIGEST, true)]
    #[case::other_digest(&"ab".repeat(32), false)]
    #[tokio::test]
    async fn test_checks_the_init_data_event(#[case] digest: &str, #[case] accepted: bool) {
        let evidence = serde_json::from_str(TPM_EVIDENCE_INITDATA).unwrap();
        let digest = hex::decode(digest).unwrap();

        let result = evaluate_with_init_data(
            evidence,
            &ReportData::Value(EVENTLOG_REPORT_DATA),
            &InitDataHash::Value(&digest),
        )
        .await;

        assert_eq!(result.is_ok(), accepted, "{:?}", result.as_ref().err());
        if let Ok(claims) = result {
            assert_eq!(claims["init_data"], hex::encode(digest));
        }
    }

    #[tokio::test]
    async fn test_init_data_event_cannot_be_left_out() {
        // Without the eventlog the check falls back to PCR 8, which was never extended with
        // the digest.
        let mut evidence: TeeEvidence = serde_json::from_str(TPM_EVIDENCE_INITDATA).unwrap();
        evidence["cc_eventlog"] = serde_json::Value::Null;
        let digest = hex::decode(INITDATA_DIGEST).unwrap();

        evaluate_with_init_data(
            evidence,
            &ReportData::Value(EVENTLOG_REPORT_DATA),
            &InitDataHash::Value(&digest),
        )
        .await
        .unwrap_err();
    }

    // Evidence from a GCP vTPM booted through GRUB: the firmware's eventlog, then the InitData
    // event AA recorded in PCR 23.
    const TPM_EVIDENCE_BOOT_LOG: &str = include_str!("../../test_data/tpm_evidence_boot_log.json");

    #[tokio::test]
    async fn test_replays_the_boot_log() {
        let evidence = serde_json::from_str(TPM_EVIDENCE_BOOT_LOG).unwrap();
        let digest = hex::decode(INITDATA_DIGEST).unwrap();

        let claims = evaluate_with_init_data(
            evidence,
            &ReportData::Value(EVENTLOG_REPORT_DATA),
            &InitDataHash::Value(&digest),
        )
        .await
        .unwrap();

        let events = claims["uefi_event_logs"].as_array().unwrap();
        for pcr in [0, 4, 7, 8, 9, 23] {
            assert!(
                events.iter().any(|event| event["index"] == pcr),
                "PCR {pcr}"
            );
        }
    }

    #[tokio::test]
    async fn test_replays_the_eventlog_into_claims() {
        let evidence = serde_json::from_str(TPM_EVIDENCE_EVENTLOG).unwrap();
        let claims = evaluate(evidence, &ReportData::Value(EVENTLOG_REPORT_DATA))
            .await
            .unwrap();

        let events = claims["uefi_event_logs"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event["index"] == 23));
    }

    #[tokio::test]
    async fn test_evidence_without_an_eventlog_has_no_eventlog_claim() {
        let evidence = serde_json::from_slice(TPM_EVIDENCE).unwrap();
        let claims = evaluate(evidence, &ReportData::NotProvided).await.unwrap();

        assert!(claims.get("uefi_event_logs").is_none());
    }

    #[rstest]
    #[case(MAX_EVIDENCE_VERSION, true)]
    #[case(MAX_EVIDENCE_VERSION + 1, false)]
    #[tokio::test]
    async fn test_checks_the_evidence_version(#[case] version: u32, #[case] expect_ok: bool) {
        let mut evidence: TeeEvidence = serde_json::from_str(TPM_EVIDENCE_EVENTLOG).unwrap();
        evidence["version"] = version.into();

        let result = evaluate(evidence, &ReportData::Value(EVENTLOG_REPORT_DATA)).await;
        assert_eq!(result.is_ok(), expect_ok);
    }

    #[test]
    fn test_rejects_partial_pcr_bank() {
        let tpm_evidence = serde_json::from_slice::<Evidence>(TPM_EVIDENCE)
            .expect("Failed to deserialize TPM Evidence");
        let quote = tpm_evidence
            .tpm_quote
            .to_quote()
            .expect("Should be able to convert quote to internal format");

        // The fixture carries the full bank and must be accepted
        verify_pcr_count(&quote).expect("Full PCR bank should be accepted");

        // A quote shipping fewer values than the full bank must be rejected
        let partial_data = json!({
            "signature": vec![0u8; 256],
            "message": general_purpose::STANDARD
                .decode(&tpm_evidence.tpm_quote.message)
                .expect("Failed to decode message"),
            "pcrs": tpm_evidence
                .tpm_quote
                .pcrs
                .iter()
                .take(PCR_COUNT - 1)
                .map(|pcr| hex::decode(pcr).expect("Failed to decode PCR"))
                .collect::<Vec<Vec<u8>>>(),
        });
        let partial =
            serde_json::from_value::<VtpmQuote>(partial_data).expect("Failed to build quote");

        let err = verify_pcr_count(&partial).expect_err("Partial PCR bank should be rejected");
        assert!(
            err.to_string()
                .contains("TPM quote must contain 24 PCR values, got 23"),
            "unexpected error: {err}"
        );
    }
}
