use super::*;

use self::serde::{Deserialize, Serialize};
use anyhow::anyhow;
use asn1_rs::{FromDer, Integer, OctetString, Oid, oid};
use async_trait::async_trait;
use http_cache_reqwest::{
    Cache, CacheMode, HttpCache, HttpCacheOptions, MokaCacheBuilder, MokaManager,
};
use openssl::{
    nid::Nid,
    x509::{self, X509},
};
use reqwest::{Response as ReqwestResponse, StatusCode};
use reqwest_middleware::ClientBuilder;
use serde;
use serde_json::json;
use sev::{
    certs::snp::{Certificate, Chain, Verifiable, ca::Chain as CaChain},
    firmware::{
        guest::AttestationReport,
        host::{CertTableEntry, CertType, TcbVersion},
    },
    parser::ByteParser,
};
use std::{
    collections::HashMap,
    hash::Hash,
    path::Path,
    result::Result::Ok,
    sync::{LazyLock, OnceLock},
    time::Instant,
};
use strum::{Display, EnumIter, EnumString, IntoEnumIterator};
use tracing::{debug, error, instrument, warn};
use x509_parser::prelude::*;

#[derive(Serialize, Deserialize)]
pub struct SnpEvidence {
    attestation_report: AttestationReport,
    cert_chain: Option<Vec<CertTableEntry>>,
}

impl SnpEvidence {
    pub fn new(
        attestation_report: AttestationReport,
        cert_chain: Option<Vec<CertTableEntry>>,
    ) -> Self {
        Self {
            attestation_report,
            cert_chain,
        }
    }
}

pub(crate) const HW_ID_OID: Oid<'static> = oid!(1.3.6.1.4.1.3704.1.4);
pub(crate) const UCODE_SPL_OID: Oid<'static> = oid!(1.3.6.1.4.1.3704.1.3.8);
pub(crate) const SNP_SPL_OID: Oid<'static> = oid!(1.3.6.1.4.1.3704.1.3.3);
pub(crate) const TEE_SPL_OID: Oid<'static> = oid!(1.3.6.1.4.1.3704.1.3.2);
pub(crate) const LOADER_SPL_OID: Oid<'static> = oid!(1.3.6.1.4.1.3704.1.3.1);
pub(crate) const FMC_SPL_OID: Oid<'static> = oid!(1.3.6.1.4.1.3704.1.3.9);

// KDS URL parameters
const KDS_CERT_SITE: &str = "https://kdsintf.amd.com";
const KDS_VCEK: &str = "/vcek/v1";

// KDS Offline Store
const KDS_OFFLINE_STORE_PATH: &str = "/opt/confidential-containers/attestation-service/kds-store";

/// Attestation report versions supported
const REPORT_VERSION_MIN: u32 = 3;
const REPORT_VERSION_MAX: u32 = 6;

/// Parses the vendor certificates (ASK, ARK and, if there is one, ASVK) that are
/// bundled for a processor generation.
fn load_vendor_certificates(proc: &ProcessorGeneration) -> Result<VendorCertificates> {
    let cert_authority: &[u8] = match proc {
        ProcessorGeneration::Milan => include_bytes!("milan_ask_ark_asvk.pem"),
        ProcessorGeneration::Genoa => include_bytes!("genoa_ask_ark_asvk.pem"),
        ProcessorGeneration::Turin => include_bytes!("turin_ask_ark_asvk.pem"),
        ProcessorGeneration::Venice => include_bytes!("venice_ask_ark.pem"),
    };

    let certs = X509::stack_from_pem(cert_authority)
        .with_context(|| format!("Failed to parse the cached Vendor Certs for {proc} processor"))?;

    match (proc.has_vlek_chain(), certs.as_slice()) {
        (true, [ask, ark, asvk]) => Ok(VendorCertificates {
            ask: Certificate::from(ask.clone()),
            ark: Certificate::from(ark.clone()),
            asvk: Some(Certificate::from(asvk.clone())),
        }),
        (false, [ask, ark]) => Ok(VendorCertificates {
            ask: Certificate::from(ask.clone()),
            ark: Certificate::from(ark.clone()),
            asvk: None,
        }),
        (true, _) => bail!("Malformed cached Vendor Certs for {proc} processor (ASK, ARK, ASVK)"),
        (false, _) => bail!("Malformed cached Vendor Certs for {proc} processor (ASK, ARK)"),
    }
}

/// The vendor certificates of the processor generations. A generation whose
/// bundled certificates can't be loaded is left out, so that verifying its
/// evidence fails with an error.
pub(crate) static CERT_CHAINS: LazyLock<HashMap<ProcessorGeneration, VendorCertificates>> =
    LazyLock::new(|| {
        ProcessorGeneration::iter()
            .filter_map(|proc| match load_vendor_certificates(&proc) {
                Ok(vendor_certs) => Some((proc, vendor_certs)),
                Err(e) => {
                    error!("{e:#}");
                    None
                }
            })
            .collect()
    });

static VCEK_CACHE_MANAGER: OnceLock<MokaManager> = OnceLock::new();

fn init_cache_manager() -> MokaManager {
    MokaManager::new(MokaCacheBuilder::new(1024).build())
}

// convert TCB values into corresponding filename prefix for offline cert
// caching (only used for OfflineStore option)
//
// Layout per generation:
//   Milan, Genoa: bl{BL}_tee{TEE}_snp{SNP}_ucode{UCODE}
//   Turin:        bl{BL}_tee{TEE}_snp{SNP}_ucode{UCODE}_fmc{FMC}
//   Venice:       tee{TEE}_snp{SNP}_fmc{FMC}
// Each component is only emitted if the report carries it. Venice reports
// neither a bootloader nor a microcode SVN in the TCB.
fn format_tcb_prefix(att_report: &AttestationReport) -> String {
    let tcb = &att_report.reported_tcb;
    let mut tcb_components = Vec::new();
    if let Some(bl) = tcb.bootloader {
        tcb_components.push(format!("bl{bl:02}"));
    }
    tcb_components.push(format!("tee{:02}", tcb.tee));
    tcb_components.push(format!("snp{:02}", tcb.snp));
    if let Some(ucode) = tcb.microcode {
        tcb_components.push(format!("ucode{ucode:02}"));
    }
    if let Some(fmc) = tcb.fmc {
        tcb_components.push(format!("fmc{fmc:02}"));
    }

    tcb_components.join("_")
}

/// Builds the TCB query parameters of a KDS VCEK request, e.g.
/// `fmcSPL=05&blSPL=03&teeSPL=01&snpSPL=08&ucodeSPL=15`.
///
/// The set of parameters depends on the processor generation:
/// - Milan, Genoa: `blSPL`, `teeSPL`, `snpSPL`, `ucodeSPL`
/// - Turin: `fmcSPL` followed by the above
/// - Venice: `fmcSPL`, `teeSPL`, `snpSPL` (no bootloader/microcode in the TCB)
fn kds_vcek_tcb_params(proc_gen: &ProcessorGeneration, tcb: &TcbVersion) -> Result<String> {
    fn require(value: Option<u8>, name: &str, proc_gen: &ProcessorGeneration) -> Result<u8> {
        value.ok_or_else(|| anyhow!("A {proc_gen} processor must have a {name} value"))
    }

    let mut params = Vec::new();

    if proc_gen.has_fmc() {
        params.push(format!("fmcSPL={:02}", require(tcb.fmc, "fmc", proc_gen)?));
    }
    if proc_gen.has_bootloader_and_microcode() {
        params.push(format!(
            "blSPL={:02}",
            require(tcb.bootloader, "bootloader", proc_gen)?
        ));
    }
    params.push(format!("teeSPL={:02}", tcb.tee));
    params.push(format!("snpSPL={:02}", tcb.snp));
    if proc_gen.has_bootloader_and_microcode() {
        params.push(format!(
            "ucodeSPL={:02}",
            require(tcb.microcode, "microcode", proc_gen)?
        ));
    }

    Ok(params.join("&"))
}

#[derive(Clone, Debug, Default)]
pub struct Snp {
    verifier_config: SnpVerifierConfig,
}

impl Snp {
    pub async fn new(config: Option<SnpVerifierConfig>) -> Result<Self> {
        Ok(Snp {
            verifier_config: config.unwrap_or_default(),
        })
    }

    fn build_vcek_client(&self) -> reqwest_middleware::ClientWithMiddleware {
        let client_options = HttpCacheOptions {
            cache_status_headers: true,
            ..Default::default()
        };

        let cache = Cache(HttpCache {
            mode: CacheMode::Default,
            manager: VCEK_CACHE_MANAGER.get_or_init(init_cache_manager).clone(),
            options: client_options,
        });

        ClientBuilder::new(reqwest::Client::new())
            .with(cache)
            .build()
    }

    /// Fetches VCEK by trying each configured source in order until one succeeds
    async fn fetch_vcek(
        &self,
        att_report: AttestationReport,
        proc_gen: ProcessorGeneration,
    ) -> Result<Vec<u8>> {
        for source in &self.verifier_config.vcek_sources {
            let result = match source {
                VCEKSource::OfflineStore { path } => {
                    self.fetch_vcek_from_offline_store(att_report, &proc_gen, path.clone())
                }
                VCEKSource::KDS { base_url } => {
                    self.fetch_vcek_from_kds(att_report, &proc_gen, base_url.clone())
                        .await
                }
            };

            match result {
                Ok(vcek_bytes) => {
                    debug!("fetched vcek from {:?}", source);
                    return Ok(vcek_bytes);
                }
                Err(e) => debug!("failed to fetch vcek from {:?}: {:#}", source, e),
            }
        }

        debug!(
            "failed to fetch vcek from all configured sources {:?}",
            self.verifier_config.vcek_sources
        );
        bail!("Failed to fetch VCEK from any configured source")
    }

    fn fetch_vcek_from_offline_store(
        &self,
        att_report: AttestationReport,
        proc_gen: &ProcessorGeneration,
        path: Option<String>,
    ) -> Result<Vec<u8>> {
        // default dir should contain the /vcek segment
        let path = path.unwrap_or(KDS_OFFLINE_STORE_PATH.to_string());
        let hw_id = self.parse_hw_id_from_vcek(att_report, proc_gen.clone());
        let tcb_vcek_path = format!(
            "{path}/vcek/{hw_id}/{}_vcek.der",
            format_tcb_prefix(&att_report)
        );

        let default_vcek_path = format!("{path}/vcek/{hw_id}/vcek.der");
        let effective_path = match Path::new(&tcb_vcek_path).try_exists() {
            Ok(true) => tcb_vcek_path,
            Ok(false) => {
                debug!("{tcb_vcek_path} not found, fall back to {default_vcek_path}");
                default_vcek_path
            }
            // A stat failure (e.g. permission denied) is a real error, not an
            // absent cert, so surface it instead of silently falling back.
            Err(e) => bail!("Failed to stat VCEK at {tcb_vcek_path}: {e}"),
        };

        std::fs::read(&effective_path)
            .with_context(|| format!("Failed to read VCEK from offline store at {effective_path}"))
    }

    fn parse_hw_id_from_vcek(
        &self,
        att_report: AttestationReport,
        proc_gen: ProcessorGeneration,
    ) -> String {
        match proc_gen {
            // Turin and Venice identify the chip by the first 8 bytes only.
            ProcessorGeneration::Turin | ProcessorGeneration::Venice => {
                let shorter_bytes: &[u8] = &att_report.chip_id[0..8];
                hex::encode(shorter_bytes)
            }
            _ => hex::encode(att_report.chip_id),
        }
    }

    /// Asynchronously fetches the VCEK from the Key Distribution Service (KDS) using the provided attestation report.
    /// Returns the VCEK in DER format.
    async fn fetch_vcek_from_kds(
        &self,
        att_report: AttestationReport,
        proc_gen: &ProcessorGeneration,
        kds_url: Option<String>,
    ) -> Result<Vec<u8>> {
        // Use attestation report to get data for URL
        if att_report.chip_id.as_slice() == [0; 64] {
            bail!(
                "Hardware ID is 0s on attestation report. Confirm that MASK_CHIP_ID is set to 0 to request VCEK from KDS."
            );
        }

        let hw_id = self.parse_hw_id_from_vcek(att_report, proc_gen.clone());

        // Request VCEK from KDS
        let vcek_url = format!(
            "{}{KDS_VCEK}/{}/{hw_id}?{}",
            kds_url.unwrap_or(KDS_CERT_SITE.to_string()),
            proc_gen,
            kds_vcek_tcb_params(proc_gen, &att_report.reported_tcb)?
        );

        let client = self.build_vcek_client();
        let start = Instant::now();

        let vcek_rsp: ReqwestResponse = client
            .get(vcek_url.clone())
            .send()
            .await
            .context("Unable to send request for VCEK")?;

        let duration = start.elapsed();

        // Log cache status if available, otherwise log direct fetch
        if let Some(cache_status) = vcek_rsp.headers().get("x-cache") {
            debug!(
                "VCEK fetch: {:?} from {:?} ({:?})",
                cache_status, vcek_url, duration
            );
        } else {
            debug!(
                "VCEK fetch: direct from KDS {:?} ({:?})",
                vcek_url, duration
            );
        }

        match vcek_rsp.status() {
            StatusCode::OK => {
                let vcek_rsp_bytes: Vec<u8> = vcek_rsp
                    .bytes()
                    .await
                    .context("Unable to parse VCEK")?
                    .to_vec();
                Ok(vcek_rsp_bytes)
            }

            status => bail!("Unable to fetch VCEK from URL: {status:?}, {vcek_url:?}"),
        }
    }
}

fn default_vcek_sources() -> Vec<VCEKSource> {
    vec![VCEKSource::KDS { base_url: None }]
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SnpVerifierConfig {
    #[serde(default = "default_vcek_sources")]
    pub vcek_sources: Vec<VCEKSource>,
}

impl Default for SnpVerifierConfig {
    fn default() -> Self {
        Self {
            vcek_sources: default_vcek_sources(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "type")]
pub enum VCEKSource {
    OfflineStore { path: Option<String> },
    KDS { base_url: Option<String> },
}

#[derive(Clone, Debug)]
pub(crate) enum VendorEndorsementKey {
    Vcek,
    Vlek,
}

#[derive(Clone, Debug)]
pub(crate) struct VendorCertificates {
    pub(crate) ask: Certificate,
    pub(crate) ark: Certificate,
    /// ASVK (VLEK signing key). `None` for generations whose VLEK chain is not
    /// published by AMD KDS, see [`ProcessorGeneration::has_vlek_chain`].
    pub(crate) asvk: Option<Certificate>,
}

/// The variants are ordered from the oldest to the newest generation, which is
/// what `PartialOrd` and `Ord` compare.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, EnumString, Display, EnumIter, Hash)]
#[strum(serialize_all = "PascalCase", ascii_case_insensitive)]
pub(crate) enum ProcessorGeneration {
    /// 3rd Gen AMD EPYC Processor (Standard)
    Milan,

    /// 4th Gen AMD EPYC Processor (Standard)
    Genoa,

    /// 5th Gen AMD EPYC Processor (Standard)
    Turin,

    /// 6th Gen AMD EPYC Processor (Standard)
    Venice,
}

impl ProcessorGeneration {
    /// Whether the TCB of this generation contains an FMC SVN. Turin is the
    /// first generation that reports it.
    fn has_fmc(&self) -> bool {
        *self >= Self::Turin
    }

    /// Whether the TCB of this generation contains bootloader and microcode
    /// SVNs. Venice is the first generation that reports neither.
    fn has_bootloader_and_microcode(&self) -> bool {
        *self < Self::Venice
    }

    /// Whether a VLEK chain (ASVK) is bundled for this generation. AMD KDS
    /// does not publish one for Venice yet.
    fn has_vlek_chain(&self) -> bool {
        !matches!(self, Self::Venice)
    }
}

#[async_trait]
impl Verifier for Snp {
    /// Evaluates the provided evidence against the expected report data and initialize data hash.
    /// Validates the report signature, version, VMPL, and other fields.
    /// Returns parsed claims if the verification is successful.
    #[instrument(skip_all, name = "AMD SNP")]
    async fn evaluate(
        &self,
        evidence: TeeEvidence,
        expected_report_data: &ReportData,
        expected_init_data_hash: &InitDataHash,
    ) -> Result<Vec<(TeeEvidenceParsedClaim, TeeClass)>> {
        let SnpEvidence {
            attestation_report: report,
            cert_chain,
        } = serde_json::from_value(evidence).context("Deserialize SNP Evidence failed")?;

        // See Trustee Issue#589 https://github.com/confidential-containers/trustee/issues/589
        // Version 3 minimum is needed to tell processor type in report
        if report.version < REPORT_VERSION_MIN {
            bail!("Attestation Report version is too old. Please update your firmware.");
        } else if report.version > REPORT_VERSION_MAX {
            bail!("Unexpected attestation report version. Check SNP Firmware ABI specification");
        }

        // Get the processor model from the report
        let proc_gen: ProcessorGeneration =
            get_processor_generation(report.cpuid_fam_id, report.cpuid_mod_id)?;

        // Get vendor certs for specific processor type
        let vendor_certs = CERT_CHAINS
            .get(&proc_gen)
            .ok_or_else(|| anyhow!("Vendor certs not found for processor type: {proc_gen:?}"))?;

        // Get the Version Endorsement Key (VEK) from the provided certs or KDS
        let vek = match cert_chain {
            // If the user provided cert chain, use that.
            Some(chain) => {
                // Initialize certs as options, will be filled out if left as none
                let mut ask: Option<Certificate> = None;
                let mut ark: Option<Certificate> = None;
                let mut vek: Option<Certificate> = None;
                let mut vek_type = VendorEndorsementKey::Vcek;

                // Iterate through the cert chain and find the ASK, ARK, and VCEK/VLEK
                for cert in chain.iter() {
                    match cert.cert_type {
                        CertType::ARK => {
                            // If the user provided ARK, verify against our trusted ARK
                            let provisioned_ark = vendor_certs.ark.clone();
                            ark = Some(Certificate::from_bytes(cert.data.as_slice())?);
                            (&provisioned_ark, &ark.clone().unwrap())
                                .verify()
                                .context("Provided ARK has an invalid signature")?;
                        }

                        CertType::ASK => {
                            ask = Some(Certificate::from_bytes(cert.data.as_slice())?);
                        }

                        // If both VLEK and VCEK are present, use the first one found
                        CertType::VCEK => {
                            if vek.is_none() {
                                vek = Some(Certificate::from_bytes(cert.data.as_slice())?);
                            }
                        }
                        CertType::VLEK => {
                            if vek.is_none() {
                                vek_type = VendorEndorsementKey::Vlek;
                                vek = Some(Certificate::from_bytes(cert.data.as_slice())?);
                            }
                        }
                        _ => continue,
                    }
                }

                let vek = vek.as_ref().ok_or_else(|| {
                    anyhow!("If a cert chain is provided, it must include a VCEK/VLEK")
                })?;

                // Make sure we have all the required certificates
                // Missing certs will be filled with the vendor certs
                let ask = match ask {
                    Some(ask) => ask,
                    None => match vek_type {
                        VendorEndorsementKey::Vlek => vendor_certs.asvk.clone().ok_or_else(|| {
                            anyhow!(
                                "No VLEK certificate chain is bundled for {proc_gen} processors. \
                                 The ASVK must be provided as the ASK entry of the cert chain"
                            )
                        })?,
                        VendorEndorsementKey::Vcek => vendor_certs.ask.clone(),
                    },
                };
                let chain = Chain {
                    ca: CaChain {
                        ark: ark.unwrap_or_else(|| vendor_certs.ark.clone()),
                        ask,
                    },
                    vek: vek.clone(),
                };

                // Verify the chain and return vek if succesful
                chain
                    .verify()
                    .context("Certificate chain provided by user failed to verify")?;

                // Return the vek
                vek.clone()
            }

            // No certificate chain provided, so we need to request the VCEK from configured sources
            _ => {
                // Get VCEK from configured sources (tries each in order)
                let vcek_buf = self
                    .fetch_vcek(report, proc_gen.clone())
                    .await
                    .context("Failed to fetch VCEK from any configured source")?;
                let vcek = Certificate::from_bytes(&vcek_buf)
                    .context("Failed to convert KDS VCEK into certificate")?;

                let chain = Chain {
                    ca: CaChain {
                        ark: vendor_certs.ark.clone(),
                        ask: vendor_certs.ask.clone(),
                    },
                    vek: vcek.clone(),
                };

                // Verify the chain and return vek if succesful
                chain
                    .verify()
                    .context("Certificate chain from KDS failed verification")?;

                // Return the vcek
                vcek.clone()
            }
        };

        // Verify the report signature using the VEK
        (&vek, &report)
            .verify()
            .context("Report signature verification against VEK signature failed")?;

        // From here on, only use the fields that the signature covers
        let report = canonicalize_report(&report)?;

        // Verify the TCB values in the report against the VEK
        verify_report_tcb(&report, vek, proc_gen).context("Reported TCB values do not match")?;

        if report.vmpl != 0 {
            bail!("VMPL Check Failed");
        }

        // Verify expected data
        if let ReportData::Value(expected_report_data) = expected_report_data {
            debug!("Check the binding of REPORT_DATA.");
            let expected_report_data: Vec<u8> =
                regularize_data(expected_report_data, 64, "REPORT_DATA", "SNP");

            if expected_report_data != report.report_data.to_vec() {
                warn!(
                    "Report data mismatch. Given: {}, Expected: {}",
                    hex::encode(report.report_data),
                    hex::encode(expected_report_data)
                );
                bail!("Report Data Mismatch");
            }
        };

        if let InitDataHash::Value(expected_init_data_hash) = expected_init_data_hash {
            debug!("Check the binding of HOST_DATA.");
            let expected_init_data_hash =
                regularize_data(expected_init_data_hash, 32, "HOST_DATA", "SNP");
            if expected_init_data_hash != report.host_data.to_vec() {
                bail!("Host Data Mismatch");
            }
        }

        let claims_map = parse_tee_evidence(&report);
        let json = json!(claims_map);
        Ok(vec![(json, "cpu".to_string())])
    }
}

/// Retrieves the octet string value for a given OID from a certificate's extensions.
/// Supports both raw and DER-encoded formats.
pub(crate) fn get_oid_octets<const N: usize>(
    vcek: &x509_parser::certificate::TbsCertificate,
    oid: Oid,
) -> Result<[u8; N]> {
    let val = vcek
        .get_extension_unique(&oid)?
        .ok_or_else(|| anyhow!("Oid not found"))?
        .value;

    // Previously, the hwID extension hasn't been encoded as DER octet string.
    // In this case, the value of the extension is the hwID itself (64 byte long),
    // and we can just return the value.
    if val.len() == N {
        return Ok(val.try_into().unwrap());
    }

    // Parse the value as DER encoded octet string.
    let (_, val_octet) = OctetString::from_der(val)?;
    val_octet
        .as_ref()
        .try_into()
        .context("Unexpected data size")
}

/// Retrieves an integer value for a given OID from a certificate's extensions.
pub(crate) fn get_oid_int(cert: &x509_parser::certificate::TbsCertificate, oid: Oid) -> Result<u8> {
    let val = cert
        .get_extension_unique(&oid)?
        .ok_or_else(|| anyhow!("Oid not found"))?
        .value;

    let (_, val_int) = Integer::from_der(val)?;
    val_int.as_u8().context("Unexpected data size")
}

/// Verifies the signature of the attestation report using the provided Vendor Endorsement Key (VEK).
pub(crate) fn verify_report_tcb(
    report: &AttestationReport,
    vek: Certificate,
    proc_gen: ProcessorGeneration,
) -> Result<()> {
    // OpenSSL bindings do not expose custom extensions
    // Parse the key using x509_parser
    let endorsement_key_der = vek.to_der()?;
    let parsed_endorsement_key = X509Certificate::from_der(&endorsement_key_der)?
        .1
        .tbs_certificate;

    let common_name =
        get_common_name(&vek.into()).context("No common name found in certificate")?;

    // if the common name is "VCEK", then the key is a VCEK
    // so lets check the chip id
    if common_name == "VCEK"
        && get_oid_octets::<64>(&parsed_endorsement_key, HW_ID_OID)? != report.chip_id
    {
        bail!("Chip ID mismatch");
    }

    // tcb version
    // these integer extensions are 3 bytes with the last byte as the data
    let tcb = &report.reported_tcb;

    // Venice does not report microcode and bootloader in the TCB
    if proc_gen.has_bootloader_and_microcode() {
        let microcode = tcb
            .microcode
            .ok_or_else(|| anyhow!("Report TCB is missing the microcode version"))?;
        if get_oid_int(&parsed_endorsement_key, UCODE_SPL_OID)? != microcode {
            bail!("Microcode version mismatch");
        }
    }

    if get_oid_int(&parsed_endorsement_key, SNP_SPL_OID)? != tcb.snp {
        return Err(anyhow!("SNP version mismatch"));
    }

    if get_oid_int(&parsed_endorsement_key, TEE_SPL_OID)? != tcb.tee {
        return Err(anyhow!("TEE version mismatch"));
    }

    if proc_gen.has_bootloader_and_microcode() {
        let bootloader = tcb
            .bootloader
            .ok_or_else(|| anyhow!("Report TCB is missing the boot loader version"))?;
        if get_oid_int(&parsed_endorsement_key, LOADER_SPL_OID)? != bootloader {
            bail!("Boot loader version mismatch");
        }
    }

    // FMC is a Turin+ field only
    if proc_gen.has_fmc() {
        let fmc = tcb
            .fmc
            .ok_or_else(|| anyhow!("Report TCB is missing the FMC version"))?;
        if get_oid_int(&parsed_endorsement_key, FMC_SPL_OID)? != fmc {
            bail!("FMC version mismatch");
        }
    }

    Ok(())
}

/// Parses the attestation report and extracts the TEE evidence claims.
/// Returns a JSON-formatted map of parsed claims.
/// Note: Uses hex encoding for consistency with other verifiers (TDX, SGX, vTPM).
pub(crate) fn parse_tee_evidence(report: &AttestationReport) -> TeeEvidenceParsedClaim {
    let mut claims_map = json!({
        // policy fields
        "policy_abi_major": report.policy.abi_major(),
        "policy_abi_minor": report.policy.abi_minor(),
        "policy_smt_allowed": report.policy.smt_allowed(),
        "policy_migrate_ma": report.policy.migrate_ma_allowed(),
        "policy_debug_allowed": report.policy.debug_allowed(),
        "policy_single_socket": report.policy.single_socket_required(),

        // versioning info
        // bootloader and microcode are null on Venice, fmc is null before Turin
        "reported_tcb_bootloader": report.reported_tcb.bootloader,
        "reported_tcb_tee": report.reported_tcb.tee,
        "reported_tcb_snp": report.reported_tcb.snp,
        "reported_tcb_microcode": report.reported_tcb.microcode,
        "reported_tcb_fmc": report.reported_tcb.fmc,
        "current_tcb_bootloader": report.current_tcb.bootloader,
        "current_tcb_tee": report.current_tcb.tee,
        "current_tcb_snp": report.current_tcb.snp,
        "current_tcb_microcode": report.current_tcb.microcode,
        "current_tcb_fmc": report.current_tcb.fmc,
        "committed_tcb_bootloader": report.committed_tcb.bootloader,
        "committed_tcb_tee": report.committed_tcb.tee,
        "committed_tcb_snp": report.committed_tcb.snp,
        "committed_tcb_microcode": report.committed_tcb.microcode,
        "committed_tcb_fmc": report.committed_tcb.fmc,

        // verified mitigation vectors, null before report version 5
        "launch_mit_vector": report.launch_mit_vector,
        "current_mit_vector": report.current_mit_vector,

        // extended TCB versions, only reported by Venice (null otherwise)
        "current_etcb": report.current_etcb,
        "launch_etcb": report.launch_etcb,
        "committed_etcb": report.committed_etcb,

        // signing key info
        "signing_key": report.key_info.signing_key(),
        "author_key_en": report.key_info.author_key_en(),

        // platform info
        "platform_tsme_enabled": report.plat_info.tsme_enabled(),
        "platform_smt_enabled": report.plat_info.smt_enabled(),

        // measurements
        "measurement": hex::encode(report.measurement),
        "report_data": hex::encode(report.report_data),
        "init_data": hex::encode(report.host_data),
        "host_data": hex::encode(report.host_data),

        // platform identity, the CPUID family and model are null for report version 2
        "chip_id": hex::encode(report.chip_id),
        "cpuid_fam_id": report.cpuid_fam_id,
        "cpuid_mod_id": report.cpuid_mod_id,
        // the processor generation, such as "Milan" or "Venice"
        "generation": get_processor_generation(report.cpuid_fam_id, report.cpuid_mod_id)
            .ok()
            .map(|generation| generation.to_string()),
    });

    // Only expose the launch TCB for report version 3 and later
    if report.version >= 3 {
        claims_map["launch_tcb_bootloader"] = json!(report.launch_tcb.bootloader);
        claims_map["launch_tcb_tee"] = json!(report.launch_tcb.tee);
        claims_map["launch_tcb_snp"] = json!(report.launch_tcb.snp);
        claims_map["launch_tcb_microcode"] = json!(report.launch_tcb.microcode);
        claims_map["launch_tcb_fmc"] = json!(report.launch_tcb.fmc);
    }

    claims_map as TeeEvidenceParsedClaim
}

/// Extracts the common name (CN) from the subject name of a certificate.
pub(crate) fn get_common_name(cert: &x509::X509) -> Result<String> {
    let mut entries = cert.subject_name().entries_by_nid(Nid::COMMONNAME);
    let Some(e) = entries.next() else {
        bail!("No CN found");
    };

    if entries.count() != 0 {
        bail!("No CN found");
    }

    let common_name = e
        .data()
        .to_string()
        .context("Failed to convert CN to string")?;
    Ok(common_name)
}

/// Reconstructs the report from its SNP ABI binary representation.
/// JSON evidence may contain fields that are not encoded for the
/// report's version or processor generation. Since `sev` verifies
/// the signature over the encoded report, those fields are not
/// authenticated even when signature verification succeeds.
///
/// Round-tripping through the binary representation ensures that
/// subsequent checks and claim extraction use only values represented
/// in the verified report.
///
/// This function does not verify the signature.
fn canonicalize_report(report: &AttestationReport) -> Result<AttestationReport> {
    let bytes = report
        .to_bytes()
        .context("Failed to encode the attestation report")?;

    AttestationReport::from_bytes(&bytes).context("Failed to parse the encoded attestation report")
}

/// Determines the processor model based on the CPUID family and model IDs from the
/// attestation report. This only takes plain integers, so it can be shared with verifiers that
/// parse the report with a different version of the `sev` crate.
pub(crate) fn get_processor_generation(
    cpu_fam: Option<u8>,
    cpu_mod: Option<u8>,
) -> Result<ProcessorGeneration> {
    let cpu_fam = cpu_fam
        .ok_or_else(|| anyhow::anyhow!("Attestation report version 3+ is missing CPU family ID"))?;

    let cpu_mod = cpu_mod
        .ok_or_else(|| anyhow::anyhow!("Attestation report version 3+ is missing CPU model ID"))?;

    match cpu_fam {
        0x19 => match cpu_mod {
            0x0..=0xF => Ok(ProcessorGeneration::Milan),
            0x10..=0x1F | 0xA0..0xAF => Ok(ProcessorGeneration::Genoa),
            _ => Err(anyhow::anyhow!("Processor model not supported")),
        },
        0x1A => match cpu_mod {
            0x0..=0x11 => Ok(ProcessorGeneration::Turin),
            0x50..=0x5F | 0xC0..=0xCF => Ok(ProcessorGeneration::Venice),
            _ => Err(anyhow::anyhow!("Processor model not supported")),
        },
        _ => Err(anyhow::anyhow!("Processor family not supported")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev::parser::ByteParser;

    const VCEK: &[u8; 1360] = include_bytes!("../../test_data/snp/test-vcek.der");
    const VCEK_LEGACY: &[u8; 1361] =
        include_bytes!("../../test_data/snp/test-vcek-invalid-legacy.der");
    const VCEK_NEW: &[u8; 1362] = include_bytes!("../../test_data/snp/test-vcek-invalid-new.der");
    const VCEK_REPORT: &[u8; 1184] = include_bytes!("../../test_data/snp/test-report.bin");

    const VLEK: &[u8; 1319] = include_bytes!("../../test_data/snp/test-vlek.der");
    const VLEK_REPORT: &[u8; 1184] = include_bytes!("../../test_data/snp/test-vlek-report.bin");
    const DYNAMIC_EVIDENCE: &[u8; 6714] =
        include_bytes!("../../../../attestation-service/tests/e2e/evidence.json");

    #[test]
    fn test_format_tcb_prefix() {
        // Test non-Turin processor (Milan)
        let mut report_milan = AttestationReport::from_bytes(VCEK_REPORT).unwrap();
        report_milan.reported_tcb = TcbVersion {
            bootloader: Some(2),
            tee: 0,
            snp: 6,
            microcode: Some(21),
            fmc: None,
        };
        let result = format_tcb_prefix(&report_milan);
        assert_eq!(result, "bl02_tee00_snp06_ucode21");

        // Test Turin processor with fmc
        let mut report_turin = AttestationReport::from_bytes(VCEK_REPORT).unwrap();
        report_turin.reported_tcb = TcbVersion {
            bootloader: Some(3),
            tee: 1,
            snp: 8,
            microcode: Some(15),
            fmc: Some(5),
        };
        let result = format_tcb_prefix(&report_turin);
        assert_eq!(result, "bl03_tee01_snp08_ucode15_fmc05");

        // fmc suffix is driven purely by its existence: a None fmc (as
        // guaranteed for pre-Turin gens by the sev crate) emits no suffix
        report_turin.reported_tcb.fmc = None;
        let result = format_tcb_prefix(&report_turin);
        assert_eq!(result, "bl03_tee01_snp08_ucode15");

        // Venice has no bootloader and microcode in the TCB
        let result = format_tcb_prefix(&venice_report());
        assert_eq!(result, "tee01_snp08_fmc05");
    }

    /// Synthetic Venice (family 1Ah, model 50h) v6 report.
    fn venice_report() -> AttestationReport {
        AttestationReport {
            version: 6,
            cpuid_fam_id: Some(0x1A),
            cpuid_mod_id: Some(0x50),
            reported_tcb: TcbVersion::new(Some(5), None, 1, 8, None),
            chip_id: {
                let mut chip_id = [0u8; 64];
                chip_id[..8].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
                chip_id
            },
            ..Default::default()
        }
    }

    #[test]
    fn test_get_processor_generation() {
        // The ends of the two model ranges of Venice
        for model in [0x50, 0x5F, 0xC0, 0xCF] {
            assert_eq!(
                get_processor_generation(Some(0x1A), Some(model)).unwrap(),
                ProcessorGeneration::Venice
            );
        }

        // The models right outside of them
        for model in [0x4F, 0x60, 0xBF, 0xD0] {
            get_processor_generation(Some(0x1A), Some(model)).unwrap_err();
        }
        get_processor_generation(Some(0x1B), Some(0x50)).unwrap_err();
        get_processor_generation(None, Some(0x50)).unwrap_err();
        get_processor_generation(Some(0x1A), None).unwrap_err();
    }

    /// The TCB fields of a generation are derived from its position in the
    /// order of the generations, so this also guards the order of the variants.
    #[test]
    fn test_processor_generation_tcb_fields() {
        use ProcessorGeneration::*;

        // (generation, has an FMC SVN, has a boot loader and a microcode SVN)
        for (generation, fmc, bootloader_and_microcode) in [
            (Milan, false, true),
            (Genoa, false, true),
            (Turin, true, true),
            (Venice, true, false),
        ] {
            assert_eq!(generation.has_fmc(), fmc, "{generation} has_fmc");
            assert_eq!(
                generation.has_bootloader_and_microcode(),
                bootloader_and_microcode,
                "{generation} has_bootloader_and_microcode"
            );
        }
    }

    #[test]
    fn test_kds_vcek_tcb_params() {
        let pre_venice = TcbVersion::new(None, Some(2), 0, 6, Some(21));
        let venice = TcbVersion::new(Some(5), None, 1, 8, None);

        assert_eq!(
            kds_vcek_tcb_params(&ProcessorGeneration::Milan, &pre_venice).unwrap(),
            "blSPL=02&teeSPL=00&snpSPL=06&ucodeSPL=21"
        );
        assert_eq!(
            kds_vcek_tcb_params(&ProcessorGeneration::Venice, &venice).unwrap(),
            "fmcSPL=05&teeSPL=01&snpSPL=08"
        );

        // Missing mandatory TCB components are rejected
        kds_vcek_tcb_params(&ProcessorGeneration::Venice, &pre_venice).unwrap_err();
        kds_vcek_tcb_params(&ProcessorGeneration::Milan, &venice).unwrap_err();
    }

    #[test]
    fn test_venice_hw_id_is_8_bytes() {
        let snp = Snp::default();
        let report = venice_report();
        assert_eq!(
            snp.parse_hw_id_from_vcek(report, ProcessorGeneration::Venice),
            "1122334455667788"
        );
    }

    #[test]
    fn check_venice_certificates() {
        let VendorCertificates { ask, ark, asvk } =
            CERT_CHAINS.get(&ProcessorGeneration::Venice).unwrap();
        assert_eq!(get_common_name(ark.into()).unwrap(), "ARK-Venice");
        assert_eq!(get_common_name(ask.into()).unwrap(), "SEV-Venice");
        // AMD KDS does not publish a Venice VLEK chain yet
        assert!(asvk.is_none());

        // The ARK is the root of trust of all Venice reports, so changing it has
        // to be deliberate. This is its fingerprint as served by AMD KDS at
        // https://kdsintf.amd.com/vcek/v1/Venice/cert_chain
        let ark_x509: &X509 = ark.into();
        let fingerprint = ark_x509
            .digest(openssl::hash::MessageDigest::sha256())
            .unwrap();
        assert_eq!(
            hex::encode(fingerprint),
            "46ef2eb7664175c7e9d3923ea0d275e572366d755556a30e229634592dce5903"
        );

        (ark, ark)
            .verify()
            .context("Invalid ARK Signature")
            .unwrap();

        (ark, ask)
            .verify()
            .context("Invalid ASK Signature")
            .unwrap();
    }

    #[test]
    fn test_venice_parsed_claims() {
        use sev::firmware::host::EtcbVersion;

        // The three extended TCB versions differ, so that they can't be mixed up
        let etcb = |arg: u8| EtcbVersion {
            arg,
            dpe_driver: 1,
            fhp_driver: 2,
            asp_os_driver: 3,
            soc_driver: 4,
            microcode: 5,
            tmpm: 6,
            pre_esid: 7,
            boot_driver: 8,
            had_driver: 9,
            art_rt: 10,
            art_fmc: 11,
            mp1: 12,
            ip_key_manager: 13,
        };
        let report = AttestationReport {
            current_etcb: Some(etcb(20)),
            launch_etcb: Some(etcb(21)),
            committed_etcb: Some(etcb(22)),
            ..venice_report()
        };

        let claims = parse_tee_evidence(&report);

        // Venice reports neither a boot loader nor a microcode SVN
        assert!(claims["reported_tcb_bootloader"].is_null());
        assert!(claims["reported_tcb_microcode"].is_null());
        assert_eq!(claims["reported_tcb_fmc"], 5);
        assert_eq!(claims["reported_tcb_tee"], 1);
        assert_eq!(claims["reported_tcb_snp"], 8);

        for (claim, arg) in [
            ("current_etcb", 20),
            ("launch_etcb", 21),
            ("committed_etcb", 22),
        ] {
            assert_eq!(
                claims[claim],
                json!({
                    "arg": arg,
                    "dpe_driver": 1,
                    "fhp_driver": 2,
                    "asp_os_driver": 3,
                    "soc_driver": 4,
                    "microcode": 5,
                    "tmpm": 6,
                    "pre_esid": 7,
                    "boot_driver": 8,
                    "had_driver": 9,
                    "art_rt": 10,
                    "art_fmc": 11,
                    "mp1": 12,
                    "ip_key_manager": 13,
                }),
                "{claim}"
            );
        }
    }

    #[test]
    fn test_parsed_claims_tcbs_cpuid_and_mitigation_vectors() {
        // Report version 2 has no CPUID family and model, and no mitigation
        // vectors. Its current TCB runs a newer microcode than the reported one.
        let report = AttestationReport::from_bytes(VCEK_REPORT).unwrap();
        assert_eq!(report.version, 2);
        let claims = parse_tee_evidence(&report);
        assert_eq!(claims["reported_tcb_microcode"], 115);
        assert_eq!(claims["current_tcb_microcode"], 206);
        assert_eq!(claims["committed_tcb_microcode"], 115);
        for claim in [
            "current_tcb_fmc",
            "committed_tcb_fmc",
            "cpuid_fam_id",
            "cpuid_mod_id",
            "launch_mit_vector",
            "current_mit_vector",
        ] {
            assert!(claims[claim].is_null(), "{claim} is not null");
        }
        assert!(claims.get("launch_tcb_fmc").is_none());

        // Report version 3 adds the CPUID family and model, but not yet the
        // mitigation vectors. The three TCBs differ in their microcode.
        let report = AttestationReport::from_bytes(VLEK_REPORT).unwrap();
        assert_eq!(report.version, 3);
        let claims = parse_tee_evidence(&report);
        assert_eq!(claims["reported_tcb_microcode"], 217);
        assert_eq!(claims["current_tcb_microcode"], 220);
        assert_eq!(claims["committed_tcb_microcode"], 219);
        assert_eq!(claims["current_tcb_snp"], 24);
        assert_eq!(claims["committed_tcb_snp"], 24);
        assert_eq!(claims["cpuid_fam_id"], 0x19);
        assert_eq!(claims["cpuid_mod_id"], 1);
        assert!(claims["launch_tcb_fmc"].is_null());
        assert!(claims["launch_mit_vector"].is_null());
        assert!(claims["current_mit_vector"].is_null());

        // Venice reports the mitigation vectors, and an FMC SVN in each TCB. All
        // the values differ, so that the TCBs can't be mixed up.
        let report = AttestationReport {
            current_tcb: TcbVersion::new(Some(6), None, 2, 9, None),
            committed_tcb: TcbVersion::new(Some(4), None, 0, 7, None),
            launch_tcb: TcbVersion::new(Some(3), None, 0, 6, None),
            launch_mit_vector: Some(0x8000_0000_0000_0001),
            current_mit_vector: Some(0x4000_0000_0000_0002),
            ..venice_report()
        };
        let claims = parse_tee_evidence(&report);
        assert_eq!(claims["cpuid_fam_id"], 0x1A);
        assert_eq!(claims["cpuid_mod_id"], 0x50);
        assert_eq!(claims["launch_mit_vector"], 0x8000_0000_0000_0001u64);
        assert_eq!(claims["current_mit_vector"], 0x4000_0000_0000_0002u64);
        for (tcb, fmc, tee, snp) in [
            ("reported", 5, 1, 8),
            ("current", 6, 2, 9),
            ("committed", 4, 0, 7),
            ("launch", 3, 0, 6),
        ] {
            assert_eq!(claims[format!("{tcb}_tcb_fmc")], fmc, "{tcb} fmc");
            assert_eq!(claims[format!("{tcb}_tcb_tee")], tee, "{tcb} tee");
            assert_eq!(claims[format!("{tcb}_tcb_snp")], snp, "{tcb} snp");
            assert!(claims[format!("{tcb}_tcb_bootloader")].is_null());
            assert!(claims[format!("{tcb}_tcb_microcode")].is_null());
        }
    }

    #[test]
    fn test_parsed_claims_generation() {
        // (CPUID family, CPUID model, generation)
        for (family, model, generation) in [
            (0x19, 0x01, "Milan"),
            (0x19, 0x11, "Genoa"),
            (0x1A, 0x02, "Turin"),
            (0x1A, 0x50, "Venice"),
        ] {
            let report = AttestationReport {
                cpuid_fam_id: Some(family),
                cpuid_mod_id: Some(model),
                ..venice_report()
            };
            assert_eq!(parse_tee_evidence(&report)["generation"], generation);
        }

        // Report version 2 has no CPUID family and model
        let report = AttestationReport::from_bytes(VCEK_REPORT).unwrap();
        assert!(parse_tee_evidence(&report)["generation"].is_null());
    }

    /// Builds a stand-in for a VCEK that only carries the SPL extensions
    /// `verify_report_tcb` looks at. The certificate is signed with an
    /// ephemeral key and is not part of any chain.
    fn vcek_with_spls(bl: u8, tee: u8, snp: u8, ucode: u8, fmc: u8) -> Certificate {
        use openssl::{
            asn1::{Asn1Object, Asn1OctetString, Asn1Time},
            bn::BigNum,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            pkey::PKey,
            x509::{X509Builder, X509Extension, X509NameBuilder},
        };

        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "SEV-VCEK")
            .unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        builder.set_pubkey(&key).unwrap();

        for (oid, spl) in [
            (LOADER_SPL_OID, bl),
            (TEE_SPL_OID, tee),
            (SNP_SPL_OID, snp),
            (UCODE_SPL_OID, ucode),
            (FMC_SPL_OID, fmc),
        ] {
            // The extension value is a DER encoded INTEGER
            let value = Asn1OctetString::new_from_bytes(&[0x02, 0x01, spl]).unwrap();
            let oid = Asn1Object::from_str(&oid.to_string()).unwrap();
            builder
                .append_extension(X509Extension::new_from_der(&oid, false, &value).unwrap())
                .unwrap();
        }

        builder.sign(&key, MessageDigest::sha384()).unwrap();
        Certificate::from(builder.build())
    }

    #[test]
    fn test_verify_report_tcb_venice() {
        // FMC 5, TEE 1, SNP 8, and neither boot loader nor microcode
        let report = venice_report();

        // The VCEK of a Venice processor carries a boot loader and a microcode
        // SPL as well. The report doesn't, so they must not be compared.
        for (bl, ucode) in [(0, 0), (7, 9)] {
            let vcek = vcek_with_spls(bl, 1, 8, ucode, 5);
            verify_report_tcb(&report, vcek, ProcessorGeneration::Venice).unwrap();
        }

        for (vcek, error) in [
            (vcek_with_spls(0, 1, 8, 0, 6), "FMC version mismatch"),
            (vcek_with_spls(0, 2, 8, 0, 5), "TEE version mismatch"),
            (vcek_with_spls(0, 1, 9, 0, 5), "SNP version mismatch"),
        ] {
            let err = verify_report_tcb(&report, vcek, ProcessorGeneration::Venice).unwrap_err();
            assert_eq!(err.to_string(), error);
        }

        // The FMC is mandatory on Venice
        let mut report = report;
        report.reported_tcb.fmc = None;
        let vcek = vcek_with_spls(0, 1, 8, 0, 5);
        let err = verify_report_tcb(&report, vcek, ProcessorGeneration::Venice).unwrap_err();
        assert_eq!(err.to_string(), "Report TCB is missing the FMC version");
    }

    #[tokio::test]
    async fn test_evaluate_report_version() {
        // The evidence has no cert chain, so that the VCEK is looked up in an
        // empty offline store. Reaching that lookup means that the version and
        // the processor model of the report were accepted.
        let store = tempfile::TempDir::new().unwrap();
        let snp = Snp::new(Some(SnpVerifierConfig {
            vcek_sources: vec![VCEKSource::OfflineStore {
                path: Some(store.path().to_str().unwrap().to_string()),
            }],
        }))
        .await
        .unwrap();

        // (version, expected error) of a Venice report
        for (version, error) in [
            (6, "Failed to fetch VCEK"),
            (7, "Unexpected attestation report version"),
        ] {
            let mut evidence: serde_json::Value = serde_json::from_slice(DYNAMIC_EVIDENCE).unwrap();
            evidence["cert_chain"] = serde_json::Value::Null;
            evidence["attestation_report"]["version"] = json!(version);
            evidence["attestation_report"]["cpuid_fam_id"] = json!(0x1A);
            evidence["attestation_report"]["cpuid_mod_id"] = json!(0x50);

            let err = snp
                .evaluate(
                    evidence,
                    &ReportData::NotProvided,
                    &InitDataHash::NotProvided,
                )
                .await
                .unwrap_err();
            assert!(
                format!("{err:#}").contains(error),
                "version {version}: {err:#}"
            );
        }
    }

    /// The evidence is JSON, but the signature only covers the fields the report
    /// encodes for its processor generation. The claims must not carry the others.
    #[tokio::test]
    async fn test_evaluate_claims_from_signed_fields_only() {
        let mut evidence: serde_json::Value = serde_json::from_slice(DYNAMIC_EVIDENCE).unwrap();

        // Genoa reports neither an FMC SVN nor the extended TCB versions
        let report = &mut evidence["attestation_report"];
        report["reported_tcb"]["fmc"] = json!(9);
        for etcb in ["current_etcb", "launch_etcb", "committed_etcb"] {
            report[etcb] = json!({
                "arg": 1,
                "dpe_driver": 2,
                "fhp_driver": 3,
                "asp_os_driver": 4,
                "soc_driver": 5,
                "microcode": 6,
                "tmpm": 7,
                "pre_esid": 8,
                "boot_driver": 9,
                "had_driver": 10,
                "art_rt": 11,
                "art_fmc": 12,
                "mp1": 13,
                "ip_key_manager": 14,
            });
        }

        // The signature is still valid, as none of these fields is signed...
        let claims = Snp::default()
            .evaluate(
                evidence,
                &ReportData::NotProvided,
                &InitDataHash::NotProvided,
            )
            .await
            .unwrap();
        let (claims, tee_class) = claims.into_iter().next().unwrap();
        assert_eq!(tee_class, "cpu");

        // ...so none of them may be claimed, and the signed TCB is claimed as it is.
        assert_eq!(claims["generation"], "Genoa");
        assert!(claims["reported_tcb_fmc"].is_null());
        for etcb in ["current_etcb", "launch_etcb", "committed_etcb"] {
            assert!(claims[etcb].is_null(), "{etcb} is not signed");
        }
        assert_eq!(claims["reported_tcb_bootloader"], 10);
        assert_eq!(claims["reported_tcb_microcode"], 25);
        assert_eq!(claims["reported_tcb_snp"], 23);
        assert_eq!(claims["reported_tcb_tee"], 0);
    }

    #[test]
    fn test_canonicalize_report() {
        use sev::firmware::host::EtcbVersion;

        // A genuine report is not changed
        let SnpEvidence {
            attestation_report: genoa,
            ..
        } = serde_json::from_slice(DYNAMIC_EVIDENCE).unwrap();
        assert_eq!(canonicalize_report(&genoa).unwrap(), genoa);

        // Venice signs the FMC, TEE and SNP SVNs of the TCB, and the extended
        // TCB versions
        let tcb = TcbVersion::new(Some(5), None, 1, 8, None);
        let etcb = Some(EtcbVersion {
            ip_key_manager: 13,
            ..Default::default()
        });
        let venice = canonicalize_report(&AttestationReport {
            current_tcb: tcb,
            reported_tcb: tcb,
            committed_tcb: tcb,
            launch_tcb: tcb,
            current_etcb: etcb,
            launch_etcb: etcb,
            committed_etcb: etcb,
            ..venice_report()
        })
        .unwrap();
        assert_eq!(canonicalize_report(&venice).unwrap(), venice);
        assert_eq!(venice.current_etcb, etcb);

        // It signs neither a boot loader nor a microcode SVN
        let tcb = TcbVersion::new(Some(5), Some(3), 1, 8, Some(15));
        let report = AttestationReport {
            current_tcb: tcb,
            reported_tcb: tcb,
            ..venice
        };
        assert_eq!(report.reported_tcb.bootloader, Some(3));
        assert_eq!(canonicalize_report(&report).unwrap(), venice);
    }

    #[test]
    fn check_milan_certificates() {
        let VendorCertificates { ask, ark, asvk } =
            CERT_CHAINS.get(&ProcessorGeneration::Milan).unwrap();
        let asvk = asvk.as_ref().unwrap();
        assert_eq!(get_common_name(ark.into()).unwrap(), "ARK-Milan");
        assert_eq!(get_common_name(ask.into()).unwrap(), "SEV-Milan");
        assert_eq!(get_common_name(asvk.into()).unwrap(), "SEV-VLEK-Milan");

        (ark, ark)
            .verify()
            .context("Invalid ARK Signature")
            .unwrap();

        (ark, ask)
            .verify()
            .context("Invalid ASK Signature")
            .unwrap();

        (ark, asvk)
            .verify()
            .context("Invalid ASVK Signature")
            .unwrap();
    }

    #[test]
    fn check_genoa_certificates() {
        let VendorCertificates { ask, ark, asvk } =
            CERT_CHAINS.get(&ProcessorGeneration::Genoa).unwrap();
        let asvk = asvk.as_ref().unwrap();
        assert_eq!(get_common_name(ark.into()).unwrap(), "ARK-Genoa");
        assert_eq!(get_common_name(ask.into()).unwrap(), "SEV-Genoa");
        assert_eq!(get_common_name(asvk.into()).unwrap(), "SEV-VLEK-Genoa");

        (ark, ark)
            .verify()
            .context("Invalid ARK Signature")
            .unwrap();

        (ark, ask)
            .verify()
            .context("Invalid ASK Signature")
            .unwrap();

        (ark, asvk)
            .verify()
            .context("Invalid ASVK Signature")
            .unwrap();
    }

    #[test]
    fn check_turin_certificates() {
        let VendorCertificates { ask, ark, asvk } =
            CERT_CHAINS.get(&ProcessorGeneration::Turin).unwrap();
        let asvk = asvk.as_ref().unwrap();
        assert_eq!(get_common_name(ark.into()).unwrap(), "ARK-Turin");
        assert_eq!(get_common_name(ask.into()).unwrap(), "SEV-Turin");
        assert_eq!(get_common_name(asvk.into()).unwrap(), "SEV-VLEK-Turin");

        (ark, ark)
            .verify()
            .context("Invalid ARK Signature")
            .unwrap();

        (ark, ask)
            .verify()
            .context("Invalid ASK Signature")
            .unwrap();

        (ark, asvk)
            .verify()
            .context("Invalid ASVK Signature")
            .unwrap();
    }

    fn check_oid_ints(cert: &TbsCertificate) {
        let oids = vec![UCODE_SPL_OID, SNP_SPL_OID, TEE_SPL_OID, LOADER_SPL_OID];
        for oid in oids {
            get_oid_int(cert, oid).unwrap();
        }
    }

    #[test]
    fn check_vlek_parsing() {
        let parsed_vlek = X509Certificate::from_der(VLEK).unwrap().1.tbs_certificate;

        check_oid_ints(&parsed_vlek);
    }

    #[test]
    fn check_vcek_parsing() {
        let parsed_vcek = X509Certificate::from_der(VCEK).unwrap().1.tbs_certificate;

        get_oid_octets::<64>(&parsed_vcek, HW_ID_OID).unwrap();

        check_oid_ints(&parsed_vcek);
    }

    #[test]
    fn check_vcek_parsing_legacy() {
        let parsed_vcek = X509Certificate::from_der(VCEK_LEGACY)
            .unwrap()
            .1
            .tbs_certificate;

        get_oid_octets::<64>(&parsed_vcek, HW_ID_OID).unwrap();

        check_oid_ints(&parsed_vcek);
    }

    #[test]
    fn check_vcek_parsing_new() {
        let parsed_vcek = X509Certificate::from_der(VCEK_NEW)
            .unwrap()
            .1
            .tbs_certificate;

        get_oid_octets::<64>(&parsed_vcek, HW_ID_OID).unwrap();

        check_oid_ints(&parsed_vcek);
    }

    #[test]
    fn check_vcek_signature_verification() {
        let vcek = Certificate::from_bytes(VCEK).unwrap();

        let VendorCertificates { ask, ark, asvk: _ } =
            CERT_CHAINS.get(&ProcessorGeneration::Milan).unwrap();
        let chain = Chain {
            ca: CaChain {
                ark: ark.clone(),
                ask: ask.clone(),
            },
            vek: vcek.clone(),
        };
        chain.verify().unwrap();
    }

    #[test]
    fn check_vcek_signature_failure() {
        let mut vcek_bytes = *VCEK;

        // corrupt some byte, while it should remain a valid cert
        vcek_bytes[42] += 1;
        let vcek = Certificate::from_bytes(&vcek_bytes).unwrap();
        let VendorCertificates { ask, ark, asvk: _ } =
            CERT_CHAINS.get(&ProcessorGeneration::Milan).unwrap();
        let chain = Chain {
            ca: CaChain {
                ark: ark.clone(),
                ask: ask.clone(),
            },
            vek: vcek.clone(),
        };

        chain.verify().unwrap_err();
    }

    #[test]
    fn check_vlek_signature_verification() {
        let vlek = Certificate::from_bytes(VLEK).unwrap();

        let VendorCertificates { ask: _, ark, asvk } =
            CERT_CHAINS.get(&ProcessorGeneration::Milan).unwrap();
        let chain = Chain {
            ca: CaChain {
                ark: ark.clone(),
                ask: asvk.clone().unwrap(),
            },
            vek: vlek.clone(),
        };
        chain.verify().unwrap();
    }

    #[test]
    fn check_vlek_signature_failure() {
        let mut vlek_bytes = *VCEK;

        // corrupt some byte, while it should remain a valid cert
        vlek_bytes[42] += 1;

        let vlek = Certificate::from_bytes(&vlek_bytes).unwrap();
        let VendorCertificates { ask: _, ark, asvk } =
            CERT_CHAINS.get(&ProcessorGeneration::Milan).unwrap();
        let chain = Chain {
            ca: CaChain {
                ark: ark.clone(),
                ask: asvk.clone().unwrap(),
            },
            vek: vlek.clone(),
        };
        chain.verify().unwrap_err();
    }

    #[test]
    fn check_milan_chain_signature_failure() {
        let vcek = Certificate::from_bytes(VCEK).unwrap();
        let VendorCertificates { ask: _, ark, asvk } =
            CERT_CHAINS.get(&ProcessorGeneration::Milan).unwrap();

        // toggle ark <=> ask
        let chain = Chain {
            ca: CaChain {
                ark: ark.clone(),
                ask: asvk.clone().unwrap(),
            },
            vek: vcek.clone(),
        };
        chain.verify().unwrap_err();
    }

    #[test]
    fn check_report_signature() {
        let attestation_report = AttestationReport::from_bytes(VCEK_REPORT).unwrap();
        let vcek = Certificate::from_bytes(VCEK).unwrap();
        (&vcek, &attestation_report).verify().unwrap();
        verify_report_tcb(&attestation_report, vcek, ProcessorGeneration::Milan).unwrap();
    }

    #[test]
    fn check_vlek_report_signature() {
        let attestation_report = AttestationReport::from_bytes(VLEK_REPORT).unwrap();
        let vlek = Certificate::from_bytes(VLEK).unwrap();
        (&vlek, &attestation_report).verify().unwrap();
        verify_report_tcb(&attestation_report, vlek, ProcessorGeneration::Milan).unwrap();
    }

    #[test]
    fn check_report_signature_failure() {
        let mut bytes = *VCEK_REPORT;

        // corrupt some byte
        bytes[42] += 1;

        let attestation_report = AttestationReport::from_bytes(&bytes).unwrap();
        let vcek = Certificate::from_bytes(VCEK).unwrap();
        (&vcek, &attestation_report).verify().unwrap_err();
    }

    #[test]
    fn check_report_tcb_failure() {
        let mut bytes = *VCEK_REPORT;

        // corrupt some byte
        bytes[384] += 1;

        let attestation_report = AttestationReport::from_bytes(&bytes).unwrap();
        let vcek = Certificate::from_bytes(VCEK).unwrap();
        verify_report_tcb(&attestation_report, vcek, ProcessorGeneration::Milan).unwrap_err();
    }

    #[test]
    fn check_vlek_report_signature_failure() {
        let mut bytes = *VLEK_REPORT;

        // corrupt some byte
        bytes[42] += 1;

        let attestation_report = AttestationReport::from_bytes(&bytes).unwrap();
        let vlek = Certificate::from_bytes(VLEK).unwrap();
        (&vlek, &attestation_report).verify().unwrap_err();
    }

    #[test]
    fn check_vlek_report_tcb_failure() {
        let mut bytes = *VLEK_REPORT;

        // corrupt some byte
        bytes[384] += 1;

        let attestation_report = AttestationReport::from_bytes(&bytes).unwrap();
        let vlek = Certificate::from_bytes(VLEK).unwrap();
        verify_report_tcb(&attestation_report, vlek, ProcessorGeneration::Milan).unwrap_err();
    }

    #[test]
    fn check_json_deserialize_report() {
        let attestation_report = AttestationReport::from_bytes(VCEK_REPORT).unwrap();
        let json_string = serde_json::to_string(&attestation_report).unwrap();
        let deserialized_report: AttestationReport =
            serde_json::from_str(&json_string).expect("Failed to deserialize JSON");
        assert_eq!(attestation_report, deserialized_report);
    }

    #[test]
    fn test_dynamic_evidence() {
        let SnpEvidence {
            attestation_report: report,
            cert_chain,
        } = serde_json::from_slice(DYNAMIC_EVIDENCE)
            .context("Deserialize SNP Evidence failed")
            .unwrap();

        let vcek: Certificate = if let Some(chain) = cert_chain {
            Certificate::from_bytes(chain[0].data.as_slice()).unwrap()
        } else {
            unreachable!("Test evidence should always have a cert chain")
        };

        (&vcek, &report)
            .verify()
            .context("Report signature verification against VEK signature failed")
            .unwrap();
    }

    #[test]
    fn test_hex_encoding_in_parsed_claims() {
        // Parse attestation report
        let attestation_report = AttestationReport::from_bytes(VCEK_REPORT).unwrap();

        // Generate parsed claims
        let claims = parse_tee_evidence(&attestation_report);

        // Extract the key fields that should be hex-encoded
        let measurement = claims.get("measurement").and_then(|v| v.as_str()).unwrap();
        let report_data = claims.get("report_data").and_then(|v| v.as_str()).unwrap();
        let init_data = claims.get("init_data").and_then(|v| v.as_str()).unwrap();
        let chip_id = claims.get("chip_id").and_then(|v| v.as_str()).unwrap();

        // Verify they are valid hex strings by checking:
        // 1. All characters are valid hex digits (0-9, a-f)
        // 2. Length matches expected byte count * 2 (hex encoding doubles the length)

        // measurement is 48 bytes -> 96 hex chars
        assert_eq!(
            measurement.len(),
            96,
            "measurement should be 96 hex characters"
        );
        assert!(
            measurement.chars().all(|c| c.is_ascii_hexdigit()),
            "measurement should only contain hex digits"
        );

        // report_data is 64 bytes -> 128 hex chars
        assert_eq!(
            report_data.len(),
            128,
            "report_data should be 128 hex characters"
        );
        assert!(
            report_data.chars().all(|c| c.is_ascii_hexdigit()),
            "report_data should only contain hex digits"
        );

        // init_data (host_data) is 32 bytes -> 64 hex chars
        assert_eq!(init_data.len(), 64, "init_data should be 64 hex characters");
        assert!(
            init_data.chars().all(|c| c.is_ascii_hexdigit()),
            "init_data should only contain hex digits"
        );
        assert_eq!(claims["host_data"], init_data);

        // chip_id is 64 bytes -> 128 hex chars
        assert_eq!(chip_id.len(), 128, "chip_id should be 128 hex characters");
        assert!(
            chip_id.chars().all(|c| c.is_ascii_hexdigit()),
            "chip_id should only contain hex digits"
        );

        // Verify we can decode them back to bytes (confirms valid hex encoding)
        hex::decode(measurement).expect("measurement should be valid hex");
        hex::decode(report_data).expect("report_data should be valid hex");
        hex::decode(init_data).expect("init_data should be valid hex");
        hex::decode(chip_id).expect("chip_id should be valid hex");
    }

    #[test]
    fn test_launch_tcb_and_key_info_in_parsed_claims() {
        use sev::firmware::host::TcbVersion;

        // VCEK-signed version 2 report: no launch TCB claims
        let report = AttestationReport::from_bytes(VCEK_REPORT).unwrap();
        assert_eq!(report.version, 2);
        let claims = parse_tee_evidence(&report);
        assert!(claims.get("launch_tcb_bootloader").is_none());
        assert!(claims.get("launch_tcb_tee").is_none());
        assert!(claims.get("launch_tcb_snp").is_none());
        assert!(claims.get("launch_tcb_microcode").is_none());
        assert_eq!(claims["signing_key"], 0);
        assert_eq!(claims["author_key_en"], false);

        // VLEK-signed report, launch microcode differs from reported
        let report = AttestationReport::from_bytes(VLEK_REPORT).unwrap();
        let claims = parse_tee_evidence(&report);
        assert_eq!(claims["reported_tcb_microcode"], 217);
        assert_eq!(claims["launch_tcb_microcode"], 219);
        assert_eq!(claims["signing_key"], 1);
        assert_eq!(claims["author_key_en"], false);

        // Launch TCB of a real guest (SNP firmware 1.58.2), with the reported TCB
        // raised afterwards as by a live firmware update: the launch values stay.
        let mut report = AttestationReport::from_bytes(VLEK_REPORT).unwrap();
        report.launch_tcb = TcbVersion {
            fmc: None,
            bootloader: Some(12),
            tee: 0,
            snp: 28,
            microcode: Some(28),
        };
        report.reported_tcb = TcbVersion {
            snp: 29,
            ..report.launch_tcb
        };
        let claims = parse_tee_evidence(&report);
        assert_eq!(claims["reported_tcb_snp"], 29);
        assert_eq!(claims["launch_tcb_bootloader"], 12);
        assert_eq!(claims["launch_tcb_tee"], 0);
        assert_eq!(claims["launch_tcb_snp"], 28);
        assert_eq!(claims["launch_tcb_microcode"], 28);
    }

    #[test]
    fn test_fetch_vcek_from_offline_store_fallback() {
        use tempfile::TempDir;

        let attestation_report = AttestationReport::from_bytes(VCEK_REPORT).unwrap();
        let snp = Snp::default();
        let proc_gen = ProcessorGeneration::Milan;
        let hw_id = snp.parse_hw_id_from_vcek(attestation_report, proc_gen.clone());

        // Test 1: TCB-based path exists, should use it
        let temp_dir = TempDir::new().unwrap();
        let store_path = temp_dir.path().to_str().unwrap().to_string();
        let tcb_prefix = format_tcb_prefix(&attestation_report);
        let hw_dir = temp_dir.path().join("vcek").join(&hw_id);
        std::fs::create_dir_all(&hw_dir).unwrap();
        std::fs::write(hw_dir.join(format!("{tcb_prefix}_vcek.der")), VCEK).unwrap();

        let result = snp.fetch_vcek_from_offline_store(
            attestation_report,
            &proc_gen,
            Some(store_path.clone()),
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), VCEK);

        // Test 2: Only flat layout exists, should fall back
        let temp_dir2 = TempDir::new().unwrap();
        let store_path2 = temp_dir2.path().to_str().unwrap().to_string();
        let flat_path = temp_dir2.path().join("vcek").join(&hw_id);
        std::fs::create_dir_all(&flat_path).unwrap();
        std::fs::write(flat_path.join("vcek.der"), VCEK).unwrap();

        let result =
            snp.fetch_vcek_from_offline_store(attestation_report, &proc_gen, Some(store_path2));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), VCEK);

        // Test 3: Neither exists, should fail
        let temp_dir3 = TempDir::new().unwrap();
        let store_path3 = temp_dir3.path().to_str().unwrap().to_string();

        let result =
            snp.fetch_vcek_from_offline_store(attestation_report, &proc_gen, Some(store_path3));
        assert!(result.is_err());

        // Test 4: Both paths exist with distinct contents, TCB path takes precedence
        let temp_dir4 = TempDir::new().unwrap();
        let store_path4 = temp_dir4.path().to_str().unwrap().to_string();
        let flat_content = b"flat-layout-vcek".to_vec();

        let hw_dir4 = temp_dir4.path().join("vcek").join(&hw_id);
        std::fs::create_dir_all(&hw_dir4).unwrap();
        std::fs::write(hw_dir4.join(format!("{tcb_prefix}_vcek.der")), VCEK).unwrap();
        std::fs::write(hw_dir4.join("vcek.der"), &flat_content).unwrap();

        let result =
            snp.fetch_vcek_from_offline_store(attestation_report, &proc_gen, Some(store_path4));
        assert!(result.is_ok());
        let bytes = result.unwrap();
        assert_eq!(bytes, VCEK);
        assert_ne!(bytes, flat_content);
    }
}
