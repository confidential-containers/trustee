// Copyright (c) Microsoft Corporation.
//
// SPDX-License-Identifier: Apache-2.0
//

//! Replay of the AAEL runtime eventlog against the PCRs of a vTPM quote.

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use eventlog::{CcEventLog, ReferenceMeasurement, ccel::tcg_enum::TcgAlgorithm};
use tracing::{debug, warn};

/// vTPM DRTM measurement registers (PCR17-22, per the TCG PC Client
/// Platform Firmware Profile). These reset to all-0xFF, not all-zero,
/// before any event extends them -- unlike general-purpose registers
/// (e.g. PCR23) AAEL events may target instead. See Table 7 of
/// <https://trustedcomputinggroup.org/wp-content/uploads/PC-Client-Specific-Platform-TPM-Profile-for-TPM-2p0-v1p05p_r14_pub.pdf>.
/// Azure's vTPM additionally rejects locality-0 extends on this range, so real
/// AAEL events land elsewhere in practice -- see
/// <https://github.com/confidential-containers/guest-components/pull/1605#issuecomment-5119810216>
/// -- the eventlog records which register each event actually targeted, so
/// the replay seeds per-register from this class rather than assuming a
/// single fixed PCR/seed pair.
const DRTM_PCR_MIN: u32 = 17;
const DRTM_PCR_MAX: u32 = 22;
pub(crate) const DRTM_SEED: [u8; 32] = [0xFF; 32];

/// Seed to replay a register's AAEL events from: the DRTM reset value for
/// DRTM PCRs, or empty (zero-fill, the `eventlog` crate's default) for any
/// other register.
fn initial_seed_for_pcr(index: u32) -> Vec<u8> {
    if (DRTM_PCR_MIN..=DRTM_PCR_MAX).contains(&index) {
        DRTM_SEED.to_vec()
    } else {
        Vec::new()
    }
}

/// Decode and verify the AAEL runtime eventlog against the quoted `pcrs`
/// (if present) -- one register per distinct PCR index the log's events
/// actually target, each seeded per `initial_seed_for_pcr`. Returns the
/// parsed log on success, or `None` if the evidence carried no eventlog.
///
/// `pcrs` is the full SHA-256 bank of a quote the caller has verified,
/// indexed by PCR number.
pub(crate) fn verify_eventlog<P: AsRef<[u8]>>(
    cc_eventlog: Option<&str>,
    pcrs: &[P],
) -> Result<Option<CcEventLog>> {
    let Some(el) = cc_eventlog.filter(|el| !el.is_empty()) else {
        warn!("No AAEL eventlog included inside the evidence, skipping replay.");
        return Ok(None);
    };

    let ccel_data = STANDARD
        .decode(el)
        .context("Failed to base64-decode cc_eventlog")?;
    let ccel = CcEventLog::try_from(ccel_data)
        .map_err(|e| anyhow!("Failed to parse AAEL eventlog: {:?}", e))?;

    let mut targeted_pcrs: Vec<u32> = ccel.log.iter().map(|entry| entry.index).collect();
    targeted_pcrs.sort_unstable();
    targeted_pcrs.dedup();

    let compare_obj = targeted_pcrs
        .iter()
        .map(|&index| {
            let reference = pcrs
                .get(index as usize)
                .with_context(|| format!("TPM quote does not contain PCR{index}"))?
                .as_ref()
                .to_vec();
            Ok(ReferenceMeasurement {
                index,
                algorithm: TcgAlgorithm::Sha256,
                reference,
                initial_value: initial_seed_for_pcr(index),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    ccel.replay_and_match(compare_obj)?;
    debug!("AAEL eventlog replay succeeded for registers {targeted_pcrs:?}");

    Ok(Some(ccel))
}
