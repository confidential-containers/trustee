// Copyright (c) 2026 Confidential Containers Project Authors
//
// SPDX-License-Identifier: Apache-2.0
//

//! Replay of the AAEL runtime eventlog against the PCRs of a vTPM quote.

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use eventlog::{CcEventLog, ReferenceMeasurement, ccel::tcg_enum::TcgAlgorithm};
use std::collections::{BTreeMap, BTreeSet};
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

/// Replay the AAEL runtime eventlog, if the evidence has one, against the
/// quoted PCRs.
///
/// `pcrs` maps a PCR number to its SHA-256 value in a quote the caller has
/// verified. Every register that an event in the log targets is replayed,
/// seeded per `initial_seed_for_pcr`, and has to be in `pcrs`.
///
/// Returns the parsed log, or `None` if the evidence has no eventlog.
pub(crate) fn verify_eventlog(
    cc_eventlog: Option<&str>,
    pcrs: &BTreeMap<usize, &[u8; 32]>,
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

    let targeted_pcrs: BTreeSet<u32> = ccel.log.iter().map(|entry| entry.index).collect();

    let compare_obj = targeted_pcrs
        .iter()
        .map(|&index| {
            let reference = pcrs
                .get(&(index as usize))
                .with_context(|| format!("TPM quote does not contain PCR{index}"))?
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

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    // One event in PCR 23, whose SHA-256 digest is that of `PULL_IMAGE_EVENT`.
    const AAEL_PCR23: &[u8] = include_bytes!("../test_data/az-snp-vtpm/aael-pcr23-pull-image.bin");
    const PULL_IMAGE_EVENT: &[u8] = b"pull-image-event";

    /// PCR 23 after the event in `AAEL_PCR23` was extended into it from zeros.
    fn pcr23() -> [u8; 32] {
        let event_digest = Sha256::digest(PULL_IMAGE_EVENT);
        Sha256::digest([&[0u8; 32][..], &event_digest[..]].concat()).into()
    }

    fn verify(pcrs: &BTreeMap<usize, &[u8; 32]>) -> Result<Option<CcEventLog>> {
        verify_eventlog(Some(STANDARD.encode(AAEL_PCR23).as_str()), pcrs)
    }

    #[test]
    fn replays_the_log_against_the_pcr_it_targets() {
        let pcr23 = pcr23();
        // Other PCRs are not needed, and PCR 23 is found by its index.
        let pcrs = BTreeMap::from([(23, &pcr23)]);

        assert!(verify(&pcrs).unwrap().is_some());
    }

    #[test]
    fn rejects_a_log_that_does_not_replay_to_the_pcr() {
        let mut pcr23 = pcr23();
        pcr23[0] ^= 1;
        let pcrs = BTreeMap::from([(23, &pcr23)]);

        assert!(verify(&pcrs).is_err());
    }

    #[test]
    fn rejects_a_log_for_a_pcr_that_is_not_quoted() {
        let pcr23 = pcr23();
        let pcrs = BTreeMap::from([(11, &pcr23)]);

        let Err(err) = verify(&pcrs) else {
            panic!("an eventlog for a PCR that is not quoted was accepted");
        };
        assert_eq!(err.to_string(), "TPM quote does not contain PCR23");
    }
}
