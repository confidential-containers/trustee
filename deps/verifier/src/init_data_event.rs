// Copyright (C) Copyright Confidential Containers Project Authors.
//
// SPDX-License-Identifier: Apache-2.0
//

//! The `InitData` event that AA records in its eventlog to bind the initdata.

use anyhow::{Context, Result, bail};
use eventlog::EventlogEntry;
use serde_json::Value;

pub(crate) const COCO_EVENT_DOMAIN: &str = "github.com/confidential-containers";

/// The parsed data of `entry` if it is a CoCo `InitData` event.
fn init_data_event(entry: &EventlogEntry) -> Option<&Value> {
    let data = entry.details.data.as_ref()?;
    (data["domain"] == COCO_EVENT_DOMAIN && data["operation"] == "InitData").then_some(data)
}

/// Whether any of `entries` is a CoCo `InitData` event.
#[cfg(feature = "tpm-verifier")]
pub(crate) fn has_init_data_event<'a>(
    entries: impl IntoIterator<Item = &'a EventlogEntry>,
) -> bool {
    entries
        .into_iter()
        .any(|entry| init_data_event(entry).is_some())
}

/// Require exactly one CoCo `InitData` event among `entries`, whose digest matches `expected`.
/// The entries must come from an eventlog whose replay matched the quote.
pub(crate) fn check_init_data_event<'a>(
    entries: impl IntoIterator<Item = &'a EventlogEntry>,
    expected: &[u8],
) -> Result<()> {
    let matching: Vec<_> = entries
        .into_iter()
        .filter_map(|entry| Some((entry, init_data_event(entry)?)))
        .collect();
    let [(entry, event)] = matching.as_slice() else {
        bail!(
            "expected exactly one InitData event in the eventlog, found {}",
            matching.len()
        );
    };
    // The replay only covers the entry's digest, so the text read below must hash to it.
    if !entry.digest_matches_event {
        bail!("InitData event data does not match its digest");
    }

    let digest = event["content"]["digest"]
        .as_str()
        .context("InitData event has no digest")?;
    let (alg, value) = digest
        .split_once(':')
        .context("InitData digest has no algorithm")?;
    let alg_fits = match expected.len() {
        32 => matches!(alg, "sha256" | "sm3"),
        48 => alg == "sha384",
        64 => alg == "sha512",
        _ => false,
    };
    if !alg_fits || value != hex::encode(expected) {
        bail!("InitData event digest {digest} does not match the initdata");
    }

    Ok(())
}
