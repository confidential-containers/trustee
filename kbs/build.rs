// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

#![allow(missing_docs)]
#[allow(unused_imports)]
use std::process::Command;

use shadow_rs::{BuildPattern, ShadowBuilder};

fn main() -> Result<(), String> {
    let git_hash = Command::new("git")
        .args(["rev-parse", "--short=10", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=KBS_GIT_HASH={}", git_hash);

    // Honor SOURCE_DATE_EPOCH, as shadow-rs already does for BUILD_TIME.
    // https://reproducible-builds.org/docs/source-date-epoch/
    let build_date = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(epoch) => epoch
            .parse()
            .ok()
            .and_then(|secs| jiff::Timestamp::from_second(secs).ok())
            .ok_or_else(|| format!("invalid SOURCE_DATE_EPOCH: {epoch}"))?
            .to_zoned_datetime(jiff::tz::TimeZone::UTC),
        Err(_) => jiff::ZonedDateTime::now(),
    }
    .strftime("%Y-%m-%dT%H:%M:%S%.3f%:z")
    .to_string();
    println!("cargo:rustc-env=KBS_BUILD_DATE={}", build_date);

    #[cfg(feature = "coco-as-grpc")]
    tonic_prost_build::compile_protos("../protos/attestation.proto").map_err(|e| format!("{e}"))?;
    #[cfg(feature = "coco-as-grpc")]
    tonic_prost_build::compile_protos("../protos/reference.proto").map_err(|e| format!("{e}"))?;
    #[cfg(feature = "external-plugin")]
    tonic_prost_build::compile_protos("../protos/plugin.proto").map_err(|e| format!("{e}"))?;

    let _ = ShadowBuilder::builder()
        .build_pattern(BuildPattern::RealTime)
        .build()
        .expect("Failed to build shadow");
    Ok(())
}
