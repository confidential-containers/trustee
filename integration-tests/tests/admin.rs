// Copyright (c) 2025 by NVIDIA.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Result, bail};
use openssl::pkey::PKey;
use rstest::rstest;
use serial_test::serial;
use tracing::info;

extern crate integration_tests;
use crate::integration_tests::common::{
    ADMIN_ROLE, KbsConfigType, PolicyType, TestHarness, init_tracing,
};

//
// Set the kbs policy with the a valid admin private key
// and with the wrong admin private key.
//
#[rstest]
#[case::set_policy_with_valid_key(KbsConfigType::EarTokenBuiltInRvps, true)]
#[case::set_policy_with_invalid_key(KbsConfigType::EarTokenBuiltInRvps, false)]
#[case::set_policy_with_deny_admin_backend(KbsConfigType::EarTokenBuiltInRvpsDenyAllAdmin, false)]
#[case::set_policy_with_restricted_simple_backend(
    KbsConfigType::EarTokenBuiltInRvpsSimpleRestrictedAdmin,
    true
)]
#[serial(integration_ports)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_policy(#[case] test_config: KbsConfigType, #[case] valid_key: bool) -> Result<()> {
    init_tracing();

    let mut harness = TestHarness::new(test_config.clone().into()).await?;
    harness.wait().await?;

    if !valid_key {
        info!("TEST: replacing admin private key");

        let auth_keypair = PKey::generate_ed25519()?;
        let auth_privkey = String::from_utf8(auth_keypair.private_key_to_pem_pkcs8()?)?;

        harness.auth_privkey = auth_privkey;
    }

    info!("TEST: setting policy");
    let res = harness.set_policy(PolicyType::AllowAll).await;

    harness.cleanup().await?;
    if !valid_key {
        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin key is invalid, but admin operation was successful")
            }
            Err(e)
                if e.to_string()
                    .contains("Cannot verify token with any of the issuers") =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    if test_config == KbsConfigType::EarTokenBuiltInRvpsDenyAllAdmin {
        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin endpoints disabled, but admin operation was successful")
            }
            Err(e)
                if e.to_string()
                    .contains("DenyAll authorization_mode is enabled") =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    if test_config == KbsConfigType::EarTokenBuiltInRvpsSimpleRestrictedAdmin {
        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin endpoints are restricted, but admin operation was successful.")
            }
            Err(e)
                if e.to_string()
                    .contains(&format!("Role {ADMIN_ROLE} not allowed")) =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    res
}

//
// Set the attestation policy with the a valid admin private key
// and with the wrong admin private key.
//
#[rstest]
#[case::set_attestation_policy_with_valid_key(KbsConfigType::EarTokenBuiltInRvps, true)]
#[case::set_attestation_policy_with_invalid_key(KbsConfigType::EarTokenBuiltInRvps, false)]
#[case::set_attestation_policy_with_deny_admin_backend(
    KbsConfigType::EarTokenBuiltInRvpsDenyAllAdmin,
    false
)]
#[case::set_attestation_policy_with_restricted_simple_backend(
    KbsConfigType::EarTokenBuiltInRvpsSimpleRestrictedAdmin,
    true
)]
#[serial(integration_ports)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_attestation_policy(
    #[case] test_config: KbsConfigType,
    #[case] valid_key: bool,
) -> Result<()> {
    init_tracing();

    let mut harness = TestHarness::new(test_config.clone().into()).await?;
    harness.wait().await?;

    if !valid_key {
        info!("TEST: replacing admin private key");

        let auth_keypair = PKey::generate_ed25519()?;
        let auth_privkey = String::from_utf8(auth_keypair.private_key_to_pem_pkcs8()?)?;

        harness.auth_privkey = auth_privkey;
    }

    info!("TEST: setting attestation policy");
    let res = harness
        .set_attestation_policy(DUMMY_POLICY.to_string(), "fake_policy_id".to_string())
        .await;

    harness.cleanup().await?;
    if !valid_key {
        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin key is invalid, but admin operation was successful")
            }
            Err(e)
                if e.to_string()
                    .contains("Cannot verify token with any of the issuers") =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    if test_config == KbsConfigType::EarTokenBuiltInRvpsDenyAllAdmin {
        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin endpoints disabled, but admin operation was successful")
            }
            Err(e)
                if e.to_string()
                    .contains("DenyAll authorization_mode is enabled") =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    if test_config == KbsConfigType::EarTokenBuiltInRvpsSimpleRestrictedAdmin {
        use integration_tests::common::ADMIN_ROLE;

        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin endpoints are restricted, but admin operation was successful.")
            }
            Err(e)
                if e.to_string()
                    .contains(&format!("Role {ADMIN_ROLE} not allowed")) =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    res
}

const DUMMY_POLICY: &str = "
package policy
import rego.v1

default executables = 97
";

//
// Set a secret with the a valid admin private key
// and with the wrong admin private key.
//
#[rstest]
#[case::set_secret_with_valid_key(KbsConfigType::EarTokenBuiltInRvps, true)]
#[case::set_secret_with_invalid_key(KbsConfigType::EarTokenBuiltInRvps, false)]
#[case::set_secret_with_deny_admin_backend(KbsConfigType::EarTokenBuiltInRvpsDenyAllAdmin, false)]
#[case::set_secret_with_restricted_simple_backend(
    KbsConfigType::EarTokenBuiltInRvpsSimpleRestrictedAdmin,
    true
)]
#[serial(integration_ports)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_secret(#[case] test_config: KbsConfigType, #[case] valid_key: bool) -> Result<()> {
    init_tracing();

    let mut harness = TestHarness::new(test_config.clone().into()).await?;
    harness.wait().await?;

    if !valid_key {
        info!("TEST: replacing admin private key");

        let auth_keypair = PKey::generate_ed25519()?;
        let auth_privkey = String::from_utf8(auth_keypair.private_key_to_pem_pkcs8()?)?;

        harness.auth_privkey = auth_privkey;
    }

    info!("TEST: setting secret");
    let res = harness.set_secret("a/b/c".to_string(), vec![0u8; 10]).await;

    harness.cleanup().await?;
    if !valid_key {
        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin key is invalid, but admin operation was successful")
            }
            Err(e)
                if e.to_string()
                    .contains("Cannot verify token with any of the issuers") =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    if test_config == KbsConfigType::EarTokenBuiltInRvpsDenyAllAdmin {
        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin endpoints disabled, but admin operation was successful")
            }
            Err(e)
                if e.to_string()
                    .contains("DenyAll authorization_mode is enabled") =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    if test_config == KbsConfigType::EarTokenBuiltInRvpsSimpleRestrictedAdmin {
        use integration_tests::common::ADMIN_ROLE;

        match res {
            std::result::Result::Ok(_) => {
                bail!("Admin endpoints are restricted, but admin operation was successful.")
            }
            Err(e)
                if e.to_string()
                    .contains(&format!("Role {ADMIN_ROLE} not allowed")) =>
            {
                return Ok(());
            }
            _ => (),
        }
    }

    res
}

//
// Query a reference value that is registered and one that is not.
// A missing reference value is reported as ResourceNotFound (HTTP 404),
// not as a generic RVPS error.
//
#[rstest]
#[serial(integration_ports)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_reference_value() -> Result<()> {
    init_tracing();

    let harness = TestHarness::new(KbsConfigType::EarTokenRemoteRvps.into()).await?;
    harness.wait().await?;

    harness
        .set_reference_value("known".to_string(), serde_json::json!(["abc"]))
        .await?;

    let found = harness.get_reference_value("known".to_string()).await;
    let missing = harness.get_reference_value("unknown".to_string()).await;

    harness.cleanup().await?;

    assert!(found?.contains("abc"));
    let err = missing.expect_err("an unregistered reference value must not be found");
    assert!(
        err.to_string().contains("ResourceNotFound"),
        "unexpected error: {err}"
    );

    Ok(())
}
