// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

//! This module helps parse all fields inside a TDX Quote and CCEL and
//! serialize them into a JSON. The format will look like example available in test data:
//! ./test_data/parse_tdx_claims_expected.json

use anyhow::{Result, bail};
use bitflags::{Flags, bitflags};
use serde_json::{Map, Value};

use crate::intel_dcap::quote::Quote;
use crate::{
    TeeEvidenceParsedClaim,
    intel_dcap::{
        pck::PlatformInfo,
        quote::{QuoteV5Body, QuoteV5Type},
    },
};

macro_rules! body_field {
    ($r: ident) => {
        pub(crate) fn $r(&self) -> &[u8] {
            match self {
                Quote::V3 { .. } => unreachable!("TDX field not available on SGX v3 quote"),
                Quote::V4 { body, .. } => &body.$r,
                Quote::V5 { body, .. } => match body {
                    QuoteV5Body::Tdx10(body) => &body.$r,
                    QuoteV5Body::Tdx15(body) => &body.$r,
                },
            }
        }
    };
}

impl Quote<'_> {
    body_field!(report_data);
    body_field!(mr_config_id);
    body_field!(rtmr_0);
    body_field!(rtmr_1);
    body_field!(rtmr_2);
    body_field!(rtmr_3);
    body_field!(td_attributes);
}
use eventlog::CcEventLog;

macro_rules! parse_claim {
    ($map_name: ident, $key_name: literal, $field: ident) => {
        $map_name.insert($key_name.to_string(), serde_json::Value::Object($field))
    };
    ($map_name: ident, $key_name: literal, $field: expr) => {
        $map_name.insert(
            $key_name.to_string(),
            serde_json::Value::String(hex::encode($field)),
        )
    };
}

/// `init_data` is the value of the `init_data` claim. `None` means MRCONFIGID from the quote.
pub fn generate_parsed_claim(
    quote: &Quote,
    cc_eventlog: Option<CcEventLog>,
    init_data: Option<&[u8]>,
    platform_info: &PlatformInfo,
) -> Result<TeeEvidenceParsedClaim> {
    let mut quote_map = Map::new();
    let mut quote_body = Map::new();
    let mut quote_header = Map::new();

    match &quote {
        Quote::V3 { .. } => bail!("expected TDX quote (v4/v5), got SGX quote (v3)"),
        Quote::V4 { header, body, .. } => {
            parse_claim!(quote_header, "version", b"\x04\x00");
            parse_claim!(quote_header, "att_key_type", header.att_key_type);
            parse_claim!(quote_header, "tee_type", header.tee_type);
            parse_claim!(quote_header, "reserved", header.reserved);
            parse_claim!(quote_header, "vendor_id", header.vendor_id);
            parse_claim!(quote_header, "user_data", header.user_data);
            parse_claim!(quote_body, "tcb_svn", body.tcb_svn);
            parse_claim!(quote_body, "mr_seam", body.mr_seam);
            parse_claim!(quote_body, "mrsigner_seam", body.mrsigner_seam);
            parse_claim!(quote_body, "seam_attributes", body.seam_attributes);
            parse_claim!(quote_body, "td_attributes", body.td_attributes);
            parse_claim!(quote_body, "xfam", body.xfam);
            parse_claim!(quote_body, "mr_td", body.mr_td);
            parse_claim!(quote_body, "mr_config_id", body.mr_config_id);
            parse_claim!(quote_body, "mr_owner", body.mr_owner);
            parse_claim!(quote_body, "mr_owner_config", body.mr_owner_config);
            parse_claim!(quote_body, "rtmr_0", body.rtmr_0);
            parse_claim!(quote_body, "rtmr_1", body.rtmr_1);
            parse_claim!(quote_body, "rtmr_2", body.rtmr_2);
            parse_claim!(quote_body, "rtmr_3", body.rtmr_3);
            parse_claim!(quote_body, "report_data", body.report_data);

            parse_claim!(quote_map, "header", quote_header);
            parse_claim!(quote_map, "body", quote_body);
        }
        Quote::V5 {
            header,
            r#type,
            size,
            body,
            ..
        } => {
            parse_claim!(quote_header, "version", b"\x05\x00");
            parse_claim!(quote_header, "att_key_type", header.att_key_type);
            parse_claim!(quote_header, "tee_type", header.tee_type);
            parse_claim!(quote_header, "reserved", header.reserved);
            parse_claim!(quote_header, "vendor_id", header.vendor_id);
            parse_claim!(quote_header, "user_data", header.user_data);
            parse_claim!(
                quote_map,
                "type",
                match r#type {
                    QuoteV5Type::TDX10 => 2u16.to_le_bytes(),
                    QuoteV5Type::TDX15 => 3u16.to_le_bytes(),
                }
            );
            parse_claim!(quote_map, "size", &size[..]);
            match body {
                QuoteV5Body::Tdx10(body) => {
                    parse_claim!(quote_body, "tcb_svn", body.tcb_svn);
                    parse_claim!(quote_body, "mr_seam", body.mr_seam);
                    parse_claim!(quote_body, "mrsigner_seam", body.mrsigner_seam);
                    parse_claim!(quote_body, "seam_attributes", body.seam_attributes);
                    parse_claim!(quote_body, "td_attributes", body.td_attributes);
                    parse_claim!(quote_body, "xfam", body.xfam);
                    parse_claim!(quote_body, "mr_td", body.mr_td);
                    parse_claim!(quote_body, "mr_config_id", body.mr_config_id);
                    parse_claim!(quote_body, "mr_owner", body.mr_owner);
                    parse_claim!(quote_body, "mr_owner_config", body.mr_owner_config);
                    parse_claim!(quote_body, "rtmr_0", body.rtmr_0);
                    parse_claim!(quote_body, "rtmr_1", body.rtmr_1);
                    parse_claim!(quote_body, "rtmr_2", body.rtmr_2);
                    parse_claim!(quote_body, "rtmr_3", body.rtmr_3);
                    parse_claim!(quote_body, "report_data", body.report_data);

                    parse_claim!(quote_map, "header", quote_header);
                    parse_claim!(quote_map, "body", quote_body);
                }
                QuoteV5Body::Tdx15(body) => {
                    parse_claim!(quote_body, "tcb_svn", body.tcb_svn);
                    parse_claim!(quote_body, "mr_seam", body.mr_seam);
                    parse_claim!(quote_body, "mrsigner_seam", body.mrsigner_seam);
                    parse_claim!(quote_body, "seam_attributes", body.seam_attributes);
                    parse_claim!(quote_body, "td_attributes", body.td_attributes);
                    parse_claim!(quote_body, "xfam", body.xfam);
                    parse_claim!(quote_body, "mr_td", body.mr_td);
                    parse_claim!(quote_body, "mr_config_id", body.mr_config_id);
                    parse_claim!(quote_body, "mr_owner", body.mr_owner);
                    parse_claim!(quote_body, "mr_owner_config", body.mr_owner_config);
                    parse_claim!(quote_body, "rtmr_0", body.rtmr_0);
                    parse_claim!(quote_body, "rtmr_1", body.rtmr_1);
                    parse_claim!(quote_body, "rtmr_2", body.rtmr_2);
                    parse_claim!(quote_body, "rtmr_3", body.rtmr_3);
                    parse_claim!(quote_body, "report_data", body.report_data);

                    parse_claim!(quote_body, "tee_tcb_svn2", body.tee_tcb_svn2);
                    parse_claim!(quote_body, "mr_servicetd", body.mr_servicetd);

                    parse_claim!(quote_map, "header", quote_header);
                    parse_claim!(quote_map, "body", quote_body);
                }
            }
        }
    }

    let td_attributes = parse_td_attributes(quote.td_attributes())?;

    let mut claims = Map::new();

    // Claims from EventLog.
    if let Some(ccel) = cc_eventlog {
        let result = serde_json::to_value(ccel.clone().log)?;
        claims.insert("uefi_event_logs".to_string(), result);
    }

    parse_claim!(claims, "quote", quote_map);
    parse_claim!(claims, "td_attributes", td_attributes);

    parse_claim!(claims, "report_data", quote.report_data());
    parse_claim!(
        claims,
        "init_data",
        init_data.unwrap_or(quote.mr_config_id())
    );

    if let Some(piid) = platform_info.platform_instance_id {
        parse_claim!(claims, "platform_instance_id", &piid[..]);
    }

    Ok(Value::Object(claims) as TeeEvidenceParsedClaim)
}

bitflags! {
    #[derive(Debug, Clone)]
    struct TdAttributesFlags: u64 {
        const DEBUG            = 1 << 0;
        const HGS_PLUS_PROF    = 1 << 4;
        const PERF_PROF        = 1 << 5;
        const PMT_PROF         = 1 << 6;
        const ICSSD            = 1 << 16;
        const SERVTD_EXT       = 1 << 17;
        const LASS             = 1 << 27;
        const SEPTVE_DISABLE   = 1 << 28;
        const MIGRATABLE       = 1 << 29;
        const PROTECTION_KEYS  = 1 << 30;
        const KEY_LOCKER       = 1 << 31;
        const TPA              = 1 << 62;
        const PERFMON          = 1 << 63;
    }
}

fn parse_td_attributes(data: &[u8]) -> Result<Map<String, Value>> {
    let arr = <[u8; 8]>::try_from(data)?;
    let td = TdAttributesFlags::from_bits_retain(u64::from_le_bytes(arr));
    let attribs = TdAttributesFlags::FLAGS
        .iter()
        .map(|f| {
            (
                f.name().to_string().to_lowercase(),
                Value::Bool(td.contains(f.value().clone())),
            )
        })
        .collect();

    Ok(attribs)
}

#[cfg(test)]
use thiserror::Error;

#[cfg(test)]
#[derive(Error, Debug, PartialEq)]
pub enum PlatformConfigInfoError {
    #[error("Failed to parse `Descriptor`")]
    ParseDescriptor,

    #[error("Failed to parse `InfoLength`")]
    ReadInfoLength,

    #[error("invalid header")]
    InvalidHeader,

    #[error("not enough data after header")]
    NotEnoughData,
}

#[cfg(test)]
type Descriptor = [u8; 16];
#[cfg(test)]
type InfoLength = u32;

/// Kernel Commandline Event inside Eventlog
#[cfg(test)]
#[derive(Debug, PartialEq)]
pub struct TdShimPlatformConfigInfo<'a> {
    pub descriptor: Descriptor,
    pub info_length: InfoLength,
    pub data: &'a [u8],
}

#[cfg(test)]
impl<'a> TryFrom<&'a [u8]> for TdShimPlatformConfigInfo<'a> {
    type Error = PlatformConfigInfoError;

    fn try_from(data: &'a [u8]) -> std::result::Result<Self, Self::Error> {
        let descriptor_size = core::mem::size_of::<Descriptor>();

        let info_size = core::mem::size_of::<InfoLength>();

        let header_size = descriptor_size + info_size;

        if data.len() < header_size {
            return Err(PlatformConfigInfoError::InvalidHeader);
        }

        let descriptor = data[0..descriptor_size]
            .try_into()
            .map_err(|_| PlatformConfigInfoError::ParseDescriptor)?;

        let info_bytes: [u8; 4] = data[descriptor_size..header_size]
            .try_into()
            .map_err(|_| PlatformConfigInfoError::ReadInfoLength)?;

        let info_length = u32::from_le_bytes(info_bytes);

        let total_size = header_size + info_length as usize;

        let data = data
            .get(header_size..total_size)
            .ok_or(PlatformConfigInfoError::NotEnoughData)?;

        std::result::Result::Ok(Self {
            descriptor,
            info_length,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use assert_json_diff::assert_json_eq;
    use serde_json::Value;

    use crate::intel_dcap::pck::parse_platform_info;
    use crate::intel_dcap::quote::parse_quote;
    use crate::tdx::claims::PlatformConfigInfoError;

    use super::{TdShimPlatformConfigInfo, generate_parsed_claim};

    use eventlog::CcEventLog;
    use rstest::rstest;

    #[test]
    fn parse_tdx_claims() {
        let quote_bin = std::fs::read("./test_data/tdx_quote_4.dat").expect("read quote failed");
        let ccel_bin = std::fs::read("./test_data/CCEL_data").expect("read ccel failed");
        let quote = parse_quote(&quote_bin).expect("parse quote");
        let ccel = CcEventLog::try_from(ccel_bin).expect("parse ccel");
        let platform_info =
            parse_platform_info(quote.cert_data().qe_certification_data.certificates)
                .expect("parse platform info");
        let claims = generate_parsed_claim(&quote, Some(ccel), None, &platform_info)
            .expect("parse claim failed");
        let expected_json_str =
            std::fs::read_to_string("./test_data/parse_tdx_claims_expected.json")
                .expect("read expected json output failed");
        let expected: Value =
            serde_json::from_str(&expected_json_str).expect("parsing expected json failed");

        assert_json_eq!(expected, claims);
    }

    #[test]
    fn init_data_claim_uses_the_given_value() {
        let quote_bin = std::fs::read("./test_data/tdx_quote_4.dat").expect("read quote failed");
        let quote = parse_quote(&quote_bin).expect("parse quote");
        let platform_info =
            parse_platform_info(quote.cert_data().qe_certification_data.certificates)
                .expect("parse platform info");
        let claims = generate_parsed_claim(&quote, None, Some(&[7; 48]), &platform_info)
            .expect("parse claim failed");

        assert_eq!(claims["init_data"], hex::encode([7; 48]));
        assert_eq!(
            claims["quote"]["body"]["mr_config_id"],
            hex::encode(quote.mr_config_id())
        );
    }

    #[rstest]
    #[trace]
    #[case(b"", Err(PlatformConfigInfoError::InvalidHeader))]
    #[case(b"0123456789ABCDEF", Err(PlatformConfigInfoError::InvalidHeader))]
    #[case(b"0123456789ABCDEF\x00", Err(PlatformConfigInfoError::InvalidHeader))]
    #[case(
        b"0123456789ABCDEF\x00\x00",
        Err(PlatformConfigInfoError::InvalidHeader)
    )]
    #[case(
        b"0123456789ABCDEF\x00\x00\x00",
        Err(PlatformConfigInfoError::InvalidHeader)
    )]
    #[case(b"0123456789ABCDEF\x00\x00\x00\x00", Ok(TdShimPlatformConfigInfo{descriptor: *b"0123456789ABCDEF", info_length: 0, data: &[]}))]
    #[case(b"0123456789ABCDEF\x01\x00\x00\x00X", Ok(TdShimPlatformConfigInfo{descriptor: *b"0123456789ABCDEF", info_length: 1, data: b"X"}))]
    #[case(b"0123456789ABCDEF\x03\x00\x00\x00ABC", Ok(TdShimPlatformConfigInfo{descriptor: *b"0123456789ABCDEF", info_length: 3, data: b"ABC"}))]
    #[case(b"0123456789ABCDEF\x04\x00\x00\x00;):)", Ok(TdShimPlatformConfigInfo{descriptor: *b"0123456789ABCDEF", info_length: 4, data: b";):)"}))]
    #[case(
        b"0123456789ABCDEF\x01\x00\x00\x00",
        Err(PlatformConfigInfoError::NotEnoughData)
    )]
    fn test_td_shim_platform_config_info_try_from(
        #[case] data: &[u8],
        #[case] result: std::result::Result<TdShimPlatformConfigInfo, PlatformConfigInfoError>,
    ) {
        let actual_result = TdShimPlatformConfigInfo::try_from(data);
        assert_eq!(actual_result, result);
    }
}
