// SPDX-License-Identifier: Apache-2.0

//! NTS's key exchange as the tests write its server's side.

/// A record of RFC 8915 §4: its type, critical or not, its body.
pub(crate) fn record(critical: bool, record_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let flagged = if critical {
        record_type | 0x8000
    } else {
        record_type
    };
    out.extend_from_slice(&flagged.to_be_bytes());
    out.extend_from_slice(&u16::try_from(body.len()).expect("short").to_be_bytes());
    out.extend_from_slice(body);
    out
}
