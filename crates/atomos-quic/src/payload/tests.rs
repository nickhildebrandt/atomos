// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A payload's frames counted, and a refusal said with its error.

use crate::payload::read;
use crate::transport_error::Code;

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
#[test]
fn a_payload_of_a_ping_and_a_max_data_holds_two_frames() {
    assert_eq!(read(&[0x01, 0x10, 0x05]).ok(), Some(2));
}

/// Verifies: REQ-QUIC-1. Technique: partition. Oracle: specification.
/// Regression: RUSTSEC-2023-0063.
#[test]
fn an_unknown_frame_type_is_a_frame_encoding_error() {
    let refused = read(&[0x01, 0x3f]).expect_err("type 0x3f is no frame");
    assert_eq!(refused.code, Code::FRAME_ENCODING_ERROR);
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
#[test]
fn a_max_data_cut_short_is_a_frame_encoding_error() {
    let refused = read(&[0x10, 0x40]).expect_err("a two-byte integer of one byte");
    assert_eq!(refused.code, Code::FRAME_ENCODING_ERROR);
}

/// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
#[test]
fn an_empty_payload_is_a_protocol_violation() {
    let refused = read(&[]).expect_err("a packet carries a frame at least");
    assert_eq!(refused.code, Code::PROTOCOL_VIOLATION);
}
