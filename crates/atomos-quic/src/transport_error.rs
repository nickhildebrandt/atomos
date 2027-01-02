// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/transport_error.rs`; the error's text from one
//! function through `atomos_error::error!` in place of a `Display` written by hand,
//! `TransportError` and `u64` from a `Code` gone.
//!
//! The transport's errors (RFC 9000 section 20.1): the code a connection is
//! closed with when a peer breaks the protocol, the frame that broke it and
//! a reason for a person, each code with its constructor.

use std::fmt;

use bytes::{Buf, BufMut};

use crate::{
    coding::{self, ReadCoded, WriteCoded},
    frame,
};

atomos_error::error! {
    /// A peer's breach of the protocol, as a connection is closed for it: its
    /// code, the frame that broke it and a reason for a person.
    #[error("{}", message(*code, *frame, reason))]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// What was broken, as RFC 9000 section 20.1 names it.
        pub code: Code,
        /// The type of the frame that broke it, where a frame did.
        pub frame: Option<frame::FrameType>,
        /// What was broken, for a person.
        pub reason: String,
    }
}

/// The error's text: its code's, the frame's type where one broke the
/// protocol, and the reason where there is one.
fn message(code: Code, frame: Option<frame::FrameType>, reason: &str) -> String {
    let frame = frame.map_or_else(String::new, |frame| format!(" in a {frame} frame"));
    let reason = if reason.is_empty() {
        String::new()
    } else {
        format!(": {reason}")
    };
    format!("{code}{frame}{reason}")
}

impl Error {
    /// The error of `code`, for `reason`.
    fn of(code: Code, reason: impl Into<String>) -> Self {
        Self {
            code,
            frame: None,
            reason: reason.into(),
        }
    }
}

/// A transport error code (RFC 9000 section 20.1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Code(u64);

impl Code {
    /// The code of the TLS alert `code`: a failed handshake (RFC 9001
    /// section 4.8).
    #[must_use]
    pub fn crypto(code: u8) -> Self {
        Self(0x100 | u64::from(code))
    }

    /// The bytes the code takes on the wire, a variable-length integer.
    pub(crate) fn encoded_size(self) -> usize {
        crate::VarInt::encoded_size(self.0)
    }

    /// The TLS alert of a code of a failed handshake, `CRYPTO_ERROR`,
    /// where it is one (RFC 9000 section 20.1, RFC 9001 section 4.8).
    fn alert(self) -> Option<u8> {
        if (0x100..0x200).contains(&self.0) {
            Some(self.0.to_le_bytes()[0])
        } else {
            None
        }
    }

    /// Whether it is one of the codes RFC 9000 section 20.1 lists, a
    /// handshake's alert among them (`CRYPTO_ERROR`).
    #[cfg(any(test, feature = "harness"))]
    pub(crate) fn listed(self) -> bool {
        self.word().is_some() || self.alert().is_some()
    }
}

impl coding::Codec for Code {
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, coding::UnexpectedEnd> {
        Ok(Self(buffer.get_var()?))
    }
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        buffer.write_var(self.0);
    }
}

/// A code shows as its name: RFC 9000 section 20.1's, `CRYPTO_ERROR` and
/// the TLS alert's name (RFC 9846 section 6) or number, or the number of a
/// code neither defines.
impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.word(), self.alert()) {
            (Some(word), _) => f.write_str(word),
            (None, Some(alert)) => match alert_named(alert) {
                Some((name, _)) => write!(f, "CRYPTO_ERROR({name})"),
                None => write!(f, "CRYPTO_ERROR({alert})"),
            },
            (None, None) => write!(f, "Code({:#x})", self.0),
        }
    }
}

/// A code reads as its name, its value and its meaning; a failed
/// handshake's as the TLS alert it carries, by its name and its meaning
/// where RFC 9846 section 6 defines it.
impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.word().zip(self.description()), self.alert()) {
            (Some((word, description)), _) => {
                write!(f, "{word} ({:#04x}, {description})", self.0)
            }
            (None, Some(alert)) => match alert_named(alert) {
                Some((name, meaning)) => write!(
                    f,
                    "CRYPTO_ERROR ({:#x}, the TLS handshake failed with alert {name}: {meaning})",
                    self.0
                ),
                None => write!(
                    f,
                    "CRYPTO_ERROR ({:#x}, the TLS handshake failed with alert {alert}, which RFC 9846 does not define)",
                    self.0
                ),
            },
            (None, None) => write!(
                f,
                "code {:#x} (one RFC 9000 does not define, an extension's or a later version's)",
                self.0
            ),
        }
    }
}

/// The name and the meaning of the TLS alert `alert`, where RFC 9846
/// section 6 defines it: the alerts a TLS 1.3 handshake sends.
fn alert_named(alert: u8) -> Option<(&'static str, &'static str)> {
    Some(match alert {
        0 => ("close_notify", "the sender closes the connection"),
        10 => (
            "unexpected_message",
            "a message arrived where none of its type was due",
        ),
        20 => ("bad_record_mac", "a record did not open under its key"),
        22 => ("record_overflow", "a record was longer than allowed"),
        40 => (
            "handshake_failure",
            "the two ends share no set of security parameters",
        ),
        42 => (
            "bad_certificate",
            "a certificate was corrupt or its signatures did not verify",
        ),
        43 => (
            "unsupported_certificate",
            "a certificate was of a type not taken",
        ),
        44 => (
            "certificate_revoked",
            "a certificate was revoked by its signer",
        ),
        45 => (
            "certificate_expired",
            "a certificate expired or is not valid yet",
        ),
        46 => (
            "certificate_unknown",
            "a certificate was not accepted for another reason",
        ),
        47 => (
            "illegal_parameter",
            "a field of the handshake was out of range or contradicted another",
        ),
        48 => (
            "unknown_ca",
            "a certificate chain led to no authority trusted",
        ),
        49 => (
            "access_denied",
            "the peer's identity was valid, and is not let in",
        ),
        50 => ("decode_error", "a message could not be read"),
        51 => (
            "decrypt_error",
            "a signature or the Finished message did not verify",
        ),
        70 => ("protocol_version", "the TLS version offered is not taken"),
        71 => (
            "insufficient_security",
            "the parameters offered are weaker than the server requires",
        ),
        80 => (
            "internal_error",
            "the sender failed inside, for no fault of its peer",
        ),
        86 => (
            "inappropriate_fallback",
            "a client retried with a lower version than both ends speak",
        ),
        90 => ("user_canceled", "the user cancelled the handshake"),
        109 => ("missing_extension", "an extension required was not sent"),
        110 => (
            "unsupported_extension",
            "an extension arrived that was not offered or not allowed in its message",
        ),
        112 => (
            "unrecognized_name",
            "no server is known by the name asked for",
        ),
        113 => (
            "bad_certificate_status_response",
            "a certificate's status response was invalid or not accepted",
        ),
        115 => (
            "unknown_psk_identity",
            "no key is known by the identity the client offered",
        ),
        116 => (
            "certificate_required",
            "a certificate was required and none was sent",
        ),
        120 => (
            "no_application_protocol",
            "the server speaks none of the application protocols the client offered",
        ),
        _ => return None,
    })
}

/// The codes RFC 9000 section 20.1 lists, each written once: its name, its
/// value and what it means. The macro makes of the one list each code's
/// constant and constructor, its word and its description, so that no two
/// lists of the codes can part.
macro_rules! errors {
    {$($name:ident($value:expr) $description:expr;)*} => {
        #[expect(
            non_snake_case,
            reason = "each constructor is named as its code is, as RFC 9000 section 20.1 writes it"
        )]
        #[expect(
            dead_code,
            reason = "every code has its constructor; no path of the transport closes with NO_ERROR, APPLICATION_ERROR or NO_VIABLE_PATH by one"
        )]
        impl Error {
            $(
            #[doc = concat!("The error `", stringify!($name), "`, for `reason`.")]
            pub(crate) fn $name(reason: impl Into<String>) -> Self {
                Self::of(Code::$name, reason)
            }
            )*
        }

        impl Code {
            $(
            #[doc = concat!("The code `", stringify!($name), "` (RFC 9000 section 20.1).")]
            pub const $name: Self = Code($value);
            )*

            /// The name RFC 9000 section 20.1 gives the code, where it is
            /// one of those.
            fn word(self) -> Option<&'static str> {
                match self {
                    $(Self::$name => Some(stringify!($name)),)*
                    _ => None,
                }
            }

            /// What the code means, where it is one RFC 9000 section 20.1
            /// lists.
            fn description(self) -> Option<&'static str> {
                match self {
                    $(Self::$name => Some($description),)*
                    _ => None,
                }
            }
        }
    }
}

errors! {
    NO_ERROR(0x0) "the connection closes with no error";
    INTERNAL_ERROR(0x1) "the closing end failed inside and cannot go on with the connection";
    CONNECTION_REFUSED(0x2) "the server refuses the connection";
    FLOW_CONTROL_ERROR(0x3) "more data arrived than the receiver's limits allow";
    STREAM_LIMIT_ERROR(0x4) "a frame names a stream beyond the number of streams of its type the receiver allows";
    STREAM_STATE_ERROR(0x5) "a frame arrived for a stream whose state does not allow it";
    FINAL_SIZE_ERROR(0x6) "a STREAM or RESET_STREAM frame gives a stream another final size than the one it has, or data beyond it";
    FRAME_ENCODING_ERROR(0x7) "a frame breaks its format";
    TRANSPORT_PARAMETER_ERROR(0x8) "the transport parameters break their format, lack one required, carry one forbidden or hold a value not allowed";
    CONNECTION_ID_LIMIT_ERROR(0x9) "the peer gave more connection IDs than the receiver's active_connection_id_limit";
    PROTOCOL_VIOLATION(0xA) "the protocol was broken in a way no narrower code names";
    INVALID_TOKEN(0xB) "a client's Initial carries a Retry token the server does not accept";
    APPLICATION_ERROR(0xC) "the application closed the connection during its handshake";
    CRYPTO_BUFFER_EXCEEDED(0xD) "more data arrived in CRYPTO frames than the receiver holds";
    KEY_UPDATE_ERROR(0xE) "a key update broke RFC 9001 section 6's rules";
    AEAD_LIMIT_REACHED(0xF) "so many packets were protected or refused under one key that the AEAD's confidentiality or integrity limit is reached";
    NO_VIABLE_PATH(0x10) "no network path carries the connection";
}

/// The reasons the transport closes a connection with, beside its code:
/// each what happened, in the project's words, as RFC 9000 section 19.19
/// leaves the reason's text to the closing end. Said once here, so that
/// one voice says them all, held to it by the table test of the
/// endpoint's texts.
pub(crate) mod reason {
    /// The peer retires an ID that was never its (RFC 9000 section 19.16).
    pub(crate) const RETIRE_UNISSUED: &str =
        "a RETIRE_CONNECTION_ID frame names a sequence number this end never issued";
    /// New handshake data at a level the handshake has left (RFC 9001 section 4.1.3).
    pub(crate) const CRYPTO_AT_PASSED_LEVEL: &str = "data in CRYPTO frames arrived beyond what an encryption level the handshake has passed carried";
    /// The handshake's IDs fail their authentication (RFC 9000 section 7.3).
    pub(crate) const IDS_UNAUTHENTICATED: &str =
        "the connection IDs the transport parameters name differ from those the packets used";
    /// A Retry token too long to send back.
    pub(crate) const TOKEN_FILLS_INITIAL: &str =
        "the peer's token leaves no room in an Initial packet for its frames";
    /// The key's confidentiality limit reached (RFC 9001 section 6.6).
    pub(crate) const CONFIDENTIALITY_LIMIT: &str = "this end protected as many packets under one key as the AEAD's confidentiality limit allows";
    /// RFC 9000 section 17.2's reserved bits, which must be zero.
    pub(crate) const RESERVED_BITS: &str = "a packet's reserved header bits are set";
    /// The key's integrity limit passed (RFC 9001 section 6.6).
    pub(crate) const INTEGRITY_LIMIT: &str =
        "more packets failed to open under one key than the AEAD's integrity limit allows";
    /// A Retry a server received.
    pub(crate) const RETRY_FROM_CLIENT: &str = "a client sent a Retry packet";
    /// The handshake without its transport parameters (RFC 9001 section 8.2).
    pub(crate) const PARAMETERS_MISSING: &str =
        "the peer's handshake carries no transport parameters";
    /// A frame RFC 9000 section 12.4's table 3 keeps out of the handshake's packets.
    pub(crate) const FRAME_IN_HANDSHAKE: &str =
        "an Initial or Handshake packet carries a frame of a type it may not";
    /// A peer's blocked frame for a stream it cannot send on.
    pub(crate) const BLOCKED_ON_SEND_ONLY: &str =
        "a STREAM_DATA_BLOCKED frame names a stream this end only sends on";
    /// A `MAX_STREAMS` or `STREAMS_BLOCKED` count past RFC 9000 section 4.6's bound.
    pub(crate) const STREAM_COUNT_UNREPRESENTABLE: &str =
        "a stream count is above 2^60, which no stream ID holds";
    /// `STOP_SENDING` for a stream this end does not send on.
    pub(crate) const STOP_SENDING_ON_RECEIVE_ONLY: &str =
        "a STOP_SENDING frame names a stream this end only receives on";
    /// `STOP_SENDING` for a stream not opened yet.
    pub(crate) const STOP_SENDING_UNOPENED: &str =
        "a STOP_SENDING frame names a stream of this end's it has not opened";
    /// `STOP_SENDING` past the stream limit (RFC 9000 section 4.6).
    pub(crate) const STOP_SENDING_BEYOND_LIMIT: &str =
        "a STOP_SENDING frame names a stream beyond the limit this end gave";
    /// A `NEW_TOKEN` a server received.
    pub(crate) const NEW_TOKEN_FROM_CLIENT: &str = "a client sent a NEW_TOKEN frame";
    /// RFC 9000 section 19.7's empty token.
    pub(crate) const EMPTY_TOKEN: &str = "a NEW_TOKEN frame carries an empty token";
    /// A `HANDSHAKE_DONE` a server received.
    pub(crate) const HANDSHAKE_DONE_FROM_CLIENT: &str = "a client sent a HANDSHAKE_DONE frame";
    /// A new ID where the peer chose empty ones (RFC 9000 section 19.15).
    pub(crate) const NEW_ID_WITHOUT_IDS: &str =
        "a NEW_CONNECTION_ID frame came while the peer's connection IDs are empty";
    /// An acknowledgement of a packet not sent yet.
    pub(crate) const ACK_OF_UNSENT: &str =
        "an ACK frame acknowledges a packet number this end has not sent";
    /// An acknowledgement of the number skipped to catch optimistic
    /// acknowledgements (RFC 9000 section 21.4).
    pub(crate) const ACK_OF_SKIPPED: &str =
        "an ACK frame acknowledges a packet number this end skipped and never sent";
    /// The bound of `RETIRE_CONNECTION_ID` frames waiting.
    pub(crate) const RETIREMENTS_QUEUED: &str =
        "the peer asks to retire more connection IDs than this end keeps queued to send";
    /// Stream data past RFC 9000 section 19.8's largest offset.
    pub(crate) const OFFSET_PAST_LIMIT: &str =
        "stream data runs past 2^62 - 1, the largest offset a stream has";
    /// A final size smaller than what arrived (RFC 9000 section 4.5).
    pub(crate) const FINAL_SIZE_BELOW_RECEIVED: &str =
        "a final size is below the stream's data received already";
    /// A final size that changes (RFC 9000 section 4.5).
    pub(crate) const FINAL_SIZE_CHANGED: &str =
        "a RESET_STREAM frame gives the stream another final size than the one it has";
    /// Credit for a stream this end does not send on.
    pub(crate) const MAX_STREAM_DATA_ON_RECEIVE_ONLY: &str =
        "a MAX_STREAM_DATA frame names a stream this end only receives on";
    /// Credit for a stream not opened yet.
    pub(crate) const MAX_STREAM_DATA_UNOPENED: &str =
        "a MAX_STREAM_DATA frame names a stream of this end's it has not opened";
    /// A peer's data or reset for a stream it cannot send on.
    pub(crate) const SEND_ONLY_STREAM_NAMED: &str =
        "a frame of the peer's sending names a stream this end only sends on";
    /// A peer's frame for a stream of this end's not opened yet.
    pub(crate) const UNOPENED_STREAM_NAMED: &str =
        "a frame names a stream of this end's it has not opened";
    /// A first Initial whose protection does not open.
    pub(crate) const INITIAL_UNOPENED: &str =
        "a client's first Initial did not open under its keys";
    /// RFC 9000 section 7.2's 8 bytes.
    pub(crate) const SHORT_FIRST_ID: &str =
        "a client's first destination connection ID is shorter than 8 bytes";
    /// RFC 9000 section 12.4's packet of no frame.
    pub(crate) const EMPTY_PAYLOAD: &str = "a packet carries no frame";
    /// OpenSSL made no keys for the first key update.
    pub(crate) const FIRST_UPDATE_KEYS_UNMADE: &str =
        "the keys of the first key update could not be made";
    /// OpenSSL made no keys for the next key phase.
    pub(crate) const NEXT_PHASE_KEYS_UNMADE: &str =
        "the keys of the next key phase could not be made";
    /// the machine's random source failed (REQ-QUIC-8).
    pub(crate) const NO_RANDOMNESS: &str = "this machine produced no randomness";
    /// OpenSSL laid no protection on a packet.
    pub(crate) const PROTECTION_NOT_LAID: &str = "a packet's protection could not be laid";
    /// the Initial keys of the ID a Retry gave were not made.
    pub(crate) const NO_INITIAL_KEYS_AFTER_RETRY: &str = "no Initial keys were made after a Retry";
    /// a client's Initial keys were not made.
    pub(crate) const NO_INITIAL_KEYS: &str = "no Initial keys were made";
    /// the link's TLS handshake failed, its alert the code.
    pub(crate) const LINK_HANDSHAKE_FAILED: &str = "the link's handshake failed";
}
