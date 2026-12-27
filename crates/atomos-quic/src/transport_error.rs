// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/transport_error.rs), under the MIT licence
// or the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records.

//! The transport's errors (RFC 9000 section 20.1): the code a connection is
//! closed with when a peer breaks the protocol, the frame that broke it and
//! a reason for a person, each code with its constructor.

use std::fmt;

use bytes::{Buf, BufMut};

use crate::{
    coding::{self, ReadCoded, WriteCoded},
    frame,
};

/// A peer's breach of the protocol, as a connection is closed for it: its
/// code, the frame that broke it and a reason for a person.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", message(*code, *frame, reason))]
pub struct Error {
    /// What was broken, as RFC 9000 section 20.1 names it.
    pub code: Code,
    /// The type of the frame that broke it, where a frame did.
    pub frame: Option<frame::FrameType>,
    /// What was broken, for a person.
    pub reason: String,
}

/// The error's text: its code's, the frame's type where one broke the
/// protocol, and the reason where there is one.
fn message(code: Code, frame: Option<frame::FrameType>, reason: &str) -> String {
    let frame = frame.map_or_else(String::new, |frame| format!(" in {frame}"));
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

    /// The TLS alert of a code of a failed handshake, where it is one.
    fn alert(self) -> Option<u8> {
        if (0x100..0x200).contains(&self.0) {
            Some(self.0.to_le_bytes()[0])
        } else {
            None
        }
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

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.word(), self.alert()) {
            (Some(word), _) => f.write_str(word),
            (None, Some(alert)) => write!(f, "Code::crypto({alert:02x})"),
            (None, None) => write!(f, "Code({:x})", self.0),
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.description(), self.alert()) {
            (Some(description), _) => f.write_str(description),
            // The transport is abstract over the handshake, so the alert's
            // own words are not known here.
            (None, Some(alert)) => {
                write!(f, "the cryptographic handshake failed: error {alert}")
            }
            (None, None) => f.write_str("unknown error"),
        }
    }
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
    NO_ERROR(0x0) "the connection is being closed abruptly in the absence of any error";
    INTERNAL_ERROR(0x1) "the endpoint encountered an internal error and cannot continue with the connection";
    CONNECTION_REFUSED(0x2) "the server refused to accept a new connection";
    FLOW_CONTROL_ERROR(0x3) "received more data than permitted in advertised data limits";
    STREAM_LIMIT_ERROR(0x4) "received a frame for a stream identifier that exceeded advertised the stream limit for the corresponding stream type";
    STREAM_STATE_ERROR(0x5) "received a frame for a stream that was not in a state that permitted that frame";
    FINAL_SIZE_ERROR(0x6) "received a STREAM frame or a RESET_STREAM frame containing a different final size to the one already established";
    FRAME_ENCODING_ERROR(0x7) "received a frame that was badly formatted";
    TRANSPORT_PARAMETER_ERROR(0x8) "received transport parameters that were badly formatted, included an invalid value, was absent even though it is mandatory, was present though it is forbidden, or is otherwise in error";
    CONNECTION_ID_LIMIT_ERROR(0x9) "the number of connection IDs provided by the peer exceeds the advertised active_connection_id_limit";
    PROTOCOL_VIOLATION(0xA) "detected an error with protocol compliance that was not covered by more specific error codes";
    INVALID_TOKEN(0xB) "received an invalid Retry Token in a client Initial";
    APPLICATION_ERROR(0xC) "the application or application protocol caused the connection to be closed during the handshake";
    CRYPTO_BUFFER_EXCEEDED(0xD) "received more data in CRYPTO frames than can be buffered";
    KEY_UPDATE_ERROR(0xE) "key update error";
    AEAD_LIMIT_REACHED(0xF) "the endpoint has reached the confidentiality or integrity limit for the AEAD algorithm";
    NO_VIABLE_PATH(0x10) "no viable network path exists";
}
