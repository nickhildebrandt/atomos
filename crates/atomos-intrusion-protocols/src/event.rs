// SPDX-License-Identifier: Apache-2.0

//! What the application layer saw that a reader of the protocol would not
//! agree on, could not read, or was not let read: each one event, typed,
//! never a silent refusal (roadmap M5.258). A peer that writes what two
//! readers read apart is how one message is hidden inside another, so
//! every such reading is said, and the reading goes on as the server it
//! is sent to would read it.

use atomos_http::observer::Ambiguity;

use crate::Direction;

/// An event with where it was seen: the transaction and the direction of
/// the bytes that made it, as an [`crate::buffer::Inspected`] buffer has
/// them -- what ties a smuggled request to its exchange, and a rule's
/// `flow:to_server` to the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Noted {
    /// The transaction: an HTTP exchange's number, a DNS message's order
    /// in its flow, 0 for a TLS handshake and for what a flow's first
    /// bytes made seen.
    pub transaction: u64,
    /// Which way the bytes went.
    pub direction: Direction,
    /// What was seen.
    pub event: Event,
}

/// One thing the application layer saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The flow's budget had no more memory or work: the direction is
    /// read no further.
    Exhausted,
    /// The two directions began as two different protocols.
    ProtocolsDisagree,
    /// An HTTP message read so that another reader would read it apart.
    Http(Ambiguity),
    /// An HTTP body's content coding did not decode whole, though its
    /// bytes came whole, or it names more codings than are decoded: what
    /// decoded is kept, or the body as it came.
    HttpBodyUndecoded,
    /// An HTTP body longer than its bound, or one that decoded to more
    /// than its bound: its first bytes are kept.
    HttpBodyCut,
    /// A content coding the observer does not decode (`br`, `zstd`, an
    /// unknown one): the body is kept as it came.
    HttpCodingUnknown,
    /// A DNS message that does not read.
    DnsMalformed,
    /// A DNS message with a bit set that RFC 1035 reserves.
    DnsReservedBit,
    /// SSL 2.0's hello, which no current peer sends.
    TlsVersion2Hello,
    /// A record of a content type TLS does not have.
    TlsRecordType,
    /// A record whose version's first byte is not 3.
    TlsRecordVersion,
    /// A record longer than TLS allows.
    TlsRecordLength,
    /// Application data before the handshake ended.
    TlsDataBeforeHandshake,
    /// A heartbeat before the handshake ended.
    TlsHeartbeatInClear,
    /// A handshake message longer than its bound.
    TlsMessageLength,
    /// A hello that does not read.
    TlsHelloMalformed,
    /// A hello with one extension's type twice.
    TlsExtensionRepeated,
    /// A server name extension that does not read.
    TlsServerNameMalformed,
    /// A certificate message or certificate that does not read.
    TlsCertificateMalformed,
    /// A chain of more certificates than its bound: the first are read.
    TlsCertificatesMany,
}

impl Event {
    /// Its name, as the engine's events and the journal write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Exhausted => "exhausted",
            Self::ProtocolsDisagree => "protocols_disagree",
            Self::Http(ambiguity) => ambiguity.word(),
            Self::HttpBodyUndecoded => "http_body_undecoded",
            Self::HttpBodyCut => "http_body_cut",
            Self::HttpCodingUnknown => "http_coding_unknown",
            Self::DnsMalformed => "dns_malformed",
            Self::DnsReservedBit => "dns_reserved_bit",
            Self::TlsVersion2Hello => "tls_version_2_hello",
            Self::TlsRecordType => "tls_record_type",
            Self::TlsRecordVersion => "tls_record_version",
            Self::TlsRecordLength => "tls_record_length",
            Self::TlsDataBeforeHandshake => "tls_data_before_handshake",
            Self::TlsHeartbeatInClear => "tls_heartbeat_in_clear",
            Self::TlsMessageLength => "tls_message_length",
            Self::TlsHelloMalformed => "tls_hello_malformed",
            Self::TlsExtensionRepeated => "tls_extension_repeated",
            Self::TlsServerNameMalformed => "tls_server_name_malformed",
            Self::TlsCertificateMalformed => "tls_certificate_malformed",
            Self::TlsCertificatesMany => "tls_certificates_many",
        }
    }
}
