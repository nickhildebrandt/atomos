// SPDX-License-Identifier: Apache-2.0

//! ACME Renewal Information (RFC 9773): the window a CA suggests a
//! certificate be renewed in, asked for at `{renewalInfo}/{certID}`, and
//! the identifier of a certificate both ends name it by -- in that URL and
//! in a new order's `replaces`.
//!
//! The server answers with the window its caller decides
//! ([`crate::server::Authority::renewal_information`]); the client renews
//! at a time drawn uniformly from it (RFC 9773 section 4.2), asking again
//! when `Retry-After` says.

use std::fmt;

use atomos_cryptography::base64::{decode_url, encode_url};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::json::{self, Malformed};
use crate::resource::Url;

/// A certificate's identifier (RFC 9773 section 4.1): the key identifier
/// of its Authority Key Identifier extension and its serial number's DER
/// content octets, each in base64url, joined by a full stop.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CertificateIdentifier {
    key_identifier: Vec<u8>,
    serial: Vec<u8>,
}

/// Its text, as both ends write it: a key identifier names a public key,
/// and is no secret, but C-SECRET-1 reads its name as one's.
impl fmt::Debug for CertificateIdentifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("CertificateIdentifier")
            .field(&self.to_string())
            .finish()
    }
}

/// Text that is no certificate identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a certificate's identifier is two parts of base64url, neither empty, joined by a full stop (RFC 9773 section 4.1)"
)]
pub struct Unidentified;

impl CertificateIdentifier {
    /// The identifier of the certificate whose authority key identifier is
    /// `key_identifier` and whose serial number's DER content octets --
    /// with the leading zero a positive number whose high bit is set takes
    /// -- are `serial`.
    #[must_use]
    pub fn new(key_identifier: &[u8], serial: &[u8]) -> Self {
        Self {
            key_identifier: key_identifier.to_vec(),
            serial: serial.to_vec(),
        }
    }

    /// The identifier `text` writes.
    ///
    /// # Errors
    ///
    /// [`Unidentified`], where it is none.
    pub fn read(text: &str) -> Result<Self, Unidentified> {
        let (key_identifier, serial) = text.split_once('.').ok_or(Unidentified)?;
        let key_identifier = decode_url(key_identifier).map_err(|_| Unidentified)?;
        let serial = decode_url(serial).map_err(|_| Unidentified)?;
        if key_identifier.is_empty() || serial.is_empty() {
            return Err(Unidentified);
        }
        Ok(Self::new(&key_identifier, &serial))
    }

    /// The authority key identifier.
    #[must_use]
    pub fn key_identifier(&self) -> &[u8] {
        &self.key_identifier
    }

    /// The serial number's DER content octets.
    #[must_use]
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    /// The URL its renewal information is asked for at: the directory's
    /// `renewalInfo`, a slash, and the identifier (RFC 9773 section 4.1).
    #[must_use]
    pub fn url(&self, renewal_info: &Url) -> Url {
        Url::new(format!(
            "{}/{self}",
            renewal_info.as_str().trim_end_matches('/')
        ))
    }
}

impl fmt::Display for CertificateIdentifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}.{}",
            encode_url(&self.key_identifier),
            encode_url(&self.serial)
        )
    }
}

/// A window of time (RFC 9773 section 4.2): its start, and an end after
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Window {
    /// When it starts.
    #[serde(serialize_with = "instant")]
    start: Timestamp,
    /// When it ends.
    #[serde(serialize_with = "instant")]
    end: Timestamp,
}

/// A window whose end is not after its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a window's end is after its start (RFC 9773 section 4.2)")]
pub struct Backwards;

impl Window {
    /// The window from `start` to `end`.
    ///
    /// # Errors
    ///
    /// [`Backwards`], where `end` is not after `start`.
    pub fn new(start: Timestamp, end: Timestamp) -> Result<Self, Backwards> {
        if end > start {
            Ok(Self { start, end })
        } else {
            Err(Backwards)
        }
    }

    /// When it starts.
    #[must_use]
    pub const fn start(&self) -> Timestamp {
        self.start
    }

    /// When it ends.
    #[must_use]
    pub const fn end(&self) -> Timestamp {
        self.end
    }

    /// The instant `draw` picks in it, uniformly when `draw` is uniform:
    /// whole seconds from its start, short of its end (RFC 9773 section
    /// 4.2: "select a uniform random time within the suggested window").
    #[must_use]
    pub fn pick(&self, draw: u64) -> Timestamp {
        let span = self.end.duration_since(self.start).as_secs().max(1);
        // Below `span`, a positive i64, so it is one too.
        let offset = i64::try_from(draw % span.unsigned_abs()).unwrap_or_default();
        self.start
            .checked_add(jiff::SignedDuration::from_secs(offset))
            .unwrap_or(self.start)
    }
}

/// `instant` written in RFC 3339, for serde.
fn instant<S: serde::Serializer>(instant: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(instant)
}

impl<'de> Deserialize<'de> for Window {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Written {
            start: String,
            end: String,
        }
        // An instant read by the one reader of a date-time another writes
        // (roadmap M3.422), held at jiff's last instant past it; one refused
        // is said by its kind, never by the reader's refusal (C-SECRET-1).
        let instant = |text: &str| {
            atomos_timestamp::read(text)
                .map(atomos_timestamp::DateTime::timestamp)
                .map_err(|_| {
                    serde::de::Error::invalid_value(
                        serde::de::Unexpected::Str(text),
                        &"an instant RFC 3339 writes",
                    )
                })
        };
        let written = Written::deserialize(deserializer)?;
        let start = instant(&written.start)?;
        let end = instant(&written.end)?;
        Self::new(start, end).map_err(serde::de::Error::custom)
    }
}

/// A certificate's renewal information (RFC 9773 section 4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewalInformation {
    /// The window the CA suggests it be renewed in.
    pub suggested_window: Window,
    /// Where a person reads why, if the CA says.
    #[serde(
        rename = "explanationURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub explanation_url: Option<Url>,
}

impl RenewalInformation {
    /// The renewal information `bytes` writes.
    ///
    /// # Errors
    ///
    /// [`Malformed`], where it is none, or its window runs backwards.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        json::read_bytes("renewal information", bytes)
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use proptest::prelude::*;

    use super::{Backwards, CertificateIdentifier, RenewalInformation, Unidentified, Window};
    use crate::resource::Url;

    /// Verifies: REQ-ACME-17. Technique: partition. Oracle: specification.
    #[test]
    fn rfc_9773_s_example_identifier_is_written_and_read() {
        // RFC 9773 section 4.1's example: the key identifier
        // 69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4 and
        // the serial 00:87:65:43:21.
        let identifier = CertificateIdentifier::new(
            &[
                0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0,
                0xae, 0x2c, 0xde, 0x01, 0xc8, 0xd4,
            ],
            &[0x00, 0x87, 0x65, 0x43, 0x21],
        );
        assert_eq!(
            identifier.to_string(),
            "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
        );
        assert_eq!(
            format!("{identifier:?}"),
            r#"CertificateIdentifier("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")"#
        );
        assert_eq!(
            CertificateIdentifier::read("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"),
            Ok(identifier.clone())
        );
        assert_eq!(identifier.serial(), [0x00, 0x87, 0x65, 0x43, 0x21]);
        assert_eq!(identifier.key_identifier().len(), 20);
        assert_eq!(
            identifier.url(&Url::new("https://ca.example/acme/renewal-info/")),
            Url::new("https://ca.example/acme/renewal-info/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
        );
        for refused in [
            "aYhba4dGQEHhs3uEe6CuLN4ByNQ",
            ".AIdlQyE",
            "aYhb.",
            "aY=.AIdlQyE",
            "aYhb.AIdl+yE",
        ] {
            assert_eq!(
                CertificateIdentifier::read(refused),
                Err(Unidentified),
                "{refused}"
            );
        }
    }

    /// Verifies: REQ-ACME-17. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn rfc_9773_s_example_window_is_read_and_a_backward_one_refused() {
        // RFC 9773 section 4.2's example.
        let information = RenewalInformation::read(
            br#"{
              "suggestedWindow": {
                "start": "2025-01-02T04:00:00Z",
                "end": "2025-01-03T04:00:00Z"
              },
              "explanationURL": "https://acme.example.com/docs/ari"
            }"#,
        )
        .expect("the example");
        let window = information.suggested_window;
        assert_eq!(window.start().to_string(), "2025-01-02T04:00:00Z");
        assert_eq!(window.end().to_string(), "2025-01-03T04:00:00Z");
        assert_eq!(
            information.explanation_url,
            Some(Url::new("https://acme.example.com/docs/ari"))
        );
        let again = RenewalInformation::read(&crate::json::write(&information)).expect("again");
        assert_eq!(again, information);
        let refused = RenewalInformation::read(
            br#"{"suggestedWindow": {"start": "2025-01-03T04:00:00Z", "end": "2025-01-03T04:00:00Z"}}"#,
        )
        .expect_err("backwards");
        assert_eq!(
            refused.why,
            "a window's end is after its start (RFC 9773 section 4.2)"
        );
        assert!(
            RenewalInformation::read(
                br#"{"suggestedWindow": {"start": "soon", "end": "2025-01-03T04:00:00Z"}}"#
            )
            .is_err()
        );
        assert!(
            RenewalInformation::read(
                br#"{"suggestedWindow": {"start": "2025-01-03T04:00:00Z", "end": "later"}}"#
            )
            .is_err()
        );
        let start: Timestamp = "2025-01-02T04:00:00Z".parse().expect("an instant");
        assert_eq!(Window::new(start, start), Err(Backwards));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-ACME-17. Technique: property. Oracle: invariant.
        #[test]
        fn a_pick_lies_in_its_window(
            start in 0_i64..4_000_000_000,
            length in 1_i64..10_000_000,
            draw in any::<u64>(),
        ) {
            let window = Window::new(
                Timestamp::from_second(start).expect("an instant"),
                Timestamp::from_second(start + length).expect("an instant"),
            ).expect("a window");
            let picked = window.pick(draw);
            prop_assert!(picked >= window.start() && picked < window.end());
            prop_assert_eq!(window.pick(0), window.start());
        }
    }
}
