// SPDX-License-Identifier: Apache-2.0

//! The objects of RFC 8555 section 7.1 -- the directory, an account, an
//! order, an authorization, a challenge -- and the payloads a client sends
//! to make and change them, as JSON writes them: members in camelCase, an
//! absent optional member left out, a member this crate does not know
//! passed over (RFC 8555 section 7.1: "Clients MUST ignore fields they do
//! not understand"), an instant in RFC 3339 (section 7.1.1's `expires`).
//! RFC 9773 adds `renewalInfo` to the directory and `replaces` to an order,
//! and the profiles draft (draft-ietf-acme-profiles-00) `profiles` to the
//! directory's metadata and `profile` to an order.

use std::collections::BTreeMap;
use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::problem::Problem;
use crate::status::{AccountStatus, AuthorizationStatus, ChallengeStatus, OrderStatus};

/// The URL of a resource, as the server names it and the client requests
/// it; compared as text, exactly (RFC 8555 section 6.4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Url(String);

impl Url {
    /// The URL `text` writes.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// Its text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Url {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A challenge's token (RFC 8555 section 8.1): at least 128 bits the server
/// drew, in base64url.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Token(String);

impl fmt::Debug for Token {
    /// Its text: nothing secret, as the server shows it to whoever reads
    /// the authorization, and what it proves is bound to the account key
    /// (the key authorization).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Token").field(&self.0).finish()
    }
}

/// A token that is not base64url of at least 128 bits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a challenge's token is base64url of at least 128 bits (RFC 8555 section 8.1)")]
pub struct Unfit;

impl Token {
    /// The token `text` writes.
    ///
    /// # Errors
    ///
    /// [`Unfit`] where it is not base64url or holds less than 128 bits:
    /// the characters `=` and others outside the alphabet would change
    /// the key authorization's meaning, and a short one could be guessed.
    pub fn new(text: impl Into<String>) -> Result<Self, Unfit> {
        let text = text.into();
        match atomos_cryptography::base64::decode_url(&text) {
            Ok(bytes) if bytes.len() >= 16 => Ok(Self(text)),
            _ => Err(Unfit),
        }
    }

    /// The token of 128 bits a server drew.
    #[must_use]
    pub fn drawn(bytes: &[u8; 16]) -> Self {
        Self(atomos_cryptography::base64::encode_url(bytes))
    }

    /// Its text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Token {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// What an identifier names (RFC 8555 section 9.7.7's registry), and any
/// other type a client names, which a server refuses as
/// `unsupportedIdentifier` rather than as a malformed request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IdentifierKind {
    /// A domain name (RFC 8555 section 9.7.7).
    #[serde(rename = "dns")]
    Dns,
    /// An IP address (RFC 8738).
    #[serde(rename = "ip")]
    Ip,
    /// A device's permanent identifier (RFC 4043; device-attest-01).
    #[serde(rename = "permanent-identifier")]
    PermanentIdentifier,
    /// A hardware module's name (RFC 4108; device-attest-01).
    #[serde(rename = "hardware-module")]
    HardwareModule,
    /// Another, by its name.
    #[serde(untagged)]
    Other(String),
}

/// An identifier a certificate is for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Identifier {
    /// What it names.
    #[serde(rename = "type")]
    pub kind: IdentifierKind,
    /// The name.
    pub value: String,
}

/// A kind of challenge (RFC 8555 section 9.7.8's registry), and any other
/// a server offers, which a client passes over.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChallengeKind {
    /// HTTP (RFC 8555 section 8.3).
    Http01,
    /// DNS (RFC 8555 section 8.4).
    Dns01,
    /// TLS with ALPN (RFC 8737).
    TlsAlpn01,
    /// A device's attestation (draft-ietf-acme-device-attest-03).
    DeviceAttest01,
    /// Another, by its name.
    Other(String),
}

impl ChallengeKind {
    /// Its name, as a challenge's `type` writes it.
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::DeviceAttest01 => "device-attest-01",
            Self::Other(word) => word,
        }
    }

    /// The kind `word` names.
    #[must_use]
    pub fn read(word: &str) -> Self {
        [
            Self::Http01,
            Self::Dns01,
            Self::TlsAlpn01,
            Self::DeviceAttest01,
        ]
        .into_iter()
        .find(|kind| kind.word() == word)
        .unwrap_or_else(|| Self::Other(word.to_owned()))
    }
}

impl Serialize for ChallengeKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

impl<'de> Deserialize<'de> for ChallengeKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::read(&String::deserialize(deserializer)?))
    }
}

/// The directory (RFC 8555 section 7.1.1): where each resource is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Directory {
    /// Where a fresh nonce is asked for.
    pub new_nonce: Url,
    /// Where an account is made.
    pub new_account: Url,
    /// Where an order is placed.
    pub new_order: Url,
    /// Where an authorization is asked for ahead of an order, if the
    /// server offers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_authz: Option<Url>,
    /// Where a certificate is revoked, if the server offers it here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_cert: Option<Url>,
    /// Where an account's key is changed, if the server offers it here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_change: Option<Url>,
    /// Where renewal information is asked for (RFC 9773 section 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_info: Option<Url>,
    /// What the server says of itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Meta>,
}

/// The directory's metadata (RFC 8555 section 7.1.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    /// The terms an account agrees to, where there are any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service: Option<Url>,
    /// The server's operator's website.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<Url>,
    /// The names a CAA record names this CA by (RFC 8659).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caa_identities: Vec<String>,
    /// Whether an account is made only with an External Account Binding.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external_account_required: bool,
    /// The certificate profiles an order may name, each with its
    /// description (draft-ietf-acme-profiles-00 section 3).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, String>,
}

/// An account (RFC 8555 section 7.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// Its state.
    pub status: AccountStatus,
    /// Its contacts, `mailto:` URLs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contact: Vec<String>,
    /// Whether it agreed to the terms of service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service_agreed: Option<bool>,
    /// Where its orders are listed. A server that offers no list names
    /// none (Let's Encrypt's Boulder names none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orders: Option<Url>,
}

/// The payload that makes an account, or finds the one of its key (RFC 8555
/// section 7.3).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccount {
    /// Its contacts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contact: Vec<String>,
    /// Whether it agrees to the terms of service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service_agreed: Option<bool>,
    /// Whether only an account that exists is to be found, none made.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub only_return_existing: bool,
    /// Its binding to an account outside ACME (RFC 8555 section 7.3.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_account_binding: Option<atomos_cryptography::jose::Jws>,
}

/// A change of an account (RFC 8555 sections 7.3.2 and 7.3.6): its
/// contacts, or its deactivation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountUpdate {
    /// Its new contacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<Vec<String>>,
    /// `deactivated`, to end it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AccountStatus>,
}

/// The payload that places an order (RFC 8555 section 7.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewOrder {
    /// What the certificate is to name.
    pub identifiers: Vec<Identifier>,
    /// When the certificate is to begin.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "instant")]
    pub not_before: Option<Timestamp>,
    /// When the certificate is to end.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "instant")]
    pub not_after: Option<Timestamp>,
    /// The certificate this order's replaces, by its identifier (RFC 9773
    /// section 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    /// The profile the certificate is issued under
    /// (draft-ietf-acme-profiles-00 section 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// An order (RFC 8555 section 7.1.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Order {
    /// Its state.
    pub status: OrderStatus,
    /// When it ends, if it has not been issued by then.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "instant")]
    pub expires: Option<Timestamp>,
    /// What the certificate is to name.
    pub identifiers: Vec<Identifier>,
    /// When the certificate is to begin.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "instant")]
    pub not_before: Option<Timestamp>,
    /// When the certificate is to end.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "instant")]
    pub not_after: Option<Timestamp>,
    /// Why it is invalid, where it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Problem>,
    /// Its authorizations, one for each identifier.
    pub authorizations: Vec<Url>,
    /// Where it is finalized.
    pub finalize: Url,
    /// Its certificate, once issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Url>,
    /// The certificate it replaces (RFC 9773 section 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    /// The profile it is issued under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// An authorization (RFC 8555 section 7.1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Authorization {
    /// What it authorizes.
    pub identifier: Identifier,
    /// Its state.
    pub status: AuthorizationStatus,
    /// When it ends.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "instant")]
    pub expires: Option<Timestamp>,
    /// The challenges any one of which proves it.
    pub challenges: Vec<Challenge>,
    /// Whether it was asked for a wildcard name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wildcard: Option<bool>,
}

/// A change of an authorization: `deactivated`, to end it (RFC 8555
/// section 7.5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationUpdate {
    /// The state asked for.
    pub status: AuthorizationStatus,
}

/// A challenge (RFC 8555 section 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Challenge {
    /// Its kind.
    #[serde(rename = "type")]
    pub kind: ChallengeKind,
    /// Where it is answered.
    pub url: Url,
    /// Its state.
    pub status: ChallengeStatus,
    /// When it was validated.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "instant")]
    pub validated: Option<Timestamp>,
    /// Why its validation failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Problem>,
    /// Its token. Every kind of RFC 8555, RFC 8737 and device-attest-01
    /// has one; another kind may not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<Token>,
}

/// The payload that finalizes an order (RFC 8555 section 7.4): its
/// certificate signing request, PKCS #10 in DER, in base64url.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finalize {
    /// The request.
    pub csr: String,
}

/// The payload that answers a `device-attest-01` challenge
/// (draft-ietf-acme-device-attest-03 section 5): the attestation object,
/// CBOR, in base64url.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationAnswer {
    /// The attestation object.
    pub att_obj: String,
}

/// An instant as RFC 3339 writes it, for serde's `with`.
pub(crate) mod instant {
    use jiff::Timestamp;
    use serde::{Deserialize, Deserializer, Serializer};

    /// `instant`, written in RFC 3339 at UTC.
    #[expect(
        clippy::ref_option,
        reason = "serde's `with` hands the field over by reference"
    )]
    pub(crate) fn serialize<S: Serializer>(
        instant: &Option<Timestamp>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match instant {
            Some(instant) => serializer.collect_str(instant),
            None => serializer.serialize_none(),
        }
    }

    /// An instant RFC 3339 writes, read by the one reader of a date-time
    /// another writes (roadmap M3.422) and held at jiff's last instant past
    /// it; another text refused by its kind, never by the reader's refusal,
    /// which says where in it (C-SECRET-1).
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Timestamp>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| {
                atomos_timestamp::read(&text)
                    .map(atomos_timestamp::DateTime::timestamp)
                    .map_err(|_| {
                        serde::de::Error::invalid_value(
                            serde::de::Unexpected::Str(&text),
                            &"an instant RFC 3339 writes",
                        )
                    })
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Account, ChallengeKind, Directory, Identifier, IdentifierKind, NewOrder, Order, Token,
        Unfit, Url,
    };
    use crate::json::{read, write};
    use crate::status::{AccountStatus, OrderStatus};

    /// Verifies: REQ-ACME-20. Technique: partition. Oracle: specification.
    #[test]
    fn rfc_8555_s_directory_example_is_read_with_its_metadata() {
        // RFC 8555 section 7.1.1's example, with RFC 9773's renewalInfo and
        // a profile.
        let directory: Directory = read(
            "a directory",
            r#"{
              "newNonce": "https://example.com/acme/new-nonce",
              "newAccount": "https://example.com/acme/new-account",
              "newOrder": "https://example.com/acme/new-order",
              "newAuthz": "https://example.com/acme/new-authz",
              "revokeCert": "https://example.com/acme/revoke-cert",
              "keyChange": "https://example.com/acme/key-change",
              "renewalInfo": "https://example.com/acme/renewal-info",
              "meta": {
                "termsOfService": "https://example.com/acme/terms/2017-5-30",
                "website": "https://www.example.com/",
                "caaIdentities": ["example.com"],
                "externalAccountRequired": false,
                "profiles": {"tlsserver": "the default"}
              }
            }"#,
        )
        .expect("the example");
        assert_eq!(
            directory.new_order,
            Url::new("https://example.com/acme/new-order")
        );
        let meta = directory.meta.clone().expect("its meta");
        assert_eq!(meta.caa_identities, ["example.com"]);
        assert_eq!(
            meta.profiles.get("tlsserver").map(String::as_str),
            Some("the default")
        );
        assert_eq!(
            read::<Directory>(
                "a directory",
                std::str::from_utf8(&write(&directory)).expect("UTF-8")
            ),
            Ok(directory)
        );
    }

    /// Verifies: REQ-ACME-11. Technique: partition. Oracle: specification.
    #[test]
    fn rfc_8555_s_order_example_is_read_and_a_member_it_does_not_know_passed_over() {
        // RFC 8555 section 7.1.3's example, with a member of no standard.
        let order: Order = read(
            "an order",
            r#"{
              "status": "valid",
              "expires": "2016-01-20T14:09:07.99Z",
              "identifiers": [
                { "type": "dns", "value": "www.example.org" },
                { "type": "dns", "value": "example.org" }
              ],
              "notBefore": "2016-01-01T00:00:00Z",
              "notAfter": "2016-01-08T00:00:00Z",
              "authorizations": [
                "https://example.com/acme/authz/PAniVnsZcis",
                "https://example.com/acme/authz/r4HqLzrSrpI"
              ],
              "finalize": "https://example.com/acme/order/TOlocE8rfgo/finalize",
              "certificate": "https://example.com/acme/cert/mAt3xBGaobw",
              "unknownMember": [1, 2]
            }"#,
        )
        .expect("the example");
        assert_eq!(order.status, OrderStatus::Valid);
        assert_eq!(
            order.expires.map(|instant| instant.to_string()),
            Some("2016-01-20T14:09:07.99Z".to_owned())
        );
        assert_eq!(order.identifiers.len(), 2);
        let again: Order = read(
            "an order",
            std::str::from_utf8(&write(&order)).expect("UTF-8"),
        )
        .expect("again");
        assert_eq!(again, order);
        let refused = read::<NewOrder>(
            "an order",
            r#"{"identifiers": [], "notBefore": "yesterday"}"#,
        )
        .expect_err("no instant");
        assert_eq!(refused.at.column(), 45);
    }

    /// An order whose `expires` is the end of 9999, which producers write
    /// for "never", is read, held at jiff's last instant, where jiff's own
    /// parser refused it and the order went unread. Verifies:
    /// REQ-FORMAT-310. Technique: boundary (the last second RFC 3339
    /// writes). Oracle: specification (RFC 3339 section 5.6, decision
    /// 0107's amendment of 2027-01-01).
    #[test]
    fn an_order_that_expires_at_the_end_of_9999_is_read_as_jiff_s_last_instant() {
        let order: Order = read(
            "an order",
            r#"{
              "status": "pending",
              "expires": "9999-12-31T23:59:59Z",
              "identifiers": [{ "type": "dns", "value": "example.org" }],
              "authorizations": [],
              "finalize": "https://example.com/acme/order/TOlocE8rfgo/finalize"
            }"#,
        )
        .expect("an order of the end of 9999");
        assert_eq!(order.expires, Some(jiff::Timestamp::MAX));
    }

    /// Verifies: REQ-ACME-10. Technique: partition. Oracle: specification.
    #[test]
    fn an_account_without_a_list_of_orders_is_read() {
        let account: Account = read(
            "an account",
            r#"{"status": "valid", "contact": ["mailto:a@example.org"]}"#,
        )
        .expect("an account");
        assert_eq!(account.status, AccountStatus::Valid);
        assert_eq!(account.orders, None);
    }

    /// Verifies: REQ-ACME-16. Technique: partition. Oracle: specification.
    #[test]
    fn identifier_and_challenge_kinds_are_written_by_their_registered_names() {
        for (kind, word) in [
            (IdentifierKind::Dns, "dns"),
            (IdentifierKind::Ip, "ip"),
            (IdentifierKind::PermanentIdentifier, "permanent-identifier"),
            (IdentifierKind::HardwareModule, "hardware-module"),
        ] {
            let identifier = Identifier {
                kind,
                value: "x".to_owned(),
            };
            let text = String::from_utf8(write(&identifier)).expect("UTF-8");
            assert_eq!(text, format!("{{\"type\":\"{word}\",\"value\":\"x\"}}"));
            assert_eq!(read::<Identifier>("an identifier", &text), Ok(identifier));
        }
        for word in [
            "http-01",
            "dns-01",
            "tls-alpn-01",
            "device-attest-01",
            "dns-account-01",
        ] {
            let kind = ChallengeKind::read(word);
            assert_eq!(kind.word(), word);
            assert_eq!(write(&kind), format!("\"{word}\"").into_bytes());
        }
        assert_eq!(
            ChallengeKind::read("dns-account-01"),
            ChallengeKind::Other("dns-account-01".to_owned())
        );
    }

    /// Verifies: REQ-ACME-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_token_holds_at_least_128_bits_of_base64url() {
        // 16 bytes are 22 characters; 15 are 20.
        assert!(Token::new("A".repeat(22)).is_ok());
        assert_eq!(Token::new("A".repeat(20)), Err(Unfit));
        assert_eq!(Token::new(format!("{}=", "A".repeat(22))), Err(Unfit));
        assert!(read::<Token>("a token", "\"AAAA\"").is_err());
        assert_eq!(
            format!("{:?}", Token::new("A".repeat(22)).expect("a token")),
            format!("Token({:?})", "A".repeat(22))
        );
    }
}
