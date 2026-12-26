// SPDX-License-Identifier: Apache-2.0

//! `device-attest-01`'s attestation object (draft-ietf-acme-device-attest-03
//! section 5, the revision this module implements): a WebAuthn attestation
//! object (WebAuthn Level 3 section 6.5) of the `tpm` statement format
//! (section 8.3), read and written by the workspace's one CBOR codec
//! (decision 0322).
//!
//! The object is a map of `fmt`, `attStmt` and, where the authenticator
//! writes one, `authData`. The `tpm` statement holds `ver` ("2.0"), `alg`
//! (the COSE algorithm the attestation key signed with), `x5c` (the
//! attestation key's certificate, then its chain), `sig` (the signature
//! over `certInfo`), `certInfo` (the `TPMS_ATTEST` of `TPM2_Certify`, which
//! certifies the key the certificate is to be for) and `pubArea` (that
//! key's `TPMT_PUBLIC`). The qualifying data `TPM2_Certify` signs is the
//! SHA-256 of the challenge's key authorization
//! ([`crate::key::KeyAuthorization::digest`]), which binds the attestation
//! to the challenge's token and the account key.
//!
//! atomos's devices add one member of their own, `atomosQuote`: the
//! `TPMS_ATTEST` of `TPM2_Quote` over the boot's PCRs (`quoted`) and its
//! signature (`signature`, a `TPMT_SIGNATURE`) by the same attestation key,
//! over the same qualifying data -- the fresh quote the CA issues and
//! renews against (Q-485; research enrolment-state-of-the-art.md section
//! 4.4: "an extension both ends own"). A foreign authenticator writes none.
//!
//! What is read is any well-formed CBOR of definite length, as a foreign
//! authenticator writes it; what atomos writes is in RFC 8949's
//! deterministic form. The reader judges the object's form alone: whether
//! the attestation holds -- the attestation key's chain, its credential
//! activation, the certified key, the quote -- is the CA's to judge, on
//! the TPM's verifier (roadmap M18.7).

use atomos_cbor::{Admission, Form, Map, Value};

/// The most bytes an attestation object may take: a chain of three
/// certificates of a few kilobytes each, with room.
pub const LENGTH: usize = 1 << 16;

/// The statement format this module reads, WebAuthn's for a TPM.
const FORMAT: &str = "tpm";

/// The TPM 2.0 statement's version.
const VERSION: &str = "2.0";

/// A device's attestation object, of the `tpm` format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationObject {
    /// The statement.
    pub statement: Statement,
    /// The authenticator data, where the authenticator wrote some.
    pub authenticator_data: Option<Vec<u8>>,
}

/// A `tpm` attestation statement (WebAuthn Level 3 section 8.3), with
/// atomos's quote where a device of atomos's wrote one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The COSE algorithm the attestation key signed with (`alg`).
    pub algorithm: i64,
    /// The attestation key's certificate, then its chain, each DER (`x5c`).
    pub certificates: Vec<Vec<u8>>,
    /// The attestation key's signature over `certify_info` (`sig`).
    pub signature: Vec<u8>,
    /// `TPM2_Certify`'s `TPMS_ATTEST` (`certInfo`).
    pub certify_info: Vec<u8>,
    /// The certified key's `TPMT_PUBLIC` (`pubArea`).
    pub public_area: Vec<u8>,
    /// atomos's quote of the boot's PCRs (`atomosQuote`).
    pub quote: Option<Quote>,
}

/// A TPM's quote, by the attestation key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    /// `TPM2_Quote`'s `TPMS_ATTEST`.
    pub quoted: Vec<u8>,
    /// Its `TPMT_SIGNATURE`.
    pub signature: Vec<u8>,
}

/// Why bytes are no attestation object of the `tpm` format.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// They are no CBOR the reader admits.
    #[error("the attestation object is no CBOR it admits")]
    Cbor(#[source] atomos_cbor::Error),
    /// A member is of another type than its definition's.
    #[error("`{0}` is not of its type")]
    Type(&'static str),
    /// A member the object must hold is missing.
    #[error("`{0}` is missing")]
    Missing(&'static str),
    /// A member no definition of the object holds.
    #[error("`{0}` is no member of a `tpm` attestation")]
    Unknown(String),
    /// The statement's format is not `tpm`.
    #[error("the statement's format `{0}` is not tpm")]
    Format(String),
    /// The TPM statement's version is not "2.0".
    #[error("the TPM statement's version `{0}` is not 2.0")]
    Version(String),
}

/// What the reader admits: maps in maps in a list of byte strings, no tag
/// and no float, at most [`LENGTH`] bytes, in any serialisation.
const ADMISSION: Admission<'static> = Admission {
    depth: 4,
    length: LENGTH,
    tags: &[],
    floats: false,
    form: None,
};

/// The attestation object `input` holds.
///
/// # Errors
///
/// [`Refusal`], naming the first rule broken.
pub fn read(input: &[u8]) -> Result<AttestationObject, Refusal> {
    let decoded = atomos_cbor::read(input, &ADMISSION).map_err(Refusal::Cbor)?;
    let object = map(&decoded.value, "the attestation object")?;
    known(object, &["fmt", "attStmt", "authData"])?;
    let format = text(member(object, "fmt")?, "fmt")?;
    if format != FORMAT {
        return Err(Refusal::Format(format.to_owned()));
    }
    let authenticator_data = object
        .get(&key("authData"))
        .map(|value| bytes(value, "authData"))
        .transpose()?;
    let statement = map(member(object, "attStmt")?, "attStmt")?;
    known(
        statement,
        &[
            "ver",
            "alg",
            "x5c",
            "sig",
            "certInfo",
            "pubArea",
            "atomosQuote",
        ],
    )?;
    let version = text(member(statement, "ver")?, "ver")?;
    if version != VERSION {
        return Err(Refusal::Version(version.to_owned()));
    }
    let algorithm = member(statement, "alg")?
        .as_integer()
        .and_then(|integer| i64::try_from(integer.value()).ok())
        .ok_or(Refusal::Type("alg"))?;
    let certificates = member(statement, "x5c")?
        .as_array()
        .filter(|chain| !chain.is_empty())
        .ok_or(Refusal::Type("x5c"))?
        .iter()
        .map(|certificate| bytes(certificate, "x5c"))
        .collect::<Result<_, _>>()?;
    let quote = statement
        .get(&key("atomosQuote"))
        .map(|value| {
            let quote = map(value, "atomosQuote")?;
            known(quote, &["quoted", "signature"])?;
            Ok(Quote {
                quoted: bytes(member(quote, "quoted")?, "quoted")?,
                signature: bytes(member(quote, "signature")?, "signature")?,
            })
        })
        .transpose()?;
    Ok(AttestationObject {
        statement: Statement {
            algorithm,
            certificates,
            signature: bytes(member(statement, "sig")?, "sig")?,
            certify_info: bytes(member(statement, "certInfo")?, "certInfo")?,
            public_area: bytes(member(statement, "pubArea")?, "pubArea")?,
            quote,
        },
        authenticator_data,
    })
}

/// `object` written in RFC 8949's deterministic form: what a device of
/// atomos's sends, base64url'd into `attObj`.
#[must_use]
pub fn write(object: &AttestationObject) -> Vec<u8> {
    let statement = &object.statement;
    let mut written = Map::new();
    let put = |map: &mut Map, name: &str, value: Value| {
        map.insert(key(name), value);
    };
    let mut inner = Map::new();
    put(&mut inner, "ver", Value::Text(VERSION.to_owned()));
    put(&mut inner, "alg", Value::from(statement.algorithm));
    put(
        &mut inner,
        "x5c",
        Value::Array(
            statement
                .certificates
                .iter()
                .map(|certificate| Value::from(certificate.clone()))
                .collect(),
        ),
    );
    put(&mut inner, "sig", Value::from(statement.signature.clone()));
    put(
        &mut inner,
        "certInfo",
        Value::from(statement.certify_info.clone()),
    );
    put(
        &mut inner,
        "pubArea",
        Value::from(statement.public_area.clone()),
    );
    if let Some(quote) = &statement.quote {
        let mut quoted = Map::new();
        put(&mut quoted, "quoted", Value::from(quote.quoted.clone()));
        put(
            &mut quoted,
            "signature",
            Value::from(quote.signature.clone()),
        );
        put(&mut inner, "atomosQuote", Value::Map(quoted));
    }
    put(&mut written, "fmt", Value::Text(FORMAT.to_owned()));
    put(&mut written, "attStmt", Value::Map(inner));
    if let Some(data) = &object.authenticator_data {
        put(&mut written, "authData", Value::from(data.clone()));
    }
    // atomos-cbor writes every value in the deterministic form: only the
    // CTAP2 form refuses one, one with a tag. So nothing falls to the
    // default.
    atomos_cbor::write(&Value::Map(written), Form::Deterministic).unwrap_or_default()
}

/// A text key.
fn key(name: &str) -> Value {
    Value::Text(name.to_owned())
}

/// `value` as a map, or a refusal naming `name`.
fn map<'a>(value: &'a Value, name: &'static str) -> Result<&'a Map, Refusal> {
    match value {
        Value::Map(map) => Ok(map),
        _ => Err(Refusal::Type(name)),
    }
}

/// `value` as text, or a refusal naming `name`.
fn text<'a>(value: &'a Value, name: &'static str) -> Result<&'a str, Refusal> {
    value.as_text().ok_or(Refusal::Type(name))
}

/// `value` as bytes, or a refusal naming `name`.
fn bytes(value: &Value, name: &'static str) -> Result<Vec<u8>, Refusal> {
    value
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or(Refusal::Type(name))
}

/// The member `name` of `map`, or a refusal naming it missing.
fn member<'a>(map: &'a Map, name: &'static str) -> Result<&'a Value, Refusal> {
    map.get(&key(name)).ok_or(Refusal::Missing(name))
}

/// Whether every key of `map` is text among `names`; the first that is not
/// refused.
fn known(map: &Map, names: &[&str]) -> Result<(), Refusal> {
    match map
        .iter()
        .find(|(key, _)| !key.as_text().is_some_and(|key| names.contains(&key)))
    {
        Some((key, _)) => Err(Refusal::Unknown(
            key.as_text()
                .map_or_else(|| "a key that is no text".to_owned(), str::to_owned),
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_cbor::{Map, Value};
    use proptest::prelude::*;

    use super::{AttestationObject, Quote, Refusal, Statement, read, write};

    /// An object a device of atomos's writes: a chain of two, a quote.
    pub(crate) fn device() -> AttestationObject {
        AttestationObject {
            statement: Statement {
                algorithm: -7,
                certificates: vec![vec![0x30, 1], vec![0x30, 2]],
                signature: vec![3; 64],
                certify_info: vec![0xff, b'T', b'C', b'G'],
                public_area: vec![0, 0x23],
                quote: Some(Quote {
                    quoted: vec![0xff, b'T', b'C', b'G', 0x80, 0x18],
                    signature: vec![0, 0x18, 4],
                }),
            },
            authenticator_data: None,
        }
    }

    /// Verifies: REQ-ACME-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_device_s_object_is_written_deterministically_and_read_back() {
        let object = device();
        let written = write(&object);
        let decoded = atomos_cbor::read(&written, &super::ADMISSION).expect("CBOR");
        assert_eq!(
            decoded.forms.departure(atomos_cbor::Form::Deterministic),
            None
        );
        assert_eq!(read(&written), Ok(object.clone()));
        let foreign = AttestationObject {
            statement: Statement {
                quote: None,
                ..object.statement
            },
            authenticator_data: Some(vec![9; 37]),
        };
        assert_eq!(read(&write(&foreign)), Ok(foreign));
    }

    /// The object `device()` writes, its maps changed by `change`.
    fn changed(change: impl FnOnce(&mut Map, &mut Map)) -> Vec<u8> {
        let decoded = atomos_cbor::read(&write(&device()), &super::ADMISSION).expect("CBOR");
        let mut object = super::map(&decoded.value, "the object")
            .expect("a map")
            .clone();
        let mut statement = super::map(
            super::member(&object, "attStmt").expect("a statement"),
            "attStmt",
        )
        .expect("a map")
        .clone();
        change(&mut object, &mut statement);
        if object
            .get(&Value::Text("attStmt".to_owned()))
            .is_some_and(|value| matches!(value, Value::Map(_)))
        {
            object.insert(Value::Text("attStmt".to_owned()), Value::Map(statement));
        }
        atomos_cbor::write(&Value::Map(object), atomos_cbor::Form::Deterministic).expect("written")
    }

    fn text(name: &str) -> Value {
        Value::Text(name.to_owned())
    }

    /// Verifies: REQ-ACME-16. Technique: partition, decision-table. Oracle: specification.
    #[test]
    fn an_object_outside_the_tpm_format_is_refused_by_the_rule_it_breaks() {
        let cases: Vec<(Vec<u8>, Refusal)> = vec![
            (
                vec![0x9f, 0xff],
                Refusal::Cbor(atomos_cbor::Error::new(
                    0,
                    atomos_cbor::Fault::IndefiniteLength,
                )),
            ),
            (vec![0x80], Refusal::Type("the attestation object")),
            (
                changed(|object, _| {
                    object.insert(text("fmt"), text("packed"));
                }),
                Refusal::Format("packed".to_owned()),
            ),
            (
                changed(|object, _| {
                    object.insert(text("fmt"), Value::from(1_u64));
                }),
                Refusal::Type("fmt"),
            ),
            (
                changed(|object, _| {
                    object.insert(text("epAtt"), Value::Bool(true));
                }),
                Refusal::Unknown("epAtt".to_owned()),
            ),
            (
                changed(|object, _| {
                    object.insert(Value::from(1_u64), Value::Null);
                }),
                Refusal::Unknown("a key that is no text".to_owned()),
            ),
            (
                changed(|object, _| {
                    object.insert(text("authData"), text("x"));
                }),
                Refusal::Type("authData"),
            ),
            (
                changed(|object, _| {
                    object.insert(text("attStmt"), Value::Null);
                }),
                Refusal::Type("attStmt"),
            ),
            (
                changed(|_, statement| {
                    statement.insert(text("ver"), text("1.2"));
                }),
                Refusal::Version("1.2".to_owned()),
            ),
            (
                changed(|_, statement| {
                    statement.insert(text("alg"), text("ES256"));
                }),
                Refusal::Type("alg"),
            ),
            (
                changed(|_, statement| {
                    statement.insert(text("x5c"), Value::Array(Vec::new()));
                }),
                Refusal::Type("x5c"),
            ),
            (
                changed(|_, statement| {
                    statement.insert(text("x5c"), Value::Array(vec![text("x")]));
                }),
                Refusal::Type("x5c"),
            ),
            (
                changed(|_, statement| {
                    statement.insert(text("ecdaaKeyId"), Value::from(vec![1_u8]));
                }),
                Refusal::Unknown("ecdaaKeyId".to_owned()),
            ),
            (
                changed(|_, statement| {
                    statement.insert(text("atomosQuote"), Value::Map(Map::new()));
                }),
                Refusal::Missing("quoted"),
            ),
            (
                changed(|_, statement| {
                    statement.insert(text("atomosQuote"), text("x"));
                }),
                Refusal::Type("atomosQuote"),
            ),
        ];
        for (input, refusal) in cases {
            assert_eq!(read(&input), Err(refusal));
        }
    }

    /// Verifies: REQ-ACME-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_statement_without_a_member_of_the_tpm_format_is_refused_naming_it() {
        for name in ["ver", "alg", "x5c", "sig", "certInfo", "pubArea"] {
            let input = changed(|_, statement| {
                let mut without = Map::new();
                for (key, value) in statement.iter() {
                    if *key != text(name) {
                        without.insert(key.clone(), value.clone());
                    }
                }
                *statement = without;
            });
            let refused = read(&input).expect_err("missing");
            assert_eq!(
                refused,
                Refusal::Missing(match name {
                    "ver" => "ver",
                    "alg" => "alg",
                    "x5c" => "x5c",
                    "sig" => "sig",
                    "certInfo" => "certInfo",
                    _ => "pubArea",
                })
            );
        }
        assert_eq!(
            atomos_error::said(&read(&[0x9f, 0xff]).expect_err("refused")),
            "the attestation object is no CBOR it admits: an indefinite length at byte 0"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-ACME-16. Technique: property. Oracle: relation.
        #[test]
        fn any_object_written_is_read_back(
            algorithm in any::<i64>(),
            chain in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 1..4),
            parts in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 5),
            quoted in any::<bool>(),
            data in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..40)),
        ) {
            let object = AttestationObject {
                statement: Statement {
                    algorithm,
                    certificates: chain,
                    signature: parts[0].clone(),
                    certify_info: parts[1].clone(),
                    public_area: parts[2].clone(),
                    quote: quoted.then(|| Quote { quoted: parts[3].clone(), signature: parts[4].clone() }),
                },
                authenticator_data: data,
            };
            prop_assert_eq!(read(&write(&object)), Ok(object));
        }

        /// Verifies: REQ-ACME-16. Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_are_read_or_refused_without_a_panic(
            input in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let _ = read(&input);
        }
    }
}
