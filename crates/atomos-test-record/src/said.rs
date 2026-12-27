// SPDX-License-Identifier: Apache-2.0

//! What a claim's answerer said of a value of its answer -- what was asked,
//! or the raw answer the verdict was drawn from (decision 0277 §6, roadmap
//! M0.268): the value whole where it is short text, and otherwise its
//! length and SHA-256 (FIPS 180-4), which prove which bytes it was without
//! holding them. The record holds it as it is written in the record's own
//! form, `{"text": ...}` whole or `{"length": <bytes>, "sha256":
//! "<hexadecimal>"}`; a daemon's answer line says it as [`Said::written`]
//! does, which [`Said::digest`] reads back.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// The most bytes a value is said whole in: what was asked of a claim and
/// a raw answer longer than this are said by their length and digest alone,
/// so that a round of several hundred claims stays a few hundred kilobytes
/// on a serial line. A host name, an address, a mode, a symbolic link's
/// target or a measurement fits; a file or a page does not, and is not
/// meant to.
pub const SHOWN: usize = 256;

/// The length of a SHA-256 digest, in bytes.
pub const DIGEST: usize = 32;

/// What was said of a value of an answer: the value whole, or its length
/// and SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Said {
    /// The value whole, at most [`SHOWN`] bytes of UTF-8.
    Whole(String),
    /// The value by its length in bytes and its digest.
    Digest {
        /// Its length, in bytes.
        length: u64,
        /// Its SHA-256.
        sha256: [u8; DIGEST],
    },
}

impl Said {
    /// A value, said whole where it is text of at most [`SHOWN`] bytes and
    /// otherwise by its length and the digest `sha256` makes of it: what a
    /// claim asked, a mode found, a link's target, a measurement.
    #[must_use]
    pub fn value(bytes: &[u8], sha256: impl FnOnce(&[u8]) -> [u8; DIGEST]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(text) if text.len() <= SHOWN => Self::Whole(text.to_owned()),
            _ => Self::content(bytes, sha256),
        }
    }

    /// Content -- a file's, a command's output, a page -- said by its
    /// length and the digest `sha256` makes of it alone, whatever its
    /// length: it may hold a secret beside what was sought (decision 0277
    /// §6, `file-contains`).
    #[must_use]
    pub fn content(bytes: &[u8], sha256: impl FnOnce(&[u8]) -> [u8; DIGEST]) -> Self {
        Self::Digest {
            length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            sha256: sha256(bytes),
        }
    }

    /// Its length in bytes.
    #[must_use]
    pub fn length(&self) -> u64 {
        match self {
            Self::Whole(text) => u64::try_from(text.len()).unwrap_or(u64::MAX),
            Self::Digest { length, .. } => *length,
        }
    }

    /// Whether it is said by its digest.
    #[must_use]
    pub const fn is_digest(&self) -> bool {
        matches!(self, Self::Digest { .. })
    }

    /// Its words where nothing gives it a structure -- an answer line's
    /// value, a report's line: the text whole, or `<length> sha256:<digest>`
    /// in lower-case hexadecimal.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Whole(text) => text.clone(),
            Self::Digest { length, sha256 } => {
                format!("{length} sha256:{}", lower_hexadecimal(sha256))
            }
        }
    }

    /// The digest form `written` says, where it is one: a length in decimal
    /// digits, a space, `sha256:` and 64 lower-case hexadecimal digits.
    #[must_use]
    pub fn digest(written: &str) -> Option<Self> {
        let (length, hexadecimal) = written.split_once(" sha256:")?;
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        Some(Self::Digest {
            length: length.parse().ok()?,
            sha256: sha256(hexadecimal)?,
        })
    }
}

/// The SHA-256 `hexadecimal` names: 64 lower-case hexadecimal digits, the
/// one form a digest is written in; upper case is refused.
fn sha256(hexadecimal: &str) -> Option<[u8; DIGEST]> {
    let digit = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    if hexadecimal.len() != DIGEST * 2 {
        return None;
    }
    let mut sha256 = [0; DIGEST];
    for (byte, pair) in sha256
        .iter_mut()
        .zip(hexadecimal.as_bytes().chunks_exact(2))
    {
        let [high, low] = pair else { return None };
        *byte = (digit(*high)? << 4) | digit(*low)?;
    }
    Some(sha256)
}

/// `bytes` as lower-case hexadecimal digits, two a byte: written by hand,
/// as atomos writes hexadecimal, where the hex crate is a double held to
/// the crates that used it (deny.toml; Q-715, M3.236).
fn lower_hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len() * 2),
        |mut written, byte| {
            let _ = write!(written, "{byte:02x}");
            written
        },
    )
}

/// The record's form of a value said whole.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Whole {
    /// The value.
    text: String,
}

/// The record's form of a value said by its digest.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Digested {
    /// Its length, in bytes.
    length: u64,
    /// Its SHA-256, in lower-case hexadecimal.
    sha256: String,
}

/// The record's two forms.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Form {
    /// `{"text": ...}`.
    Whole(Whole),
    /// `{"length": ..., "sha256": ...}`.
    Digested(Digested),
}

impl Serialize for Said {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Whole(text) => Form::Whole(Whole { text: text.clone() }),
            Self::Digest { length, sha256 } => Form::Digested(Digested {
                length: *length,
                sha256: lower_hexadecimal(sha256),
            }),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Said {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Form::deserialize(deserializer)? {
            Form::Whole(Whole { text }) => Ok(Self::Whole(text)),
            Form::Digested(Digested {
                length,
                sha256: hexadecimal,
            }) => sha256(&hexadecimal)
                .map(|sha256| Self::Digest { length, sha256 })
                .ok_or_else(|| {
                    serde::de::Error::custom(
                        "a digest is 64 lower-case hexadecimal digits of SHA-256",
                    )
                }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DIGEST, SHOWN, Said};

    /// A stand-in for SHA-256 that tells inputs apart by their length.
    fn stand_in(bytes: &[u8]) -> [u8; DIGEST] {
        [u8::try_from(bytes.len() % 256).unwrap_or_default(); DIGEST]
    }

    /// Requirement: decision 0277 §6, the record's two forms of a value.
    /// Technique: partition, whole and digest, and boundary value analysis
    /// at [`SHOWN`]. Oracle: specification -- `{"text"}` and `{"length",
    /// "sha256"}` written and read back alike; the line's form read back
    /// by [`Said::digest`]; any other form refused.
    #[test]
    fn a_said_value_reads_back_in_each_form() {
        let whole = Said::value("a".repeat(SHOWN).as_bytes(), stand_in);
        assert_eq!(whole, Said::Whole("a".repeat(SHOWN)));
        let digested = Said::value("a".repeat(SHOWN + 1).as_bytes(), stand_in);
        assert!(digested.is_digest(), "{digested:?}");
        for said in [whole, digested] {
            let json = atomos_json::to_string(&said).expect("written");
            assert_eq!(
                atomos_json::from_str::<Said>(&json).expect("read"),
                said,
                "{json}"
            );
            if said.is_digest() {
                assert_eq!(Said::digest(&said.written()), Some(said.clone()));
            }
        }
        let digest = Said::content(b"gw", stand_in);
        assert_eq!(
            atomos_json::to_string(&digest).expect("written"),
            format!("{{\"length\":2,\"sha256\":\"{}\"}}", "02".repeat(DIGEST))
        );
        for refused in [
            "{\"length\":2,\"sha256\":\"02\"}".to_owned(),
            format!("{{\"length\":2,\"sha256\":\"{}\"}}", "0A".repeat(DIGEST)),
            "{\"text\":\"gw\",\"length\":2}".to_owned(),
            "{}".to_owned(),
        ] {
            assert!(
                atomos_json::from_str::<Said>(&refused).is_err(),
                "{refused}"
            );
        }
        for unread in ["2 sha256:02", "x sha256:", "gw", " sha256:"] {
            assert_eq!(Said::digest(unread), None, "{unread}");
        }
    }
}
