// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The pins: which files the code is generated from, each pinned by its
//! SHA-256 and the address it was taken from, and which operations atomos
//! serves -- every other one of the model is refused by name.
//!
//! The pins are one YAML file beside the files, `model/pins.yaml` in
//! `atomos-s3`:
//!
//! ```yaml
//! model:
//!   file: s3.json
//!   url: https://github.com/awslabs/aws-sdk-rust/raw/<commit>/aws-models/s3.json
//!   sha256: 85e30a81...
//! codes:
//!   - file: s3_error_codes.json
//!     url: https://github.com/s3s-project/s3s/raw/<commit>/data/s3_error_codes.json
//!     sha256: 802f3792...
//! served:
//!   - operation: GetObject
//!     class: needed
//! refused:
//!   - members: [VersionId]
//!     why: versioning (S3 Q10)
//! amended:
//!   - code: MissingAuthenticationToken
//!     description: The request was not signed.
//!     why: the table ends the text in U+00C2
//! ```
//!
//! An operation's class says why it is served (own-s3-gateway Part I §2):
//! `needed` by the applications surveyed, `recommended` beside them, or
//! `probed` -- a stub a client asks before it starts. [`read`] refuses
//! pins that are not all of this, and [`sources`] a file that is not the
//! file pinned. An amendment replaces the description of an error code
//! that documentation in ASCII does not write, never one it does: the
//! pinned bytes stay upstream's, and what is written instead is said here
//! with its reason.

use std::path::{Path, PathBuf};

use atomos_uri::Reference;
use serde::Deserialize;

use crate::codes::{self, Documented};
use crate::documentation::writable;
use crate::model::{self, Model};

/// Where the pins are, in the crate the code is generated into.
pub const PINS: &str = "model/pins.yaml";

/// Where the pinned files are, in the crate the code is generated into.
pub const MODEL: &str = "model";

/// The files the code is generated from, and the operations served.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    /// AWS's Smithy model of S3.
    pub model: Pinned,
    /// S3's documented error codes, each file a table of them.
    pub codes: Vec<Pinned>,
    /// The operations atomos serves, in the order the code lists them.
    pub served: Vec<Served>,
    /// The members of their inputs atomos refuses wherever they are given.
    pub refused: Vec<Refusal>,
    /// The descriptions of error codes written instead of the tables'.
    pub amended: Vec<Amendment>,
}

/// One file, pinned.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pinned {
    /// Its name in `model/`.
    pub file: String,
    /// Where it was taken from.
    pub url: String,
    /// Its SHA-256.
    pub sha256: String,
}

/// One operation atomos serves.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Served {
    /// Its name in the model: `GetObject`.
    pub operation: String,
    /// Why it is served.
    pub class: Class,
}

/// Members of the served operations' inputs refused, and why.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    /// The members, by their names in the model: `VersionId`.
    pub members: Vec<String>,
    /// Why: the capability atomos does not have, and the decision that
    /// says so.
    pub why: String,
}

/// The description of an error code written instead of the table's, and
/// why.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Amendment {
    /// The code: `MissingAuthenticationToken`.
    pub code: String,
    /// The description written, printable ASCII.
    pub description: String,
    /// Why the table's is not written.
    pub why: String,
}

/// Why an operation is served (own-s3-gateway Part I §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// The applications surveyed need it.
    Needed,
    /// Recommended beside what they need.
    Recommended,
    /// A stub a client asks for before it starts.
    Probed,
}

impl Class {
    /// The word the class is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Needed => "needed",
            Self::Recommended => "recommended",
            Self::Probed => "probed",
        }
    }
}

/// What the code is generated from: the files read, the operations served.
#[derive(Debug, Clone, PartialEq)]
pub struct Sources {
    /// The model.
    pub model: Model,
    /// Every error code documented, in the files' order.
    pub codes: Vec<Documented>,
    /// The operations served.
    pub served: Vec<Served>,
    /// The members refused.
    pub refused: Vec<Refusal>,
}

atomos_error::error! {
    /// Why pins are refused, or a file is not the one pinned.
    #[derive(Debug)]
    pub enum Error {
        /// The pins are not atomos's YAML, or not the pins' shape.
        #[error("the pins are not read")]
        Malformed(#[source] atomos_yaml::Error),
        /// A value is not one its field takes.
        #[error("{field} {value:?} is no {takes}")]
        Value {
            /// The field.
            field: &'static str,
            /// The value.
            value: String,
            /// What the field takes.
            takes: &'static str,
        },
        /// A value that names one thing is given twice.
        #[error("{field} {value:?} is pinned twice")]
        Twice {
            /// The field.
            field: &'static str,
            /// The value.
            value: String,
        },
        /// A file is not read.
        #[error("{path} is not read", path = path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            cause: std::io::Error,
        },
        /// A file is not the file pinned.
        #[error("{path} has the SHA-256 {found}, and the pins name {pinned}", path = path.display())]
        Changed {
            /// The file.
            path: PathBuf,
            /// The SHA-256 pinned.
            pinned: String,
            /// The SHA-256 found.
            found: String,
        },
        /// The model is no Smithy model.
        #[error("{path} is not read as a model", path = path.display())]
        Model {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            cause: model::Malformed,
        },
        /// An amendment names a code no table lists.
        #[error("the pins amend the error code {code}, which no table lists")]
        Unlisted {
            /// The code.
            code: String,
        },
        /// An amendment replaces a description documentation in ASCII writes.
        #[error("the pins amend the error code {code}, whose description is written as it is")]
        Needless {
            /// The code.
            code: String,
        },
        /// A table of error codes is none.
        #[error("{path} is not read as a table of error codes", path = path.display())]
        Codes {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            cause: codes::Malformed,
        },
    }
}

/// The pins in `text`.
///
/// # Errors
///
/// [`Error::Malformed`] for text that is not the pins' YAML; a value that
/// is not one its field takes, or a file or operation given twice, each
/// its own [`Error`].
pub fn read(text: &str) -> Result<Pins, Error> {
    let pins: Pins = atomos_yaml::read(text).map_err(Error::Malformed)?;
    let files: Vec<&Pinned> = std::iter::once(&pins.model).chain(&pins.codes).collect();
    for (at, pinned) in files.iter().enumerate() {
        check("file", &pinned.file, "file name of a JSON file", is_file)?;
        check("url", &pinned.url, "https address", is_url)?;
        check("sha256", &pinned.sha256, "SHA-256", is_sha256)?;
        if files[..at]
            .iter()
            .any(|earlier| earlier.file == pinned.file)
        {
            return Err(twice("file", &pinned.file));
        }
    }
    for (at, served) in pins.served.iter().enumerate() {
        check("operation", &served.operation, "operation's name", is_name)?;
        if pins.served[..at]
            .iter()
            .any(|earlier| earlier.operation == served.operation)
        {
            return Err(twice("operation", &served.operation));
        }
    }
    for (at, amendment) in pins.amended.iter().enumerate() {
        check("code", &amendment.code, "code's name", is_name)?;
        check(
            "description",
            &amendment.description,
            "description of printable ASCII",
            is_reason,
        )?;
        check(
            "why",
            &amendment.why,
            "reason of printable ASCII",
            is_reason,
        )?;
        if pins.amended[..at]
            .iter()
            .any(|earlier| earlier.code == amendment.code)
        {
            return Err(twice("code", &amendment.code));
        }
    }
    let mut members = Vec::new();
    for refusal in &pins.refused {
        check("why", &refusal.why, "reason of printable ASCII", is_reason)?;
        for member in &refusal.members {
            check("members", member, "member's name", is_name)?;
            if members.contains(&member) {
                return Err(twice("members", member));
            }
            members.push(member);
        }
    }
    Ok(pins)
}

/// What the code of the crate at `root` is generated from: its pins read,
/// and each file they name read and held to its pin.
///
/// # Errors
///
/// [`Error`]: pins refused, a file not read, not the one pinned, or not
/// read as what it is.
pub fn sources(root: &Path) -> Result<Sources, Error> {
    let path = root.join(PINS);
    let text = std::fs::read_to_string(&path).map_err(|cause| Error::Unread { path, cause })?;
    let pins = read(&text)?;
    let (path, bytes) = pinned(root, &pins.model)?;
    let model = model::read(&bytes).map_err(|cause| Error::Model { path, cause })?;
    let mut documented = Vec::new();
    for table in &pins.codes {
        let (path, bytes) = pinned(root, table)?;
        documented.extend(codes::read(&bytes).map_err(|cause| Error::Codes { path, cause })?);
    }
    for amendment in &pins.amended {
        amend(&mut documented, amendment)?;
    }
    Ok(Sources {
        model,
        codes: documented,
        served: pins.served,
        refused: pins.refused,
    })
}

/// Every description of `amendment`'s code in `documented` replaced by
/// its own.
fn amend(documented: &mut [Documented], amendment: &Amendment) -> Result<(), Error> {
    let mut listed: Vec<&mut Documented> = documented
        .iter_mut()
        .filter(|code| code.code == amendment.code)
        .collect();
    if listed.is_empty() {
        return Err(Error::Unlisted {
            code: amendment.code.clone(),
        });
    }
    if listed.iter().all(|code| writable(&code.description)) {
        return Err(Error::Needless {
            code: amendment.code.clone(),
        });
    }
    for code in &mut listed {
        code.description.clone_from(&amendment.description);
    }
    Ok(())
}

/// The bytes of the file `pinned` names, held to its SHA-256, with its
/// path.
fn pinned(root: &Path, pinned: &Pinned) -> Result<(PathBuf, Vec<u8>), Error> {
    let path = root.join(MODEL).join(&pinned.file);
    let bytes = std::fs::read(&path).map_err(|cause| Error::Unread {
        path: path.clone(),
        cause,
    })?;
    let found = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes));
    if found == pinned.sha256 {
        Ok((path, bytes))
    } else {
        Err(Error::Changed {
            path,
            pinned: pinned.sha256.clone(),
            found,
        })
    }
}

/// `value` refused unless `holds` it.
fn check(
    field: &'static str,
    value: &str,
    takes: &'static str,
    holds: fn(&str) -> bool,
) -> Result<(), Error> {
    if holds(value) {
        Ok(())
    } else {
        Err(Error::Value {
            field,
            value: value.to_owned(),
            takes,
        })
    }
}

fn twice(field: &'static str, value: &str) -> Error {
    Error::Twice {
        field,
        value: value.to_owned(),
    }
}

/// A file's name: lower-case letters, digits and `_`, then `.json`.
fn is_file(value: &str) -> bool {
    value.strip_suffix(".json").is_some_and(|stem| {
        !stem.is_empty()
            && stem
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

/// An address on the web, fetched over TLS: an `https` URI of a host, read
/// by the one reader of URI references (RFC 3986), which holds printable
/// ASCII alone.
fn is_url(value: &str) -> bool {
    Reference::read(value).is_ok_and(|url| {
        url.scheme() == Some("https")
            && url
                .authority()
                .is_some_and(|authority| authority.host().is_some())
    })
}

/// Sixty-four lower-case hexadecimal digits.
fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A reason: printable ASCII, spaces among it, and something.
fn is_reason(value: &str) -> bool {
    !value.trim().is_empty()
        && value
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
}

/// An operation's or a member's name as the model writes it: an
/// upper-case letter, then letters and digits.
fn is_name(value: &str) -> bool {
    value
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_uppercase())
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::{Amendment, Class, Error, amend, read};
    use crate::codes;

    const SHA: &str = "85e30a81b268de1b569bc1611a77fac7422198402f616149164a900285eb44e7";

    /// Pins of the model's file `model`, the tables `codes` and the
    /// operations `served`, each list as YAML's lines or none.
    fn pins(model: &str, codes: &str, served: &str) -> String {
        refusing(model, codes, served, "")
    }

    /// Pins of no file but the model, amending as `amended` lists.
    fn amending(amended: &str) -> String {
        pins("s3.json", "", "").replace("amended: []\n", &format!("amended:\n{amended}"))
    }

    /// The same pins, refusing the members `refused` lists.
    fn refusing(model: &str, codes: &str, served: &str, refused: &str) -> String {
        let list = |lines: &str| {
            if lines.is_empty() {
                " []\n".to_owned()
            } else {
                format!("\n{lines}")
            }
        };
        format!(
            "model:\n  file: {model}\n  url: https://example.test/s3.json\n  sha256: {SHA}\n\
             codes:{}served:{}refused:{}amended: []\n",
            list(codes),
            list(served),
            list(refused)
        )
    }

    /// Refusals: their members read as listed; a member refused twice, a
    /// name that is none and a reason that is none refused.
    #[test]
    fn refused_members_are_read_once_each_with_their_reason() {
        let read_back = read(&refusing(
            "s3.json",
            "",
            "",
            "  - members: [VersionId, MFA]\n    why: versioning (S3 Q10)\n",
        ))
        .expect("the pins read");
        assert_eq!(read_back.refused[0].members, ["VersionId", "MFA"]);
        assert_eq!(read_back.refused[0].why, "versioning (S3 Q10)");
        for (refused, expected) in [
            (
                "  - members: [MFA]\n    why: a\n  - members: [MFA]\n    why: b\n",
                "members \"MFA\" is pinned twice",
            ),
            (
                "  - members: [versionId]\n    why: a\n",
                "members \"versionId\" is no member's name",
            ),
            (
                "  - members: [MFA]\n    why: \"  \"\n",
                "why \"  \" is no reason of printable ASCII",
            ),
            (
                "  - members: [MFA]\n    why: \"a\\tb\"\n",
                "why \"a\\tb\" is no reason of printable ASCII",
            ),
        ] {
            let refused = read(&refusing("s3.json", "", "", refused)).expect_err("refused");
            assert_eq!(refused.to_string(), expected);
        }
    }

    /// Partition: a host by name and an IPv6 address in its brackets, read
    /// by RFC 3986's grammar.
    #[test]
    fn a_files_address_is_an_https_uri_of_a_host_an_ipv6_address_among_them() {
        for url in ["https://example.test/c", "'https://[2001:db8::1]:8443/c'"] {
            let text = pins(
                "s3.json",
                &format!("  - file: a.json\n    url: {url}\n    sha256: {SHA}\n"),
                "",
            );
            assert!(read(&text).is_ok(), "{url}");
        }
    }

    #[test]
    fn pins_of_every_field_are_read_as_written() {
        let read = read(&pins(
            "s3.json",
            &format!("  - file: codes_2.json\n    url: https://example.test/c\n    sha256: {SHA}\n"),
            "  - operation: GetObject\n    class: needed\n  - operation: ListBuckets\n    class: probed\n  - operation: GetObjectTagging\n    class: recommended\n",
        ))
        .expect("the pins read");
        assert_eq!(read.model.file, "s3.json");
        assert_eq!(read.codes[0].file, "codes_2.json");
        let classes: Vec<&str> = read
            .served
            .iter()
            .map(|served| served.class.word())
            .collect();
        assert_eq!(classes, ["needed", "probed", "recommended"]);
        assert_eq!(read.served[0].class, Class::Needed);
    }

    /// Partition: each field's values that are not what it takes.
    #[test]
    fn a_value_its_field_does_not_take_is_refused_by_field() {
        let codes = |file: &str, url: &str, sha: &str| {
            format!("  - file: {file}\n    url: {url}\n    sha256: {sha}\n")
        };
        let served = "  - operation: GetObject\n    class: needed\n";
        for (text, field) in [
            (pins("s3.xml", "", served), "file"),
            (pins(".json", "", served), "file"),
            (pins("S3.json", "", served), "file"),
            (
                pins("s3.json", &codes("a.json", "http://x", SHA), served),
                "url",
            ),
            (
                pins("s3.json", &codes("a.json", "https://", SHA), served),
                "url",
            ),
            (
                pins("s3.json", &codes("a.json", "https://a b", SHA), served),
                "url",
            ),
            (
                pins("s3.json", &codes("a.json", "https://x/%zz", SHA), served),
                "url",
            ),
            (
                pins(
                    "s3.json",
                    &codes("a.json", "'https://[2001:db8::1/c'", SHA),
                    served,
                ),
                "url",
            ),
            (
                pins("s3.json", &codes("a.json", "https://x", "00"), served),
                "sha256",
            ),
            (
                pins(
                    "s3.json",
                    &codes("a.json", "https://x", &SHA.to_uppercase()),
                    served,
                ),
                "sha256",
            ),
            (
                pins(
                    "s3.json",
                    "",
                    "  - operation: getObject\n    class: needed\n",
                ),
                "operation",
            ),
            (
                pins(
                    "s3.json",
                    "",
                    "  - operation: Get-Object\n    class: needed\n",
                ),
                "operation",
            ),
            (
                pins("s3.json", "", "  - operation: ''\n    class: needed\n"),
                "operation",
            ),
        ] {
            let refused = read(&text);
            assert!(
                matches!(&refused, Err(Error::Value { field: named, .. }) if *named == field),
                "{text}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_file_or_an_operation_pinned_twice_is_refused() {
        let twice_file = pins(
            "s3.json",
            &format!("  - file: s3.json\n    url: https://x\n    sha256: {SHA}\n"),
            "",
        );
        let refused = read(&twice_file).expect_err("twice");
        assert_eq!(refused.to_string(), "file \"s3.json\" is pinned twice");
        let twice_operation = pins(
            "s3.json",
            "",
            "  - operation: GetObject\n    class: needed\n  - operation: GetObject\n    class: probed\n",
        );
        let refused = read(&twice_operation).expect_err("twice");
        assert_eq!(
            refused.to_string(),
            "operation \"GetObject\" is pinned twice"
        );
    }

    /// Amendments: read as written; a code amended twice, a name that is
    /// none and a description that is no printable ASCII refused.
    #[test]
    fn amendments_are_read_once_each_with_their_reason() {
        let read_back = read(&amending(
            "  - code: MissingAuthenticationToken\n    description: Not signed.\n    why: U+00C2\n",
        ))
        .expect("the pins read");
        assert_eq!(
            read_back.amended,
            [Amendment {
                code: "MissingAuthenticationToken".to_owned(),
                description: "Not signed.".to_owned(),
                why: "U+00C2".to_owned(),
            }]
        );
        for (amended, expected) in [
            (
                "  - code: A\n    description: a\n    why: a\n  - code: A\n    description: b\n    why: b\n",
                "code \"A\" is pinned twice",
            ),
            (
                "  - code: accessDenied\n    description: a\n    why: a\n",
                "code \"accessDenied\" is no code's name",
            ),
            (
                "  - code: A\n    description: S\u{e3}o\n    why: a\n",
                "description \"S\u{e3}o\" is no description of printable ASCII",
            ),
            (
                "  - code: A\n    description: a\n    why: \" \"\n",
                "why \" \" is no reason of printable ASCII",
            ),
        ] {
            let refused = read(&amending(amended)).expect_err("refused");
            assert_eq!(refused.to_string(), expected, "{amended}");
        }
    }

    /// Partition: a code listed with a description not written replaced in
    /// every group; a code no table lists, and one whose descriptions are
    /// all written, refused.
    #[test]
    fn an_amendment_replaces_only_a_description_that_is_not_written() {
        let mut documented = codes::read(
            br#"{"S3": [{"code": "A", "description": "signed.\u00c2", "http_status_code": 403},
                        {"code": "B", "description": "not\u00a0signed.", "http_status_code": 403}],
                 "Tagging": [{"code": "A", "description": "signed.", "http_status_code": 403}]}"#,
        )
        .expect("a table");
        let amendment = |code: &str| Amendment {
            code: code.to_owned(),
            description: "Signed.".to_owned(),
            why: "a stray byte".to_owned(),
        };
        amend(&mut documented, &amendment("A")).expect("amended");
        let descriptions: Vec<&str> = documented
            .iter()
            .map(|code| code.description.as_str())
            .collect();
        assert_eq!(descriptions, ["Signed.", "not\u{a0}signed.", "Signed."]);
        let refused = amend(&mut documented, &amendment("C")).expect_err("unlisted");
        assert_eq!(
            refused.to_string(),
            "the pins amend the error code C, which no table lists"
        );
        let refused = amend(&mut documented, &amendment("B")).expect_err("needless");
        assert_eq!(
            refused.to_string(),
            "the pins amend the error code B, whose description is written as it is"
        );
    }

    #[test]
    fn text_that_is_not_the_pins_shape_is_malformed() {
        for text in [
            "model: []\n",
            &pins(
                "s3.json",
                "",
                "  - operation: GetObject\n    class: wanted\n",
            ),
            &format!("{}extra: 1\n", pins("s3.json", "", "")),
            &pins("s3.json", "", "").replace("refused: []\n", ""),
            &pins("s3.json", "", "").replace("amended: []\n", ""),
        ] {
            assert!(matches!(read(text), Err(Error::Malformed(_))), "{text}");
        }
    }
}
