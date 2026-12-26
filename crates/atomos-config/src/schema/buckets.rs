// SPDX-License-Identifier: Apache-2.0

//! A bucket of object storage, written in the project as an entry of its own
//! (roadmap M5.87; research `platform-services.md` §4.3, §5.9), served by
//! atomos's own S3 (roadmap M23), which places its data across its servers:
//! a bucket has no machine to write.
//!
//! ```yaml
//! buckets:
//!   - name: shop-media
//! ```
//!
//! Its quota, `size` in the study (§4.3), is not read yet: the word is the
//! project cache's already, of another kind, which the one-kind rule (N1)
//! refuses until the language's N4 (decision 0282, proposed) decides it.
//!
//! Its name is its name in the S3 API, which an SDK puts into a URL and
//! reads meaning into: [`S3_RESERVED`] holds what S3 keeps for itself.

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::units::named;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One bucket.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bucket {
    /// Its name, unique among the entries that keep data -- the project's
    /// databases, key-value stores, buckets and volumes -- and its name in
    /// the S3 API.
    pub name: Spanned<String>,
    /// Whether it is backed up: absent, the standard; written `false`, for
    /// content that is fetched or rebuilt, a deviation acknowledged.
    #[serde(default)]
    pub backed_up: Option<Spanned<bool>>,
}

impl Described for Bucket {
    const BLOCK: &'static Block = {
        let (name, backed_up) = match None::<&Self> {
            Some(Self { name, backed_up }) => (Some(name), Some(backed_up)),
            None => (None, None),
        };
        &Block {
            name: "Bucket",
            help: "A bucket of object storage, reached over the S3 API.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the bucket's name, and its name in the S3 API; one namespace with the \
                            databases, key-value stores and volumes",
                    ),
                    "Its name in the S3 API, by which a workload refers to it, and which no \
                        other database, key-value store, bucket or volume of the project has.",
                ),
                Field::of(
                    backed_up,
                    "backed_up",
                    Kind::Standard,
                    Absence::Standard(
                        "backed up, the standard; written only `false`, for content its workload \
                            fetches or rebuilds -- the warning `not-backed-up`; `true`, the \
                            standard written, is turned away",
                    ),
                    "Whether it is backed up; `false`, for content that can be fetched or \
                        rebuilt, leaves it out, which the build warns of.",
                ),
            ],
        }
    };
}

/// The shortest bucket name S3 takes.
pub const SHORTEST: usize = 3;

/// What S3 keeps for itself of a bucket's name, beyond its grammar, which
/// the name grammar of atomos lies within (Amazon S3 User Guide, "General
/// purpose bucket naming rules"): each a prefix or a suffix, and what it
/// means there. An SDK that meets one routes the request another way --
/// a name ending in `--x-s3` is taken for a directory bucket and asked for
/// a session first -- so such a name would never reach the bucket.
pub const S3_RESERVED: &[(Affix, &str, &str)] = &[
    (
        Affix::Prefix,
        "xn--",
        "the prefix of a name in Punycode (RFC 3492)",
    ),
    (
        Affix::Prefix,
        "sthree-",
        "the prefix S3 keeps for its own buckets",
    ),
    (
        Affix::Prefix,
        "amzn-s3-demo-",
        "the prefix S3 keeps for its documentation's examples",
    ),
    (
        Affix::Suffix,
        "-s3alias",
        "the suffix of an access point's alias",
    ),
    (
        Affix::Suffix,
        "--ol-s3",
        "the suffix of an Object Lambda access point's alias",
    ),
    (
        Affix::Suffix,
        "--x-s3",
        "the suffix of a directory bucket, for which an SDK asks a session first",
    ),
    (Affix::Suffix, "--table-s3", "the suffix of a table bucket"),
];

/// Where a reserved part of a name stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Affix {
    /// At its start.
    Prefix,
    /// At its end.
    Suffix,
}

impl Affix {
    /// As a message names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Prefix => "begins with",
            Self::Suffix => "ends with",
        }
    }
}

/// What S3 keeps of `name`, where it keeps a part of it: the part, where it
/// stands and why.
#[must_use]
pub fn reserved_in(name: &str) -> Option<&'static (Affix, &'static str, &'static str)> {
    S3_RESERVED.iter().find(|(affix, part, _)| match affix {
        Affix::Prefix => name.starts_with(part),
        Affix::Suffix => name.ends_with(part),
    })
}

/// Each bucket on its own terms: its name, by the name grammar and by S3's
/// rules.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, buckets: &[Bucket]) -> Result<(), Error> {
    for bucket in buckets {
        named(
            path,
            "buckets.name",
            &bucket.name,
            NAME,
            "names the bucket in the S3 API, and the binding a workload that refers to it reads",
        )?;
        let name = &bucket.name.value;
        let refused = |problem: String, remedy: &str| {
            Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(&bucket.name),
                field: "buckets.name".to_owned(),
                problem,
                expected: format!(
                    "a bucket's name in the S3 API: {SHORTEST} characters at least, and none \
                     of the parts S3 keeps for itself"
                ),
                found: format!("{name:?}"),
                remedy: remedy.to_owned(),
            }
            .at())
        };
        if name.len() < SHORTEST {
            return refused(
                format!("a bucket's name of fewer than {SHORTEST} characters"),
                "S3 refuses a bucket's name that short (General purpose bucket naming rules): \
                 lengthen it",
            );
        }
        if let Some((affix, part, why)) = reserved_in(name) {
            return refused(
                format!("a bucket's name that {} {part:?}, {why}", affix.word()),
                "S3 keeps it for itself, and a client that meets it asks something other than \
                 the bucket: rename it",
            );
        }
    }
    Ok(())
}
