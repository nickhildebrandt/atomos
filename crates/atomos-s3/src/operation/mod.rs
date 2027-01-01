// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The operations of S3: a request routed to the one atomos serves, or
//! refused by the name of the model's operation it asks for -- never
//! accepted and ignored (own-s3-gateway Part I §2: "anything not
//! implemented must be refused"). With them, S3's error codes, the
//! enumerations of the model the served operations read and write, and
//! each served operation's members as the model binds them to a request,
//! each read or refused ([`Binding`]).
//!
//! The catalogue, the codes, the enumerations and the bindings are generated from AWS's
//! Smithy model of S3 by `atomos-s3-generator` (`cargo xtask build generated
//! s3`), adopted from s3s's generator; the choice among the catalogue's
//! rules is written here, by hand, as s3s's generated router makes it:
//!
//! 1. A rule holds a request of its method and the shape of its path whose
//!    query carries its tag and its patterns; a rule with neither holds it
//!    only where the query parameters and headers its input requires are
//!    all there (`PutObject`, `CopyObject`, `UploadPart` and
//!    `UploadPartCopy` are told apart so).
//! 2. Of the rules that hold, the one with the most tag and patterns wins;
//!    of those, the one whose required members are all there and most;
//!    then the one the query's `x-id` names, where it gives one; then the
//!    first by name.
//! 3. No rule holds: S3 answers `MethodNotAllowed` ([`Routed::Unrouted`]).

#[rustfmt::skip]
mod bindings;
#[rustfmt::skip]
mod catalogue;
#[rustfmt::skip]
mod codes;
#[rustfmt::skip]
pub mod enumerations;

use atomos_http::{Fields, Request};

pub use catalogue::Operation;
pub use codes::Code;

/// The query parameter an SDK may name its operation by: `x-id=GetObject`.
const IDENTIFIER: &str = "x-id";

/// The most characters of a word a refusal shows.
const ABRIDGED: usize = 64;

/// The shape of a request's path, as the request's address reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape<'a> {
    /// The service: no bucket.
    Service,
    /// A bucket, by its name, and no key.
    Bucket(&'a str),
    /// An object: a bucket and a key.
    Object,
}

/// Where a request goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Routed {
    /// To an operation atomos serves.
    Served(Operation),
    /// To an operation of the model atomos does not serve, by its name:
    /// answered `NotImplemented`.
    Refused(&'static str),
    /// To no operation of the model: answered `MethodNotAllowed`.
    Unrouted,
}

/// The operation the request `head` asks for: its method and its fields,
/// the `shape` of its path, and its `query` decoded into its parameters
/// (one given without a value as an empty one).
#[must_use]
pub fn route(head: &Request, shape: Shape<'_>, query: &[(&str, &str)]) -> Routed {
    let mut best: Vec<&Rule> = Vec::new();
    let mut rank = None;
    for rule in catalogue::RULES
        .iter()
        .filter(|rule| rule.method == head.method() && rule.path.holds(shape))
    {
        let Some(this) = rule.rank(query, head.fields()) else {
            continue;
        };
        if rank < Some(this) {
            rank = Some(this);
            best.clear();
        }
        if rank == Some(this) {
            best.push(rule);
        }
    }
    // An `x-id` given twice names nothing.
    let mut identifiers = query.iter().filter(|(key, _)| *key == IDENTIFIER);
    let named = match (identifiers.next(), identifiers.next()) {
        (Some((_, value)), None) => Some(*value),
        _ => None,
    };
    best.iter()
        .find(|rule| named.is_some() && rule.identifier == named)
        .or_else(|| best.first())
        .map_or(Routed::Unrouted, |rule| match rule.target {
            Target::Served(operation) => Routed::Served(operation),
            Target::Refused(name) => Routed::Refused(name),
        })
}

/// One member of an operation's input, as the model binds it to the
/// request ([`Operation::bindings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// The member's name in the model: `IfMatch`.
    pub member: &'static str,
    /// Where the request carries it.
    pub location: Location,
    /// What it is.
    pub kind: Kind,
    /// Whether the model requires it.
    pub required: bool,
    /// What the operation does with it.
    pub disposition: Disposition,
}

/// Where a request carries a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    /// A part of the path: the bucket or the key.
    Label,
    /// A query parameter, by its name.
    Query(&'static str),
    /// A header, by its name in lower case.
    Header(&'static str),
    /// Every header whose name begins so: `x-amz-meta-`.
    Prefix(&'static str),
    /// The body.
    Payload,
}

/// What a member is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Text.
    Text,
    /// A 32-bit integer.
    Integer,
    /// A 64-bit integer.
    Long,
    /// `true` or `false`.
    Boolean,
    /// Bytes: the body.
    Blob,
    /// A time, written in its format.
    Timestamp(Format),
    /// A value of the enumeration of [`enumerations`] named so.
    Enumeration(&'static str),
    /// A list of the shape named so, written as the location writes lists.
    List(&'static str),
    /// A map of names to texts: the metadata's headers.
    Map,
    /// A structure of the model, named so: an XML body.
    Structure(&'static str),
}

/// How a time is written (Smithy's `timestampFormat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// RFC 9110's HTTP-date: `Wed, 21 Oct 2015 07:28:00 GMT`.
    HttpDate,
    /// RFC 3339's date and time: `2015-10-21T07:28:00Z`.
    DateTime,
    /// Seconds since the epoch.
    EpochSeconds,
}

/// What an operation does with a member of its request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Read and acted on, or refused by the operation for its value --
    /// never passed over.
    Read,
    /// Refused wherever it is given, with why: a capability atomos does
    /// not have, answered `NotImplemented`.
    Refused(&'static str),
}

atomos_error::error! {
    /// A word that is no value of the enumeration it is read as.
    #[error("{word:?} is no {shape} S3 knows")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown {
        /// The enumeration, as the model names it.
        pub shape: &'static str,
        /// The word, its first 64 characters.
        pub word: String,
    }
}

impl Unknown {
    /// The refusal of `word` as a value of `shape`.
    #[must_use]
    pub fn of(shape: &'static str, word: &str) -> Self {
        Self {
            shape,
            word: word.chars().take(ABRIDGED).collect(),
        }
    }
}

/// An operation's rule: what tells it apart, and where it goes.
#[derive(Debug)]
struct Rule {
    /// Its method, a token as RFC 9110 section 9 names it.
    method: &'static str,
    /// The shape of its path.
    path: Path,
    /// The query parameter its URI gives without a value.
    tag: Option<&'static str>,
    /// The query parameters its URI gives with a value.
    patterns: &'static [(&'static str, &'static str)],
    /// Its URI's `x-id`.
    identifier: Option<&'static str>,
    /// The query parameters its input requires.
    query: &'static [&'static str],
    /// The headers its input requires, in lower case.
    headers: &'static [&'static str],
    /// Where it goes.
    target: Target,
}

/// The shape of a rule's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    /// `/`.
    Root,
    /// `/{Bucket}`.
    Bucket,
    /// `/{Bucket}/{Key+}`.
    Object,
}

/// Where a rule goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// An operation served.
    Served(Operation),
    /// An operation refused, by its name.
    Refused(&'static str),
}

impl Path {
    /// Whether a request's path of `shape` is this.
    fn holds(self, shape: Shape<'_>) -> bool {
        matches!(
            (self, shape),
            (Self::Root, Shape::Service)
                | (Self::Bucket, Shape::Bucket(_))
                | (Self::Object, Shape::Object)
        )
    }
}

impl Rule {
    /// How well the rule holds a request of `query` and `headers`: how many
    /// of its tag and patterns it carries, then how many members its input
    /// requires, where all of them are there; `None` where it does not
    /// hold.
    fn rank(&self, query: &[(&str, &str)], headers: &Fields) -> Option<(usize, Option<usize>)> {
        let given = |key: &str| query.iter().any(|(name, _)| *name == key);
        let tagged = self.tag.map_or(0, |tag| usize::from(given(tag)));
        let patterned = self
            .patterns
            .iter()
            .filter(|pattern| query.contains(pattern))
            .count();
        let markers = usize::from(self.tag.is_some()) + self.patterns.len();
        if tagged + patterned < markers {
            return None;
        }
        let required = (self.query.iter().all(|key| given(key))
            && self.headers.iter().all(|name| headers.get(name).is_some()))
        .then_some(self.query.len() + self.headers.len());
        if markers == 0 && required.is_none() {
            return None;
        }
        Some((markers, required))
    }
}

#[cfg(test)]
mod tests;
