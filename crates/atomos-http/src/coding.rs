// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! HTTP's content codings (RFC 9110 sections 8.4 and 12.5.3), once for
//! every client and server of atomos: the words -- `gzip`, `zstd`,
//! `identity` ([`Coding`]) -- the `Content-Encoding` field read
//! ([`applied`]), the `Accept-Encoding` field read and written
//! ([`Acceptance`], [`accepting`]), and a body coded and decoded by
//! atomos-archive-encoder and atomos-archive-decoder alone ([`encoded`],
//! [`decoder`]).
//!
//! A program that knows the coding it codes or decodes a body in names the
//! method's type -- `Gzip(level)` and `Zstd(level)`, the one type of each
//! method, which atomos-archive-encoder codes by and atomos-archive-decoder
//! decodes by -- and links that method's library and no other: a client
//! that takes only `identity` links neither zlib nor libzstd. Each of those
//! types is the [`Coding`] it says (`Coding::from`), and no other type is:
//! a method HTTP does not carry is refused when the program is built. Both
//! types, and the libraries beneath them, come with the crate's feature
//! `codings` alone, which every user names but the CI's driver and the one
//! HTTPS client's own crates: a build without it asks no coding and
//! refuses a coded body, as a client that takes only `identity` does. A
//! client names the codings it decodes so ([`Accepted`]), each with its
//! decoder. Where a field names a coding, the [`Coding`] it names is what a
//! program holds.
//!
//! A coding's name is matched without regard to case (section 8.4.1), and
//! `x-gzip` is read as `gzip` (section 8.4.1.3); what is written is the
//! registered name in lower case, the one spelling every receiver takes
//! (`VictoriaLogs` and `VictoriaMetrics` match `gzip` and `zstd` byte for
//! byte). A body is decoded within the bound its reader states of what it
//! expands to, and within [`MEMORY`] of what it may make its decoder take:
//! RFC 9659's window of 8 MB, which a sender of `zstd` must keep to and a
//! receiver must take -- a Zstandard frame that names a larger window is
//! refused before the memory is taken. gzip's window is 32 KiB within it.
//!
//! A stack of codings (`Content-Encoding: gzip, zstd`) is read as written,
//! and decoded by none: no sender atomos meets stacks them, and a body is
//! decoded by one decoder or refused ([`Error::Stacked`]).

use std::fmt;
use std::io::{self, Read};
use std::sync::Arc;

use atomos_archive_decoder::{Bounds, Decoder, Format};

use crate::grammar::{elements, token, trimmed};

/// The most memory a body may make its decoder take: RFC 9659's window of
/// 8 MB (section 3, "decoders MUST support a `Window_Size` of up to and
/// including 8 MB, and encoders MUST NOT generate frames requiring a
/// `Window_Size` larger than 8 MB"), read as 2^23 bytes, the largest window
/// Zstandard's level 19 names.
pub const MEMORY: u64 = 8 << 20;

/// A content coding atomos codes and decodes (the IANA HTTP Content Coding
/// Registry's names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    /// No coding: `identity`, the body as it is.
    Identity,
    /// `gzip` (RFC 1952; RFC 9110 section 8.4.1.3).
    Gzip,
    /// `zstd` (RFC 8878 section 7.2, with RFC 9659's window).
    Zstd,
}

impl Coding {
    /// Every coding, in the order atomos prefers them where it chooses:
    /// Zstandard, then gzip, then none.
    pub const ALL: [Self; 3] = [Self::Zstd, Self::Gzip, Self::Identity];

    /// Its registered name, as it is written.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }

    /// The coding `name` names, in any case; `x-gzip` names `gzip`
    /// (RFC 9110 section 8.4.1.3). None for any other name.
    #[must_use]
    pub fn named(name: &[u8]) -> Option<Self> {
        let is = |word: &str| name.eq_ignore_ascii_case(word.as_bytes());
        if is("identity") {
            Some(Self::Identity)
        } else if is("gzip") || is("x-gzip") {
            Some(Self::Gzip)
        } else if is("zstd") {
            Some(Self::Zstd)
        } else {
            None
        }
    }
}

impl fmt::Display for Coding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A body gzip-coded at any level, or decoded as gzip, is `gzip`: the one
/// type of the method, which atomos-archive-encoder codes by and
/// atomos-archive-decoder decodes by (atomos-archive-methods).
#[cfg(feature = "codings")]
impl From<atomos_archive_methods::Gzip> for Coding {
    fn from(_: atomos_archive_methods::Gzip) -> Self {
        Self::Gzip
    }
}

/// A body Zstandard-coded at any level, or decoded as Zstandard, is `zstd`:
/// the one type of the method, as gzip's is.
#[cfg(feature = "codings")]
impl From<atomos_archive_methods::Zstd> for Coding {
    fn from(_: atomos_archive_methods::Zstd) -> Self {
        Self::Zstd
    }
}

/// Why a field of the codings was not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A field that is not its grammar.
    #[error("the {field} field is not a list of codings as RFC 9110 section {section} writes one")]
    Malformed {
        /// The field.
        field: &'static str,
        /// The section of RFC 9110 that writes it.
        section: &'static str,
    },
    /// A body coded in a coding atomos does not decode.
    #[error("the body is coded in {name:?}, which is no coding atomos decodes")]
    Unknown {
        /// The coding's name, as it was written.
        name: String,
    },
    /// A body coded in a coding atomos decodes, which its reader did not
    /// accept.
    #[error("the body is coded in {coding}, which was not accepted")]
    Unaccepted {
        /// The coding.
        coding: Coding,
    },
    /// A body coded more than once.
    #[error("the body is coded {count} times over, and is decoded only where it is coded once")]
    Stacked {
        /// How many codings it names.
        count: usize,
    },
}

/// The codings a body's `Content-Encoding` says were applied to it, in
/// the order they were applied (RFC 9110 section 8.4): `values`, the value
/// of each field line of that name -- `Fields::all` gives them -- read as
/// one list, each element a coding's name and `identity` passed over, as
/// it applies none. Empty where there is no such line.
///
/// # Errors
///
/// [`Error::Malformed`] where an element is no token, and
/// [`Error::Unknown`] for a coding atomos does not decode.
pub fn applied<'value>(
    values: impl IntoIterator<Item = &'value [u8]>,
) -> Result<Vec<Coding>, Error> {
    let mut applied = Vec::new();
    for element in elements(values) {
        if !token(element) {
            return Err(Error::Malformed {
                field: CONTENT_ENCODING,
                section: "8.4",
            });
        }
        match Coding::named(element) {
            Some(Coding::Identity) => {}
            Some(coding) => applied.push(coding),
            None => {
                return Err(Error::Unknown {
                    name: String::from_utf8_lossy(element).into_owned(),
                });
            }
        }
    }
    Ok(applied)
}

/// The one coding a body's `Content-Encoding` -- `values`, as [`applied`]
/// reads them -- says it is in: [`Coding::Identity`] where it names none.
///
/// # Errors
///
/// As [`applied`]; and [`Error::Stacked`] where it names more than one.
pub fn single<'value>(values: impl IntoIterator<Item = &'value [u8]>) -> Result<Coding, Error> {
    let applied = applied(values)?;
    match applied.as_slice() {
        [] => Ok(Coding::Identity),
        [coding] => Ok(*coding),
        stacked => Err(Error::Stacked {
            count: stacked.len(),
        }),
    }
}

/// The name of the field that says a body's codings.
pub const CONTENT_ENCODING: &str = "Content-Encoding";

/// The name of the field that says the codings a client takes.
pub const ACCEPT_ENCODING: &str = "Accept-Encoding";

/// A weight as RFC 9110 section 12.4.2 writes one, in thousandths: 0 is
/// "not acceptable", 1000 the most preferred.
pub type Quality = u16;

/// What a client said it takes in its `Accept-Encoding` (RFC 9110 section
/// 12.5.3): each coding it named, `*` for the rest, with its weight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acceptance {
    /// Whether the request had the field at all: without it, every coding
    /// is acceptable.
    stated: bool,
    /// The weight of each coding atomos knows that it named.
    named: Vec<(Coding, Quality)>,
    /// The weight of `*`, where it was named.
    rest: Option<Quality>,
}

impl Acceptance {
    /// What a request's `Accept-Encoding` says its client takes: `values`,
    /// the value of each field line of that name -- `Fields::all` gives
    /// them -- read as one list; a coding atomos does not know named in it
    /// passed over, as it changes no choice among those atomos codes; a
    /// coding named twice weighed by its first. No line at all is a
    /// request without the field.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where an element is no coding, `identity` or
    /// `*` with an optional weight (`;q=`, three decimals at most, 0 to 1).
    pub fn read<'value>(values: impl IntoIterator<Item = &'value [u8]>) -> Result<Self, Error> {
        let mut values = values.into_iter().peekable();
        let mut acceptance = Self {
            stated: values.peek().is_some(),
            named: Vec::new(),
            rest: None,
        };
        for element in elements(values) {
            let (name, quality) = weighed(element).ok_or(Error::Malformed {
                field: ACCEPT_ENCODING,
                section: "12.5.3",
            })?;
            if name == b"*" {
                acceptance.rest.get_or_insert(quality);
            } else if let Some(coding) = Coding::named(name)
                && !acceptance.named.iter().any(|(named, _)| *named == coding)
            {
                acceptance.named.push((coding, quality));
            }
        }
        Ok(acceptance)
    }

    /// The weight the client gives `coding` (RFC 9110 section 12.5.3): its
    /// own where it named it; else `*`'s where it named that; else, for
    /// `identity`, acceptable -- unless excluded, the body as it is always
    /// is -- and for any other, not acceptable where the client stated the
    /// field, and acceptable where it did not. An empty field accepts
    /// `identity` alone.
    #[must_use]
    pub fn quality(&self, coding: Coding) -> Quality {
        if let Some((_, quality)) = self.named.iter().find(|(named, _)| *named == coding) {
            *quality
        } else if let Some(rest) = self.rest {
            rest
        } else if coding == Coding::Identity || !self.stated {
            1000
        } else {
            0
        }
    }

    /// The coding of `offered` -- a server's, in the order it prefers them
    /// -- that the client weighs highest, the server's order deciding
    /// between equals: none where the client takes none of them.
    #[must_use]
    pub fn chosen(&self, offered: &[Coding]) -> Option<Coding> {
        let mut chosen: Option<(Coding, Quality)> = None;
        for &coding in offered {
            let quality = self.quality(coding);
            if quality > 0 && chosen.is_none_or(|(_, best)| quality > best) {
                chosen = Some((coding, quality));
            }
        }
        chosen.map(|(coding, _)| coding)
    }
}

/// The `Accept-Encoding` a client that decodes `codings` sends: their names
/// in order, each taken at the same weight -- the server's order decides.
#[must_use]
pub fn accepting(codings: &[Coding]) -> String {
    codings
        .iter()
        .map(|coding| coding.word())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `body` coded by `method` -- an encoder's method HTTP carries, at the
/// level the program chose -- into the coding `Coding::from(method)` says.
///
/// # Errors
///
/// What the encoder's library says where it cannot code it.
pub fn encoded<M>(method: M, body: &[u8]) -> Result<Vec<u8>, io::Error>
where
    M: atomos_archive_encoder::Method,
    Coding: From<M>,
{
    atomos_archive_encoder::compressed(method, body)
}

/// `input`, a body coded as `format` -- a decoder's format HTTP carries
/// -- decoded as it is read: at most `most` bytes of it, and within
/// [`MEMORY`] -- what reads past either fails with the decoder's refusal
/// (`atomos_archive_decoder::Error::of`).
#[must_use]
pub fn decoder<'a, F, R>(format: F, input: R, most: u64) -> Decoder<'a>
where
    F: Format,
    Coding: From<F>,
    R: Read + 'a,
{
    Decoder::new(format, input, bounds(most))
}

/// A body's bounds: at most `most` bytes decoded, within [`MEMORY`].
const fn bounds(most: u64) -> Bounds {
    Bounds {
        expanded_bytes: most,
        memory_bytes: MEMORY,
    }
}

/// A decoder of one coding, over any input, to at most so many bytes
/// ([`decoder`]).
pub type Decoding = Arc<dyn for<'a> Fn(Box<dyn Read + 'a>, u64) -> Decoder<'a> + Send + Sync>;

/// The decoder of `format` over a boxed input: its own type's, so that
/// only the decoders of the formats named are linked.
fn decoding<F: Format + Send + Sync + 'static>(format: F) -> Decoding {
    Arc::new(over_any(move |input, most| {
        Decoder::new(format, input, bounds(most))
    }))
}

/// `decoding`, read as a decoder over an input of any lifetime.
const fn over_any<D>(decoding: D) -> D
where
    D: for<'a> Fn(Box<dyn Read + 'a>, u64) -> Decoder<'a>,
{
    decoding
}

/// The codings a client decodes, each with its decoder, in the order they
/// are named: `identity` alone ([`Accepted::identity`]), and each coding
/// named after it by its decoder's format ([`Accepted::and`]). The order
/// is no preference: the field [`Accepted::field`] writes weighs them all
/// alike, so that the server chooses among them. Only the decoders of the
/// formats named are linked.
#[derive(Clone)]
pub struct Accepted {
    /// Each coding named, and its decoder.
    decoders: Vec<(Coding, Decoding)>,
}

impl fmt::Debug for Accepted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Accepted")
            .field(&self.codings())
            .finish()
    }
}

impl Accepted {
    /// A client that decodes nothing: it takes a body as it is alone.
    #[must_use]
    pub const fn identity() -> Self {
        Self {
            decoders: Vec::new(),
        }
    }

    /// The same, and the coding `format` decodes -- a method HTTP carries,
    /// `Gzip` or `Zstd`, read at whatever level it was written -- after the
    /// codings named before it.
    #[must_use]
    pub fn and<F>(mut self, format: F) -> Self
    where
        F: Format + Send + Sync + 'static,
        Coding: From<F>,
    {
        self.decoders.push((Coding::from(format), decoding(format)));
        self
    }

    /// The codings named, in order.
    #[must_use]
    pub fn codings(&self) -> Vec<Coding> {
        self.decoders.iter().map(|(coding, _)| *coding).collect()
    }

    /// Its `Accept-Encoding`: the codings named ([`accepting`]), or
    /// `identity` where it names none -- an empty field would say the
    /// same, but not to every server.
    #[must_use]
    pub fn field(&self) -> String {
        if self.decoders.is_empty() {
            Coding::Identity.word().to_owned()
        } else {
            accepting(&self.codings())
        }
    }

    /// The coding a body comes in, as its `Content-Encoding`'s `values`
    /// say it, and its decoder: none for `identity`, and the decoder of a
    /// coding named.
    ///
    /// # Errors
    ///
    /// What [`single`] refuses, and [`Error::Unaccepted`] for a coding
    /// atomos decodes that this does not name.
    pub fn decoding<'value>(
        &self,
        values: impl IntoIterator<Item = &'value [u8]>,
    ) -> Result<(Coding, Option<Decoding>), Error> {
        match single(values)? {
            Coding::Identity => Ok((Coding::Identity, None)),
            coding => self
                .decoders
                .iter()
                .find(|(named, _)| *named == coding)
                .map(|(named, decoding)| (*named, Some(Arc::clone(decoding))))
                .ok_or(Error::Unaccepted { coding }),
        }
    }
}

/// An element of `Accept-Encoding`, `codings [ weight ]`: the coding's
/// name, a token, and its weight in thousandths, 1000 where none is
/// written. None where it is not that grammar.
fn weighed(element: &[u8]) -> Option<(&[u8], Quality)> {
    let (name, weight) = match element.iter().position(|&byte| byte == b';') {
        Some(at) => (trimmed(&element[..at]), Some(trimmed(&element[at + 1..]))),
        None => (element, None),
    };
    if !token(name) {
        return None;
    }
    let quality = match weight {
        None => 1000,
        Some(weight) => {
            let value = weight
                .strip_prefix(b"q=")
                .or_else(|| weight.strip_prefix(b"Q="))?;
            qvalue(value)?
        }
    };
    Some((name, quality))
}

/// A `qvalue` (RFC 9110 section 12.4.2), `0[.ddd]` or `1[.000]`, in
/// thousandths.
fn qvalue(value: &[u8]) -> Option<Quality> {
    let (whole, fraction) = match value.split_first()? {
        (b'0', rest) => (0, rest),
        (b'1', rest) => (1000, rest),
        _ => return None,
    };
    let digits = match fraction {
        [] => return Some(whole),
        [b'.', digits @ ..] if digits.len() <= 3 && digits.iter().all(u8::is_ascii_digit) => digits,
        _ => return None,
    };
    let mut thousandths = 0;
    for place in 0..3 {
        thousandths = thousandths * 10
            + digits
                .get(place)
                .map_or(0, |digit| Quality::from(digit - b'0'));
    }
    match whole {
        0 => Some(thousandths),
        _ if thousandths == 0 => Some(1000),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use atomos_archive_decoder::Format;
    use atomos_archive_encoder::Method;
    use atomos_archive_methods::{Gzip, Zstd};
    use proptest::prelude::*;

    use super::{
        ACCEPT_ENCODING, Acceptance, Accepted, CONTENT_ENCODING, Coding, Error, MEMORY, accepting,
        applied, decoder, encoded, qvalue, single,
    };
    use crate::Fields;

    /// gzip at zlib's own default level.
    const GZIP: Gzip = Gzip(6);

    /// Zstandard at libzstd's own default level.
    const ZSTD: Zstd = Zstd(3);

    /// The values of a field's lines, as bytes.
    fn lines<'a>(values: &'a [&'a str]) -> impl Iterator<Item = &'a [u8]> {
        values.iter().map(|value| value.as_bytes())
    }

    /// Verifies: RFC 9110 section 8.4.1 and the IANA registry's names.
    /// Technique: equivalence classes, each coding's name in its cases and
    /// `x-gzip`. Oracle: specification.
    #[test]
    fn each_coding_is_read_by_its_name_in_any_case_and_written_in_lower_case() {
        for coding in Coding::ALL {
            assert_eq!(Coding::named(coding.word().as_bytes()), Some(coding));
            assert_eq!(
                Coding::named(coding.word().to_uppercase().as_bytes()),
                Some(coding)
            );
            assert_eq!(coding.to_string(), coding.word());
            assert_eq!(coding.word(), coding.word().to_lowercase());
        }
        assert_eq!(Coding::named(b"X-Gzip"), Some(Coding::Gzip));
        for other in [&b"br"[..], b"deflate", b"compress", b"*", b""] {
            assert_eq!(Coding::named(other), None);
        }
    }

    /// Verifies: each method's type, the encoder's and the decoder's, is
    /// the coding of its name, and a client's codings are written as it
    /// names them. Technique: every method HTTP carries, at two levels, and
    /// an acceptance of none, one and two. Oracle: specification.
    #[test]
    fn each_method_is_its_coding_and_a_client_names_the_codings_it_decodes() {
        assert_eq!(
            [
                Coding::from(GZIP),
                Coding::from(Gzip(9)),
                Coding::from(Gzip::default()),
                Coding::from(ZSTD),
                Coding::from(Zstd(19)),
                Coding::from(Zstd::default()),
            ],
            [
                Coding::Gzip,
                Coding::Gzip,
                Coding::Gzip,
                Coding::Zstd,
                Coding::Zstd,
                Coding::Zstd,
            ]
        );
        let identity = Accepted::identity();
        assert_eq!(identity.codings(), []);
        assert_eq!(identity.field(), "identity");
        assert_eq!(format!("{identity:?}"), "Accepted([])");
        let both = Accepted::identity()
            .and(Zstd::default())
            .and(Gzip::default());
        assert_eq!(both.codings(), [Coding::Zstd, Coding::Gzip]);
        assert_eq!(both.field(), "zstd, gzip");
        assert_eq!(format!("{:?}", both.clone()), "Accepted([Zstd, Gzip])");
        assert_eq!(Accepted::identity().and(Gzip::default()).field(), "gzip");
    }

    /// Verifies: RFC 9110 section 8.4, the field read as one list over its
    /// lines. Technique: partition, no field, `identity`, one coding, two
    /// lines, a stack, an unknown coding and an element that is no token.
    /// Oracle: specification.
    #[test]
    fn content_encoding_names_the_codings_applied_in_their_order() {
        assert_eq!(applied(lines(&[])), Ok(vec![]));
        assert_eq!(single(lines(&[])), Ok(Coding::Identity));
        assert_eq!(applied(lines(&["identity"])), Ok(vec![]));
        assert_eq!(single(lines(&["identity"])), Ok(Coding::Identity));
        assert_eq!(single(lines(&[" ZSTD "])), Ok(Coding::Zstd));
        // As a head's fields hold it: every line of the name, in any case.
        let head = Fields::default()
            .with(CONTENT_ENCODING, "gzip, , identity")
            .and_then(|fields| fields.with("content-encoding", "zstd"))
            .expect("fields");
        assert_eq!(
            applied(head.all(CONTENT_ENCODING)),
            Ok(vec![Coding::Gzip, Coding::Zstd])
        );
        assert_eq!(
            single(head.all(CONTENT_ENCODING)),
            Err(Error::Stacked { count: 2 })
        );
        // Brotli is no coding atomos decodes in HTTP: refused by its name,
        // which no coding takes (roadmap M7.72, R1).
        assert_eq!(Coding::named(b"br"), None);
        assert_eq!(
            applied(lines(&["br"])),
            Err(Error::Unknown {
                name: "br".to_owned()
            })
        );
        assert_eq!(
            single(lines(&["br"])),
            Err(Error::Unknown {
                name: "br".to_owned()
            })
        );
        let refused = single(lines(&["gzip;q=1"])).expect_err("refused");
        assert_eq!(
            refused,
            Error::Malformed {
                field: CONTENT_ENCODING,
                section: "8.4"
            }
        );
        assert_eq!(
            refused.to_string(),
            "the Content-Encoding field is not a list of codings as RFC 9110 section 8.4 writes one"
        );
        assert_eq!(
            Error::Unknown {
                name: "br".to_owned()
            }
            .to_string(),
            "the body is coded in \"br\", which is no coding atomos decodes"
        );
        assert_eq!(
            Error::Stacked { count: 2 }.to_string(),
            "the body is coded 2 times over, and is decoded only where it is coded once"
        );
    }

    /// Verifies: a body is taken in a coding its reader accepted, by that
    /// coding's decoder, and in `identity` always. Technique: decision
    /// table, each coding against each acceptance. Oracle: specification,
    /// and the decoder's stream decoding what was coded.
    #[test]
    fn a_body_is_taken_only_in_a_coding_its_reader_accepted() {
        let gzip = Accepted::identity().and(Gzip::default());
        let both = Accepted::identity()
            .and(Zstd::default())
            .and(Gzip::default());
        for (said, accepted, taken_as) in [
            (&[][..], &Accepted::identity(), Ok(Coding::Identity)),
            (&["identity"][..], &gzip, Ok(Coding::Identity)),
            (&["gzip"][..], &gzip, Ok(Coding::Gzip)),
            (&["zstd"][..], &both, Ok(Coding::Zstd)),
            (&["gzip"][..], &both, Ok(Coding::Gzip)),
            (
                &["gzip"][..],
                &Accepted::identity(),
                Err(Error::Unaccepted {
                    coding: Coding::Gzip,
                }),
            ),
            (
                &["zstd"][..],
                &gzip,
                Err(Error::Unaccepted {
                    coding: Coding::Zstd,
                }),
            ),
            (
                &["br"][..],
                &both,
                Err(Error::Unknown {
                    name: "br".to_owned(),
                }),
            ),
        ] {
            let decoding = accepted.decoding(lines(said));
            assert_eq!(
                decoding.as_ref().map(|(coding, _)| *coding),
                taken_as.as_ref().copied(),
                "{said:?}"
            );
            if let Ok((coding, decoding)) = decoding {
                assert_eq!(decoding.is_some(), coding != Coding::Identity, "{said:?}");
            }
        }
        let body = b"a body, coded and taken".repeat(16);
        for (said, coded) in [
            ("gzip", encoded(GZIP, &body).expect("coded")),
            ("zstd", encoded(ZSTD, &body).expect("coded")),
        ] {
            let (_, decoding) = both.decoding([said.as_bytes()]).expect("taken");
            let mut back = Vec::new();
            decoding.expect("its decoder")(Box::new(coded.as_slice()), body.len() as u64)
                .read_to_end(&mut back)
                .expect("decoded");
            assert_eq!(back, body, "{said}");
        }
        assert_eq!(
            Error::Unaccepted {
                coding: Coding::Zstd
            }
            .to_string(),
            "the body is coded in zstd, which was not accepted"
        );
    }

    /// Verifies: RFC 9110 section 12.5.3's rules of acceptance. Technique:
    /// decision table over a stated or missing field, an empty one, a named
    /// coding, `*`, `identity` named and excluded, a weight of 0 and an
    /// unknown coding. Oracle: specification.
    #[test]
    fn accept_encoding_weighs_each_coding_as_rfc_9110_does() {
        let read = |values: &[&str]| Acceptance::read(lines(values));
        // No field: anything.
        let any = read(&[]).expect("read");
        for coding in Coding::ALL {
            assert_eq!(any.quality(coding), 1000);
        }
        assert_eq!(any.chosen(&Coding::ALL), Some(Coding::Zstd));
        // An empty field: identity alone.
        let empty = read(&[""]).expect("read");
        assert_eq!(empty.quality(Coding::Gzip), 0);
        assert_eq!(empty.quality(Coding::Identity), 1000);
        assert_eq!(empty.chosen(&[Coding::Zstd, Coding::Gzip]), None);
        assert_eq!(empty.chosen(&Coding::ALL), Some(Coding::Identity));
        // gzip;q=0 is a refusal of gzip, not an acceptance of it.
        let refusing = read(&["gzip;q=0", "deflate"]).expect("read");
        assert_eq!(refusing.quality(Coding::Gzip), 0);
        assert_eq!(refusing.quality(Coding::Zstd), 0);
        assert_eq!(refusing.chosen(&[Coding::Zstd, Coding::Gzip]), None);
        // Weights, white space, the name's case, and the first of a
        // coding named twice.
        let weighed = read(&["gzip ; Q=0.5, ZSTD;q=0.25", "gzip"]).expect("read");
        assert_eq!(weighed.quality(Coding::Gzip), 500);
        assert_eq!(weighed.quality(Coding::Zstd), 250);
        assert_eq!(
            weighed.chosen(&[Coding::Zstd, Coding::Gzip]),
            Some(Coding::Gzip)
        );
        // `*` for the rest, identity among them.
        let rest = read(&["br;q=1, *;q=0.1, gzip;q=0, *"]).expect("read");
        assert_eq!(rest.quality(Coding::Zstd), 100);
        assert_eq!(rest.quality(Coding::Identity), 100);
        assert_eq!(rest.quality(Coding::Gzip), 0);
        let excluded = read(&["identity;q=0"]).expect("read");
        assert_eq!(excluded.chosen(&[Coding::Identity]), None);
        let starred = read(&["*;q=0, zstd"]).expect("read");
        assert_eq!(starred.chosen(&Coding::ALL), Some(Coding::Zstd));
        assert_eq!(starred.quality(Coding::Identity), 0);
        // Equals: the server's order decides.
        let equal = read(&["gzip, zstd"]).expect("read");
        assert_eq!(
            equal.chosen(&[Coding::Zstd, Coding::Gzip]),
            Some(Coding::Zstd)
        );
        assert_eq!(
            equal.chosen(&[Coding::Gzip, Coding::Zstd]),
            Some(Coding::Gzip)
        );
        // As a head's fields hold it.
        let head = Fields::default()
            .with(ACCEPT_ENCODING, "gzip;q=0")
            .expect("fields");
        let read_head = Acceptance::read(head.all(ACCEPT_ENCODING)).expect("read");
        assert_eq!(read_head.chosen(&[Coding::Gzip]), None);
        for malformed in [
            "gzip;q=2",
            "gzip;q=1.5",
            "gzip;q=0.1234",
            "gzip;level=1",
            "g zip",
        ] {
            assert_eq!(
                read(&[malformed]),
                Err(Error::Malformed {
                    field: ACCEPT_ENCODING,
                    section: "12.5.3"
                }),
                "{malformed}"
            );
        }
    }

    /// Verifies: RFC 9110 section 12.4.2's `qvalue`. Technique: boundary
    /// values. Oracle: specification.
    #[test]
    fn a_qvalue_is_read_to_three_decimals_from_0_to_1() {
        for (text, quality) in [
            ("0", Some(0)),
            ("0.", Some(0)),
            ("0.001", Some(1)),
            ("0.5", Some(500)),
            ("0.999", Some(999)),
            ("1", Some(1000)),
            ("1.", Some(1000)),
            ("1.000", Some(1000)),
            ("1.001", None),
            ("0.0000", None),
            ("2", None),
            ("", None),
            ("0.a", None),
            ("0,5", None),
            (".5", None),
        ] {
            assert_eq!(qvalue(text.as_bytes()), quality, "{text}");
        }
    }

    /// Verifies: what a client that decodes codings asks for. Technique:
    /// examples. Oracle: specification, read back by the reader.
    #[test]
    fn a_client_accepts_the_codings_it_decodes_by_their_names() {
        assert_eq!(accepting(&[Coding::Zstd, Coding::Gzip]), "zstd, gzip");
        assert_eq!(accepting(&[Coding::Gzip]), "gzip");
        let written = accepting(&[Coding::Zstd, Coding::Gzip]);
        let read = Acceptance::read([written.as_bytes()]).expect("read");
        assert_eq!(read.chosen(&[Coding::Gzip]), Some(Coding::Gzip));
        assert_eq!(read.quality(Coding::Identity), 1000);
    }

    /// The body `encoded` makes of `body` by `method`, decoded back as
    /// `format`, the same coding's.
    fn round_trip<M, F>(method: M, format: F, body: &[u8]) -> Vec<u8>
    where
        M: Method,
        F: Format,
        Coding: From<M> + From<F>,
    {
        assert_eq!(Coding::from(method), Coding::from(format));
        let stream = encoded(method, body).expect("coded");
        let mut back = Vec::new();
        decoder(format, stream.as_slice(), body.len() as u64)
            .read_to_end(&mut back)
            .expect("decoded");
        back
    }

    /// Verifies: a body coded by a method is its coding's stream, and
    /// decodes to itself within its own length. Technique: every method
    /// HTTP carries.
    /// Oracle: the formats' magic numbers and the round trip.
    #[test]
    fn a_body_coded_by_each_method_is_its_stream_and_decodes_to_itself() {
        let body: Vec<u8> = (0..20_000_u32)
            .map(|at| u8::try_from(at % 251).expect("below 251"))
            .collect();
        assert_eq!(&encoded(GZIP, &body).expect("coded")[..2], &[0x1f, 0x8b]);
        assert_eq!(
            &encoded(ZSTD, &body).expect("coded")[..4],
            &[0x28, 0xb5, 0x2f, 0xfd]
        );
        assert_eq!(round_trip(GZIP, Gzip::default(), &body), body);
        assert_eq!(round_trip(ZSTD, Zstd::default(), &body), body);
    }

    /// Whether `method`'s stream of 4096 bytes decodes as `format` whole
    /// within 4096 and is refused past 4095, as the decoder's bound says.
    fn bounded<M, F>(method: M, format: F)
    where
        M: Method,
        F: Format,
        Coding: From<M> + From<F>,
    {
        let body = vec![b'a'; 4096];
        let stream = encoded(method, &body).expect("coded");
        let mut back = Vec::new();
        decoder(format, stream.as_slice(), 4096)
            .read_to_end(&mut back)
            .expect("whole at its bound");
        assert_eq!(back, body);
        let refused = decoder(format, stream.as_slice(), 4095)
            .read_to_end(&mut Vec::new())
            .expect_err("refused past its bound");
        assert!(
            matches!(
                atomos_archive_decoder::Error::of(&refused),
                Some(atomos_archive_decoder::Error::Expanded { limit: 4095, .. })
            ),
            "{}: {}",
            Coding::from(format),
            atomos_error::said(&refused)
        );
    }

    /// Verifies: the bounds of a decoded body -- what it expands to and
    /// RFC 9659's window. Technique: boundary values, a body one byte past
    /// its bound, and a Zstandard frame that names a window of 16 MiB.
    /// Oracle: the decoder's refusals.
    #[test]
    fn a_body_is_decoded_within_its_bound_and_rfc_9659_s_window() {
        bounded(GZIP, Gzip::default());
        bounded(ZSTD, Zstd::default());
        // A frame of unknown size naming a window of 2^24 bytes: its
        // header's descriptor, no size and not single-segment, then a
        // window descriptor of exponent 14 (2^(10+14)).
        let frame = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x70, 0x01, 0x00, 0x00];
        let refused = decoder(Zstd::default(), frame.as_slice(), 1 << 30)
            .read_to_end(&mut Vec::new())
            .expect_err("refused for its window");
        assert!(
            matches!(
                atomos_archive_decoder::Error::of(&refused),
                Some(atomos_archive_decoder::Error::Memory { limit: MEMORY, .. })
            ),
            "{}",
            atomos_error::said(&refused)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: the readers are total, and what a client writes reads
        /// back. Technique: property, any values of the fields' lines.
        /// Oracle: the laws -- a reading ends in codings or a refusal, every
        /// weight between 0 and 1000, and a client's own list is read back
        /// as taking each coding it names at the highest weight.
        #[test]
        fn any_field_is_read_or_refused_and_a_client_s_list_reads_back(
            values in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 0..4),
            listed in proptest::sample::subsequence(Coding::ALL.to_vec(), 0..=3),
        ) {
            let values: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
            if let Ok(applied) = applied(values.iter().copied()) {
                prop_assert!(!applied.contains(&Coding::Identity));
            }
            if let Ok(acceptance) = Acceptance::read(values.iter().copied()) {
                for coding in Coding::ALL {
                    prop_assert!(acceptance.quality(coding) <= 1000);
                }
            }
            let written = accepting(&listed);
            let read = Acceptance::read([written.as_bytes()]);
            prop_assert!(read.is_ok());
            if let Ok(read) = read {
                for coding in &listed {
                    prop_assert_eq!(read.quality(*coding), 1000);
                }
            }
        }
    }
}
