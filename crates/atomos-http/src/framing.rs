// SPDX-License-Identifier: Apache-2.0

//! Follows `ureq-proto`: `src/body.rs`, `src/ext.rs`, `src/error.rs`; every
//! ambiguous framing refused is atomos's own.
//!
//! How a message's content is delimited (RFC 9112 section 6.3), read as
//! strictly as one message must read the same to every party: one
//! `Content-Length` of one number, or one `Transfer-Encoding` of
//! `chunked` alone, never both; a response's content otherwise read to the
//! connection's close; no content at all on a response to `HEAD`, on a
//! `1xx`, `204` or `304`, and on a `2xx` to `CONNECT`. Every other reading
//! RFC 9112 lets a recipient make -- a list of equal lengths, codings
//! before `chunked`, `Transfer-Encoding` beside a length taken over it --
//! is refused here: two parties that frame one message two ways are how
//! a request is smuggled (section 11.2; API-1116).

use crate::{Fields, Invalid};

/// How a message's content is delimited by its own fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No content: neither `Content-Length` nor `Transfer-Encoding`.
    Empty,
    /// `Content-Length`'s bytes.
    Length(u64),
    /// Chunks, to the last, and a trailer section
    /// (`Transfer-Encoding: chunked`).
    Chunked,
}

impl Framing {
    /// Whether it delimits no byte of content.
    #[must_use]
    pub fn is_empty(self) -> bool {
        matches!(self, Self::Empty | Self::Length(0))
    }

    /// The name of the field that says it: `Transfer-Encoding` for chunks,
    /// `Content-Length` otherwise.
    pub(crate) fn field(self) -> &'static str {
        match self {
            Self::Empty | Self::Length(_) => "Content-Length",
            Self::Chunked => "Transfer-Encoding",
        }
    }

    /// The field that says it, written after `out`: none for no content.
    pub(crate) fn write(self, out: &mut Vec<u8>) {
        match self {
            Self::Empty => {}
            Self::Length(length) => {
                let mut buffer = [0_u8; 20];
                crate::write_field(out, b"Content-Length", digits(length, &mut buffer));
            }
            Self::Chunked => crate::write_field(out, b"Transfer-Encoding", b"chunked"),
        }
    }
}

/// How a response's content is delimited: by its fields, or by the close
/// of its connection, which only a response's may be (RFC 9112 section
/// 6.3, rule 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delimitation {
    /// By its own fields.
    Framed(Framing),
    /// To the connection's close: a response with neither field.
    Close,
}

atomos_error::error! {
    /// Why a message's content has no framing a party may read it by.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unframed {
        /// Both `Transfer-Encoding` and `Content-Length`: a message that could
        /// be smuggled (RFC 9112 section 6.3, rule 3).
        #[error("the message names both Transfer-Encoding and Content-Length (RFC 9112 section 6.3)")]
        Both,
        /// A `Transfer-Encoding` other than one field of `chunked` alone.
        #[error(
            "the message's Transfer-Encoding is not one field of chunked alone, the one coding atomos reads (RFC 9112 section 6.1)"
        )]
        Coding,
        /// A `Content-Length` other than one field of one number.
        #[error("the message's Content-Length is not one field of one number (RFC 9110 section 8.6)")]
        Length,
        /// A length above what the reader takes.
        #[error("the message's Content-Length of {length} bytes is above the {most} its reader takes")]
        Large {
            /// The length the message names.
            length: u64,
            /// The most the reader takes.
            most: u64,
        },
        /// Content framed on a `CONNECT` request, which has none (RFC 9110
        /// section 9.3.6): its bytes would be taken for the tunnel's by one
        /// party and for the request's by another.
        #[error("the CONNECT request frames content, which it has none of (RFC 9110 section 9.3.6)")]
        Contentless,
    }
}

/// The fields a sending machine writes itself, which a caller's head may
/// not hold (RFC 9110 section 7.6.1's connection fields, and the framing
/// fields).
pub(crate) const OWN: [&str; 9] = [
    "Content-Length",
    "Transfer-Encoding",
    "Connection",
    "Upgrade",
    "Expect",
    "TE",
    "Trailer",
    "Keep-Alive",
    "Proxy-Connection",
];

/// The first of `trailers` that frames the message, routes it or rules
/// its connection -- a field of the machine's own, or `Host` -- and so is
/// never sent or taken as a trailer (RFC 9110 section 6.5.1).
pub(crate) fn untrailed(trailers: &Fields) -> Option<&'static str> {
    OWN.iter()
        .chain(&["Host"])
        .find(|name| trailers.iter().any(|field| field.named(name)))
        .copied()
}

/// The first of `fields` that is the sending machine's own to write.
///
/// # Errors
///
/// [`Invalid::Framing`], naming it.
pub(crate) fn unowned(fields: &Fields) -> Result<(), Invalid> {
    match OWN
        .iter()
        .find(|name| fields.iter().any(|field| field.named(name)))
    {
        Some(name) => Err(Invalid::Framing { name }),
        None => Ok(()),
    }
}

/// How the content of a message with `fields` is delimited by them,
/// refused above `most`: a request's always, a response's where its
/// status and its request's method let it have content.
///
/// # Errors
///
/// [`Unframed`]: both fields, a coding other than `chunked` alone, a
/// length other than one number, or a length above `most`.
pub(crate) fn of(fields: &Fields, most: u64) -> Result<Option<Framing>, Unframed> {
    let codings = fields.count("Transfer-Encoding");
    let lengths = fields.count("Content-Length");
    match (codings, lengths) {
        (0, 0) => Ok(None),
        (0, 1) => {
            let length = fields
                .get("Content-Length")
                .and_then(decimal)
                .ok_or(Unframed::Length)?;
            if length > most {
                return Err(Unframed::Large { length, most });
            }
            Ok(Some(Framing::Length(length)))
        }
        (0, _) => Err(Unframed::Length),
        (1, 0) => {
            if fields
                .get("Transfer-Encoding")
                .is_some_and(|coding| coding.eq_ignore_ascii_case(b"chunked"))
            {
                Ok(Some(Framing::Chunked))
            } else {
                Err(Unframed::Coding)
            }
        }
        (_, 0) => Err(Unframed::Coding),
        _ => Err(Unframed::Both),
    }
}

/// How a request with `fields` frames its content (RFC 9112 section 6.3,
/// rules 3 to 6): by its fields alone, whatever its method -- a server
/// that read a `GET`'s length as no content would read the content as the
/// next request.
///
/// # Errors
///
/// [`Unframed`], as [`of`] refuses.
pub(crate) fn request(fields: &Fields, most: u64) -> Result<Framing, Unframed> {
    Ok(of(fields, most)?.unwrap_or(Framing::Empty))
}

/// How a response with `fields` and `status`, to a request by `method`,
/// delimits its content (RFC 9112 section 6.3, rules 1, 2 and 8): none to
/// `HEAD` and on a `1xx`, a `204` or a `304`, whatever their fields say,
/// which must still read; none on a `2xx` to `CONNECT`, whose framing
/// fields a client ignores (rule 2); its fields', or the connection's
/// close, otherwise.
///
/// # Errors
///
/// [`Unframed`], as [`of`] refuses.
pub(crate) fn response(
    fields: &Fields,
    status: u16,
    method: Method,
    most: u64,
) -> Result<Delimitation, Unframed> {
    if method == Method::Connect && (200..300).contains(&status) {
        return Ok(Delimitation::Framed(Framing::Empty));
    }
    if method == Method::Head || status < 200 || status == 204 || status == 304 {
        of(fields, u64::MAX)?;
        return Ok(Delimitation::Framed(Framing::Empty));
    }
    Ok(of(fields, most)?.map_or(Delimitation::Close, Delimitation::Framed))
}

/// How a response with `fields` and `status`, to a request by `method`,
/// is framed as a proxy passes it back (RFC 9110 sections 8.6 and 9.3.2,
/// RFC 9112 section 6.3): as its fields say -- a `HEAD`'s and a `304`'s
/// too, whose length tells that of the content they do not carry, and
/// which the proxy's own server machine writes without content -- none on
/// a `1xx` and a `204`, which carry no framing, and on a `2xx` to
/// `CONNECT`; and in chunks where it is read to its close, so that the
/// proxy's connection to its client outlives the content.
///
/// # Errors
///
/// [`Unframed`], as [`of`] refuses, with no bound on a length.
pub(crate) fn passed(fields: &Fields, status: u16, method: Method) -> Result<Framing, Unframed> {
    let framed = of(fields, u64::MAX)?;
    if status < 200 || status == 204 || (method == Method::Connect && status < 300) {
        return Ok(Framing::Empty);
    }
    Ok(match framed {
        Some(framing) => framing,
        None if method == Method::Head || status == 304 => Framing::Empty,
        None => Framing::Chunked,
    })
}

/// A request's method as its response's framing depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    /// `HEAD`: a response without content.
    Head,
    /// `CONNECT`: a tunnel on a `2xx`.
    Connect,
    /// Any other.
    Other,
}

impl Method {
    /// The kind of `method`.
    pub(crate) fn of(method: &str) -> Self {
        match method {
            "HEAD" => Self::Head,
            "CONNECT" => Self::Connect,
            _ => Self::Other,
        }
    }
}

/// `value`'s decimal digits, written on the stack into `buffer`: at most
/// twenty, as many as a `u64` has.
pub(crate) fn digits(value: u64, buffer: &mut [u8; 20]) -> &[u8] {
    let mut at = buffer.len();
    let mut rest = value;
    loop {
        at -= 1;
        buffer[at] = b'0' + u8::try_from(rest % 10).unwrap_or(0);
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    &buffer[at..]
}

/// The number `digits` writes in decimal digits alone, where it fits.
pub(crate) fn decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{Delimitation, Framing, Method, Unframed, decimal, of, request, response, unowned};
    use crate::{Fields, Invalid};

    fn fields(lines: &[(&str, &str)]) -> Fields {
        lines
            .iter()
            .try_fold(Fields::default(), |fields, (name, value)| {
                fields.with(name, value)
            })
            .expect("fields")
    }

    /// Verifies: REQ-HTTP-8. Technique: decision-table, partition, boundary.
    /// Oracle: specification.
    #[test]
    fn a_request_is_framed_by_one_length_or_by_chunks_and_never_otherwise() {
        // Partition of RFC 9112 section 6.3's rules for a request, each
        // reading RFC 9112 allows a recipient beyond the strictest refused.
        let framed = |lines: &[(&str, &str)]| request(&fields(lines), 1000);
        assert_eq!(framed(&[]), Ok(Framing::Empty));
        assert_eq!(framed(&[("Content-Length", "12")]), Ok(Framing::Length(12)));
        assert_eq!(
            framed(&[("content-length", "012")]),
            Ok(Framing::Length(12))
        );
        assert_eq!(framed(&[("Content-Length", "0")]), Ok(Framing::Length(0)));
        assert_eq!(
            framed(&[("Transfer-Encoding", "chunked")]),
            Ok(Framing::Chunked)
        );
        assert_eq!(
            framed(&[("Transfer-Encoding", "Chunked")]),
            Ok(Framing::Chunked)
        );
        for (lines, why) in [
            (
                &[("Content-Length", "12"), ("Content-Length", "12")][..],
                Unframed::Length,
            ),
            (&[("Content-Length", "12, 12")], Unframed::Length),
            (&[("Content-Length", "12,")], Unframed::Length),
            (&[("Content-Length", "+12")], Unframed::Length),
            (&[("Content-Length", "-1")], Unframed::Length),
            (&[("Content-Length", "0x10")], Unframed::Length),
            (&[("Content-Length", "")], Unframed::Length),
            (
                &[("Content-Length", "18446744073709551616")],
                Unframed::Length,
            ),
            (
                &[("Content-Length", "1001")],
                Unframed::Large {
                    length: 1001,
                    most: 1000,
                },
            ),
            (&[("Transfer-Encoding", "gzip, chunked")], Unframed::Coding),
            (
                &[("Transfer-Encoding", "chunked, chunked")],
                Unframed::Coding,
            ),
            (&[("Transfer-Encoding", "chunked,")], Unframed::Coding),
            (&[("Transfer-Encoding", ",chunked")], Unframed::Coding),
            (&[("Transfer-Encoding", "chunked;q=1")], Unframed::Coding),
            (&[("Transfer-Encoding", "identity")], Unframed::Coding),
            (&[("Transfer-Encoding", "")], Unframed::Coding),
            (
                &[
                    ("Transfer-Encoding", "chunked"),
                    ("Transfer-Encoding", "chunked"),
                ],
                Unframed::Coding,
            ),
            (
                &[("Transfer-Encoding", "chunked"), ("Content-Length", "3")],
                Unframed::Both,
            ),
            (
                &[("Content-Length", "3"), ("Transfer-Encoding", "gzip")],
                Unframed::Both,
            ),
        ] {
            assert_eq!(framed(lines), Err(why), "{lines:?}");
        }
    }

    /// Verifies: REQ-HTTP-9, REQ-HTTP-8. Technique: decision-table, partition.
    /// Oracle: specification.
    #[test]
    fn a_response_is_framed_by_its_status_and_its_request_s_method() {
        let framed = |status, method, lines: &[(&str, &str)]| {
            response(&fields(lines), status, Method::of(method), 1000)
        };
        let empty = Ok(Delimitation::Framed(Framing::Empty));
        assert_eq!(framed(200, "GET", &[]), Ok(Delimitation::Close));
        assert_eq!(
            framed(200, "GET", &[("Content-Length", "5")]),
            Ok(Delimitation::Framed(Framing::Length(5)))
        );
        assert_eq!(
            framed(500, "POST", &[("Transfer-Encoding", "chunked")]),
            Ok(Delimitation::Framed(Framing::Chunked))
        );
        // A HEAD's and a 304's fields speak of another response: held to
        // the grammar, and no content read whatever they say.
        assert_eq!(framed(200, "HEAD", &[("Content-Length", "50000")]), empty);
        assert_eq!(
            framed(304, "GET", &[("Transfer-Encoding", "chunked")]),
            empty
        );
        assert_eq!(framed(200, "HEAD", &[]), empty);
        assert_eq!(
            framed(200, "HEAD", &[("Content-Length", "x")]),
            Err(Unframed::Length)
        );
        // No content may be: a framing field read, and its content none.
        for status in [100, 101, 199, 204] {
            assert_eq!(framed(status, "GET", &[]), empty, "{status}");
            assert_eq!(
                framed(status, "GET", &[("Content-Length", "0")]),
                empty,
                "{status}"
            );
            assert_eq!(
                framed(status, "GET", &[("Content-Length", "0, 0")]),
                Err(Unframed::Length),
                "{status}"
            );
        }
        // A tunnel's 2xx: its framing fields ignored, whatever they say
        // (RFC 9112 section 6.3, rule 2).
        assert_eq!(framed(200, "CONNECT", &[]), empty);
        assert_eq!(
            framed(200, "CONNECT", &[("Transfer-Encoding", "chunked")]),
            empty
        );
        assert_eq!(framed(200, "CONNECT", &[("Content-Length", "x")]), empty);
        assert_eq!(framed(407, "CONNECT", &[]), Ok(Delimitation::Close));
        assert_eq!(
            framed(200, "GET", &[("Content-Length", "1001")]),
            Err(Unframed::Large {
                length: 1001,
                most: 1000
            })
        );
    }

    /// Verifies: REQ-HTTP-10. Technique: partition. Oracle: specification.
    #[test]
    fn a_framing_is_written_as_the_field_that_says_it() {
        let written = |framing: Framing| {
            let mut out = Vec::new();
            framing.write(&mut out);
            out
        };
        assert_eq!(written(Framing::Empty), b"");
        assert_eq!(written(Framing::Length(42)), b"Content-Length: 42\r\n");
        assert_eq!(written(Framing::Chunked), b"Transfer-Encoding: chunked\r\n");
        assert!(Framing::Empty.is_empty());
        assert!(Framing::Length(0).is_empty());
        assert!(!Framing::Length(1).is_empty());
        assert!(!Framing::Chunked.is_empty());
        assert_eq!(of(&Fields::default(), 0), Ok(None));
    }

    /// Verifies: REQ-HTTP-10. Technique: partition. Oracle: specification.
    #[test]
    fn a_caller_s_head_holds_none_of_the_machine_s_own_fields() {
        assert_eq!(unowned(&fields(&[("Accept", "*/*")])), Ok(()));
        for name in super::OWN {
            assert_eq!(
                unowned(&fields(&[
                    ("Accept", "*/*"),
                    (&name.to_ascii_lowercase(), "x")
                ])),
                Err(Invalid::Framing { name }),
                "{name}"
            );
        }
    }

    /// Verifies: REQ-HTTP-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_length_is_digits_alone_within_sixty_four_bits() {
        assert_eq!(decimal(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(decimal(b"18446744073709551616"), None);
        assert_eq!(decimal(b""), None);
        assert_eq!(decimal(b" 1"), None);
    }

    /// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_names_its_rule() {
        for why in [
            Unframed::Both,
            Unframed::Coding,
            Unframed::Length,
            Unframed::Large { length: 2, most: 1 },
            Unframed::Contentless,
        ] {
            let said = why.to_string();
            assert!(said.starts_with("the "), "{said}");
        }
    }
}
