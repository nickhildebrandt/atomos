// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A message's content as an observer reads it: how it is framed, by the
//! rules RFC 9112 section 6.3 gives the recipient, with every reading two
//! parties might not share said; and chunks read as a lenient server
//! reads them.

use super::{Ambiguity, Field};

/// How a content is delimited, as its recipient reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Framed {
    /// No content.
    Empty,
    /// This many bytes.
    Length(u64),
    /// Chunks.
    Chunked,
    /// To the connection's close.
    Close,
    /// What follows is no more HTTP/1 (a tunnel, an upgrade, a framing the
    /// recipient refuses): it is not read.
    Opaque,
}

/// Whether `name` is `field`'s, in any case.
pub(super) fn named(field: &Field, name: &[u8]) -> bool {
    field.name.eq_ignore_ascii_case(name)
}

/// The elements of a comma-separated list field's values, each trimmed of
/// white space, empty ones left out.
fn elements<'a>(fields: &'a [Field], name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    fields
        .iter()
        .filter(move |field| named(field, name))
        .flat_map(|field| field.value.split(|&byte| byte == b','))
        .map(crate::grammar::trimmed)
        .filter(|element| !element.is_empty())
}

/// How the content after a head with `fields` is framed, where its framing
/// is its fields' -- a request's, or a response that may have content: by
/// `Transfer-Encoding` where chunked comes last, before any
/// `Content-Length`; to the close for a response whose last coding is
/// another (`request` false) and opaque for such a request, which a server
/// refuses; else by `Content-Length`; else none for a request and to the
/// close for a response. Every reading two parties might not share said
/// into `ambiguities`.
pub(super) fn framed(fields: &[Field], request: bool, ambiguities: &mut Vec<Ambiguity>) -> Framed {
    let codings: Vec<&[u8]> = elements(fields, b"transfer-encoding").collect();
    let lengths: Vec<&[u8]> = elements(fields, b"content-length").collect();
    let transferred = fields
        .iter()
        .any(|field| named(field, b"transfer-encoding"));
    if transferred {
        if !lengths.is_empty() {
            ambiguities.push(Ambiguity::LengthAndChunked);
        }
        if codings.iter().any(|coding| {
            !coding.eq_ignore_ascii_case(b"chunked") && !coding.eq_ignore_ascii_case(b"identity")
        }) || codings.is_empty()
        {
            ambiguities.push(Ambiguity::TransferCodingUnknown);
        }
        let chunked = codings
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case(b"chunked"));
        if codings
            .iter()
            .filter(|coding| coding.eq_ignore_ascii_case(b"chunked"))
            .count()
            > usize::from(chunked)
        {
            ambiguities.push(Ambiguity::ChunkedTwice);
        }
        return match (chunked, request) {
            (true, _) => Framed::Chunked,
            (false, true) => Framed::Opaque,
            (false, false) => Framed::Close,
        };
    }
    let Some(first) = lengths.first() else {
        if fields.iter().any(|field| named(field, b"content-length")) {
            ambiguities.push(Ambiguity::LengthInvalid);
            return if request {
                Framed::Opaque
            } else {
                Framed::Close
            };
        }
        return if request {
            Framed::Empty
        } else {
            Framed::Close
        };
    };
    if lengths.iter().any(|length| length != first) {
        ambiguities.push(Ambiguity::LengthsDiffer);
        return if request {
            Framed::Opaque
        } else {
            Framed::Close
        };
    }
    if lengths.len() > 1 {
        ambiguities.push(Ambiguity::LengthRepeated);
    }
    match decimal(first) {
        Some(0) => Framed::Empty,
        Some(length) => Framed::Length(length),
        None => {
            ambiguities.push(Ambiguity::LengthInvalid);
            if request {
                Framed::Opaque
            } else {
                Framed::Close
            }
        }
    }
}

/// `digits` as a decimal number, where they are one and it fits.
fn decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    digits.iter().try_fold(0_u64, |number, &digit| {
        number.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })
}

/// A chunk's size line, read as a lenient server reads it: its hexadecimal
/// digits after any white space, then white space or extensions; none where
/// it holds no digit or more than a number of 64 bits.
pub(super) fn chunk_size(line: &[u8], ambiguities: &mut Vec<Ambiguity>) -> Option<u64> {
    let trimmed = crate::grammar::trimmed(line);
    if trimmed.len() != line.len() {
        ambiguities.push(Ambiguity::ChunkSizeWhiteSpace);
    }
    let end = trimmed
        .iter()
        .position(|byte| !byte.is_ascii_hexdigit())
        .unwrap_or(trimmed.len());
    let (digits, after) = trimmed.split_at(end);
    if digits.is_empty() {
        return None;
    }
    let after = crate::grammar::trimmed(after);
    if !after.is_empty() && after[0] != b';' {
        return None;
    }
    if after.len() < trimmed.len() - end {
        ambiguities.push(Ambiguity::ChunkSizeWhiteSpace);
    }
    let digits = &digits[digits
        .iter()
        .position(|&digit| digit != b'0')
        .unwrap_or(digits.len())..];
    if digits.len() > 16 {
        return None;
    }
    Some(digits.iter().fold(0_u64, |size, &digit| {
        size << 4 | u64::from(char::from(digit).to_digit(16).unwrap_or(0))
    }))
}
