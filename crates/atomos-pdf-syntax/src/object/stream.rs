// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::stream` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the budgeted decoding through the filter chain with
// its diagnostics, the external file never read, the search for the data's
// end bounded by the next object so that all searches together stay
// linear, and the one end-of-line marker trimmed are atomos's own.

//! Streams (ISO 32000-2 section 7.3.8).
//!
//! A stream is a dictionary followed by the keyword `stream`, an
//! end-of-line marker (CR LF or LF; a lone CR is not allowed), the data,
//! an optional end-of-line marker, and the keyword `endstream`. Only an
//! indirect object can be a stream. The dictionary's `/Length`, a direct
//! or an indirect integer, is the number of bytes of the data, the marker
//! before `endstream` not counted; its `/Filter` and `/DecodeParms` name
//! the filters of section 7.4 that decode the data, in order, and their
//! parameters; an `/F` names an external file holding the data instead.
//!
//! The data is borrowed from the file, and decoded only when asked, by
//! [`Stream::decode`], every byte drawn from the document's budget.
//!
//! # A wrong `/Length`
//!
//! The `/Length` is believed where `endstream` follows the bytes it
//! counts, after white space or none. Where it does not -- the length is
//! missing, unresolvable, too short or too long -- the data's end is
//! searched for, and [`Code::StreamLengthWrong`] recorded. The search
//! takes the earlier of the first `endstream` and the first `endobj` after
//! the data's start, as `PDFium` does, so that a stream without `endstream`
//! does not swallow the objects after it; the data is the bytes before
//! that keyword, less one end-of-line marker. The search also stops at the
//! first `obj` that follows white space -- the end of the next object's
//! header `N G obj`, which every indirect object begins with: a stream
//! with neither `endstream` nor `endobj` before the next object is no
//! stream.
//!
//! That stop is the search's bound. No search reads past the header of the
//! object after its own, and the data of two different objects starts
//! after two different headers, so the searches for all the streams of a
//! file read disjoint stretches of it, each byte at most twice (once for
//! the stop, once for `endstream` before it): all of them together are
//! linear in the file's size, however many streams have a wrong length.

use std::fmt::{Debug, Display, Formatter};

use crate::context::Context;
use crate::diagnostic::Code;
use crate::filter::{self, Decoded, Filter, ImageCodec, Place};
use crate::object::keys::{DECODE_PARMS, DP, F, FILTER, LENGTH};
use crate::object::{Array, Dict, Name, Object, ObjectIdentifier};
use crate::reader::Reader;
use crate::scan::find_needle;
use crate::trivia::is_white_space_character;

/// A stream: its dictionary and its encoded data.
#[derive(Clone)]
pub struct Stream<'a> {
    dict: Dict<'a>,
    data: &'a [u8],
    offset: Option<usize>,
}

impl<'a> Stream<'a> {
    /// The stream of `data` that `dict` describes, given apart, as an
    /// inline image's are (section 8.9.7): its filters may be named by
    /// their abbreviations, `/F` for `/Filter` and `/DP` for
    /// `/DecodeParms`.
    #[must_use]
    pub fn new(data: &'a [u8], dict: Dict<'a>) -> Self {
        Self {
            dict,
            data,
            offset: None,
        }
    }

    /// The data as the file holds it, before its filters.
    #[must_use]
    pub fn raw_data(&self) -> &'a [u8] {
        self.data
    }

    /// The stream's dictionary.
    #[must_use]
    pub fn dict(&self) -> &Dict<'a> {
        &self.dict
    }

    /// The identifier of the object the stream is, if it is an indirect one.
    #[must_use]
    pub fn obj_id(&self) -> Option<ObjectIdentifier> {
        self.dict.obj_id()
    }

    /// The filters the stream names, in their order; a name the
    /// specification does not define is said as [`Code::FilterUnknown`]
    /// when the stream is decoded.
    #[must_use]
    pub fn filters(&self) -> Vec<Filter> {
        self.filters_and_params(None)
            .into_iter()
            .map(|(filter, _)| filter)
            .collect()
    }

    /// The data after its filters, every byte drawn from `context`'s
    /// budget; an image filter is handed to `codec`, or left for one.
    ///
    /// A stream whose data lives in an external file (`/F`) is never read
    /// from it: its data stays as the file holds it, said as
    /// [`Code::ExternalStream`].
    #[must_use]
    pub fn decode(&self, context: &Context, codec: Option<&dyn ImageCodec>) -> Decoded {
        let place = Place {
            object: self.obj_id(),
            offset: self.offset.and_then(|offset| u64::try_from(offset).ok()),
        };
        if matches!(
            self.dict.get::<Object<'_>>(F),
            Some(Object::String(_) | Object::Dict(_))
        ) {
            context.record(place.diagnostic(Code::ExternalStream));
            return Decoded::undecoded(self.data, context, place);
        }
        let filters = self.filters_and_params(Some((context, place)));
        filter::decode_chain(self.data, &filters, codec, context, place)
    }

    /// The stream whose dictionary `dict` was read, `r` after the
    /// end-of-line marker that follows `stream`.
    pub(super) fn read(r: &mut Reader<'a>, dict: Dict<'a>) -> Option<Self> {
        let offset = r.offset();
        // Resolved as a direct object only: a `/Length` that referred to
        // a stream would read this very length again, without end.
        let length = dict
            .get_raw(LENGTH)
            .and_then(|length| dict.origin().resolve_direct(length)?.cast::<usize>());
        let data = if let Some(data) = length.and_then(|length| r.attempt(|r| read_data(r, length)))
        {
            data
        } else {
            let data = find_data(r)?;
            dict.origin()
                .record_at(Code::StreamLengthWrong, r.data(), offset);
            data
        };
        Some(Self {
            dict,
            data,
            offset: Some(offset),
        })
    }

    /// Each filter with its parameters; an unknown name is said, when a
    /// context is given, and left out.
    fn filters_and_params(&self, said: Option<(&Context, Place)>) -> Vec<(Filter, Dict<'a>)> {
        let unknown = |name: &Name<'_>| {
            let filter = Filter::from_name(name);
            if filter.is_none()
                && let Some((context, place)) = said
            {
                context.record(place.diagnostic(Code::FilterUnknown));
            }
            filter
        };
        let mut collected = Vec::new();
        if let Some(name) = self
            .dict
            .get::<Name<'_>>(F)
            .or_else(|| self.dict.get::<Name<'_>>(FILTER))
        {
            let params = self
                .dict
                .get::<Dict<'_>>(DP)
                .or_else(|| self.dict.get::<Dict<'_>>(DECODE_PARMS))
                .unwrap_or_default();
            if let Some(filter) = unknown(&name) {
                collected.push((filter, params));
            }
        } else if let Some(names) = self
            .dict
            .get::<Array<'_>>(F)
            .or_else(|| self.dict.get::<Array<'_>>(FILTER))
        {
            let mut params = self
                .dict
                .get::<Array<'_>>(DP)
                .or_else(|| self.dict.get::<Array<'_>>(DECODE_PARMS))
                .map(|array| array.iter::<Object<'_>>());
            for name in names.iter::<Name<'_>>() {
                let params = params
                    .as_mut()
                    .and_then(Iterator::next)
                    .and_then(Object::cast::<Dict<'_>>)
                    .unwrap_or_default();
                if let Some(filter) = unknown(&name) {
                    collected.push((filter, params));
                }
            }
        }
        collected
    }
}

/// Two streams are equal where their dictionaries' bytes and their data
/// are.
impl PartialEq for Stream<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.dict == other.dict && self.data == other.data
    }
}

/// The length of the data.
impl Debug for Stream<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "Stream (len: {})", self.data.len())
    }
}

/// The length of the data.
impl Display for Stream<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "Stream (len: {})", self.data.len())
    }
}

/// Moves over the keyword `stream` and the end-of-line marker after it,
/// white space and comments before it. Spaces and tabs before the marker,
/// and a lone CR as the marker, are read too.
pub(crate) fn skip_stream_start(r: &mut Reader<'_>) -> Option<()> {
    r.skip_white_spaces_and_comments();
    r.read_keyword(b"stream")?;
    r.forward_while(|byte| matches!(byte, b' ' | b'\t'));
    r.read_eol()
}

/// The `length` bytes at `r`, where `endstream` follows them after white
/// space or none.
fn read_data<'a>(r: &mut Reader<'a>, length: usize) -> Option<&'a [u8]> {
    let data = r.read_bytes(length)?;
    r.skip_white_spaces();
    r.forward_tag(b"endstream")?;
    Some(data)
}

/// What ends a search for a stream's data.
#[derive(Clone, Copy, PartialEq)]
enum Stop {
    /// The keyword `endobj`, at the position found.
    EndObject,
    /// The `obj` of the next object's header, at the position found.
    NextObject,
}

/// The data at `r`, ended by the first `endstream` or `endobj` before the
/// next object's header; `r` is moved past `endstream`, or to `endobj`.
fn find_data<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let tail = r.tail()?;
    let stop = next_stop(tail);
    let window = tail.get(..stop.map_or(tail.len(), |(at, _)| at))?;
    if let Some(end) = find_needle(window, b"endstream") {
        r.skip_bytes(end.checked_add(b"endstream".len())?)?;
        return Some(without_eol(window.get(..end)?));
    }
    let (at, _) = stop.filter(|(_, stop)| *stop == Stop::EndObject)?;
    r.skip_bytes(at)?;
    Some(without_eol(window))
}

/// The first `endobj`, or the first `obj` after white space, in `data`.
fn next_stop(data: &[u8]) -> Option<(usize, Stop)> {
    let mut from = 0_usize;
    loop {
        let found = from.checked_add(find_needle(data.get(from..)?, b"obj")?)?;
        if let Some(start) = found.checked_sub(b"end".len())
            && data.get(start..found) == Some(b"end")
        {
            return Some((start, Stop::EndObject));
        }
        if let Some(before) = found.checked_sub(1)
            && data
                .get(before)
                .copied()
                .is_some_and(is_white_space_character)
        {
            return Some((found, Stop::NextObject));
        }
        from = found.checked_add(1)?;
    }
}

/// `data` without one end-of-line marker at its end.
fn without_eol(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\r\n")
        .or_else(|| data.strip_suffix(b"\n"))
        .or_else(|| data.strip_suffix(b"\r"))
        .unwrap_or(data)
}
