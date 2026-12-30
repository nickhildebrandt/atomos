// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/object/stream.rs`; the budgeted
//! decoding through the filter chain with its diagnostics, the filters read as
//! listed, the external file never read, the search for the data's end bounded
//! by the next object and the one end-of-line marker trimmed are atomos's own.
//!
//! Streams (ISO 32000-2 section 7.3.8). The search for a stream's end is
//! bounded by the next object, so that all searches together stay linear
//! in the file.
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

use atomos_budget::HeldVec;

use crate::context::Context;
use crate::diagnostic::Code;
use crate::encryption::{CryptFilter, DECRYPTION_ROOM};
use crate::filter::{self, Decoded, Filter, ImageCodec, Place};
use crate::object::keys::{DECODE_PARMS, F, FILTER, IDENTITY, LENGTH, NAME};
use crate::object::{Array, Dictionary, Name, Object, ObjectIdentifier, Watch};
use crate::reader::SyntaxReader;
use crate::scan::first_occurrence;
use crate::trivia::is_white_space_character;

/// A stream: its dictionary and its encoded data.
#[derive(Clone)]
pub struct Stream<'a> {
    dictionary: Dictionary<'a>,
    data: &'a [u8],
    offset: Option<usize>,
}

impl<'a> Stream<'a> {
    /// The stream of `data` that `dictionary` describes, given apart, as
    /// an inline image's are (section 8.9.7): its abbreviated keys, `/F`
    /// for `/Filter` and `/DP` for `/DecodeParms` among them, were given
    /// their names when its dictionary was read
    /// ([`Dictionary::read_inline`]), so its filters are read by their
    /// names as any stream's.
    #[must_use]
    pub fn new(data: &'a [u8], dictionary: Dictionary<'a>) -> Self {
        Self {
            dictionary,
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
    pub fn dictionary(&self) -> &Dictionary<'a> {
        &self.dictionary
    }

    /// The identifier of the object the stream is, if it is an indirect one.
    #[must_use]
    pub fn object_identifier(&self) -> Option<ObjectIdentifier> {
        self.dictionary.object_identifier()
    }

    /// The filters the stream names, in their order, read as they are
    /// listed; a name the specification does not define is left out here,
    /// and said as [`Code::FilterUnknown`] when the stream is decoded.
    pub fn filters(&self) -> impl Iterator<Item = Filter> + use<'a> {
        let (single, listed) = self.filter_names(None);
        single
            .into_iter()
            .chain(
                listed
                    .into_iter()
                    .flat_map(|names| names.iter::<Name<'a>>()),
            )
            .filter_map(|name| Filter::from_name(&name))
    }

    /// The data after its filters, every byte drawn from `context`'s
    /// budget; an image filter is handed to `codec`, or left for one.
    ///
    /// A stream whose data lives in an external file (`/F`) is never read
    /// from it: its data stays as the file holds it, said as
    /// [`Code::ExternalStream`].
    #[must_use]
    pub fn decode(&self, context: &Context, codec: Option<&dyn ImageCodec>) -> Decoded {
        self.decode_watched(context, codec, &Watch::default())
    }

    /// [`Self::decode`], each stop of the budget in reading the stream's
    /// filters and their parameters noted in `watch`.
    pub(crate) fn decode_watched(
        &self,
        context: &Context,
        codec: Option<&dyn ImageCodec>,
        watch: &Watch,
    ) -> Decoded {
        let place = Place {
            object: self.object_identifier(),
            offset: self.offset.and_then(|offset| u64::try_from(offset).ok()),
        };
        match self.dictionary.get_watched::<Object<'_>>(F, Some(watch)) {
            Some(Object::String(_) | Object::Dictionary(_)) => {
                context.record(place.diagnostic(Code::ExternalStream));
                return Decoded::undecoded(self.data, context, place);
            }
            None | Some(Object::Null(_)) => {}
            Some(_) => context.record(place.diagnostic(Code::StreamFileIgnored)),
        }
        // The list of filters holds its bytes of the budget as it grows: a
        // document names as many as it likes (REQ-PDF-5).
        let mut filters = HeldVec::new(context.budget());
        if let Err(refusal) = filters.extend(self.filters_and_parameters(context, place, watch)) {
            return Decoded::refused(refusal, context, place);
        }
        // Reading the filters and their parameters walks them, which
        // spends work: where the budget or the request stopped this very
        // reading, a filter or a parameter may be missing, and the data is
        // left as the file holds it, incomplete, never decoded by fewer of
        // the filters it names than a stop left unread (REQ-PDF-6,
        // REQ-PDF-9).
        if watch.stopped() {
            return Decoded::undecoded(self.data, context, place);
        }
        let Some((security, object)) = self.dictionary.origin().encrypted_object() else {
            return filter::decode_chain(self.data, &filters, codec, context, place);
        };
        // A `/Crypt` filter names its crypt filter in its parameters'
        // `/Name`, `/Identity` where it names none (section 7.4.10).
        let named = filters
            .iter()
            .find(|(filter, _)| *filter == Filter::Crypt)
            .map(|(_, parameters)| {
                parameters
                    .get::<Name<'_>>(NAME)
                    .map_or_else(|| IDENTITY.to_vec(), |name| name.to_vec())
            });
        let (crypt, mixed) = security.stream_filter(&self.dictionary, named.as_deref());
        if mixed {
            context.record(place.diagnostic(Code::EncryptionMixed));
        }
        if crypt == CryptFilter::Identity {
            return filter::decode_chain(self.data, &filters, codec, context, place);
        }
        let mut plain = HeldVec::new(context.budget());
        match plain.writing(self.data.len() + DECRYPTION_ROOM, |out| {
            security.decrypt(crypt, object, self.data, out)
        }) {
            Ok(Ok(())) => filter::decode_chain(&plain, &filters, codec, context, place),
            Ok(Err(_)) => {
                context.record(place.diagnostic(Code::DecryptionFailed));
                Decoded::undecoded(&[], context, place)
            }
            Err(exhausted) => Decoded::refused(exhausted, context, place),
        }
    }

    /// The stream whose dictionary `dictionary` was read, `reader` after the
    /// end-of-line marker that follows `stream`.
    pub(super) fn read(reader: &mut SyntaxReader<'a>, dictionary: Dictionary<'a>) -> Option<Self> {
        let offset = reader.offset();
        // Resolved as a direct object only: a `/Length` that referred to
        // a stream would read this very length again, without end.
        let length = dictionary.value(LENGTH).and_then(|length| {
            let origin = dictionary.origin();
            origin.cast::<usize>(origin.resolve_direct(length)?)
        });
        let data = if let Some(data) =
            length.and_then(|length| reader.attempt(|reader| read_data(reader, length)))
        {
            data
        } else {
            let data = find_data(reader)?;
            dictionary
                .origin()
                .record_at(Code::StreamLengthWrong, reader.data(), offset);
            data
        };
        Some(Self {
            dictionary,
            data,
            offset: Some(offset),
        })
    }

    /// The filter the stream's `/Filter` names alone, or else the list it
    /// names, its reading's stops noted in `watch`, if one is given. An
    /// `/F` names an external file (Table 5), never a filter: only an
    /// inline image abbreviates `/Filter`, and its dictionary's reading
    /// expands it.
    fn filter_names<'w>(&self, watch: Option<&'w Watch>) -> (Option<Name<'w>>, Option<Array<'w>>)
    where
        'a: 'w,
    {
        match self.dictionary.get_watched::<Object<'w>>(FILTER, watch) {
            Some(Object::Name(name)) => (Some(name), None),
            Some(Object::Array(names)) => (None, Some(names)),
            _ => (None, None),
        }
    }

    /// Each filter with its parameters, read as they are listed, their
    /// reading's stops noted in `watch`; an unknown name is said and left
    /// out.
    fn filters_and_parameters<'w>(
        &self,
        context: &'w Context,
        place: Place,
        watch: &'w Watch,
    ) -> impl Iterator<Item = (Filter, Dictionary<'w>)> + use<'a, 'w>
    where
        'a: 'w,
    {
        let (single, names) = self.filter_names(Some(watch));
        let single = single.map(|name| {
            let parameters = self
                .dictionary
                .get_watched::<Dictionary<'w>>(DECODE_PARMS, Some(watch))
                .unwrap_or_default();
            (name, parameters)
        });
        let listed = names.map(|names| {
            let mut parameters = self
                .dictionary
                .get_watched::<Array<'w>>(DECODE_PARMS, Some(watch))
                .map(|array| array.iter::<Object<'w>>());
            names.iter::<Name<'w>>().map(move |name| {
                let parameters = parameters
                    .as_mut()
                    .and_then(Iterator::next)
                    .and_then(Object::cast::<Dictionary<'w>>)
                    .unwrap_or_default();
                (name, parameters)
            })
        });
        single
            .into_iter()
            .chain(listed.into_iter().flatten())
            .filter_map(move |(name, parameters)| {
                let filter = Filter::from_name(&name);
                if filter.is_none() {
                    context.record(place.diagnostic(Code::FilterUnknown));
                }
                Some((filter?, parameters))
            })
    }
}

/// Two streams are equal where their dictionaries' bytes and their data
/// are.
impl PartialEq for Stream<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.dictionary == other.dictionary && self.data == other.data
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
pub(crate) fn skip_stream_start(reader: &mut SyntaxReader<'_>) -> Option<()> {
    reader.skip_white_spaces_and_comments();
    reader.read_keyword(b"stream")?;
    reader.forward_while(|byte| matches!(byte, b' ' | b'\t'));
    reader.read_end_of_line()
}

/// The `length` bytes at `reader`, where `endstream` follows them after white
/// space or none.
fn read_data<'a>(reader: &mut SyntaxReader<'a>, length: usize) -> Option<&'a [u8]> {
    let data = reader.read_bytes(length)?;
    reader.skip_white_spaces();
    reader.forward_tag(b"endstream")?;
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

/// The data at `reader`, ended by the first `endstream` or `endobj` before the
/// next object's header; `reader` is moved past `endstream`, or to `endobj`.
fn find_data<'a>(reader: &mut SyntaxReader<'a>) -> Option<&'a [u8]> {
    let tail = reader.tail()?;
    let stop = next_stop(tail);
    let window = tail.get(..stop.map_or(tail.len(), |(at, _)| at))?;
    if let Some(end) = first_occurrence(window, b"endstream") {
        reader.skip_bytes(end.checked_add(b"endstream".len())?)?;
        return Some(without_end_of_line(window.get(..end)?));
    }
    let (at, _) = stop.filter(|(_, stop)| *stop == Stop::EndObject)?;
    reader.skip_bytes(at)?;
    Some(without_end_of_line(window))
}

/// The first `endobj`, or the first `obj` after white space, in `data`.
fn next_stop(data: &[u8]) -> Option<(usize, Stop)> {
    let mut from = 0_usize;
    loop {
        let found = from.checked_add(first_occurrence(data.get(from..)?, b"obj")?)?;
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
fn without_end_of_line(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\r\n")
        .or_else(|| data.strip_suffix(b"\n"))
        .or_else(|| data.strip_suffix(b"\r"))
        .unwrap_or(data)
}
