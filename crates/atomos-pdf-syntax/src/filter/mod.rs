// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the budgeted chain, the codec interface and the diagnostics are
// atomos's own.

//! The stream filters of ISO 32000-2 section 7.4, and `BrotliDecode`.
//!
//! A stream's filters run in the order its `/Filter` names them, each on
//! the previous one's output, and each writes into an `Output` that
//! reserves its bytes of a child budget before it grows: the child holds
//! one stream to [`Limits::stream_limit`] of its encoded size, and the
//! document's budget above it holds every stream together (REQ-PDF-5).
//! While a filter runs, its input -- the previous filter's output -- is
//! held as well, so a chain holds at most two stages at once. A filter
//! that meets broken data or a refusal of the budget stops where it is;
//! what it decoded stands, the filters after it do not run, and the stop
//! is a diagnostic. A request gone stale stops the chain between filters
//! (REQ-PDF-6).
//!
//! `LZWDecode`, `FlateDecode` and `BrotliDecode` are decoded by
//! `atomos-archive-decoder`, the one decoder of every compressed stream of
//! atomos (C-FORMATS-1), into the same budgeted output. The predictors of
//! section 7.4.4.4 follow the three, on what they decoded, even where they
//! stopped early.
//!
//! The image filters (DCT, JPX, JBIG2, CCITT fax) are recognised here and
//! handed to an [`ImageCodec`] (the codecs block, M22.188, implements it);
//! without one, an image stream's data is handed on as it is encoded, with
//! the diagnostic that its codec is not built.

mod ascii_85;
pub(crate) mod ascii_hex;
mod compressed;
mod flate;
mod output;
mod predictor;
mod run_length;

use atomos_budget::{Budget, Exhausted, Limits as BudgetLimits, Reservation, Stop};

use crate::context::{Context, Limits};
use crate::diagnostic::{Class, Code, Diagnostic};
use crate::object::keys::{
    ASCII_HEX_DECODE, ASCII_HEX_DECODE_ABBREVIATION, ASCII85_DECODE, ASCII85_DECODE_ABBREVIATION,
    BROTLI_DECODE, CCITTFAX_DECODE, CCITTFAX_DECODE_ABBREVIATION, CRYPT, DCT_DECODE,
    DCT_DECODE_ABBREVIATION, FLATE_DECODE, FLATE_DECODE_ABBREVIATION, JBIG2_DECODE, JPX_DECODE,
    LZW_DECODE, LZW_DECODE_ABBREVIATION, RUN_LENGTH_DECODE, RUN_LENGTH_DECODE_ABBREVIATION,
};
use crate::object::{Dictionary, ObjectIdentifier};

pub(crate) use output::Output;

/// A filter a stream names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Filter {
    /// `ASCIIHexDecode` (section 7.4.2).
    AsciiHex,
    /// `ASCII85Decode` (section 7.4.3).
    Ascii85,
    /// `LZWDecode` (section 7.4.4).
    Lzw,
    /// `FlateDecode` (section 7.4.4).
    Flate,
    /// `RunLengthDecode` (section 7.4.5).
    RunLength,
    /// `BrotliDecode` (the PDF Association's extension of 2026).
    Brotli,
    /// An image filter, handed to a codec.
    Image(ImageFilter),
    /// `Crypt` (section 7.4.10): read only as the identity, since an encrypted
    /// document is refused before its streams are read.
    Crypt,
}

/// A filter whose output is an image, decoded by a codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImageFilter {
    /// `CCITTFaxDecode` (section 7.4.6).
    CcittFax,
    /// `JBIG2Decode` (section 7.4.7).
    Jbig2,
    /// `DCTDecode` (section 7.4.8).
    Dct,
    /// `JPXDecode` (section 7.4.9).
    Jpx,
}

impl Filter {
    /// The filter a name names, in its full or abbreviated form (the
    /// abbreviations of section 8.9.7 occur in streams too).
    #[must_use]
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Some(match name {
            ASCII_HEX_DECODE | ASCII_HEX_DECODE_ABBREVIATION => Self::AsciiHex,
            ASCII85_DECODE | ASCII85_DECODE_ABBREVIATION => Self::Ascii85,
            LZW_DECODE | LZW_DECODE_ABBREVIATION => Self::Lzw,
            FLATE_DECODE | FLATE_DECODE_ABBREVIATION => Self::Flate,
            BROTLI_DECODE => Self::Brotli,
            RUN_LENGTH_DECODE | RUN_LENGTH_DECODE_ABBREVIATION => Self::RunLength,
            CCITTFAX_DECODE | CCITTFAX_DECODE_ABBREVIATION => Self::Image(ImageFilter::CcittFax),
            JBIG2_DECODE => Self::Image(ImageFilter::Jbig2),
            DCT_DECODE | DCT_DECODE_ABBREVIATION => Self::Image(ImageFilter::Dct),
            JPX_DECODE => Self::Image(ImageFilter::Jpx),
            CRYPT => Self::Crypt,
            _ => return None,
        })
    }
}

/// Why a filter stopped before the end of its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The data broke the filter's format.
    Broken,
    /// The budget refused to grow the output.
    Exhausted(Exhausted),
    /// The budget refused the decoder's own memory -- Brotli's window and
    /// tables, the LZW table -- reserved before the decoder begins; or the
    /// decoder asked past what was reserved.
    MemoryRefused(Exhausted),
}

impl From<Exhausted> for Fault {
    fn from(exhausted: Exhausted) -> Self {
        Self::Exhausted(exhausted)
    }
}

/// The codec of the image filters: what the codecs block (M22.188)
/// implements, and what the interpreter hands an image stream to.
pub trait ImageCodec {
    /// Decodes `data`, encoded by `filter` with `parameters`, into the
    /// samples the codec defines, drawing every allocation from `budget`.
    ///
    /// # Errors
    ///
    /// [`Stop`] when the budget refused or the request went stale.
    fn decode(
        &self,
        filter: ImageFilter,
        data: &[u8],
        parameters: &Dictionary<'_>,
        budget: &Budget,
    ) -> Result<(Vec<u8>, Reservation), Stop>;
}

/// A stream's data after its filters.
#[derive(Debug)]
pub struct Decoded {
    bytes: Vec<u8>,
    reservation: Reservation,
    complete: bool,
    exhausted: bool,
    image: Option<ImageFilter>,
}

impl Decoded {
    /// Data no filter ran over, as the file holds it, copied into bytes
    /// drawn from `context`'s budget.
    pub(crate) fn undecoded(data: &[u8], context: &Context, place: Place) -> Self {
        let (bytes, reservation, copied) = copy(data, context.budget(), context, place);
        Self {
            bytes,
            reservation,
            complete: false,
            exhausted: !copied,
            image: None,
        }
    }

    /// Nothing decoded: the budget refused what the decode needed before
    /// any filter ran (the list of its filters), said.
    pub(crate) fn refused(refusal: Exhausted, context: &Context, place: Place) -> Self {
        said(Fault::Exhausted(refusal), context, place);
        Self {
            bytes: Vec::new(),
            reservation: context.budget().nothing(),
            complete: false,
            exhausted: true,
            image: None,
        }
    }

    /// The bytes and the reservation that holds them: a result kept in the
    /// document's store keeps the very bytes the decode reserved
    /// ([`Store::adopt`](atomos_budget::Store::adopt)).
    pub fn into_parts(self) -> (Vec<u8>, Reservation) {
        (self.bytes, self.reservation)
    }

    /// The decoded bytes; for a stream whose last filter is an image filter
    /// and no codec was given, the image's encoded bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The decoded bytes, owned.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The bytes of the budget the decoded bytes hold.
    #[must_use]
    pub fn reserved(&self) -> u64 {
        self.reservation.bytes()
    }

    /// Whether every filter ran to the end of its data.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Whether the budget stopped the decode (an incomplete decode the
    /// budget did not stop is the data's own fault).
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// The image filter still to be applied, when no codec was given.
    #[must_use]
    pub fn pending_image(&self) -> Option<ImageFilter> {
        self.image
    }
}

/// Where a stream is, for its diagnostics.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Place {
    pub(crate) object: Option<ObjectIdentifier>,
    pub(crate) offset: Option<u64>,
}

impl Place {
    /// A diagnostic of `code` at this place.
    pub(super) fn diagnostic(self, code: Code) -> Diagnostic {
        Diagnostic {
            code,
            offset: self.offset,
            object: self.object,
        }
    }
}

/// Says why a filter stopped, the budget's refusal kept; whether the
/// budget stopped it.
fn said(fault: Fault, context: &Context, place: Place) -> bool {
    let code = match fault {
        Fault::Broken => Code::FilterBroken,
        Fault::Exhausted(refusal) => {
            context.keep_refusal(refusal);
            Code::BudgetExhausted
        }
        Fault::MemoryRefused(refusal) => {
            context.keep_refusal(refusal);
            Code::DecoderMemoryRefused
        }
    };
    context.record(place.diagnostic(code));
    code.class() == Class::Exhausted
}

/// Runs `filters` over `encoded` in their order, each with its parameters.
pub(crate) fn decode_chain(
    encoded: &[u8],
    filters: &[(Filter, Dictionary<'_>)],
    codec: Option<&dyn ImageCodec>,
    context: &Context,
    place: Place,
) -> Decoded {
    let limits: &Limits = context.limits();
    let stream_budget = context.budget().child(BudgetLimits {
        bytes: limits.stream_limit(encoded.len()),
        work: u64::MAX,
    });
    let mut current: Option<(Vec<u8>, Reservation)> = None;
    let mut complete = true;
    let mut exhausted = false;
    let last = filters.len().saturating_sub(1);
    for (index, (filter, parameters)) in filters.iter().enumerate() {
        // A stale request stops between filters; it is the request's
        // stop, not the document's, so no diagnostic says it.
        if context.budget().check().is_err() {
            complete = false;
            break;
        }
        let input = current
            .as_ref()
            .map_or(encoded, |(bytes, _)| bytes.as_slice());
        let budget = &stream_budget;
        let ran = match filter {
            Filter::Crypt => continue,
            Filter::Image(image) => match codec {
                Some(codec) => match codec.decode(*image, input, parameters, budget) {
                    Ok(decoded) => Ok(decoded),
                    Err(stop) => {
                        if let Stop::Exhausted(refusal) = stop {
                            exhausted = said(Fault::Exhausted(refusal), context, place);
                        }
                        complete = false;
                        break;
                    }
                },
                None if index == last => {
                    context.record(place.diagnostic(Code::ImageCodecNotBuilt));
                    let (bytes, reservation, copied) = match current {
                        Some((bytes, reservation)) => (bytes, reservation, true),
                        None => copy(encoded, budget, context, place),
                    };
                    return Decoded {
                        bytes,
                        reservation,
                        complete: complete && copied,
                        exhausted: !copied,
                        image: Some(*image),
                    };
                }
                None => {
                    context.record(place.diagnostic(Code::FilterBroken));
                    complete = false;
                    break;
                }
            },
            Filter::AsciiHex => run(budget, None, context, place, |output| {
                ascii_hex::decode(input, output)
            }),
            Filter::Ascii85 => run(budget, None, context, place, |output| {
                ascii_85::decode(input, output)
            }),
            Filter::RunLength => run(budget, None, context, place, |output| {
                run_length::decode(input, output)
            }),
            Filter::Lzw => run(budget, Some(parameters), context, place, |output| {
                compressed::lzw(input, parameters, budget, output)
            }),
            Filter::Flate => run(budget, Some(parameters), context, place, |output| {
                flate::decode(input, output)
            }),
            Filter::Brotli => run(budget, Some(parameters), context, place, |output| {
                compressed::brotli(input, context.budget(), output)
            }),
        };
        match ran {
            Ok(decoded) => current = Some(decoded),
            Err((decoded, fault)) => {
                exhausted = said(fault, context, place);
                complete = false;
                current = Some(decoded);
                break;
            }
        }
    }
    let (bytes, reservation, copied) = match current {
        Some((bytes, reservation)) => (bytes, reservation, true),
        None => copy(encoded, &stream_budget, context, place),
    };
    Decoded {
        bytes,
        reservation,
        complete: complete && copied,
        exhausted: exhausted || !copied,
        image: None,
    }
}

/// What a filter decoded and the reservation holding it; with the fault
/// that stopped it, if one did.
type Ran = Result<(Vec<u8>, Reservation), ((Vec<u8>, Reservation), Fault)>;

/// Runs one non-image filter, `decode`, into an output drawn from
/// `budget`, and the predictor `predicted` names after it.
fn run(
    budget: &Budget,
    predicted: Option<&Dictionary<'_>>,
    context: &Context,
    place: Place,
    decode: impl FnOnce(&mut Output) -> Result<(), Fault>,
) -> Ran {
    let mut output = Output::new(budget);
    let result = decode(&mut output);
    if let Some(parameters) = predicted {
        match predictor::apply(&mut output, parameters) {
            Err(predictor::OutOfRange) => {
                context.record(place.diagnostic(Code::PredictorBroken));
            }
            Ok(undone) => {
                if undone.short_row {
                    context.record(place.diagnostic(Code::PredictorRowShort));
                }
                if undone.unknown_row_type {
                    context.record(place.diagnostic(Code::PredictorRowTypeUnknown));
                }
            }
        }
    }
    let decoded = output.finish();
    match result {
        Ok(()) => Ok(decoded),
        Err(fault) => Err((decoded, fault)),
    }
}

/// `encoded` as it is, copied into bytes drawn from `budget`: what a
/// stream no filter ran over holds; whether the budget granted them.
fn copy(
    encoded: &[u8],
    budget: &Budget,
    context: &Context,
    place: Place,
) -> (Vec<u8>, Reservation, bool) {
    let mut output = Output::new(budget);
    let copied = output.extend(encoded);
    if let Err(exhausted) = copied {
        context.keep_refusal(exhausted);
        context.record(place.diagnostic(Code::BudgetExhausted));
    }
    let copied = copied.is_ok();
    let (bytes, reservation) = output.finish();
    (bytes, reservation, copied)
}
