// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/filter/mod.rs`; the budgeted
//! chain, the codec interface and the diagnostics are atomos's own.
//!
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
//! atomos (C-TECHNOLOGIES-1), into the same budgeted output. The predictors of
//! section 7.4.4.4 follow the three, on what they decoded, even where they
//! stopped early.
//!
//! The image filters (DCT, JPX, JBIG2, CCITT fax) are recognised here and
//! handed to an [`ImageCodec`] (`atomos-pdf-image` implements it), which
//! decodes the last filter of a stream into samples and says how they are
//! laid out ([`DecodedImage`]); an image's planes are reserved by its codec
//! from the image's stated size, so the ratio to the encoded bytes does not
//! bound them, the most bytes one stream decodes to and the document's
//! budget do. Asked for without a codec, an image stream's data is handed
//! on as it is encoded, with the diagnostic that says so.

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
    /// `Crypt` (section 7.4.10): the identity in the chain, as the stream's
    /// data is decrypted by the crypt filter it names before the chain is
    /// decoded (the `encryption` module).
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

/// The codec of the image filters: what `atomos-pdf-image` implements, and
/// what the interpreter hands an image stream to.
///
/// A codec is made for one image -- it knows the image dictionary's size,
/// colour space and the size the image is drawn at -- and is handed the
/// data the filters before the image filter decoded. An image filter is
/// the last of a stream's filters: its output is samples, which no filter
/// of section 7.4 takes as its input.
pub trait ImageCodec {
    /// Decodes `data`, encoded by `filter` with `parameters`, into samples,
    /// drawing every allocation and every unit of work from `budget`.
    ///
    /// # Errors
    ///
    /// [`ImageRefusal::Stopped`] when the budget refused or the request went
    /// stale, and the condition the data were refused for when no row of
    /// the image could be decoded: none of them leaves an image.
    fn decode(
        &self,
        filter: ImageFilter,
        data: &[u8],
        parameters: &Dictionary<'_>,
        budget: &Budget,
    ) -> Result<DecodedImage, ImageRefusal>;
}

/// Why a codec gave no image: the condition of its data, one word for
/// one condition whichever codec found it, with the codec's own sentence
/// of what it found -- static, so that a refusal stays a copied value --,
/// or the budget's stop. The sentence is the diagnostic's cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageRefusal {
    /// The data end before any row of the image could be decoded.
    Truncated(&'static str),
    /// The data break the filter's format before any row of the image.
    Malformed(&'static str),
    /// The data use a part of the filter's format the codec does not
    /// decode.
    Unsupported(&'static str),
    /// The data state a size or a count past the codec's bound.
    TooLarge(&'static str),
    /// The budget refused, or the request went stale.
    Stopped(Stop),
}

impl From<Stop> for ImageRefusal {
    fn from(stop: Stop) -> Self {
        Self::Stopped(stop)
    }
}

impl From<Exhausted> for ImageRefusal {
    fn from(exhausted: Exhausted) -> Self {
        Self::Stopped(Stop::Exhausted(exhausted))
    }
}

/// What an image codec decoded: the samples, how they are laid out, and
/// what the encoded data said of them beside the image dictionary.
#[derive(Debug)]
pub struct DecodedImage {
    /// The samples, row after row from the top, each row's samples from
    /// the left, a sample's components in the order of its colour space,
    /// each row padded to a whole byte (ISO 32000-2 section 8.9.5).
    pub samples: Vec<u8>,
    /// What [`samples`](Self::samples) and the description's alpha and
    /// colour profile hold of the budget.
    pub reservation: Reservation,
    /// How the samples are laid out, and what the data said beside them.
    pub description: ImageDescription,
    /// Whether the data was decoded to its end: an image whose data broke
    /// part of the way keeps the rows decoded before the break, the rest
    /// filled as the codec's format fills a missing row.
    pub complete: bool,
}

/// How an image's samples are laid out, and what its encoded data said of
/// it beside the image dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageDescription {
    /// The layout of the samples.
    pub layout: SampleLayout,
    /// The opacity the data carries itself (`JPXDecode` with
    /// `/SMaskInData`, section 7.4.9): one 8-bit sample a pixel, in the
    /// samples' size.
    pub alpha: Option<Vec<u8>>,
    /// The colour space the data names itself (`JPXDecode` where the image
    /// dictionary names none, section 8.9.5.4).
    pub colour: Option<EmbeddedColour>,
}

/// The size and the depth of an image's samples, which may differ from the
/// image dictionary's: a codec decodes a reduced size where the image is
/// drawn small (REQ-PDF-23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleLayout {
    /// The samples a row holds.
    pub width: u32,
    /// The rows.
    pub height: u32,
    /// The components of a sample.
    pub components: u8,
    /// The bits of a component: 1 for a bilevel image kept packed
    /// (REQ-PDF-24), 8 otherwise.
    pub bits_per_component: u8,
}

/// A colour space an image's encoded data names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmbeddedColour {
    /// One grey component.
    Grey,
    /// Red, green and blue.
    Rgb,
    /// Cyan, magenta, yellow and black.
    Cmyk,
    /// An ICC profile's bytes, with the components it describes.
    Icc {
        /// The profile.
        profile: Vec<u8>,
        /// Its components.
        components: u8,
    },
}

/// A stream's data after its filters.
#[derive(Debug)]
pub struct Decoded {
    bytes: Vec<u8>,
    reservation: Reservation,
    complete: bool,
    exhausted: bool,
    image: Option<ImageFilter>,
    description: Option<ImageDescription>,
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
            description: None,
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
            description: None,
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

    /// The image filter still to be applied, when no codec was given, its
    /// encoded data the bytes; or the one whose codec refused the image,
    /// the bytes then none (REQ-PDF-17).
    #[must_use]
    pub fn pending_image(&self) -> Option<ImageFilter> {
        self.image
    }

    /// How the bytes are laid out as an image's samples, when a codec
    /// decoded them.
    #[must_use]
    pub fn image(&self) -> Option<&ImageDescription> {
        self.description.as_ref()
    }

    /// The image a codec decoded, its samples and their reservation kept
    /// together; the data as it is where no codec decoded it.
    ///
    /// # Errors
    ///
    /// The decoded data itself, when it holds no image a codec decoded.
    pub fn into_image(self) -> Result<DecodedImage, Self> {
        match self.description {
            Some(description) => Ok(DecodedImage {
                samples: self.bytes,
                reservation: self.reservation,
                description,
                complete: self.complete,
            }),
            None => Err(self),
        }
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
            glyph: None,
            glyphs: None,
            cause: None,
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
            // An image filter's output is samples, which no filter takes as
            // its input: one that is not the last breaks the chain.
            Filter::Image(_) if index != last => {
                context.record(place.diagnostic(Code::FilterBroken));
                complete = false;
                break;
            }
            Filter::Image(image) => {
                let Some(codec) = codec else {
                    context.record(place.diagnostic(Code::ImageLeftEncoded));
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
                        description: None,
                    };
                };
                match codec_stage(codec, *image, input, parameters, context) {
                    Ok(decoded) => return decoded_image(decoded, complete, context, place),
                    // A refused image leaves no data (REQ-PDF-17): the
                    // encoded bytes before it are given back, never left
                    // where samples would be, and the filter it stopped at
                    // stays named.
                    Err(refusal) => {
                        return Decoded {
                            bytes: Vec::new(),
                            reservation: stream_budget.nothing(),
                            complete: false,
                            exhausted: refused(refusal, context, place),
                            image: Some(*image),
                            description: None,
                        };
                    }
                }
            }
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
        description: None,
    }
}

/// The image `codec` decodes from `input`, the data before the image
/// filter.
///
/// An image's size is stated by its dictionary and its codec's header, and
/// the codec reserves its planes from that size before it allocates them
/// (REQ-PDF-17): the bound of a filter whose output nothing states
/// beforehand, the ratio to the encoded bytes, is not the image's. It is
/// held to the most bytes one stream decodes to, and the document's budget
/// above it.
fn codec_stage(
    codec: &dyn ImageCodec,
    image: ImageFilter,
    input: &[u8],
    parameters: &Dictionary<'_>,
    context: &Context,
) -> Result<DecodedImage, ImageRefusal> {
    let image_budget = context.budget().child(BudgetLimits {
        bytes: context.limits().stream_bytes(),
        work: u64::MAX,
    });
    codec.decode(image, input, parameters, &image_budget)
}

/// Says why a codec gave no image; whether the budget stopped it. A stale
/// request's stop is not the document's, so no diagnostic says it.
fn refused(refusal: ImageRefusal, context: &Context, place: Place) -> bool {
    let (code, cause) = match refusal {
        ImageRefusal::Truncated(cause) => (Code::ImageTruncated, cause),
        ImageRefusal::Malformed(cause) => (Code::ImageMalformed, cause),
        ImageRefusal::Unsupported(cause) => (Code::ImageUnsupported, cause),
        ImageRefusal::TooLarge(cause) => (Code::ImageTooLarge, cause),
        ImageRefusal::Stopped(Stop::Exhausted(exhausted)) => {
            return said(Fault::Exhausted(exhausted), context, place);
        }
        ImageRefusal::Stopped(Stop::Cancelled(_)) => return false,
    };
    context.record(place.diagnostic(code).because(cause));
    false
}

/// The image a codec decoded as a stream's data; an image whose data
/// ended or broke part of the way said as incomplete, its rows before the
/// break kept.
fn decoded_image(
    decoded: DecodedImage,
    complete_before: bool,
    context: &Context,
    place: Place,
) -> Decoded {
    if !decoded.complete {
        context.record(place.diagnostic(Code::ImageIncomplete));
    }
    Decoded {
        bytes: decoded.samples,
        reservation: decoded.reservation,
        complete: complete_before && decoded.complete,
        exhausted: false,
        image: None,
        description: Some(decoded.description),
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
