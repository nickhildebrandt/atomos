// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-interpret`: `hayro-interpret/src/x_object/image.rs`,
//! `hayro-interpret/src/x_object/decode/mod.rs`,
//! `hayro-interpret/src/x_object/decode/image.rs`,
//! `hayro-interpret/src/x_object/decode/mask.rs`; the image as a source of the
//! display list decoded at the size it is drawn at, its samples converted row
//! by row within the budget, and the one rule for what a refused or
//! part-decoded image draws, each said, are atomos's own.
//!
//! Images (ISO 32000-2 section 8.9): an image `XObject` or an inline image
//! drawn as an item of the display list, whose source decodes the image
//! when the list is drawn, at the size it is drawn at (REQ-PDF-23), its
//! samples taken through its `/Decode` array and kept in its colour
//! space -- converted at the item, as a colour of it is -- where a raster
//! carries its components and its white is known, converted into sRGB
//! here otherwise (four components and more, `Indexed`, inks); its opacity
//! from its `/SMask`, its `/Mask` -- a stencil or a colour key -- or a
//! JPEG 2000 image's own.
//!
//! # A refused image, and the rest of one decoded in part
//!
//! One rule, the same for every image of colours: white, so that a
//! filled area keeps covered what the page's author covered, never black
//! and never nothing unsaid (the clarity rule r24, the coordinator's
//! ruling).
//!
//! - An image of which not a single sample could be decoded -- its codec
//!   refused it, its colour space, its size or its samples' depth could
//!   not be read, its data is empty -- is white over its whole area, and
//!   is said as [`Code::ImageRefused`]: in the interpretation's findings
//!   where it is refused as it is read, in its [`Decoding`] where it is
//!   refused as it is decoded, so that the caller can say that a picture
//!   of the page is not shown.
//! - An image whose data ended or broke before its last sample keeps the
//!   samples decoded; where a codec decoded it, the rest is filled as the
//!   codec's format fills a missing row (a fax image's rows white), and
//!   where none did, the rest is white. It is said as
//!   [`Code::ImageIncomplete`].
//! - A stencil mask paints the shower's colour, not its own: refused as it
//!   is decoded it marks nothing, and the rest of a short one is samples
//!   of nought, as `PDFium` and `MuPDF` pad short image data; each is said
//!   alike.
//!
//! Both are said when the image is decoded, which is when its list is
//! drawn: they are kept in the interpretation's [`Decoding`].

use std::sync::{Arc, Weak};

use atomos_budget::{Budget, Reservation, Stop};
use atomos_checksum::fnv;
use atomos_paint::kurbo::{Affine, Rect, Shape as _};
use atomos_paint::list::colour::{Colour, ColourSpace};
use atomos_paint::list::image::{Image, Source};
use atomos_paint::list::paint::Paint;
use atomos_paint::list::{FillRule, Item, Kind, Provenance};
use atomos_pdf_image::{Decoder, ImageAttributes};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::filter::{EmbeddedColour, Filter, ImageFilter};
use atomos_pdf_syntax::object::{Array, Dictionary, Object, ObjectIdentifier, Stream};
use atomos_raster::{Channels, Form, Layout, Raster, Sample};

use crate::colour::{Space, identity};
use crate::finding::{Decoding, Finding};
use crate::interpreter::{Interpreter, Target};

/// The bit an inline image's identity sets, which no object's identity
/// sets (an object number is below 2^31): the store keys both apart.
const INLINE: u64 = 1 << 63;

/// Where an image's stream is found again when it is decoded.
#[derive(Debug, Clone)]
pub(crate) enum Location {
    /// An image `XObject`: the object.
    Object(ObjectIdentifier),
    /// An inline image: its dictionary's bytes, read again as an inline
    /// image's, and its data.
    Inline {
        dictionary: Arc<[u8]>,
        data: Arc<[u8]>,
    },
}

/// What an image's samples are.
#[derive(Debug, Clone)]
enum Samples {
    /// A stencil mask (`/ImageMask true`, section 8.9.6.2): where a sample
    /// is nought -- one, where `inverted` (`/Decode [1 0]`) -- it is
    /// painted.
    Stencil { inverted: bool },
    /// Colours of `space` -- the one the data names, a JPEG 2000 image's,
    /// where `None` -- through `decode`'s pairs, the space's defaults where
    /// none or too few are given; `white`, the space's, where the raster
    /// carries the space's own components ([`carried`]), converted into
    /// sRGB where it is none.
    Colour {
        space: Option<Space>,
        decode: Option<Vec<(f32, f32)>>,
        white: Option<Arc<[f32]>>,
    },
}

/// Where an image's opacity comes from (section 8.9.6, 11.6.5.3).
#[derive(Debug, Clone)]
enum Alpha {
    /// None: the image is opaque, or a JPEG 2000 image carries its own
    /// (`/SMaskInData`).
    Own,
    /// A soft mask image, `/SMask`.
    Soft(ObjectIdentifier),
    /// A stencil mask, `/Mask` a stream.
    Stencil(ObjectIdentifier),
    /// A colour key mask, `/Mask` an array: each component's range of
    /// samples, before decoding, that is not painted.
    Key(Vec<(u32, u32)>),
}

/// An image of a page, as the display list's source of its pixels.
#[derive(Debug)]
struct ImageSource {
    document: Weak<Document>,
    location: Location,
    identity: u64,
    size: (u32, u32),
    attributes: ImageAttributes,
    samples: Samples,
    alpha: Alpha,
    /// The operation that drew it, as its findings say it.
    provenance: Provenance,
    object: Option<ObjectIdentifier>,
    decoding: Arc<Decoding>,
}

/// `Do` of an image `XObject`, the object `identifier`.
pub(crate) fn object<'a>(
    interpreter: &mut Interpreter<'a>,
    stream: &Stream<'a>,
    identifier: ObjectIdentifier,
    resources: &Dictionary<'a>,
    provenance: &Provenance,
) {
    // The image under other resources is another raster: its colour
    // space may be named by them, or stood for by their `Default` space.
    let hash = fnv::hash(
        resources
            .get::<Dictionary<'_>>(b"ColorSpace")
            .map_or(&[][..], |spaces| spaces.data()),
        fnv::hash(&identity(identifier).to_le_bytes(), fnv::START),
    );
    draw(
        interpreter,
        stream,
        Location::Object(identifier),
        hash & !INLINE,
        resources,
        provenance,
    );
}

/// `BI`: the inline image `stream`, its dictionary's bytes and its data
/// owned by its source.
pub(crate) fn inline<'a>(
    interpreter: &mut Interpreter<'a>,
    stream: &Stream<'_>,
    resources: &Dictionary<'a>,
    provenance: &Provenance,
) {
    // The dictionary's bytes as the stream read them, which end at `ID`;
    // one more `ID` after them, should they not, ends them all the same.
    let mut dictionary = stream.dictionary().data().to_vec();
    dictionary.extend_from_slice(b"\nID");
    let data = stream.raw_data();
    // The same bytes drawn by another page, or under other resources, are
    // another image: the page and the place are part of its identity.
    let hash = [
        &dictionary[..],
        data,
        &(interpreter.page as u64).to_le_bytes(),
        &provenance.source.to_le_bytes(),
        &provenance.bytes.start.to_le_bytes(),
    ]
    .into_iter()
    .fold(fnv::START, |carried, bytes| fnv::hash(bytes, carried));
    let location = Location::Inline {
        dictionary: Arc::from(dictionary),
        data: Arc::from(data),
    };
    draw(
        interpreter,
        stream,
        location,
        hash | INLINE,
        resources,
        provenance,
    );
}

/// Draws the image `stream`, found again at `location`, as an item of the
/// display list: a stencil painted with the fill colour, or an image of
/// its own colours at the fill's opacity.
fn draw<'a>(
    interpreter: &mut Interpreter<'a>,
    stream: &Stream<'_>,
    location: Location,
    identity: u64,
    resources: &Dictionary<'a>,
    provenance: &Provenance,
) {
    let dictionary = stream.dictionary();
    let object = match location {
        Location::Object(identifier) => Some(identifier),
        Location::Inline { .. } => None,
    };
    let mut attributes = ImageAttributes::read(dictionary);
    if attributes.width == 0 || attributes.height == 0 {
        refused(interpreter, provenance, object);
        return;
    }
    let (samples, alpha, stencil) = if attributes.mask {
        let Some(paint) = interpreter.paint(Target::Fill, provenance) else {
            return;
        };
        let inverted = decode_pairs(dictionary)
            .and_then(|pairs| pairs.first().copied())
            .is_some_and(|(low, high)| low > high);
        (Samples::Stencil { inverted }, Alpha::Own, Some(paint))
    } else {
        let space = match dictionary.get::<Object<'_>>(b"ColorSpace") {
            Some(object) => match interpreter.spaces().object(&object, resources) {
                Ok(space) if !space.is_pattern() => Some(space),
                _ => {
                    interpreter.finding(
                        Code::ColourSpaceUnreadable,
                        provenance,
                        object_of(&location),
                    );
                    refused(interpreter, provenance, object_of(&location));
                    return;
                }
            },
            // Only a JPEG 2000 image may leave its space to its data
            // (section 8.9.5.4).
            None if stream.filters().last() == Some(Filter::Image(ImageFilter::Jpx)) => None,
            None => {
                refused(interpreter, provenance, object);
                return;
            }
        };
        if let Some(space) = &space {
            attributes.components = u8::try_from(space.components()).ok();
            attributes.indexed = space.is_indexed();
        }
        let white = space.as_ref().and_then(carried);
        let samples = Samples::Colour {
            space,
            decode: decode_pairs(dictionary),
            white,
        };
        (samples, mask(dictionary), None)
    };
    let interpolate = dictionary.get::<bool>(b"Interpolate").unwrap_or(false);
    let carried_space = match &samples {
        Samples::Colour {
            space: Some(space),
            white: Some(_),
            ..
        } => space.paint().cloned(),
        _ => None,
    };
    let source = ImageSource {
        document: interpreter.owner(),
        location,
        identity,
        size: (attributes.width, attributes.height),
        attributes,
        samples,
        alpha,
        provenance: provenance.clone(),
        object,
        decoding: interpreter.decoding(),
    };
    // The unit square, its first row at its top, into user space (section
    // 8.9.4): the image's row nought at y one.
    let transform = interpreter.state().ctm * Affine::new([1.0, 0.0, 0.0, -1.0, 0.0, 1.0]);
    let space = match carried_space {
        _ if stencil.is_some() => ColourSpace::Grey,
        Some(space) => space,
        None => ColourSpace::Rgb,
    };
    let painted = stencil.is_some();
    let item = Item {
        kind: Kind::Image(Image {
            source: Arc::new(source),
            space,
            transform,
            interpolate,
            stencil,
        }),
        provenance: provenance.clone(),
    };
    if painted {
        interpreter.paint_object(vec![item], provenance);
    } else {
        interpreter.paint_image(item, provenance);
    }
}

/// The white of `space` where an image of it is drawn in it: a space of
/// one or three components -- as many as a raster carries -- that is not
/// `Indexed` and whose white is known (REQ-PDF-89: colours in their source
/// space, converted at the item); none for any other, which the image
/// converts into sRGB itself.
fn carried(space: &Space) -> Option<Arc<[f32]>> {
    (!space.is_indexed() && matches!(space.components(), 1 | 3))
        .then(|| space.white())
        .flatten()
        .map(Arc::from)
}

/// Says an image refused before its data is read, and fills its whole
/// area -- the unit square in user space -- white in its stead, as the
/// state would have drawn the image (the module's rule).
fn refused(
    interpreter: &mut Interpreter<'_>,
    provenance: &Provenance,
    object: Option<ObjectIdentifier>,
) {
    interpreter.finding(Code::ImageRefused, provenance, object);
    let item = Item {
        kind: Kind::Fill {
            path: Rect::new(0.0, 0.0, 1.0, 1.0).to_path(0.1),
            rule: FillRule::NonZero,
            paint: Paint::Solid(Colour::rgb(1.0, 1.0, 1.0)),
            transform: interpreter.state().ctm,
        },
        provenance: provenance.clone(),
    };
    interpreter.paint_image(item, provenance);
}

/// The object an image is, where it is one.
fn object_of(location: &Location) -> Option<ObjectIdentifier> {
    match location {
        Location::Object(identifier) => Some(*identifier),
        Location::Inline { .. } => None,
    }
}

/// An image dictionary's `/Decode` array, in pairs.
fn decode_pairs(dictionary: &Dictionary<'_>) -> Option<Vec<(f32, f32)>> {
    let values: Vec<f32> = dictionary
        .get::<Array<'_>>(b"Decode")?
        .iter::<f32>()
        .collect();
    Some(
        values
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[first, last]| (*first, *last))
            .collect(),
    )
}

/// What an image dictionary's `/SMask` and `/Mask` make its opacity: a
/// soft mask before a mask (section 11.6.5.3, `/SMask` overrides `/Mask`).
fn mask(dictionary: &Dictionary<'_>) -> Alpha {
    if let Some(identifier) = dictionary.reference(b"SMask") {
        return Alpha::Soft(identifier);
    }
    match dictionary.get::<Object<'_>>(b"Mask") {
        Some(Object::Stream(_)) => dictionary
            .reference(b"Mask")
            .map_or(Alpha::Own, Alpha::Stencil),
        Some(Object::Array(ranges)) => {
            let values: Vec<u32> = ranges.iter::<u32>().collect();
            Alpha::Key(
                values
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[low, high]| (*low, *high))
                    .collect(),
            )
        }
        _ => Alpha::Own,
    }
}

impl Source for ImageSource {
    fn identity(&self) -> u64 {
        self.identity
    }

    fn size(&self) -> (u32, u32) {
        self.size
    }

    fn decoded(
        &self,
        width: u32,
        height: u32,
        budget: &Budget,
    ) -> Result<Option<Raster<'static>>, Stop> {
        let Some(document) = self.document.upgrade() else {
            return Ok(None);
        };
        let raster = match &self.location {
            Location::Object(identifier) => document
                .cross_reference()
                .get::<Stream<'_>>(*identifier)
                .map(|stream| self.raster(&document, &stream, (width, height), budget)),
            Location::Inline { dictionary, data } => {
                Dictionary::read_inline(dictionary, document.context()).map(|(read, _)| {
                    let stream = Stream::new(data, read);
                    self.raster(&document, &stream, (width, height), budget)
                })
            }
        };
        raster.unwrap_or_else(|| Ok(self.refused()))
    }
}

impl ImageSource {
    /// Says `code` of the image.
    fn said(&self, code: Code) {
        self.decoding.record(Finding {
            code,
            provenance: self.provenance.clone(),
            object: self.object,
        });
    }

    /// Says the image refused and gives what it draws in its stead: a
    /// white pixel over its whole area for an image of colours -- its
    /// space's white where the raster carries the space's components,
    /// sRGB's otherwise; nothing for a stencil mask, whose pixels paint
    /// the shower's colour.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a component from nought to one, times 255, rounded"
    )]
    fn refused(&self) -> Option<Raster<'static>> {
        self.said(Code::ImageRefused);
        match &self.samples {
            Samples::Stencil { .. } => None,
            Samples::Colour { space, white, .. } => {
                let srgb =
                    white.is_none() || space.as_ref().and_then(Space::paint).is_some_and(device);
                let white = white.as_deref().unwrap_or(&[1.0]);
                let pixel = white
                    .iter()
                    .map(|component| (component * 255.0).round() as u8)
                    .collect();
                eight_bits((1, 1), white.len(), true, srgb, pixel)
            }
        }
    }

    /// The image `stream` decoded for `drawn` device pixels: a stencil's
    /// coverage, or its colours in sRGB with its opacity.
    fn raster(
        &self,
        document: &Document,
        stream: &Stream<'_>,
        drawn: (u32, u32),
        budget: &Budget,
    ) -> Result<Option<Raster<'static>>, Stop> {
        let context = document.context();
        match &self.samples {
            Samples::Stencil { inverted } => {
                let Some(samples) = unpacked(stream, context, self.attributes, Some(1), drawn)?
                else {
                    return Ok(self.refused());
                };
                if !samples.complete {
                    self.said(Code::ImageIncomplete);
                }
                let size = (samples.width, samples.height);
                let Some(rows) = Rows::new(size, 1, false, budget, context.budget())? else {
                    return Ok(self.refused());
                };
                // A stencil's coverage, in no space.
                let (size, pixels) = coverage(&samples, *inverted, budget, rows)?;
                Ok(eight_bits(size, 1, true, false, pixels))
            }
            Samples::Colour {
                space,
                decode,
                white,
            } => self.colours(
                document,
                stream,
                space.as_ref(),
                decode.as_deref(),
                white.as_deref(),
                drawn,
                budget,
            ),
        }
    }

    /// An image of colours -- in its space's own components where `white`,
    /// its space's white, is given, in sRGB otherwise -- with its opacity
    /// where it has one; the rest of a short image white.
    #[expect(
        clippy::too_many_arguments,
        reason = "the image's own parts, handed apart so that the source is borrowed once"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "one pass over the rows: samples, key, opacity, matte and conversion together, so that a row is read once"
    )]
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a component from nought to one, times 255, rounded"
    )]
    fn colours(
        &self,
        document: &Document,
        stream: &Stream<'_>,
        space: Option<&Space>,
        decode: Option<&[(f32, f32)]>,
        white: Option<&[f32]>,
        drawn: (u32, u32),
        budget: &Budget,
    ) -> Result<Option<Raster<'static>>, Stop> {
        let context = document.context();
        let components = space.map(Space::components);
        let Some(samples) = unpacked(stream, context, self.attributes, components, drawn)? else {
            return Ok(self.refused());
        };
        let embedded;
        let space = if let Some(space) = space {
            space
        } else {
            let Some(read) = samples
                .colour
                .as_ref()
                .and_then(|colour| embedded_space(colour, self.identity, context))
            else {
                return Ok(self.refused());
            };
            embedded = read;
            &embedded
        };
        // A space of colours (an image's is never `Pattern`) whose
        // components are the samples'.
        let count = space.components();
        let (Some(paint), true) = (
            space.paint().cloned(),
            samples.components == count && count > 0,
        ) else {
            return Ok(self.refused());
        };
        if !samples.complete {
            self.said(Code::ImageIncomplete);
        }
        let (width, height) = (samples.width as usize, samples.height as usize);
        let alpha = self.alpha(document, &samples, budget)?;
        let matte = match &self.alpha {
            Alpha::Soft(identifier) => document
                .cross_reference()
                .get::<Stream<'_>>(*identifier)
                .and_then(|mask| mask.dictionary().get::<Array<'_>>(b"Matte"))
                .map(|matte| space.normalise(&matte.iter::<f32>().collect::<Vec<_>>())),
            _ => None,
        };
        let keyed = match &self.alpha {
            Alpha::Key(ranges) if ranges.len() == count => Some(ranges.as_slice()),
            _ => None,
        };
        let opaque = alpha.is_none() && keyed.is_none();
        let coefficients = coefficients(space, decode, samples.bits);
        // The space's own components where the raster carries them, its
        // white as many; sRGB's three otherwise.
        let white = white.filter(|white| white.len() == count);
        let colours = white.map_or(3, <[f32]>::len);
        let blank: Vec<u8> = white
            .map_or(&[1.0_f32, 1.0, 1.0][..], |white| white)
            .iter()
            .map(|component| (component * 255.0).round() as u8)
            .chain((!opaque).then_some(u8::MAX))
            .collect();
        let channels = colours + usize::from(!opaque);
        // The space's own components are sRGB's where the space is a grey
        // or RGB device space, which is drawn as sRGB.
        let srgb = white.is_none() || device(&paint);
        // The pixels made, whole or reduced within a raster's bounds, and
        // a row of them, its samples and their colours as they are made.
        let size = (samples.width, samples.height);
        let Some(mut rows) = Rows::new(size, channels, !opaque, budget, context.budget())? else {
            return Ok(self.refused());
        };
        let _making = budget.reserve(width as u64 * (channels as u64 + (count as u64 + 3) * 4))?;
        let mut line = Vec::with_capacity(width * channels);
        let mut source = vec![0.0_f32; width * count];
        let mut converted = vec![0.0_f32; width * 3];
        let mut opacity = vec![255_u8; width];
        let store = context.store();
        for (row, index) in (0..height).zip(0_u32..) {
            budget.check()?;
            for column in 0..width {
                let mut inside = keyed.is_some();
                for component in 0..count {
                    let sample = samples.sample(row, column * count + component);
                    if let Some(&(low, high)) = keyed.and_then(|ranges| ranges.get(component)) {
                        inside &= (low..=high).contains(&u32::from(sample));
                    }
                    let (offset, scale) = coefficients.get(component).copied().unwrap_or_default();
                    source[column * count + component] =
                        (offset + f32::from(sample) * scale).clamp(0.0, 1.0);
                }
                let value = match &alpha {
                    Some(plane) => plane.get(row * width + column).copied().unwrap_or(255),
                    None if inside => 0,
                    None => 255,
                };
                opacity[column] = value;
                if let Some(matte) = &matte
                    && value > 0
                {
                    // A colour premultiplied with the matte (section
                    // 11.6.5.3) taken back from it.
                    let held = f32::from(value) / 255.0;
                    for (component, matte) in matte.iter().enumerate().take(count) {
                        let place = &mut source[column * count + component];
                        *place = (matte + (*place - matte) / held).clamp(0.0, 1.0);
                    }
                }
            }
            let colour_row: &[f32] = if white.is_some() {
                &source
            } else {
                paint.pixels_srgb(&source, &mut converted, store)?;
                &converted
            };
            let present = samples.present_columns(row);
            line.clear();
            for column in 0..width {
                if column >= present {
                    // The rest of a short image: white, opaque.
                    line.extend_from_slice(&blank);
                    continue;
                }
                for channel in 0..colours {
                    line.push((colour_row[column * colours + channel] * 255.0).round() as u8);
                }
                if !opaque {
                    line.push(opacity[column]);
                }
            }
            rows.push(index, &line);
        }
        let (size, pixels) = rows.finish();
        // As many bytes as the size's pixels' channels: the form holds them.
        Ok(eight_bits(size, colours, opaque, srgb, pixels).or_else(|| self.refused()))
    }

    /// The image's opacity, one byte a pixel of `samples`' size, from its
    /// soft mask, its stencil mask or its data; none where it is opaque or
    /// keyed, or its mask cannot be decoded (a mask that is not there
    /// masks nothing).
    fn alpha(
        &self,
        document: &Document,
        samples: &Unpacked,
        budget: &Budget,
    ) -> Result<Option<Vec<u8>>, Stop> {
        let size = (samples.width, samples.height);
        let context = document.context();
        let (identifier, stencil) = match &self.alpha {
            Alpha::Own => {
                return samples
                    .alpha
                    .as_ref()
                    .filter(|_| self.attributes.alpha_in_data)
                    .map(|alpha| fitted(alpha, size, size, budget))
                    .transpose();
            }
            Alpha::Key(_) => return Ok(None),
            Alpha::Soft(identifier) => (*identifier, false),
            Alpha::Stencil(identifier) => (*identifier, true),
        };
        let Some(mask) = document.cross_reference().get::<Stream<'_>>(identifier) else {
            return Ok(None);
        };
        let mut attributes = ImageAttributes::read(mask.dictionary());
        attributes.components = Some(1);
        if stencil {
            attributes.mask = true;
            attributes.bits_per_component = Some(1);
        }
        let Some(read) = unpacked(&mask, context, attributes, Some(1), size)? else {
            return Ok(None);
        };
        // The mask's plane whole, at its own size, and fitted to the
        // image's: the image's reduction, where it is past a raster's
        // bounds, weighs each pixel's colour by that pixel's own opacity.
        let plane = if stencil {
            let inverted = decode_pairs(mask.dictionary())
                .and_then(|pairs| pairs.first().copied())
                .is_some_and(|(low, high)| low > high);
            let rows = Rows::whole((read.width, read.height), 1, budget)?;
            coverage(&read, inverted, budget, rows)?.1
        } else {
            let decode = decode_pairs(mask.dictionary())
                .and_then(|pairs| pairs.first().copied())
                .unwrap_or((0.0, 1.0));
            grey_plane(&read, decode, budget)?
        };
        fitted(&plane, (read.width, read.height), size, budget).map(Some)
    }
}

/// The largest sample of `bits`, 1 to 16.
fn most(bits: u8) -> f32 {
    f32::from(u16::MAX >> (16 - u32::from(bits.clamp(1, 16))))
}

/// Whether `space` is a grey or RGB device space, whose samples are
/// drawn as sRGB's.
fn device(space: &ColourSpace) -> bool {
    matches!(space, ColourSpace::Grey | ColourSpace::Rgb)
}

/// The raster of `size` of eight-bit samples, `pixels` its rows without
/// padding: of grey or RGB as `colours` is one or three, an opacity after
/// them, straight, where it is not `opaque`; sRGB's colour where `srgb`,
/// none of its own otherwise, the image's space governing its samples.
/// None for other colours, or pixels that do not hold the size.
fn eight_bits(
    (width, height): (u32, u32),
    colours: usize,
    opaque: bool,
    srgb: bool,
    pixels: Vec<u8>,
) -> Option<Raster<'static>> {
    // Every caller hands one colour or three; any other is refused here.
    let grey = [1, 3].contains(&colours).then_some(colours == 1)?;
    let channels = match (grey, opaque) {
        (true, true) => Channels::Grey,
        (true, false) => Channels::GreyAlpha,
        (false, true) => Channels::Rgb,
        (false, false) => Channels::Rgba,
    };
    let form = Form {
        width,
        height,
        layout: Layout::Interleaved(channels),
        sample: Sample::U8,
        alpha: if opaque {
            atomos_raster::Alpha::None
        } else {
            atomos_raster::Alpha::Straight
        },
        colour: if srgb {
            atomos_raster::Colour::SRGB
        } else {
            atomos_raster::Colour::Unstated
        },
    };
    Raster::packed(form, pixels).ok()
}

/// The space a JPEG 2000 image's data names; an ICC profile's identity
/// the image's with a bit of its own.
fn embedded_space(colour: &EmbeddedColour, image: u64, context: &Context) -> Option<Space> {
    match colour {
        EmbeddedColour::Grey => Some(Space::grey()),
        EmbeddedColour::Rgb => Some(Space::rgb()),
        EmbeddedColour::Cmyk => Some(Space::cmyk()),
        EmbeddedColour::Icc {
            profile,
            components,
        } => Space::icc(
            image ^ (1 << 62),
            Arc::from(profile.as_slice()),
            usize::from(*components),
            context.store(),
        ),
    }
}

/// Each component's sample mapped to nought to one over the space's
/// range: the offset and the scale that take a sample of `bits` through
/// the `/Decode` pair (section 8.9.5.2) -- the space's range, or nought
/// to `2^bits - 1` for `Indexed`, where none is given -- onto the range.
fn coefficients(space: &Space, decode: Option<&[(f32, f32)]>, bits: u8) -> Vec<(f32, f32)> {
    let most = most(bits);
    let ranges = space.ranges();
    let decode = decode.filter(|decode| decode.len() >= ranges.len());
    ranges
        .iter()
        .enumerate()
        .map(|(index, &(low, high))| {
            let (first, last) = match decode {
                Some(decode) => decode[index],
                None if space.is_indexed() => (0.0, most),
                None => (low, high),
            };
            let span = high - low;
            if span <= 0.0 {
                return (0.0, 0.0);
            }
            ((first - low) / span, (last - first) / (most * span))
        })
        .collect()
}

/// A stencil's coverage, a byte a pixel: 255 where it is painted, made
/// into `rows` -- whole for a stencil mask, whose plane is fitted to its
/// image's pixels; reduced within a raster's bounds for a stencil image
/// past them ([`Rows::new`]). Its size, and the pixels.
fn coverage(
    samples: &Unpacked,
    inverted: bool,
    budget: &Budget,
    mut rows: Rows,
) -> Result<((u32, u32), Vec<u8>), Stop> {
    let width = samples.width as usize;
    let mut line = Vec::with_capacity(width);
    let painted = u16::from(inverted);
    for row in 0..samples.height {
        budget.check()?;
        line.clear();
        line.extend((0..width).map(|column| {
            let sample = samples.sample(row as usize, column).min(1);
            if sample == painted { 255 } else { 0 }
        }));
        rows.push(row, &line);
    }
    Ok(rows.finish())
}

/// A soft mask's opacity, a byte a pixel, its samples through `decode`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "an opacity from nought to one, times 255, rounded"
)]
fn grey_plane(samples: &Unpacked, decode: (f32, f32), budget: &Budget) -> Result<Vec<u8>, Stop> {
    let (width, height) = (samples.width as usize, samples.height as usize);
    let _making = budget.reserve(width as u64 * height as u64)?;
    let most = most(samples.bits);
    let (first, last) = decode;
    let mut pixels = Vec::with_capacity(width * height);
    for row in 0..height {
        budget.check()?;
        for column in 0..width {
            let sample = f32::from(samples.sample(row, column * samples.components));
            let value = (first + sample * (last - first) / most).clamp(0.0, 1.0);
            pixels.push((value * 255.0).round() as u8);
        }
    }
    Ok(pixels)
}

/// `plane`, a byte a pixel of `from`'s size, at `to`'s, each pixel the
/// nearest's: a mask of another size than its image is taken to it
/// (section 11.6.5.3). The plane made is weighed against `budget` before
/// it is made, as every plane is: a mask of one pixel beside an image of
/// any size it declares would otherwise make a plane of that size.
fn fitted(
    plane: &[u8],
    from: (u32, u32),
    to: (u32, u32),
    budget: &Budget,
) -> Result<Vec<u8>, Stop> {
    let (from_width, from_height) = (u64::from(from.0), u64::from(from.1));
    let (to_width, to_height) = (u64::from(to.0), u64::from(to.1));
    let _making = budget.reserve(to_width * to_height)?;
    if from == to {
        return Ok(plane.to_vec());
    }
    let mut fitted = Vec::with_capacity(usize::try_from(to_width * to_height).unwrap_or(0));
    for row in 0..to_height {
        let down = row * from_height / to_height.max(1);
        for column in 0..to_width {
            let across = column * from_width / to_width.max(1);
            let nearest = usize::try_from(down * from_width + across).unwrap_or(usize::MAX);
            fitted.push(plane.get(nearest).copied().unwrap_or(255));
        }
    }
    Ok(fitted)
}

/// An image's samples as decoded, packed as the file packs them.
struct Unpacked {
    width: u32,
    height: u32,
    components: usize,
    bits: u8,
    bytes: Vec<u8>,
    row_bytes: usize,
    alpha: Option<Vec<u8>>,
    colour: Option<EmbeddedColour>,
    complete: bool,
    /// The bytes the data held where it ended before the image's last
    /// sample; the rest are noughts, drawn white.
    present: Option<usize>,
    /// What the bytes hold of the document's budget.
    _held: Reservation,
}

impl Unpacked {
    /// The columns of `row` whose samples the data held, from the first:
    /// the image's width but in the row the data ended in and after it.
    fn present_columns(&self, row: usize) -> usize {
        let width = self.width as usize;
        let Some(present) = self.present else {
            return width;
        };
        let pixel = self.components * usize::from(self.bits);
        let held = present
            .saturating_sub(row * self.row_bytes)
            .saturating_mul(8);
        (held / pixel).min(width)
    }

    /// The sample `index` of `row`, as an integer of its bits.
    fn sample(&self, row: usize, index: usize) -> u16 {
        let start = row * self.row_bytes;
        let byte = |at: usize| u16::from(self.bytes.get(start + at).copied().unwrap_or(0));
        match self.bits {
            8 => byte(index),
            16 => (byte(2 * index) << 8) | byte(2 * index + 1),
            bits => {
                let bits = usize::from(bits);
                let position = index * bits;
                let shift = 8 - bits - position % 8;
                (byte(position / 8) >> shift) & ((1 << bits) - 1)
            }
        }
    }
}

/// `stream`'s samples decoded for `drawn` device pixels by its codec, or
/// as its filters leave them, `components` to a pixel where the data does
/// not say; none where not one sample could be decoded. Samples the data
/// ended before are noughts, held of the document's budget.
fn unpacked(
    stream: &Stream<'_>,
    context: &Context,
    attributes: ImageAttributes,
    components: Option<usize>,
    drawn: (u32, u32),
) -> Result<Option<Unpacked>, Stop> {
    let codec = Decoder::new(context, attributes).drawn_at(drawn.0, drawn.1);
    let decoded = stream.decode(context, Some(&codec));
    if decoded.is_exhausted() {
        context.budget().check()?;
        return Ok(None);
    }
    let complete = decoded.is_complete();
    let refused = decoded.pending_image().is_some();
    let (width, height, components, bits, bytes, held, alpha, colour, complete) = match decoded
        .into_image()
    {
        Ok(image) => {
            let layout = image.description.layout;
            (
                layout.width,
                layout.height,
                usize::from(layout.components),
                layout.bits_per_component,
                image.samples,
                image.reservation,
                image.description.alpha,
                image.description.colour,
                complete && image.complete,
            )
        }
        Err(_) if refused => return Ok(None),
        Err(raw) => {
            let (Some(components), Some(bits)) = (components, attributes.bits_per_component) else {
                return Ok(None);
            };
            let (bytes, held) = raw.into_parts();
            (
                attributes.width,
                attributes.height,
                components,
                bits,
                bytes,
                held,
                None,
                None,
                complete,
            )
        }
    };
    if !matches!(bits, 1 | 2 | 4 | 8 | 16) || width == 0 || height == 0 || components == 0 {
        return Ok(None);
    }
    let row_bits = u64::from(width) * components as u64 * u64::from(bits);
    let row_bytes = row_bits.div_ceil(8);
    let whole = row_bytes.saturating_mul(u64::from(height));
    // No bytes, or more than an address holds: no image.
    let (Ok(row_bytes), Ok(whole), false) = (
        usize::try_from(row_bytes),
        usize::try_from(whole),
        bytes.is_empty(),
    ) else {
        return Ok(None);
    };
    let mut bytes = bytes;
    let mut held = held;
    let mut complete = complete;
    let mut present = None;
    if bytes.len() < whole {
        // An image whose stated size the budget cannot hold is refused,
        // not the tile it lies on stopped: the page draws without it.
        if held.grow((whole - bytes.len()) as u64).is_err() {
            return Ok(None);
        }
        present = Some(bytes.len());
        bytes.resize(whole, 0);
        complete = false;
    }
    Ok(Some(Unpacked {
        width,
        height,
        components,
        bits,
        bytes,
        row_bytes,
        alpha,
        colour,
        complete,
        present,
        _held: held,
    }))
}

/// The size within a raster's bounds an image of `width` by `height`,
/// past them, is reduced to: its proportions kept, a side of at least one.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "a side times a scale of at most one, floored, within 1 to the longest side by the \
              clamp; the most pixels over a side of at least one, at most 2^28"
)]
fn reduced_size(width: u32, height: u32) -> (u32, u32) {
    let longest = f64::from(atomos_raster::LONGEST_SIDE);
    let (across, down) = (f64::from(width), f64::from(height));
    let scale = (longest / across)
        .min(longest / down)
        .min((atomos_raster::MOST_PIXELS as f64 / (across * down)).sqrt());
    // A millionth added before the floor, so that a side the scale makes
    // whole, rounded a hair under, is not a pixel short; the clamp and the
    // rows below hold the bounds exactly.
    let side = |length: f64| (length * scale + 1e-6).floor().clamp(1.0, longest) as u32;
    let width = side(across);
    // The most pixels' rows of that width, whole: no rounding takes the
    // product over.
    let rows = (atomos_raster::MOST_PIXELS / u64::from(width)) as u32;
    (width, side(down).min(rows))
}

/// An image's pixels made row by row, a byte a channel: its own rows
/// where a raster's bounds hold it; past them, the image reduced within
/// them to [`reduced_size`], each reduced pixel the mean of the pixels it
/// covers, so that no line of a pixel vanishes from a scanned map (the
/// coordinator's ruling of 2027-01-01 on this block's review) until
/// M22.402 decodes such an image at the size it is drawn at.
enum Rows {
    /// The image's rows, one after another, of `size`, held of the
    /// drawing's budget.
    Whole {
        size: (u32, u32),
        pixels: Vec<u8>,
        _held: Reservation,
    },
    /// The image reduced, held of the document's budget beside its samples.
    Reduced {
        reduction: Reduction,
        _held: Reservation,
    },
}

impl Rows {
    /// The rows of an image of `size` and `channels` channels, the last an
    /// opacity where `alpha`: whole where a raster's bounds hold it, held
    /// of `budget`, the drawing's; reduced where they do not -- the
    /// interpreter's decode of the image at a size the bounds hold -- its
    /// bytes held of `document`, the document's budget, beside the image's
    /// samples, not of the budget a stream's decode is bounded by. None
    /// where that budget cannot hold them: the image is refused, as one
    /// whose samples it cannot hold is.
    fn new(
        size: (u32, u32),
        channels: usize,
        alpha: bool,
        budget: &Budget,
        document: &Budget,
    ) -> Result<Option<Self>, Stop> {
        if atomos_raster::bounded(size.0, size.1) {
            return Self::whole(size, channels, budget).map(Some);
        }
        let to = reduced_size(size.0, size.1);
        let Ok(held) = document.reserve(Reduction::bytes(to, channels)) else {
            return Ok(None);
        };
        Ok(Some(Self::Reduced {
            reduction: Reduction::new(size, to, channels, alpha),
            _held: held,
        }))
    }

    /// The rows of a plane of `size` and `channels` channels made whole,
    /// whatever its size, held of `budget`: a mask's, fitted to its image.
    fn whole(size: (u32, u32), channels: usize, budget: &Budget) -> Result<Self, Stop> {
        let bytes = u64::from(size.0) * u64::from(size.1) * channels as u64;
        let held = budget.reserve(bytes)?;
        let pixels = Vec::with_capacity(usize::try_from(bytes).unwrap_or(0));
        Ok(Self::Whole {
            size,
            pixels,
            _held: held,
        })
    }

    /// `line`, the image's row `row`, every row before it given.
    fn push(&mut self, row: u32, line: &[u8]) {
        match self {
            Self::Whole { pixels, .. } => pixels.extend_from_slice(line),
            Self::Reduced { reduction, .. } => reduction.push(row, line),
        }
    }

    /// The size of the pixels made, and the pixels, once every row is
    /// given.
    fn finish(self) -> ((u32, u32), Vec<u8>) {
        match self {
            Self::Whole { size, pixels, .. } => (size, pixels),
            Self::Reduced { reduction, .. } => reduction.finish(),
        }
    }
}

/// An image of `from` pixels reduced to `to`, no larger on either side,
/// row by row: each reduced pixel the mean of the pixels whose column and
/// row fall in it -- the column `column * to / from`, the same down -- so
/// that every pixel of the image is in one, and each reduced pixel holds
/// at least one; its colours weighted by their opacity where its last
/// channel is one.
struct Reduction {
    from: (u32, u32),
    to: (u32, u32),
    channels: usize,
    alpha: bool,
    /// The image's first column in each reduced column, and its width
    /// after the last: made once, for every row.
    columns: Vec<u32>,
    /// The reduced row being summed.
    row: u32,
    /// Its pixels' sums, each channel's, a colour's times its opacity
    /// where there is one.
    sums: Vec<u64>,
    /// The reduced rows made.
    pixels: Vec<u8>,
}

impl Reduction {
    /// The bytes a reduction to `to` of `channels` channels takes: its
    /// pixels, its sums and its columns.
    fn bytes((width, height): (u32, u32), channels: usize) -> u64 {
        let channels = channels as u64;
        let pixels = u64::from(width) * u64::from(height) * channels;
        let sums = u64::from(width) * channels * size_of::<u64>() as u64;
        let columns = (u64::from(width) + 1) * size_of::<u32>() as u64;
        pixels + sums + columns
    }

    fn new(from: (u32, u32), to: (u32, u32), channels: usize, alpha: bool) -> Self {
        let (width, height) = (to.0 as usize, to.1 as usize);
        Self {
            from,
            to,
            channels,
            alpha,
            columns: firsts(to.0, from.0),
            row: 0,
            sums: vec![0; width * channels],
            pixels: Vec::with_capacity(width * height * channels),
        }
    }

    /// `line`, the image's row `row`, added to the reduced row it falls in;
    /// the reduced rows before that made.
    fn push(&mut self, row: u32, line: &[u8]) {
        let reduced = narrowed(row, self.to.1, self.from.1);
        while self.row < reduced {
            self.flush();
        }
        let channels = self.channels;
        let colours = channels - usize::from(self.alpha);
        let spans = self.columns.windows(2);
        for (sums, span) in self.sums.chunks_exact_mut(channels).zip(spans) {
            let covered = line
                .get(span[0] as usize * channels..span[1] as usize * channels)
                .unwrap_or_default();
            for pixel in covered.chunks_exact(channels) {
                let weight = if self.alpha {
                    u64::from(pixel[colours])
                } else {
                    1
                };
                for (sum, &value) in sums.iter_mut().zip(&pixel[..colours]) {
                    *sum += u64::from(value) * weight;
                }
                if self.alpha {
                    sums[colours] += weight;
                }
            }
        }
    }

    /// The reduced row summed made, each pixel its sums' mean, and the next
    /// begun.
    fn flush(&mut self) {
        let down =
            first(self.row + 1, self.from.1, self.to.1) - first(self.row, self.from.1, self.to.1);
        let colours = self.channels - usize::from(self.alpha);
        let spans = self.columns.windows(2);
        for (sums, span) in self.sums.chunks_exact_mut(self.channels).zip(spans) {
            let count = u64::from(span[1] - span[0]) * u64::from(down);
            let weight = if self.alpha { sums[colours] } else { count };
            self.pixels
                .extend(sums[..colours].iter().map(|&sum| mean(sum, weight)));
            if self.alpha {
                self.pixels.push(mean(sums[colours], count));
            }
            sums.fill(0);
        }
        self.row += 1;
    }

    /// The reduced size and pixels, once every row of the image is given.
    fn finish(mut self) -> ((u32, u32), Vec<u8>) {
        while self.row < self.to.1 {
            self.flush();
        }
        (self.to, self.pixels)
    }
}

/// The first of `from` that falls in `index` of `to`, no more than `from`:
/// `index * from / to` rounded up.
fn first(index: u32, from: u32, to: u32) -> u32 {
    let first = (u64::from(index) * u64::from(from)).div_ceil(u64::from(to.max(1)));
    u32::try_from(first).unwrap_or(from)
}

/// The place of `to` that `index` of `from` falls in: `index * to / from`.
fn narrowed(index: u32, to: u32, from: u32) -> u32 {
    let place = u64::from(index) * u64::from(to) / u64::from(from.max(1));
    u32::try_from(place).unwrap_or(to)
}

/// The first of `from` in each of `to` places, and `from` after the last.
fn firsts(to: u32, from: u32) -> Vec<u32> {
    (0..=to).map(|index| first(index, from, to)).collect()
}

/// `sum` over `weight`, rounded; nought where there is no weight.
fn mean(sum: u64, weight: u64) -> u8 {
    u8::try_from((sum + weight / 2) / weight.max(1)).unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests {
    use atomos_raster::{LONGEST_SIDE, MOST_PIXELS, bounded};

    use super::{Reduction, firsts, reduced_size};

    /// Verifies: REQ-PDF-248. Technique: boundary value analysis (a
    /// reduction by one column, by about one in nineteen, by half, to one
    /// column, and none) and equivalence partitioning (the sides of the
    /// bounds). Oracle: specification (each column of the image falls in
    /// the reduced column `column * to / from`) and relation: each reduced
    /// column holds one column or more, as many as the ratio rounded up at
    /// most, and together they hold every column once.
    #[test]
    fn each_reduced_column_holds_the_columns_that_fall_in_it() {
        for (to, from) in [
            (LONGEST_SIDE, LONGEST_SIDE + 1),
            (18_918, 20_000),
            (3, 6),
            (1, 9),
            (5, 5),
            (LONGEST_SIDE, u32::MAX),
        ] {
            let firsts = firsts(to, from);
            assert_eq!(firsts.len(), to as usize + 1, "{to} of {from}");
            assert_eq!(
                (firsts[0], firsts[to as usize]),
                (0, from),
                "{to} of {from}"
            );
            let widest = u64::from(from).div_ceil(u64::from(to));
            let falls = |column: u32| u64::from(column) * u64::from(to) / u64::from(from);
            for (reduced, span) in (0_u64..).zip(firsts.windows(2)) {
                let width = u64::from(span[1]) - u64::from(span[0]);
                assert!((1..=widest).contains(&width), "{to} of {from}: {span:?}");
                // Its first column and its last fall in it.
                assert_eq!(falls(span[0]), reduced, "{to} of {from}: {span:?}");
                assert_eq!(falls(span[1] - 1), reduced, "{to} of {from}: {span:?}");
            }
        }
        assert_eq!(firsts(3, 6), [0, 2, 4, 6]);
        assert_eq!(firsts(2, 3), [0, 2, 3]);
    }

    /// `rows` of `from` pixels of one channel of grey, reduced to `to`.
    fn reduced(from: (u32, u32), to: (u32, u32), rows: &[Vec<u8>]) -> Vec<u8> {
        let mut reduction = Reduction::new(from, to, 1, false);
        for (row, line) in (0_u32..).zip(rows) {
            reduction.push(row, line);
        }
        let (size, pixels) = reduction.finish();
        assert_eq!(size, to);
        pixels
    }

    /// Verifies: REQ-PDF-248. Technique: exhaustive, every place of the
    /// map across and down (the coordinator's ruling of 2027-01-01 on this
    /// block's review). Oracle: specification (a reduced pixel is the
    /// mean of the pixels it covers) and relation: a black line of a pixel
    /// on white, down a scanned map of 20,000 by 15,000 one-bit samples at
    /// any column or across it at any row, leaves a mark where it falls in
    /// the reduced picture -- the mean of one black pixel and the white
    /// ones beside it in that reduced pixel -- and none elsewhere. A line
    /// down the map is the same in every row, so one row stands for the
    /// map's across; a line across it, one column for its down. Each
    /// reduced place holds one or two of the map's, so the lines are drawn
    /// in two turns, the first of each reduced place's and then the
    /// second, no two in one reduced place.
    #[test]
    fn a_line_of_a_pixel_at_every_place_of_a_scanned_map_leaves_a_mark() {
        let (map, picture) = ((20_000, 15_000), reduced_size(20_000, 15_000));
        assert_eq!(picture, (18_918, 14_188));
        for (from, to) in [((map.0, 1), (picture.0, 1)), ((1, map.1), (1, picture.1))] {
            let (places, reduced_places) = (from.0.max(from.1), to.0.max(to.1));
            let falls = |place: u32| {
                usize::try_from(u64::from(place) * u64::from(reduced_places) / u64::from(places))
                    .expect("a place of the picture")
            };
            // Each place's turn: its order among those of its reduced place.
            let mut turns = Vec::new();
            let mut held = vec![0_u8; reduced_places as usize];
            for place in 0..places {
                turns.push(held[falls(place)]);
                held[falls(place)] += 1;
            }
            assert!(
                held.iter().all(|&count| (1..=2).contains(&count)),
                "{from:?}"
            );
            let mut marked = 0;
            for turn in 0..2 {
                let lined = |place: u32| turns[place as usize] == turn;
                let pixels = (0..places).map(|place| if lined(place) { 0 } else { 255 });
                let rows: Vec<Vec<u8>> = if from.1 == 1 {
                    vec![pixels.collect()]
                } else {
                    pixels.map(|pixel| vec![pixel]).collect()
                };
                let picture = reduced(from, to, &rows);
                let mut wanted = vec![255_u8; reduced_places as usize];
                for place in (0..places).filter(|&place| lined(place)) {
                    // One black pixel among the reduced place's one or two.
                    let others = held[falls(place)] - 1;
                    wanted[falls(place)] = if others == 0 { 0 } else { 128 };
                    marked += 1;
                }
                assert_eq!(picture, wanted, "{from:?}, turn {turn}");
            }
            assert_eq!(marked, places, "{from:?}: every place lined once");
        }
    }

    /// Verifies: REQ-PDF-248. Technique: boundary value analysis (a
    /// reduction by one column and one row, of one to four channels, and
    /// the widest map, 65,535 columns). Oracle: relation: what a reduction
    /// is held at of the document's budget, `Reduction::bytes`, is what it
    /// allocates -- its reduced pixels, its row of sums and its map of
    /// columns -- and no more as every row is pushed.
    #[test]
    fn a_reduction_allocates_the_bytes_it_is_held_at() {
        for (from, to, channels) in [
            ((65_536, 1), (65_535, 1), 3),
            ((3, 65_536), (2, 65_535), 1),
            ((20, 30), (19, 29), 4),
            ((7, 5), (6, 4), 2),
        ] {
            let mut reduction = Reduction::new(from, to, channels, channels == 2);
            let allocated = |reduction: &Reduction| {
                reduction.pixels.capacity()
                    + reduction.sums.capacity() * size_of::<u64>()
                    + reduction.columns.capacity() * size_of::<u32>()
            };
            let held = usize::try_from(Reduction::bytes(to, channels)).expect("a size");
            assert_eq!(allocated(&reduction), held, "{from:?} to {to:?}");
            let line = vec![7_u8; from.0 as usize * channels];
            for row in 0..from.1 {
                reduction.push(row, &line);
            }
            assert_eq!(allocated(&reduction), held, "{from:?} to {to:?}");
            let (size, pixels) = reduction.finish();
            assert_eq!(size, to);
            assert_eq!(pixels.len(), to.0 as usize * to.1 as usize * channels);
            assert!(pixels.iter().all(|&pixel| pixel == 7));
        }
    }

    /// Verifies: REQ-PDF-248. Technique: example (a reduction of three
    /// columns of grey to two; of two by two pixels with their opacity to
    /// one; a clear pixel kept). Oracle: specification (the mean of the
    /// pixels a reduced pixel covers, rounded; an opacity's mean, and the
    /// colours' weighed by their opacity, as straight colours are).
    #[test]
    fn a_reduced_pixel_is_its_pixels_mean_their_colours_weighed_by_their_opacity() {
        assert_eq!(reduced((3, 1), (2, 1), &[vec![10, 21, 7]]), [16, 7]);
        assert_eq!(
            reduced((2, 2), (1, 1), &[vec![0, 255], vec![255, 255]]),
            [191]
        );
        let mut clear = Reduction::new((2, 2), (1, 1), 2, true);
        clear.push(0, &[255, 255, 0, 0]);
        clear.push(1, &[100, 255, 50, 0]);
        // (255 + 100) / 2 of the opaque two, the clear two weigh nothing;
        // an opacity of two in four.
        assert_eq!(clear.finish(), ((1, 1), vec![178, 128]));
        let mut none = Reduction::new((1, 1), (1, 1), 2, true);
        none.push(0, &[9, 0]);
        assert_eq!(none.finish(), ((1, 1), vec![0, 0]));
    }

    /// Verifies: REQ-PDF-248. Technique: boundary value analysis (a side
    /// one past the longest, across and down; a square one past the most
    /// pixels; a map of 20,000 by 15,000; the largest sides a dictionary
    /// states). Oracle: specification (`atomos-raster`'s bounds) and
    /// relation: the size is within the bounds, keeps the image's
    /// proportions to a pixel, and is the largest that does -- a pixel
    /// more on each side would be past them.
    #[test]
    fn an_image_past_a_rasters_bounds_is_reduced_to_the_largest_size_within_them() {
        let past = LONGEST_SIDE + 1;
        for (width, height) in [
            (past, 1),
            (1, past),
            (16_385, 16_385),
            (20_000, 15_000),
            (u32::MAX, 1),
            (u32::MAX, u32::MAX),
        ] {
            let (reduced_width, reduced_height) = reduced_size(width, height);
            assert!(
                bounded(reduced_width, reduced_height),
                "{width} by {height}"
            );
            assert!(
                !bounded(reduced_width + 1, reduced_height + 1),
                "{width} by {height}: {reduced_width} by {reduced_height}"
            );
            let across = f64::from(reduced_width) / f64::from(width);
            let down = f64::from(reduced_height) / f64::from(height);
            let pixel = (1.0 / f64::from(width)).max(1.0 / f64::from(height));
            assert!(
                (across - down).abs() <= pixel || reduced_width == 1 || reduced_height == 1,
                "{width} by {height}: {reduced_width} by {reduced_height}"
            );
        }
        assert_eq!(reduced_size(past, 1), (LONGEST_SIDE, 1));
        assert_eq!(reduced_size(1, past), (1, LONGEST_SIDE));
        let (width, height) = reduced_size(16_385, 16_385);
        assert!(u64::from(width) * u64::from(height) <= MOST_PIXELS);
        assert_eq!(width, height);
    }
}
