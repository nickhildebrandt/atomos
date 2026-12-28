// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `x_object` (its images, their soft masks, masks
// and colour key masks) at upstream commit abc33a272 by Laurenz Stampfl
// and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md); the
// image as a source of the display list decoded at the size it is drawn
// at, its samples converted row by row within the budget, and the one
// rule for what a refused or part-decoded image draws, each said, are
// atomos's own.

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
use atomos_resample::{Layout, Raster};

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
    let mut hash = Fnv::default();
    hash.write(&identity(identifier).to_le_bytes());
    hash.write(
        resources
            .get::<Dictionary<'_>>(b"ColorSpace")
            .map_or(&[][..], |spaces| spaces.data()),
    );
    draw(
        interpreter,
        stream,
        Location::Object(identifier),
        hash.finish() & !INLINE,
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
    let mut hash = Fnv::default();
    hash.write(&dictionary);
    hash.write(data);
    hash.write(&(interpreter.page as u64).to_le_bytes());
    hash.write(&provenance.source.to_le_bytes());
    hash.write(&provenance.bytes.start.to_le_bytes());
    let location = Location::Inline {
        dictionary: Arc::from(dictionary),
        data: Arc::from(data),
    };
    draw(
        interpreter,
        stream,
        location,
        hash.finish() | INLINE,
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

    fn decoded(&self, width: u32, height: u32, budget: &Budget) -> Result<Raster, Stop> {
        let Some(document) = self.document.upgrade() else {
            return Ok(empty());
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
    fn refused(&self) -> Raster {
        self.said(Code::ImageRefused);
        match &self.samples {
            Samples::Stencil { .. } => empty(),
            Samples::Colour { white, .. } => {
                let white = white.as_deref().unwrap_or(&[1.0]);
                Raster {
                    width: 1,
                    height: 1,
                    layout: if white.len() == 1 {
                        Layout::G8
                    } else {
                        Layout::R8g8b8
                    },
                    pixels: white
                        .iter()
                        .map(|component| (component * 255.0).round() as u8)
                        .collect(),
                }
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
    ) -> Result<Raster, Stop> {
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
                let pixels = coverage(&samples, *inverted, budget)?;
                Ok(Raster {
                    width: samples.width,
                    height: samples.height,
                    layout: Layout::G8,
                    pixels,
                })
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
    ) -> Result<Raster, Stop> {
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
        let layout = match (colours, opaque) {
            (1, true) => Layout::G8,
            (1, false) => Layout::G8a8,
            (_, true) => Layout::R8g8b8,
            (_, false) => Layout::R8g8b8a8,
        };
        let _making = budget.reserve(
            (width as u64 * height as u64 * channels as u64)
                .saturating_add(width as u64 * (count as u64 + 3) * 4),
        )?;
        let mut pixels = Vec::with_capacity(width * height * channels);
        let mut source = vec![0.0_f32; width * count];
        let mut converted = vec![0.0_f32; width * 3];
        let mut opacity = vec![255_u8; width];
        let store = context.store();
        for row in 0..height {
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
            for column in 0..width {
                if column >= present {
                    // The rest of a short image: white, opaque.
                    pixels.extend_from_slice(&blank);
                    continue;
                }
                for channel in 0..colours {
                    pixels.push((colour_row[column * colours + channel] * 255.0).round() as u8);
                }
                if !opaque {
                    pixels.push(opacity[column]);
                }
            }
        }
        Ok(Raster {
            width: samples.width,
            height: samples.height,
            layout,
            pixels,
        })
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
                return Ok(samples
                    .alpha
                    .as_ref()
                    .filter(|_| self.attributes.alpha_in_data)
                    .map(|alpha| fitted(alpha, size, size)));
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
        let plane = if stencil {
            let inverted = decode_pairs(mask.dictionary())
                .and_then(|pairs| pairs.first().copied())
                .is_some_and(|(low, high)| low > high);
            coverage(&read, inverted, budget)?
        } else {
            let decode = decode_pairs(mask.dictionary())
                .and_then(|pairs| pairs.first().copied())
                .unwrap_or((0.0, 1.0));
            grey_plane(&read, decode, budget)?
        };
        Ok(Some(fitted(&plane, (read.width, read.height), size)))
    }
}

/// The largest sample of `bits`, 1 to 16.
fn most(bits: u8) -> f32 {
    f32::from(u16::MAX >> (16 - u32::from(bits.clamp(1, 16))))
}

/// A raster of no pixel: the rasteriser leaves it out.
fn empty() -> Raster {
    Raster {
        width: 0,
        height: 0,
        layout: Layout::G8,
        pixels: Vec::new(),
    }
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

/// A stencil's coverage, a byte a pixel: 255 where it is painted.
fn coverage(samples: &Unpacked, inverted: bool, budget: &Budget) -> Result<Vec<u8>, Stop> {
    let (width, height) = (samples.width as usize, samples.height as usize);
    let _making = budget.reserve(width as u64 * height as u64)?;
    let mut pixels = Vec::with_capacity(width * height);
    let painted = u16::from(inverted);
    for row in 0..height {
        budget.check()?;
        for column in 0..width {
            let sample = samples.sample(row, column).min(1);
            pixels.push(if sample == painted { 255 } else { 0 });
        }
    }
    Ok(pixels)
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
/// (section 11.6.5.3).
fn fitted(plane: &[u8], from: (u32, u32), to: (u32, u32)) -> Vec<u8> {
    if from == to {
        return plane.to_vec();
    }
    let (from_width, from_height) = (u64::from(from.0), u64::from(from.1));
    let (to_width, to_height) = (u64::from(to.0), u64::from(to.1));
    let mut fitted = Vec::with_capacity(usize::try_from(to_width * to_height).unwrap_or(0));
    for row in 0..to_height {
        let down = row * from_height / to_height.max(1);
        for column in 0..to_width {
            let across = column * from_width / to_width.max(1);
            let nearest = usize::try_from(down * from_width + across).unwrap_or(usize::MAX);
            fitted.push(plane.get(nearest).copied().unwrap_or(255));
        }
    }
    fitted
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

/// FNV-1a of 64 bits: an inline image's identity from its bytes, and a
/// Type 3 glyph list's key from what the glyph inherits (`type3`).
pub(crate) struct Fnv(u64);

impl Default for Fnv {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Fnv {
    /// Takes `bytes` into the hash; the glyph lists' keys (`type3`) hash
    /// with it too.
    pub(crate) fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }

    /// The hash of the bytes taken so far, for the glyph lists' keys
    /// (`type3`) as for an image's identity.
    pub(crate) fn finish(&self) -> u64 {
        self.0
    }
}
