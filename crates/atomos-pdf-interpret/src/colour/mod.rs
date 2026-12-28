// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-interpret`: `hayro-interpret/src/color/mod.rs`,
//! `hayro-interpret/src/color/device_gray.rs`,
//! `hayro-interpret/src/color/device_rgb.rs`,
//! `hayro-interpret/src/color/device_cmyk.rs`,
//! `hayro-interpret/src/color/icc.rs`; the spaces kept as `atomos-paint`'s
//! source spaces instead of converted to RGB here, the components held from
//! nought to one, the ICC spaces through `atomos-colour` and the unreadable
//! space said as a finding are atomos's own.
//!
//! The colour spaces of ISO 32000-2 section 8.6 as the interpreter reads
//! them.
//!
//! A colour stays in its source space in the display list (decision 0254
//! section 3): the device spaces as `atomos-paint`'s own, an `ICCBased`
//! space as its profile (`atomos_paint::list::colour::IccSpace`, the one
//! reader of ICC profiles, atomos-colour, beneath it), and every space
//! the producer maps -- `CalGray`, `CalRGB`, `Lab`, `Indexed`,
//! `Separation`, `DeviceN` -- as a [`Mapping`] into another. A colour's
//! components are held from nought to one whatever its space's ranges
//! (`atomos-paint`'s rule): a `Lab` colour's `L*` over its 0 to 100, an
//! `Indexed` colour's index over its 0 to `hival`, each mapping reading
//! them back.
//!
//! The `DefaultGray`, `DefaultRGB` and `DefaultCMYK` of a page's
//! resources stand for the device spaces where the content names them
//! (section 8.6.5.6); a space nests at most [`NESTING`] spaces deep, past
//! which it is no space.

mod cie;
mod tint;

use std::collections::HashMap;
use std::sync::Arc;

use atomos_budget::{Budget, Store};
use atomos_paint::list::colour::{ColourSpace, IccSpace, Mapping};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::{Array, Dictionary, Items, Name, Object, ObjectIdentifier};

use crate::function::Function;

pub(crate) use self::cie::{CalGrey, CalRgb, Lab};
pub(crate) use self::tint::{Indexed, Tint};

/// The most spaces a space is defined through: an `Indexed` space over a
/// `DeviceN` space over its alternate, an `ICCBased` space's alternate;
/// a chain deeper, or a cycle, is no space.
pub(crate) const NESTING: usize = 8;

/// A colour space as the interpreter knows it: the source space of the
/// colours it draws, and what reading its colours needs; and its white,
/// held from nought to one, where the space's family says it -- a device
/// grey or RGB space's, a CIE space's white point, an ICC profile's of
/// grey or RGB data; none for a space of inks or indices, whose white its
/// mapping alone knows, nor for a pattern space. Cloned cheaply.
#[derive(Debug, Clone)]
pub(crate) struct Space(Arc<Kind>, Option<Arc<[f32]>>);

#[derive(Debug)]
enum Kind {
    /// A space whose colours are drawn as they are: a device space, an
    /// ICC space, a CIE space or a mapped one.
    Colours {
        /// The source space of its colours.
        paint: ColourSpace,
        /// The colour a space is set to by `cs` (section 8.6.8).
        initial: Arc<[f32]>,
        /// Whether its colours mark at all: a `Separation` or `DeviceN`
        /// space of the colourant `None` marks nothing (section 8.6.6.4).
        marks: bool,
        /// The range of each component as the content gives it, which a
        /// colour is held over from nought to one (`Lab`'s `L*` 0 to
        /// 100, an `Indexed` space's 0 to `hival`); nought to one where
        /// none is said.
        ranges: Option<Arc<[(f32, f32)]>>,
        /// Whether it is an `Indexed` space, whose image samples are
        /// indices, decoded by default to nought to `2^bpc - 1` (section
        /// 8.9.5.2, Table 88).
        indexed: bool,
    },
    /// The `Pattern` space (section 8.6.6.2), with the space of an
    /// uncoloured pattern's colour.
    Pattern { underlying: Option<Space> },
}

impl Space {
    /// A space drawn as `paint` is, its components over `ranges`, set to
    /// `initial` (held from nought to one) by `cs`.
    fn ranged(paint: ColourSpace, initial: &[f32], ranges: Arc<[(f32, f32)]>) -> Self {
        Self(
            Arc::new(Kind::Colours {
                paint,
                initial: Arc::from(initial),
                marks: true,
                ranges: Some(ranges),
                indexed: false,
            }),
            None,
        )
    }

    /// A device space, or a space drawn as `paint` is with `initial`; a
    /// device grey or RGB space's white its components at one.
    fn colours(paint: ColourSpace, initial: &[f32]) -> Self {
        let white = matches!(paint, ColourSpace::Grey | ColourSpace::Rgb)
            .then(|| Arc::from(vec![1.0; paint.components()]));
        Self(
            Arc::new(Kind::Colours {
                paint,
                initial: Arc::from(initial),
                marks: true,
                ranges: None,
                indexed: false,
            }),
            white,
        )
    }

    /// The space with `white` its white, held from nought to one.
    fn whitened(self, white: Option<Arc<[f32]>>) -> Self {
        Self(self.0, white)
    }

    /// Its white, held from nought to one, where its family says it (an
    /// image of it is drawn in it, its refused or missing samples white).
    pub(crate) fn white(&self) -> Option<&[f32]> {
        self.1.as_deref()
    }

    /// The range of each of its components as the content gives them.
    pub(crate) fn ranges(&self) -> Vec<(f32, f32)> {
        match self.0.as_ref() {
            Kind::Colours {
                ranges: Some(ranges),
                ..
            } => ranges.to_vec(),
            _ => vec![(0.0, 1.0); self.components()],
        }
    }

    /// `values` as the content gives them, held from nought to one over
    /// its ranges, as many as it has components: a missing one is its
    /// initial colour's.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a place held to nought and one, which an f32 holds"
    )]
    #[expect(
        clippy::manual_clamp,
        reason = "clamp keeps a place that is no number, which max turns into nought"
    )]
    pub(crate) fn normalise(&self, values: &[f32]) -> Arc<[f32]> {
        let ranges = self.ranges();
        let initial = self.initial();
        let normalised: Vec<f32> = ranges
            .iter()
            .enumerate()
            .map(|(index, (low, high))| match values.get(index) {
                Some(value) if *high > *low => {
                    // In f64, where a span of two f32 ranges cannot
                    // overflow, so a value keeps its place within them.
                    let held = (f64::from(*value) - f64::from(*low))
                        / (f64::from(*high) - f64::from(*low));
                    // Held to nought and one, a place that is no number
                    // nought (`max` passes over it).
                    held.max(0.0).min(1.0) as f32
                }
                Some(_) => 0.0,
                None => initial.get(index).copied().unwrap_or(0.0),
            })
            .collect();
        Arc::from(normalised)
    }

    /// `DeviceGray`.
    pub(crate) fn grey() -> Self {
        Self::colours(ColourSpace::Grey, &[0.0])
    }

    /// `DeviceRGB`.
    pub(crate) fn rgb() -> Self {
        Self::colours(ColourSpace::Rgb, &[0.0, 0.0, 0.0])
    }

    /// `DeviceCMYK`.
    pub(crate) fn cmyk() -> Self {
        Self::colours(ColourSpace::Cmyk, &[0.0, 0.0, 0.0, 1.0])
    }

    /// The source space of its colours; `None` for the `Pattern` space,
    /// whose colours are patterns.
    pub(crate) fn paint(&self) -> Option<&ColourSpace> {
        match self.0.as_ref() {
            Kind::Colours { paint, .. } => Some(paint),
            Kind::Pattern { .. } => None,
        }
    }

    /// How many components a colour of it has: an uncoloured pattern's
    /// its underlying space's, a coloured pattern's none.
    pub(crate) fn components(&self) -> usize {
        match self.0.as_ref() {
            Kind::Colours { paint, .. } => paint.components(),
            Kind::Pattern { underlying } => underlying.as_ref().map_or(0, Self::components),
        }
    }

    /// The colour `cs` sets it to (section 8.6.8): black, or a tint of
    /// one; a pattern space's none.
    pub(crate) fn initial(&self) -> Arc<[f32]> {
        match self.0.as_ref() {
            Kind::Colours { initial, .. } => Arc::clone(initial),
            Kind::Pattern { .. } => Arc::from([]),
        }
    }

    /// Whether its colours mark the page.
    pub(crate) fn marks(&self) -> bool {
        match self.0.as_ref() {
            Kind::Colours { marks, .. } => *marks,
            Kind::Pattern { .. } => true,
        }
    }

    /// The space a colour operator's components are in: a `Pattern`
    /// space's underlying space, `None` for a pattern space without one;
    /// any other space itself.
    pub(crate) fn underlying(&self) -> Option<&Self> {
        match self.0.as_ref() {
            Kind::Pattern { underlying } => underlying.as_ref(),
            Kind::Colours { .. } => Some(self),
        }
    }

    /// The space of the ICC profile `profile` of `components`
    /// components, kept in `store` under `identity`; none where the profile
    /// cannot be used or describes other components.
    pub(crate) fn icc(
        identity: u64,
        profile: Arc<[u8]>,
        components: usize,
        store: &Store,
    ) -> Option<Self> {
        let white = profile_white(&profile);
        let space = IccSpace::new(identity, profile, store).ok()?;
        let paint = ColourSpace::Icc(Arc::new(space));
        (paint.components() == components)
            .then(|| Self::colours(paint, &vec![0.0; components]).whitened(white))
    }

    /// Whether it is an `Indexed` space.
    pub(crate) fn is_indexed(&self) -> bool {
        matches!(self.0.as_ref(), Kind::Colours { indexed: true, .. })
    }

    /// Whether it is the `Pattern` space.
    pub(crate) fn is_pattern(&self) -> bool {
        matches!(self.0.as_ref(), Kind::Pattern { .. })
    }
}

/// How the colour spaces of one interpretation are read: the document's
/// context and store, the page's default spaces, and the spaces read so
/// far by their objects, so that a space named on every page of a
/// content stream is read once.
#[derive(Debug)]
pub(crate) struct Spaces<'a> {
    context: &'a Context,
    read: HashMap<ObjectIdentifier, Option<Space>>,
}

/// Why a colour space could not be read: said as a finding by the
/// operation that named it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unreadable;

impl<'a> Spaces<'a> {
    /// The spaces of `context`'s document.
    pub(crate) fn new(context: &'a Context) -> Self {
        Self {
            context,
            read: HashMap::new(),
        }
    }

    /// The document's budget.
    fn budget(&self) -> &Budget {
        self.context.budget()
    }

    /// The document's store.
    fn store(&self) -> &Store {
        self.context.store()
    }

    /// The space `name` names for an operator with `resources`: a device
    /// space by its name (a `Default` space of the resources standing for
    /// it), `Pattern`, or a space of the resources' `/ColorSpace`, read
    /// once per object.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] for a name that names no space it can read.
    pub(crate) fn named(
        &mut self,
        name: &[u8],
        resources: &Dictionary<'_>,
    ) -> Result<Space, Unreadable> {
        if let Some(space) = self.device(name, resources, 0) {
            return Ok(space);
        }
        if name == b"Pattern" {
            return Ok(Space(Arc::new(Kind::Pattern { underlying: None }), None));
        }
        let spaces = resources
            .get::<Dictionary<'_>>(b"ColorSpace")
            .ok_or(Unreadable)?;
        self.entry(&spaces, name, resources, 0)
    }

    /// The space `object` describes, a name or an array, as an image's
    /// `/ColorSpace` or a shading's gives it.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] for an object that is no space it can read.
    pub(crate) fn object(
        &mut self,
        object: &Object<'_>,
        resources: &Dictionary<'_>,
    ) -> Result<Space, Unreadable> {
        if let Object::Name(name) = object {
            return self.named(name.as_ref(), resources);
        }
        self.read_object(object, resources, 0)
    }

    /// The space of `dictionary`'s entry `key`, `depth` spaces deep: one
    /// an indirect reference names is read once per object, and is no
    /// space where it is met again while it is read.
    fn entry(
        &mut self,
        dictionary: &Dictionary<'_>,
        key: &[u8],
        resources: &Dictionary<'_>,
        depth: usize,
    ) -> Result<Space, Unreadable> {
        let Some(identifier) = dictionary.reference(key) else {
            let object = dictionary.get::<Object<'_>>(key).ok_or(Unreadable)?;
            return self.read_object(&object, resources, depth);
        };
        if let Some(read) = self.read.get(&identifier) {
            return read.clone().ok_or(Unreadable);
        }
        // Marked before it is read, so that a space defined through
        // itself ends here.
        self.read.insert(identifier, None);
        let object = dictionary.get::<Object<'_>>(key).ok_or(Unreadable)?;
        let read = self.read_object(&object, resources, depth);
        self.read.insert(identifier, read.clone().ok());
        read
    }

    /// The space of the next item of an array, `depth` spaces deep.
    fn item(
        &mut self,
        items: &mut Items<'_>,
        resources: &Dictionary<'_>,
        depth: usize,
    ) -> Result<Space, Unreadable> {
        let object = items.next_as::<Object<'_>>().ok_or(Unreadable)?;
        self.read_object(&object, resources, depth)
    }

    /// A device space by `name`, a resources' `Default` space standing
    /// for it; `None` for a name of no device space.
    fn device(&mut self, name: &[u8], resources: &Dictionary<'_>, depth: usize) -> Option<Space> {
        let (default, space) = match name {
            b"DeviceGray" | b"G" => (&b"DefaultGray"[..], Space::grey()),
            b"DeviceRGB" | b"RGB" => (&b"DefaultRGB"[..], Space::rgb()),
            b"DeviceCMYK" | b"CMYK" => (&b"DefaultCMYK"[..], Space::cmyk()),
            _ => return None,
        };
        let standing = resources
            .get::<Dictionary<'_>>(b"ColorSpace")
            // A space the operator or the resources name (depth nought), or
            // one a resource names by a device's name or `[/DeviceRGB]`
            // (one): a `Default` space itself, or a base or an alternate
            // space, lies deeper and is not replaced.
            .filter(|_| depth <= 1)
            .and_then(|spaces| self.entry(&spaces, default, resources, depth + 1).ok())
            .filter(|standing| {
                standing.components() == space.components() && !standing.is_pattern()
            });
        Some(standing.unwrap_or(space))
    }

    /// The space `object` describes, `depth` spaces deep.
    fn read_object(
        &mut self,
        object: &Object<'_>,
        resources: &Dictionary<'_>,
        depth: usize,
    ) -> Result<Space, Unreadable> {
        if depth >= NESTING {
            return Err(Unreadable);
        }
        let array = match object {
            Object::Name(name) => {
                return match name.as_ref() {
                    b"Pattern" => Ok(Space(Arc::new(Kind::Pattern { underlying: None }), None)),
                    other => self.device(other, resources, depth + 1).ok_or(Unreadable),
                };
            }
            Object::Array(array) => array,
            _ => return Err(Unreadable),
        };
        let mut items = array.items();
        let family = items.next_as::<Name<'_>>().ok_or(Unreadable)?;
        match family.as_ref() {
            b"ICCBased" => self.icc(&mut items, resources, depth),
            b"CalGray" => {
                let dictionary = items.next_as::<Dictionary<'_>>().unwrap_or_default();
                Ok(mapped(Arc::new(CalGrey::read(&dictionary)), &[0.0])
                    .whitened(Some(Arc::from([1.0]))))
            }
            b"CalRGB" => {
                let dictionary = items.next_as::<Dictionary<'_>>().unwrap_or_default();
                Ok(
                    mapped(Arc::new(CalRgb::read(&dictionary)), &[0.0, 0.0, 0.0])
                        .whitened(Some(Arc::from([1.0, 1.0, 1.0]))),
                )
            }
            b"Lab" => {
                let dictionary = items.next_as::<Dictionary<'_>>().unwrap_or_default();
                let lab = Lab::read(&dictionary);
                let ranges = lab.ranges();
                // L*, a* and b* nought, held over their ranges.
                let held: Vec<f32> = ranges
                    .iter()
                    .map(|(low, high)| ((0.0 - low) / (high - low)).clamp(0.0, 1.0))
                    .collect();
                let space =
                    Space::ranged(ColourSpace::Mapped(Arc::new(lab)), &held, Arc::from(ranges));
                // The white point: L* 100, a* and b* nought.
                let white = space.normalise(&[100.0, 0.0, 0.0]);
                Ok(space.whitened(Some(white)))
            }
            b"Indexed" | b"I" => self.indexed(&mut items, resources, depth),
            b"Separation" => self.separation(&mut items, resources, depth),
            b"DeviceN" => self.device_n(&mut items, resources, depth),
            b"Pattern" => {
                let underlying = self
                    .item(&mut items, resources, depth + 1)
                    .ok()
                    .filter(|space| !space.is_pattern());
                Ok(Space(Arc::new(Kind::Pattern { underlying }), None))
            }
            // `[/DeviceRGB]`, as some writers put a name in an array.
            other => self.device(other, resources, depth + 1).ok_or(Unreadable),
        }
    }

    /// `[/ICCBased stream]` (section 8.6.5.5): the profile through
    /// atomos-colour where it reads and its components match `/N`; its
    /// `/Alternate` otherwise, or the device space of `/N` components.
    fn icc(
        &mut self,
        items: &mut Items<'_>,
        resources: &Dictionary<'_>,
        depth: usize,
    ) -> Result<Space, Unreadable> {
        let stream = items
            .next_as::<atomos_pdf_syntax::object::Stream<'_>>()
            .ok_or(Unreadable)?;
        let dictionary = stream.dictionary();
        let components = dictionary.get::<usize>(b"N");
        let profile = stream.object_identifier().and_then(|identifier| {
            let decoded = stream.decode(self.context, None);
            if !decoded.is_complete() {
                return None;
            }
            let profile: Arc<[u8]> = Arc::from(decoded.into_bytes());
            let white = profile_white(&profile);
            IccSpace::new(identity(identifier), profile, self.store())
                .ok()
                .map(|space| (space, white))
        });
        if let Some((profile, white)) = profile {
            let space = ColourSpace::Icc(Arc::new(profile));
            if components.is_none_or(|components| components == space.components()) {
                let initial = black(&space);
                return Ok(Space::colours(space, &initial).whitened(white));
            }
        }
        if dictionary.contains_key(b"Alternate")
            && let Ok(space) = self.entry(dictionary, b"Alternate", resources, depth + 1)
            && components.is_none_or(|components| components == space.components())
        {
            return Ok(space);
        }
        match components {
            Some(1) => Ok(Space::grey()),
            Some(3) => Ok(Space::rgb()),
            Some(4) => Ok(Space::cmyk()),
            _ => Err(Unreadable),
        }
    }

    /// `[/Indexed base hival lookup]` (section 8.6.6.3).
    fn indexed(
        &mut self,
        items: &mut Items<'_>,
        resources: &Dictionary<'_>,
        depth: usize,
    ) -> Result<Space, Unreadable> {
        let base = self.item(items, resources, depth + 1)?;
        let base_paint = base.paint().ok_or(Unreadable)?.clone();
        let hival = items.next_as::<u8>().ok_or(Unreadable)?;
        let lookup = match items.next_as::<Object<'_>>().ok_or(Unreadable)? {
            Object::String(string) => string.as_bytes().to_vec(),
            Object::Stream(stream) => {
                let decoded = stream.decode(self.context, None);
                decoded.into_bytes()
            }
            _ => return Err(Unreadable),
        };
        let indexed = Indexed::new(base_paint, hival, lookup);
        let ranges: Arc<[(f32, f32)]> = Arc::from([(0.0, f32::from(indexed.hival()))]);
        Ok(Space(
            Arc::new(Kind::Colours {
                paint: ColourSpace::Mapped(Arc::new(indexed)),
                initial: Arc::from([0.0]),
                marks: true,
                ranges: Some(ranges),
                indexed: true,
            }),
            None,
        ))
    }

    /// `[/Separation name alternate tint]` (section 8.6.6.4).
    fn separation(
        &mut self,
        items: &mut Items<'_>,
        resources: &Dictionary<'_>,
        depth: usize,
    ) -> Result<Space, Unreadable> {
        let colourant = items.next_as::<Name<'_>>().ok_or(Unreadable)?;
        let (alternate, function) = self.alternate(items, resources, depth)?;
        let none = colourant.as_ref() == b"None";
        Ok(tinted(
            Tint::new(1, alternate.0, alternate.1, function, self.budget().clone()),
            none,
        ))
    }

    /// `[/DeviceN names alternate tint attributes]` (section 8.6.6.5),
    /// its `NChannel` attributes read by the same tint transform: the
    /// alternate is what every conforming reader draws (section
    /// 8.6.6.5.3).
    fn device_n(
        &mut self,
        items: &mut Items<'_>,
        resources: &Dictionary<'_>,
        depth: usize,
    ) -> Result<Space, Unreadable> {
        let names = items.next_as::<Array<'_>>().ok_or(Unreadable)?;
        let colourants: Vec<Name<'_>> = names.iter::<Name<'_>>().collect();
        if colourants.is_empty() || colourants.len() > atomos_pdf_syntax::content::MOST_OPERANDS - 1
        {
            return Err(Unreadable);
        }
        let (alternate, function) = self.alternate(items, resources, depth)?;
        if function.inputs() != colourants.len() {
            return Err(Unreadable);
        }
        let none = colourants.iter().all(|name| name.as_ref() == b"None");
        Ok(tinted(
            Tint::new(
                colourants.len(),
                alternate.0,
                alternate.1,
                function,
                self.budget().clone(),
            ),
            none,
        ))
    }

    /// A separation's or a `DeviceN` space's alternate space with the
    /// ranges of its components, and its tint transform, the transform's
    /// outputs as many as the alternate's components.
    #[expect(
        clippy::type_complexity,
        reason = "the three parts a tint is made of, read together"
    )]
    fn alternate(
        &mut self,
        items: &mut Items<'_>,
        resources: &Dictionary<'_>,
        depth: usize,
    ) -> Result<((ColourSpace, Arc<[(f32, f32)]>), Function), Unreadable> {
        let alternate = self.item(items, resources, depth + 1)?;
        let paint = alternate.paint().ok_or(Unreadable)?.clone();
        let ranges: Arc<[(f32, f32)]> = Arc::from(alternate.ranges());
        let function = items
            .next_as::<Object<'_>>()
            .ok_or(Unreadable)
            .and_then(|object| {
                crate::function::read(&object, self.context).map_err(|_| Unreadable)
            })?;
        if function.outputs() != paint.components() {
            return Err(Unreadable);
        }
        Ok(((paint, ranges), function))
    }
}

/// The white of an ICC profile's data, held from nought to one: its
/// components at one for grey or RGB data (ISO 15076-1 section 7.2.6, the
/// header's colour space at bytes 16 to 20); none for any other.
fn profile_white(profile: &[u8]) -> Option<Arc<[f32]>> {
    match profile.get(16..20)? {
        b"GRAY" => Some(Arc::from([1.0])),
        b"RGB " => Some(Arc::from([1.0, 1.0, 1.0])),
        _ => None,
    }
}

/// A space drawn through `mapping`, its colours set to `initial` by
/// `cs`.
fn mapped(mapping: Arc<dyn Mapping>, initial: &[f32]) -> Space {
    Space::colours(ColourSpace::Mapped(mapping), initial)
}

/// A `Separation` or `DeviceN` space of `tint`, its colours set to a tint
/// of one each by `cs`; one of `None` alone marks nothing.
fn tinted(tint: Tint, none: bool) -> Space {
    let initial = vec![1.0; tint.components()];
    Space(
        Arc::new(Kind::Colours {
            paint: ColourSpace::Mapped(Arc::new(tint)),
            initial: Arc::from(initial),
            marks: !none,
            ranges: None,
            indexed: false,
        }),
        None,
    )
}

/// The colour `cs` sets a space of `paint`'s components to: black,
/// `0 0 0 1` for four components (section 8.6.8).
fn black(paint: &ColourSpace) -> Vec<f32> {
    let mut initial = vec![0.0; paint.components()];
    if let [_, _, _, black] = initial.as_mut_slice() {
        *black = 1.0;
    }
    initial
}

/// An object's identity within its document, as the store keys it.
pub(crate) fn identity(identifier: ObjectIdentifier) -> u64 {
    (u64::from(identifier.number) << 32) | u64::from(identifier.generation.unsigned_abs())
}
