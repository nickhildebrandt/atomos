// SPDX-License-Identifier: Apache-2.0

//! A colour in its source space (decision 0254 §3): the components as the
//! producer gave them and the space they are in, converted into the
//! rasteriser's sRGB only at the item that is drawn, so that CMYK,
//! overprint and high-bit paths (roadmap M22.210) extend the list without
//! changing its shape.

use std::fmt;
use std::sync::Arc;

use atomos_budget::{EntryKind, Exhausted, Key, Store};

/// The most mappings a colour is converted through: PDF's deepest chain
/// is an `Indexed` space over a `Separation` or `DeviceN` space over its
/// alternate, three; a producer's cycle ends here.
pub const MAPPINGS: usize = 4;

/// A space a colour's components are in.
#[derive(Debug, Clone)]
pub enum ColourSpace {
    /// One component, grey (`DeviceGray`), taken as sRGB's grey.
    Grey,
    /// Red, green and blue (`DeviceRGB`), taken as sRGB.
    Rgb,
    /// Cyan, magenta, yellow and black (`DeviceCMYK`), converted by
    /// ISO 32000-2 §10.4.2.4's formulas until the output intent's profile
    /// does it (roadmap M22.210).
    Cmyk,
    /// A space an ICC profile describes (`ICCBased`), its transform into
    /// sRGB made once.
    Icc(Arc<IccSpace>),
    /// A space the producer maps into another (`Indexed`, `Separation`,
    /// `DeviceN`, `Lab`, `CalRGB`, `CalGray`): paint asks the mapping.
    Mapped(Arc<dyn Mapping>),
}

impl ColourSpace {
    /// The components a colour of the space has.
    #[must_use]
    pub fn components(&self) -> usize {
        match self {
            Self::Grey => 1,
            Self::Rgb => 3,
            Self::Cmyk => 4,
            Self::Icc(space) => space.components,
            Self::Mapped(mapping) => mapping.components(),
        }
    }
}

/// A producer's mapping of a space's colours into another's.
pub trait Mapping: Send + Sync + fmt::Debug {
    /// The components a colour of the space has.
    fn components(&self) -> usize;

    /// `components`, as many as [`Mapping::components`] says, mapped into
    /// the space the mapping maps into.
    fn mapped(&self, components: &[f32]) -> Colour;
}

/// A space an ICC profile describes: the profile, and its identity within
/// its document, under which its transform into sRGB is an entry of the
/// document's store -- reserved of its budget, evicted as any other entry,
/// and made again from the profile when it is next asked for.
pub struct IccSpace {
    identity: u64,
    components: usize,
    profile: Arc<[u8]>,
}

impl fmt::Debug for IccSpace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IccSpace")
            .field("identity", &self.identity)
            .field("components", &self.components)
            .finish_non_exhaustive()
    }
}

/// An ICC profile that cannot describe a colour space of the list.
#[derive(Debug, thiserror::Error)]
pub enum Unusable {
    /// The profile does not read.
    #[error("the ICC profile does not read")]
    Unread(#[source] moxcms::CmsError),
    /// The profile is of a space no colour of the list has: neither grey,
    /// RGB nor CMYK.
    #[error("the ICC profile describes a space of no grey, RGB or CMYK colour")]
    Space,
    /// No transform into sRGB can be made of it.
    #[error("no transform into sRGB can be made of the ICC profile")]
    Transform(#[source] moxcms::CmsError),
}

/// A profile's transform into sRGB, as the store keeps it.
struct Transform(Arc<moxcms::TransformF32Executor>);

impl IccSpace {
    /// The space `profile` describes, `identity` its identity within its
    /// document, its transform into sRGB by the relative colorimetric
    /// intent made once here and kept in `store`. A store whose budget
    /// refuses the transform's bytes keeps none; it is made again when a
    /// colour of the space is drawn, and the budget asked again.
    ///
    /// # Errors
    ///
    /// [`Unusable`] for a profile that does not read, describes a space of
    /// none of the list's colours, or cannot be transformed.
    pub fn new(identity: u64, profile: Arc<[u8]>, store: &Store) -> Result<Self, Unusable> {
        let (components, transform) = transform(&profile)?;
        let space = Self {
            identity,
            components,
            profile,
        };
        // Refused, it is made again where it is drawn.
        let _kept = store.insert(space.key(), Arc::new(Transform(transform)), space.bytes());
        Ok(space)
    }

    /// The transform's name in the store.
    fn key(&self) -> Key {
        Key {
            kind: EntryKind::ColourTransform,
            object: self.identity,
            part: 0,
        }
    }

    /// The bytes the transform is reserved as: its tables are the
    /// profile's, widened to 32-bit floats, so four times the profile's
    /// bytes at the most, and a page beside them.
    fn bytes(&self) -> u64 {
        (self.profile.len() as u64)
            .saturating_mul(4)
            .saturating_add(4096)
    }

    /// The transform into sRGB, from `store` or made again and stored;
    /// `None` for one that cannot be made, which [`IccSpace::new`] made.
    ///
    /// # Errors
    ///
    /// The budget's refusal of the transform's bytes.
    pub(crate) fn transform(
        &self,
        store: &Store,
    ) -> Result<Option<Arc<moxcms::TransformF32Executor>>, Exhausted> {
        if let Some(kept) = store.get::<Transform>(&self.key()) {
            return Ok(Some(Arc::clone(&kept.0)));
        }
        let made = transform(&self.profile)
            .ok()
            .map(|(_, transform)| transform);
        made.as_ref()
            .map(|transform| {
                store.insert(
                    self.key(),
                    Arc::new(Transform(Arc::clone(transform))),
                    self.bytes(),
                )
            })
            .transpose()?;
        Ok(made)
    }
}

/// The components of a colour of `profile`'s space, and its transform into
/// sRGB by the relative colorimetric intent.
fn transform(profile: &[u8]) -> Result<(usize, Arc<moxcms::TransformF32Executor>), Unusable> {
    let source = moxcms::ColorProfile::new_from_slice(profile).map_err(Unusable::Unread)?;
    let (components, layout) = match source.color_space {
        moxcms::DataColorSpace::Gray => (1, moxcms::Layout::Gray),
        moxcms::DataColorSpace::Rgb => (3, moxcms::Layout::Rgb),
        moxcms::DataColorSpace::Cmyk => (4, moxcms::Layout::Rgba),
        _ => return Err(Unusable::Space),
    };
    let target = moxcms::ColorProfile::new_srgb();
    let transform = source
        .create_transform_f32(
            layout,
            &target,
            moxcms::Layout::Rgb,
            moxcms::TransformOptions::default(),
        )
        .map_err(Unusable::Transform)?;
    Ok((components, transform))
}

/// `pixels`, each `components` components from nought to one, in sRGB:
/// red, green and blue from nought to one, three to a pixel, into `out`,
/// by `transform`. Without a transform -- one that cannot be made -- the
/// pixels are black; moxcms refuses only lengths that are no whole
/// pixels, so a transform is never refused, and were it, they would be
/// black too.
fn transformed(transform: Option<&moxcms::TransformF32Executor>, pixels: &[f32], out: &mut [f32]) {
    let made = transform.is_some_and(|transform| transform.transform(pixels, out).is_ok());
    for value in out.iter_mut() {
        *value = if made { unit(*value) } else { 0.0 };
    }
}

/// A colour: its components in its space, and its alpha. A record.
#[derive(Debug, Clone)]
pub struct Colour {
    /// The space the components are in.
    pub space: ColourSpace,
    /// The components, each from nought to one, as many as the space has.
    pub components: Arc<[f32]>,
    /// Its alpha, from nought to one.
    pub alpha: f32,
}

impl Colour {
    /// An opaque colour of sRGB's red, green and blue.
    #[must_use]
    pub fn rgb(red: f32, green: f32, blue: f32) -> Self {
        Self {
            space: ColourSpace::Rgb,
            components: Arc::from([red, green, blue]),
            alpha: 1.0,
        }
    }

    /// The colour with `alpha`.
    #[must_use]
    pub fn with_alpha(self, alpha: f32) -> Self {
        Self { alpha, ..self }
    }

    /// The colour in sRGB, its red, green, blue and alpha straight, each
    /// from nought to one: converted from its space at the item, an ICC
    /// space's by its transform in `store`. A component the space lacks is
    /// taken as nought; a colour mapped through more than [`MAPPINGS`]
    /// spaces, which no space of PDF is, or of a profile whose transform
    /// cannot be made, is black.
    ///
    /// # Errors
    ///
    /// The budget's refusal of an ICC space's transform, which the store
    /// no longer kept.
    pub fn srgb(&self, store: &Store) -> Result<[f32; 4], Exhausted> {
        let [red, green, blue] = self.space.srgb(&self.components, store, 0)?;
        Ok([red, green, blue, unit(self.alpha)])
    }
}

impl ColourSpace {
    /// `pixels` of the space, as many components each as it has, in sRGB:
    /// red, green and blue, three to a pixel, into `out`; an ICC space's
    /// pixels transformed together, by its transform in `store`.
    ///
    /// # Errors
    ///
    /// The budget's refusal of an ICC space's transform, which the store
    /// no longer kept.
    pub(crate) fn pixels_srgb(
        &self,
        pixels: &[f32],
        out: &mut [f32],
        store: &Store,
    ) -> Result<(), Exhausted> {
        if let Self::Icc(space) = self {
            let held: Vec<f32> = pixels.iter().copied().map(unit).collect();
            transformed(space.transform(store)?.as_deref(), &held, out);
            return Ok(());
        }
        let components = self.components().max(1);
        for (pixel, place) in pixels
            .chunks_exact(components)
            .zip(out.as_chunks_mut::<3>().0)
        {
            *place = self.srgb(pixel, store, 0)?;
        }
        Ok(())
    }

    /// `components` of the space in sRGB, reached through `depth`
    /// mappings so far.
    fn srgb(&self, components: &[f32], store: &Store, depth: usize) -> Result<[f32; 3], Exhausted> {
        let component = |index: usize| unit(components.get(index).copied().unwrap_or(0.0));
        let [red, green, blue] = match self {
            Self::Grey => [component(0); 3],
            Self::Rgb => [component(0), component(1), component(2)],
            Self::Cmyk => {
                let black = component(3);
                [component(0), component(1), component(2)].map(|ink| (1.0 - ink) * (1.0 - black))
            }
            Self::Icc(space) => {
                let mut source = [0.0; 4];
                for (index, place) in source.iter_mut().enumerate().take(space.components) {
                    *place = component(index);
                }
                let mut out = [0.0; 3];
                let transform = space.transform(store)?;
                transformed(transform.as_deref(), &source[..space.components], &mut out);
                out
            }
            Self::Mapped(_) if depth >= MAPPINGS => [0.0; 3],
            Self::Mapped(mapping) => {
                let mapped = mapping.mapped(components);
                mapped.space.srgb(&mapped.components, store, depth + 1)?
            }
        };
        Ok([unit(red), unit(green), unit(blue)])
    }
}

/// `value` held to nought and one, a value that is not a number nought.
#[must_use]
pub(crate) fn unit(value: f32) -> f32 {
    if value.is_nan() {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}
