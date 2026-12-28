// SPDX-License-Identifier: Apache-2.0

//! ICC profiles and the colour transforms made of them: the one reader of
//! the format (ci/technologies.tsv, "ICC profiles"), by `moxcms`, for every
//! program that manages colours -- the decode helper, which converts a
//! picture's pixels (decision 0247 §7), and the PDF engine's display list,
//! which converts an `ICCBased` colour into sRGB (decision 0254 §3) -- and
//! its one writer ([`Profile::encoded`]), by which the PDF writer embeds
//! sRGB as a PDF/A file's output intent (decision 0254 §6). No
//! type of the engine is in the interface: a program names profiles,
//! layouts and transforms of this crate's, and the engine can be changed
//! behind them.
//!
//! A profile's bytes come from a file nobody vouches for -- a picture's
//! `iCCP` chunk or APP2 segments, a PDF's stream. A profile a picture's
//! container carries is gathered through one door, [`Embedded`], which
//! takes its pieces or its coded stream up to [`MOST_PROFILE_BYTES`] and
//! decodes and copies nothing past them. The crate lays no confinement of
//! its own: its callers read profiles inside theirs, the decode helper
//! under the Landlock and seccomp filter its library lays before it reads a
//! byte (decision 0247), the PDF engine inside the PDF helper's (decision
//! 0254). What the crate bounds is what a profile may ask of its reading
//! before the engine reads a byte of it -- its size
//! ([`MOST_PROFILE_BYTES`]) and its tag table ([`table`]: its tags counted,
//! each named once, inside the profile, and the values the engine builds of
//! them held to the profile's bytes) --, the spaces it takes ([`Kind`]:
//! grey, RGB and CMYK, one, three and four channels) and its refusals, each
//! an [`Unusable`] that names where and what, or the kind of the engine's
//! reason, never a value read; a panic of the engine's is its fuzz target's
//! to find (`read_icc_profile`).
//!
//! A video frame, and a picture coded as one, says its colours by ITU-T
//! H.273's code points: primaries and transfer, which [`Profile::coded`]
//! takes, and the matrix coefficients, the range and where the chroma
//! lies ([`MatrixCoefficients`], [`SampleRange`], [`ChromaLocation`]),
//! which the crate converts by its own arithmetic -- the engine carries
//! the matrix's code points and no conversion of Y'CbCr. A
//! [`YcbcrConversion`] is the one place the matrices and offsets of a code
//! point, range and depth are made: the renderers' programs take theirs
//! from it, and [`rgb_of_planes`] makes a frame's planes RGB on the
//! processor.
//!
//! ```
//! use atomos_colour::{MatrixCoefficients, SampleRange, YcbcrConversion};
//!
//! // BT.709's red at eight bits, limited range: Y 63, Cb 102, Cr 240.
//! let bt709 = YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 8)?;
//! assert_eq!(bt709.ycbcr([1.0, 0.0, 0.0]), [63, 102, 240]);
//! # Ok::<(), atomos_colour::Unconverted>(())
//! ```
//!
//! Beside the engine, by the standards' arithmetic alone: a display's
//! [`gamut`] and the linear-light matrix from one gamut onto another, what
//! the compositor maps every sRGB surface onto a panel's own primaries by
//! (decision 0430), and HDR content's one mapping to an ordinary display
//! ([`tone`]: PQ, HLG and BT.2446-1's method C), the reference the programs on
//! the card are held to.

#![forbid(unsafe_code)]

mod code_points;
mod embedded;
mod planes;
pub mod table;
mod ycbcr;

pub mod gamut;
pub mod tone;

use std::fmt;
use std::sync::Arc;

use moxcms::{
    CicpColorPrimaries, CicpProfile, CmsError, ColorProfile, DataColorSpace, Layout as Channels,
    MatrixCoefficients as EngineMatrix, TransferCharacteristics, TransformExecutor,
    TransformOptions,
};

pub use code_points::{ChromaLocation, MatrixCoefficients, Reserved, SampleRange, Subsampling};
pub use embedded::{Embedded, Ungathered};
pub use planes::{Plane, Planes, Sample, rgb_of_planes};
pub use ycbcr::{
    AffineMap, FEWEST_SAMPLE_BITS, HIGH_DEFINITION_HEIGHT, MOST_SAMPLE_BITS, Unconverted,
    YcbcrConversion, resolved_matrix,
};

/// The most bytes a profile may take: the engine's own bound, a byte short
/// of ten MiB, room for the largest press profiles (FOGRA39's tables),
/// said here so that a caller can refuse a larger one before it reads it.
pub const MOST_PROFILE_BYTES: usize = 10 * 1024 * 1024 - 1;

/// Why a profile, or a transform of one, cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum Unusable {
    /// The profile is larger than [`MOST_PROFILE_BYTES`].
    #[error(
        "the ICC profile is {bytes} bytes, more than the {MOST_PROFILE_BYTES} a profile may be"
    )]
    Large {
        /// The profile's bytes.
        bytes: usize,
    },
    /// The profile's tag table asks more of its reading than a profile
    /// may ([`table`]), where and what [`table::Table`] names.
    #[error("the ICC profile's tag table is refused")]
    Table(#[source] table::Table),
    /// The profile does not read: the kind of the engine's reason.
    #[error("the ICC profile does not read")]
    Unread(#[source] Unreadable),
    /// The profile is of a space no colour of the caller's has: neither
    /// grey, RGB nor CMYK.
    #[error("the ICC profile describes a space of no grey, RGB or CMYK colour")]
    Space,
    /// No transform can be made of it into the profile asked for.
    #[error("no transform can be made of the ICC profile")]
    Transform(#[source] Engine),
    /// The samples given are no whole pixels of the transform's layouts.
    #[error("the samples are no whole pixels of the transform")]
    Samples(#[source] Engine),
    /// The profile cannot be written as ICC bytes.
    #[error("the ICC profile cannot be written")]
    Unwritten(#[source] Engine),
}

/// The engine's refusal, its own reason the cause beneath it.
#[derive(Debug, thiserror::Error)]
#[error("the ICC engine refused")]
pub struct Engine(#[source] CmsError);

/// The kind of the engine's reason for bytes that do not read as a
/// profile: never its words, which quote values the bytes hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// The bytes break the format: a header, tag, curve or table of another
    /// shape than it declares.
    #[error("the ICC engine finds the profile malformed")]
    Malformed,
    /// A curve or table larger than the engine takes.
    #[error("the ICC engine finds a curve or table of the profile larger than it takes")]
    Large,
    /// A code point, connection space, set of channels or intent the
    /// engine does not take.
    #[error("the ICC engine does not take what the profile names")]
    Unsupported,
    /// A curve whose function divides by nought.
    #[error("the ICC engine finds a curve of the profile that divides by nought")]
    Arithmetic,
}

impl Unreadable {
    /// The kind of `error`, the engine's reason.
    fn of(error: &CmsError) -> Self {
        match error {
            CmsError::CurveLutIsTooLarge | CmsError::OutOfMemory(_) => Self::Large,
            CmsError::UnsupportedColorPrimaries(_)
            | CmsError::UnsupportedTrc(_)
            | CmsError::UnsupportedProfileConnection
            | CmsError::UnsupportedChannelConfiguration
            | CmsError::UnsupportedLutRenderingIntent(_)
            | CmsError::InvalidRenderingIntent
            | CmsError::InvalidInksCountForProfile => Self::Unsupported,
            CmsError::ParametricCurveZeroDivision
            | CmsError::DivisionByZero
            | CmsError::BuildTransferFunction => Self::Arithmetic,
            // The samples' and layouts' reasons are a transform's, which no
            // read gives; said, they are bytes of another shape.
            CmsError::LaneSizeMismatch
            | CmsError::LaneMultipleOfChannels
            | CmsError::InvalidLayout
            | CmsError::InvalidProfile
            | CmsError::InvalidTrcCurve
            | CmsError::InvalidCicp
            | CmsError::UnknownTag(_)
            | CmsError::UnknownTagTypeDefinition(_)
            | CmsError::InvalidAtoBLut
            | CmsError::OverflowingError
            | CmsError::LUTTablesInvalidKind
            | CmsError::MalformedClut(_)
            | CmsError::MalformedCurveLutTable(_)
            | CmsError::MalformedTrcCurve(_)
            | CmsError::IncorrectlyFormedLut(_) => Self::Malformed,
        }
    }
}

/// The space of a profile's colours, as many channels as it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Grey: one channel.
    Grey,
    /// Red, green and blue: three.
    Rgb,
    /// Cyan, magenta, yellow and black: four.
    Cmyk,
}

impl Kind {
    /// The channels a colour of the space has.
    #[must_use]
    pub fn components(self) -> usize {
        match self {
            Self::Grey => 1,
            Self::Rgb => 3,
            Self::Cmyk => 4,
        }
    }

    /// The layout of its pixels without alpha.
    #[must_use]
    pub fn layout(self) -> Layout {
        match self {
            Self::Grey => Layout::Grey,
            Self::Rgb => Layout::Rgb,
            Self::Cmyk => Layout::Cmyk,
        }
    }
}

/// How a transform's pixels lie: their channels, in this order, one
/// sample each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Grey.
    Grey,
    /// Grey and alpha.
    GreyAlpha,
    /// Red, green and blue.
    Rgb,
    /// Red, green, blue and alpha.
    Rgba,
    /// Cyan, magenta, yellow and black: a CMYK profile's pixels.
    Cmyk,
}

impl Layout {
    /// Its name in words, as a message says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Grey => "grey",
            Self::GreyAlpha => "grey and alpha",
            Self::Rgb => "RGB",
            Self::Rgba => "RGBA",
            Self::Cmyk => "CMYK",
        }
    }

    /// The samples a pixel of the layout has.
    #[must_use]
    pub fn channels(self) -> usize {
        match self {
            Self::Grey => 1,
            Self::GreyAlpha => 2,
            Self::Rgb => 3,
            Self::Rgba | Self::Cmyk => 4,
        }
    }

    /// The engine's layout: four channels are four to it, RGBA or CMYK by
    /// the profile they are of.
    fn engine(self) -> Channels {
        match self {
            Self::Grey => Channels::Gray,
            Self::GreyAlpha => Channels::GrayAlpha,
            Self::Rgb => Channels::Rgb,
            Self::Rgba | Self::Cmyk => Channels::Rgba,
        }
    }
}

/// An ICC profile, read or made: what a transform is made from and into.
#[derive(Clone)]
pub struct Profile(ColorProfile);

impl fmt::Debug for Profile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Profile")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl Profile {
    /// The profile `bytes` hold, held to [`Profile::bounded`] before the
    /// engine reads a byte of it.
    ///
    /// # Errors
    ///
    /// [`Profile::bounded`]'s refusals, before the engine reads a byte;
    /// [`Unusable::Unread`] for bytes that are no profile.
    pub fn read(bytes: &[u8]) -> Result<Self, Unusable> {
        Self::bounded(bytes)?;
        ColorProfile::new_from_slice(bytes)
            .map(Self)
            .map_err(|error| Unusable::Unread(Unreadable::of(&error)))
    }

    /// Whether `bytes` ask no more of a profile's reading than a profile
    /// may: at most [`MOST_PROFILE_BYTES`], and a tag table held to
    /// [`table`]'s bounds. The header's count and the table are read, no
    /// tag's values: a caller that is to say why it drops a profile asks
    /// this alone, and [`Profile::read`] asks it first.
    ///
    /// # Errors
    ///
    /// [`Unusable::Large`] for more than [`MOST_PROFILE_BYTES`], before a
    /// byte is read; [`Unusable::Table`] for a table past a bound.
    pub fn bounded(bytes: &[u8]) -> Result<(), Unusable> {
        if bytes.len() > MOST_PROFILE_BYTES {
            return Err(Unusable::Large { bytes: bytes.len() });
        }
        table::held(bytes).map_err(Unusable::Table)
    }

    /// The profile of the code points of ITU-T H.273 -- `primaries` and
    /// `transfer`, the matrix the identity, `full_range` or not -- as PNG's
    /// `cICP` and AVIF write them: none for a code point that is reserved,
    /// unspecified or unknown.
    #[must_use]
    pub fn coded(primaries: u8, transfer: u8, full_range: bool) -> Option<Self> {
        let primaries = CicpColorPrimaries::try_from(primaries).ok()?;
        let transfer = TransferCharacteristics::try_from(transfer).ok()?;
        let unknown = matches!(
            primaries,
            CicpColorPrimaries::Reserved | CicpColorPrimaries::Unspecified
        ) || matches!(
            transfer,
            TransferCharacteristics::Reserved | TransferCharacteristics::Unspecified
        );
        (!unknown).then(|| {
            Self(ColorProfile::new_from_cicp(CicpProfile {
                color_primaries: primaries,
                transfer_characteristics: transfer,
                matrix_coefficients: EngineMatrix::Identity,
                full_range,
            }))
        })
    }

    /// sRGB.
    #[must_use]
    pub fn srgb() -> Self {
        Self(ColorProfile::new_srgb())
    }

    /// sRGB's grey: its transfer, one channel.
    #[must_use]
    pub fn srgb_grey() -> Self {
        let mut srgb = ColorProfile::new_srgb();
        srgb.color_space = DataColorSpace::Gray;
        srgb.gray_trc = srgb.green_trc.clone();
        Self(srgb)
    }

    /// Display P3.
    #[must_use]
    pub fn display_p3() -> Self {
        Self(ColorProfile::new_display_p3())
    }

    /// BT.2020's primaries with sRGB's transfer, full range: the space the
    /// decode helper converts a picture of any other profile into
    /// (decision 0247 §7).
    #[must_use]
    pub fn rec2020_srgb_transfer() -> Self {
        Self(ColorProfile::new_from_cicp(CicpProfile {
            color_primaries: CicpColorPrimaries::Bt2020,
            transfer_characteristics: TransferCharacteristics::Srgb,
            matrix_coefficients: EngineMatrix::Identity,
            full_range: true,
        }))
    }

    /// The profile as the bytes of an ICC profile (ISO 15076-1), as the
    /// engine writes it: a header of its class, its space, the profile
    /// connection space and the version the engine gives it -- 4.3 for a
    /// profile with code points (ITU-T H.273, as [`Profile::srgb`] has),
    /// 4.4 or the version it was read with otherwise, never below 4.0 --
    /// and the tags of what it holds. A PDF/A file's output intent embeds
    /// [`Profile::srgb`]'s: a display (`mntr`) profile of RGB on XYZ.
    ///
    /// # Errors
    ///
    /// [`Unusable::Unwritten`] where the engine cannot write a tag of it.
    pub fn encoded(&self) -> Result<Vec<u8>, Unusable> {
        let encoded = self.0.encode();
        encoded.map_err(|error| Unusable::Unwritten(Engine(error)))
    }

    /// The space of its colours; none for one of no grey, RGB or CMYK
    /// colour -- Lab, XYZ, a press's many inks.
    #[must_use]
    pub fn kind(&self) -> Option<Kind> {
        match self.0.color_space {
            DataColorSpace::Gray => Some(Kind::Grey),
            DataColorSpace::Rgb => Some(Kind::Rgb),
            DataColorSpace::Cmyk => Some(Kind::Cmyk),
            _ => None,
        }
    }

    /// The transform of eight-bit pixels laid as `from`, of this profile,
    /// into `target`'s, laid as `to`, by the engine's default intent.
    ///
    /// # Errors
    ///
    /// [`Unusable::Transform`] where the engine makes none.
    pub fn transform_8bit(
        &self,
        from: Layout,
        target: &Self,
        to: Layout,
    ) -> Result<Transform<u8>, Unusable> {
        self.0
            .create_transform_8bit(
                from.engine(),
                &target.0,
                to.engine(),
                TransformOptions::default(),
            )
            .map(|executor| Transform(executor, from, to))
            .map_err(|error| Unusable::Transform(Engine(error)))
    }

    /// The transform of sixteen-bit pixels, as
    /// [`Profile::transform_8bit`].
    ///
    /// # Errors
    ///
    /// [`Unusable::Transform`] where the engine makes none.
    pub fn transform_16bit(
        &self,
        from: Layout,
        target: &Self,
        to: Layout,
    ) -> Result<Transform<u16>, Unusable> {
        self.0
            .create_transform_16bit(
                from.engine(),
                &target.0,
                to.engine(),
                TransformOptions::default(),
            )
            .map(|executor| Transform(executor, from, to))
            .map_err(|error| Unusable::Transform(Engine(error)))
    }

    /// The transform of pixels of 32-bit floats, each sample from nought
    /// to one, as [`Profile::transform_8bit`].
    ///
    /// # Errors
    ///
    /// [`Unusable::Transform`] where the engine makes none.
    pub fn transform_f32(
        &self,
        from: Layout,
        target: &Self,
        to: Layout,
    ) -> Result<Transform<f32>, Unusable> {
        self.0
            .create_transform_f32(
                from.engine(),
                &target.0,
                to.engine(),
                TransformOptions::default(),
            )
            .map(|executor| Transform(executor, from, to))
            .map_err(|error| Unusable::Transform(Engine(error)))
    }
}

/// A transform of pixels of samples `S` from one profile into another,
/// made once and applied to any number of pixels; a clone shares it.
pub struct Transform<S: Copy + Default + 'static>(
    Arc<dyn TransformExecutor<S> + Send + Sync>,
    Layout,
    Layout,
);

impl<S: Copy + Default + 'static> Clone for Transform<S> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0), self.1, self.2)
    }
}

impl<S: Copy + Default + 'static> fmt::Debug for Transform<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Transform")
            .field("from", &self.1)
            .field("to", &self.2)
            .finish_non_exhaustive()
    }
}

impl<S: Copy + Default + 'static> Transform<S> {
    /// The layout of the pixels it takes.
    #[must_use]
    pub fn from(&self) -> Layout {
        self.1
    }

    /// The layout of the pixels it gives.
    #[must_use]
    pub fn to(&self) -> Layout {
        self.2
    }

    /// `source`, whole pixels of its layout, transformed into `out`, as
    /// many pixels of the layout it gives.
    ///
    /// # Errors
    ///
    /// [`Unusable::Samples`] where either is no whole number of pixels or
    /// the two are not as many pixels.
    pub fn apply(&self, source: &[S], out: &mut [S]) -> Result<(), Unusable> {
        self.0
            .transform(source, out)
            .map_err(|error| Unusable::Samples(Engine(error)))
    }
}

#[cfg(test)]
mod tests;
