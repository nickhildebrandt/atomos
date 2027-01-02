// SPDX-License-Identifier: Apache-2.0

//! A raster's colour, said without an ICC profile: ITU-T H.273's code
//! points, or a closed form a profile reduces to -- the chromaticities of
//! the primaries and the white with a named or sampled transfer, or a
//! table of colours for what no matrix and curves express -- or nothing,
//! where the document a raster belongs to governs its samples. Every form
//! is bounded data that a renderer, a writer or another process takes
//! without parsing a profile; the profile itself is read only where the
//! picture is decoded (decision 0421 points 1 and 6).

use std::fmt;
use std::sync::Arc;

use crate::code_points::{CodePoints, TransferCharacteristics};
use crate::raster::Refused;

/// The most entries a sampled transfer curve has for a channel.
pub const MOST_CURVE_ENTRIES: usize = 4096;

/// The most samples a colour table has along each of its three sides:
/// 33, so at most 33^3 = 35,937 colours.
pub const MOST_TABLE_SIDE: u8 = 33;

/// A colour's coordinates in the CIE 1931 chromaticity diagram.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Chromaticity {
    x: f32,
    y: f32,
}

impl Chromaticity {
    /// The chromaticity `x`, `y`.
    ///
    /// # Errors
    ///
    /// [`Refused::Chromaticity`] for one outside the diagram's triangle:
    /// `x` and `y` finite, `x` from nought, `y` above nought, together at
    /// most one.
    pub fn new(x: f32, y: f32) -> Result<Self, Refused> {
        if x.is_finite() && y.is_finite() && x >= 0.0 && y > 0.0 && x + y <= 1.0 {
            Ok(Self { x, y })
        } else {
            Err(Refused::Chromaticity { x, y })
        }
    }

    /// Its x.
    #[must_use]
    pub fn x(self) -> f32 {
        self.x
    }

    /// Its y.
    #[must_use]
    pub fn y(self) -> f32 {
        self.y
    }
}

/// The chromaticities of a space's three primaries and of its white; a
/// grey space's primaries are its white's.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Chromaticities {
    /// The red primary's.
    pub red: Chromaticity,
    /// The green primary's.
    pub green: Chromaticity,
    /// The blue primary's.
    pub blue: Chromaticity,
    /// The white's.
    pub white: Chromaticity,
}

/// A transfer curve sampled: the light of each code, from nought to one,
/// at codes evenly spaced from nought to the code's top, interpolated
/// linearly between them.
#[derive(Debug, Clone, PartialEq)]
pub struct Curve(Box<[f32]>);

impl Curve {
    /// The curve of `entries`.
    ///
    /// # Errors
    ///
    /// [`Refused::Curve`] for fewer than two entries, more than
    /// [`MOST_CURVE_ENTRIES`], or one not from nought to one.
    pub fn new(entries: Vec<f32>) -> Result<Self, Refused> {
        let bounded = (2..=MOST_CURVE_ENTRIES).contains(&entries.len());
        if bounded && entries.iter().all(|entry| (0.0..=1.0).contains(entry)) {
            Ok(Self(entries.into_boxed_slice()))
        } else {
            Err(Refused::Curve {
                entries: entries.len(),
            })
        }
    }

    /// Its entries.
    #[must_use]
    pub fn entries(&self) -> &[f32] {
        &self.0
    }
}

/// How a closed form's codes encode light.
#[derive(Debug, Clone, PartialEq)]
pub enum Transfer {
    /// A function H.273 names.
    Named(TransferCharacteristics),
    /// One sampled curve for every channel, or one for each of red, green
    /// and blue.
    Sampled(Vec<Curve>),
}

/// A table of colours: for every code of red, green and blue on a lattice
/// of `side` samples a side, evenly spaced from nought to the code's top,
/// the colour as CIE 1931 XYZ in linear light, relative to the white of D65
/// with its Y one; interpolated between the lattice's points.
#[derive(Debug, Clone, PartialEq)]
pub struct Table {
    side: u8,
    colours: Box<[[f32; 3]]>,
}

impl Table {
    /// The table of `side` samples a side and its `colours`, red's index
    /// the slowest, blue's the fastest.
    ///
    /// # Errors
    ///
    /// [`Refused::Table`] for a side outside 2 to [`MOST_TABLE_SIDE`],
    /// colours other than `side` cubed, or a colour not finite.
    pub fn new(side: u8, colours: Vec<[f32; 3]>) -> Result<Self, Refused> {
        let expected = usize::from(side).pow(3);
        let fits = (2..=MOST_TABLE_SIDE).contains(&side) && colours.len() == expected;
        if fits && colours.iter().flatten().all(|value| value.is_finite()) {
            Ok(Self {
                side,
                colours: colours.into_boxed_slice(),
            })
        } else {
            Err(Refused::Table {
                side,
                colours: colours.len(),
            })
        }
    }

    /// Its samples a side.
    #[must_use]
    pub fn side(&self) -> u8 {
        self.side
    }

    /// Its colours, red's index the slowest.
    #[must_use]
    pub fn colours(&self) -> &[[f32; 3]] {
        &self.colours
    }
}

/// The closed form a profile reduces to.
#[derive(Debug, Clone, PartialEq)]
pub enum ClosedForm {
    /// A matrix of primaries and curves: the chromaticities and the
    /// transfer.
    Curves {
        /// The primaries' and the white's chromaticities.
        primaries: Chromaticities,
        /// How a code encodes light.
        transfer: Transfer,
    },
    /// A table of colours, for what no matrix and curves express.
    Table(Table),
}

impl ClosedForm {
    /// Whether it says a colour: its transfer named and specified, or
    /// sampled by one curve or three; a table always.
    ///
    /// # Errors
    ///
    /// [`Refused::Transfer`] for a named transfer that is unspecified, and
    /// for sampled curves other than one or three.
    pub fn checked(&self) -> Result<(), Refused> {
        let stated = match self {
            Self::Curves { transfer, .. } => match transfer {
                Transfer::Named(named) => *named != TransferCharacteristics::Unspecified,
                Transfer::Sampled(curves) => curves.len() == 1 || curves.len() == 3,
            },
            Self::Table(_) => true,
        };
        if stated {
            Ok(())
        } else {
            Err(Refused::Transfer)
        }
    }
}

/// A raster's colour.
#[derive(Debug, Clone, PartialEq)]
pub enum Colour {
    /// H.273's code points.
    CodePoints(CodePoints),
    /// A profile's closed form, shared by every raster that holds it.
    Closed(Arc<ClosedForm>),
    /// None of its own: the colour space of the document the raster
    /// belongs to governs its samples -- a PDF image's in its page's space,
    /// a page's colourants for the printer.
    Unstated,
}

impl Colour {
    /// sRGB's code points.
    pub const SRGB: Self = Self::CodePoints(CodePoints::SRGB);

    /// The closed form `form`.
    ///
    /// # Errors
    ///
    /// [`Refused::Transfer`] for a named transfer that is unspecified, and
    /// for sampled curves other than one or three.
    pub fn closed(form: ClosedForm) -> Result<Self, Refused> {
        form.checked()?;
        Ok(Self::Closed(Arc::new(form)))
    }

    /// Its code points, where it is said by them.
    #[must_use]
    pub fn code_points(&self) -> Option<CodePoints> {
        match self {
            Self::CodePoints(points) => Some(*points),
            Self::Closed(_) | Self::Unstated => None,
        }
    }
}

impl fmt::Display for Colour {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CodePoints(points) => write!(
                formatter,
                "the code points {}, {}, {} and {} range",
                points.primaries.word(),
                points.transfer.word(),
                points.matrix.word(),
                if points.range.flag() {
                    "full"
                } else {
                    "limited"
                }
            ),
            Self::Closed(form) => match **form {
                ClosedForm::Curves { .. } => formatter.write_str("primaries and curves"),
                ClosedForm::Table(_) => formatter.write_str("a table of colours"),
            },
            Self::Unstated => formatter.write_str("the document's colour"),
        }
    }
}
