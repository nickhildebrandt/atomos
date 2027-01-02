// SPDX-License-Identifier: Apache-2.0

//! A raster: its [`Form`] -- size, layout, samples, alpha and colour -- and
//! the planes that hold it, each owned or borrowed, made only where the
//! planes hold the form exactly.

use std::borrow::Cow;

use crate::colour::Colour;
use crate::layout::{Alpha, Channels, Layout};
use crate::{LONGEST_SIDE, MOST_PIXELS};

/// Why a raster, or a part of one, was not made: each reason named.
#[derive(Debug, Clone, Copy, PartialEq, thiserror::Error)]
pub enum Refused {
    /// A side outside 1 to [`LONGEST_SIDE`], or more pixels than
    /// [`MOST_PIXELS`].
    #[error("a raster of {width} by {height} pixels is outside the bounds")]
    Size {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// Significant bits of a sixteen-bit sample outside 9 to 16.
    #[error("{bits} significant bits are no sixteen-bit sample's")]
    Significant {
        /// The bits.
        bits: u8,
    },
    /// Colourants outside 1 to 32.
    #[error("{count} colourants are outside 1 to 32")]
    Colourants {
        /// How many.
        count: u8,
    },
    /// An alpha said where the layout has none, or none said where it has
    /// one.
    #[error("the layout's alpha and the raster's do not agree")]
    Alpha,
    /// A colour the layout's samples cannot be of: code points that are
    /// not the identity's beside grey or RGB samples, any colour of their
    /// own beside inks, or planes of Y'CbCr without their code points.
    #[error("the colour does not describe samples of the layout")]
    Colour,
    /// Planes other than the layout's.
    #[error("{given} planes given, and the layout has {expected}")]
    Planes {
        /// The layout's.
        expected: usize,
        /// Those given.
        given: usize,
    },
    /// A stride shorter than a row, or of no whole number of samples.
    #[error("plane {plane}'s stride of {stride} bytes does not hold a row of {row}")]
    Stride {
        /// The plane.
        plane: usize,
        /// Its stride.
        stride: usize,
        /// A row's bytes.
        row: usize,
    },
    /// A plane of other bytes than its rows: its last row ends it.
    #[error("plane {plane} of {length} bytes does not end where its last row ends")]
    Length {
        /// The plane.
        plane: usize,
        /// Its bytes.
        length: usize,
        /// Its rows', where they fit in the address space.
        expected: Option<usize>,
    },
    /// A region outside the raster or canvas, or one that cuts a chroma
    /// sample.
    #[error("a region of {width} by {height} at {x}, {y} is outside or cuts its raster")]
    Region {
        /// Its left.
        x: u32,
        /// Its top.
        y: u32,
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// A chromaticity outside the diagram.
    #[error("the chromaticity {x}, {y} is outside the diagram")]
    Chromaticity {
        /// Its x.
        x: f32,
        /// Its y.
        y: f32,
    },
    /// A curve of too few or too many entries, or one outside nought to one.
    #[error("a curve of {entries} entries is no transfer curve")]
    Curve {
        /// Its entries.
        entries: usize,
    },
    /// A table of colours of another side or number of colours than it may
    /// have.
    #[error("a table of side {side} with {colours} colours is no colour table")]
    Table {
        /// Its side.
        side: u8,
        /// Its colours.
        colours: usize,
    },
    /// A closed form's transfer unspecified, or of other than one or
    /// three curves.
    #[error("a closed form's transfer is unspecified or of a wrong number of curves")]
    Transfer,
    /// A frame past the most an animation holds.
    #[error("an animation holds at most {most} frames")]
    Frames {
        /// The most.
        most: usize,
    },
    /// A frame whose bytes take the animation past its budget.
    #[error("{bytes} bytes of frames are more than the budget of {budget}")]
    Budget {
        /// The frames' bytes with it.
        bytes: u64,
        /// The budget.
        budget: u64,
    },
}

/// A rectangle of pixels: its top left corner and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Region {
    /// Its left column.
    pub x: u32,
    /// Its top row.
    pub y: u32,
    /// Its columns.
    pub width: u32,
    /// Its rows.
    pub height: u32,
}

impl Region {
    /// The whole of a raster of `width` by `height`.
    #[must_use]
    pub fn whole(width: u32, height: u32) -> Self {
        Self {
            x: 0,
            y: 0,
            width,
            height,
        }
    }

    /// Whether it has a pixel and lies within a raster or canvas of
    /// `width` by `height`.
    #[must_use]
    pub fn within(self, width: u32, height: u32) -> bool {
        let inside = |start: u32, length: u32, limit: u32| {
            length > 0 && start.checked_add(length).is_some_and(|end| end <= limit)
        };
        inside(self.x, self.width, width) && inside(self.y, self.height, height)
    }

    /// The region `refused` names.
    fn refused(self) -> Refused {
        Refused::Region {
            x: self.x,
            y: self.y,
            width: self.width,
            height: self.height,
        }
    }
}

/// Everything a raster is but its bytes: its size, how its samples lie,
/// what they are and what colour they say.
#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    /// Its width, 1 to [`LONGEST_SIDE`].
    pub width: u32,
    /// Its height, 1 to [`LONGEST_SIDE`]; the two at most [`MOST_PIXELS`].
    pub height: u32,
    /// How its samples lie in its planes.
    pub layout: Layout,
    /// What a sample is.
    pub sample: crate::layout::Sample,
    /// What its alpha is.
    pub alpha: Alpha,
    /// Its colour.
    pub colour: Colour,
}

impl Form {
    /// The form held to itself: its size to the bounds, its alpha to its
    /// layout's, its colour to its samples.
    ///
    /// # Errors
    ///
    /// [`Refused::Size`], [`Refused::Alpha`] and [`Refused::Colour`].
    pub fn checked(&self) -> Result<(), Refused> {
        if !bounded(self.width, self.height) {
            return Err(Refused::Size {
                width: self.width,
                height: self.height,
            });
        }
        if self.layout.has_alpha() != (self.alpha != Alpha::None) {
            return Err(Refused::Alpha);
        }
        if let Colour::Closed(form) = &self.colour {
            form.checked()?;
        }
        let described = match (self.layout, &self.colour) {
            (Layout::Planar(_), Colour::CodePoints(_)) => true,
            (Layout::Planar(_), _) => false,
            (Layout::Interleaved(Channels::Cmyk | Channels::Colourants(_)), colour) => {
                *colour == Colour::Unstated
            }
            (Layout::Interleaved(_), Colour::CodePoints(points)) => {
                points.matrix == crate::MatrixCoefficients::Identity
            }
            (Layout::Interleaved(_), Colour::Closed(_) | Colour::Unstated) => true,
        };
        if described {
            Ok(())
        } else {
            Err(Refused::Colour)
        }
    }

    /// The bytes of the plane `plane` laid without padding -- its stride
    /// a row's bytes -- and its stride: none where they pass the address
    /// space, which a form within the bounds never does.
    #[must_use]
    pub fn packed_plane(&self, plane: usize) -> Option<(usize, usize)> {
        let [samples, rows] = self.layout.plane_size(
            plane,
            usize::try_from(self.width).ok()?,
            usize::try_from(self.height).ok()?,
        );
        let row = samples.checked_mul(self.sample.bytes())?;
        Some((row.checked_mul(rows)?, row))
    }

    /// The bytes of all its planes laid one after another without padding,
    /// as a frame's memory holds them: none where they pass the address
    /// space.
    #[must_use]
    pub fn packed_length(&self) -> Option<usize> {
        (0..self.layout.planes()).try_fold(0_usize, |length, plane| {
            length.checked_add(self.packed_plane(plane)?.0)
        })
    }
}

/// Whether a raster of `width` by `height` is within the bounds.
#[must_use]
pub fn bounded(width: u32, height: u32) -> bool {
    let side = |length: u32| (1..=LONGEST_SIDE).contains(&length);
    side(width) && side(height) && u64::from(width) * u64::from(height) <= MOST_PIXELS
}

/// One plane: its bytes, owned or borrowed, and the bytes from a row's
/// start to the next's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plane<'a> {
    bytes: Cow<'a, [u8]>,
    stride: usize,
}

impl<'a> Plane<'a> {
    /// The plane of `bytes`, its rows `stride` bytes apart.
    #[must_use]
    pub fn new(bytes: impl Into<Cow<'a, [u8]>>, stride: usize) -> Self {
        Self {
            bytes: bytes.into(),
            stride,
        }
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Its stride.
    #[must_use]
    pub fn stride(&self) -> usize {
        self.stride
    }

    /// The plane owning its bytes.
    #[must_use]
    pub fn into_owned(self) -> Plane<'static> {
        Plane {
            bytes: Cow::Owned(self.bytes.into_owned()),
            stride: self.stride,
        }
    }

    /// Its bytes, owned.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes.into_owned()
    }
}

/// A raster: a [`Form`] and the planes that hold it exactly.
#[derive(Debug, Clone, PartialEq)]
pub struct Raster<'a> {
    form: Form,
    planes: Vec<Plane<'a>>,
}

impl<'a> Raster<'a> {
    /// The raster of `form` held by `planes`.
    ///
    /// # Errors
    ///
    /// The form's refusals ([`Form::checked`]); [`Refused::Planes`] for
    /// other planes than its layout's; [`Refused::Stride`] for a stride
    /// shorter than a plane's row or of no whole number of samples;
    /// [`Refused::Length`] for a plane whose bytes do not end where its
    /// last row does.
    pub fn new(form: Form, planes: Vec<Plane<'a>>) -> Result<Self, Refused> {
        form.checked()?;
        let expected = form.layout.planes();
        if planes.len() != expected {
            return Err(Refused::Planes {
                expected,
                given: planes.len(),
            });
        }
        for (index, plane) in planes.iter().enumerate() {
            held(&form, index, plane)?;
        }
        Ok(Self { form, planes })
    }

    /// The raster of `form` whose planes lie one after another in `bytes`
    /// without padding, as a frame's memory holds them.
    ///
    /// # Errors
    ///
    /// As [`Raster::new`]; [`Refused::Length`] for bytes other than the
    /// planes'.
    pub fn packed(form: Form, bytes: impl Into<Cow<'a, [u8]>>) -> Result<Self, Refused> {
        form.checked()?;
        let bytes = bytes.into();
        let total = form.packed_length();
        if total != Some(bytes.len()) {
            return Err(Refused::Length {
                plane: 0,
                length: bytes.len(),
                expected: total,
            });
        }
        let lengths: Vec<(usize, usize)> = (0..form.layout.planes())
            .filter_map(|plane| form.packed_plane(plane))
            .collect();
        let planes = match bytes {
            Cow::Borrowed(all) => {
                let mut rest = all;
                lengths
                    .iter()
                    .map(|&(length, row)| {
                        let (plane, after) = rest.split_at(length);
                        rest = after;
                        Plane::new(plane, row)
                    })
                    .collect()
            }
            Cow::Owned(mut all) => {
                // Each plane split off the end; the first takes what is
                // left, so that one plane takes the bytes without a copy.
                let mut planes = Vec::with_capacity(lengths.len());
                for &(length, row) in lengths.iter().rev() {
                    let at = all.len().saturating_sub(length);
                    let plane = if at == 0 {
                        std::mem::take(&mut all)
                    } else {
                        all.split_off(at)
                    };
                    planes.push(Plane::new(plane, row));
                }
                planes.reverse();
                planes
            }
        };
        Self::new(form, planes)
    }

    /// Its form.
    #[must_use]
    pub fn form(&self) -> &Form {
        &self.form
    }

    /// Its width.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.form.width
    }

    /// Its height.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.form.height
    }

    /// Its layout.
    #[must_use]
    pub fn layout(&self) -> Layout {
        self.form.layout
    }

    /// Its samples' kind.
    #[must_use]
    pub fn sample(&self) -> crate::layout::Sample {
        self.form.sample
    }

    /// Its alpha.
    #[must_use]
    pub fn alpha(&self) -> Alpha {
        self.form.alpha
    }

    /// Its colour.
    #[must_use]
    pub fn colour(&self) -> &Colour {
        &self.form.colour
    }

    /// Its planes.
    #[must_use]
    pub fn planes(&self) -> &[Plane<'a>] {
        &self.planes
    }

    /// The row `y` of the plane `plane`, without the stride's padding:
    /// none outside the raster.
    #[must_use]
    pub fn row(&self, plane: usize, y: usize) -> Option<&[u8]> {
        let held = self.planes.get(plane)?;
        let (_, row) = self.form.packed_plane(plane)?;
        let [_, rows] = self.form.layout.plane_size(
            plane,
            usize::try_from(self.form.width).ok()?,
            usize::try_from(self.form.height).ok()?,
        );
        if y >= rows {
            return None;
        }
        held.bytes.get(y.checked_mul(held.stride)?..)?.get(..row)
    }

    /// The raster with its colour said anew, its samples as they are.
    ///
    /// # Errors
    ///
    /// [`Refused::Colour`] for a colour its samples cannot be of.
    pub fn with_colour(mut self, colour: Colour) -> Result<Self, Refused> {
        self.form.colour = colour;
        self.form.checked()?;
        Ok(self)
    }

    /// The pixels of `region`, borrowed: a chroma plane's region begins on
    /// a whole chroma sample.
    ///
    /// # Errors
    ///
    /// [`Refused::Region`] for a region without a pixel, outside the
    /// raster, or beginning inside a chroma sample of a subsampled one.
    pub fn region(&self, region: Region) -> Result<Raster<'_>, Refused> {
        if !region.within(self.form.width, self.form.height) {
            return Err(region.refused());
        }
        let factors = match self.form.layout {
            Layout::Planar(planar) => planar.subsampling.factors(),
            Layout::Interleaved(_) => [1, 1],
        };
        let refused = region.refused();
        let (x, y) = (region.x as usize, region.y as usize);
        if x % factors[0] != 0 || y % factors[1] != 0 {
            return Err(refused);
        }
        let form = Form {
            width: region.width,
            height: region.height,
            ..self.form.clone()
        };
        let per_sample = match self.form.layout {
            Layout::Interleaved(channels) => channels.count(),
            Layout::Planar(_) => 1,
        } * self.form.sample.bytes();
        let mut planes = Vec::with_capacity(self.planes.len());
        for (index, plane) in self.planes.iter().enumerate() {
            let chroma = matches!(self.form.layout, Layout::Planar(_)) && matches!(index, 1 | 2);
            let [across, down] = if chroma { factors } else { [1, 1] };
            let (_, row) = form.packed_plane(index).ok_or_else(|| region.refused())?;
            let [_, rows] =
                form.layout
                    .plane_size(index, region.width as usize, region.height as usize);
            let start = (y / down) * plane.stride + (x / across) * per_sample;
            let end = start + (rows - 1) * plane.stride + row;
            let bytes = plane.bytes.get(start..end).ok_or(refused)?;
            planes.push(Plane::new(bytes, plane.stride));
        }
        Raster::new(form, planes).map_err(|_| region.refused())
    }

    /// The raster owning its planes.
    #[must_use]
    pub fn into_owned(self) -> Raster<'static> {
        Raster {
            form: self.form,
            planes: self.planes.into_iter().map(Plane::into_owned).collect(),
        }
    }

    /// Its form and planes.
    #[must_use]
    pub fn into_parts(self) -> (Form, Vec<Plane<'a>>) {
        (self.form, self.planes)
    }

    /// The bytes of its planes laid one after another without padding, as
    /// a frame's memory holds them: its one plane's own where it has one
    /// laid so already, without a copy.
    #[must_use]
    pub fn into_packed_bytes(self) -> Vec<u8> {
        let packed = self.planes.len() == 1
            && self
                .planes
                .first()
                .is_some_and(|plane| self.form.packed_length() == Some(plane.bytes.len()));
        if packed {
            self.planes
                .into_iter()
                .next()
                .map_or_else(Vec::new, Plane::into_bytes)
        } else {
            self.packed_bytes()
        }
    }

    /// A raster of its pixels owning its planes, each laid without padding:
    /// a stride of a row's bytes.
    #[must_use]
    pub fn packed_owned(&self) -> Raster<'static> {
        let planes = (0..self.planes.len())
            .map(|plane| {
                let row = self.form.packed_plane(plane).map_or(0, |(_, row)| row);
                Plane::new(self.plane_rows(plane), row)
            })
            .collect();
        Raster {
            form: self.form.clone(),
            planes,
        }
    }

    /// The rows of `plane` one after another without padding.
    fn plane_rows(&self, plane: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut y = 0;
        while let Some(row) = self.row(plane, y) {
            bytes.extend_from_slice(row);
            y += 1;
        }
        bytes
    }

    /// The bytes of its planes laid one after another without padding, as
    /// a frame's memory holds them.
    #[must_use]
    pub fn packed_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.form.packed_length().unwrap_or(0));
        for plane in 0..self.planes.len() {
            bytes.extend(self.plane_rows(plane));
        }
        bytes
    }
}

/// Whether `plane`, the plane `index` of a raster of `form`, holds its
/// rows exactly.
fn held(form: &Form, index: usize, plane: &Plane<'_>) -> Result<(), Refused> {
    let length = plane.bytes.len();
    let (_, row) = form.packed_plane(index).ok_or(Refused::Length {
        plane: index,
        length,
        expected: None,
    })?;
    let [_, rows] = form
        .layout
        .plane_size(index, form.width as usize, form.height as usize);
    if plane.stride < row || !plane.stride.is_multiple_of(form.sample.bytes()) {
        return Err(Refused::Stride {
            plane: index,
            stride: plane.stride,
            row,
        });
    }
    let expected = rows
        .checked_sub(1)
        .and_then(|before| before.checked_mul(plane.stride))
        .and_then(|start| start.checked_add(row));
    if expected == Some(length) {
        Ok(())
    } else {
        Err(Refused::Length {
            plane: index,
            length,
            expected,
        })
    }
}
