// SPDX-License-Identifier: Apache-2.0

//! An animation's frames: each a raster, how long it is shown and where it
//! lies on the canvas, its disposal resolved by the decoder -- a frame is
//! the whole canvas at its time, or the region of it that changed, the
//! rest as the frame before left it -- and an animation bounded by its
//! frames and their bytes, refused at the frame past either.

use std::time::Duration;

use crate::raster::{Raster, Refused, Region};

/// The most frames an animation holds.
pub const MOST_FRAMES: usize = 10_000;

/// One frame of an animation.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame<'a> {
    raster: Raster<'a>,
    shown: Duration,
    region: Region,
}

impl<'a> Frame<'a> {
    /// The frame of `raster`, shown for `shown`, at `x` and `y` on its
    /// canvas.
    #[must_use]
    pub fn new(raster: Raster<'a>, shown: Duration, x: u32, y: u32) -> Self {
        let region = Region {
            x,
            y,
            width: raster.width(),
            height: raster.height(),
        };
        Self {
            raster,
            shown,
            region,
        }
    }

    /// Its raster.
    #[must_use]
    pub fn raster(&self) -> &Raster<'a> {
        &self.raster
    }

    /// How long it is shown.
    #[must_use]
    pub fn shown(&self) -> Duration {
        self.shown
    }

    /// Where it lies on its canvas: its raster's size.
    #[must_use]
    pub fn region(&self) -> Region {
        self.region
    }
}

/// An animation's frames on a canvas, within its bounds: at most
/// [`MOST_FRAMES`] frames and at most the bytes of its budget -- the
/// request's -- in their planes together.
#[derive(Debug, Clone, PartialEq)]
pub struct Animation {
    width: u32,
    height: u32,
    budget: u64,
    bytes: u64,
    frames: Vec<Frame<'static>>,
}

impl Animation {
    /// An animation of no frame yet, on a canvas of `width` by `height`,
    /// its frames' bytes within `budget`.
    ///
    /// # Errors
    ///
    /// [`Refused::Size`] for a canvas outside the bounds of a raster.
    pub fn new(width: u32, height: u32, budget: u64) -> Result<Self, Refused> {
        if crate::raster::bounded(width, height) {
            Ok(Self {
                width,
                height,
                budget,
                bytes: 0,
                frames: Vec::new(),
            })
        } else {
            Err(Refused::Size { width, height })
        }
    }

    /// `frame` added after the others.
    ///
    /// # Errors
    ///
    /// [`Refused::Frames`] for a frame past [`MOST_FRAMES`];
    /// [`Refused::Region`] for one not on the canvas; [`Refused::Budget`]
    /// for one whose bytes take the frames past the budget.
    pub fn push(&mut self, frame: Frame<'_>) -> Result<(), Refused> {
        if self.frames.len() >= MOST_FRAMES {
            return Err(Refused::Frames { most: MOST_FRAMES });
        }
        let region = frame.region;
        if !region.within(self.width, self.height) {
            return Err(Refused::Region {
                x: region.x,
                y: region.y,
                width: region.width,
                height: region.height,
            });
        }
        let own = frame
            .raster
            .planes()
            .iter()
            .map(|plane| plane.bytes().len() as u64)
            .sum::<u64>();
        let bytes = self.bytes.saturating_add(own);
        if bytes > self.budget {
            return Err(Refused::Budget {
                bytes,
                budget: self.budget,
            });
        }
        self.bytes = bytes;
        self.frames.push(Frame {
            raster: frame.raster.into_owned(),
            shown: frame.shown,
            region,
        });
        Ok(())
    }

    /// Its canvas's width.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Its canvas's height.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Its frames, in the order they are shown.
    #[must_use]
    pub fn frames(&self) -> &[Frame<'static>] {
        &self.frames
    }

    /// The bytes of its frames' planes together.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}
