// SPDX-License-Identifier: Apache-2.0

//! The frame a viewer keeps, and its cursor: each update of a server
//! applied whole -- every rectangle held to the frame before any pixel is
//! drawn, so that an update refused leaves the frame as it was -- and what
//! it changed, compared over the region its rectangles span alone.

use std::fmt;

use super::wire::{Content, LARGEST_SIDE, Malformed, PIXEL_BYTES, Rectangle};
use crate::screen::{Picture, Region};

/// A cursor a server sent, as a viewer keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    /// Its width, in pixels.
    pub width: usize,
    /// Its height, in pixels.
    pub height: usize,
    /// The pixel of it that points, its column and its row from its top
    /// left: the place its rectangle was sent at.
    pub hotspot: (usize, usize),
    /// Row by row from the top left, red, green, blue and alpha: 255 where
    /// its mask shows the pixel, 0 where it does not.
    pub pixels: Vec<[u8; 4]>,
}

/// Which pixels an update changed: how many, and the smallest region that
/// holds them all -- none where it changed none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changed {
    /// How many pixels differ from the frame before the update; where the
    /// update changed the frame's size, the pixels of the larger of the
    /// two, as [`Picture::changed`] counts them.
    pub count: usize,
    /// The smallest region that holds them; none where there are none.
    pub region: Option<Region>,
}

/// What applying an update did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// Which pixels it changed; none where it carried no pixels -- neither
    /// a Raw rectangle nor a desktop size, a cursor alone.
    pub changed: Option<Changed>,
    /// Whether it carried pixels and its Raw rectangles together cover the
    /// whole frame, as the frame is after it.
    pub whole: bool,
    /// Whether it was a desktop size, which left the frame black and
    /// undrawn.
    pub resized: bool,
}

/// A frame, its every pixel as the updates applied to it drew it, and the
/// cursor they sent last.
pub struct Framebuffer {
    /// The frame.
    picture: Picture,
    /// The cursor; none before one was sent, or after one of no pixels.
    cursor: Option<Cursor>,
    /// The pixels of the region an update's Raw rectangles span, as they
    /// were before it, row by row: kept between updates, so that an update
    /// allocates nothing for it once the region was this large before.
    before: Vec<[u8; 3]>,
    /// Which pixels an update's Raw rectangles cover, kept likewise.
    covered: Vec<bool>,
}

impl fmt::Debug for Framebuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Framebuffer")
            .field("width", &self.picture.width)
            .field("height", &self.picture.height)
            .field("cursor", &self.cursor.as_ref().map(|cursor| cursor.hotspot))
            .finish_non_exhaustive()
    }
}

/// A part of a frame: its left column and top row, its width and height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Area {
    /// Its left column.
    left: usize,
    /// Its top row.
    top: usize,
    /// Its width.
    width: usize,
    /// Its height.
    height: usize,
}

impl Area {
    /// The area of a Raw rectangle.
    fn of(rectangle: &Rectangle<'_>) -> Self {
        Self {
            left: usize::from(rectangle.x),
            top: usize::from(rectangle.y),
            width: usize::from(rectangle.width),
            height: usize::from(rectangle.height),
        }
    }

    /// Whether it holds no pixel.
    const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// The smallest area that holds it and `other`.
    fn joined(self, other: Self) -> Self {
        let left = self.left.min(other.left);
        let top = self.top.min(other.top);
        Self {
            left,
            top,
            width: (self.left + self.width).max(other.left + other.width) - left,
            height: (self.top + self.height).max(other.top + other.height) - top,
        }
    }
}

impl Framebuffer {
    /// A black frame `width` by `height`, without a cursor: a server's
    /// frame as its `ServerInit` says it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Frame`] for a side past [`LARGEST_SIDE`].
    pub fn new(width: u16, height: u16) -> Result<Self, Malformed> {
        if width > LARGEST_SIDE || height > LARGEST_SIDE {
            return Err(Malformed::Frame { width, height });
        }
        Ok(Self {
            picture: black(usize::from(width), usize::from(height)),
            cursor: None,
            before: Vec::new(),
            covered: Vec::new(),
        })
    }

    /// The frame.
    #[must_use]
    pub const fn picture(&self) -> &Picture {
        &self.picture
    }

    /// The cursor the server sent last; none before one was sent, or after
    /// one of no pixels, which shows none.
    #[must_use]
    pub const fn cursor(&self) -> Option<&Cursor> {
        self.cursor.as_ref()
    }

    /// The frame's width and height, as RFB says them.
    #[must_use]
    pub fn size(&self) -> (u16, u16) {
        // A frame is made of sides of at most LARGEST_SIDE, which fit.
        let side = |side: usize| u16::try_from(side).unwrap_or(LARGEST_SIDE);
        (side(self.picture.width), side(self.picture.height))
    }

    /// The update of `rectangles` applied whole, in order: each Raw
    /// rectangle's pixels drawn, a desktop size -- the update's last
    /// rectangle -- making the frame black of its size, and a cursor kept.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where a rectangle carries other bytes than its size
    /// needs or has a side past [`LARGEST_SIDE`], a Raw rectangle lies
    /// outside the frame, or a rectangle follows a desktop size; the frame
    /// and the cursor are then as they were.
    pub fn apply(&mut self, rectangles: &[Rectangle<'_>]) -> Result<Applied, Malformed> {
        let resized = self.checked(rectangles)?;
        for rectangle in rectangles {
            if let Content::Cursor { pixels, mask } = rectangle.content {
                self.cursor = cursor(rectangle, pixels, mask);
            }
        }
        Ok(match resized {
            Some((width, height)) => self.resized(usize::from(width), usize::from(height)),
            None => self.drawn(rectangles),
        })
    }

    /// The new size of `rectangles`' desktop size, where they have one,
    /// once each rectangle is held to the frame.
    fn checked(&self, rectangles: &[Rectangle<'_>]) -> Result<Option<(u16, u16)>, Malformed> {
        let mut resized = None;
        for (index, rectangle) in (1..).zip(rectangles) {
            rectangle.carried(index)?;
            if resized.is_some() {
                return Err(Malformed::AfterResize { index });
            }
            match rectangle.content {
                Content::Raw(_) => {
                    let area = Area::of(rectangle);
                    if area.left + area.width > self.picture.width
                        || area.top + area.height > self.picture.height
                    {
                        return Err(Malformed::Outside {
                            index,
                            x: rectangle.x,
                            y: rectangle.y,
                            width: rectangle.width,
                            height: rectangle.height,
                            frame_width: self.picture.width,
                            frame_height: self.picture.height,
                        });
                    }
                }
                Content::DesktopSize => resized = Some((rectangle.width, rectangle.height)),
                Content::Cursor { .. } => {}
            }
        }
        Ok(resized)
    }

    /// The frame made black, `width` by `height`: every pixel changed where
    /// its size changed, those that were not black where it did not. What
    /// Raw rectangles drew before is gone with it.
    fn resized(&mut self, width: usize, height: usize) -> Applied {
        let before = std::mem::replace(&mut self.picture, black(width, height));
        let changed = if (before.width, before.height) == (width, height) {
            let whole = Area {
                left: 0,
                top: 0,
                width,
                height,
            };
            compared(&before.pixels, &self.picture, whole)
        } else {
            let count = before.pixels.len().max(self.picture.pixels.len());
            let corner = Region::at(
                before.width.max(width).saturating_sub(1),
                before.height.max(height).saturating_sub(1),
            );
            Changed {
                count,
                region: (count > 0).then(|| Region::at(0, 0).joined(corner)),
            }
        };
        Applied {
            changed: Some(changed),
            whole: width * height == 0,
            resized: true,
        }
    }

    /// `rectangles`' Raw rectangles drawn, each held to the frame before:
    /// the pixels of the area they span kept first, and compared with what
    /// they drew after.
    fn drawn(&mut self, rectangles: &[Rectangle<'_>]) -> Applied {
        let raw = || {
            rectangles
                .iter()
                .filter_map(|rectangle| match rectangle.content {
                    Content::Raw(pixels) => Some((Area::of(rectangle), pixels)),
                    Content::DesktopSize | Content::Cursor { .. } => None,
                })
        };
        if raw().next().is_none() {
            return Applied {
                changed: None,
                whole: false,
                resized: false,
            };
        }
        let whole = self.covers(raw().map(|(area, _)| area));
        let Some(spanned) = raw()
            .map(|(area, _)| area)
            .filter(|area| !area.is_empty())
            .reduce(Area::joined)
        else {
            return Applied {
                changed: Some(Changed {
                    count: 0,
                    region: None,
                }),
                whole,
                resized: false,
            };
        };
        let width = self.picture.width;
        self.before.clear();
        for row in spanned.top..spanned.top + spanned.height {
            let start = row * width + spanned.left;
            self.before
                .extend_from_slice(&self.picture.pixels[start..start + spanned.width]);
        }
        for (area, pixels) in raw().filter(|(area, _)| !area.is_empty()) {
            let rows = pixels.chunks_exact(area.width * PIXEL_BYTES);
            for (row, source) in (area.top..).zip(rows) {
                let start = row * width + area.left;
                let target = &mut self.picture.pixels[start..start + area.width];
                for (pixel, &[blue, green, red, _]) in
                    target.iter_mut().zip(source.as_chunks::<PIXEL_BYTES>().0)
                {
                    *pixel = [red, green, blue];
                }
            }
        }
        Applied {
            changed: Some(compared(&self.before, &self.picture, spanned)),
            whole,
            resized: false,
        }
    }

    /// Whether `areas`, each inside the frame, cover all of it: counted
    /// pixel by pixel only where they hold as many pixels as the frame at
    /// least.
    fn covers(&mut self, areas: impl Iterator<Item = Area> + Clone) -> bool {
        let (width, height) = (self.picture.width, self.picture.height);
        let held: usize = areas.clone().map(|area| area.width * area.height).sum();
        if held < width * height {
            return false;
        }
        self.covered.clear();
        self.covered.resize(width * height, false);
        for area in areas {
            for row in area.top..area.top + area.height {
                let start = row * width + area.left;
                self.covered[start..start + area.width].fill(true);
            }
        }
        self.covered.iter().all(|&covered| covered)
    }
}

/// A black picture `width` by `height`.
fn black(width: usize, height: usize) -> Picture {
    Picture {
        width,
        height,
        pixels: vec![[0; 3]; width * height],
    }
}

/// Which pixels of `area` of `after` differ from `before`, the area's
/// pixels as they were, row by row.
fn compared(before: &[[u8; 3]], after: &Picture, area: Area) -> Changed {
    let mut changed = Changed {
        count: 0,
        region: None,
    };
    if area.is_empty() {
        return changed;
    }
    for (row, was) in (area.top..).zip(before.chunks_exact(area.width)) {
        let start = row * after.width + area.left;
        let now = &after.pixels[start..start + area.width];
        let differ = |(was, now): (&[u8; 3], &[u8; 3])| was != now;
        let count = was.iter().zip(now).filter(|&pair| differ(pair)).count();
        if count == 0 {
            continue;
        }
        let first = was.iter().zip(now).position(differ).unwrap_or(0);
        let last = was.iter().zip(now).rposition(differ).unwrap_or(first);
        let differing =
            Region::at(area.left + first, row).joined(Region::at(area.left + last, row));
        changed.count += count;
        changed.region = Some(
            changed
                .region
                .map_or(differing, |region| region.joined(differing)),
        );
    }
    changed
}

/// The cursor of `rectangle`, its pixels and mask `pixels` and `mask`, each
/// as long as its size needs; none where it has no pixel.
fn cursor(rectangle: &Rectangle<'_>, pixels: &[u8], mask: &[u8]) -> Option<Cursor> {
    let (width, height) = (usize::from(rectangle.width), usize::from(rectangle.height));
    if width == 0 || height == 0 {
        return None;
    }
    let rows = pixels.as_chunks::<PIXEL_BYTES>().0.chunks_exact(width);
    let shown = mask.chunks_exact(width.div_ceil(8));
    let pixels = rows
        .zip(shown)
        .flat_map(|(row, bits)| {
            row.iter()
                .enumerate()
                .map(move |(column, &[blue, green, red, _])| {
                    let shown = bits
                        .get(column / 8)
                        .is_some_and(|byte| byte & (0x80 >> (column % 8)) != 0);
                    [red, green, blue, if shown { 255 } else { 0 }]
                })
        })
        .collect();
    Some(Cursor {
        width,
        height,
        hotspot: (usize::from(rectangle.x), usize::from(rectangle.y)),
        pixels,
    })
}
