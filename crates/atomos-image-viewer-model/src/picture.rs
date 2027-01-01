// SPDX-License-Identifier: GPL-3.0-or-later

//! Pixels and the rectangles of them a render is asked for.
//!
//! A [`Picture`] is what a decoder hands over and what a render returns:
//! 8-bit sRGB-encoded red, green, blue and alpha, not premultiplied, row
//! by row, as GDK's `R8G8B8A8` memory format lays them out. A source
//! deeper than 8 bits, and the colour spaces beyond sRGB, come with the
//! sandboxed decoder (the research's row E1).

/// The longest side a picture may have, in pixels: a JPEG's limit and the
/// research's (§4.2), which also keeps every index in a `usize`. The decode
/// helper's bounds (`atomos_picture::protocol`) are its own, sized for its
/// address space, and must not exceed this one or [`MOST_PIXELS`], for a
/// frame it decodes whole becomes a [`Picture`]: `tests/frames.rs` holds
/// them to it.
pub const LONGEST_SIDE: u32 = 65_535;

/// The most pixels a picture may have: 2^28, a 268-megapixel panorama,
/// a gibibyte of 8-bit pixels, the edit mode's memory budget's bound.
pub const MOST_PIXELS: u64 = 1 << 28;

/// The bytes of one pixel.
pub const CHANNELS: usize = 4;

atomos_error::error! {
    /// Why a picture could not be made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A side is zero, longer than [`LONGEST_SIDE`], or the area is above
        /// [`MOST_PIXELS`].
        #[error("a picture of {width} by {height} pixels is outside the bounds")]
        Size {
            /// The width asked for.
            width: u32,
            /// The height asked for.
            height: u32,
        },
        /// The pixels are not `width * height * 4` bytes.
        #[error("{length} bytes are not the pixels of a picture of {width} by {height}")]
        Length {
            /// The bytes handed over.
            length: usize,
            /// The width asked for.
            width: u32,
            /// The height asked for.
            height: u32,
        },
    }
}

/// A picture: its size and its pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl Picture {
    /// A picture of `width` by `height` whose pixels are `pixels`, four
    /// bytes each, row by row.
    ///
    /// # Errors
    ///
    /// [`Error::Size`] for a size outside the bounds, [`Error::Length`]
    /// for pixels of another length.
    pub fn new(width: u32, height: u32, pixels: Vec<u8>) -> Result<Self, Error> {
        let length = checked_length(width, height)?;
        if pixels.len() != length {
            return Err(Error::Length {
                length: pixels.len(),
                width,
                height,
            });
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    /// A picture of one colour, `[red, green, blue, alpha]`.
    ///
    /// # Errors
    ///
    /// [`Error::Size`] for a size outside the bounds.
    pub fn filled(width: u32, height: u32, colour: [u8; 4]) -> Result<Self, Error> {
        let length = checked_length(width, height)?;
        Ok(Self {
            width,
            height,
            pixels: colour.iter().copied().cycle().take(length).collect(),
        })
    }

    /// The width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// The height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The pixels, four bytes each, row by row.
    #[must_use]
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// The pixel at `x`, `y`; `None` outside the picture.
    #[must_use]
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let start = (index(y) * index(self.width) + index(x)) * CHANNELS;
        self.pixels
            .get(start..start + CHANNELS)
            .and_then(|pixel| pixel.try_into().ok())
    }

    /// The pixels, given up.
    #[must_use]
    pub fn into_pixels(self) -> Vec<u8> {
        self.pixels
    }
}

/// A rectangle of whole pixels: its top-left corner and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rectangle {
    /// The left edge.
    pub x: u32,
    /// The top edge.
    pub y: u32,
    /// The width.
    pub width: u32,
    /// The height.
    pub height: u32,
}

impl Rectangle {
    /// The rectangle of a whole canvas of `width` by `height`.
    #[must_use]
    pub fn whole(width: u32, height: u32) -> Self {
        Self {
            x: 0,
            y: 0,
            width,
            height,
        }
    }

    /// The part of this rectangle inside a canvas of `width` by `height`;
    /// `None` where nothing is.
    #[must_use]
    pub fn within(self, width: u32, height: u32) -> Option<Self> {
        let right = self.x.saturating_add(self.width).min(width);
        let bottom = self.y.saturating_add(self.height).min(height);
        (self.x < right && self.y < bottom).then(|| Self {
            x: self.x,
            y: self.y,
            width: right - self.x,
            height: bottom - self.y,
        })
    }

    /// This rectangle grown by `margin` on every side, kept inside a
    /// canvas of `width` by `height`.
    #[must_use]
    pub fn grown(self, margin: u32, width: u32, height: u32) -> Self {
        let x = self.x.saturating_sub(margin);
        let y = self.y.saturating_sub(margin);
        let right = self
            .x
            .saturating_add(self.width)
            .saturating_add(margin)
            .min(width);
        let bottom = self
            .y
            .saturating_add(self.height)
            .saturating_add(margin)
            .min(height);
        Self {
            x,
            y,
            width: right.saturating_sub(x),
            height: bottom.saturating_sub(y),
        }
    }

    /// The stripes of `rows` rows this rectangle is cut into, top to
    /// bottom, the last one shorter where the height asks: how an export
    /// renders a picture it never holds whole.
    #[must_use]
    pub fn stripes(self, rows: u32) -> Vec<Self> {
        let rows = rows.max(1);
        // Rows past the last a u32 can name are no rows.
        let height = self.height.min(u32::MAX - self.y);
        (0..height.div_ceil(rows))
            .map(|stripe| {
                let top = stripe * rows;
                Self {
                    x: self.x,
                    y: self.y + top,
                    width: self.width,
                    height: rows.min(height - top),
                }
            })
            .collect()
    }

    /// The number of pixels.
    #[must_use]
    pub fn area(self) -> usize {
        index(self.width) * index(self.height)
    }
}

/// A `u32` as an index: every target atomos builds for has a `usize` of
/// at least 32 bits.
#[must_use]
pub fn index(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// The bytes of a picture of `width` by `height`, within the bounds.
fn checked_length(width: u32, height: u32) -> Result<usize, Error> {
    let area = u64::from(width) * u64::from(height);
    if width == 0
        || height == 0
        || width > LONGEST_SIDE
        || height > LONGEST_SIDE
        || area > MOST_PIXELS
    {
        return Err(Error::Size { width, height });
    }
    Ok(index(width) * index(height) * CHANNELS)
}

#[cfg(test)]
mod tests {
    use super::{Error, Picture, Rectangle};

    #[test]
    fn a_picture_refuses_a_size_outside_the_bounds() {
        assert_eq!(
            Picture::filled(0, 1, [0; 4]),
            Err(Error::Size {
                width: 0,
                height: 1
            })
        );
        assert!(Picture::filled(70_000, 1, [0; 4]).is_err());
        assert!(Picture::filled(1, 70_000, [0; 4]).is_err());
        assert!(Picture::filled(65_535, 65_535, [0; 4]).is_err());
        assert_eq!(
            Picture::new(1, 1, vec![0; 3]),
            Err(Error::Length {
                length: 3,
                width: 1,
                height: 1
            })
        );
    }

    #[test]
    fn a_pixel_is_read_where_it_is() {
        let picture = Picture::new(2, 1, vec![1, 2, 3, 4, 5, 6, 7, 8]).expect("two pixels");
        assert_eq!(picture.pixel(1, 0), Some([5, 6, 7, 8]));
        assert_eq!(picture.pixel(2, 0), None);
        assert_eq!(picture.pixel(0, 1), None);
        assert_eq!(picture.width(), 2);
        assert_eq!(picture.height(), 1);
        assert_eq!(picture.into_pixels().len(), 8);
    }

    #[test]
    fn a_rectangle_is_cut_grown_and_striped() {
        let rectangle = Rectangle {
            x: 5,
            y: 5,
            width: 10,
            height: 10,
        };
        assert_eq!(
            rectangle.within(8, 20),
            Some(Rectangle {
                x: 5,
                y: 5,
                width: 3,
                height: 10
            })
        );
        assert_eq!(rectangle.within(5, 20), None);
        assert_eq!(rectangle.grown(10, 12, 100), Rectangle::whole(12, 25));
        let stripes = Rectangle::whole(3, 10).stripes(4);
        assert_eq!(stripes.len(), 3);
        assert_eq!(stripes[2].y, 8);
        assert_eq!(stripes[2].height, 2);
        let last = Rectangle {
            x: 0,
            y: u32::MAX - 1,
            width: 1,
            height: 4,
        };
        assert_eq!(last.stripes(1), vec![Rectangle { height: 1, ..last }]);
        assert_eq!(Rectangle::whole(3, 4).area(), 12);
    }
}
