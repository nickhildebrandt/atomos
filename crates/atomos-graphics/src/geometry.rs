// SPDX-License-Identifier: Apache-2.0

//! Sizes, rectangles and colours, in an output's pixels: the origin at the
//! top left, y growing downwards, whatever the target GL draws into.

use std::fmt;

/// A width and a height in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Size {
    /// Pixels across.
    pub width: u32,
    /// Pixels down.
    pub height: u32,
}

impl Size {
    /// Whether the size holds no pixel.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }
}

impl fmt::Display for Size {
    /// `1920x1080`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}x{}", self.width, self.height)
    }
}

/// A rectangle: its top left corner and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Rect {
    /// The left edge.
    pub x: i32,
    /// The top edge.
    pub y: i32,
    /// Pixels across.
    pub width: u32,
    /// Pixels down.
    pub height: u32,
}

impl Rect {
    /// The whole of `size`, from the origin.
    #[must_use]
    pub fn of(size: Size) -> Self {
        Self {
            x: 0,
            y: 0,
            width: size.width,
            height: size.height,
        }
    }

    /// Whether the rectangle lies whole inside `size` and holds a pixel.
    #[must_use]
    pub fn is_inside(self, size: Size) -> bool {
        let fits = |start: i32, length: u32, limit: u32| {
            u32::try_from(start)
                .is_ok_and(|start| start.checked_add(length).is_some_and(|end| end <= limit))
        };
        self.width > 0
            && self.height > 0
            && fits(self.x, self.width, size.width)
            && fits(self.y, self.height, size.height)
    }

    /// The rectangle as GL's scissor and viewport take it, in a target of
    /// `height` rows: GL counts rows from the bottom, so a target whose rows
    /// are stored top first (`flipped`, as an offscreen framebuffer read back
    /// top first is) keeps y, and one GL shows upright turns it over.
    pub(crate) fn in_gl(self, height: u32, flipped: bool) -> [i32; 4] {
        let (width, rows) = (clamped(self.width), clamped(self.height));
        let y = if flipped {
            self.y
        } else {
            clamped(height).saturating_sub(self.y).saturating_sub(rows)
        };
        [self.x, y, width, rows]
    }
}

/// A size as GL's signed integer, the largest where it does not fit.
pub(crate) fn clamped(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

impl fmt::Display for Rect {
    /// `640x480 at 10,20`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}x{} at {},{}",
            self.width, self.height, self.x, self.y
        )
    }
}

/// A colour, its red, green and blue already multiplied by its alpha, each
/// from 0 to 1: what Wayland's buffers hold and what the renderer blends.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Colour {
    /// Red, times alpha.
    pub red: f32,
    /// Green, times alpha.
    pub green: f32,
    /// Blue, times alpha.
    pub blue: f32,
    /// Coverage.
    pub alpha: f32,
}

impl Colour {
    /// Opaque black.
    pub const BLACK: Self = Self {
        red: 0.0,
        green: 0.0,
        blue: 0.0,
        alpha: 1.0,
    };

    /// Nothing at all.
    pub const TRANSPARENT: Self = Self {
        red: 0.0,
        green: 0.0,
        blue: 0.0,
        alpha: 0.0,
    };

    /// The opaque colour whose red, green and blue in sRGB are the bytes
    /// `[red, green, blue]`, as a screen's picture holds it: each byte over
    /// 255, which a byte's renderer writes back as the same byte.
    #[must_use]
    pub const fn opaque([red, green, blue]: [u8; 3]) -> Self {
        Self {
            red: red as f32 / 255.0,
            green: green as f32 / 255.0,
            blue: blue as f32 / 255.0,
            alpha: 1.0,
        }
    }

    /// The four channels, as a uniform takes them.
    pub(crate) fn channels(self) -> [f32; 4] {
        [self.red, self.green, self.blue, self.alpha]
    }
}

#[cfg(test)]
mod tests {
    use super::{Colour, Rect, Size, clamped};

    #[test]
    fn a_rectangle_is_inside_only_whole_and_not_empty() {
        let size = Size {
            width: 10,
            height: 5,
        };
        assert!(Rect::of(size).is_inside(size));
        assert!(
            Rect {
                x: 9,
                y: 4,
                width: 1,
                height: 1
            }
            .is_inside(size)
        );
        assert!(
            !Rect {
                x: 9,
                y: 4,
                width: 2,
                height: 1
            }
            .is_inside(size)
        );
        assert!(
            !Rect {
                x: 0,
                y: 4,
                width: 1,
                height: 2
            }
            .is_inside(size)
        );
        assert!(
            !Rect {
                x: -1,
                y: 0,
                width: 1,
                height: 1
            }
            .is_inside(size)
        );
        assert!(
            !Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 1
            }
            .is_inside(size)
        );
        assert!(
            !Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 0
            }
            .is_inside(size)
        );
        assert!(
            !Rect {
                x: 1,
                y: 0,
                width: u32::MAX,
                height: 1
            }
            .is_inside(size)
        );
        assert!(
            Size {
                width: 0,
                height: 3
            }
            .is_empty()
        );
        assert!(
            Size {
                width: 3,
                height: 0
            }
            .is_empty()
        );
        assert!(!size.is_empty());
    }

    #[test]
    fn gl_counts_rows_from_the_bottom_unless_the_target_is_flipped() {
        let rect = Rect {
            x: 3,
            y: 2,
            width: 4,
            height: 5,
        };
        assert_eq!(rect.in_gl(20, true), [3, 2, 4, 5]);
        assert_eq!(rect.in_gl(20, false), [3, 13, 4, 5]);
        assert_eq!(clamped(u32::MAX), i32::MAX);
    }

    #[test]
    fn sizes_and_rectangles_say_themselves_as_people_read_them() {
        assert_eq!(
            Size {
                width: 1920,
                height: 1080
            }
            .to_string(),
            "1920x1080"
        );
        assert_eq!(
            Rect {
                x: 10,
                y: 20,
                width: 640,
                height: 480
            }
            .to_string(),
            "640x480 at 10,20"
        );
        assert_eq!(Colour::BLACK.channels(), [0.0, 0.0, 0.0, 1.0]);
        assert_eq!(Colour::TRANSPARENT.channels(), [0.0; 4]);
    }
}
