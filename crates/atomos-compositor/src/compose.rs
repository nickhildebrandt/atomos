// SPDX-License-Identifier: GPL-3.0-or-later

//! The frame a screen draws, whichever screen it is: the clients' buffers
//! uploaded, the desktop's elements, what of them changed since the frame
//! the target's back buffer holds -- its age -- and that drawn
//! ([`crate::scene`]); a frame that changed nothing is not drawn (rules
//! R22.29). The headless screen and the screen on a DRM device both draw
//! through it, each with its own [`Target`].
//!
//! **The check.** While it is on ([`Composer::set_checking`]), each frame
//! drawn by its damage is read back from the target before it is shown,
//! then the same elements are drawn whole over it, without the scene
//! ([`crate::scene::draw_whole`]), read back too and held to it: a pixel
//! they differ in is a region the damage missed, or one the culling took
//! for hidden. Both are drawn layer by layer
//! ([`atomos_graphics::Frame::set_layer_by_layer`]), each layer in the
//! target's pixels before the next blends over it, so that where they
//! differ by a rasteriser's rounding they differ in nothing (measurement
//! 0155: softpipe, the QEMU tests' rasteriser, rounds a pixel where its
//! tile cache evicts it); and switching the check on draws the next
//! frames whole, as the buffers hold frames drawn otherwise. The
//! difference is counted and said, with where it lies
//! ([`Check::Differs`]), and the next frame is drawn whole; the frame
//! shown is the one drawn whole. It costs a whole frame, two read-backs
//! and a wait for each layer a frame, so it is for tests: the desktop's
//! QEMU tests ask for it at the compositor's start, by its first word
//! `--check-every-frame`, which a test image's drop-in of its unit gives
//! and the shipped unit never does.

use atomos_graphics::{Error, Frame, Rect, Renderer, Size};

use crate::desktop::Desktop;
use crate::paint::{self, BACKGROUND, View};
use crate::scene::{Painted, Scene, draw_whole};

/// What a frame is drawn into: a buffer of an age, as EGL's
/// `EGL_EXT_buffer_age` says it, and a frame begun on it.
pub trait Target {
    /// How many frames ago the buffer the next frame draws into was drawn,
    /// 0 where what it holds is unknown.
    ///
    /// # Errors
    ///
    /// When the target cannot say.
    fn age(&mut self, renderer: &mut Renderer) -> Result<u32, Error>;

    /// A frame begun on the buffer.
    ///
    /// # Errors
    ///
    /// When no frame can be begun on it.
    fn begin<'r>(&mut self, renderer: &'r mut Renderer) -> Result<Frame<'r>, Error>;
}

/// What the check found of the last frame drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Check {
    /// It was not checked: the check is off, or nothing was drawn.
    #[default]
    Off,
    /// Drawn by its damage, it shows what it shows drawn whole.
    Same,
    /// It differs from it drawn whole in `pixels` pixels, all `within`.
    Differs {
        /// How many pixels differ.
        pixels: u64,
        /// The smallest rectangle holding every one.
        within: Rect,
    },
}

/// The frames of one output: its scene, and whether they are checked.
#[derive(Debug)]
pub struct Composer {
    size: Size,
    scene: Scene,
    checking: bool,
    check: Check,
}

impl Composer {
    /// The frames of an output of `size`, the first drawn whole, unchecked.
    #[must_use]
    pub fn new(size: Size) -> Self {
        Self {
            size,
            scene: Scene::new(size),
            checking: false,
            check: Check::Off,
        }
    }

    /// The size of the output it draws.
    #[must_use]
    pub const fn size(&self) -> Size {
        self.size
    }

    /// Draws the whole output at the next frame: what the target's buffers
    /// hold is unknown, as after another session had the screen.
    pub fn invalidate(&mut self) {
        self.scene.invalidate();
    }

    /// Switches the check of every frame drawn on or off. Switched on, the
    /// next frames are drawn whole: the buffers hold frames drawn not
    /// layer by layer, which the check's are held to the bit against.
    pub fn set_checking(&mut self, on: bool) {
        if on && !self.checking {
            self.scene.invalidate();
        }
        self.checking = on;
    }

    /// What the last frame drawn drew.
    #[must_use]
    pub const fn painted(&self) -> Painted {
        self.scene.painted()
    }

    /// What the check found of the last frame drawn.
    #[must_use]
    pub const fn check(&self) -> Check {
        self.check
    }

    /// Uploads what the clients committed and draws what of `desktop`
    /// changed on `view` -- the output's -- into `target`, checked where the
    /// check is on. Answers whether a frame was drawn;
    /// one that changed nothing is not, and the target is not touched.
    ///
    /// # Errors
    ///
    /// When the target cannot say its buffer's age or begin a frame, GL
    /// fails the frame, or a checked frame cannot be read back.
    pub fn compose(
        &mut self,
        renderer: &mut Renderer,
        target: &mut impl Target,
        desktop: &mut Desktop,
        view: &View,
    ) -> Result<bool, Error> {
        desktop.upload(renderer);
        let elements = paint::elements(desktop, view);
        let age = target.age(renderer)?;
        self.check = Check::Off;
        if !self.scene.prepare(&elements, age) {
            return Ok(false);
        }
        let mut frame = target.begin(renderer)?;
        frame.set_layer_by_layer(self.checking);
        self.scene.paint(&elements, &mut frame, BACKGROUND);
        if self.checking {
            let drawn = frame.read()?;
            draw_whole(&elements, &mut frame, self.size, BACKGROUND);
            let whole = frame.read()?;
            self.check = compared(&drawn, &whole, self.size);
            if self.check != Check::Same {
                // The scene's history holds the frame drawn by its damage.
                self.scene.invalidate();
            }
        }
        frame.finish()?;
        Ok(true)
    }
}

/// `drawn` held to `whole`, both RGBA rows from the top of an output of
/// `size`, by their colours: a window's buffer keeps no alpha of its own.
#[must_use]
pub fn compared(drawn: &[u8], whole: &[u8], size: Size) -> Check {
    let width = usize::try_from(size.width).unwrap_or(usize::MAX).max(1);
    let mut pixels = 0_u64;
    let (mut left, mut top, mut right, mut bottom) = (usize::MAX, usize::MAX, 0, 0);
    for (index, (one, other)) in drawn.chunks(4).zip(whole.chunks(4)).enumerate() {
        if one.get(..3) == other.get(..3) {
            continue;
        }
        pixels += 1;
        let (x, y) = (index % width, index / width);
        (left, top) = (left.min(x), top.min(y));
        (right, bottom) = (right.max(x + 1), bottom.max(y + 1));
    }
    if pixels == 0 && drawn.len() == whole.len() {
        return Check::Same;
    }
    if pixels == 0 {
        // Of other lengths: the whole output, as no pixel can be held to
        // its like.
        return Check::Differs {
            pixels: u64::from(size.width) * u64::from(size.height),
            within: Rect::of(size),
        };
    }
    let edge = |value: usize| i32::try_from(value).unwrap_or(i32::MAX);
    let length = |from: usize, to: usize| u32::try_from(to - from).unwrap_or(u32::MAX);
    Check::Differs {
        pixels,
        within: Rect {
            x: edge(left),
            y: edge(top),
            width: length(left, right),
            height: length(top, bottom),
        },
    }
}

#[cfg(test)]
mod tests {
    use atomos_graphics::{Rect, Size};

    use super::{Check, compared};

    const SIZE: Size = Size {
        width: 3,
        height: 2,
    };

    #[test]
    fn the_same_colours_are_the_same_whatever_their_alpha() {
        let drawn = [[10, 20, 30, 255]; 6].concat();
        let mut whole = drawn.clone();
        whole[3] = 0;
        assert_eq!(compared(&drawn, &whole, SIZE), Check::Same);
    }

    #[test]
    fn pixels_that_differ_are_counted_and_bounded() {
        let drawn = [[10, 20, 30, 255]; 6].concat();
        let mut whole = drawn.clone();
        // (1, 0) and (2, 1) differ: two pixels within 2x2 at 1,0.
        whole[4] = 11;
        whole[(3 + 2) * 4 + 2] = 31;
        assert_eq!(
            compared(&drawn, &whole, SIZE),
            Check::Differs {
                pixels: 2,
                within: Rect {
                    x: 1,
                    y: 0,
                    width: 2,
                    height: 2,
                },
            }
        );
    }

    #[test]
    fn pictures_of_other_lengths_differ_throughout() {
        let drawn = [[10, 20, 30, 255]; 6].concat();
        assert_eq!(
            compared(&drawn, &drawn[..8], SIZE),
            Check::Differs {
                pixels: 6,
                within: Rect::of(SIZE),
            }
        );
    }
}
