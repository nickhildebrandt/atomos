// SPDX-License-Identifier: Apache-2.0

//! What the renderer's tests share: a renderer on the surfaceless display,
//! an output of it cleared black, and a pixel of what one read back (§5d
//! rule 30).

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_graphics::{Colour, Display, Offscreen, Rect, Renderer, Size};

/// A renderer on the surfaceless display.
pub(crate) fn renderer() -> Renderer {
    Renderer::new(&Display::surfaceless().expect("the surfaceless display")).expect("a renderer")
}

/// The pixel at `x`, `y` of `pixels`, `width` pixels a row, four bytes each.
pub(crate) fn pixel(pixels: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let start = usize::try_from((y * width + x) * 4).expect("an index");
    pixels[start..start + 4].try_into().expect("four bytes")
}

/// An offscreen output of `size`, cleared black.
pub(crate) fn output(renderer: &mut Renderer, size: Size) -> Offscreen {
    let mut output = renderer.offscreen(size).expect("an offscreen framebuffer");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.clear(Colour::BLACK, &[Rect::of(size)]);
    frame.finish().expect("the frame");
    output
}
