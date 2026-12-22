// SPDX-License-Identifier: Apache-2.0

//! What the renderer's tests share: a renderer on the surfaceless display,
//! and a pixel of what one read back (§5d rule 30).

use atomos_graphics::{Display, Renderer};

/// A renderer on the surfaceless display.
pub(crate) fn renderer() -> Renderer {
    Renderer::new(&Display::surfaceless().expect("the surfaceless display")).expect("a renderer")
}

/// The pixel at `x`, `y` of `pixels`, `width` pixels a row, four bytes each.
pub(crate) fn pixel(pixels: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let start = usize::try_from((y * width + x) * 4).expect("an index");
    pixels[start..start + 4].try_into().expect("four bytes")
}
