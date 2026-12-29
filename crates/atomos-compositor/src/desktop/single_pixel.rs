// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A single-pixel buffer's texture (`wp_single_pixel_buffer_v1`): one pixel
//! of the colour its client told, uploaded once, never a byte of the
//! client's memory read.

use std::rc::Rc;

use atomos_graphics::{Format, Renderer};
use atomos_wayland::single_pixel_buffer::SinglePixel;

use super::{Content, Refreshed, Refused, uploaded_bytes};

/// Makes a single-pixel buffer `content`'s texture: one pixel of its
/// colour, uploaded once and drawn scaled to the surface's size -- the
/// pixel of four bytes the renderer samples, its colour rounded to them
/// (Mutter's and wlroots' single-pixel buffers hold the same), and without
/// alpha where its alpha is full, so that the scene takes it for opaque;
/// one of opaque black is marked so, as direct scanout takes it for no
/// picture at all ([`crate::kms::scanout`]).
/// `holding` is what its client's textures hold, kept up to date. The
/// buffer is done with: nothing of it is sampled where it lies, and no byte
/// of a client's memory is read, its colour told in the request.
pub(super) fn texture(
    renderer: &mut Renderer,
    content: &mut Content,
    pixel: &SinglePixel,
    holding: &mut u64,
) -> Result<Refreshed, Refused> {
    let colour = pixel.colour();
    let format = if colour.is_opaque() {
        Format::Xbgr8888
    } else {
        Format::Abgr8888
    };
    let one = atomos_graphics::Size {
        width: 1,
        height: 1,
    };
    let old = content.texture.as_deref().map_or(0, uploaded_bytes);
    let texture = renderer.upload(format, one, 4, &colour.bytes())?;
    *holding = holding
        .saturating_sub(old)
        .saturating_add(uploaded_bytes(&texture));
    content.texture = Some(Rc::new(texture));
    content.black = colour.is_opaque() && [colour.red, colour.green, colour.blue] == [0; 3];
    Ok(Refreshed {
        sampled: false,
        read: 0,
    })
}
