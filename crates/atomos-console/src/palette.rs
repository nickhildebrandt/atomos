// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-livery-manager.c`; ported to Rust, the "Console" livery alone,
//! with no liveries to choose among.
//!
//! The terminal's colours: GNOME Console's own palette of sixteen
//! (`kgx-livery-manager.c`, the "Console" livery), its foreground and
//! background in the light style and the dark, chosen as the desktop's
//! style is. Upstream lets a person choose among liveries and a
//! translucent background; the port keeps the one palette, as no app of
//! the atomos Desktop has a colour scheme of its own (R23.10).

use gtk::gdk::RGBA;

/// The sixteen colours, as `0xRRGGBB`: black, red, green, yellow, blue,
/// magenta, cyan and white, then their bright forms.
pub const PALETTE: [u32; 16] = [
    0x0024_1f31,
    0x00c0_1c28,
    0x002e_c27e,
    0x00f5_c211,
    0x001e_78e4,
    0x0098_41bb,
    0x000a_b9dc,
    0x00c0_bfbc,
    0x005e_5c64,
    0x00ed_333b,
    0x0057_e389,
    0x00f8_e45c,
    0x0051_a1ff,
    0x00c0_61cb,
    0x004f_d2fd,
    0x00f6_f5f4,
];

/// The foreground and background in the dark style: white on upstream's
/// `{0.11, 0.11, 0.12}`, which is `#1c1c1f`.
pub const DARK: (u32, u32) = (0x00ff_ffff, 0x001c_1c1f);

/// The foreground and background in the light style: black on white.
pub const LIGHT: (u32, u32) = (0x0000_0000, 0x00ff_ffff);

/// `colour`, `0xRRGGBB`, opaque.
#[must_use]
pub fn rgba(colour: u32) -> RGBA {
    let [_, red, green, blue] = colour.to_be_bytes();
    RGBA::new(
        f32::from(red) / 255.0,
        f32::from(green) / 255.0,
        f32::from(blue) / 255.0,
        1.0,
    )
}

/// The foreground, the background and the sixteen colours of the style,
/// dark where `dark`.
#[must_use]
pub fn colours(dark: bool) -> (RGBA, RGBA, [RGBA; 16]) {
    let (foreground, background) = if dark { DARK } else { LIGHT };
    (rgba(foreground), rgba(background), PALETTE.map(rgba))
}
