// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's colours that no stylesheet carries: what the
//! compositor draws without GTK -- the background where no window is, the
//! overview's backdrop, the outline of a window highlighted in it -- and
//! libadwaita's accent colours, which the portal tells apps by their
//! names. Each is a colour's red, green and blue in sRGB, a byte each, as
//! a screen's picture holds it.
//!
//! One place for each colour: the compositor draws by these, the portal
//! serves them, and a test that looks for a colour on the screen takes it
//! from here, never from a constant of its own. It depends on nothing, so
//! that the compositor, a GPL crate, and the Apache crates that test it
//! may all reach it (CONTRIBUTING §11, the licence boundary's one way).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// libadwaita's accent colours, as it draws them (`adw-accent-color.c`,
/// `adw_accent_color_to_rgba`): each with the name GSettings'
/// `org.gnome.desktop.interface` `accent-color` gives it. The first is
/// that key's default.
pub const ACCENTS: [(&str, [u8; 3]); 9] = [
    ("blue", [0x35, 0x84, 0xe4]),
    ("teal", [0x21, 0x90, 0xa4]),
    ("green", [0x3a, 0x94, 0x4a]),
    ("yellow", [0xc8, 0x88, 0x00]),
    ("orange", [0xed, 0x5b, 0x00]),
    ("red", [0xe6, 0x2d, 0x42]),
    ("pink", [0xd5, 0x61, 0x99]),
    ("purple", [0x91, 0x41, 0xac]),
    ("slate", [0x6f, 0x83, 0x96]),
];

/// GNOME's default accent colour, `#3584e4`, the first of [`ACCENTS`]: the
/// outline of the window highlighted in the overview, the border of the
/// workspace shown in its strip, and the place a window dragged to an edge
/// would take.
pub const ACCENT: [u8; 3] = ACCENTS[0].1;

/// The overview's own colour beneath its workspace, `#222226`:
/// gnome-shell's `$system_base_color`.
pub const BACKDROP: [u8; 3] = [0x22, 0x22, 0x26];

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background.
pub const BACKGROUND: [u8; 3] = [0x24, 0x1f, 0x31];

#[cfg(test)]
mod tests {
    use super::ACCENTS;

    #[test]
    fn the_default_accent_is_the_one_gsettings_names_by_default() {
        // gsettings-desktop-schemas 47's `accent-color` defaults to 'blue',
        // which `ACCENT` is the first of the table for.
        assert_eq!(ACCENTS[0].0, "blue");
    }

    #[test]
    fn each_accent_has_a_name_and_a_colour_of_its_own() {
        let mut names: Vec<&str> = ACCENTS.iter().map(|(name, _)| *name).collect();
        let mut colours: Vec<[u8; 3]> = ACCENTS.iter().map(|(_, colour)| *colour).collect();
        names.sort_unstable();
        names.dedup();
        colours.sort_unstable();
        colours.dedup();
        assert_eq!((names.len(), colours.len()), (ACCENTS.len(), ACCENTS.len()));
    }
}
