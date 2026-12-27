// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! An icon looked up by its name, its size, the scale it is drawn at and
//! the text's direction, with the fallbacks GTK 4.18 gives an icon name:
//!
//! 1. **The generic names.** A name's dash-separated generic names follow
//!    it, `-symbolic` kept where the name has it: `go-next-symbolic`, then
//!    `go-symbolic`. Then each name's other style: the full-colour name of
//!    a symbolic one and the symbolic name of a full-colour one, `go-next`
//!    then `go` (GLib's `GThemedIcon` with its default fallbacks,
//!    `g_themed_icon_update_names`).
//! 2. **The direction.** Each name is tried first with the direction's
//!    suffix, `go-next-symbolic-rtl` before `go-next-symbolic` from right
//!    to left, `-ltr` from left to right (GTK's `choose_icon`).
//!
//! GTK's `real_choose_icon` tries the leading symbolic names in every
//! theme before every name in each; with one pack that is the names' own
//! order, which is all the lookup takes.
//!
//! A full-colour icon's picture is chosen by the size in device pixels:
//! the smallest picture at least as large, so that it is drawn at its own
//! size or made smaller, never larger; the largest where none is.

use crate::read::{Entry, Pack, PictureRef, SymbolicRef};

/// The scale a buffer is drawn at, in 120ths, at which a logical pixel is
/// one device pixel (the Wayland protocol `wp_fractional_scale_v1`).
pub const UNSCALED: u32 = 120;

/// The direction text runs in where an icon is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From left to right.
    LeftToRight,
    /// From right to left.
    RightToLeft,
}

impl Direction {
    /// The suffix an icon's name has for this direction alone.
    #[must_use]
    pub fn suffix(self) -> &'static str {
        match self {
            Self::LeftToRight => "-ltr",
            Self::RightToLeft => "-rtl",
        }
    }
}

/// An icon asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'n> {
    /// Its name.
    pub name: &'n str,
    /// The size it is shown at, in logical pixels.
    pub size: u16,
    /// The scale it is drawn at, in 120ths ([`UNSCALED`] for none).
    pub scale: u32,
    /// The direction text runs in where it is shown.
    pub direction: Direction,
}

impl Request<'_> {
    /// The size it is drawn at, in device pixels: its size by its scale,
    /// rounded half away from nought, as a buffer of a fractional scale
    /// is sized.
    #[must_use]
    pub fn device_size(&self) -> u32 {
        let size = (u64::from(self.size) * u64::from(self.scale) + u64::from(UNSCALED / 2))
            / u64::from(UNSCALED);
        u32::try_from(size).unwrap_or(u32::MAX)
    }
}

/// An icon found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found<'a> {
    /// A symbolic icon, drawn from its outlines in the colours of its
    /// layers' roles.
    Symbolic {
        /// The name it was found by: the name asked for, or a fallback.
        name: &'a str,
        /// The icon.
        icon: SymbolicRef<'a>,
    },
    /// A full-colour icon's picture, at the size chosen for the request.
    Picture {
        /// The name it was found by: the name asked for, or a fallback.
        name: &'a str,
        /// The picture.
        picture: PictureRef<'a>,
    },
}

impl<'a> Found<'a> {
    /// The name it was found by.
    #[must_use]
    pub fn name(&self) -> &'a str {
        match self {
            Self::Symbolic { name, .. } | Self::Picture { name, .. } => name,
        }
    }
}

impl<'a> Pack<'a> {
    /// The icon `request` asks for, by its name or the first of its
    /// fallbacks the pack holds, in GTK's order (the module's
    /// documentation); `None` where the pack holds none of them.
    #[must_use]
    pub fn lookup(&self, request: &Request<'_>) -> Option<Found<'a>> {
        let names = directed(&fallbacks(request.name), request.direction);
        names.iter().find_map(|name| {
            let (name, entry) = self.entry(name)?;
            Some(match entry {
                Entry::Symbolic(icon) => Found::Symbolic { name, icon: *icon },
                Entry::Colour(pictures) => Found::Picture {
                    name,
                    picture: chosen(pictures, request.device_size())?,
                },
            })
        })
    }
}

/// `name` and its fallbacks, in GLib's order: the name, its generic names,
/// then the other style of each.
pub(crate) fn fallbacks(name: &str) -> Vec<String> {
    let (stem, symbolic) = match name.strip_suffix("-symbolic") {
        Some(stem) => (stem, true),
        None => (name, false),
    };
    let styled = |stem: &str| {
        if symbolic {
            format!("{stem}-symbolic")
        } else {
            stem.to_owned()
        }
    };
    let mut names = vec![name.to_owned()];
    let mut generic = stem;
    // Each generic name is shorter than the one before, so none is named
    // twice.
    while let Some(dash) = generic.rfind('-') {
        generic = &generic[..dash];
        names.push(styled(generic));
    }
    // Each name's other style, but where it is one of the names already.
    let others: Vec<String> = names
        .iter()
        .map(|held| match held.strip_suffix("-symbolic") {
            Some(stem) => stem.to_owned(),
            None => format!("{held}-symbolic"),
        })
        .filter(|other| !names.contains(other))
        .collect();
    names.extend(others);
    names
}

/// `names` with each one's directed name before it.
fn directed(names: &[String], direction: Direction) -> Vec<String> {
    names
        .iter()
        .flat_map(|name| [format!("{name}{}", direction.suffix()), name.clone()])
        .collect()
}

/// The picture drawn at `device_size`, by the longer of its sides: the
/// smallest at least as large, or the largest; of two as large, the first.
fn chosen<'a>(pictures: &[PictureRef<'a>], device_size: u32) -> Option<PictureRef<'a>> {
    let side = |picture: &&PictureRef<'a>| u32::from(picture.width().max(picture.height()));
    pictures
        .iter()
        .filter(|picture| side(picture) >= device_size)
        .min_by_key(side)
        .or_else(|| pictures.iter().rev().max_by_key(side))
        .copied()
}

#[cfg(test)]
mod tests {
    use super::{Direction, Request, UNSCALED, directed, fallbacks};

    #[test]
    fn a_symbolic_name_falls_back_to_its_generic_names_then_to_the_full_colour_ones() {
        assert_eq!(
            fallbacks("go-next-symbolic"),
            ["go-next-symbolic", "go-symbolic", "go-next", "go"]
        );
        assert_eq!(
            fallbacks("text-x-python"),
            [
                "text-x-python",
                "text-x",
                "text",
                "text-x-python-symbolic",
                "text-x-symbolic",
                "text-symbolic"
            ]
        );
        assert_eq!(fallbacks("folder"), ["folder", "folder-symbolic"]);
    }

    #[test]
    fn a_style_that_is_one_of_the_names_already_is_not_named_again() {
        // `x-symbolic-symbolic`'s generic name is `x-symbolic`, which is
        // its full-colour name too: GLib names it once.
        assert_eq!(
            fallbacks("x-symbolic-symbolic"),
            ["x-symbolic-symbolic", "x-symbolic", "x"]
        );
        assert_eq!(
            fallbacks("a--b"),
            [
                "a--b",
                "a-",
                "a",
                "a--b-symbolic",
                "a--symbolic",
                "a-symbolic"
            ]
        );
    }

    #[test]
    fn each_name_is_tried_with_the_direction_s_suffix_first() {
        let names = ["go-next-symbolic".to_owned(), "go-next".to_owned()];
        assert_eq!(
            directed(&names, Direction::RightToLeft),
            [
                "go-next-symbolic-rtl",
                "go-next-symbolic",
                "go-next-rtl",
                "go-next"
            ]
        );
        assert_eq!(Direction::LeftToRight.suffix(), "-ltr");
    }

    #[test]
    fn the_device_size_is_the_size_by_the_scale_rounded_half_away_from_nought() {
        let request = |size, scale| Request {
            name: "x",
            size,
            scale,
            direction: Direction::LeftToRight,
        };
        assert_eq!(request(16, UNSCALED).device_size(), 16);
        assert_eq!(request(16, 150).device_size(), 20);
        assert_eq!(request(16, 240).device_size(), 32);
        // 16 by 1.03125 is 16.5, rounded up.
        assert_eq!(request(16, 124).device_size(), 17);
        assert_eq!(request(16, 123).device_size(), 16);
        // No size by any scale overflows: the largest is the most a u32
        // holds.
        assert_eq!(request(u16::MAX, u32::MAX).device_size(), u32::MAX);
    }
}
