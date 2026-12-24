// SPDX-License-Identifier: GPL-3.0-or-later

//! One frame of the desktop as the scene's elements: every window's
//! surfaces bottom to top, the popups, the overview's colours, outlines and
//! close buttons, the place a dragged window would go and a capture's
//! flash, and the pointer's image last -- what Mutter's stage paints, with
//! its cursor drawn by the GPU -- over the background. What of them a frame
//! draws is the scene's to find ([`crate::scene`]): only what changed since
//! the frame its buffer holds, and nothing hidden under an opaque window. A
//! capture draws the same elements but the flash, whole
//! ([`crate::capture`]). Effects and shadows come with the shell
//! (`docs/desktop/ports/compositor.md`).

use atomos_graphics::{Colour, Rect, Size};
use atomos_wayland::geometry::{Logical, Point, Rectangle};

use crate::desktop::{Desktop, Drawn};
use crate::scene::{Content, Element, Opaque};

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background
/// ([`atomos_palette::BACKGROUND`]).
pub const BACKGROUND: Colour = Colour::opaque(atomos_palette::BACKGROUND);

/// The elements of `area` of `desktop`'s logical space on an output of
/// `size` -- whose top left corner `area`'s is -- bottom to top: its
/// windows, a capture's flash over them where one shows, and the pointer.
#[must_use]
pub fn elements(desktop: &Desktop, size: Size, area: Rectangle<Logical>) -> Vec<Element<'_>> {
    let mut elements = windows(desktop, size, area);
    if let Some((flashed, colour)) = desktop.flash() {
        elements.push(fill(
            shifted(flashed, area.location),
            colour,
            Rect::of(size),
        ));
    }
    elements.extend(cursor(desktop, size, area));
    elements
}

/// The elements of every window's surfaces of `desktop` on `area` of its
/// logical space, an output of `size`, bottom to top, with the overview's
/// colours and the place a dragged window would go: what a frame shows but
/// the pointer and the compositor's own indicators, and what a capture
/// takes ([`crate::capture`]).
#[must_use]
pub fn windows(desktop: &Desktop, size: Size, area: Rectangle<Logical>) -> Vec<Element<'_>> {
    desktop
        .visible(area)
        .map(|drawn| element(&drawn, size, area.location))
        .collect()
}

/// `drawn`, of the logical space, as the element of the output of `size`
/// whose top left corner is `origin`.
#[must_use]
pub fn element<'a>(drawn: &Drawn<'a>, size: Size, origin: Point<Logical>) -> Element<'a> {
    match *drawn {
        Drawn::Texture {
            texture,
            source,
            place,
            shown,
            alpha,
            opaque,
            ..
        } => Element {
            content: Content::Texture { texture, source },
            destination: rect(place, origin),
            clip: rect(shown, origin),
            alpha,
            opaque,
        },
        Drawn::Fill {
            rect: place,
            colour,
        } => fill(rect(place, origin), colour, Rect::of(size)),
    }
}

/// The element of the pointer's image of `desktop`, where it shows one, on
/// `area` of its logical space, an output of `size`.
#[must_use]
pub fn cursor(desktop: &Desktop, size: Size, area: Rectangle<Logical>) -> Option<Element<'_>> {
    let (texture, place) = desktop.cursor()?;
    Some(Element {
        content: Content::Texture {
            texture,
            source: Rect::of(texture.size()),
        },
        destination: rect(place, area.location),
        clip: Rect::of(size),
        alpha: 1.0,
        opaque: Opaque::NONE,
    })
}

/// `colour` filling `destination`, shown inside `clip`.
const fn fill<'a>(destination: Rect, colour: Colour, clip: Rect) -> Element<'a> {
    Element {
        content: Content::Fill(colour),
        destination,
        clip,
        alpha: 1.0,
        opaque: Opaque::NONE,
    }
}

/// A rectangle of the logical space's pixels -- a capture's, whose
/// picture's corner is the space's -- in the pixels of the output whose
/// top left corner is `origin`.
const fn shifted(rect: Rect, origin: Point<Logical>) -> Rect {
    Rect {
        x: rect.x.saturating_sub(origin.x),
        y: rect.y.saturating_sub(origin.y),
        ..rect
    }
}

/// A logical rectangle in the pixels of the output whose top left corner
/// is `origin`, at scale 1.
fn rect(place: Rectangle<Logical>, origin: Point<Logical>) -> Rect {
    Rect {
        x: place.location.x.saturating_sub(origin.x),
        y: place.location.y.saturating_sub(origin.y),
        width: u32::try_from(place.size.width).unwrap_or_default(),
        height: u32::try_from(place.size.height).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_graphics::Rect;
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{rect, shifted};

    #[test]
    fn a_place_becomes_the_same_rectangle_of_pixels() {
        let place = Rectangle::new(Point::new(-3, 4), Size::new(10, 20));
        let drawn = rect(place, Point::default());
        assert_eq!(
            (drawn.x, drawn.y, drawn.width, drawn.height),
            (-3, 4, 10, 20)
        );
        let negative = rect(
            Rectangle::new(Point::new(0, 0), Size::new(-1, 5)),
            Point::default(),
        );
        assert_eq!(negative.width, 0);
    }

    #[test]
    fn a_place_on_a_second_output_is_drawn_from_that_output_s_corner() {
        let place = Rectangle::new(Point::new(1930, 15), Size::new(10, 20));
        let drawn = rect(place, Point::new(1920, 0));
        assert_eq!((drawn.x, drawn.y), (10, 15));
    }

    #[test]
    fn a_flash_of_the_space_is_drawn_from_each_output_s_corner() {
        let flashed = Rect {
            x: 1930,
            y: 15,
            width: 40,
            height: 30,
        };
        let on_second = shifted(flashed, Point::new(1920, 0));
        assert_eq!(
            (on_second.x, on_second.y, on_second.width, on_second.height),
            (10, 15, 40, 30)
        );
        let on_primary = shifted(flashed, Point::default());
        assert_eq!((on_primary.x, on_primary.y), (1930, 15));
    }
}
