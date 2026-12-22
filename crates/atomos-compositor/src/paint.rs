// SPDX-License-Identifier: GPL-3.0-or-later

//! One frame of the desktop drawn: the background, then every window's
//! surfaces bottom to top, the popups, the overview's colours, outlines and
//! close buttons, the place a dragged window would go and a capture's
//! flash, and the pointer's image last -- what Mutter's stage paint does,
//! with its cursor drawn by the GPU, before its effects, shadows and damage
//! tracking (`docs/desktop/ports/compositor.md`).

use atomos_graphics::{Colour, Frame, Rect, Size};
use atomos_wayland::geometry::{Logical, Rectangle};

use crate::desktop::{Desktop, Drawn};

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background.
pub const BACKGROUND: Colour = Colour {
    red: 36.0 / 255.0,
    green: 31.0 / 255.0,
    blue: 49.0 / 255.0,
    alpha: 1.0,
};

/// Draws `desktop` on `frame`, an output of `size`, all of it: the scene,
/// a capture's flash over it where one shows, and the pointer.
pub fn paint(desktop: &Desktop, frame: &mut Frame<'_>, size: Size) {
    scene(desktop, frame, size);
    if let Some((area, colour)) = desktop.flash() {
        frame.fill(area, colour, &[area]);
    }
    cursor(desktop, frame, size);
}

/// Draws the background and every window's surfaces of `desktop` on
/// `frame`, an output of `size`: what a frame shows but the pointer and
/// the compositor's own indicators, and what a capture takes
/// ([`crate::capture`]).
pub fn scene(desktop: &Desktop, frame: &mut Frame<'_>, size: Size) {
    let whole = [Rect::of(size)];
    frame.clear(BACKGROUND, &whole);
    for drawn in desktop.visible() {
        match drawn {
            Drawn::Texture {
                texture,
                source,
                place,
                shown,
                alpha,
            } => frame.draw(texture, source, rect(place), alpha, &[rect(shown)]),
            Drawn::Fill {
                rect: place,
                colour,
            } => frame.fill(rect(place), colour, &whole),
        }
    }
}

/// Draws the pointer's image of `desktop`, where it shows one, on `frame`,
/// an output of `size`.
pub fn cursor(desktop: &Desktop, frame: &mut Frame<'_>, size: Size) {
    if let Some((texture, place)) = desktop.cursor() {
        let whole = [Rect::of(size)];
        frame.draw(texture, Rect::of(texture.size()), rect(place), 1.0, &whole);
    }
}

/// A logical rectangle in the output's pixels, at scale 1.
fn rect(place: Rectangle<Logical>) -> Rect {
    Rect {
        x: place.location.x,
        y: place.location.y,
        width: u32::try_from(place.size.width).unwrap_or_default(),
        height: u32::try_from(place.size.height).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::rect;

    #[test]
    fn a_place_becomes_the_same_rectangle_of_pixels() {
        let place = Rectangle::new(Point::new(-3, 4), Size::new(10, 20));
        let drawn = rect(place);
        assert_eq!(
            (drawn.x, drawn.y, drawn.width, drawn.height),
            (-3, 4, 10, 20)
        );
        let negative = rect(Rectangle::new(Point::new(0, 0), Size::new(-1, 5)));
        assert_eq!(negative.width, 0);
    }
}
