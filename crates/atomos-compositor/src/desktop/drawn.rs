// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! How a tree of a client's surfaces is drawn ([`Desktop::drawn_tree`]):
//! each surface the caller keeps, by its pixels -- the part of it its
//! viewport shows, what of it its client said is opaque, its motion and
//! its alpha -- placed from the tree's window geometry, or scaled into a
//! slot of the overview, and shown inside a clip ([`TreeDrawn`]).

use atomos_graphics::Rect;
use atomos_wayland::alpha_modifier;
use atomos_wayland::compositor::{surface_tree, with_state};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::viewporter;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::Resource as _;

use super::overview::scaled;
use super::seen::Pixels;
use super::{Desktop, Drawn};
use crate::scene::Opaque;

/// How a tree is drawn ([`Desktop::drawn_tree`]).
#[derive(Debug, Clone, Copy)]
pub(super) struct TreeDrawn {
    /// The clip it is shown inside, on the output; the whole output where
    /// none.
    pub(super) clip: Option<Rectangle<Logical>>,
    /// The slot its window geometry is scaled into; none where it is drawn
    /// at its own size.
    pub(super) into: Option<Rectangle<Logical>>,
    /// The output it is drawn on.
    pub(super) output: Rectangle<Logical>,
    /// Its alpha.
    pub(super) alpha: f32,
}

impl TreeDrawn {
    /// Drawn whole on `output`, at its own size and opaque as its client
    /// drew it.
    pub(super) const fn whole(output: Rectangle<Logical>) -> Self {
        Self {
            clip: None,
            into: None,
            output,
            alpha: 1.0,
        }
    }
}

impl Desktop {
    /// The pixels of the surfaces of `root`'s tree that `kept` keeps, as `P`
    /// finds them ([`Pixels`]: the texture a frame draws, or the buffer
    /// committed), its window geometry's corner at `at`, drawn as `drawn`
    /// says: shown inside its clip on its output, scaled so that the window
    /// geometry fills its slot where there is one, at its alpha.
    pub(super) fn drawn_tree<'a, P: Pixels<'a> + 'a>(
        &'a self,
        root: &WlSurface,
        at: Point<Logical>,
        drawn: TreeDrawn,
        kept: fn(&WlSurface) -> bool,
    ) -> Vec<Drawn<'a, P>> {
        let TreeDrawn {
            clip,
            into,
            output,
            alpha,
        } = drawn;
        // A clip off the output shows nothing: drawn into no room.
        let shown = clip
            .map_or(Some(output), |clip| clip.intersection(output))
            .unwrap_or_default();
        let geometry = self.geometry(root);
        let origin = Point::<Logical>::new(
            at.x.saturating_sub(geometry.location.x),
            at.y.saturating_sub(geometry.location.y),
        );
        let window = Rectangle::new(at, geometry.size);
        surface_tree(root)
            .into_iter()
            .filter(|(surface, _)| kept(surface))
            .filter_map(|(surface, offset)| {
                let (texture, size) = self.measured::<P>(&surface)?;
                // Its motion and those of the layers above it, at the frame's
                // time, and the factor its client set (`alpha_modifier`).
                let moved = self.motion_effect(&surface);
                let multiplier = with_state(&surface, |state| state.alpha_multiplier)
                    .unwrap_or(alpha_modifier::OPAQUE);
                let natural = Rectangle::new(origin.offset(offset).offset(moved.offset), size);
                // A window in the overview is drawn scaled into its slot,
                // each of its surfaces resampled anyway: placed as a region,
                // its edges where its slot's outline has them.
                let (anchor, place) = into.map_or((Some(origin), natural), |into| {
                    (None, scaled(natural, window, into))
                });
                let factor = moved.factor(multiplier);
                Some(Drawn::Texture {
                    texture,
                    source: self.source_of(&surface, texture.size()),
                    anchor,
                    place,
                    shown,
                    alpha: alpha * factor,
                    opaque: self.opaque_of(&surface, size),
                    surface: Some(surface.id()),
                })
            })
            .collect()
    }

    /// What of `surface`, drawn at `size`, its client said is opaque.
    fn opaque_of(&self, surface: &WlSurface, size: Size<Logical>) -> Opaque<'_> {
        let length = |value: i32| u32::try_from(value).unwrap_or_default();
        self.contents
            .get(&surface.id())
            .map_or(Opaque::NONE, |content| Opaque {
                region: &content.opaque,
                size: atomos_graphics::Size {
                    width: length(size.width),
                    height: length(size.height),
                },
            })
    }

    /// The part of `surface`'s pixels shown, of a texture or a buffer of
    /// `size`: the viewport's source, at the buffer's scale, where the
    /// client cropped it; all of it otherwise.
    fn source_of(&self, surface: &WlSurface, size: atomos_graphics::Size) -> Rect {
        let whole = Rect::of(size);
        let scale = self
            .contents
            .get(&surface.id())
            .map_or(1, |content| i64::from(content.scale.max(1)));
        let Some(source) = with_state(surface, |state| state.viewport.source).flatten() else {
            return whole;
        };
        let one = i64::from(viewporter::FIXED_ONE);
        let pixels = |value: i32| i64::from(value) * scale;
        let x = pixels(source.x) / one;
        let y = pixels(source.y) / one;
        // A source's numbers are never negative (wp_viewport.bad_value):
        // its far edges rounded up, its near ones down.
        let ceiling = |value: i64| (value + one - 1) / one;
        let right = ceiling(pixels(source.x) + pixels(source.width));
        let bottom = ceiling(pixels(source.y) + pixels(source.height));
        let clamp =
            |value: i64, most: u32| u32::try_from(value.clamp(0, i64::from(most))).unwrap_or(0);
        let (x, y) = (clamp(x, whole.width), clamp(y, whole.height));
        Rect {
            x: i32::try_from(x).unwrap_or(0),
            y: i32::try_from(y).unwrap_or(0),
            width: clamp(right, whole.width).saturating_sub(x),
            height: clamp(bottom, whole.height).saturating_sub(y),
        }
    }
}
