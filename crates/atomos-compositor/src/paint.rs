// SPDX-License-Identifier: GPL-3.0-or-later

//! One frame of the desktop as the scene's elements: every window's
//! surfaces bottom to top, the popups, the overview's colours, borders and
//! close buttons, the place a dragged window would go and a capture's
//! flash, and the pointer's image last -- what Mutter's stage paints, with
//! its cursor drawn by the GPU where no cursor plane shows it -- over the
//! background. What of them a frame draws is the scene's to find
//! ([`crate::scene`]): only what changed since the frame its buffer holds,
//! and nothing hidden under an opaque window. A capture draws the same
//! elements but the flash, the handover frame and every surface of a
//! trusted role, whole ([`crate::capture::elements`]). Over all of it, where
//! it covers anything, the handover frame (decision 0269): black, and the
//! firmware's logo where the firmware drew it, each at the share it covers,
//! so that the frame and the content cross-fade. Effects and shadows come
//! with the shell (`docs/desktop/ports/compositor.md`).
//!
//! **The one place a scale is applied.** The desktop places everything in
//! the logical space; a [`View`] -- an output's corner in that space, its
//! scale and its size in pixels -- maps it onto the output's pixels, here
//! and nowhere else, as Smithay's render elements take their output's
//! scale (`backend/renderer/element/surface.rs`, main, 2026-12-23):
//!
//! - A surface's tree is anchored at a whole pixel -- its root's corner,
//!   rounded to the nearest -- and each edge of each of its surfaces lies at
//!   the anchor plus its offset from it at the scale, rounded to the
//!   nearest ([`View::placed`]), as Smithay rounds a tree's location
//!   (`to_physical_precise_round`) and then the far edges of each element
//!   (`WaylandSurfaceRenderElement::geometry`). A root surface drawn at the
//!   scale it is told -- `wp_fractional_scale_v1`, a buffer of its logical
//!   size at that scale, rounded, shown through `wp_viewport` -- so lands
//!   pixel for pixel wherever it is, and so does a subsurface whose offset
//!   is a whole number of pixels at the scale; another subsurface may be
//!   stretched by a pixel, as in Smithay. Subsurfaces stay joined.
//! - A region -- a clip, a colour, a capture's flash, and a surface that is
//!   resampled anyway, a window in the overview or a close button -- has
//!   each edge rounded to the nearest pixel ([`View::region`]), so that two
//!   regions that touch in the logical space touch on the output, and an
//!   output's own area is its pixels exactly.
//! - The pointer's image of the theme is the theme's size nearest the
//!   output's scale, brought to the size the scale asks of the cursor's 24
//!   logical pixels where the theme has none of it ([`crate::cursor`]),
//!   with its hotspot on the pixel the pointer is in; a client's cursor
//!   surface has its corner on the pixel its corner is in, and its size at
//!   the scale. A head's cursor plane shows the same pixels at the same
//!   place ([`cursor_on`], [`crate::kms::cursor`]): the pointer never
//!   jumps or changes its size between the plane and the frames.
//!
//! **Mutter and `KWin`, read on their main branches (2026-12-23).**
//! `KWin` places as Smithay does: its item renderer moves each item by its
//! logical position at the output's scale rounded to whole pixels
//! (`ItemRendererOpenGL::createRenderNode`,
//! `roundVector(logicalPosition * scale)`), a child from its parent's
//! rounded corner, its viewport is
//! the output's logical rectangle at the scale, rounded
//! (`RenderViewport`, `renderRect.scaled(scale).rounded()`), and a
//! rectangle snaps each of its corners to the pixel grid
//! (`snapToPixels`, `core/pixelgrid.h`) -- the anchor rule and the region
//! rule here. Mutter paints the logical stage through each view's scale
//! (`clutter_stage_view_get_scale`) without rounding a surface's place,
//! and its `MetaShapedTexture` samples the nearest texel only where the
//! paint lands untransformed on the pixel grid
//! (`meta_actor_painting_untransformed`), linearly otherwise. atomos
//! departs from Mutter where Smithay and `KWin` agree: a surface's corner is
//! always on the grid, so a surface drawn at its scale needs no filter's
//! choice; one drawn at another scale is sampled linearly, as Mutter's
//! otherwise is.
//!
//! Every chosen scale divides its mode into whole logical pixels
//! (`atomos_monitor::choose_scale`), so an output's logical area maps onto
//! its panel without a remainder.

use atomos_display_scale::Scale;
use atomos_graphics::{Colour, Rect, Size, Texture};
use atomos_wayland::geometry::{Logical, Physical, Point, Rectangle};
use atomos_wayland::output;

use crate::cursor;
use crate::desktop::handover::Cover;
use crate::desktop::{Cursor, Desktop, Drawn, translucent};
use crate::kms::scanout::Kind;
use crate::scene::{Content, Element, Opaque};

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background
/// ([`atomos_palette::BACKGROUND`]).
pub const BACKGROUND: Colour = Colour::opaque(atomos_palette::BACKGROUND);

/// An output as a frame draws it: where its top left corner lies in the
/// logical space, the scale it shows that space at, and its size in its
/// own pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    /// Its top left corner in the logical space.
    pub origin: Point<Logical>,
    /// Its scale.
    pub scale: Scale,
    /// Its size in pixels.
    pub size: Size,
}

impl View {
    /// The view of an output whose state is `state`: its mode's pixels.
    #[must_use]
    pub fn of(state: &output::State) -> Self {
        let pixels = |length: i32| u32::try_from(length).unwrap_or_default();
        let mode = state.transform.size(state.mode.size);
        Self {
            origin: state.location,
            scale: state.scale,
            size: Size {
                width: pixels(mode.width),
                height: pixels(mode.height),
            },
        }
    }

    /// The area of the logical space it shows.
    #[must_use]
    pub fn area(&self) -> Rectangle<Logical> {
        let length = |pixels: u32| i32::try_from(pixels).unwrap_or(i32::MAX);
        Rectangle::new(
            self.origin,
            atomos_wayland::geometry::Size::<Physical>::new(
                length(self.size.width),
                length(self.size.height),
            )
            .to_logical(self.scale),
        )
    }

    /// Where a logical coordinate `along` an axis whose origin is `origin`
    /// lies in the output's pixels, rounded to the nearest.
    fn pixel(&self, along: i32, origin: i32) -> i64 {
        i64::from(self.scale.physical(along.saturating_sub(origin)))
    }

    /// A region of the logical space in the output's pixels: each edge
    /// rounded to the nearest.
    #[must_use]
    pub fn region(&self, region: Rectangle<Logical>) -> Rect {
        let (x, y) = (region.location.x, region.location.y);
        let left = self.pixel(x, self.origin.x);
        let top = self.pixel(y, self.origin.y);
        let right = self.pixel(x.saturating_add(region.size.width.max(0)), self.origin.x);
        let bottom = self.pixel(y.saturating_add(region.size.height.max(0)), self.origin.y);
        spanned(left, top, right, bottom)
    }

    /// `place`, a surface of a tree anchored at `anchor`, in the output's
    /// pixels: the anchor rounded to the nearest pixel, and each edge of
    /// `place` at its offset from the anchor at the scale, rounded to the
    /// nearest.
    #[must_use]
    pub fn placed(&self, anchor: Point<Logical>, place: Rectangle<Logical>) -> Rect {
        let across = self.pixel(anchor.x, self.origin.x);
        let down = self.pixel(anchor.y, self.origin.y);
        let (x, y) = (place.location.x, place.location.y);
        let left = across + self.pixel(x, anchor.x);
        let top = down + self.pixel(y, anchor.y);
        let right = across + self.pixel(x.saturating_add(place.size.width.max(0)), anchor.x);
        let bottom = down + self.pixel(y.saturating_add(place.size.height.max(0)), anchor.y);
        spanned(left, top, right, bottom)
    }

    /// The pixel a point `at` of the logical space is in, `along` an axis
    /// whose origin is `origin`: towards minus infinity.
    fn floored(&self, at: f64, origin: i32) -> i64 {
        let scaled = (at - f64::from(origin)) * f64::from(self.scale.in_120ths()) / 120.0;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a pointer held to the outputs, floored, is a pixel well within i64"
        )]
        let pixel = scaled.floor() as i64;
        pixel
    }
}

/// The rectangle from `left`, `top` to `right`, `bottom`, held to what a
/// [`Rect`] says.
fn spanned(left: i64, top: i64, right: i64, bottom: i64) -> Rect {
    let edge =
        |value: i64| i32::try_from(value).unwrap_or(if value < 0 { i32::MIN } else { i32::MAX });
    let length = |from: i64, to: i64| u32::try_from(to.saturating_sub(from)).unwrap_or_default();
    Rect {
        x: edge(left),
        y: edge(top),
        width: length(left, right),
        height: length(top, bottom),
    }
}

/// The mark every output shows while a screen cast runs (rulebook R22.37:
/// every capture shows its indicator): a square of [`CAST_MARK`] logical
/// pixels of libadwaita's red, [`CAST_MARK`] from the output's top right
/// corner, above every window, as no program can draw over it.
pub const CAST_MARK: i32 = 8;

/// The colour of the mark a screen cast shows.
pub const CAST_MARK_COLOUR: Colour = Colour::opaque(atomos_palette::CASTING);

/// The elements of `desktop` on `view`, bottom to top: its windows, a
/// capture's flash over them where one shows, the mark of a screen cast
/// while one runs, the pointer where the view's head's cursor plane does
/// not show it, and the handover frame over all of it where it covers
/// anything.
#[must_use]
pub fn elements<'a>(desktop: &'a Desktop, view: &View) -> Vec<Element<'a>> {
    elements_of(desktop, view, None)
}

/// The elements of `desktop` on `view`, as [`elements`] has them, and
/// what each is to direct scanout, in the same places
/// ([`crate::kms::scanout::Kind`]).
#[must_use]
pub fn elements_and_kinds<'a>(desktop: &'a Desktop, view: &View) -> (Vec<Element<'a>>, Vec<Kind>) {
    let mut kinds = Vec::new();
    let elements = elements_of(desktop, view, Some(&mut kinds));
    (elements, kinds)
}

/// The elements of `desktop` on `view`, as [`elements`] has them, each's
/// kind pushed onto `kinds` where they are asked for.
fn elements_of<'a>(
    desktop: &'a Desktop,
    view: &View,
    mut kinds: Option<&mut Vec<Kind>>,
) -> Vec<Element<'a>> {
    let mut elements = Vec::new();
    let mut push = |element: Element<'a>, kind: Kind| {
        elements.push(element);
        if let Some(kinds) = kinds.as_deref_mut() {
            kinds.push(kind);
        }
    };
    for drawn in desktop.visible(view.area()) {
        push(element(&drawn, view), desktop.scanout_kind(&drawn));
    }
    if let Some((flashed, colour)) = desktop.flash() {
        push(
            fill(view.region(flashed), colour, Rect::of(view.size)),
            Kind::Own,
        );
    }
    if desktop.casts().next().is_some() {
        let area = view.area();
        let mark = Rectangle::new(
            Point::new(
                area.location.x + area.size.width - 2 * CAST_MARK,
                area.location.y + CAST_MARK,
            ),
            atomos_wayland::geometry::Size::new(CAST_MARK, CAST_MARK),
        );
        push(
            fill(view.region(mark), CAST_MARK_COLOUR, Rect::of(view.size)),
            Kind::Own,
        );
    }
    if !desktop.is_cursor_on_plane_of(view.origin)
        && let Some(pointer) = cursor(desktop, view)
    {
        push(pointer, Kind::Pointer);
    }
    if let Some(cover) = desktop.handover_frame() {
        for covering in handover(&cover, view) {
            push(covering, Kind::Own);
        }
    }
    elements
}

/// The black of the handover frame.
pub const HANDOVER_BLACK: Colour = Colour {
    red: 0.0,
    green: 0.0,
    blue: 0.0,
    alpha: 1.0,
};

/// The elements of `cover` on `view`: black at the share it covers
/// everywhere but where the logo goes, and the logo, where `view` is the
/// output it is on, at the same share -- a picture in pixels, drawn pixel
/// for pixel where the firmware drew it, at any scale. Each pixel is the
/// content and the handover frame mixed once, never darkened twice:
/// nothing black is drawn under the logo. Covering all, the black is
/// opaque, and what it hides is not drawn.
fn handover<'a>(cover: &Cover<'a>, view: &View) -> Vec<Element<'a>> {
    let whole = Rect::of(view.size);
    let black = translucent(HANDOVER_BLACK, cover.coverage);
    let logo = cover
        .logo
        .filter(|logo| logo.output == view.origin)
        .map(|logo| (logo.texture, logo.place));
    let bands = logo.map_or_else(|| vec![whole], |(_, place)| around(whole, place));
    let mut elements: Vec<Element<'a>> = bands
        .into_iter()
        .map(|band| fill(band, black, whole))
        .collect();
    if let Some((texture, place)) = logo {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a share between 0 and 1, a channel's precision is enough"
        )]
        let alpha = cover.coverage.clamp(0.0, 1.0) as f32;
        elements.push(Element {
            content: Content::Texture {
                texture,
                source: Rect::of(texture.size()),
            },
            destination: place,
            clip: whole,
            alpha,
            opaque: Opaque::NONE,
        });
    }
    elements
}

/// The parts of `whole` outside `inner`: the bands above and below it, and
/// those beside it, none empty -- what of `whole` the logo leaves.
fn around(whole: Rect, inner: Rect) -> Vec<Rect> {
    let (end_x, end_y) = (width(whole), height(whole));
    let (top, bottom) = (
        inner.y.clamp(0, end_y),
        inner.y.saturating_add(height(inner)).clamp(0, end_y),
    );
    let (left, right) = (
        inner.x.clamp(0, end_x),
        inner.x.saturating_add(width(inner)).clamp(0, end_x),
    );
    let band = |x: i32, y: i32, to_x: i32, to_y: i32| Rect {
        x,
        y,
        width: u32::try_from(to_x - x).unwrap_or_default(),
        height: u32::try_from(to_y - y).unwrap_or_default(),
    };
    [
        band(0, 0, end_x, top),
        band(0, bottom, end_x, end_y),
        band(0, top, left, bottom),
        band(right, top, end_x, bottom),
    ]
    .into_iter()
    .filter(|band| band.width > 0 && band.height > 0)
    .collect()
}

/// A rectangle's width, as a coordinate.
fn width(rect: Rect) -> i32 {
    i32::try_from(rect.width).unwrap_or(i32::MAX)
}

/// A rectangle's height, as a coordinate.
fn height(rect: Rect) -> i32 {
    i32::try_from(rect.height).unwrap_or(i32::MAX)
}

/// The elements of every window's surfaces of `desktop` on `view`, bottom
/// to top, with the overview's colours and the place a dragged window
/// would go: what a frame shows but the pointer and the compositor's own
/// indicators. A capture takes the same but what it leaves out
/// ([`crate::capture::elements`]).
#[must_use]
pub fn windows<'a>(desktop: &'a Desktop, view: &View) -> Vec<Element<'a>> {
    desktop
        .visible(view.area())
        .map(|drawn| element(&drawn, view))
        .collect()
}

/// `drawn`, of the logical space, as the element of `view`.
#[must_use]
pub fn element<'a>(drawn: &Drawn<'a>, view: &View) -> Element<'a> {
    let (destination, clip) = place_on(drawn, view);
    match *drawn {
        Drawn::Texture {
            texture,
            source,
            alpha,
            opaque,
            ..
        } => Element {
            content: Content::Texture { texture, source },
            destination,
            clip,
            alpha,
            opaque,
        },
        Drawn::Fill { colour, .. } => fill(destination, colour, clip),
    }
}

/// Where `drawn`, of the logical space, lies on `view`, whatever it is
/// drawn from: where it is drawn and the part of the output it may show
/// on, in the view's pixels -- a tree's surface anchored at its root's
/// pixel, a region's edges each rounded to the nearest, a colour shown
/// anywhere on the output. The place [`element`] draws it at, and what is
/// seen of it is reckoned at before its buffer is read
/// (`crate::desktop`'s `seen`).
#[must_use]
pub fn place_on<P>(drawn: &Drawn<'_, P>, view: &View) -> (Rect, Rect) {
    match drawn {
        Drawn::Texture {
            anchor,
            place,
            shown,
            ..
        } => (
            anchor.map_or_else(|| view.region(*place), |anchor| view.placed(anchor, *place)),
            view.region(*shown),
        ),
        Drawn::Fill { rect, .. } => (view.region(*rect), Rect::of(view.size)),
    }
}

/// The pointer's image as an output shows it: its texture, where it lies
/// in the output's pixels, and its hotspot -- the pixel the pointer is in
/// -- within it. One rule for a frame and a cursor plane ([`cursor_on`]).
#[derive(Debug, Clone, Copy)]
pub struct CursorOn<'a> {
    /// Its pixels.
    pub texture: &'a Texture,
    /// Where it lies in the output's pixels, and its size there.
    pub destination: Rect,
    /// The pixel of it the pointer points with.
    pub hotspot: (i32, i32),
}

/// What the pointer `shown` -- at `pointer` in the logical space -- is on
/// `view`: the theme's image brought to the size the view's scale asks
/// ([`crate::cursor::scaled`]) with its hotspot on the pixel the pointer
/// is in; a client's surface with its corner on the pixel its corner is
/// in, at its logical size at the scale.
#[must_use]
pub fn cursor_on<'a>(shown: Cursor<'a>, pointer: (f64, f64), view: &View) -> CursorOn<'a> {
    let point = (
        view.floored(pointer.0, view.origin.x),
        view.floored(pointer.1, view.origin.y),
    );
    let (texture, left, top, width, height) = match shown {
        Cursor::Theme {
            texture,
            at,
            hotspot,
            nominal,
        } => {
            let size = texture.size();
            let length = |pixels: u32| i64::from(cursor::scaled(pixels, nominal, view.scale));
            let left = view.floored(at.0, view.origin.x) - length(hotspot.0);
            let top = view.floored(at.1, view.origin.y) - length(hotspot.1);
            (texture, left, top, length(size.width), length(size.height))
        }
        Cursor::Surface {
            texture,
            corner,
            size,
        } => (
            texture,
            view.floored(corner.0, view.origin.x),
            view.floored(corner.1, view.origin.y),
            i64::from(view.scale.physical(size.width.max(0))),
            i64::from(view.scale.physical(size.height.max(0))),
        ),
    };
    let destination = spanned(left, top, left + width, top + height);
    let within = |offset: i64| i32::try_from(offset.max(0)).unwrap_or(i32::MAX);
    CursorOn {
        texture,
        destination,
        hotspot: (within(point.0 - left), within(point.1 - top)),
    }
}

/// The element of the pointer's image of `desktop` on `view`, where it
/// shows one.
#[must_use]
pub fn cursor<'a>(desktop: &'a Desktop, view: &View) -> Option<Element<'a>> {
    Some(pointer(
        desktop.cursor(view.scale)?,
        desktop.pointer_position(),
        view,
    ))
}

/// The element of the pointer `shown` at `position` in the logical space,
/// on `view`: its image where [`cursor_on`] puts it.
#[must_use]
pub fn pointer<'a>(shown: Cursor<'a>, position: (f64, f64), view: &View) -> Element<'a> {
    let on = cursor_on(shown, position, view);
    Element {
        content: Content::Texture {
            texture: on.texture,
            source: Rect::of(on.texture.size()),
        },
        destination: on.destination,
        clip: Rect::of(view.size),
        alpha: 1.0,
        opaque: Opaque::NONE,
    }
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

#[cfg(test)]
mod tests {
    use atomos_display_scale::Scale;
    use atomos_graphics::{Rect, Size};
    use atomos_monitor::choose_scale;
    use atomos_wayland::geometry::{Logical, Physical, Point, Rectangle};
    use atomos_wayland::output::{Mode, State};
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{View, around};

    fn scale(value: u32) -> Scale {
        Scale::from_120ths(value).expect("a scale")
    }

    fn logical(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(
            Point::new(x, y),
            atomos_wayland::geometry::Size::new(width, height),
        )
    }

    fn view(origin: Point<Logical>, value: u32, width: u32, height: u32) -> View {
        View {
            origin,
            scale: scale(value),
            size: Size { width, height },
        }
    }

    const fn gcd(one: u32, other: u32) -> u32 {
        if other == 0 {
            one
        } else {
            gcd(other, one % other)
        }
    }

    fn edges(rect: Rect) -> (i32, i32, i64, i64) {
        (
            rect.x,
            rect.y,
            i64::from(rect.x) + i64::from(rect.width),
            i64::from(rect.y) + i64::from(rect.height),
        )
    }

    #[test]
    fn at_scale_one_a_place_is_the_same_rectangle_of_pixels() {
        let one = view(Point::default(), 120, 1920, 1080);
        let place = logical(-3, 4, 10, 20);
        let drawn = one.placed(place.location, place);
        assert_eq!(
            (drawn.x, drawn.y, drawn.width, drawn.height),
            (-3, 4, 10, 20)
        );
        assert_eq!(one.region(place), drawn);
        // A negative size is nothing.
        assert_eq!(one.region(logical(0, 0, -1, 5)).width, 0);
    }

    #[test]
    fn a_place_on_a_second_output_is_drawn_from_that_output_s_corner() {
        let second = view(Point::new(1920, 0), 120, 1280, 1024);
        let drawn = second.region(logical(1930, 15, 10, 20));
        assert_eq!((drawn.x, drawn.y), (10, 15));
        // At 2, from its corner, twice as far.
        let dense = view(Point::new(1920, 0), 240, 2560, 1600);
        let drawn = dense.region(logical(1930, 15, 10, 20));
        assert_eq!(
            (drawn.x, drawn.y, drawn.width, drawn.height),
            (20, 30, 20, 40)
        );
    }

    #[test]
    fn a_view_of_an_output_shows_its_mode_at_its_scale() {
        let state = State {
            mode: Mode {
                size: atomos_wayland::geometry::Size::<Physical>::new(2560, 1600),
                refresh: 60_000,
            },
            transform: atomos_wayland::geometry::Transform::Normal,
            scale: scale(200),
            location: Point::new(1600, 0),
        };
        let shown = View::of(&state);
        assert_eq!(
            shown.size,
            Size {
                width: 2560,
                height: 1600
            }
        );
        assert_eq!(shown.area(), logical(1600, 0, 1536, 960));
        assert_eq!(shown.region(shown.area()), Rect::of(shown.size));
    }

    #[test]
    fn a_tree_is_anchored_at_a_whole_pixel_and_its_surfaces_at_their_offsets() {
        // Requirement: a surface drawn at its output's scale lands pixel for
        // pixel (wp_fractional_scale_v1: a buffer of its logical size at the
        // scale, rounded). Technique: boundary values of the rounding at
        // 1.25 -- an anchor at a quarter, a half and three quarters of a
        // pixel. Oracle: Smithay's rule, the anchor rounded and each edge at
        // its offset from it, rounded.
        let quarter = view(Point::default(), 150, 2000, 1250);
        // An anchor at 1 is 1.25 pixels: anchored at 1; a window of 101
        // logical pixels is 126.25, its buffer 126.
        let window = quarter.placed(Point::new(1, 1), logical(1, 1, 101, 101));
        assert_eq!((window.x, window.width), (1, 126));
        // At 2 (2.5 pixels, rounded up to 3), the same width.
        assert_eq!(
            quarter.placed(Point::new(2, 2), logical(2, 2, 101, 101)).x,
            3
        );
        assert_eq!(
            quarter
                .placed(Point::new(2, 2), logical(2, 2, 101, 101))
                .width,
            126
        );
        // A subsurface 3 logical pixels in: 3.75 from the anchor, 4 pixels;
        // its far edge at 3 + 10 = 13, 16.25, 16: 12 pixels wide.
        let child = quarter.placed(Point::new(1, 1), logical(4, 4, 10, 10));
        assert_eq!((child.x, child.width), (1 + 4, 12));
        // Joined to the window's edge where it meets it.
        let edge = quarter.placed(Point::new(1, 1), logical(102, 1, 10, 10));
        assert_eq!(
            edge.x,
            window.x + i32::try_from(window.width).expect("a width")
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_chosen_scale_maps_an_output_s_area_onto_its_pixels_and_back_without_loss(
            width in 640_u16..8000,
            height in 480_u16..5000,
            across in 100_u32..800,
            down in 60_u32..500,
            built_in in proptest::bool::ANY,
            x in atomos_testkit::floats::within(0.0_f64..1.0),
            y in atomos_testkit::floats::within(0.0_f64..1.0),
            w in atomos_testkit::floats::within(0.0_f64..1.0),
            h in atomos_testkit::floats::within(0.0_f64..1.0),
        ) {
            // Requirement (D-40): the scale chosen is applied exactly.
            // Technique: property over every mode and size the monitor
            // module accepts. Oracle: the monitor module's own invariant --
            // a chosen scale divides the mode into whole logical pixels --
            // so the output's logical area is its pixels exactly, every
            // logical edge maps onto a whole pixel half a pixel at most from
            // where it lies, and the nearest logical pixel to it is itself.
            let chosen = choose_scale((width, height), Some((across, down)), built_in);
            let shown = View {
                origin: Point::new(1920, 0),
                scale: chosen,
                size: Size { width: u32::from(width), height: u32::from(height) },
            };
            let area = shown.area();
            prop_assert_eq!(shown.region(area), Rect::of(shown.size));
            #[expect(clippy::cast_possible_truncation, reason = "a share of an area of i32")]
            let at = |share: f64, length: i32| (share * f64::from(length)) as i32;
            let (left, top) = (at(x, area.size.width), at(y, area.size.height));
            let part = logical(
                area.location.x + left,
                top,
                at(w, area.size.width - left),
                at(h, area.size.height - top),
            );
            let pixels = shown.region(part);
            let value = i64::from(chosen.in_120ths());
            let back = |pixel: i64| (pixel * 240 + value).div_euclid(2 * value);
            let (px_left, px_top, px_right, px_bottom) = edges(pixels);
            prop_assert_eq!(back(i64::from(px_left)), i64::from(left));
            prop_assert_eq!(back(i64::from(px_top)), i64::from(top));
            prop_assert_eq!(back(px_right), i64::from(left + part.size.width));
            prop_assert_eq!(back(px_bottom), i64::from(top + part.size.height));
            prop_assert!(pixels.is_inside(shown.size) || pixels.width == 0 || pixels.height == 0);
        }

        #[test]
        fn a_surface_drawn_at_the_scale_lands_pixel_for_pixel_wherever_it_is(
            value in 120_u32..=480,
            anchor_x in -4000_i32..4000,
            anchor_y in -4000_i32..4000,
            width in 0_i32..4000,
            height in 0_i32..4000,
            steps in 0_i32..40,
            offset in -40_i32..40,
            child in 0_i32..400,
        ) {
            // Requirement: a root surface, and a subsurface at a whole
            // number of pixels from it, drawn at the scale it is told lands
            // pixel for pixel wherever its tree is, the anchor at any
            // fraction of a pixel; any subsurface stays joined to it.
            // Technique: property over every scale, anchor and size.
            // Oracle: wp_fractional_scale_v1's buffer size, "the surface
            // size by the intended scale and rounding", and touching edges
            // meeting.
            let shown = view(Point::new(-50, 30), value, 3840, 2160);
            let anchor = Point::new(anchor_x, anchor_y);
            let size = atomos_wayland::geometry::Size::new;
            let root = shown.placed(anchor, Rectangle::new(anchor, size(width, height)));
            let buffer = |length: i32| (i64::from(length) * i64::from(value) * 2 + 120).div_euclid(240);
            prop_assert_eq!(i64::from(root.width), buffer(width));
            prop_assert_eq!(i64::from(root.height), buffer(height));
            // The least logical offset that is whole pixels at the scale.
            let whole = i32::try_from(120 / gcd(value, 120)).expect("at most 120");
            let at = Point::new(anchor_x + steps * whole, anchor_y);
            let aligned = shown.placed(anchor, Rectangle::new(at, size(width, height)));
            prop_assert_eq!(i64::from(aligned.width), buffer(width));
            prop_assert_eq!(
                i64::from(aligned.x) - i64::from(root.x),
                buffer(steps * whole)
            );
            // Any subsurface touching the root's right edge meets it.
            let beside = Point::new(anchor_x + width, anchor_y + offset);
            let joined = shown.placed(anchor, Rectangle::new(beside, size(child, child)));
            prop_assert_eq!(i64::from(joined.x), edges(root).2);
        }

        #[test]
        fn regions_that_touch_in_the_logical_space_touch_on_the_output(
            value in 120_u32..=480,
            left in -2000_i32..2000,
            middle in 0_i32..2000,
            right in 0_i32..2000,
        ) {
            let shown = view(Point::new(7, 0), value, 3840, 2160);
            let one = shown.region(logical(left, 0, middle, 1));
            let other = shown.region(logical(left + middle, 0, right, 1));
            prop_assert_eq!(edges(one).2, i64::from(other.x));
        }
    }

    fn sides(rect: &Rect) -> (i32, i32, u32, u32) {
        (rect.x, rect.y, rect.width, rect.height)
    }

    #[test]
    fn around_a_logo_four_bands_cover_the_rest_of_the_output_once() {
        let whole = Rect {
            x: 0,
            y: 0,
            width: 100,
            height: 50,
        };
        let logo = Rect {
            x: 40,
            y: 20,
            width: 10,
            height: 5,
        };
        let bands: Vec<_> = around(whole, logo).iter().map(sides).collect();
        assert_eq!(
            bands,
            [
                (0, 0, 100, 20),
                (0, 25, 100, 25),
                (0, 20, 40, 5),
                (50, 20, 50, 5)
            ]
        );
        let area: u32 = bands.iter().map(|(_, _, w, h)| w * h).sum();
        assert_eq!(area + 10 * 5, 100 * 50, "every pixel once, the logo's none");
        // A logo against the corner leaves two bands, none empty.
        let corner = Rect {
            x: 0,
            y: 0,
            width: 10,
            height: 5,
        };
        let bands: Vec<_> = around(whole, corner).iter().map(sides).collect();
        assert_eq!(bands, [(0, 5, 100, 45), (10, 0, 90, 5)]);
        // One that reaches past the output's edge leaves the rest of it.
        let past = Rect {
            x: 95,
            y: 45,
            width: 10,
            height: 10,
        };
        let bands: Vec<_> = around(whole, past).iter().map(sides).collect();
        assert_eq!(bands, [(0, 0, 100, 45), (0, 45, 95, 5)]);
    }
}
