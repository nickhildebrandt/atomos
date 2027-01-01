// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! viewporter: a surface's content cropped and scaled (`wp_viewporter`,
//! stable).
//!
//! A surface with a `wp_viewport` may show a part of its buffer -- the
//! source rectangle -- and at a size of its choosing -- the destination --
//! instead of the buffer whole at the buffer's own size. Both are
//! double-buffered state of the surface ([`Viewport`], in
//! [`crate::compositor::SurfaceState::viewport`]). What the two together
//! make the surface measure is one rule, [`surface_size`], which the
//! compositor draws and picks by.
//!
//! The source is in the surface's own coordinates before the crop -- after
//! the buffer's transform and scale -- and in `wl_fixed` units, a 256th of
//! a pixel, kept as the integers the wire carries ([`SourceRectangle`]), so
//! that every comparison is exact. What a commit is checked for
//! (`pre_commit`, the protocol's errors):
//!
//! - **`bad_size`**: a source of a fractional size with no destination,
//!   which would make the surface a fractional size.
//! - **`out_of_buffer`**: a source that leaves the buffer the commit shows
//!   -- the one it attaches, or the one an earlier commit did.
//!
//! The requests themselves are checked as they come: a negative origin or
//! an empty size is `bad_value`, a second viewport of one surface
//! `viewport_exists`, and a request after the surface was destroyed
//! `no_surface`. Destroying the viewport unsets both at the next commit.

use atomos_wayland_protocols::viewporter::server::wp_viewport::{self, WpViewport};
use atomos_wayland_protocols::viewporter::server::wp_viewporter::{self, WpViewporter};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::{BufferAssignment, SurfaceState, buffer_size, is_alive, with_inner};
use crate::geometry::{
    Buffer, Logical, Point, Rectangle, Size, Transform, surface_size as buffer_surface_size,
};

/// The version of `wp_viewporter` served: 1, the only one.
pub const VIEWPORTER_VERSION: u32 = 1;

/// `wl_fixed`'s one: the units of a pixel a fixed-point number counts.
pub const FIXED_ONE: i32 = 256;

/// The part of the buffer a surface shows, in the surface's coordinates
/// before the crop and in `wl_fixed` units ([`FIXED_ONE`] to a pixel): an
/// origin of nought or more and a size of more than nought, as the
/// requests are held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceRectangle {
    /// Its left edge.
    pub x: i32,
    /// Its top edge.
    pub y: i32,
    /// Its width.
    pub width: i32,
    /// Its height.
    pub height: i32,
}

impl SourceRectangle {
    /// Whether its size is a whole number of pixels.
    #[must_use]
    pub const fn is_integral(self) -> bool {
        self.width % FIXED_ONE == 0 && self.height % FIXED_ONE == 0
    }

    /// Whether it lies within a buffer that measures `surface` in the
    /// surface's coordinates before the crop, as `scale` divides `turned`,
    /// the buffer's size after its transform: computed in 64 bits, so
    /// that no number a client sends overflows.
    #[must_use]
    pub fn lies_within(self, turned: Size<Buffer>, scale: i32) -> bool {
        let scale = i64::from(scale.max(1));
        let fits = |origin: i32, extent: i32, size: i32| {
            (i64::from(origin) + i64::from(extent)) * scale
                <= i64::from(size) * i64::from(FIXED_ONE)
        };
        fits(self.x, self.width, turned.width) && fits(self.y, self.height, turned.height)
    }
}

/// What a surface's viewport says: each part unset where it is `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Viewport {
    /// The part of the buffer shown.
    pub source: Option<SourceRectangle>,
    /// The size the surface takes.
    pub destination: Option<Size<Logical>>,
}

/// What a surface measures, by the one rule of the protocols: the
/// viewport's destination where it has one; else its source's size, a
/// whole number of pixels as `pre_commit` holds it; else the buffer's
/// size after its transform, divided by its scale. `None` for a surface
/// that shows no buffer, which has no size.
#[must_use]
pub fn surface_size(state: &SurfaceState, buffer: Option<Size<Buffer>>) -> Option<Size<Logical>> {
    let buffer = buffer?;
    if let Some(destination) = state.viewport.destination {
        return Some(destination);
    }
    if let Some(source) = state.viewport.source {
        return Some(Size::new(
            source.width / FIXED_ONE,
            source.height / FIXED_ONE,
        ));
    }
    Some(buffer_surface_size(
        buffer,
        state.buffer_scale,
        state.buffer_transform,
    ))
}

/// The part of the buffer of `buffer`'s size that `rectangle`, in the
/// surface's coordinates, shows: the inverse of what [`surface_size`]
/// measures -- the viewport's destination back to its source, the source
/// at the buffer's scale, then the buffer's transform undone -- so that
/// damage a client names in the surface's coordinates (`wl_surface.damage`)
/// names the pixels it changed, whatever its viewport, scale and transform.
/// Edges are rounded outward, a pixel the rectangle touches in part counted
/// whole, as libwayland compositors count it (wlroots' `wlr_region_scale_xy`);
/// the transform is wlroots' `wlr_region_transform` by the transform's
/// inverse, which Weston's `weston_transformed_coord` maps points by. An
/// empty rectangle, or a surface whose destination is empty, shows none of
/// the buffer. What is returned is not held to the buffer: its caller
/// clips it.
#[must_use]
pub fn surface_to_buffer(
    rectangle: Rectangle<Logical>,
    state: &SurfaceState,
    buffer: Size<Buffer>,
) -> Option<Rectangle<Buffer>> {
    // Wide enough that no number a client sends overflows: a source's
    // 32 bits, a scale's and a destination's multiplied.
    let scale = i128::from(state.buffer_scale.max(1));
    let one = i128::from(FIXED_ONE);
    let turned = state.buffer_transform.size(buffer);
    // The source, in the turned buffer's pixels and in FIXED_ONE's units.
    let (source_x, source_y, source_width, source_height) = match state.viewport.source {
        Some(source) => (
            i128::from(source.x) * scale,
            i128::from(source.y) * scale,
            i128::from(source.width) * scale,
            i128::from(source.height) * scale,
        ),
        None => (
            0,
            0,
            i128::from(turned.width) * one,
            i128::from(turned.height) * one,
        ),
    };
    let shown = surface_size(state, Some(buffer))?;
    if rectangle.size.is_empty() || shown.is_empty() {
        return None;
    }
    // A surface coordinate `at` of the destination's `extent` is the
    // source's `origin + at * length / extent`, in the turned buffer's
    // pixels once divided by FIXED_ONE: near edges rounded down, far up.
    let near = |at: i32, origin: i128, length: i128, extent: i32| {
        let extent = i128::from(extent);
        (origin * extent + i128::from(at) * length).div_euclid(one * extent)
    };
    let far = |at: i32, origin: i128, length: i128, extent: i32| {
        let extent = i128::from(extent);
        -(-(origin * extent + i128::from(at) * length)).div_euclid(one * extent)
    };
    let right = rectangle.location.x.saturating_add(rectangle.size.width);
    let bottom = rectangle.location.y.saturating_add(rectangle.size.height);
    let (left, top) = (
        near(rectangle.location.x, source_x, source_width, shown.width),
        near(rectangle.location.y, source_y, source_height, shown.height),
    );
    let (right, bottom) = (
        far(right, source_x, source_width, shown.width),
        far(bottom, source_y, source_height, shown.height),
    );
    let (width, height) = (i128::from(turned.width), i128::from(turned.height));
    // The edges in the buffer's own pixels: the transform undone.
    let (x0, y0, x1, y1) = match state.buffer_transform {
        Transform::Normal => (left, top, right, bottom),
        Transform::Rotated90 => (top, width - right, bottom, width - left),
        Transform::Rotated180 => (width - right, height - bottom, width - left, height - top),
        Transform::Rotated270 => (height - bottom, left, height - top, right),
        Transform::Flipped => (width - right, top, width - left, bottom),
        Transform::Flipped90 => (top, left, bottom, right),
        Transform::Flipped180 => (left, height - bottom, right, height - top),
        Transform::Flipped270 => (height - bottom, width - right, height - top, width - left),
    };
    let clamped = |value: i128| {
        i32::try_from(value.clamp(i128::from(i32::MIN), i128::from(i32::MAX))).unwrap_or_default()
    };
    Some(Rectangle::new(
        Point::new(clamped(x0), clamped(y0)),
        Size::new(clamped(x1 - x0), clamped(y1 - y0)),
    ))
}

atomos_error::error! {
    /// Why a commit's viewport was refused, as the protocol names it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// A source of a fractional size, with no destination: the surface
        /// would measure a fraction (`bad_size`).
        #[error("a source of a fractional size needs a destination")]
        BadSize,
        /// A source that leaves the buffer (`out_of_buffer`).
        #[error("the source rectangle leaves the buffer")]
        OutOfBuffer,
    }
}

impl From<Refused> for wp_viewport::Error {
    fn from(refusal: Refused) -> Self {
        match refusal {
            Refused::BadSize => Self::BadSize,
            Refused::OutOfBuffer => Self::OutOfBuffer,
        }
    }
}

/// What a viewport's source and destination are checked for at a commit,
/// against the buffer the commit shows -- `None` for none -- of `size`
/// drawn at `scale` after `transform`: a fractional source with no
/// destination, or a source outside the buffer, is refused.
///
/// # Errors
///
/// The [`Refused`] the protocol names.
pub fn check(
    viewport: Viewport,
    buffer: Option<Size<Buffer>>,
    scale: i32,
    transform: Transform,
) -> Result<(), Refused> {
    let Some(source) = viewport.source else {
        return Ok(());
    };
    if viewport.destination.is_none() && !source.is_integral() {
        return Err(Refused::BadSize);
    }
    match buffer {
        Some(size) if !source.lies_within(transform.size(size), scale) => Err(Refused::OutOfBuffer),
        // No buffer is never out of it.
        _ => Ok(()),
    }
}

/// What a viewport checks before a surface's commit, and the size of the
/// buffer the commit attaches kept for the commits after it. Returns
/// whether the commit goes ahead; where it does not, the client was told
/// why on its viewport.
pub(crate) fn pre_commit(surface: &WlSurface) -> bool {
    let refused = with_inner(surface, |inner| {
        match &inner.pending.buffer {
            Some(BufferAssignment::New(held)) => {
                inner.attached_size = buffer_size(held.buffer());
            }
            Some(BufferAssignment::Removed) => inner.attached_size = None,
            None => {}
        }
        // A surface without a viewport has none pending, which nothing
        // refuses.
        let refusal = check(
            inner.pending.viewport,
            inner.attached_size,
            inner.pending.buffer_scale,
            inner.pending.buffer_transform,
        )
        .err()?;
        Some((inner.viewport.clone()?, refusal))
    })
    .flatten();
    let Some((viewport, refusal)) = refused else {
        return true;
    };
    viewport.post_error(wp_viewport::Error::from(refusal), refusal.to_string());
    false
}

/// The `wp_viewporter` global.
#[derive(Debug)]
pub struct ViewporterState {
    global: GlobalId,
}

impl ViewporterState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpViewporter, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, WpViewporter, ()>(VIEWPORTER_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What a `wp_viewport` carries: the surface it crops and scales.
#[derive(Debug)]
pub struct ViewportData {
    surface: WlSurface,
}

impl ViewportData {
    /// The surface's pending viewport.
    fn pending(&self) -> Viewport {
        with_inner(&self.surface, |inner| inner.pending.viewport).unwrap_or_default()
    }
}

impl<D> GlobalDispatch<WpViewporter, (), D> for ViewporterState
where
    D: GlobalDispatch<WpViewporter, ()>
        + Dispatch<WpViewporter, ()>
        + Make<WpViewporter, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpViewporter>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WpViewporter, (), D> for ViewporterState
where
    D: Dispatch<WpViewporter, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _viewporter: &WpViewporter,
        request: wp_viewporter::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the viewports it made live on.
            wp_viewporter::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpViewporter, (), D> for ViewporterState
where
    D: Dispatch<WpViewport, ViewportData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        viewporter: &WpViewporter,
        making: wp_viewporter::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_viewporter::Making::GetViewport { id, surface } = making;
        let exists = with_inner(&surface, |inner| inner.viewport.is_some()).unwrap_or(false);
        if exists {
            return data_init.refuse_on(
                id,
                &viewporter.id(),
                wp_viewporter::Error::ViewportExists,
                "the surface has a viewport already",
            );
        }
        let (viewport, taken) = data_init.init(
            id,
            ViewportData {
                surface: surface.clone(),
            },
        );
        with_inner(&surface, |inner| inner.viewport = Some(viewport));
        taken
    }
}

impl<D> Dispatch<WpViewport, ViewportData, D> for ViewporterState
where
    D: Dispatch<WpViewport, ViewportData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        viewport: &WpViewport,
        request: wp_viewport::Request,
        data: &ViewportData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let change: Result<Viewport, BadValue> = match request {
            wp_viewport::Request::SetSource {
                x,
                y,
                width,
                height,
            } => source(fixed(x), fixed(y), fixed(width), fixed(height)).map(|source| Viewport {
                source,
                ..data.pending()
            }),
            wp_viewport::Request::SetDestination { width, height } => destination(width, height)
                .map(|destination| Viewport {
                    destination,
                    ..data.pending()
                }),
            // The destructor unsets both.
            wp_viewport::Request::Destroy => return,
        };
        if !is_alive(&data.surface) {
            viewport.post_error(
                wp_viewport::Error::NoSurface,
                "the viewport's surface was destroyed",
            );
            return;
        }
        let Ok(change) = change else {
            viewport.post_error(
                wp_viewport::Error::BadValue,
                "a source's origin is negative or a size is not positive",
            );
            return;
        };
        with_inner(&data.surface, |inner| inner.pending.viewport = change);
    }

    fn destroyed(_state: &mut D, _client: ClientId, _viewport: &WpViewport, data: &ViewportData) {
        // The surface shows its buffer whole and at its own size again from
        // its next commit.
        with_inner(&data.surface, |inner| {
            inner.viewport = None;
            inner.pending.viewport = Viewport::default();
        });
    }
}

/// A `wl_fixed` as the server's side of the wire hands it, a multiple of a 256th, back
/// in the 256ths the wire carried.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a wl_fixed is a 32-bit count of 256ths, which the product restores exactly"
)]
fn fixed(value: f64) -> i32 {
    (value * f64::from(FIXED_ONE)).round() as i32
}

/// A value of `set_source` or `set_destination` the protocol refuses: a
/// negative origin, or a size not positive (`bad_value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BadValue;

/// What `set_source` sets, in 256ths: `None` to unset it, with all four
/// -1.
fn source(x: i32, y: i32, width: i32, height: i32) -> Result<Option<SourceRectangle>, BadValue> {
    if [x, y, width, height] == [-FIXED_ONE; 4] {
        return Ok(None);
    }
    if x >= 0 && y >= 0 && width > 0 && height > 0 {
        Ok(Some(SourceRectangle {
            x,
            y,
            width,
            height,
        }))
    } else {
        Err(BadValue)
    }
}

/// What `set_destination` sets: `None` to unset it, with both -1.
fn destination(width: i32, height: i32) -> Result<Option<Size<Logical>>, BadValue> {
    if (width, height) == (-1, -1) {
        return Ok(None);
    }
    if width > 0 && height > 0 {
        Ok(Some(Size::new(width, height)))
    } else {
        Err(BadValue)
    }
}

/// Delegates viewporter's interfaces to [`ViewporterState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_viewporter {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::viewporter::server::wp_viewporter::WpViewporter: ()] => $crate::viewporter::ViewporterState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::viewporter::server::wp_viewporter::WpViewporter: ()] => $crate::viewporter::ViewporterState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::viewporter::server::wp_viewporter::WpViewporter: ()] => $crate::viewporter::ViewporterState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::viewporter::server::wp_viewport::WpViewport: $crate::viewporter::ViewportData] => $crate::viewporter::ViewporterState);
    };
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::viewporter::server::wp_viewport;

    use super::{
        BadValue, FIXED_ONE, Refused, SourceRectangle, Viewport, check, destination, fixed, source,
        surface_size,
    };
    use crate::compositor::SurfaceState;
    use crate::geometry::{Size, Transform};

    const fn rectangle(x: i32, y: i32, width: i32, height: i32) -> SourceRectangle {
        SourceRectangle {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn each_refusal_is_the_protocols_error() {
        assert_eq!(
            wp_viewport::Error::from(Refused::BadSize),
            wp_viewport::Error::BadSize
        );
        assert_eq!(
            wp_viewport::Error::from(Refused::OutOfBuffer),
            wp_viewport::Error::OutOfBuffer
        );
    }

    #[test]
    fn a_fixed_number_is_kept_in_256ths() {
        assert_eq!(fixed(1.0), 256);
        assert_eq!(fixed(-1.0), -256);
        assert_eq!(fixed(0.5), 128);
        assert_eq!(fixed(1.0 / 256.0), 1);
    }

    #[test]
    fn a_source_is_set_unset_or_refused() {
        assert_eq!(source(-256, -256, -256, -256), Ok(None));
        assert_eq!(source(0, 0, 1, 1), Ok(Some(rectangle(0, 0, 1, 1))));
        assert_eq!(source(-1, 0, 256, 256), Err(BadValue));
        assert_eq!(source(0, -1, 256, 256), Err(BadValue));
        assert_eq!(source(0, 0, 0, 256), Err(BadValue));
        assert_eq!(source(0, 0, 256, -256), Err(BadValue));
        // Three of four -1 is not the unset.
        assert_eq!(source(-256, -256, -256, 256), Err(BadValue));
    }

    #[test]
    fn a_destination_is_set_unset_or_refused() {
        assert_eq!(destination(-1, -1), Ok(None));
        assert_eq!(destination(3, 4), Ok(Some(Size::new(3, 4))));
        assert_eq!(destination(0, 4), Err(BadValue));
        assert_eq!(destination(-1, 4), Err(BadValue));
        assert_eq!(destination(3, -2), Err(BadValue));
    }

    #[test]
    fn a_fractional_source_needs_a_destination() {
        let source = rectangle(0, 0, 128, 256);
        let buffer = Some(Size::new(10, 10));
        assert_eq!(
            check(
                Viewport {
                    source: Some(source),
                    destination: None
                },
                buffer,
                1,
                Transform::Normal
            ),
            Err(Refused::BadSize)
        );
        assert_eq!(
            check(
                Viewport {
                    source: Some(source),
                    destination: Some(Size::new(5, 5))
                },
                buffer,
                1,
                Transform::Normal
            ),
            Ok(())
        );
    }

    #[test]
    fn a_source_is_held_to_the_buffer_after_its_transform_and_scale() {
        let viewport = |source| Viewport {
            source: Some(source),
            destination: None,
        };
        // A buffer of 20 by 10, turned a quarter, is 10 by 20; at scale 2,
        // 5 by 10.
        let buffer = Some(Size::new(20, 10));
        let whole = rectangle(0, 0, 5 * FIXED_ONE, 10 * FIXED_ONE);
        assert_eq!(
            check(viewport(whole), buffer, 2, Transform::Rotated90),
            Ok(())
        );
        let beyond = rectangle(FIXED_ONE, 0, 5 * FIXED_ONE, 10 * FIXED_ONE);
        assert_eq!(
            check(viewport(beyond), buffer, 2, Transform::Rotated90),
            Err(Refused::OutOfBuffer)
        );
        // No buffer is never left.
        assert_eq!(check(viewport(beyond), None, 2, Transform::Normal), Ok(()));
        // No source is never out of anything.
        assert_eq!(
            check(Viewport::default(), buffer, 1, Transform::Normal),
            Ok(())
        );
    }

    #[test]
    fn a_surface_measures_its_destination_its_source_or_its_buffer() {
        let mut state = SurfaceState {
            buffer_scale: 2,
            buffer_transform: Transform::Rotated270,
            ..SurfaceState::default()
        };
        let buffer = Some(Size::new(40, 20));
        assert_eq!(surface_size(&state, None), None);
        assert_eq!(surface_size(&state, buffer), Some(Size::new(10, 20)));
        state.viewport.source = Some(rectangle(0, 0, 3 * FIXED_ONE, 4 * FIXED_ONE));
        assert_eq!(surface_size(&state, buffer), Some(Size::new(3, 4)));
        state.viewport.destination = Some(Size::new(7, 9));
        assert_eq!(surface_size(&state, buffer), Some(Size::new(7, 9)));
        assert_eq!(surface_size(&state, None), None);
    }

    mod properties {
        //! The check of a source against its buffer holds for any numbers a
        //! client sends, without overflow, and agrees with the arithmetic
        //! done in a width nothing here can overflow.

        use proptest::prelude::*;

        use super::rectangle;
        use crate::compositor::SurfaceState;
        use crate::geometry::{Buffer, Logical, Point, Rectangle, Size, Transform};
        use crate::viewporter::{FIXED_ONE, Viewport, surface_size, surface_to_buffer};

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_source_lies_within_its_buffer_exactly_when_its_far_edges_do(
                x in 0..=i32::MAX,
                y in 0..=i32::MAX,
                width in 1..=i32::MAX,
                height in 1..=i32::MAX,
                buffer_width in 1..=i32::MAX,
                buffer_height in 1..=i32::MAX,
                scale in 1..=i32::MAX,
            ) {
                let within = rectangle(x, y, width, height)
                    .lies_within(Size::new(buffer_width, buffer_height), scale);
                let fits = |origin: i32, extent: i32, size: i32| {
                    (i128::from(origin) + i128::from(extent)) * i128::from(scale)
                        <= i128::from(size) * i128::from(FIXED_ONE)
                };
                prop_assert_eq!(
                    within,
                    fits(x, width, buffer_width) && fits(y, height, buffer_height)
                );
            }
        }

        /// Verifies: the porting record's W2-3. Technique: equivalence
        /// partitioning of the buffer's transform, every one of the eight,
        /// and an empty rectangle. Oracle: wlroots' `wlr_region_transform`
        /// by the transform's inverse, worked by hand for the surface's
        /// first pixel of a buffer 4 pixels wide and 2 high: the buffer's
        /// pixel that shows there.
        #[test]
        fn a_surface_s_first_pixel_is_the_buffer_s_pixel_each_transform_shows_there() {
            let buffer = Size::<Buffer>::new(4, 2);
            let first = Rectangle::<Logical>::new(Point::new(0, 0), Size::new(1, 1));
            for (transform, (x, y)) in [
                (Transform::Normal, (0, 0)),
                (Transform::Rotated90, (0, 1)),
                (Transform::Rotated180, (3, 1)),
                (Transform::Rotated270, (3, 0)),
                (Transform::Flipped, (3, 0)),
                (Transform::Flipped90, (0, 0)),
                (Transform::Flipped180, (0, 1)),
                (Transform::Flipped270, (3, 1)),
            ] {
                let state = SurfaceState {
                    buffer_transform: transform,
                    ..SurfaceState::default()
                };
                assert_eq!(
                    surface_to_buffer(first, &state, buffer),
                    Some(Rectangle::<Buffer>::new(Point::new(x, y), Size::new(1, 1))),
                    "{transform:?}"
                );
            }
            let empty = Rectangle::<Logical>::new(Point::new(0, 0), Size::new(0, 0));
            assert_eq!(
                surface_to_buffer(empty, &SurfaceState::default(), buffer),
                None
            );
        }

        /// The point of the buffer, in its pixels, that the surface's point
        /// `(x, y)` shows, by the reference mapping: the viewport's
        /// destination to its source, the source at the scale, then Weston's
        /// `weston_transformed_coord` -- a point of the surface's turned
        /// space of `turned` to the buffer, by the buffer's transform.
        fn reference((x, y): (f64, f64), state: &SurfaceState, buffer: Size<Buffer>) -> (f64, f64) {
            let scale = f64::from(state.buffer_scale);
            let turned = state.buffer_transform.size(buffer);
            let (width, height) = (f64::from(turned.width), f64::from(turned.height));
            let one = f64::from(FIXED_ONE);
            let (source_x, source_y, source_width, source_height) =
                state
                    .viewport
                    .source
                    .map_or((0.0, 0.0, width / scale, height / scale), |source| {
                        (
                            f64::from(source.x) / one,
                            f64::from(source.y) / one,
                            f64::from(source.width) / one,
                            f64::from(source.height) / one,
                        )
                    });
            let shown = surface_size(state, Some(buffer)).expect("a buffer shown");
            let sx = (source_x + x * source_width / f64::from(shown.width)) * scale;
            let sy = (source_y + y * source_height / f64::from(shown.height)) * scale;
            match state.buffer_transform {
                Transform::Normal => (sx, sy),
                Transform::Flipped => (width - sx, sy),
                Transform::Rotated90 => (sy, width - sx),
                Transform::Flipped90 => (sy, sx),
                Transform::Rotated180 => (width - sx, height - sy),
                Transform::Flipped180 => (sx, height - sy),
                Transform::Rotated270 => (height - sy, sx),
                Transform::Flipped270 => (height - sy, width - sx),
            }
        }

        fn transform() -> impl Strategy<Value = Transform> {
            prop_oneof![
                Just(Transform::Normal),
                Just(Transform::Rotated90),
                Just(Transform::Rotated180),
                Just(Transform::Rotated270),
                Just(Transform::Flipped),
                Just(Transform::Flipped90),
                Just(Transform::Flipped180),
                Just(Transform::Flipped270),
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: the porting record's W2-3. Technique: property.
            /// Oracle: the reference mapping above, a point at a time --
            /// every point of the damaged rectangle shows a point of the
            /// buffer inside the rectangle the damage is turned into.
            #[test]
            fn every_point_of_surface_damage_shows_a_pixel_inside_its_buffer_damage(
                (buffer_width, buffer_height) in (1..=64_i32, 1..=64_i32),
                scale in 1..=3_i32,
                transform in transform(),
                crop in proptest::option::of(any::<(u32, u32, u32, u32)>()),
                destination in proptest::option::of((1..=128_i32, 1..=128_i32)),
                damage in any::<(u32, u32, u32, u32)>(),
                points in proptest::collection::vec(any::<(u16, u16)>(), 16),
            ) {
                let buffer = Size::new(buffer_width * scale, buffer_height * scale);
                let turned = transform.size(buffer);
                // `value` within `0..extent`, of the numbers drawn.
                let within = |value: u32, extent: i32| {
                    i32::try_from(value % u32::try_from(extent).expect("an extent"))
                        .expect("below an extent")
                };
                // A source inside the buffer, in FIXED_ONE's units of the
                // surface before the crop.
                let source = crop.map(|(left, top, width, height)| {
                    let whole_width = turned.width / scale * FIXED_ONE;
                    let whole_height = turned.height / scale * FIXED_ONE;
                    let x = within(left, whole_width);
                    let y = within(top, whole_height);
                    rectangle(
                        x,
                        y,
                        1 + within(width, whole_width - x),
                        1 + within(height, whole_height - y),
                    )
                });
                let state = SurfaceState {
                    buffer_scale: scale,
                    buffer_transform: transform,
                    viewport: Viewport {
                        source,
                        destination: destination
                            .map(|(width, height)| Size::new(width, height))
                            .or_else(|| {
                                source
                                    .filter(|source| !source.is_integral())
                                    .map(|_| Size::new(17, 11))
                            }),
                    },
                    ..SurfaceState::default()
                };
                let shown = surface_size(&state, Some(buffer)).expect("a buffer shown");
                let left = within(damage.0, shown.width);
                let top = within(damage.1, shown.height);
                let damaged = Rectangle::<Logical>::new(
                    Point::new(left, top),
                    Size::new(
                        1 + within(damage.2, shown.width - left),
                        1 + within(damage.3, shown.height - top),
                    ),
                );
                let converted =
                    surface_to_buffer(damaged, &state, buffer).expect("damage shows pixels");
                for (along, down) in points {
                    let part = |value: u16| f64::from(value) / f64::from(u16::MAX);
                    let point = (
                        f64::from(damaged.location.x)
                            + part(along) * f64::from(damaged.size.width),
                        f64::from(damaged.location.y) + part(down) * f64::from(damaged.size.height),
                    );
                    let (x, y) = reference(point, &state, buffer);
                    let (x0, y0) = (
                        f64::from(converted.location.x),
                        f64::from(converted.location.y),
                    );
                    let (x1, y1) = (
                        x0 + f64::from(converted.size.width),
                        y0 + f64::from(converted.size.height),
                    );
                    let slack = 1e-9;
                    prop_assert!(
                        x >= x0 - slack && x <= x1 + slack && y >= y0 - slack && y <= y1 + slack,
                        "{point:?} shows ({x}, {y}), outside {converted:?}"
                    );
                }
                // And no more than that: the damage's corners mapped, their
                // hull rounded out to whole pixels, holds the rectangle.
                let (left, top) = (f64::from(damaged.location.x), f64::from(damaged.location.y));
                let (right, bottom) = (
                    left + f64::from(damaged.size.width),
                    top + f64::from(damaged.size.height),
                );
                let corners = [(left, top), (right, top), (left, bottom), (right, bottom)]
                    .map(|corner| reference(corner, &state, buffer));
                let least = |along: fn(&(f64, f64)) -> f64| {
                    corners.iter().map(along).fold(f64::INFINITY, f64::min)
                };
                let most = |along: fn(&(f64, f64)) -> f64| {
                    corners.iter().map(along).fold(f64::NEG_INFINITY, f64::max)
                };
                let slack = 1e-9;
                let hull = (
                    (least(|corner| corner.0) - slack).floor(),
                    (least(|corner| corner.1) - slack).floor(),
                    (most(|corner| corner.0) + slack).ceil(),
                    (most(|corner| corner.1) + slack).ceil(),
                );
                let (x0, y0) = (
                    f64::from(converted.location.x),
                    f64::from(converted.location.y),
                );
                prop_assert!(
                    x0 >= hull.0
                        && y0 >= hull.1
                        && x0 + f64::from(converted.size.width) <= hull.2
                        && y0 + f64::from(converted.size.height) <= hull.3,
                    "{converted:?} is more than {hull:?}, the corners' hull"
                );
            }
        }
    }
}
