// SPDX-License-Identifier: Apache-2.0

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
use wayland_server::backend::{ClientId, GlobalId};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

use crate::compositor::{BufferAssignment, SurfaceState, buffer_size, is_alive, with_inner};
use crate::geometry::{Buffer, Logical, Size, Transform, surface_size as buffer_surface_size};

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

/// Why a commit's viewport was refused, as the protocol names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A source of a fractional size, with no destination: the surface
    /// would measure a fraction (`bad_size`).
    #[error("a source of a fractional size needs a destination")]
    BadSize,
    /// A source that leaves the buffer (`out_of_buffer`).
    #[error("the source rectangle leaves the buffer")]
    OutOfBuffer,
}

impl From<Refusal> for wp_viewport::Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::BadSize => Self::BadSize,
            Refusal::OutOfBuffer => Self::OutOfBuffer,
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
/// The [`Refusal`] the protocol names.
pub fn check(
    viewport: Viewport,
    buffer: Option<Size<Buffer>>,
    scale: i32,
    transform: Transform,
) -> Result<(), Refusal> {
    let Some(source) = viewport.source else {
        return Ok(());
    };
    if viewport.destination.is_none() && !source.is_integral() {
        return Err(Refusal::BadSize);
    }
    match buffer {
        Some(size) if !source.lies_within(transform.size(size), scale) => Err(Refusal::OutOfBuffer),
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
    D: GlobalDispatch<WpViewporter, ()> + Dispatch<WpViewporter, ()> + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpViewporter>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) {
        data_init.init(resource, ());
    }
}

impl<D> Dispatch<WpViewporter, (), D> for ViewporterState
where
    D: Dispatch<WpViewporter, ()> + Dispatch<WpViewport, ViewportData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        viewporter: &WpViewporter,
        request: wp_viewporter::Request,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) {
        if let wp_viewporter::Request::GetViewport { id, surface } = request {
            let exists = with_inner(&surface, |inner| inner.viewport.is_some()).unwrap_or(false);
            if exists {
                viewporter.post_error(
                    wp_viewporter::Error::ViewportExists,
                    "the surface has a viewport already",
                );
                return;
            }
            let viewport = data_init.init(
                id,
                ViewportData {
                    surface: surface.clone(),
                },
            );
            with_inner(&surface, |inner| inner.viewport = Some(viewport));
        }
        // Destroy: the viewports it made live on.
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

/// A `wl_fixed` as `wayland-server` hands it, a multiple of a 256th, back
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
        wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::viewporter::server::wp_viewporter::WpViewporter: ()] => $crate::viewporter::ViewporterState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::viewporter::server::wp_viewporter::WpViewporter: ()] => $crate::viewporter::ViewporterState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::viewporter::server::wp_viewport::WpViewport: $crate::viewporter::ViewportData] => $crate::viewporter::ViewporterState);
    };
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::viewporter::server::wp_viewport;

    use super::{
        BadValue, FIXED_ONE, Refusal, SourceRectangle, Viewport, check, destination, fixed, source,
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
            wp_viewport::Error::from(Refusal::BadSize),
            wp_viewport::Error::BadSize
        );
        assert_eq!(
            wp_viewport::Error::from(Refusal::OutOfBuffer),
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
            Err(Refusal::BadSize)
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
            Err(Refusal::OutOfBuffer)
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
        use crate::geometry::Size;
        use crate::viewporter::FIXED_ONE;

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
    }
}
