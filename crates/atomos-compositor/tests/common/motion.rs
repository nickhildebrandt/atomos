// SPDX-License-Identifier: GPL-3.0-or-later

//! The client side of the motions an app's layers run in the compositor
//! (`atomos_motion_v1`), and of the two protocols a layer is made with: a
//! buffer of one colour (`wp_single_pixel_buffer_manager_v1`) and the
//! factor a surface is drawn at (`wp_alpha_modifier_v1`).

use atomos_compositor::desktop::Drawn;
use atomos_compositor::session::Screen;
use atomos_wayland_protocols::alpha_modifier::client::{
    wp_alpha_modifier_surface_v1, wp_alpha_modifier_v1,
};
use atomos_wayland_protocols::atomos_motion::client::{atomos_motion_manager_v1, atomos_motion_v1};
use atomos_wayland_protocols::single_pixel_buffer::client::wp_single_pixel_buffer_manager_v1;
use atomos_wayland_protocols::viewporter::client::wp_viewporter;
use wayland_client::protocol::{wl_subsurface, wl_surface};
use wayland_client::{Connection, Dispatch, Proxy as _, QueueHandle, delegate_noop};

use super::world::{Told, World, id};

/// A colour as single-pixel buffers carry it: red, green, blue and alpha,
/// each a share of `u32::MAX`, premultiplied.
pub(crate) type Rgba = (u32, u32, u32, u32);

/// Opaque black: a caret's colour.
pub(crate) const BLACK: Rgba = (0, 0, 0, u32::MAX);

/// Opaque white.
pub(crate) const WHITE: Rgba = (u32::MAX, u32::MAX, u32::MAX, u32::MAX);

/// A layer: a subsurface of one colour, scaled to its size.
pub(crate) struct Layer {
    /// Its surface.
    pub(crate) surface: wl_surface::WlSurface,
    /// Its role.
    pub(crate) subsurface: wl_subsurface::WlSubsurface,
}

impl<S: Screen> World<S> {
    /// A layer of `parent` at `at`, `size` large in logical pixels, every
    /// pixel `colour` -- one pixel scaled by a viewport --, desynchronised
    /// and committed, and placed by its parent's commit: drawn by the frame
    /// it waits for, and the desktop at rest after it -- a window's own
    /// opening animation over, so that what a frame shows of the layer is
    /// its motion's alone.
    pub(crate) fn layer(
        &mut self,
        parent: &wl_surface::WlSurface,
        at: (i32, i32),
        size: (i32, i32),
        colour: Rgba,
    ) -> Layer {
        let (surface, subsurface) = self.subsurface(parent, at.0, at.1);
        self.single_pixel(&surface, size, colour);
        surface.commit();
        super::world::drawn(self, parent);
        self.until_session(
            |session| !session.desktop().is_animating(),
            "the desktop at rest",
        );
        Layer {
            surface,
            subsurface,
        }
    }

    /// `surface` given a buffer of one pixel, `colour`, scaled by a
    /// viewport to `size` in logical pixels: what its next commit applies.
    pub(crate) fn single_pixel(
        &self,
        surface: &wl_surface::WlSurface,
        size: (i32, i32),
        colour: Rgba,
    ) {
        let pixels: wp_single_pixel_buffer_manager_v1::WpSinglePixelBufferManagerV1 =
            self.bind("wp_single_pixel_buffer_manager_v1", 1);
        let viewporter: wp_viewporter::WpViewporter = self.bind("wp_viewporter", 1);
        let handle = self.handle();
        let buffer =
            pixels.create_u32_rgba_buffer(colour.0, colour.1, colour.2, colour.3, &handle, ());
        let viewport = viewporter.get_viewport(surface, &handle, ());
        viewport.set_destination(size.0, size.1);
        surface.attach(Some(&buffer), 0, 0);
        surface.damage_buffer(0, 0, 1, 1);
    }

    /// The motion manager, bound.
    pub(crate) fn motions(&self) -> atomos_motion_manager_v1::AtomosMotionManagerV1 {
        self.bind("atomos_motion_manager_v1", 1)
    }

    /// `motion` run on `surface` from its first frame, from `offset` where
    /// it moves, as its next commit applies it.
    pub(crate) fn run(
        &self,
        surface: &wl_surface::WlSurface,
        motion: atomos_motion_manager_v1::Motion,
        offset: (i32, i32),
    ) -> atomos_motion_v1::AtomosMotionV1 {
        self.motions().run(
            surface,
            motion,
            0,
            0,
            0,
            offset.0,
            offset.1,
            &self.handle(),
            (),
        )
    }

    /// The opacity `surface` is drawn at in the last frame, and where:
    /// `None` where it is not drawn.
    pub(crate) fn drawn_layer(&self, surface: &wl_surface::WlSurface) -> Option<(f32, (i32, i32))> {
        let desktop = self.session.desktop();
        let wanted = id(surface);
        desktop
            .visible(desktop.areas()[0])
            .find_map(|drawn| match drawn {
                Drawn::Texture {
                    surface: Some(of),
                    alpha,
                    place,
                    ..
                } if of.protocol_id() == wanted => {
                    Some((alpha, (place.location.x, place.location.y)))
                }
                Drawn::Texture { .. } | Drawn::Fill { .. } => None,
            })
    }

    /// The factor `surface` is drawn at, set by an alpha modifier made for
    /// it: what its next commit applies.
    pub(crate) fn modified(
        &self,
        surface: &wl_surface::WlSurface,
        factor: u32,
    ) -> wp_alpha_modifier_surface_v1::WpAlphaModifierSurfaceV1 {
        let manager: wp_alpha_modifier_v1::WpAlphaModifierV1 = self.bind("wp_alpha_modifier_v1", 1);
        let modifier = manager.get_surface(surface, &self.handle(), ());
        modifier.set_multiplier(factor);
        modifier
    }
}

delegate_noop!(Told: wp_single_pixel_buffer_manager_v1::WpSinglePixelBufferManagerV1);
delegate_noop!(Told: wp_alpha_modifier_v1::WpAlphaModifierV1);
delegate_noop!(Told: wp_alpha_modifier_surface_v1::WpAlphaModifierSurfaceV1);
delegate_noop!(Told: atomos_motion_manager_v1::AtomosMotionManagerV1);

/// A motion's end, kept as its object's id and its time in microseconds.
impl Dispatch<atomos_motion_v1::AtomosMotionV1, ()> for Told {
    fn event(
        told: &mut Self,
        motion: &atomos_motion_v1::AtomosMotionV1,
        event: atomos_motion_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let atomos_motion_v1::Event::Done {
            tv_sec_hi,
            tv_sec_lo,
            tv_nsec,
        } = event;
        let seconds = (u64::from(tv_sec_hi) << 32) | u64::from(tv_sec_lo);
        told.motions_ended.push((
            motion.id().protocol_id(),
            seconds * 1_000_000 + u64::from(tv_nsec) / 1000,
        ));
    }
}
