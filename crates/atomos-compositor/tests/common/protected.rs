// SPDX-License-Identifier: GPL-3.0-or-later

//! The client side of the protected surfaces (`atomos_protected_surface_v1`):
//! a field of the client's enabled where its window has the keyboard, which
//! grants a mark when it takes a password or a PIN, and a surface's
//! protection object; a refusal is heard as a line, `protection refused`
//! and the object's protocol id.

use atomos_compositor::session::Screen;
use atomos_wayland_protocols::atomos_protected_surface::client::{
    atomos_protected_surface_manager_v1, atomos_protected_surface_v1,
};
use atomos_wayland_protocols::text_input::client::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{
    ContentHint, ContentPurpose, ZwpTextInputV3,
};
use wayland_client::protocol::{wl_callback, wl_seat, wl_surface};
use wayland_client::{Connection, Dispatch, Proxy as _, QueueHandle, delegate_noop};

use super::world::{Told, World, id};

/// The line a refusal of `protection`'s mark is heard as.
pub(crate) fn refused_line(
    protection: &atomos_protected_surface_v1::AtomosProtectedSurfaceV1,
) -> String {
    format!("protection refused {}", protection.id().protocol_id())
}

impl<S: Screen> World<S> {
    /// A text input of `seat`, told it entered `surface` -- the surface with
    /// the keyboard's focus -- and enabled on it as a field of `purpose`,
    /// committed and served.
    pub(crate) fn enabled_field(
        &mut self,
        seat: &wl_seat::WlSeat,
        surface: &wl_surface::WlSurface,
        purpose: ContentPurpose,
    ) -> ZwpTextInputV3 {
        let manager: ZwpTextInputManagerV3 = self.bind("zwp_text_input_manager_v3", 1);
        let input = manager.get_text_input(seat, &self.handle(), ());
        let entered = format!("text enter {}", id(surface));
        self.until(
            |told| told.heard.contains(&entered),
            "the text input entered the window",
        );
        input.enable();
        input.set_content_type(ContentHint::NONE, purpose);
        input.commit();
        self.pump();
        input
    }

    /// The protection object of `surface`, unmarked.
    pub(crate) fn protection(
        &self,
        surface: &wl_surface::WlSurface,
    ) -> atomos_protected_surface_v1::AtomosProtectedSurfaceV1 {
        let manager: atomos_protected_surface_manager_v1::AtomosProtectedSurfaceManagerV1 =
            self.bind("atomos_protected_surface_manager_v1", 1);
        manager.get_protected_surface(surface, &self.handle(), ())
    }

    /// A round trip: this `wl_display.sync`'s own callback answered -- a
    /// frame's answered meanwhile is not it -- so that every event the
    /// compositor sent for the requests before it was heard: a refusal is
    /// sent as the mark is read, before the sync's answer.
    pub(crate) fn round_trip(&mut self) {
        let answered = round_trips(&self.told);
        let _sync = self.connection.display().sync(&self.handle(), RoundTrip);
        self.until(|told| round_trips(told) > answered, "the round trip");
    }

    /// `surface` marked by `protection` and committed, the mark granted --
    /// no refusal heard by a round trip after it -- and a frame passed.
    pub(crate) fn marked(
        &mut self,
        surface: &wl_surface::WlSurface,
        protection: &atomos_protected_surface_v1::AtomosProtectedSurfaceV1,
    ) {
        protection.mark();
        surface.commit();
        self.round_trip();
        assert!(
            !self.told.heard.contains(&refused_line(protection)),
            "the mark refused"
        );
        super::world::passed(self, surface);
    }
}

/// The line a round trip's answer is heard as.
const ROUND_TRIP: &str = "round trip";

/// How many round trips `told` heard answered.
fn round_trips(told: &Told) -> usize {
    told.heard
        .iter()
        .filter(|heard| *heard == ROUND_TRIP)
        .count()
}

/// What a round trip's callback carries: told apart from a frame's.
pub(crate) struct RoundTrip;

/// A round trip's answer, heard as a line.
impl Dispatch<wl_callback::WlCallback, RoundTrip> for Told {
    fn event(
        told: &mut Self,
        _callback: &wl_callback::WlCallback,
        event: wl_callback::Event,
        _round_trip: &RoundTrip,
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            told.heard.push(ROUND_TRIP.to_owned());
        }
    }
}

delegate_noop!(Told: atomos_protected_surface_manager_v1::AtomosProtectedSurfaceManagerV1);

/// A refusal, heard as a line.
impl Dispatch<atomos_protected_surface_v1::AtomosProtectedSurfaceV1, ()> for Told {
    fn event(
        told: &mut Self,
        protection: &atomos_protected_surface_v1::AtomosProtectedSurfaceV1,
        event: atomos_protected_surface_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let atomos_protected_surface_v1::Event::Refused = event;
        told.heard.push(refused_line(protection));
    }
}
