// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The desktop's part in the protected surfaces (`atomos_protected_surface_v1`,
//! `atomos_wayland::protected_surface`): who may mark a surface is asked
//! there; the desktop answers what it holds -- the text input that takes
//! text where a surface has the keyboard's focus -- and says a mark it
//! granted, with its ground, and one it refused, each once of each client's
//! connection. What a capture leaves out of a marked
//! surface is the capture's one predicate
//! ([`crate::capture::leaves_out`]).

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_PROTECTION_GRANTED, COMPOSITOR_PROTECTION_REFUSED,
};
use atomos_wayland::access::{ClientAccess, SaidOnce};
use atomos_wayland::protected_surface::{
    Ground, ProtectedSurfaceData, ProtectedSurfaceHandler, ProtectedSurfaceState,
};
use atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_manager_v1::AtomosProtectedSurfaceManagerV1;
use atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_v1::AtomosProtectedSurfaceV1;
use atomos_wayland::text_input::TextState;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::Client;

use super::Desktop;

impl ProtectedSurfaceHandler for Desktop {
    fn field_on(&self, surface: &WlSurface) -> Option<TextState> {
        self.text_input.field_on(surface)
    }

    fn mark_granted(&mut self, client: &Client, surface: &WlSurface, ground: Ground) {
        // Said of each client once, whatever it marks after, at Notice (the
        // coordinator's ruling on A10): a program that hides itself from
        // captures is on the record, and what a client chooses never
        // floods the journal.
        if first_said(client, SaidOnce::ProtectionGranted) {
            let named = self.attributed(surface);
            let reason = match ground {
                Ground::SecurityRole(role) => format!("as the {} role", role.word()),
                Ground::SecretField => "for its password or PIN field".to_owned(),
            };
            self.said.push((
                Priority::Notice,
                &COMPOSITOR_PROTECTION_GRANTED,
                format!(
                    "{} asked to leave its {} out of captures {reason}: granted \
                     while it stays in its tree and until it clears the mark, and \
                     said once of it",
                    named.client, named.surface
                ),
            ));
        }
    }

    fn mark_refused(&mut self, client: &Client, surface: &WlSurface) {
        // Said of each client once, whatever it asks after: what a client
        // chooses never floods the journal.
        if first_said(client, SaidOnce::ProtectionRefused) {
            let named = self.attributed(surface);
            self.said.push((
                Priority::Warning,
                &COMPOSITOR_PROTECTION_REFUSED,
                format!(
                    "{} asked to leave its {} out of captures with no password or PIN \
                     field of its own and no security role: refused, and said once of it",
                    named.client, named.surface
                ),
            ));
        }
    }
}

/// Whether `said` of `client` is said now: its first of its connection.
fn first_said(client: &Client, said: SaidOnce) -> bool {
    client
        .get_data::<ClientAccess>()
        .is_some_and(|access| access.first_said(said))
}

// The protocol's interfaces, each served by `atomos_wayland`'s state.
atomos_wayland_server::delegate_global_dispatch!(Desktop: [AtomosProtectedSurfaceManagerV1: ()] => ProtectedSurfaceState);
atomos_wayland_server::delegate_dispatch!(Desktop: [AtomosProtectedSurfaceManagerV1: ()] => ProtectedSurfaceState);
atomos_wayland_server::delegate_make!(Desktop: [AtomosProtectedSurfaceManagerV1: ()] => ProtectedSurfaceState);
atomos_wayland_server::delegate_dispatch!(Desktop: [AtomosProtectedSurfaceV1: ProtectedSurfaceData] => ProtectedSurfaceState);
