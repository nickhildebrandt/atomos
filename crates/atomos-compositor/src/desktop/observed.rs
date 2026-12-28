// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the desktop holds that its observer is told (the session road,
//! D-20261227-1526-4; `crate::observation`): the applications' windows,
//! the configure each last acknowledged, what has the keyboard, the lock
//! and the overview -- read, never changed.

use atomos_compositor_interface::observation::{
    Acknowledgement, Area, Focus, Overview, Shown, Window,
};
use atomos_wayland::access;
use atomos_wayland::geometry::{Logical, Rectangle};
use atomos_wayland_server::ClientId;
use atomos_wayland_server::Resource as _;

use super::Desktop;
use crate::observation::Seen;

impl Desktop {
    /// The session as an observer is told it, but whether the compositor is
    /// idle, which is the session's to say (`idle` none here): each
    /// application's window placed on the screen -- none of the shell's
    /// parts -- with its application's id, the unit `unit` names its
    /// client's process by, and where it shows on each output; the configure
    /// each last acknowledged; what has the keyboard; the lock; the
    /// overview, and whether its component has the keyboard, which gives
    /// it to its search entry.
    pub fn observed(&self, mut unit: impl FnMut(u32, &ClientId) -> Option<String>) -> Seen {
        let outputs: Vec<(String, Rectangle<Logical>)> =
            self.output_names().into_iter().zip(self.areas()).collect();
        let shown_workspace = self.management.workspaces.active();
        let mut seen = Seen::default();
        for window in self.windows.iter().filter(|window| window.part.is_none()) {
            let Some(location) = window.location else {
                continue;
            };
            let surface = window.toplevel.wl_surface();
            let number = window.number.0;
            let rect = Rectangle::new(location, self.geometry(surface).size);
            let visible = window.workspace == shown_workspace && !window.minimised;
            let shown = outputs
                .iter()
                .filter(|(_, area)| visible && area.intersection(rect).is_some())
                .map(|(output, area)| Shown {
                    output: output.clone(),
                    area: Area {
                        x: rect.location.x - area.location.x,
                        y: rect.location.y - area.location.y,
                        width: rect.size.width,
                        height: rect.size.height,
                    },
                })
                .collect();
            seen.windows.insert(
                number,
                Window {
                    number,
                    app: window
                        .toplevel
                        .app_id()
                        .map(|app| app.as_str().to_owned())
                        .filter(|app| !app.is_empty()),
                    unit: surface
                        .client()
                        .and_then(|client| unit(number, &client.id())),
                    shown,
                },
            );
            // A window is mapped once its client acknowledged a configure:
            // the last it acknowledged, with its size.
            let acknowledged = window
                .toplevel
                .acknowledged_serial()
                .zip(window.toplevel.acknowledged());
            seen.acknowledged
                .extend(acknowledged.map(|(serial, configure)| {
                    let size = configure.size.unwrap_or_default();
                    (
                        number,
                        Acknowledgement {
                            number,
                            serial: serial.into(),
                            width: size.width,
                            height: size.height,
                        },
                    )
                }));
        }
        seen.focus = self.keyboard_focus_observed();
        seen.locked = self.is_locked();
        let open = self.is_overview_shown();
        seen.overview = Overview {
            open,
            search_focused: open
                && self
                    .overview_surface()
                    .is_some_and(|overview| self.seat.keyboard_focus().as_ref() == Some(&overview)),
        };
        seen
    }

    /// What has the keyboard, as an observer is told it: an application's
    /// window by its number; a part of the shell -- a window of a
    /// component's, the lock screen, the protected dialog -- by its
    /// client's role; a popup of an application's by the window of its
    /// client that has the focus; else nothing.
    fn keyboard_focus_observed(&self) -> Focus {
        let Some(surface) = self.seat.keyboard_focus() else {
            return Focus::Nothing;
        };
        let client = surface.client();
        if let Some(role) = client.as_ref().and_then(access::role_of) {
            return Focus::Part(role.word().to_owned());
        }
        let window_of = |held: &super::Window| held.part.is_none() && held.location.is_some();
        if let Some(window) = self
            .windows
            .iter()
            .find(|window| window_of(window) && *window.toplevel.wl_surface() == surface)
        {
            return Focus::Window(window.number.0);
        }
        self.active
            .as_ref()
            .and_then(|active| {
                self.windows
                    .iter()
                    .find(|window| window.toplevel.wl_surface().id() == *active)
            })
            .filter(|window| window_of(window) && window.toplevel.wl_surface().client() == client)
            .map_or(Focus::Nothing, |window| Focus::Window(window.number.0))
    }

    /// The numbers of the applications' windows a frame of `area` draws:
    /// each placed, its buffer shown, on the workspace shown and not
    /// minimised, and on `area` -- the frame that first does is the one
    /// its first presentation is said of.
    #[must_use]
    pub fn windows_drawn_on(&self, area: Rectangle<Logical>) -> Vec<u32> {
        let shown_workspace = self.management.workspaces.active();
        self.windows
            .iter()
            .filter(|window| {
                window.part.is_none()
                    && window.workspace == shown_workspace
                    && !window.minimised
                    && window.toplevel.is_mapped()
            })
            .filter_map(|window| {
                let surface = window.toplevel.wl_surface();
                let rect = Rectangle::new(window.location?, self.geometry(surface).size);
                area.intersection(rect).map(|_| window.number.0)
            })
            .collect()
    }

    /// Whether a configure sent to a window -- an app's, or a part of the
    /// desktop shell's -- waits for its client to acknowledge it.
    #[must_use]
    pub fn awaits_acknowledgement(&self) -> bool {
        self.windows
            .iter()
            .any(|window| window.toplevel.awaits_acknowledgement())
    }
}
