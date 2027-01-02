// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/shell/xdg/handlers/surface/toplevel.rs`;
//! restructured for atomos.
//!
//! `xdg_toplevel`: a window's title, application id, parent and size
//! limits, and what it asks of the window manager.

use std::sync::Arc;

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::{self, XdgToplevel};
use atomos_wayland_server::ClientId;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{Client, DataInit, Dispatch, DisplayHandle, Resource};

use crate::compositor::with_inner;
use crate::geometry::Size;
use crate::locking::locked;
use crate::quota;
use crate::retained::{Footprint, Kept, Retained, RetainedHandler, put};
use crate::serial::Serial;
use crate::xdg::{
    Kind, RoleState, ToplevelState, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
    role_state,
};

/// What an `xdg_toplevel` carries: its surface and its role state.
#[derive(Debug)]
pub struct ToplevelData {
    pub(crate) role: Arc<RoleState>,
    pub(crate) surface: WlSurface,
}

impl ToplevelData {
    /// The compositor's handle of the window, made as `shell` makes it.
    pub(crate) fn handle(&self, shell: &XdgShellState) -> ToplevelSurface {
        ToplevelSurface {
            surface: self.surface.clone(),
            role: self.role.clone(),
            serials: shell.serials.clone(),
        }
    }

    /// `action` done on the window's state, where it is a toplevel's: for
    /// the protocols that keep a window's tag and its name in a session
    /// ([`crate::toplevel_tag`], [`crate::session_management`]) in its
    /// state, beside what xdg-shell keeps.
    pub(crate) fn with_state<T>(&self, action: impl FnOnce(&mut ToplevelState) -> T) -> Option<T> {
        match &mut locked(&self.role.inner).kind {
            Kind::Toplevel(state) => Some(action(state)),
            _ => None,
        }
    }

    /// The window's `field` -- a value its client sized: its title,
    /// application id or tag -- holds `value` from now on, or nothing,
    /// counted as [`put`] counts it: past [`quota::RETAINED_BYTES`], the
    /// client is ended with `wl_display.no_memory` and the field left as it
    /// was. The count is taken with the role's lock let go, as ending a
    /// client takes others. Nothing is held where the role is no window's.
    pub(crate) fn put<T: Footprint>(
        &self,
        retained: &Retained,
        client: &Client,
        handle: &DisplayHandle,
        field: fn(&mut ToplevelState) -> &mut Option<Kept<T>>,
        value: Option<T>,
    ) {
        if let Some(mut slot) = self.with_state(|held| field(held).take()) {
            // Past the bound the slot is left as it was: its client is ended.
            let _kept = put(retained, &mut slot, client, handle, value);
            self.with_state(|held| *field(held) = slot);
        }
    }
}

impl<D> Dispatch<XdgToplevel, ToplevelData, D> for XdgShellState
where
    D: Dispatch<XdgToplevel, ToplevelData> + XdgShellHandler + RetainedHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        toplevel: &XdgToplevel,
        request: xdg_toplevel::Request,
        data: &ToplevelData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let window_request = match request {
            xdg_toplevel::Request::SetParent { parent } => {
                let parent = parent.and_then(|parent| {
                    parent
                        .data::<ToplevelData>()
                        .map(|parent| parent.surface.clone())
                });
                if parent
                    .as_ref()
                    .is_some_and(|parent| would_loop(&data.surface, parent))
                {
                    toplevel.post_error(
                        xdg_toplevel::Error::InvalidParent,
                        "a window cannot be its own ancestor",
                    );
                    return;
                }
                data.with_state(|state| state.parent = parent);
                let window = data.handle(state.xdg_shell_state());
                state.parent_changed(window);
                return;
            }
            xdg_toplevel::Request::SetTitle { title } => {
                let title = title.truncated(quota::TITLE_BYTES);
                data.put(state.retained(), client, handle, title_field, Some(title));
                return;
            }
            xdg_toplevel::Request::SetAppId { app_id } => {
                let app_id = (app_id.as_str().len() <= quota::APP_ID_BYTES).then_some(app_id);
                data.put(state.retained(), client, handle, app_id_field, app_id);
                return;
            }
            xdg_toplevel::Request::SetMaxSize { width, height } => {
                sized(toplevel, &data.surface, width, height, false);
                return;
            }
            xdg_toplevel::Request::SetMinSize { width, height } => {
                sized(toplevel, &data.surface, width, height, true);
                return;
            }
            xdg_toplevel::Request::ShowWindowMenu { serial, x, y, .. } => {
                WindowRequest::WindowMenu(Serial::from(serial), x, y)
            }
            xdg_toplevel::Request::Move { serial, .. } => WindowRequest::Move(Serial::from(serial)),
            xdg_toplevel::Request::Resize { serial, edges, .. } => match edges {
                WEnum::Value(edges) => WindowRequest::Resize(Serial::from(serial), edges),
                WEnum::Unknown(_) => {
                    toplevel.post_error(
                        xdg_toplevel::Error::InvalidResizeEdge,
                        "the edge is none of the protocol's",
                    );
                    return;
                }
            },
            xdg_toplevel::Request::SetMaximized => WindowRequest::Maximise,
            xdg_toplevel::Request::UnsetMaximized => WindowRequest::Unmaximise,
            xdg_toplevel::Request::SetFullscreen { .. } => WindowRequest::Fullscreen,
            xdg_toplevel::Request::UnsetFullscreen => WindowRequest::Unfullscreen,
            xdg_toplevel::Request::SetMinimized => WindowRequest::Minimise,
            // The destructor below does the work.
            xdg_toplevel::Request::Destroy => return,
        };
        let handle = data.handle(state.xdg_shell_state());
        state.window_request(handle, window_request);
    }

    fn destroyed(state: &mut D, _client: ClientId, _toplevel: &XdgToplevel, data: &ToplevelData) {
        data.with_state(|held| held.resource = None);
        // xdg-shell.xml: destroying the role object unmaps the surface.
        locked(&data.role.inner).mapped = false;
        let handle = data.handle(state.xdg_shell_state());
        state.toplevel_destroyed(handle);
        // Its title, application id, tag, name in a session and dialog hint
        // are let go of with it -- the compositor told of its end first --,
        // though a handle of the window may outlive it, as a surface's stores
        // are: what its client had the compositor keep is given back as the
        // window goes.
        data.with_state(|held| {
            held.title = None;
            held.app_id = None;
            held.tag = None;
            held.named = None;
            held.dialog = None;
        });
    }
}

/// A window's title, as [`ToplevelData::put`] sets it.
const fn title_field(state: &mut ToplevelState) -> &mut Option<Kept<WireString>> {
    &mut state.title
}

/// A window's application id, as [`ToplevelData::put`] sets it.
const fn app_id_field(state: &mut ToplevelState) -> &mut Option<Kept<WireString>> {
    &mut state.app_id
}

/// The window's smallest or largest size, whose dimensions may not be
/// negative; nought says none.
fn sized(toplevel: &XdgToplevel, surface: &WlSurface, width: i32, height: i32, smallest: bool) {
    if width < 0 || height < 0 {
        toplevel.post_error(
            xdg_toplevel::Error::InvalidSize,
            "a window's size limit must not be negative",
        );
        return;
    }
    with_inner(surface, |inner| {
        let size = Size::new(width, height);
        if smallest {
            inner.pending.min_size = size;
        } else {
            inner.pending.max_size = size;
        }
    });
}

/// Whether making `parent` the parent of `window` closes a loop: whether
/// `window` is `parent` or one of its ancestors.
fn would_loop(window: &WlSurface, parent: &WlSurface) -> bool {
    // Loops are refused when they would be made, so every chain ends.
    let mut next = Some(parent.clone());
    while let Some(current) = next {
        if &current == window {
            return true;
        }
        next = role_state(&current).and_then(|role| match &locked(&role.inner).kind {
            Kind::Toplevel(state) => state.parent.clone(),
            _ => None,
        });
    }
    false
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
    use atomos_wayland_server::ObjectId;
    use atomos_wayland_server::{Display, Resource};

    use crate::xdg::ToplevelData;
    use crate::xdg::tests::undecided;

    #[test]
    fn a_window_s_data_over_another_role_holds_no_window_state() {
        let display = Display::<()>::new(crate::quota::IDS).expect("a display");
        let handle = display.handle();
        let data = ToplevelData {
            role: undecided(&handle),
            surface: WlSurface::from_id(&handle, ObjectId::null()).expect("an inert object"),
        };
        assert!(data.with_state(|state| state.title.is_none()).is_none());
    }
}
