// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; restructured for atomos as decision 0112 records.

//! `xdg_popup`: a popup's grab and its repositioning, and its order of
//! destruction -- the topmost popup of a chain goes first.

use std::sync::Arc;

use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_popup::{self, XdgPopup};
use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base;
use wayland_server::backend::ClientId;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, Resource};

use crate::locking::locked;
use crate::serial::Serial;
use crate::xdg::{
    Kind, PopupState, PopupSurface, Positioner, PositionerData, RoleState, XdgShellHandler,
    XdgShellState, shell_error,
};

/// What an `xdg_popup` carries: its surface and its role state.
#[derive(Debug)]
pub struct PopupData {
    pub(crate) role: Arc<RoleState>,
    pub(crate) surface: WlSurface,
}

impl PopupData {
    /// The compositor's handle of the popup, made as `shell` makes it.
    fn handle(&self, shell: &XdgShellState) -> PopupSurface {
        PopupSurface {
            surface: self.surface.clone(),
            role: self.role.clone(),
            serials: shell.serials.clone(),
        }
    }

    fn with_state<T>(&self, action: impl FnOnce(&mut PopupState) -> T) -> Option<T> {
        match &mut locked(&self.role.inner).kind {
            Kind::Popup(state) => Some(action(state)),
            _ => None,
        }
    }
}

impl<D> Dispatch<XdgPopup, PopupData, D> for XdgShellState
where
    D: Dispatch<XdgPopup, PopupData> + XdgShellHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        popup: &XdgPopup,
        request: xdg_popup::Request,
        data: &PopupData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            xdg_popup::Request::Grab { serial, .. } => {
                if locked(&data.role.inner).mapped {
                    popup.post_error(
                        xdg_popup::Error::InvalidGrab,
                        "a popup grabs before it is shown, never after",
                    );
                    return;
                }
                // xdg_popup.grab: a grabbing popup's parent is a window, or
                // a popup that grabbed itself.
                let parent_popup = data
                    .with_state(|held| held.parent.clone())
                    .flatten()
                    .and_then(|parent| crate::xdg::role_state(&parent));
                if let Some(parent) = parent_popup
                    && let Kind::Popup(PopupState { grabbed: false, .. }) =
                        &locked(&parent.inner).kind
                {
                    popup.post_error(
                        xdg_popup::Error::InvalidGrab,
                        "a popup grabs only above a window or a popup that grabbed",
                    );
                    return;
                }
                data.with_state(|held| held.grabbed = true);
                let handle = data.handle(state.xdg_shell_state());
                state.popup_grab(handle, Serial::from(serial));
            }
            xdg_popup::Request::Reposition { positioner, token } => {
                let positioner = positioner
                    .data::<PositionerData>()
                    .map_or_else(Positioner::default, PositionerData::positioner);
                if !positioner.is_complete() {
                    let wm_base = locked(&data.role.inner).wm_base.clone();
                    shell_error(
                        &wm_base,
                        xdg_wm_base::Error::InvalidPositioner,
                        "a popup's positioner needs a size and an anchor rectangle",
                    );
                    return;
                }
                data.with_state(|held| {
                    held.positioner = positioner;
                    held.pending.geometry = positioner.geometry();
                    held.pending.token = Some(token);
                });
                let handle = data.handle(state.xdg_shell_state());
                state.popup_repositioned(handle);
            }
            xdg_popup::Request::Destroy => {
                // The topmost popup of a chain first.
                let has_child = state.xdg_shell_state().popups.iter().any(|other| {
                    other.parent().as_ref() == Some(&data.surface) && other.is_alive()
                });
                if has_child {
                    let wm_base = locked(&data.role.inner).wm_base.clone();
                    shell_error(
                        &wm_base,
                        xdg_wm_base::Error::NotTheTopmostPopup,
                        "a popup was destroyed before the popups above it",
                    );
                }
            }
        }
    }

    fn destroyed(state: &mut D, _client: ClientId, _popup: &XdgPopup, data: &PopupData) {
        data.with_state(|held| held.resource = None);
        // xdg-shell.xml: destroying the role object unmaps the surface.
        locked(&data.role.inner).mapped = false;
        let shell = state.xdg_shell_state();
        shell.popups.retain(|held| held.surface != data.surface);
        let handle = data.handle(shell);
        state.popup_destroyed(handle);
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
    use wayland_server::backend::ObjectId;
    use wayland_server::{Display, Resource};

    use crate::xdg::PopupData;
    use crate::xdg::tests::undecided;

    #[test]
    fn a_popup_s_data_over_another_role_holds_no_popup_state() {
        let display = Display::<()>::new().expect("a display");
        let handle = display.handle();
        let data = PopupData {
            role: undecided(&handle),
            surface: WlSurface::from_id(&handle, ObjectId::null()).expect("an inert object"),
        };
        assert_eq!(data.with_state(|state| state.positioner), None);
    }
}
