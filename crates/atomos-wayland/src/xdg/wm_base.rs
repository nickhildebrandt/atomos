// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; restructured for atomos as decision 0112 records.

//! `xdg_wm_base`: the shell's global, where a client makes positioners and
//! turns its surfaces into `xdg_surface`s, and answers the compositor's
//! pings.

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::XdgPositioner;
use atomos_wayland_protocols::xdg_shell::server::xdg_surface::XdgSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::{self, XdgWmBase};
use wayland_server::backend::ClientId;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

use crate::compositor::{BufferAssignment, Role, SurfaceData, role, with_inner};
use crate::locking::locked;
use crate::serial::Serial;
use crate::xdg::{
    Kind, PositionerData, RoleInner, RoleState, XdgShellHandler, XdgShellState, XdgSurfaceData,
    shell_error,
};

/// What an `xdg_wm_base` carries: the client's `xdg_surface`s alive, and the
/// ping it has yet to answer.
#[derive(Debug, Default)]
pub struct WmBaseData {
    pub(crate) surfaces: Mutex<Vec<XdgSurface>>,
    ping: Mutex<Option<Serial>>,
}

impl WmBaseData {
    /// Whether the client has a ping to answer.
    #[must_use]
    pub fn is_ping_pending(&self) -> bool {
        locked(&self.ping).is_some()
    }
}

/// `xdg_surface` forgotten by the `wm_base` it was made by, gone.
pub(crate) fn forget(wm_base: &XdgWmBase, xdg_surface: &XdgSurface) {
    if let Some(data) = wm_base.data::<WmBaseData>() {
        locked(&data.surfaces).retain(|held| held.id() != xdg_surface.id());
    }
}

impl XdgShellState {
    /// Pings the client of `wm_base` with `serial`: a client that does not
    /// answer is not responding.
    pub fn ping(wm_base: &XdgWmBase, serial: Serial) {
        if let Some(data) = wm_base.data::<WmBaseData>() {
            *locked(&data.ping) = Some(serial);
            wm_base.ping(serial.into());
        }
    }
}

impl<D> GlobalDispatch<XdgWmBase, (), D> for XdgShellState
where
    D: GlobalDispatch<XdgWmBase, ()> + Dispatch<XdgWmBase, WmBaseData> + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<XdgWmBase>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) {
        data_init.init(resource, WmBaseData::default());
    }
}

impl<D> Dispatch<XdgWmBase, WmBaseData, D> for XdgShellState
where
    D: Dispatch<XdgWmBase, WmBaseData>
        + Dispatch<XdgPositioner, PositionerData>
        + Dispatch<XdgSurface, XdgSurfaceData>
        + XdgShellHandler
        + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        wm_base: &XdgWmBase,
        request: xdg_wm_base::Request,
        data: &WmBaseData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            xdg_wm_base::Request::CreatePositioner { id } => {
                data_init.init(id, PositionerData::default());
            }
            xdg_wm_base::Request::GetXdgSurface { id, surface } => {
                if surface.data::<SurfaceData>().is_none()
                    || matches!(role(&surface), Some(Role::Subsurface))
                {
                    shell_error(
                        wm_base,
                        xdg_wm_base::Error::Role,
                        "the surface has another role than xdg-shell's",
                    );
                    return;
                }
                if with_inner(&surface, |inner| inner.xdg.is_some()).unwrap_or(true) {
                    shell_error(
                        wm_base,
                        xdg_wm_base::Error::Role,
                        "the surface already is an xdg_surface",
                    );
                    return;
                }
                // xdg-shell.xml: an xdg_surface is made of a surface with no
                // buffer, attached or committed; its first buffer comes
                // after the first configure.
                let holds_buffer = with_inner(&surface, |inner| {
                    inner.buffer_applied
                        || matches!(inner.pending.buffer, Some(BufferAssignment::New(_)))
                })
                .unwrap_or(true);
                if holds_buffer {
                    shell_error(
                        wm_base,
                        xdg_wm_base::Error::InvalidSurfaceState,
                        "the surface has a buffer attached or committed",
                    );
                    return;
                }
                // The role state names the xdg_surface, which is made with
                // the slot the role state then goes into.
                let slot = Arc::new(Mutex::new(None));
                let xdg_surface = data_init.init(
                    id,
                    XdgSurfaceData {
                        role: slot.clone(),
                        surface: surface.clone(),
                        wm_base: wm_base.clone(),
                    },
                );
                let role_state = Arc::new(RoleState {
                    inner: Mutex::new(RoleInner {
                        xdg_surface: xdg_surface.clone(),
                        wm_base: wm_base.clone(),
                        kind: Kind::Undecided,
                        configure_sent: false,
                        configured: false,
                        mapped: false,
                    }),
                });
                *locked(&slot) = Some(role_state.clone());
                with_inner(&surface, |inner| inner.xdg = Some(role_state));
                locked(&data.surfaces).push(xdg_surface);
            }
            xdg_wm_base::Request::Pong { serial } => {
                let answered = {
                    let mut ping = locked(&data.ping);
                    let answered = *ping == Some(Serial::from(serial));
                    if answered {
                        *ping = None;
                    }
                    answered
                };
                // A pong of a ping replaced, or of none, answers nothing.
                if answered {
                    state.ping_answered(&client.id());
                }
            }
            xdg_wm_base::Request::Destroy => {
                // Only once every xdg_surface of the client is gone.
                if !locked(&data.surfaces).is_empty() {
                    shell_error(
                        wm_base,
                        xdg_wm_base::Error::DefunctSurfaces,
                        "xdg_wm_base was destroyed before its xdg_surfaces",
                    );
                }
            }
        }
    }

    fn destroyed(state: &mut D, client: ClientId, _wm_base: &XdgWmBase, data: &WmBaseData) {
        // Destroyed by its client, or with it as it went: a ping it held
        // will not be answered.
        if locked(&data.ping).take().is_some() {
            state.ping_unanswerable(&client);
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::xdg_shell::server::xdg_surface::XdgSurface;
    use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase;
    use wayland_server::backend::ObjectId;
    use wayland_server::{Display, Resource};

    use crate::serial::Serial;
    use crate::xdg::XdgShellState;
    use crate::xdg::wm_base::{WmBaseData, forget};

    #[test]
    fn a_shell_object_of_no_client_s_is_neither_pinged_nor_asked_to_forget() {
        let display = Display::<()>::new().expect("a display");
        let handle = display.handle();
        let wm_base = XdgWmBase::from_id(&handle, ObjectId::null()).expect("an inert object");
        let xdg_surface = XdgSurface::from_id(&handle, ObjectId::null()).expect("an inert object");
        XdgShellState::ping(&wm_base, Serial::from(1));
        forget(&wm_base, &xdg_surface);
        assert!(wm_base.data::<WmBaseData>().is_none());
    }
}
