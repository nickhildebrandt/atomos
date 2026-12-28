// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; restructured for atomos as decision 0112 records.

//! `xdg_surface`: a surface on its way to becoming a window or a popup --
//! its role object, its window geometry, and the acknowledgement of each
//! configure.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_popup::XdgPopup;
use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::XdgPositioner;
use atomos_wayland_protocols::xdg_shell::server::xdg_surface::{self, XdgSurface};
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::XdgToplevel;
use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::{self, XdgWmBase};
use atomos_wayland_server::ClientId;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, Make, New, Resource, Taken,
};

use crate::compositor::{Role, give_role, with_inner};
use crate::geometry::{Point, Rectangle, Size};
use crate::locking::locked;
use crate::serial::Serial;
use crate::xdg::wm_base::forget;
use crate::xdg::{
    Kind, PopupConfigure, PopupData, PopupState, PopupSurface, Positioner, PositionerData,
    RoleInner, RoleState, ToplevelData, ToplevelState, ToplevelSurface, XdgShellHandler,
    XdgShellState, offered,
};

/// What an `xdg_surface` carries: its surface, and the state of its role,
/// made with it.
#[derive(Debug)]
pub struct XdgSurfaceData {
    /// The role's state, shared with the surface's [`RoleState`]: made
    /// before the object, which the role state then names.
    pub(crate) state: Arc<Mutex<RoleInner>>,
    pub(crate) surface: WlSurface,
    /// The shell object it was made by, which forgets it when it goes.
    pub(crate) wm_base: XdgWmBase,
}

impl XdgSurfaceData {
    /// The role state of `xdg_surface`, the object this data is of.
    fn role(&self, xdg_surface: &XdgSurface) -> Arc<RoleState> {
        Arc::new(RoleState {
            xdg_surface: xdg_surface.clone(),
            inner: self.state.clone(),
        })
    }
}

impl<D> Dispatch<XdgSurface, XdgSurfaceData, D> for XdgShellState
where
    D: Dispatch<XdgSurface, XdgSurfaceData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        xdg_surface: &XdgSurface,
        request: xdg_surface::Request,
        data: &XdgSurfaceData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let role = data.role(xdg_surface);
        requested(xdg_surface, &request, data, &role);
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        xdg_surface: &XdgSurface,
        data: &XdgSurfaceData,
    ) {
        forget(&data.wm_base, xdg_surface);
        // The surface keeps its role; its xdg-shell state goes with this
        // object, and a new xdg_surface may begin it again.
        with_inner(&data.surface, |inner| inner.xdg = None);
    }
}

impl<D> Make<XdgSurface, XdgSurfaceData, D> for XdgShellState
where
    D: Dispatch<XdgToplevel, ToplevelData>
        + Dispatch<XdgPopup, PopupData>
        + XdgShellHandler
        + 'static,
{
    fn make(
        state: &mut D,
        _client: &Client,
        xdg_surface: &XdgSurface,
        making: xdg_surface::Making,
        data: &XdgSurfaceData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let role = data.role(xdg_surface);
        match making {
            xdg_surface::Making::GetToplevel { id } => {
                get_toplevel(state, xdg_surface, data, role, id, data_init)
            }
            xdg_surface::Making::GetPopup {
                id,
                parent,
                positioner,
            } => get_popup(
                state,
                xdg_surface,
                data,
                role,
                (id, parent, &positioner),
                data_init,
            ),
        }
    }
}

/// Why a second role object of one `xdg_surface` is refused.
const ALREADY_CONSTRUCTED: &str = "the xdg_surface already has a role object";

/// One request of an `xdg_surface` whose role state is `role` that makes
/// no object.
fn requested(
    xdg_surface: &XdgSurface,
    request: &xdg_surface::Request,
    data: &XdgSurfaceData,
    role: &RoleState,
) {
    match *request {
        xdg_surface::Request::SetWindowGeometry {
            x,
            y,
            width,
            height,
        } => {
            if matches!(locked(&role.inner).kind, Kind::Undecided) {
                xdg_surface.post_error(
                    xdg_surface::Error::NotConstructed,
                    "the window geometry is set once the surface has its role",
                );
                return;
            }
            if width <= 0 || height <= 0 {
                xdg_surface.post_error(
                    xdg_surface::Error::InvalidSize,
                    "a window geometry's size must be positive",
                );
                return;
            }
            with_inner(&data.surface, |inner| {
                inner.pending.window_geometry =
                    Some(Rectangle::new(Point::new(x, y), Size::new(width, height)));
            });
        }
        xdg_surface::Request::AckConfigure { serial } => {
            acknowledge(role, xdg_surface, Serial::from(serial));
        }
        xdg_surface::Request::Destroy => {
            // Only once the role object is gone.
            let role_alive = match &locked(&role.inner).kind {
                Kind::Toplevel(toplevel) => toplevel.resource.is_some(),
                Kind::Popup(popup) => popup.resource.is_some(),
                Kind::Undecided => false,
            };
            if role_alive {
                xdg_surface.post_error(
                    xdg_surface::Error::DefunctRoleObject,
                    "an xdg_surface was destroyed before its role object",
                );
            }
        }
    }
}

/// `xdg_surface.get_toplevel`: gives the surface the toplevel role.
fn get_toplevel<D>(
    state: &mut D,
    xdg_surface: &XdgSurface,
    data: &XdgSurfaceData,
    role: Arc<RoleState>,
    id: New<XdgToplevel>,
    data_init: &mut DataInit<'_, D>,
) -> Taken
where
    D: Dispatch<XdgToplevel, ToplevelData> + XdgShellHandler + 'static,
{
    if !undecided(&role) {
        return data_init.refuse_on(
            id,
            &xdg_surface.id(),
            xdg_surface::Error::AlreadyConstructed,
            ALREADY_CONSTRUCTED,
        );
    }
    if give_role(&data.surface, Role::XdgToplevel).is_err() {
        let wm_base = locked(&role.inner).wm_base.clone();
        return data_init.refuse_on(
            id,
            &wm_base.id(),
            xdg_wm_base::Error::Role,
            "the surface has another role",
        );
    }
    let (resource, taken) = data_init.init(
        id,
        ToplevelData {
            role: role.clone(),
            surface: data.surface.clone(),
        },
    );
    let capabilities = offered(&*state);
    locked(&role.inner).kind = Kind::Toplevel(ToplevelState {
        resource: Some(resource),
        title: None,
        app_id: None,
        parent: None,
        pending: crate::xdg::ToplevelConfigure::default(),
        sent: VecDeque::new(),
        acknowledged: None,
        capabilities,
        retained: None,
    });
    let toplevel = ToplevelSurface {
        surface: data.surface.clone(),
        role,
        serials: state.xdg_shell_state().serials.clone(),
    };
    state.new_toplevel(toplevel);
    taken
}

/// `xdg_surface.get_popup`: gives the surface the popup role, placed by
/// `positioner` against `parent`.
fn get_popup<D>(
    state: &mut D,
    xdg_surface: &XdgSurface,
    data: &XdgSurfaceData,
    role: Arc<RoleState>,
    (id, parent, positioner): (New<XdgPopup>, Option<XdgSurface>, &XdgPositioner),
    data_init: &mut DataInit<'_, D>,
) -> Taken
where
    D: Dispatch<XdgPopup, PopupData> + XdgShellHandler + 'static,
{
    let positioner = positioner
        .data::<PositionerData>()
        .map_or_else(Positioner::default, PositionerData::positioner);
    let wm_base = locked(&role.inner).wm_base.clone();
    if !positioner.is_complete() {
        return data_init.refuse_on(
            id,
            &wm_base.id(),
            xdg_wm_base::Error::InvalidPositioner,
            "a popup's positioner needs a size and an anchor rectangle",
        );
    }
    if !undecided(&role) {
        return data_init.refuse_on(
            id,
            &xdg_surface.id(),
            xdg_surface::Error::AlreadyConstructed,
            ALREADY_CONSTRUCTED,
        );
    }
    if give_role(&data.surface, Role::XdgPopup).is_err() {
        return data_init.refuse_on(
            id,
            &wm_base.id(),
            xdg_wm_base::Error::Role,
            "the surface has another role",
        );
    }
    let parent = match parent
        .as_ref()
        .and_then(|parent| parent.data::<XdgSurfaceData>())
    {
        // xdg-shell lets another protocol name a popup's parent; atomos
        // serves none that does, so a popup is made with its parent, as
        // Mutter asks (xdg_wm_base.invalid_popup_parent).
        None => {
            return data_init.refuse_on(
                id,
                &wm_base.id(),
                xdg_wm_base::Error::InvalidPopupParent,
                "a popup is made with its parent: no other protocol names one",
            );
        }
        // A parent is a window or a popup: an xdg_surface with no role
        // object yet is neither (xdg_wm_base.invalid_popup_parent).
        Some(parent) if matches!(locked(&parent.state).kind, Kind::Undecided) => {
            return data_init.refuse_on(
                id,
                &wm_base.id(),
                xdg_wm_base::Error::InvalidPopupParent,
                "a popup's parent is a window or a popup, not an xdg_surface without a role",
            );
        }
        Some(parent) => parent.surface.clone(),
    };
    let (resource, taken) = data_init.init(
        id,
        PopupData {
            role: role.clone(),
            surface: data.surface.clone(),
        },
    );
    locked(&role.inner).kind = Kind::Popup(PopupState {
        resource: Some(resource),
        parent,
        positioner,
        pending: PopupConfigure {
            geometry: positioner.geometry(),
            token: None,
        },
        sent: VecDeque::new(),
        acknowledged: None,
        grabbed: false,
    });
    let popup = PopupSurface {
        surface: data.surface.clone(),
        role,
        serials: state.xdg_shell_state().serials.clone(),
    };
    state.xdg_shell_state().popups.push(popup.clone());
    state.new_popup(popup);
    taken
}

/// Whether the surface has no role object yet.
fn undecided(role: &RoleState) -> bool {
    matches!(locked(&role.inner).kind, Kind::Undecided)
}

/// The configure of `serial` acknowledged: it and every older one leave the
/// queue, and it is what the surface shows next.
fn acknowledge(role: &RoleState, xdg_surface: &XdgSurface, serial: Serial) {
    let mut inner = locked(&role.inner);
    let found = match &mut inner.kind {
        Kind::Undecided => {
            drop(inner);
            xdg_surface.post_error(
                xdg_surface::Error::NotConstructed,
                "a configure is acknowledged once the surface has its role",
            );
            return;
        }
        Kind::Toplevel(state) => taken(&mut state.sent, serial)
            .map(|configure| state.acknowledged = Some(configure))
            .is_some(),
        Kind::Popup(state) => taken(&mut state.sent, serial)
            .map(|configure| state.acknowledged = Some(configure))
            .is_some(),
    };
    if found {
        inner.configured = true;
    } else {
        drop(inner);
        xdg_surface.post_error(
            xdg_surface::Error::InvalidSerial,
            format!(
                "no configure awaits an answer with the serial {}",
                u32::from(serial)
            ),
        );
    }
}

/// The configure of `serial` taken from `sent` with every older one; `None`
/// where none has that serial.
fn taken<T>(sent: &mut VecDeque<(Serial, T)>, serial: Serial) -> Option<T> {
    let at = sent.iter().position(|(held, _)| *held == serial)?;
    sent.drain(..=at).last().map(|(_, configure)| configure)
}
