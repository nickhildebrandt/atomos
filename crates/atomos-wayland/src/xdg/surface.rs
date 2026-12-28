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
use wayland_server::backend::ClientId;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, New, Resource};

use crate::compositor::{Role, give_role, with_inner};
use crate::geometry::{Point, Rectangle, Size};
use crate::locking::locked;
use crate::serial::Serial;
use crate::xdg::wm_base::forget;
use crate::xdg::{
    Kind, PopupConfigure, PopupData, PopupState, PopupSurface, Positioner, PositionerData,
    RoleState, ToplevelData, ToplevelState, ToplevelSurface, XdgShellHandler, XdgShellState,
    offered, shell_error,
};

/// What an `xdg_surface` carries: its surface, and its role state once the
/// global made it.
#[derive(Debug)]
pub struct XdgSurfaceData {
    pub(crate) role: Arc<Mutex<Option<Arc<RoleState>>>>,
    pub(crate) surface: WlSurface,
    /// The shell object it was made by, which forgets it when it goes.
    pub(crate) wm_base: XdgWmBase,
}

impl XdgSurfaceData {
    fn role(&self) -> Option<Arc<RoleState>> {
        locked(&self.role).clone()
    }
}

impl<D> Dispatch<XdgSurface, XdgSurfaceData, D> for XdgShellState
where
    D: Dispatch<XdgSurface, XdgSurfaceData>
        + Dispatch<XdgToplevel, ToplevelData>
        + Dispatch<XdgPopup, PopupData>
        + XdgShellHandler
        + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        xdg_surface: &XdgSurface,
        request: xdg_surface::Request,
        data: &XdgSurfaceData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) {
        // The slot is filled as the object is made, before a request of it
        // is read.
        if let Some(role) = data.role() {
            requested(state, xdg_surface, request, data, role, data_init);
        }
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
        // The role state names this object, whose slot holds the role
        // state: emptied, the two no longer hold each other, and go -- with
        // the surface, the shell object and the window's state they hold --
        // once the compositor's handles of the window are gone. Left full,
        // every window a client ever made stayed in memory after it
        // (atomos_testkit::retained found it, 2026-12-24).
        locked(&data.role).take();
    }
}

/// One request of an `xdg_surface` whose role state is `role`.
fn requested<D>(
    state: &mut D,
    xdg_surface: &XdgSurface,
    request: xdg_surface::Request,
    data: &XdgSurfaceData,
    role: Arc<RoleState>,
    data_init: &mut DataInit<'_, D>,
) where
    D: Dispatch<XdgSurface, XdgSurfaceData>
        + Dispatch<XdgToplevel, ToplevelData>
        + Dispatch<XdgPopup, PopupData>
        + XdgShellHandler
        + 'static,
{
    match request {
        xdg_surface::Request::GetToplevel { id } => {
            get_toplevel(state, xdg_surface, data, role, id, data_init);
        }
        xdg_surface::Request::GetPopup {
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
            acknowledge(&role, xdg_surface, Serial::from(serial));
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
) where
    D: Dispatch<XdgToplevel, ToplevelData> + XdgShellHandler + 'static,
{
    if !undecided(&role, xdg_surface) {
        return;
    }
    if give_role(&data.surface, Role::XdgToplevel).is_err() {
        let wm_base = locked(&role.inner).wm_base.clone();
        shell_error(
            &wm_base,
            xdg_wm_base::Error::Role,
            "the surface has another role",
        );
        return;
    }
    let resource = data_init.init(
        id,
        ToplevelData {
            role: role.clone(),
            surface: data.surface.clone(),
        },
    );
    let capabilities = offered(&*state);
    locked(&role.inner).kind = Kind::Toplevel(Box::new(ToplevelState {
        resource: Some(resource),
        title: None,
        app_id: None,
        tag: None,
        named: None,
        parent: None,
        pending: crate::xdg::ToplevelConfigure::default(),
        sent: VecDeque::new(),
        acknowledged: None,
        acknowledged_serial: None,
        capabilities,
        retained: None,
    }));
    let toplevel = ToplevelSurface {
        surface: data.surface.clone(),
        role,
        serials: state.xdg_shell_state().serials.clone(),
    };
    state.new_toplevel(toplevel);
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
) where
    D: Dispatch<XdgPopup, PopupData> + XdgShellHandler + 'static,
{
    let positioner = positioner
        .data::<PositionerData>()
        .map_or_else(Positioner::default, PositionerData::positioner);
    let wm_base = locked(&role.inner).wm_base.clone();
    if !positioner.is_complete() {
        shell_error(
            &wm_base,
            xdg_wm_base::Error::InvalidPositioner,
            "a popup's positioner needs a size and an anchor rectangle",
        );
        return;
    }
    if !undecided(&role, xdg_surface) {
        return;
    }
    if give_role(&data.surface, Role::XdgPopup).is_err() {
        shell_error(
            &wm_base,
            xdg_wm_base::Error::Role,
            "the surface has another role",
        );
        return;
    }
    let parent = match parent
        .as_ref()
        .and_then(|parent| parent.data::<XdgSurfaceData>())
    {
        // xdg-shell lets another protocol name a popup's parent; atomos
        // serves none that does, so a popup is made with its parent, as
        // Mutter asks (xdg_wm_base.invalid_popup_parent).
        None => {
            shell_error(
                &wm_base,
                xdg_wm_base::Error::InvalidPopupParent,
                "a popup is made with its parent: no other protocol names one",
            );
            return;
        }
        // A parent is a window or a popup: an xdg_surface with no role
        // object yet is neither (xdg_wm_base.invalid_popup_parent).
        Some(parent)
            if parent
                .role()
                .is_none_or(|role| matches!(locked(&role.inner).kind, Kind::Undecided)) =>
        {
            shell_error(
                &wm_base,
                xdg_wm_base::Error::InvalidPopupParent,
                "a popup's parent is a window or a popup, not an xdg_surface without a role",
            );
            return;
        }
        Some(parent) => parent.surface.clone(),
    };
    let resource = data_init.init(
        id,
        PopupData {
            role: role.clone(),
            surface: data.surface.clone(),
        },
    );
    locked(&role.inner).kind = Kind::Popup(Box::new(PopupState {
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
    }));
    let popup = PopupSurface {
        surface: data.surface.clone(),
        role,
        serials: state.xdg_shell_state().serials.clone(),
    };
    state.xdg_shell_state().popups.push(popup.clone());
    state.new_popup(popup);
}

/// Whether the surface has no role object yet; where it has, the client is
/// told so.
fn undecided(role: &RoleState, xdg_surface: &XdgSurface) -> bool {
    if matches!(locked(&role.inner).kind, Kind::Undecided) {
        return true;
    }
    xdg_surface.post_error(
        xdg_surface::Error::AlreadyConstructed,
        "the xdg_surface already has a role object",
    );
    false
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
            .map(|configure| {
                state.acknowledged = Some(configure);
                state.acknowledged_serial = Some(serial);
            })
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
