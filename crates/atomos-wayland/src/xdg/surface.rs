// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/shell/xdg/handlers/surface.rs`; restructured
//! for atomos.
//!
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

use crate::compositor::{IMPLEMENTATION, Role, give_role, with_inner};
use crate::geometry::{Point, Rectangle, Size};
use crate::locking::locked;
use crate::serial::Serial;
use crate::xdg::wm_base::forget;
use crate::xdg::{
    Kind, PopupConfigure, PopupData, PopupState, PopupSurface, Positioner, PositionerData,
    RoleState, ToplevelData, ToplevelState, ToplevelSurface, XdgShellHandler, XdgShellState,
    offered,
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
        // The slot is filled as the object is made, before a request of it
        // is read: there is no case without it to handle.
        let _role = data
            .role()
            .inspect(|role| requested(xdg_surface, &request, data, role));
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
        // The slot is filled as the object is made, before a request of it
        // is read, and emptied only as it goes: a request read with it empty
        // is the compositor's fault.
        let Some(role) = data.role() else {
            return match making {
                xdg_surface::Making::GetToplevel { id } => {
                    data_init.refuse_on_display(id, IMPLEMENTATION, NO_ROLE_STATE)
                }
                xdg_surface::Making::GetPopup { id, .. } => {
                    data_init.refuse_on_display(id, IMPLEMENTATION, NO_ROLE_STATE)
                }
            };
        };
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

/// Why a role object is refused where the `xdg_surface`'s role state is
/// gone, which no client can bring about.
const NO_ROLE_STATE: &str = "the xdg_surface has no role state";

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
    locked(&role.inner).kind = Kind::Toplevel(Box::new(ToplevelState {
        resource: Some(resource),
        title: None,
        app_id: None,
        tag: None,
        dialog: None,
        named: None,
        parent: None,
        pending: crate::xdg::ToplevelConfigure::default(),
        sent: VecDeque::new(),
        acknowledged: None,
        acknowledged_serial: None,
        capabilities,
        withheld: Vec::new(),
        capabilities_changed: false,
    }));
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
        Some(parent)
            if parent
                .role()
                .is_none_or(|role| matches!(locked(&role.inner).kind, Kind::Undecided)) =>
        {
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

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use atomos_testkit::wire;
    use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
    use atomos_wayland_protocols::xdg_shell::server::xdg_surface::XdgSurface;
    use atomos_wayland_server::{Display, Resource};

    use super::{NO_ROLE_STATE, XdgSurfaceData};
    use crate::compositor::{CompositorHandler, CompositorState, IMPLEMENTATION};
    use crate::locking::locked;
    use crate::retained::{Retained, RetainedHandler};
    use crate::serial::SerialCounter;
    use crate::xdg::{
        PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
    };

    /// A compositor of surfaces and xdg-shell alone, counting the role
    /// objects made.
    struct Compositor {
        xdg_shell: XdgShellState,
        retained: Retained,
        made: usize,
    }

    impl RetainedHandler for Compositor {
        fn retained(&self) -> &Retained {
            &self.retained
        }
    }

    impl CompositorHandler for Compositor {
        fn commit(&mut self, _surface: &WlSurface) {}
    }

    impl XdgShellHandler for Compositor {
        fn xdg_shell_state(&mut self) -> &mut XdgShellState {
            &mut self.xdg_shell
        }

        fn new_toplevel(&mut self, _toplevel: ToplevelSurface) {
            self.made += 1;
        }

        fn new_popup(&mut self, _popup: PopupSurface) {
            self.made += 1;
        }

        fn acts_on(&self, _request: &WindowRequest) -> bool {
            false
        }
    }

    crate::delegate_compositor!(Compositor);
    crate::delegate_xdg_shell!(Compositor);

    /// `bytes` written by `peer`, dispatched and answered: the events it is
    /// sent.
    fn turn(
        display: &mut Display<Compositor>,
        state: &mut Compositor,
        peer: &mut UnixStream,
        bytes: &[u8],
    ) -> Vec<wire::Event> {
        peer.write_all(bytes).expect("written");
        display.dispatch_clients(state).expect("dispatched");
        display.flush_clients().expect("flushed");
        wire::read_events(peer).expect("its events")
    }

    /// Verifies: R22.32. Technique: error guessing -- the role state's slot
    /// of an `xdg_surface` emptied before a role object is asked of it,
    /// which no client can do: the slot is filled as the object is made
    /// and emptied as it goes. Oracle: specification -- asking for a window
    /// or a popup then is the compositor's fault, and the client is ended
    /// with `wl_display.error` `implementation`; the neighbour is served
    /// on.
    #[test]
    fn a_role_object_asked_of_an_xdg_surface_without_its_role_state_ends_the_client() {
        // xdg_surface.get_toplevel of the client's object 7; or a
        // positioner made (xdg_wm_base.create_positioner, object 7) and
        // get_popup of object 8 of no parent placed by it -- a client's new
        // ids come in order.
        let toplevel = wire::message(6, 1, &[7]);
        let popup = [wire::message(4, 1, &[7]), wire::message(6, 2, &[8, 0, 7])].concat();
        for asked in [toplevel, popup] {
            let mut display = Display::<Compositor>::new(crate::quota::IDS).expect("a display");
            let mut handle = display.handle();
            let _compositor = CompositorState::new::<Compositor>(&handle);
            let mut state = Compositor {
                xdg_shell: XdgShellState::new::<Compositor>(
                    &handle,
                    Arc::new(SerialCounter::new()),
                ),
                retained: Retained::new(),
                made: 0,
            };
            let (theirs, mut peer) = UnixStream::pair().expect("a socket pair");
            let client = handle
                .insert_client(theirs, Arc::new(()))
                .expect("a client");
            let (neighbours, mut neighbour) = UnixStream::pair().expect("a socket pair");
            let _neighbour = handle
                .insert_client(neighbours, Arc::new(()))
                .expect("a client");
            let told = turn(&mut display, &mut state, &mut peer, &wire::get_registry(2));
            let globals = wire::globals(&told, 2);
            let bound = |interface: &str, id: u32| {
                let (name, _, version) = globals
                    .iter()
                    .find(|(_, named, _)| named == interface)
                    .expect("the global");
                wire::bind(2, *name, interface, *version, id)
            };
            // wl_compositor as object 3, xdg_wm_base as 4; a surface, 5,
            // and its xdg_surface, 6.
            let made = [
                bound("wl_compositor", 3),
                bound("xdg_wm_base", 4),
                wire::message(3, 0, &[5]),
                wire::message(4, 2, &[6, 5]),
            ]
            .concat();
            let told = turn(&mut display, &mut state, &mut peer, &made);
            assert_eq!(wire::error(&told), None, "{told:?}");
            let object = handle
                .backend_handle()
                .object_for_protocol_id(&client.id(), XdgSurface::interface(), 6)
                .expect("the xdg_surface");
            let xdg_surface = XdgSurface::from_id(&handle, object).expect("an xdg_surface");
            let data = xdg_surface
                .data::<XdgSurfaceData>()
                .expect("an xdg_surface's data");
            assert!(locked(&data.role).take().is_some());
            let told = turn(&mut display, &mut state, &mut peer, &asked);
            assert_eq!(
                wire::error(&told),
                Some((IMPLEMENTATION, NO_ROLE_STATE.to_owned()))
            );
            assert_eq!(state.made, 0, "no role object made");
            let told = turn(&mut display, &mut state, &mut neighbour, &wire::sync(2));
            assert!(
                told.iter()
                    .any(|event| (event.object, event.opcode) == (2, 0)),
                "the neighbour answered: {told:?}"
            );
        }
    }
}
