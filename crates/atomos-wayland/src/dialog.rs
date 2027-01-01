// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! xdg-dialog: a window marked as a dialog of the window it belongs to
//! (`xdg_wm_dialog_v1`, staging), and as modal -- one the person answers,
//! or closes, before the window it belongs to is used again -- by which the
//! compositor attaches it to that window (`atomos-compositor`'s `dialog`).
//!
//! A client makes one `xdg_dialog_v1` for a window with `get_xdg_dialog`;
//! a second for a window that has one is the protocol's `already_used`
//! error, and once the first is destroyed the window may be given another.
//! The modal hint, `set_modal` and `unset_modal`, is kept with the window
//! while the object lives, read by [`crate::xdg::ToplevelSurface::is_modal`],
//! and told the compositor as it changes
//! ([`crate::xdg::XdgShellHandler::modal_changed`]): it is no state of a
//! commit, and Mutter applies it as it arrives too. Destroying the object
//! takes the hint back, as the protocol asks ("the compositor should
//! unapply its effects"), where Mutter keeps it. An object whose window's
//! `xdg_toplevel` is no longer alive is inert: its requests change nothing.
//!
//! The global is offered to every connection: it lets a client say
//! something of its own windows alone, nothing it could not show with
//! them. A client holds one object a window at most, and its objects count
//! against the bound every client's objects do
//! ([`crate::quota::OBJECTS`]).

use atomos_wayland_protocols::xdg_dialog::server::xdg_dialog_v1::{self, XdgDialogV1};
use atomos_wayland_protocols::xdg_dialog::server::xdg_wm_dialog_v1::{self, XdgWmDialogV1};
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::XdgToplevel;
use atomos_wayland_server::{
    Client, ClientId, DataInit, Dispatch, DisplayHandle, GlobalDispatch, GlobalId, Make, New,
    Resource, Taken,
};

use crate::xdg::{ToplevelData, XdgShellHandler};

/// The version of `xdg_wm_dialog_v1` served: 1, the only one.
pub const DIALOG_VERSION: u32 = 1;

/// The `xdg_wm_dialog_v1` global.
#[derive(Debug)]
pub struct DialogState {
    global: GlobalId,
}

impl DialogState {
    /// The global, made on `display`: public, as every application marks
    /// its own dialogs.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<XdgWmDialogV1, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, XdgWmDialogV1, ()>(DIALOG_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What a window's `xdg_dialog_v1` says of it, kept with the window while
/// the object lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Hint {
    /// Whether it is modal: `set_modal` last, not `unset_modal`.
    pub(crate) modal: bool,
}

/// What an `xdg_dialog_v1` carries: the window it marks.
#[derive(Debug)]
pub struct DialogData {
    toplevel: XdgToplevel,
}

impl<D> GlobalDispatch<XdgWmDialogV1, (), D> for DialogState
where
    D: GlobalDispatch<XdgWmDialogV1, ()>
        + Dispatch<XdgWmDialogV1, ()>
        + Make<XdgWmDialogV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<XdgWmDialogV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<XdgWmDialogV1, (), D> for DialogState
where
    D: Dispatch<XdgWmDialogV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &XdgWmDialogV1,
        request: xdg_wm_dialog_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: "does not affect the xdg_dialog_v1 objects generated
            // through it".
            xdg_wm_dialog_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<XdgWmDialogV1, (), D> for DialogState
where
    D: Dispatch<XdgDialogV1, DialogData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        manager: &XdgWmDialogV1,
        making: xdg_wm_dialog_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let xdg_wm_dialog_v1::Making::GetXdgDialog { id, toplevel } = making;
        let used = with_hint(&toplevel, |hint| hint.is_some()).unwrap_or(false);
        if used {
            return data_init.refuse_on(
                id,
                &manager.id(),
                xdg_wm_dialog_v1::Error::AlreadyUsed,
                "the window has a dialog object already",
            );
        }
        with_hint(&toplevel, |hint| *hint = Some(Hint::default()));
        data_init.init(id, DialogData { toplevel }).1
    }
}

impl<D> Dispatch<XdgDialogV1, DialogData, D> for DialogState
where
    D: Dispatch<XdgDialogV1, DialogData> + XdgShellHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        _dialog: &XdgDialogV1,
        request: xdg_dialog_v1::Request,
        data: &DialogData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let modal = match request {
            xdg_dialog_v1::Request::SetModal => true,
            xdg_dialog_v1::Request::UnsetModal => false,
            // Destroy: the destructor takes the hint back.
            xdg_dialog_v1::Request::Destroy => return,
        };
        set_modal(state, &data.toplevel, Some(Hint { modal }));
    }

    fn destroyed(state: &mut D, _client: ClientId, _dialog: &XdgDialogV1, data: &DialogData) {
        set_modal(state, &data.toplevel, None);
    }
}

/// `action` done on the dialog hint of the window of `toplevel`, where that
/// is alive.
fn with_hint<T>(toplevel: &XdgToplevel, action: impl FnOnce(&mut Option<Hint>) -> T) -> Option<T> {
    if !toplevel.is_alive() {
        return None;
    }
    toplevel
        .data::<ToplevelData>()?
        .with_state(|state| action(&mut state.dialog))
}

/// The window of `toplevel` given the dialog hint `hint` -- `None` where
/// its object went --, the compositor told where that made it modal or no
/// longer so.
fn set_modal<D: XdgShellHandler>(state: &mut D, toplevel: &XdgToplevel, hint: Option<Hint>) {
    let modal = |hint: Option<Hint>| hint.is_some_and(|hint| hint.modal);
    let was = with_hint(toplevel, |held| std::mem::replace(held, hint));
    if let Some(was) = was
        && modal(was) != modal(hint)
        && let Some(data) = toplevel.data::<ToplevelData>()
    {
        let window = data.handle(state.xdg_shell_state());
        state.modal_changed(window);
    }
}

/// Delegates xdg-dialog's interfaces to [`DialogState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_dialog {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::xdg_dialog::server::xdg_wm_dialog_v1::XdgWmDialogV1: ()] => $crate::dialog::DialogState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_dialog::server::xdg_wm_dialog_v1::XdgWmDialogV1: ()] => $crate::dialog::DialogState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::xdg_dialog::server::xdg_wm_dialog_v1::XdgWmDialogV1: ()] => $crate::dialog::DialogState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_dialog::server::xdg_dialog_v1::XdgDialogV1: $crate::dialog::DialogData] => $crate::dialog::DialogState);
    };
}
