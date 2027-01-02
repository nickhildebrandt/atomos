// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! xdg-toplevel-tag: which of its application's windows a window is, across
//! starts (`xdg_toplevel_tag_manager_v1`) -- "main window", "settings",
//! "e-mail composer" -- the Wayland form of X11's window role, by which the
//! compositor knows a window again after its program started anew and gives
//! it back its layout (decision 0361).
//!
//! A client tags a window with `set_toplevel_tag`, as part of its first
//! commit or at any time after, and the tag is kept with the window,
//! read by [`crate::xdg::ToplevelSurface::tag`]; a tag longer than
//! [`quota::TAG_BYTES`] names no window and is not kept, and the tag the
//! client set before it is forgotten with it. A tag is not unique: two
//! windows of one application may carry the same, which the compositor's
//! policy answers (several windows of one identity, each in a slot of its
//! own). The translated description, `set_toplevel_description`, which the
//! protocol offers for a list of windows a person reads, is not kept: no
//! part of the atomos Desktop shows one. A tag set on a window whose
//! `xdg_toplevel` is no longer alive changes nothing. A tag is counted
//! against its client's [`quota::RETAINED_BYTES`] while it is kept, as a
//! window's title is ([`crate::retained`]): a client is ended with
//! `wl_display.no_memory` rather than have the compositor keep a tag of
//! every one of its windows past that bound.

use atomos_wayland_protocols::xdg_toplevel_tag::server::xdg_toplevel_tag_manager_v1::{
    self, XdgToplevelTagManagerV1,
};
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, GlobalId, New, Resource, Taken,
};

use crate::quota;
use crate::retained::{Kept, RetainedHandler};
use crate::xdg::{ToplevelData, ToplevelState};

/// The version of `xdg_toplevel_tag_manager_v1` served: 1, the only one.
pub const TOPLEVEL_TAG_VERSION: u32 = 1;

/// The `xdg_toplevel_tag_manager_v1` global.
#[derive(Debug)]
pub struct ToplevelTagState {
    global: GlobalId,
}

impl ToplevelTagState {
    /// The global, made on `display`: public, as every application tags
    /// its own windows.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<XdgToplevelTagManagerV1, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, XdgToplevelTagManagerV1, ()>(TOPLEVEL_TAG_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

impl<D> GlobalDispatch<XdgToplevelTagManagerV1, (), D> for ToplevelTagState
where
    D: GlobalDispatch<XdgToplevelTagManagerV1, ()>
        + Dispatch<XdgToplevelTagManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<XdgToplevelTagManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<XdgToplevelTagManagerV1, (), D> for ToplevelTagState
where
    D: Dispatch<XdgToplevelTagManagerV1, ()> + RetainedHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        _manager: &XdgToplevelTagManagerV1,
        request: xdg_toplevel_tag_manager_v1::Request,
        _data: &(),
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        if let xdg_toplevel_tag_manager_v1::Request::SetToplevelTag { toplevel, tag } = request
            && let Some(data) = toplevel.data::<ToplevelData>()
        {
            let tag = String::from(tag);
            let tag = (tag.len() <= quota::TAG_BYTES).then_some(tag);
            data.put(state.retained(), client, handle, tag_field, tag);
        }
        // The description is not kept, and destroy ends nothing else.
    }
}

/// A window's tag, as [`ToplevelData::put`] sets it.
const fn tag_field(state: &mut ToplevelState) -> &mut Option<Kept<String>> {
    &mut state.tag
}

/// Delegates xdg-toplevel-tag's interface to [`ToplevelTagState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_toplevel_tag {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::xdg_toplevel_tag::server::xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1: ()] => $crate::toplevel_tag::ToplevelTagState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_toplevel_tag::server::xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1: ()] => $crate::toplevel_tag::ToplevelTagState);
    };
}
