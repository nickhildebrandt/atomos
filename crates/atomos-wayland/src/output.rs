// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; cut and changed for atomos as decision 0112 records.

//! `wl_output`: a screen as clients are told of it -- its name, its
//! physical size, its mode, scale and transform -- each one a global of its
//! own, and every client that bound it told again when it changes; and the
//! surfaces shown on it, each told by `wl_surface.enter` and `leave` with
//! every instance of it its client holds, one bound later among them.
//!
//! Its scale is the one type of a monitor's scale,
//! `atomos_display_scale`'s [`Scale`], in 120ths: what the compositor
//! draws at, told to clients of `wp_fractional_scale_v1` as it is and to
//! every other as its ceiling.

use std::sync::{Arc, Mutex};

use atomos_display_scale::Scale;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::wayland::server::wl_output::{self, Subpixel, WlOutput};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::backend::{ClientId, GlobalId};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

use crate::geometry::{Logical, Physical, Point, Rectangle, Size, Transform};
use crate::locking::locked;

/// The version of `wl_output` served: 4, which adds the output's name and
/// description.
pub const OUTPUT_VERSION: u32 = 4;

/// A mode: the size in pixels and the refresh rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode {
    /// The size in pixels.
    pub size: Size<Physical>,
    /// The refresh rate in millihertz.
    pub refresh: i32,
}

/// What an output is, which does not change while it is plugged in: its
/// texts held as the wire carries them, each made once and told to every
/// client that binds the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The connector's name, `DP-1` or `HEADLESS-1`, unique among outputs.
    pub name: WireString,
    /// What the output is, for a person.
    pub description: WireString,
    /// Its manufacturer.
    pub make: WireString,
    /// Its model.
    pub model: WireString,
    /// Its size in millimetres; nought where unknown.
    pub size_millimetres: Size<Physical>,
}

/// What an output is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// The mode it shows.
    pub mode: Mode,
    /// How its content is turned.
    pub transform: Transform,
    /// The scale it shows the logical space at.
    pub scale: Scale,
    /// Where its top left corner lies in the logical space.
    pub location: Point<Logical>,
}

impl State {
    /// The size it shows of the logical space: its mode, turned, at its
    /// scale -- the one measure of an output's area, for the desktop's
    /// layout and every surface configured to fill an output.
    #[must_use]
    pub fn logical_size(&self) -> Size<Logical> {
        self.transform.size(self.mode.size).to_logical(self.scale)
    }

    /// The area of the logical space it shows.
    #[must_use]
    pub fn area(&self) -> Rectangle<Logical> {
        Rectangle::new(self.location, self.logical_size())
    }
}

#[derive(Debug)]
struct Inner {
    identity: Identity,
    state: State,
    instances: Vec<WlOutput>,
    /// The surfaces shown on it, each told by `wl_surface.enter`.
    surfaces: Vec<WlSurface>,
}

/// An output, shared by the compositor and its global; a clone is the same
/// output.
#[derive(Debug, Clone)]
pub struct Output {
    inner: Arc<Mutex<Inner>>,
}

impl PartialEq for Output {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Output {
    /// An output with what it is and what it shows.
    #[must_use]
    pub fn new(identity: Identity, state: State) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                identity,
                state,
                instances: Vec::new(),
                surfaces: Vec::new(),
            })),
        }
    }

    /// Its global, made on `display`: clients see the output from now on.
    #[must_use]
    pub fn create_global<D>(&self, display: &DisplayHandle) -> GlobalId
    where
        D: GlobalDispatch<WlOutput, Output> + 'static,
    {
        display.create_global::<D, WlOutput, Output>(OUTPUT_VERSION, self.clone())
    }

    /// Its connector's name.
    #[must_use]
    pub fn name(&self) -> String {
        locked(&self.inner).identity.name.as_str().to_owned()
    }

    /// What it is.
    #[must_use]
    pub fn identity(&self) -> Identity {
        locked(&self.inner).identity.clone()
    }

    /// What it shows now.
    #[must_use]
    pub fn state(&self) -> State {
        locked(&self.inner).state
    }

    /// Shows `state` from now on, and tells every client that bound the
    /// output what changed.
    pub fn change(&self, state: State) {
        let mut inner = locked(&self.inner);
        inner.state = state;
        for instance in &inner.instances {
            describe(instance, &inner.identity, &state);
        }
    }

    /// The `wl_output` objects of this output that `client` holds: each
    /// one its presentation feedback names (`sync_output`).
    #[must_use]
    pub(crate) fn instances_of(&self, client: &ClientId) -> Vec<WlOutput> {
        of_client(&locked(&self.inner).instances, client)
    }

    /// Whether `instance` is one of this output's.
    #[must_use]
    pub fn owns(&self, instance: &WlOutput) -> bool {
        locked(&self.inner).instances.contains(instance)
    }

    /// Whether `surface` is shown on it, as its client was told.
    #[must_use]
    pub fn shows(&self, surface: &WlSurface) -> bool {
        locked(&self.inner).surfaces.contains(surface)
    }

    /// `surface` is shown on it from now on: its client is told by
    /// `wl_surface.enter` with every `wl_output` of this output it holds,
    /// and with each it binds later, as Mutter's `handle_output_bound`
    /// tells a surface on the output. Nothing for a surface shown on it
    /// already.
    pub fn enter(&self, surface: &WlSurface) {
        // A surface destroyed, or of no client any more, is on no output.
        let Some(client) = surface.client().filter(|_| surface.is_alive()) else {
            return;
        };
        let mut inner = locked(&self.inner);
        if inner.surfaces.contains(surface) {
            return;
        }
        for instance in of_client(&inner.instances, &client.id()) {
            surface.enter(&instance);
        }
        inner.surfaces.push(surface.clone());
    }

    /// `surface` is no longer shown on it: its client is told by
    /// `wl_surface.leave` with every `wl_output` of this output it holds.
    /// Nothing for a surface not shown on it.
    pub fn leave(&self, surface: &WlSurface) {
        let mut inner = locked(&self.inner);
        let Some(index) = inner.surfaces.iter().position(|held| held == surface) else {
            return;
        };
        let held = inner.surfaces.swap_remove(index);
        if let Some(client) = held.client() {
            for instance in of_client(&inner.instances, &client.id()) {
                surface.leave(&instance);
            }
        }
    }

    /// `surface` is forgotten, its client told nothing: the surface is
    /// destroyed, as Mutter drops a destroyed surface's outputs.
    pub fn forget(&self, surface: &WlSurface) {
        let mut inner = locked(&self.inner);
        if let Some(index) = inner.surfaces.iter().position(|held| held == surface) {
            inner.surfaces.swap_remove(index);
        }
    }

    /// Every surface shown on it leaves it: the output is gone.
    pub fn leave_all(&self) {
        let mut inner = locked(&self.inner);
        for surface in std::mem::take(&mut inner.surfaces) {
            if let Some(client) = surface.client() {
                for instance in of_client(&inner.instances, &client.id()) {
                    surface.leave(&instance);
                }
            }
        }
    }
}

/// The instances of `instances` held by `client`.
fn of_client(instances: &[WlOutput], client: &ClientId) -> Vec<WlOutput> {
    instances
        .iter()
        .filter(|instance| instance.client().is_some_and(|held| held.id() == *client))
        .cloned()
        .collect()
}

/// Everything a client is told of an output, then `done`: each event only
/// to an instance bound at its version or later, as the protocol says --
/// libwayland ends a client handed an event its version does not know (a
/// GTK 4 client binds version 3, and was ended by `name`).
fn describe(instance: &WlOutput, identity: &Identity, state: &State) {
    let version = instance.version();
    instance.geometry(
        state.location.x,
        state.location.y,
        identity.size_millimetres.width,
        identity.size_millimetres.height,
        Subpixel::Unknown,
        identity.make.clone(),
        identity.model.clone(),
        state.transform.into(),
    );
    instance.mode(
        wl_output::Mode::CURRENT | wl_output::Mode::PREFERRED,
        state.mode.size.width,
        state.mode.size.height,
        state.mode.refresh,
    );
    if version >= wl_output::EVENT_SCALE_SINCE {
        instance.scale(state.scale.integer());
    }
    if version >= wl_output::EVENT_NAME_SINCE {
        instance.name(identity.name.clone());
    }
    if version >= wl_output::EVENT_DESCRIPTION_SINCE {
        instance.description(identity.description.clone());
    }
    if version >= wl_output::EVENT_DONE_SINCE {
        instance.done();
    }
}

impl<D> GlobalDispatch<WlOutput, Output, D> for Output
where
    D: GlobalDispatch<WlOutput, Output> + Dispatch<WlOutput, Output> + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WlOutput>,
        output: &Output,
        data_init: &mut DataInit<'_, D>,
    ) {
        let instance = data_init.init(resource, output.clone());
        let mut inner = locked(&output.inner);
        describe(&instance, &inner.identity, &inner.state);
        // A surface of the client shown on the output already is told it
        // is on this instance too.
        let client = instance.client().map(|client| client.id());
        for surface in &inner.surfaces {
            if surface.is_alive() && surface.client().map(|held| held.id()) == client {
                surface.enter(&instance);
            }
        }
        inner.instances.push(instance);
    }
}

impl<D> Dispatch<WlOutput, Output, D> for Output
where
    D: Dispatch<WlOutput, Output> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _instance: &WlOutput,
        _request: wl_output::Request,
        _output: &Output,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Release, the one request: the destructor forgets the instance.
    }

    fn destroyed(_state: &mut D, _client: ClientId, instance: &WlOutput, output: &Output) {
        locked(&output.inner)
            .instances
            .retain(|held| held.id() != instance.id());
    }
}

/// Delegates `wl_output` to [`Output`] for the compositor's state type
/// `$state`.
#[macro_export]
macro_rules! delegate_output {
    ($state:ty) => {
        wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_output::WlOutput: $crate::output::Output] => $crate::output::Output);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_output::WlOutput: $crate::output::Output] => $crate::output::Output);
    };
}
