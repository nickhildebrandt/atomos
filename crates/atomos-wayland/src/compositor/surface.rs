// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/compositor/handlers.rs`; restructured for
//! atomos.
//!
//! `wl_compositor` and `wl_surface`: making surfaces, and each request that
//! changes a surface's pending state or commits it.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_protocols::wayland::server::wl_compositor::{self, WlCompositor};
use atomos_wayland_protocols::wayland::server::wl_region::WlRegion;
use atomos_wayland_protocols::wayland::server::wl_surface::{self, WlSurface};
use atomos_wayland_server::ClientId;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};

use crate::compositor::{
    BufferAssignment, CompositorHandler, CompositorState, Damage, Held, Inner, Layer, RegionData,
    add_damage, commit, data_of, with_inner,
};
use crate::geometry::{Point, Rectangle, Size};
use crate::locking::locked;
use crate::quota::{self, Bound, Ending, refuse};
use crate::retained::{RetainedHandler, hold};

/// What a `wl_surface` of this crate carries: its state and its place in
/// the subsurface tree.
#[derive(Debug, Default)]
pub struct SurfaceData {
    pub(crate) inner: Mutex<Inner>,
    alive: AtomicBool,
}

impl SurfaceData {
    fn new() -> Self {
        Self {
            inner: Mutex::default(),
            alive: AtomicBool::new(true),
        }
    }

    /// Whether the surface is not yet destroyed.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        // Ordering: Acquire -- pairs with the Release store in `destroyed`; only the flag's
        // own value is read, the surface's state being behind its mutex.
        self.alive.load(Ordering::Acquire)
    }
}

impl<D> GlobalDispatch<WlCompositor, (), D> for CompositorState
where
    D: GlobalDispatch<WlCompositor, ()>
        + Dispatch<WlCompositor, ()>
        + Make<WlCompositor, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WlCompositor>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WlCompositor, (), D> for CompositorState
where
    D: Dispatch<WlCompositor, ()>
        + Dispatch<WlSurface, SurfaceData>
        + Dispatch<WlRegion, RegionData>
        + CompositorHandler
        + RetainedHandler
        + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _compositor: &WlCompositor,
        request: wl_compositor::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the backend ends the object, and what it made
            // lives on.
            wl_compositor::Request::Release => {}
        }
    }
}

impl<D> Make<WlCompositor, (), D> for CompositorState
where
    D: Make<WlCompositor, ()>
        + Dispatch<WlSurface, SurfaceData>
        + Make<WlSurface, SurfaceData>
        + Dispatch<WlRegion, RegionData>
        + CompositorHandler
        + 'static,
{
    fn make(
        state: &mut D,
        _client: &Client,
        _compositor: &WlCompositor,
        making: wl_compositor::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            wl_compositor::Making::CreateSurface { id } => {
                let (surface, taken) = data_init.init(id, SurfaceData::new());
                state.new_surface(&surface);
                taken
            }
            wl_compositor::Making::CreateRegion { id } => {
                data_init.init(id, RegionData::default()).1
            }
        }
    }
}

/// The dispatch of an object that asks nothing of the compositor:
/// `wl_callback`, which has no requests, and `wl_buffer`, whose one request
/// is its destructor and whose data goes with it. One dispatch for both, as
/// what each needs is the same: nothing.
#[derive(Debug)]
pub struct Inert;

impl<I, U, D> Dispatch<I, U, D> for Inert
where
    I: Resource,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _resource: &I,
        _request: I::Request,
        _data: &U,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // A destructor's work is the backend's: the object and its data go.
    }
}

impl<D> Dispatch<WlSurface, SurfaceData, D> for CompositorState
where
    D: Dispatch<WlSurface, SurfaceData>
        + Dispatch<WlCallback, ()>
        + CompositorHandler
        + RetainedHandler
        + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        surface: &WlSurface,
        request: wl_surface::Request,
        data: &SurfaceData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            wl_surface::Request::Attach { buffer, x, y } => {
                // Since version 5 an offset goes by wl_surface.offset alone.
                if surface.version() >= 5 && (x != 0 || y != 0) {
                    surface.post_error(
                        wl_surface::Error::InvalidOffset,
                        "an attach of version 5 or later moves nothing; wl_surface.offset does",
                    );
                    return;
                }
                let mut inner = locked(&data.inner);
                if x != 0 || y != 0 {
                    inner.pending.buffer_delta = Some(Point::new(x, y));
                }
                inner.pending.buffer = Some(buffer.map_or(BufferAssignment::Removed, |buffer| {
                    BufferAssignment::New(Held::attached(buffer))
                }));
            }
            wl_surface::Request::Damage {
                x,
                y,
                width,
                height,
            } => {
                damaged(
                    data,
                    Rectangle::new(Point::new(x, y), Size::new(width, height)),
                    Damage::Surface,
                );
                recount(state, client, handle, data);
            }
            wl_surface::Request::DamageBuffer {
                x,
                y,
                width,
                height,
            } => {
                damaged(
                    data,
                    Rectangle::new(Point::new(x, y), Size::new(width, height)),
                    Damage::Buffer,
                );
                recount(state, client, handle, data);
            }
            wl_surface::Request::SetOpaqueRegion { region } => {
                let region =
                    region.and_then(|region| region.data::<RegionData>().map(RegionData::snapshot));
                locked(&data.inner).pending.opaque_region = region;
                recount(state, client, handle, data);
            }
            wl_surface::Request::SetInputRegion { region } => {
                let region =
                    region.and_then(|region| region.data::<RegionData>().map(RegionData::snapshot));
                locked(&data.inner).pending.input_region = region;
                recount(state, client, handle, data);
            }
            wl_surface::Request::SetBufferTransform { transform } => match transform {
                WEnum::Value(transform) => {
                    locked(&data.inner).pending.buffer_transform = transform.into();
                }
                WEnum::Unknown(_) => surface.post_error(
                    wl_surface::Error::InvalidTransform,
                    "the buffer transform is none of wl_output's",
                ),
            },
            wl_surface::Request::SetBufferScale { scale } => {
                if scale < 1 {
                    surface.post_error(
                        wl_surface::Error::InvalidScale,
                        "the buffer scale must be 1 or more",
                    );
                    return;
                }
                locked(&data.inner).pending.buffer_scale = scale;
            }
            wl_surface::Request::Offset { x, y } => {
                locked(&data.inner).pending.buffer_delta = Some(Point::new(x, y));
            }
            wl_surface::Request::Commit => {
                if unbuffered_release(data) {
                    surface.post_error(
                        wl_surface::Error::NoBuffer,
                        "a release callback asks for the buffer of a commit that attaches none",
                    );
                    return;
                }
                // A commit a role's protocol refuses -- xdg-shell's, the
                // lock's, a viewport's -- ends the client with its error.
                if crate::compositor::pre_commit(surface) {
                    // What the update claimed of its subsurfaces' caches
                    // it counts as its own from now on: given back by them
                    // first, so that none is counted twice.
                    for child in commit(surface, client, handle, state) {
                        let _counted = recount_surface(state, client, handle, &child);
                    }
                    recount(state, client, handle, data);
                }
            }
            // Its work is the resource's destructor's.
            wl_surface::Request::Destroy => {}
        }
    }

    fn destroyed(state: &mut D, _client: ClientId, surface: &WlSurface, data: &SurfaceData) {
        // Ordering: Release -- pairs with the Acquire load in `SurfaceData::is_alive`; the flag
        // publishes no other data, the surface's state being behind its mutex.
        data.alive.store(false, Ordering::Release);
        // What the surface would have shown never will be.
        crate::presentation::surface_destroyed(surface);
        let (parent, children, waiting) = {
            let mut inner = locked(&data.inner);
            // Its buffers are let go of -- pending, waiting in the cache,
            // current -- though a handle of the surface may outlive it:
            // each is released where nothing else holds it, and each
            // release callback still waiting is answered.
            inner.pending.finish();
            if let Some(mut cached) = inner.cached.take() {
                cached.state.finish();
            }
            inner.current.finish();
            inner.retained = None;
            let waiting = std::mem::take(&mut inner.queue.waiting);
            inner.queue.barrier = false;
            let mut layers = std::mem::take(&mut inner.pending_stack);
            layers.append(&mut inner.current_stack);
            let children: Vec<WlSurface> = layers
                .into_iter()
                .filter_map(|layer| match layer {
                    Layer::Child(child) => Some(child),
                    Layer::Itself => None,
                })
                .collect();
            (inner.parent.take(), children, waiting)
        };
        // Its updates that waited are given up, and what they claimed of
        // its subsurfaces waits in their caches again.
        super::queue::surface_destroyed(waiting, state);
        // A destroyed parent leaves its subsurfaces unmapped and orphaned.
        for child in children {
            with_inner(&child, |inner| inner.parent = None);
        }
        // A destroyed subsurface's surface leaves its parent's stacks.
        if let Some(parent) = parent {
            with_inner(&parent, |inner| {
                let this = Layer::Child(surface.clone());
                inner.pending_stack.retain(|layer| *layer != this);
                inner.current_stack.retain(|layer| *layer != this);
            });
        }
        state.destroyed(surface);
    }
}

/// What `surface` holds of its client's counted again, as [`recount`]
/// counts it, its client and display read from the surface: nothing where
/// its client is gone, which gives back all it held. What moves a
/// surface's state outside its client's requests calls: an update applied
/// as the compositor releases it, and a destroyed parent's update giving
/// back what it claimed of its subsurface's cache.
pub(crate) fn recount_own<D: RetainedHandler>(state: &D, surface: &WlSurface) {
    let Some(client) = surface.client() else {
        return;
    };
    let Some(handle) = surface.handle().upgrade().map(DisplayHandle::from) else {
        return;
    };
    let _counted = recount_surface(state, &client, &handle, surface);
}

/// What `surface` holds of its client's counted again, as [`recount`]
/// counts it, where it is one of this crate's -- none where it is not:
/// what a request of another protocol that adds to its double-buffered
/// state -- a pointer constraint's region -- calls.
pub(crate) fn recount_surface<D: RetainedHandler>(
    state: &D,
    client: &Client,
    handle: &DisplayHandle,
    surface: &WlSurface,
) -> Option<()> {
    data_of(surface).map(|data| recount(state, client, handle, data))
}

impl<D> Make<WlSurface, SurfaceData, D> for CompositorState
where
    D: Make<WlSurface, SurfaceData> + Dispatch<WlCallback, ()> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        _surface: &WlSurface,
        making: wl_surface::Making,
        data: &SurfaceData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            wl_surface::Making::Frame { callback } => asked_frame(data, data_init, callback),
            wl_surface::Making::GetRelease { callback } => asked_release(data, data_init, callback),
        }
    }
}

/// What `data`'s surface holds of its client's counted again
/// ([`Inner::retained_bytes`]): past [`quota::RETAINED_BYTES`], the client
/// is ended with `wl_display.no_memory`. The count is taken with the
/// surface's lock let go, as ending a client takes others.
fn recount<D: RetainedHandler>(
    state: &D,
    client: &Client,
    handle: &DisplayHandle,
    data: &SurfaceData,
) {
    let (bytes, mut charge) = {
        let mut inner = locked(&data.inner);
        (inner.retained_bytes(), inner.retained.take())
    };
    let _held = hold(state.retained(), &mut charge, client, handle, bytes);
    locked(&data.inner).retained = charge;
}

/// `rectangle`, as `kind` says it, added to the surface's pending damage;
/// an empty rectangle is none, as the protocol says.
fn damaged<Kind>(
    data: &SurfaceData,
    rectangle: Rectangle<Kind>,
    kind: fn(Rectangle<Kind>) -> Damage,
) {
    if !rectangle.size.is_empty() {
        add_damage(&mut locked(&data.inner).pending.damage, [kind(rectangle)]);
    }
}

/// The frame callbacks a surface may hold not yet applied.
const FRAME_CALLBACKS: Bound = Bound::new(
    quota::FRAME_CALLBACKS,
    "frame callbacks of one surface not yet applied",
);

/// The release callbacks a surface may ask for in one commit.
const RELEASE_CALLBACKS: Bound = Bound::new(
    quota::RELEASE_CALLBACKS,
    "release callbacks of one surface in one commit",
);

/// A frame callback asked for, held in the pending state where the
/// surface's bound allows it; refused, the client ended as out of memory,
/// otherwise.
fn asked_frame<D>(
    data: &SurfaceData,
    data_init: &mut DataInit<'_, D>,
    callback: New<WlCallback>,
) -> Taken
where
    D: Dispatch<WlCallback, ()> + 'static,
{
    let mut inner = locked(&data.inner);
    // Pending and waiting in the cache count together: a synchronised
    // subsurface's commits add their callbacks up until its parent's
    // applies them.
    let held = inner.pending.frame_callbacks.len()
        + inner
            .cached
            .as_ref()
            .map_or(0, |cached| cached.state.frame_callbacks.len());
    if !FRAME_CALLBACKS.admits(held) {
        drop(inner);
        return refuse(data_init, callback, FRAME_CALLBACKS, Ending::NoMemory);
    }
    let (callback, taken) = data_init.init(callback, ());
    inner.pending.frame_callbacks.push(callback);
    taken
}

/// A release callback asked for (`wl_surface.get_release`), held in the
/// pending state with the buffer it attaches where the bound allows it;
/// refused, the client ended as out of memory, otherwise.
fn asked_release<D>(
    data: &SurfaceData,
    data_init: &mut DataInit<'_, D>,
    callback: New<WlCallback>,
) -> Taken
where
    D: Dispatch<WlCallback, ()> + 'static,
{
    let mut inner = locked(&data.inner);
    if !RELEASE_CALLBACKS.admits(inner.pending.release_callbacks.len()) {
        drop(inner);
        return refuse(data_init, callback, RELEASE_CALLBACKS, Ending::NoMemory);
    }
    let (callback, taken) = data_init.init(callback, ());
    inner.pending.release_callbacks.push(callback);
    taken
}

/// Whether the pending state asks for release callbacks and attaches no
/// buffer they could be of: the protocol's `no_buffer`.
fn unbuffered_release(data: &SurfaceData) -> bool {
    let inner = locked(&data.inner);
    !inner.pending.release_callbacks.is_empty()
        && !matches!(inner.pending.buffer, Some(BufferAssignment::New(_)))
}

/// Whether `surface` is one of this crate's, alive.
pub(crate) fn is_ours(surface: &WlSurface) -> bool {
    data_of(surface).is_some_and(SurfaceData::is_alive)
}
