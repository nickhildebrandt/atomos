// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/compositor/handlers.rs`; restructured for
//! atomos.
//!
//! `wl_subcompositor` and `wl_subsurface`: a surface made part of another,
//! placed and stacked relative to it, its commits waiting for its parent's
//! while it is synchronised.
//!
//! The tree is bounded in depth, breadth and size
//! ([`quota::SUBSURFACE_DEPTH`], [`quota::SUBSURFACE_CHILDREN`],
//! [`quota::SUBSURFACE_TREE`]); a client past one is told `bad_parent` for a
//! tree too deep, and `wl_display.no_memory` for a parent with too many
//! children or a tree with too many surfaces. The size bound keeps each
//! `get_subsurface`, which walks the trees it joins, and each frame, which
//! draws a whole tree, bounded in work.

use atomos_wayland_protocols::wayland::server::wl_subcompositor::{self, WlSubcompositor};
use atomos_wayland_protocols::wayland::server::wl_subsurface::{self, WlSubsurface};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};

use crate::compositor::surface::is_ours;
use crate::compositor::{
    CompositorHandler, CompositorState, Layer, Role, ancestry, apply_cached, extent, give_role,
    is_ancestor_or_itself, left_tree, with_inner,
};
use crate::geometry::Point;
use crate::quota::{self, Bound, Ending, refuse};
use crate::retained::RetainedHandler;

/// How deep subsurfaces may nest under their root.
const DEPTH: Bound = Bound::new(
    quota::SUBSURFACE_DEPTH,
    "levels of subsurfaces nested under one root",
);

/// The subsurfaces one surface may have.
const CHILDREN: Bound = Bound::new(quota::SUBSURFACE_CHILDREN, "subsurfaces of one surface");

/// The surfaces one tree of subsurfaces may hold.
const TREE: Bound = Bound::new(
    quota::SUBSURFACE_TREE,
    "surfaces in one tree of subsurfaces",
);

/// What a `wl_subsurface` carries: the surface it makes a subsurface of.
#[derive(Debug)]
pub struct SubsurfaceData {
    surface: WlSurface,
}

impl<D> GlobalDispatch<WlSubcompositor, (), D> for CompositorState
where
    D: GlobalDispatch<WlSubcompositor, ()>
        + Dispatch<WlSubcompositor, ()>
        + Make<WlSubcompositor, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WlSubcompositor>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WlSubcompositor, (), D> for CompositorState
where
    D: Dispatch<WlSubcompositor, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _subcompositor: &WlSubcompositor,
        request: wl_subcompositor::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Nothing is held for the subcompositor.
            wl_subcompositor::Request::Destroy => {}
        }
    }
}

impl<D> Make<WlSubcompositor, (), D> for CompositorState
where
    D: Make<WlSubcompositor, ()>
        + Dispatch<WlSubsurface, SubsurfaceData>
        + CompositorHandler
        + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        subcompositor: &WlSubcompositor,
        making: wl_subcompositor::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wl_subcompositor::Making::GetSubsurface {
            id,
            surface,
            parent,
        } = making;
        if is_ancestor_or_itself(&surface, &parent) {
            return data_init.refuse_on(
                id,
                &subcompositor.id(),
                wl_subcompositor::Error::BadParent,
                "a surface cannot be its own ancestor",
            );
        }
        let (depth, root) = ancestry(&parent);
        let (height, surfaces) = extent(&surface);
        if !DEPTH.admits(depth + height) {
            let bad_parent = wl_subcompositor::Error::BadParent.into();
            return refuse(
                data_init,
                id,
                DEPTH,
                Ending::Protocol(&subcompositor.id(), bad_parent),
            );
        }
        // The parent's order of itself and its subsurfaces holds the
        // parent once and each subsurface once, from its make until it
        // leaves: its length less one is how many it has.
        let children = with_inner(&parent, |inner| inner.pending_stack.len().saturating_sub(1))
            .unwrap_or_default();
        if !CHILDREN.admits(children) {
            return refuse(data_init, id, CHILDREN, Ending::NoMemory);
        }
        // The two trees joined -- the parent's, from its root, and the
        // surface's own -- may hold no more than the bound together.
        // `surfaces` holds the surface itself, the one more asked for.
        if !TREE.admits(extent(&root).1 + surfaces - 1) {
            return refuse(data_init, id, TREE, Ending::NoMemory);
        }
        // A surface whose wl_subsurface lives is a subsurface already, its
        // parent alive or gone: wayland.xml calls a second one bad_surface.
        // A surface or parent that is no live surface of this crate's -- one
        // the compositor made with data of its own -- is refused alike.
        let is_subsurface = with_inner(&surface, |inner| inner.subsurface).unwrap_or(true);
        if is_subsurface
            || !is_ours(&surface)
            || !is_ours(&parent)
            || give_role(&surface, Role::Subsurface).is_err()
        {
            return data_init.refuse_on(
                id,
                &subcompositor.id(),
                wl_subcompositor::Error::BadSurface,
                "the surface already has a role or a wl_subsurface, or it or its parent is no \
                 live surface of this compositor",
            );
        }
        with_inner(&surface, |inner| {
            inner.subsurface = true;
            inner.parent = Some(parent.clone());
            inner.synchronised = true;
            inner.pending_position = Point::default();
            inner.position = Point::default();
        });
        // It and its tree leave the tree they were the root of.
        left_tree(&surface);
        // A new subsurface goes on top of its siblings and its parent, and
        // is stacked so at the parent's next commit.
        with_inner(&parent, |inner| {
            inner.pending_stack.push(Layer::Child(surface.clone()));
        });
        data_init.init(id, SubsurfaceData { surface }).1
    }
}

impl<D> Dispatch<WlSubsurface, SubsurfaceData, D> for CompositorState
where
    D: Dispatch<WlSubsurface, SubsurfaceData> + CompositorHandler + RetainedHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        subsurface: &WlSubsurface,
        request: wl_subsurface::Request,
        data: &SubsurfaceData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let surface = &data.surface;
        match request {
            wl_subsurface::Request::SetPosition { x, y } => {
                with_inner(surface, |inner| inner.pending_position = Point::new(x, y));
            }
            wl_subsurface::Request::PlaceAbove { sibling } => {
                restack(subsurface, surface, &sibling, true);
            }
            wl_subsurface::Request::PlaceBelow { sibling } => {
                restack(subsurface, surface, &sibling, false);
            }
            wl_subsurface::Request::SetSync => {
                with_inner(surface, |inner| inner.synchronised = true);
            }
            wl_subsurface::Request::SetDesync => {
                with_inner(surface, |inner| inner.synchronised = false);
                // A surface no longer waiting applies what waited, and only
                // that: wayland.xml applies the cached state on set_desync
                // where the parent does not wait itself; what is pending
                // stays pending until the surface's own commit.
                apply_cached(surface, client, handle, state);
            }
            // The destructor below does the work.
            wl_subsurface::Request::Destroy => {}
        }
    }

    fn destroyed(
        state: &mut D,
        _client: ClientId,
        _subsurface: &WlSubsurface,
        data: &SubsurfaceData,
    ) {
        // The surface is unmapped at once and leaves its parent's stacks; it
        // may be made a subsurface again, of any parent.
        let parent = with_inner(&data.surface, |inner| {
            inner.subsurface = false;
            inner.parent.take()
        })
        .flatten();
        if let Some(parent) = parent {
            let this = Layer::Child(data.surface.clone());
            with_inner(&parent, |inner| {
                inner.pending_stack.retain(|layer| *layer != this);
                inner.current_stack.retain(|layer| *layer != this);
            });
        }
        // It and its tree leave the tree it was in, which is drawn again
        // without them.
        left_tree(&data.surface);
        state.subsurface_destroyed(&data.surface);
    }
}

/// Moves `surface` just above or below `sibling` in its parent's pending
/// stack; `sibling` is the parent itself or another of its subsurfaces.
fn restack(subsurface: &WlSubsurface, surface: &WlSurface, sibling: &WlSurface, above: bool) {
    let Some(parent) = with_inner(surface, |inner| inner.parent.clone()).flatten() else {
        // Its parent is gone: there is no stack to place it in.
        return;
    };
    let this = Layer::Child(surface.clone());
    let target = if *sibling == parent {
        Layer::Itself
    } else {
        Layer::Child(sibling.clone())
    };
    let placed = with_inner(&parent, |inner| {
        if target == this || !inner.pending_stack.contains(&target) {
            return false;
        }
        inner.pending_stack.retain(|layer| *layer != this);
        let at = inner
            .pending_stack
            .iter()
            .position(|layer| *layer == target)
            .unwrap_or_default();
        inner
            .pending_stack
            .insert(if above { at + 1 } else { at }, this.clone());
        true
    })
    .unwrap_or(false);
    if !placed {
        subsurface.post_error(
            wl_subsurface::Error::BadSurface,
            "the sibling is neither the parent nor another of its subsurfaces",
        );
    }
}
