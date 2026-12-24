// SPDX-License-Identifier: Apache-2.0

//! `zwlr_layer_shell_v1`: the global, seen only by the roles given its
//! privilege, where a client turns a surface into a layer surface.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::wayland::server::wl_output::WlOutput;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource, WEnum,
};

use crate::compositor::{BufferAssignment, Role, give_role, with_inner};
use crate::layer_shell::zwlr_layer_shell_v1::{self, ZwlrLayerShellV1};
use crate::layer_shell::zwlr_layer_surface_v1::ZwlrLayerSurfaceV1;
use crate::layer_shell::{
    Layer, LayerInner, LayerRole, LayerShellHandler, LayerShellState, LayerState, LayerSurface,
    LayerSurfaceData, Stage, may_view,
};
use crate::quota;

impl<D> GlobalDispatch<ZwlrLayerShellV1, (), D> for LayerShellState
where
    D: GlobalDispatch<ZwlrLayerShellV1, ()> + Dispatch<ZwlrLayerShellV1, ()> + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwlrLayerShellV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) {
        data_init.init(resource, ());
    }

    fn can_view(client: Client, _global_data: &()) -> bool {
        may_view(&client)
    }
}

impl<D> Dispatch<ZwlrLayerShellV1, (), D> for LayerShellState
where
    D: Dispatch<ZwlrLayerShellV1, ()>
        + Dispatch<ZwlrLayerSurfaceV1, LayerSurfaceData>
        + LayerShellHandler
        + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        shell: &ZwlrLayerShellV1,
        request: zwlr_layer_shell_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) {
        if let zwlr_layer_shell_v1::Request::GetLayerSurface {
            id,
            surface,
            output,
            layer,
            namespace,
        } = request
        {
            get_layer_surface(
                state,
                shell,
                (id, &surface, output, layer, String::from(namespace)),
                data_init,
            );
        }
        // Destroy: the layer surfaces made through it stay.
    }
}

/// `zwlr_layer_shell_v1.get_layer_surface`: gives `surface` the layer
/// surface's role, on `layer`, for what `namespace` says.
fn get_layer_surface<D>(
    state: &mut D,
    shell: &ZwlrLayerShellV1,
    (id, surface, output, layer, namespace): (
        New<ZwlrLayerSurfaceV1>,
        &WlSurface,
        Option<WlOutput>,
        WEnum<zwlr_layer_shell_v1::Layer>,
        String,
    ),
    data_init: &mut DataInit<'_, D>,
) where
    D: Dispatch<ZwlrLayerSurfaceV1, LayerSurfaceData> + LayerShellHandler + 'static,
{
    let Some(layer) = Layer::from_wire(layer) else {
        shell.post_error(
            zwlr_layer_shell_v1::Error::InvalidLayer,
            "the layer is none of the protocol's four",
        );
        return;
    };
    // A surface of another role -- or a layer surface whose role object
    // still lives -- cannot be made one.
    let holds_role = with_inner(surface, |inner| {
        inner.layer.is_some() || inner.xdg.is_some()
    })
    .unwrap_or(true);
    if holds_role || give_role(surface, Role::LayerSurface).is_err() {
        shell.post_error(
            zwlr_layer_shell_v1::Error::Role,
            "the surface has another role than a layer surface's",
        );
        return;
    }
    // wlr-layer-shell-unstable-v1.xml: a layer surface is made of a surface
    // with no buffer, attached or committed.
    let holds_buffer = with_inner(surface, |inner| {
        inner.buffer_applied || matches!(inner.pending.buffer, Some(BufferAssignment::New(_)))
    })
    .unwrap_or(true);
    if holds_buffer {
        shell.post_error(
            zwlr_layer_shell_v1::Error::AlreadyConstructed,
            "the surface has a buffer attached or committed",
        );
        return;
    }
    let inner = Arc::new(Mutex::new(LayerInner {
        alive: true,
        namespace: quota::cut(namespace, quota::LAYER_NAMESPACE_BYTES),
        output,
        pending: LayerState::on(layer),
        current: LayerState::on(layer),
        sent: VecDeque::new(),
        acknowledged: None,
        stage: Stage::Unconfigured,
        closed: false,
    }));
    let resource = data_init.init(
        id,
        LayerSurfaceData {
            inner: inner.clone(),
            surface: surface.clone(),
        },
    );
    let role = Arc::new(LayerRole { resource, inner });
    with_inner(surface, |inner| inner.layer = Some(role.clone()));
    let shell_state = state.layer_shell_state();
    let handle = LayerSurface {
        surface: surface.clone(),
        role,
        serials: shell_state.serials.clone(),
    };
    shell_state.surfaces.retain(LayerSurface::is_alive);
    shell_state.surfaces.push(handle.clone());
    state.new_layer_surface(handle);
}
