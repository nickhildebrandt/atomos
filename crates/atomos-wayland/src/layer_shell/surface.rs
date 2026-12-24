// SPDX-License-Identifier: Apache-2.0

//! `zwlr_layer_surface_v1`: the requests that set a layer surface's
//! pending state, acknowledge its configures and give popups their parent.

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::backend::ClientId;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, Resource, WEnum};

use crate::compositor::with_inner;
use crate::geometry::Size;
use crate::layer_shell::zwlr_layer_surface_v1::{self, ZwlrLayerSurfaceV1};
use crate::layer_shell::{
    KeyboardInteractivity, Layer, LayerInner, LayerRole, LayerShellHandler, LayerShellState,
    LayerSurface, Margins, Stage,
};
use crate::locking::locked;
use crate::serial::Serial;

/// What a `zwlr_layer_surface_v1` carries: its surface and its role state.
#[derive(Debug)]
pub struct LayerSurfaceData {
    pub(crate) inner: Arc<Mutex<LayerInner>>,
    pub(crate) surface: WlSurface,
}

impl LayerSurfaceData {
    /// The compositor's handle of the surface of `resource`, made as
    /// `shell` makes it.
    fn handle(&self, resource: &ZwlrLayerSurfaceV1, shell: &LayerShellState) -> LayerSurface {
        LayerSurface {
            surface: self.surface.clone(),
            role: Arc::new(LayerRole {
                resource: resource.clone(),
                inner: self.inner.clone(),
            }),
            serials: shell.serials.clone(),
        }
    }
}

/// The keyboard interactivity `asked`, where the version `version` has it.
fn interactivity(
    asked: WEnum<zwlr_layer_surface_v1::KeyboardInteractivity>,
    version: u32,
) -> Option<KeyboardInteractivity> {
    match asked {
        WEnum::Value(zwlr_layer_surface_v1::KeyboardInteractivity::None) => {
            Some(KeyboardInteractivity::None)
        }
        WEnum::Value(zwlr_layer_surface_v1::KeyboardInteractivity::Exclusive) => {
            Some(KeyboardInteractivity::Exclusive)
        }
        WEnum::Value(on_demand @ zwlr_layer_surface_v1::KeyboardInteractivity::OnDemand)
            if version >= on_demand.since() =>
        {
            Some(KeyboardInteractivity::OnDemand)
        }
        _ => None,
    }
}

/// The configure of `serial` acknowledged: it and every older one leave
/// the queue, and its size is what the surface shows next. Whether one had
/// that serial.
fn acknowledge(inner: &mut LayerInner, serial: Serial) -> bool {
    let Some(at) = inner.sent.iter().position(|(held, _)| *held == serial) else {
        return false;
    };
    inner.acknowledged = inner.sent.drain(..=at).next_back().map(|(_, size)| size);
    inner.stage = inner.stage.max(Stage::Configured);
    true
}

/// A size the client asked for, held to the logical space's `i32`.
fn dimension(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

impl<D> Dispatch<ZwlrLayerSurfaceV1, LayerSurfaceData, D> for LayerShellState
where
    D: Dispatch<ZwlrLayerSurfaceV1, LayerSurfaceData> + LayerShellHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        resource: &ZwlrLayerSurfaceV1,
        request: zwlr_layer_surface_v1::Request,
        data: &LayerSurfaceData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let fail = |error: zwlr_layer_surface_v1::Error, why: &str| {
            resource.post_error(error, why.to_owned());
        };
        let mut inner = locked(&data.inner);
        match request {
            zwlr_layer_surface_v1::Request::SetSize { width, height } => {
                inner.pending.size = Size::new(dimension(width), dimension(height));
            }
            zwlr_layer_surface_v1::Request::SetAnchor { anchor } => match anchor {
                WEnum::Value(anchor) => inner.pending.anchor = anchor,
                WEnum::Unknown(_) => fail(
                    zwlr_layer_surface_v1::Error::InvalidAnchor,
                    "the anchor names an edge the protocol does not have",
                ),
            },
            zwlr_layer_surface_v1::Request::SetExclusiveZone { zone } => {
                inner.pending.exclusive_zone = zone;
            }
            zwlr_layer_surface_v1::Request::SetMargin {
                top,
                right,
                bottom,
                left,
            } => {
                inner.pending.margins = Margins {
                    top,
                    right,
                    bottom,
                    left,
                };
            }
            zwlr_layer_surface_v1::Request::SetKeyboardInteractivity {
                keyboard_interactivity,
            } => match interactivity(keyboard_interactivity, resource.version()) {
                Some(interactivity) => inner.pending.keyboard_interactivity = interactivity,
                None => fail(
                    zwlr_layer_surface_v1::Error::InvalidKeyboardInteractivity,
                    "the keyboard interactivity is none the bound version has",
                ),
            },
            zwlr_layer_surface_v1::Request::GetPopup { popup } => {
                drop(inner);
                let serials = state.layer_shell_state().serials.clone();
                match crate::xdg::adopt_popup(&popup, &data.surface, serials) {
                    Some(adopted) => {
                        let parent = data.handle(resource, state.layer_shell_state());
                        state.layer_popup(parent, adopted);
                    }
                    None => fail(
                        zwlr_layer_surface_v1::Error::InvalidSurfaceState,
                        "a popup is given a layer surface as its parent only when it was made \
                         with none and before its first configure",
                    ),
                }
            }
            zwlr_layer_surface_v1::Request::AckConfigure { serial } => {
                if !acknowledge(&mut inner, Serial::from(serial)) {
                    fail(
                        zwlr_layer_surface_v1::Error::InvalidSurfaceState,
                        &format!("no configure awaits an answer with the serial {serial}"),
                    );
                }
            }
            zwlr_layer_surface_v1::Request::SetLayer { layer } => match Layer::from_wire(layer) {
                Some(layer) => inner.pending.layer = layer,
                None => fail(
                    zwlr_layer_surface_v1::Error::InvalidSurfaceState,
                    "the layer is none of the protocol's four",
                ),
            },
            zwlr_layer_surface_v1::Request::SetExclusiveEdge { edge } => match edge {
                WEnum::Value(edge) if edge.is_empty() => inner.pending.exclusive_edge = None,
                WEnum::Value(edge) if edge.bits().is_power_of_two() => {
                    inner.pending.exclusive_edge = Some(edge);
                }
                _ => fail(
                    zwlr_layer_surface_v1::Error::InvalidExclusiveEdge,
                    "the exclusive edge is not one edge",
                ),
            },
            // The resource's destructor does the work.
            zwlr_layer_surface_v1::Request::Destroy => {}
        }
    }

    fn destroyed(
        state: &mut D,
        _client: ClientId,
        resource: &ZwlrLayerSurfaceV1,
        data: &LayerSurfaceData,
    ) {
        {
            let mut inner = locked(&data.inner);
            inner.alive = false;
            inner.stage = inner.stage.min(Stage::Configured);
        }
        // The surface keeps its role; a new layer surface may be made of it.
        with_inner(&data.surface, |inner| inner.layer = None);
        let shell = state.layer_shell_state();
        let handle = data.handle(resource, shell);
        shell.surfaces.retain(|held| held.surface != data.surface);
        state.layer_surface_destroyed(handle);
    }
}

#[cfg(test)]
mod tests {
    use super::dimension;

    #[test]
    fn a_size_past_the_logical_space_is_held_to_it() {
        assert_eq!(dimension(0), 0);
        assert_eq!(dimension(1920), 1920);
        assert_eq!(dimension(u32::MAX), i32::MAX);
    }
}
