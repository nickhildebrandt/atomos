// SPDX-License-Identifier: GPL-3.0-or-later

//! Layer surfaces (`zwlr_layer_shell_v1`): surfaces of the shell's own
//! roles placed on the output's four layers -- background and bottom
//! beneath the windows, top and overlay above them -- by their anchors,
//! margins and sizes, each exclusive zone taking its room from the area
//! windows are placed in, as wlroots' `arrange_layers` places them
//! (`atomos_wayland::layer_shell::arrange`).
//!
//! The surfaces are arranged again whenever one of them commits or goes:
//! a surface is configured with the size its place has, where that size
//! changed, and closed where its margins leave it no room. A popup made
//! with `get_popup` -- which the protocol module takes only before the
//! popup's first configure -- is placed against its layer surface at its
//! first commit, as a window's popup is against its window.
//!
//! The keyboard: the topmost surface of the top or overlay layer that asks
//! for it exclusively has it, above every window; one that asks for it on
//! demand has it once it is clicked, until a window is focused.

use std::collections::{HashMap, HashSet};

use atomos_wayland::compositor::{Role, role};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::layer_shell::{
    self, KeyboardInteractivity, Layer, LayerShellHandler, LayerShellState, LayerSurface,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::Resource;
use wayland_server::backend::ObjectId;

use super::{Changed, Desktop, Placed};

/// What the compositor holds of its layer surfaces beyond the protocol's
/// state: where each mapped one is, the size each was last configured
/// with, and the area left to windows.
#[derive(Debug, Default)]
pub(super) struct Layers {
    /// Each surface's place, by its surface, once arranged.
    places: HashMap<ObjectId, Rectangle<Logical>>,
    /// The size each surface was last configured with.
    configured: HashMap<ObjectId, Size<Logical>>,
    /// The surfaces that committed since they were made: a surface is
    /// configured only after its first commit, as the protocol asks.
    committed: HashSet<ObjectId>,
    /// The part of the output no exclusive zone takes.
    work_area: Rectangle<Logical>,
    /// The surface that took the keyboard on demand, by a click.
    on_demand: Option<WlSurface>,
}

impl Layers {
    /// No layer surface yet, on an output of `output`: all of it is the
    /// windows'.
    pub(super) fn over(output: Rectangle<Logical>) -> Self {
        Self {
            work_area: output,
            ..Self::default()
        }
    }
}

impl Desktop {
    /// The part of the output the layer surfaces' exclusive zones leave to
    /// windows, as last arranged: what [`Desktop::work_area`] starts from.
    pub(super) const fn layers_work_area(&self) -> Rectangle<Logical> {
        self.layers.work_area
    }

    /// Every layer surface alive.
    #[must_use]
    pub fn layer_surfaces(&self) -> &[LayerSurface] {
        self.layer_shell.surfaces()
    }

    /// The mapped surfaces of `layer`, bottom to top -- oldest first, as
    /// wlroots stacks a layer -- each with where it is, and after each the
    /// popups placed against it.
    pub(super) fn placed_layer(&self, layer: Layer) -> Vec<Placed> {
        let mut placed = Vec::new();
        for surface in self.layer_shell.surfaces() {
            if surface.current().layer != layer || !surface.is_mapped() {
                continue;
            }
            let root = surface.wl_surface();
            let Some(place) = self.layers.places.get(&root.id()) else {
                continue;
            };
            placed.push(Placed::Surface {
                root: root.clone(),
                at: place.location,
                clip: None,
                into: None,
                opacity: 1.0,
            });
            self.place_popups_of(root, 1.0, &mut placed);
        }
        placed
    }

    /// Where the layer surface `surface` is, once arranged and mapped.
    pub(super) fn layer_place(&self, surface: &WlSurface) -> Option<Point<Logical>> {
        self.layer_shell
            .layer_surface(surface)
            .filter(LayerSurface::is_mapped)
            .and_then(|_| self.layers.places.get(&surface.id()))
            .map(|place| place.location)
    }

    /// Arranges every layer surface again: each configured with the size of
    /// its place where that changed, a surface given no room closed, and
    /// the work area left for windows recomputed.
    pub(super) fn arrange_layers(&mut self) {
        // The shell's parts are on the primary output, whose corner is the
        // logical space's origin (`crate::session`'s layout).
        let output = self.output_rect().size;
        // A surface given no place is closed, and so leaves the
        // arrangement, which is made again without it: the zone the
        // arrangement held for it is the windows' again. Each pass closes
        // one at the least, and a surface fewer leaves the others more room.
        let (surfaces, arranged) = loop {
            let surfaces: Vec<LayerSurface> = self
                .layer_shell
                .surfaces()
                .iter()
                .filter(|surface| surface.is_alive() && !surface.is_closed())
                .filter(|surface| self.layers.committed.contains(&surface.wl_surface().id()))
                .cloned()
                .collect();
            let arrangements: Vec<_> = surfaces
                .iter()
                .map(|surface| surface.current().arrangement())
                .collect();
            let arranged = layer_shell::arrange(output, &arrangements);
            let mut closed = false;
            for (surface, placement) in surfaces.iter().zip(&arranged.placements) {
                if placement.is_none() {
                    surface.send_closed();
                    let id = surface.wl_surface().id();
                    self.layers.places.remove(&id);
                    self.layers.configured.remove(&id);
                    closed = true;
                }
            }
            if !closed {
                break (surfaces, arranged);
            }
        };
        if arranged.work_area != self.layers.work_area {
            self.layers.work_area = arranged.work_area;
            self.changed = Changed::Places;
        }
        // The windows follow a work area an exclusive zone changed, as they
        // follow the top bar's.
        self.follow_work_area();
        // Every surface of the last pass has its place.
        for (surface, place) in surfaces
            .iter()
            .zip(arranged.placements.into_iter().flatten())
        {
            let id = surface.wl_surface().id();
            if self.layers.configured.get(&id) != Some(&place.size) || !surface.is_configure_sent()
            {
                let _serial = surface.send_configure(place.size);
                self.layers.configured.insert(id.clone(), place.size);
            }
            if self.layers.places.insert(id, place) != Some(place) {
                self.changed = Changed::Places;
                self.pointer.stale = true;
            }
        }
    }

    /// The layer surface that has the keyboard, where one has: the topmost
    /// exclusive one shown of the top and overlay layers, else the one
    /// clicked for it on demand while it is shown. A surface closed is not
    /// shown, though its client committed a buffer after.
    pub(super) fn layer_keyboard(&self) -> Option<WlSurface> {
        let exclusive = [Layer::Overlay, Layer::Top].into_iter().find_map(|layer| {
            self.layer_shell.surfaces().iter().rev().find(|surface| {
                let state = surface.current();
                state.layer == layer
                    && state.keyboard_interactivity == KeyboardInteractivity::Exclusive
                    && self.layer_place(surface.wl_surface()).is_some()
            })
        });
        exclusive
            .map(|surface| surface.wl_surface().clone())
            .or_else(|| {
                self.layers.on_demand.clone().filter(|surface| {
                    self.layer_place(surface).is_some()
                        && self
                            .layer_shell
                            .layer_surface(surface)
                            .is_some_and(|layer| {
                                layer.current().keyboard_interactivity
                                    == KeyboardInteractivity::OnDemand
                            })
                })
            })
    }

    /// A click on `root`: a layer surface that takes the keyboard on demand
    /// takes it.
    pub(super) fn layer_clicked(&mut self, root: &WlSurface) {
        if role(root) != Some(Role::LayerSurface) {
            return;
        }
        let takes = self.layer_shell.layer_surface(root).is_some_and(|surface| {
            surface.current().keyboard_interactivity == KeyboardInteractivity::OnDemand
        });
        if takes {
            self.layers.on_demand = Some(root.clone());
            self.focus_keyboard();
        }
    }

    /// A window took the focus: a layer surface's on demand ends.
    pub(super) fn layer_focus_ended(&mut self) {
        self.layers.on_demand = None;
    }

    /// `surface`, a layer surface, committed: the surfaces arranged again,
    /// and a surface's first commit answered with its first configure.
    pub(super) fn layer_committed(&mut self, surface: &WlSurface) {
        self.layers.committed.insert(surface.id());
        self.arrange_layers();
        self.focus_keyboard();
    }

    /// The layer surface of `surface` went.
    fn layer_gone(&mut self, surface: &WlSurface) {
        let id = surface.id();
        self.layers.places.remove(&id);
        self.layers.configured.remove(&id);
        self.layers.committed.remove(&id);
        if self.layers.on_demand.as_ref() == Some(surface) {
            self.layers.on_demand = None;
        }
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.arrange_layers();
        self.dismiss_orphans();
        self.focus_keyboard();
    }
}

impl LayerShellHandler for Desktop {
    fn layer_shell_state(&mut self) -> &mut LayerShellState {
        &mut self.layer_shell
    }

    fn new_layer_surface(&mut self, surface: LayerSurface) {
        // Configured at its first commit, as the protocol asks.
        let _ = surface;
    }

    fn layer_surface_destroyed(&mut self, surface: LayerSurface) {
        self.layer_gone(surface.wl_surface());
    }
}
