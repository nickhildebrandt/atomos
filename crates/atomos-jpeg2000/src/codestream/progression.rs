// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::progression` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the lists held of the budget, the work spent on each
// progression's space before it is walked and on each change's walk of
// the components, and the packets named twice left to the precincts'
// record instead of a set are atomos's own.

//! The progression orders of T.800 B.12: the order a tile's packets come
//! in, by layer, resolution, component and position, and the changes of
//! POC (A.6.6) that splice several orders.

use atomos_budget::Budget;

use super::header::{ComponentInfo, Header, ProgressionOrder};
use super::tile::{ComponentTile, ResolutionTile, Tile};
use crate::Error;
use crate::held::{Held, spend};

/// A packet's place: its layer, resolution, component and precinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ProgressionData {
    pub(crate) layer: u8,
    pub(crate) resolution: u8,
    pub(crate) component: u16,
    pub(crate) precinct: u64,
}

/// The packets of `tile` in their order: the tile's POC changes, else
/// the main header's, else the tile's progression order. A packet named
/// by two changes comes twice; the reader reads it once.
pub(crate) fn progression<'a>(
    tile: &'a Tile<'a>,
    header: &Header,
    budget: &Budget,
) -> Result<Box<dyn Iterator<Item = ProgressionData> + 'a>, Error> {
    let changes = if tile.progression_changes.is_empty() {
        &header.progression_changes
    } else {
        &tile.progression_changes
    };
    if changes.is_empty() {
        return order(Bounds::new(tile), tile.progression_order, budget);
    }
    let mut orders: Held<Box<dyn Iterator<Item = ProgressionData> + 'a>> = Held::new(budget);
    // Each change walks the tile's components twice, for their resolutions
    // and their tiles, whatever range it names: a unit of work per
    // component walked (REQ-PDF-18), since nine bytes of POC make a change
    // and a tile may have 65,535 components.
    let walk = u64::try_from(tile.components.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(2);
    for change in changes.iter() {
        budget.spend(walk)?;
        let bounds = Bounds::within(
            tile,
            (change.resolution_start, change.resolution_end),
            (0, u8::try_from(change.layer_end).unwrap_or(u8::MAX)),
            (change.component_start, change.component_end),
        );
        orders.push(budget, order(bounds, change.order, budget)?)?;
    }
    let (orders, reservation) = orders.into_parts();
    Ok(Box::new(orders.into_iter().flatten().inspect(move |_| {
        // The orders' bytes stay held while they are walked.
        let _held = &reservation;
    })))
}

/// The packets of `bounds` in `progression_order`; the work of walking
/// its whole space is spent first.
fn order<'a>(
    bounds: Bounds<'a>,
    progression_order: ProgressionOrder,
    budget: &Budget,
) -> Result<Box<dyn Iterator<Item = ProgressionData> + 'a>, Error> {
    let space = u64::from(bounds.layers.1.saturating_sub(bounds.layers.0))
        * u64::from(bounds.resolutions.1.saturating_sub(bounds.resolutions.0))
        * u64::from(bounds.components.1.saturating_sub(bounds.components.0));
    spend(budget, space)?;
    let component_tiles = bounds.component_tiles(budget)?;
    Ok(match progression_order {
        ProgressionOrder::LayerResolutionComponentPosition => {
            Box::new(nested(bounds, component_tiles, true))
        }
        ProgressionOrder::ResolutionLayerComponentPosition => {
            Box::new(nested(bounds, component_tiles, false))
        }
        ProgressionOrder::ResolutionPositionComponentLayer => {
            by_position(&bounds, &component_tiles, budget, |place| {
                (
                    u64::from(place.resolution),
                    u64::from(place.y),
                    u64::from(place.x),
                    u64::from(place.component),
                )
            })?
        }
        ProgressionOrder::PositionComponentResolutionLayer => {
            by_position(&bounds, &component_tiles, budget, |place| {
                (
                    u64::from(place.y),
                    u64::from(place.x),
                    u64::from(place.component),
                    u64::from(place.resolution),
                )
            })?
        }
        ProgressionOrder::ComponentPositionResolutionLayer => {
            by_position(&bounds, &component_tiles, budget, |place| {
                (
                    u64::from(place.component),
                    u64::from(place.y),
                    u64::from(place.x),
                    u64::from(place.resolution),
                )
            })?
        }
    })
}

/// The ranges a progression walks, each from its start to before its
/// end.
struct Bounds<'a> {
    layers: (u8, u8),
    tile: &'a Tile<'a>,
    resolutions: (u8, u8),
    components: (u16, u16),
}

impl<'a> Bounds<'a> {
    fn new(tile: &'a Tile<'a>) -> Self {
        Self::within(tile, (0, u8::MAX), (0, u8::MAX), (0, u16::MAX))
    }

    /// The ranges given, cut to the tile's.
    fn within(
        tile: &'a Tile<'a>,
        mut resolutions: (u8, u8),
        mut layers: (u8, u8),
        mut components: (u16, u16),
    ) -> Self {
        let most_resolutions = tile
            .components
            .iter()
            .map(ComponentInfo::resolution_levels)
            .max()
            .unwrap_or(0);
        resolutions.1 = resolutions.1.min(most_resolutions);
        layers.1 = layers.1.min(tile.layers);
        components.1 = components
            .1
            .min(u16::try_from(tile.components.len()).unwrap_or(u16::MAX));
        Self {
            layers,
            tile,
            resolutions,
            components,
        }
    }

    /// The resolutions of `component` within the bounds' end.
    fn resolution_end(&self, component: u16) -> u8 {
        self.tile
            .components
            .get(usize::from(component))
            .map_or(0, |info| self.resolutions.1.min(info.resolution_levels()))
    }

    fn is_empty(&self) -> bool {
        self.layers.0 >= self.layers.1
            || self.resolutions.0 >= self.resolutions.1
            || self.components.0 >= self.components.1
    }

    fn component_tiles(&self, budget: &Budget) -> Result<Held<ComponentTile<'a>>, Error> {
        let mut tiles = Held::new(budget);
        tiles.make_room(budget, self.tile.components.len())?;
        for component in self.tile.component_tiles() {
            tiles.push(budget, component)?;
        }
        Ok(tiles)
    }

    /// The precincts of `component` at `resolution`; none outside the
    /// bounds.
    fn precinct_count(
        &self,
        component_tiles: &[ComponentTile<'a>],
        component: u16,
        resolution: u8,
    ) -> u64 {
        if component >= self.components.1 || resolution >= self.resolution_end(component) {
            return 0;
        }
        component_tiles
            .get(usize::from(component))
            .map_or(0, |tile| {
                ResolutionTile::new(*tile, resolution).precinct_count()
            })
    }
}

/// The layer-resolution-component-position progression (T.800 B.12.1.1)
/// where `layer_first`, else resolution-layer-component-position
/// (B.12.1.2): position innermost, then component.
fn nested<'a>(
    bounds: Bounds<'a>,
    component_tiles: Held<ComponentTile<'a>>,
    layer_first: bool,
) -> impl Iterator<Item = ProgressionData> + 'a {
    let mut layer = bounds.layers.0;
    let mut resolution = bounds.resolutions.0;
    let mut component = bounds.components.0;
    let mut precincts = bounds.precinct_count(&component_tiles, component, resolution);
    let mut precinct = 0;
    std::iter::from_fn(move || {
        let outer_done = if layer_first {
            layer >= bounds.layers.1
        } else {
            resolution >= bounds.resolutions.1
        };
        if bounds.is_empty() || outer_done {
            return None;
        }
        while precinct == precincts {
            precinct = 0;
            component += 1;
            if component == bounds.components.1 {
                component = bounds.components.0;
                let (inner, inner_bounds, outer, outer_end) = if layer_first {
                    (
                        &mut resolution,
                        bounds.resolutions,
                        &mut layer,
                        bounds.layers.1,
                    )
                } else {
                    (
                        &mut layer,
                        bounds.layers,
                        &mut resolution,
                        bounds.resolutions.1,
                    )
                };
                *inner += 1;
                if *inner == inner_bounds.1 {
                    *inner = inner_bounds.0;
                    *outer += 1;
                    if *outer == outer_end {
                        return None;
                    }
                }
            }
            precincts = bounds.precinct_count(&component_tiles, component, resolution);
        }
        let data = ProgressionData {
            layer,
            resolution,
            component,
            precinct,
        };
        precinct += 1;
        Some(data)
    })
}

/// A precinct of a position progression and the place it is ordered by.
#[derive(Debug, Clone, Copy)]
struct Place {
    resolution: u8,
    y: u32,
    x: u32,
    component: u16,
    precinct: u64,
}

/// A position progression (T.800 B.12.1.3 to B.12.1.5): every precinct
/// of the bounds, ordered by `key` and then by its index, each with its
/// layers innermost.
fn by_position<'a>(
    bounds: &Bounds<'a>,
    component_tiles: &[ComponentTile<'a>],
    budget: &Budget,
    key: fn(&Place) -> (u64, u64, u64, u64),
) -> Result<Box<dyn Iterator<Item = ProgressionData> + 'a>, Error> {
    let mut places = Held::new(budget);
    let tiles = component_tiles
        .iter()
        .skip(usize::from(bounds.components.0));
    for (component, component_tile) in (bounds.components.0..bounds.components.1).zip(tiles) {
        for resolution in bounds.resolutions.0..bounds.resolution_end(component) {
            let resolution_tile = ResolutionTile::new(*component_tile, resolution);
            let precincts = resolution_tile
                .precincts()
                .ok_or(Error::ProgressionInvalid)?;
            spend(budget, resolution_tile.precinct_count())?;
            for place in precincts {
                places.push(
                    budget,
                    Place {
                        resolution,
                        y: place.reference_y,
                        x: place.reference_x,
                        component,
                        precinct: place.index,
                    },
                )?;
            }
        }
    }
    places.sort_by_key(|place| (key(place), place.precinct));
    let layers = bounds.layers;
    let (places, reservation) = places.into_parts();
    Ok(Box::new(places.into_iter().flat_map(move |place| {
        // The places' bytes stay held while they are walked.
        let _held = &reservation;
        (layers.0..layers.1).map(move |layer| ProgressionData {
            layer,
            resolution: place.resolution,
            component: place.component,
            precinct: place.precinct,
        })
    })))
}
