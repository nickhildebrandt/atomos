// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::build` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); every list held of the budget before it grows, the
// work spent per precinct and the precinct's record of the packets read
// (which replaces the progression's set of packets) are atomos's own.

//! A tile's structure (T.800 B.5 to B.7): for each component its
//! decomposition levels, each level's sub-bands, each sub-band's
//! precincts and each precinct's code-blocks, with the room for every
//! coefficient the decoded resolutions hold.

use std::ops::Range;

use atomos_budget::Budget;

use super::rectangle::Rectangle;
use super::tag_tree::{TagNode, TagTree};
use super::tile::{ResolutionTile, Tile};
use crate::Error;
use crate::held::{Held, spend, wide};

/// One decomposition level of a tile-component: its three sub-bands and
/// the rectangle its inverse transform yields.
#[derive(Debug)]
pub(crate) struct Decomposition {
    /// The sub-bands HL, LH and HH.
    pub(crate) sub_bands: [usize; 3],
    pub(crate) rectangle: Rectangle,
}

/// A sub-band: its type, rectangle, precincts and coefficients.
#[derive(Debug, Clone, Default)]
pub(crate) struct SubBand {
    pub(crate) kind: SubBandType,
    pub(crate) rectangle: Rectangle,
    pub(crate) precincts: Range<usize>,
    /// Its coefficients in the storage's; empty for a resolution not
    /// decoded.
    pub(crate) coefficients: Range<usize>,
}

/// The sub-band types of T.800 Annex F.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SubBandType {
    #[default]
    LowLow,
    HighLow,
    LowHigh,
    HighHigh,
}

/// A precinct of a sub-band: its code-blocks and its two tag trees
/// (T.800 B.10.2).
#[derive(Debug, Clone)]
pub(crate) struct Precinct {
    pub(crate) code_blocks: Range<usize>,
    pub(crate) code_inclusion_tree: TagTree,
    pub(crate) zero_bitplane_tree: TagTree,
    /// The layers whose packet of this precinct has been read, one bit a
    /// layer: progression changes may name a packet twice (T.800 A.6.6),
    /// and only the first is read.
    pub(crate) layers_read: u64,
}

/// A code-block: its rectangle, place in the precinct, layers and what
/// the packet headers said of it (T.800 B.10).
#[derive(Debug, Clone)]
pub(crate) struct CodeBlock {
    pub(crate) rectangle: Rectangle,
    pub(crate) x: u32,
    pub(crate) y: u32,
    pub(crate) layers: Range<usize>,
    pub(crate) has_been_included: bool,
    pub(crate) missing_bitplanes: u8,
    pub(crate) coding_passes: u8,
    /// Lblock (T.800 B.10.7.1).
    pub(crate) length_bits: u32,
    pub(crate) non_empty_layers: u8,
}

/// A codeword segment of a code-block in one layer (T.800 B.10.7).
#[derive(Debug)]
pub(crate) struct Segment<'a> {
    pub(crate) index: u8,
    pub(crate) coding_passes: u8,
    pub(crate) length: u32,
    pub(crate) data: &'a [u8],
}

/// A code-block's contribution to a layer: its segments, if any.
#[derive(Debug, Clone)]
pub(crate) struct Layer {
    pub(crate) segments: Option<Range<usize>>,
}

/// A tile-component's decomposition levels and its LL band.
#[derive(Debug, Clone, Default)]
pub(crate) struct TileDecompositions {
    pub(crate) first_ll_sub_band: usize,
    pub(crate) decompositions: Range<usize>,
    pub(crate) coefficient_count: usize,
}

impl TileDecompositions {
    /// The sub-bands of `resolution`: the LL band at 0, HL, LH and HH
    /// above.
    pub(crate) fn sub_bands(
        &self,
        resolution: u8,
        decompositions: &[Decomposition],
    ) -> impl Iterator<Item = usize> + Clone + use<> {
        let (bands, count) = match resolution.checked_sub(1) {
            None => ([self.first_ll_sub_band; 3], 1),
            Some(level) => decompositions
                .get(self.decompositions.clone())
                .and_then(|own| own.get(usize::from(level)))
                .map_or(([0; 3], 0), |decomposition| (decomposition.sub_bands, 3)),
        };
        bands.into_iter().take(count)
    }
}

/// The structure of the tile being decoded, every list held of the
/// budget; kept from tile to tile, so that its capacity is reused.
#[derive(Debug)]
pub(crate) struct Storage<'a> {
    pub(crate) segments: Held<Segment<'a>>,
    pub(crate) layers: Held<Layer>,
    pub(crate) code_blocks: Held<CodeBlock>,
    pub(crate) precincts: Held<Precinct>,
    pub(crate) tag_tree_nodes: Held<TagNode>,
    pub(crate) coefficients: Held<f32>,
    pub(crate) sub_bands: Held<SubBand>,
    pub(crate) decompositions: Held<Decomposition>,
    pub(crate) tile_decompositions: Held<TileDecompositions>,
}

impl Storage<'_> {
    /// Empty lists drawing on `budget`.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            segments: Held::new(budget),
            layers: Held::new(budget),
            code_blocks: Held::new(budget),
            precincts: Held::new(budget),
            tag_tree_nodes: Held::new(budget),
            coefficients: Held::new(budget),
            sub_bands: Held::new(budget),
            decompositions: Held::new(budget),
            tile_decompositions: Held::new(budget),
        }
    }

    fn clear(&mut self) {
        self.segments.clear();
        self.layers.clear();
        self.code_blocks.clear();
        self.precincts.clear();
        self.sub_bands.clear();
        self.decompositions.clear();
        self.tile_decompositions.clear();
        self.tag_tree_nodes.clear();
    }
}

/// The code-blocks of size `size` from `start` to `end` (T.800 B.7).
fn block_indices(start: u32, end: u32, size: u32) -> Range<u32> {
    if start == end {
        0..0
    } else {
        start / size..end.div_ceil(size)
    }
}

/// Builds `tile`'s structure into `storage`, with zeroed room for the
/// coefficients of the resolutions decoded: all but the top `reduction`.
pub(crate) fn build(
    tile: &Tile<'_>,
    storage: &mut Storage<'_>,
    reduction: u8,
    budget: &Budget,
) -> Result<(), Error> {
    storage.clear();
    let mut samples = Held::new(budget);
    samples.make_room(budget, tile.components.len())?;
    for component_tile in tile.component_tiles() {
        // Tile-part headers can lower the levels below the reduction.
        let decoded = component_tile
            .component
            .resolution_levels()
            .checked_sub(reduction)
            .filter(|levels| *levels > 0)
            .ok_or(Error::ComponentInvalid)?;
        let top = ResolutionTile::new(component_tile, decoded - 1);
        // A count past what a usize holds is refused when the
        // coefficients are reserved.
        let count = usize::try_from(top.rectangle.area()).unwrap_or(usize::MAX);
        samples.push(budget, count)?;
    }
    let most = samples.iter().copied().max().unwrap_or(0);
    spend(budget, wide(most))?;
    storage.coefficients.clear();
    storage.coefficients.resize(budget, most, 0.0)?;

    for (component_tile, expected) in tile.component_tiles().zip(samples.iter()) {
        let decoded = component_tile.component.resolution_levels() - reduction;
        let first_decomposition = storage.decompositions.len();
        let mut counter = 0_usize;
        let mut resolutions = component_tile.resolution_tiles();
        // A component has one resolution at least (T.800 B.5).
        let lowest = resolutions.next().ok_or(Error::ComponentInvalid)?;
        let first_ll_sub_band = build_sub_band(
            SubBandType::LowLow,
            &lowest,
            decoded,
            &mut counter,
            tile,
            storage,
            budget,
        )?;
        for resolution_tile in resolutions {
            let mut band = |sub_band_type| {
                build_sub_band(
                    sub_band_type,
                    &resolution_tile,
                    decoded,
                    &mut counter,
                    tile,
                    storage,
                    budget,
                )
            };
            let sub_bands = [
                band(SubBandType::HighLow)?,
                band(SubBandType::LowHigh)?,
                band(SubBandType::HighHigh)?,
            ];
            storage.decompositions.push(
                budget,
                Decomposition {
                    sub_bands,
                    rectangle: resolution_tile.rectangle,
                },
            )?;
        }
        debug_assert_eq!(counter, *expected, "the bands fill the top resolution");
        let decompositions = first_decomposition..storage.decompositions.len();
        storage.tile_decompositions.push(
            budget,
            TileDecompositions {
                first_ll_sub_band,
                decompositions,
                coefficient_count: counter,
            },
        )?;
    }
    Ok(())
}

/// Builds a sub-band of `resolution_tile` and its precincts, its
/// coefficients counted on `counter` where its resolution is decoded.
fn build_sub_band(
    sub_band_type: SubBandType,
    resolution_tile: &ResolutionTile<'_>,
    decoded: u8,
    counter: &mut usize,
    tile: &Tile<'_>,
    storage: &mut Storage<'_>,
    budget: &Budget,
) -> Result<usize, Error> {
    let rectangle = resolution_tile.sub_band_rectangle(sub_band_type);
    let precincts = build_precincts(resolution_tile, rectangle, tile, storage, budget)?;
    // A count past what a usize holds is refused when the coefficients
    // are reserved.
    let added = if resolution_tile.resolution < decoded {
        usize::try_from(rectangle.area()).unwrap_or(usize::MAX)
    } else {
        0
    };
    let next = counter.saturating_add(added);
    let coefficients = *counter..next;
    *counter = next;
    let index = storage.sub_bands.len();
    storage.sub_bands.push(
        budget,
        SubBand {
            kind: sub_band_type,
            rectangle,
            precincts,
            coefficients,
        },
    )?;
    Ok(index)
}

/// Builds the precincts of a sub-band, each with its code-blocks and tag
/// trees; one work unit per precinct, and one per 1,024 code-blocks.
fn build_precincts(
    resolution_tile: &ResolutionTile<'_>,
    sub_band: Rectangle,
    tile: &Tile<'_>,
    storage: &mut Storage<'_>,
    budget: &Budget,
) -> Result<Range<usize>, Error> {
    let start = storage.precincts.len();
    let width = resolution_tile.code_block_width();
    let height = resolution_tile.code_block_height();
    let precincts = resolution_tile.precincts().ok_or(Error::PrecinctInvalid)?;
    storage.precincts.make_room(
        budget,
        usize::try_from(resolution_tile.precinct_count()).unwrap_or(usize::MAX),
    )?;
    for place in precincts {
        let rectangle = place.rectangle.intersect(sub_band);
        let columns = block_indices(rectangle.x0, rectangle.x1, width);
        let rows = block_indices(rectangle.y0, rectangle.y1, height);
        let across = columns.end - columns.start;
        let down = rows.end - rows.start;
        spend(budget, u64::from(across) * u64::from(down))?;
        let code_blocks = build_code_blocks(
            columns,
            rows,
            (width, height),
            sub_band,
            tile,
            storage,
            budget,
        )?;
        let code_inclusion_tree = TagTree::new(across, down, &mut storage.tag_tree_nodes, budget)?;
        let zero_bitplane_tree = TagTree::new(across, down, &mut storage.tag_tree_nodes, budget)?;
        storage.precincts.push(
            budget,
            Precinct {
                code_blocks,
                code_inclusion_tree,
                zero_bitplane_tree,
                layers_read: 0,
            },
        )?;
    }
    Ok(start..storage.precincts.len())
}

/// Builds the code-blocks of `columns` by `rows`, each with a layer
/// record for each of the tile's layers.
fn build_code_blocks(
    columns: Range<u32>,
    rows: Range<u32>,
    (width, height): (u32, u32),
    sub_band: Rectangle,
    tile: &Tile<'_>,
    storage: &mut Storage<'_>,
    budget: &Budget,
) -> Result<Range<usize>, Error> {
    let count = u64::from(columns.end - columns.start) * u64::from(rows.end - rows.start);
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    let layers = usize::from(tile.layers);
    storage.code_blocks.make_room(budget, count)?;
    storage
        .layers
        .make_room(budget, count.saturating_mul(layers))?;
    let start = storage.code_blocks.len();
    for row in rows.clone() {
        for column in columns.clone() {
            let rectangle = Rectangle::from_corner(
                column.saturating_mul(width),
                row.saturating_mul(height),
                width,
                height,
            )
            .intersect(sub_band);
            let first_layer = storage.layers.len();
            for _ in 0..layers {
                storage.layers.push(budget, Layer { segments: None })?;
            }
            storage.code_blocks.push(
                budget,
                CodeBlock {
                    rectangle,
                    x: column - columns.start,
                    y: row - rows.start,
                    layers: first_layer..storage.layers.len(),
                    has_been_included: false,
                    missing_bitplanes: 0,
                    coding_passes: 0,
                    length_bits: 3,
                    non_empty_layers: 0,
                },
            )?;
        }
    }
    Ok(start..storage.code_blocks.len())
}
