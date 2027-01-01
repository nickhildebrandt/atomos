// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jpeg2000`: `hayro-jpeg2000/src/j2c/build.rs`,
//! `hayro-jpeg2000/src/j2c/decode.rs`; every list held of the budget before it
//! grows, the work spent per precinct, the precinct's record of the packets read
//! (which replaces the progression's set of packets), and a code-block's
//! segments kept as a linked list over the tile's in place of a record per
//! quality layer, so that 65,535 layers cost no more than their packets, are
//! atomos's own.
//!
//! A tile's structure (T.800 B.5 to B.7): for each component its
//! decomposition levels, each level's sub-bands, each sub-band's
//! precincts and each precinct's code-blocks, with the room for every
//! coefficient the decoded resolutions hold.

use std::ops::Range;

use atomos_budget::{Budget, HeldVec};

use super::rectangle::Rectangle;
use super::tag_tree::{TagNode, TagTree};
use super::tile::{ResolutionTile, Tile};
use crate::Error;
use crate::work::{spend, wide};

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
    /// The layers whose packet of this precinct has been read: those
    /// below this one. Progression changes may name a packet twice (T.800
    /// A.6.6), and only the first is read; every progression names a
    /// precinct's packets layer by layer from the first (B.12), so a
    /// packet of a layer below this one has been read.
    pub(crate) layers_read: u16,
}

/// A code-block: its rectangle, place in the precinct, segments and what
/// the packet headers said of it (T.800 B.10).
#[derive(Debug, Clone)]
pub(crate) struct CodeBlock {
    pub(crate) rectangle: Rectangle,
    pub(crate) x: u32,
    pub(crate) y: u32,
    /// The first and the last of its segments in the storage's list,
    /// which link each to the next; none before its first inclusion. Its
    /// layers' segments come in the order of its packets, so that what it
    /// holds grows with the data its packets carry, not with the layers
    /// the tile states.
    pub(crate) segments: Option<(usize, usize)>,
    /// The segments the packet being read added to it.
    pub(crate) packet_segments: Range<usize>,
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
    /// The code-block's next segment in the storage's list, always a
    /// later one; none for its last.
    pub(crate) next: Option<usize>,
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
    pub(crate) segments: HeldVec<Segment<'a>>,
    pub(crate) code_blocks: HeldVec<CodeBlock>,
    pub(crate) precincts: HeldVec<Precinct>,
    pub(crate) tag_tree_nodes: HeldVec<TagNode>,
    pub(crate) coefficients: HeldVec<f32>,
    pub(crate) sub_bands: HeldVec<SubBand>,
    pub(crate) decompositions: HeldVec<Decomposition>,
    pub(crate) tile_decompositions: HeldVec<TileDecompositions>,
}

impl Storage<'_> {
    /// Empty lists drawing on `budget`.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            segments: HeldVec::new(budget),
            code_blocks: HeldVec::new(budget),
            precincts: HeldVec::new(budget),
            tag_tree_nodes: HeldVec::new(budget),
            coefficients: HeldVec::new(budget),
            sub_bands: HeldVec::new(budget),
            decompositions: HeldVec::new(budget),
            tile_decompositions: HeldVec::new(budget),
        }
    }

    fn clear(&mut self) {
        self.segments.clear();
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
    let mut samples = HeldVec::new(budget);
    samples.make_room(tile.components.len())?;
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
        samples.push(count)?;
    }
    let most = samples.iter().copied().max().unwrap_or(0);
    spend(budget, wide(most))?;
    storage.coefficients.clear();
    storage.coefficients.resize(most, 0.0)?;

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
                    storage,
                    budget,
                )
            };
            let sub_bands = [
                band(SubBandType::HighLow)?,
                band(SubBandType::LowHigh)?,
                band(SubBandType::HighHigh)?,
            ];
            storage.decompositions.push(Decomposition {
                sub_bands,
                rectangle: resolution_tile.rectangle,
            })?;
        }
        debug_assert_eq!(counter, *expected, "the bands fill the top resolution");
        let decompositions = first_decomposition..storage.decompositions.len();
        storage.tile_decompositions.push(TileDecompositions {
            first_ll_sub_band,
            decompositions,
            coefficient_count: counter,
        })?;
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
    storage: &mut Storage<'_>,
    budget: &Budget,
) -> Result<usize, Error> {
    let rectangle = resolution_tile.sub_band_rectangle(sub_band_type);
    let precincts = build_precincts(resolution_tile, rectangle, storage, budget)?;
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
    storage.sub_bands.push(SubBand {
        kind: sub_band_type,
        rectangle,
        precincts,
        coefficients,
    })?;
    Ok(index)
}

/// Builds the precincts of a sub-band, each with its code-blocks and tag
/// trees; one work unit per precinct, and one per 1,024 code-blocks, and
/// each tree one per 1,024 of its nodes, one at least.
fn build_precincts(
    resolution_tile: &ResolutionTile<'_>,
    sub_band: Rectangle,
    storage: &mut Storage<'_>,
    budget: &Budget,
) -> Result<Range<usize>, Error> {
    let start = storage.precincts.len();
    let width = resolution_tile.code_block_width();
    let height = resolution_tile.code_block_height();
    let precincts = resolution_tile.precincts().ok_or(Error::PrecinctInvalid)?;
    storage
        .precincts
        .make_room(usize::try_from(resolution_tile.precinct_count()).unwrap_or(usize::MAX))?;
    for place in precincts {
        let rectangle = place.rectangle.intersect(sub_band);
        let columns = block_indices(rectangle.x0, rectangle.x1, width);
        let rows = block_indices(rectangle.y0, rectangle.y1, height);
        let across = columns.end - columns.start;
        let down = rows.end - rows.start;
        spend(budget, u64::from(across) * u64::from(down))?;
        let code_blocks = build_code_blocks(columns, rows, (width, height), sub_band, storage)?;
        let code_inclusion_tree = TagTree::new(across, down, &mut storage.tag_tree_nodes, budget)?;
        let zero_bitplane_tree = TagTree::new(across, down, &mut storage.tag_tree_nodes, budget)?;
        storage.precincts.push(Precinct {
            code_blocks,
            code_inclusion_tree,
            zero_bitplane_tree,
            layers_read: 0,
        })?;
    }
    Ok(start..storage.precincts.len())
}

/// Builds the code-blocks of `columns` by `rows`.
fn build_code_blocks(
    columns: Range<u32>,
    rows: Range<u32>,
    (width, height): (u32, u32),
    sub_band: Rectangle,
    storage: &mut Storage<'_>,
) -> Result<Range<usize>, Error> {
    let count = u64::from(columns.end - columns.start) * u64::from(rows.end - rows.start);
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    storage.code_blocks.make_room(count)?;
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
            storage.code_blocks.push(CodeBlock {
                rectangle,
                x: column - columns.start,
                y: row - rows.start,
                segments: None,
                packet_segments: 0..0,
                has_been_included: false,
                missing_bitplanes: 0,
                coding_passes: 0,
                length_bits: 3,
                non_empty_layers: 0,
            })?;
        }
    }
    Ok(start..storage.code_blocks.len())
}
