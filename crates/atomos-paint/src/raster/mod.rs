// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The rasteriser: a display list drawn into premultiplied RGBA pixels by
//! `vello_cpu`, block by block of one fixed grid.
//!
//! **The grid.** Every region is drawn as the blocks of [`BLOCK`] by
//! [`BLOCK`] device pixels it touches, each block at a place fixed by the
//! device's origin, and cut to the region. A block's pixels depend on the
//! list, the transform, the block's place and nothing else -- not on the
//! region it was asked for in, nor the other blocks, nor the thread that
//! drew it -- so a region drawn whole and drawn as any tiling of it are the
//! same pixels by construction (REQ-PAINT-1), on every run and every count
//! of threads (REQ-PAINT-2). A block's scene is its own 256 by 256 pixels:
//! a soft mask or a shading's texture is a block's size, whatever the
//! page's.
//!
//! **Culling.** An item whose bounds, taken to the device and widened by a
//! pixel for the anti-aliasing, miss the block is not drawn there
//! (REQ-PAINT-7): it would mark none of the block's pixels, so leaving it
//! out changes none.
//!
//! **Cancellation and budget.** Before each item, the block's work spends
//! a unit of the document's budget, which first checks the request's
//! generation: a stale request stops at its next item and before it
//! rasterises its next block (REQ-PAINT-3); `vello_cpu` rasterises a block
//! in one call, so within it there is no strip to stop at. A dash spends a
//! unit for each thousand of its segments. Every buffer paint allocates --
//! a block's pixels, a mask, a texture, a glyph's coverage, an image's
//! pixels, the tile -- is reserved from the budget before it is made and
//! held while `vello_cpu`'s context holds it (REQ-PAINT-11); what
//! `vello_cpu` allocates within itself, its strips, and the resampler's
//! window of rows, are not. Clips and groups are drawn within one another
//! to [`NESTING`](crate::list::NESTING) deep (REQ-PAINT-12).
//!
//! **Departures.** Where `vello_cpu` offers no exact form of the imaging
//! model -- a non-isolated group whose items blend other than normally and
//! which is itself composited with transparency, a knockout group that is
//! not isolated, a pattern whose cells overlap, a group blended in a space
//! other than sRGB -- or a list nests deeper than the bounds, the block draws the nearest form and names the item
//! and the form in its [`Departure`]s, never silently.

mod draw;
mod glyph;
mod image;

use std::sync::Arc;

use atomos_budget::{Budget, Reservation, Stop, Store};
use vello_cpu::kurbo::Affine;

use crate::list::{DisplayList, Provenance};

/// The side of a block of the grid, in device pixels.
pub const BLOCK: u32 = 256;

/// A rectangle of device pixels: its top left pixel and its size. A
/// record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Region {
    /// The column of its left pixels.
    pub x: i32,
    /// The row of its top pixels.
    pub y: i32,
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

/// Which of `vello_cpu`'s pipelines composites: eight-bit integers, or
/// 32-bit floats for colour accuracy; both write eight-bit premultiplied
/// RGBA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Precision {
    /// Eight-bit integers.
    #[default]
    Eight,
    /// 32-bit floats.
    Float,
}

/// What a request draws: the list's space into the device's, the region
/// of the device, the colour under everything, and the pipeline. A
/// record.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Request {
    /// The list's space into device pixels.
    pub transform: Affine,
    /// The region drawn.
    pub region: Region,
    /// The colour every pixel starts as: red, green, blue and alpha
    /// straight, each from nought to one.
    pub background: [f32; 4],
    /// The pipeline that composites.
    pub precision: Precision,
}

/// A form of the imaging model a block drew only approximately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Approximation {
    /// A non-isolated group whose items blend other than normally,
    /// composited with transparency, drawn as an isolated one.
    NonIsolatedGroup,
    /// A knockout group that is not isolated, drawn as an isolated one.
    NonIsolatedKnockout,
    /// A pattern within patterns deeper than [`PATTERN_DEPTH`], a soft
    /// mask within soft masks as deep, or a clip or group within more
    /// than [`NESTING`](crate::list::NESTING) clips and groups, left out.
    TooDeep,
    /// An image whose source's pixels are not as many as its raster's size
    /// and layout make, left out.
    UnusableImage,
    /// A pattern whose cell's bounds are larger than its steps, each cell
    /// drawn within its step: what reaches into the next is cut.
    OverlappingCells,
    /// A group whose blending space is other than sRGB, blended in sRGB.
    BlendingSpace,
}

/// The most patterns and soft masks drawn within one another.
pub const PATTERN_DEPTH: usize = 8;

/// An item a block drew only approximately, and how. A record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Departure {
    /// The item.
    pub provenance: Provenance,
    /// How it was drawn.
    pub approximation: Approximation,
}

/// A region drawn: its pixels, premultiplied RGBA of eight bits, rows of
/// four times its width bytes, and what was drawn approximately. A
/// record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tile {
    /// The region.
    pub region: Region,
    /// Its pixels.
    pub pixels: Vec<u8>,
    /// Every item drawn approximately, once each by block.
    pub departures: Vec<Departure>,
}

/// A block of the grid drawn: its place on the grid and its pixels.
#[derive(Debug)]
pub(crate) struct Block {
    /// Its column and row on the grid.
    pub(crate) place: (i64, i64),
    /// Its pixels, premultiplied RGBA, [`BLOCK`] rows of [`BLOCK`] pixels.
    pub(crate) pixels: Vec<u8>,
    /// What it drew approximately.
    pub(crate) departures: Vec<Departure>,
    /// The bytes of its pixels, held of the budget until the tile is
    /// assembled.
    pub(crate) _held: Reservation,
}

/// A document's rasteriser: its budget, which carries the request's
/// generation, and its store, where glyph coverage and images are kept.
#[derive(Debug, Clone)]
pub struct Rasteriser {
    budget: Budget,
    store: Arc<Store>,
}

impl Rasteriser {
    /// A rasteriser drawing within `budget`, keeping what it reuses in
    /// `store`.
    #[must_use]
    pub fn new(budget: Budget, store: Arc<Store>) -> Self {
        Self { budget, store }
    }

    /// The same rasteriser for the request whose budget is `budget` -- a
    /// child of the document's, carrying its generation's ticket.
    #[must_use]
    pub fn with_budget(&self, budget: Budget) -> Self {
        Self {
            budget,
            store: Arc::clone(&self.store),
        }
    }

    /// The budget it draws within.
    #[must_use]
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// `request`'s region of `list`, its blocks drawn one after the other.
    ///
    /// # Errors
    ///
    /// [`Stop::Cancelled`] once the request is stale; [`Stop::Exhausted`]
    /// when the budget refuses the work or a buffer.
    pub fn draw(&self, list: &DisplayList, request: &Request) -> Result<Tile, Stop> {
        let room = tile_room(request.region, &self.budget)?;
        let blocks = places(request.region)
            .map(|place| self.block(list, request, place))
            .collect::<Result<Vec<_>, Stop>>()?;
        Ok(assembled(request.region, &blocks, room))
    }

    /// The block at `place` of the grid, drawn for `request`.
    pub(crate) fn block(
        &self,
        list: &DisplayList,
        request: &Request,
        place: (i64, i64),
    ) -> Result<Block, Stop> {
        self.budget.check()?;
        draw::block(self, list, request, place)
    }

    /// The store.
    pub(crate) fn store(&self) -> &Store {
        &self.store
    }
}

/// The places on the grid of the blocks `region` touches, row by row.
pub(crate) fn places(region: Region) -> impl Iterator<Item = (i64, i64)> {
    let side = i64::from(BLOCK);
    let first = |start: i32| i64::from(start).div_euclid(side);
    let last = |start: i32, length: u32| {
        (i64::from(start) + i64::from(length.max(1)) - 1).div_euclid(side)
    };
    let columns = first(region.x)..=last(region.x, region.width);
    let rows = first(region.y)..=last(region.y, region.height);
    let empty = region.width == 0 || region.height == 0;
    rows.filter(move |_| !empty)
        .flat_map(move |row| columns.clone().map(move |column| (column, row)))
}

/// The bytes of `region`'s pixels, reserved of `budget` before a block of
/// it is drawn or a place of the grid counted, and held until the tile is
/// assembled: a region larger than the budget is refused before any work.
pub(crate) fn tile_room(region: Region, budget: &Budget) -> Result<Reservation, Stop> {
    let bytes = u64::from(region.width)
        .saturating_mul(u64::from(region.height))
        .saturating_mul(4);
    Ok(budget.reserve(bytes)?)
}

/// `region`'s pixels cut from `blocks`, which hold every block it
/// touches, and their departures, each once, laid into the bytes `room`
/// reserved ([`tile_room`]).
pub(crate) fn assembled(region: Region, blocks: &[Block], room: Reservation) -> Tile {
    let width = region.width as usize;
    let mut pixels = vec![0; usize::try_from(room.bytes()).unwrap_or(usize::MAX)];
    let side = i64::from(BLOCK);
    let mut departures: Vec<Departure> = Vec::new();
    for block in blocks {
        let (left, top) = (block.place.0 * side, block.place.1 * side);
        let x0 = i64::from(region.x).max(left);
        let x1 = (i64::from(region.x) + i64::from(region.width)).min(left + side);
        let y0 = i64::from(region.y).max(top);
        let y1 = (i64::from(region.y) + i64::from(region.height)).min(top + side);
        // Every block is one the region touches (`places`): its rows and
        // columns within the region are never none.
        let bytes = usize::try_from(x1 - x0).unwrap_or(0) * 4;
        for y in y0..y1 {
            let from = usize::try_from((y - top) * side + (x0 - left)).unwrap_or(0) * 4;
            let to = usize::try_from(
                (y - i64::from(region.y)) * i64::try_from(width).unwrap_or(0)
                    + (x0 - i64::from(region.x)),
            )
            .unwrap_or(0)
                * 4;
            pixels[to..to + bytes].copy_from_slice(&block.pixels[from..from + bytes]);
        }
        for departure in &block.departures {
            if !departures.contains(departure) {
                departures.push(departure.clone());
            }
        }
    }
    // The tile is assembled: its bytes are the caller's from here.
    drop(room);
    Tile {
        region,
        pixels,
        departures,
    }
}
