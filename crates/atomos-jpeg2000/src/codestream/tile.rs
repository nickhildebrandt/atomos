// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::tile` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the tiles kept only where a tile-part names them, every list held of the
// budget, a work unit per tile-part and per tile-part header marker and
// one per component a coding style or quantisation is set for, the
// arithmetic that cannot overflow and the reading without a strict mode
// are atomos's own.

//! The tiles of a codestream (T.800 B.3) and their tile-parts (A.4.2):
//! each tile's rectangle on the reference grid, the rectangles of its
//! components and resolutions (B.5) and the precincts of each resolution
//! (B.6).

use atomos_budget::{Budget, HeldVec};

use super::header::{
    ComponentInfo, Header, ProgressionChange, ProgressionOrder, coc_marker, cod_marker, markers,
    poc_marker, qcc_marker, qcd_marker, rgn_marker, scaled, segment, skip_marker_segment,
};
use super::rectangle::Rectangle;
use super::structure::SubBandType;
use crate::Error;
use crate::reader::CodestreamReader;

/// The tiles that tile-parts name, and where each is among them.
#[derive(Debug)]
pub(crate) struct Tiles<'a> {
    tiles: HeldVec<Tile<'a>>,
    /// For each tile index a tile-part can name, its place in `tiles`, or
    /// `u32::MAX` where no tile-part named it.
    places: HeldVec<u32>,
}

impl<'a> Tiles<'a> {
    /// The tile of `index`, where a tile-part named it.
    pub(crate) fn get(&self, index: u32) -> Option<&Tile<'a>> {
        let place = *self.places.get(usize::try_from(index).ok()?)?;
        self.tiles.get(usize::try_from(place).ok()?)
    }
}

/// Reads every tile-part after the main header, up to EOC or the end.
/// Where the data end inside a tile-part's header, the tile-parts before
/// stand; the decode then finds packets it was promised unread.
///
/// # Errors
///
/// [`Error::Truncated`] where the data end before the first tile-part's
/// data; the error of a tile-part that says what cannot be.
pub(crate) fn read_tiles<'a>(
    reader: &mut CodestreamReader<'a>,
    header: &'a Header,
    budget: &Budget,
) -> Result<Tiles<'a>, Error> {
    let count = header.size.tile_count()?;
    // At most 65,535 (`MAX_TILES`), as the SIZ marker was read.
    let nameable = usize::try_from(count).unwrap_or(0);
    let mut tiles = Tiles {
        tiles: HeldVec::new(budget),
        places: HeldVec::filled(budget, nameable, u32::MAX)?,
    };
    let mut tile_part_index = 0;
    loop {
        match read_tile_part(reader, header, &mut tiles, tile_part_index, budget) {
            Ok(()) => {}
            Err(Error::Truncated(_)) if tile_part_index > 0 => break,
            Err(error) => return Err(error),
        }
        tile_part_index += 1;
        if reader.peek_marker() != Some(markers::SOT) {
            break;
        }
    }
    Ok(tiles)
}

/// A tile: its tile-parts and the parameters its tile-part headers set.
#[derive(Debug)]
pub(crate) struct Tile<'a> {
    pub(crate) parts: HeldVec<TilePart<'a>>,
    pub(crate) components: HeldVec<ComponentInfo>,
    pub(crate) rectangle: Rectangle,
    pub(crate) progression_order: ProgressionOrder,
    pub(crate) progression_changes: HeldVec<ProgressionChange>,
    pub(crate) layers: u16,
    pub(crate) component_transform: bool,
}

impl Tile<'_> {
    /// The tile of `index`, with the main header's parameters.
    pub(crate) fn new(index: u32, header: &Header, budget: &Budget) -> Result<Self, Error> {
        let size = &header.size;
        let x = u64::from(size.tile_x(index));
        let y = u64::from(size.tile_y(index));
        // T.800 equations B-7 to B-10.
        let edge = |offset: u32, step: u32, at: u64, low: u32, high: u32| {
            let start = u64::from(offset) + at * u64::from(step);
            let start = start.max(u64::from(low)).min(u64::from(high));
            u32::try_from(start).unwrap_or(high)
        };
        let rectangle = Rectangle::from_edges(
            edge(
                size.tile_x_offset,
                size.tile_width,
                x,
                size.image_area_x_offset,
                size.reference_grid_width,
            ),
            edge(
                size.tile_y_offset,
                size.tile_height,
                y,
                size.image_area_y_offset,
                size.reference_grid_height,
            ),
            edge(
                size.tile_x_offset,
                size.tile_width,
                x + 1,
                0,
                size.reference_grid_width,
            ),
            edge(
                size.tile_y_offset,
                size.tile_height,
                y + 1,
                0,
                size.reference_grid_height,
            ),
        );
        let mut components = HeldVec::new(budget);
        components.extend_from_slice(&header.components)?;
        Ok(Tile {
            parts: HeldVec::new(budget),
            components,
            rectangle,
            progression_order: header.coding_style.progression_order,
            progression_changes: HeldVec::new(budget),
            layers: header.coding_style.layers,
            component_transform: header.coding_style.component_transform,
        })
    }

    /// The tile's rectangle in each component.
    pub(crate) fn component_tiles(&self) -> impl Iterator<Item = ComponentTile<'_>> {
        self.components
            .iter()
            .map(|component| ComponentTile::new(self.rectangle, component))
    }
}

/// A tile-part's packet headers and packet data: one stream that holds
/// both, or the headers apart (PPM, PPT) and the data alone.
#[derive(Debug)]
pub(crate) struct TilePart<'a> {
    /// The packet headers kept apart, in order; none where they are in
    /// the body.
    pub(crate) headers: HeldVec<&'a [u8]>,
    pub(crate) body: &'a [u8],
}

/// A tile's rectangle in one component (T.800 equation B-12).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ComponentTile<'a> {
    pub(crate) component: &'a ComponentInfo,
    pub(crate) rectangle: Rectangle,
}

impl<'a> ComponentTile<'a> {
    /// The rectangle of `tile` in `component`'s subsampled grid.
    pub(crate) fn new(tile: Rectangle, component: &'a ComponentInfo) -> Self {
        let x = u64::from(component.size.horizontal_resolution);
        let y = u64::from(component.size.vertical_resolution);
        ComponentTile {
            component,
            rectangle: Rectangle::from_edges(
                scaled(tile.x0, x),
                scaled(tile.y0, y),
                scaled(tile.x1, x),
                scaled(tile.y1, y),
            ),
        }
    }

    /// The tile-component at each of its resolutions, lowest first.
    pub(crate) fn resolution_tiles(self) -> impl Iterator<Item = ResolutionTile<'a>> {
        (0..self.component.resolution_levels()).map(move |r| ResolutionTile::new(self, r))
    }
}

/// A tile-component at one resolution (T.800 equation B-14).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ResolutionTile<'a> {
    pub(crate) resolution: u8,
    /// The decomposition level its sub-bands belong to: `NL - r + 1` for
    /// `r` above 0, `NL` for the LL band at 0.
    pub(crate) decomposition_level: u8,
    pub(crate) component_tile: ComponentTile<'a>,
    pub(crate) rectangle: Rectangle,
}

/// A precinct of a resolution: its place on the reference grid, which
/// the position progressions order by, its rectangle and its index.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PrecinctPlace {
    pub(crate) reference_x: u32,
    pub(crate) reference_y: u32,
    pub(crate) rectangle: Rectangle,
    pub(crate) index: u64,
}

impl<'a> ResolutionTile<'a> {
    /// `component_tile` at `resolution`, which is below its resolution
    /// levels.
    pub(crate) fn new(component_tile: ComponentTile<'a>, resolution: u8) -> Self {
        let shift = component_tile
            .component
            .decomposition_levels()
            .saturating_sub(resolution);
        let divisor = 1_u64 << shift;
        let tile = component_tile.rectangle;
        ResolutionTile {
            resolution,
            decomposition_level: shift + u8::from(resolution > 0),
            component_tile,
            rectangle: Rectangle::from_edges(
                scaled(tile.x0, divisor),
                scaled(tile.y0, divisor),
                scaled(tile.x1, divisor),
                scaled(tile.y1, divisor),
            ),
        }
    }

    /// The rectangle of a sub-band of this resolution (T.800 equation
    /// B-15).
    pub(crate) fn sub_band_rectangle(&self, sub_band_type: SubBandType) -> Rectangle {
        let x_band = u64::from(matches!(
            sub_band_type,
            SubBandType::HighLow | SubBandType::HighHigh
        ));
        let y_band = u64::from(matches!(
            sub_band_type,
            SubBandType::LowHigh | SubBandType::HighHigh
        ));
        let level = u32::from(self.decomposition_level);
        let half = level.checked_sub(1).map_or(0, |below| 1_u64 << below);
        let denominator = 1_u64 << level;
        let tile = self.component_tile.rectangle;
        let edge = |value: u32, band: u64| {
            let shifted = u64::from(value).saturating_sub(half * band);
            u32::try_from(shifted.div_ceil(denominator)).unwrap_or(value)
        };
        Rectangle::from_edges(
            edge(tile.x0, x_band),
            edge(tile.y0, y_band),
            edge(tile.x1, x_band),
            edge(tile.y1, y_band),
        )
    }

    /// The precincts of this resolution (T.800 equation B-16).
    pub(crate) fn precinct_count(&self) -> u64 {
        u64::from(self.x_precinct_count()) * u64::from(self.y_precinct_count())
    }

    /// The precincts of this resolution, row by row; none where a
    /// precinct of a resolution above 0 would be narrower than 1 (T.800
    /// B.6: its code-blocks' exponent is one less).
    pub(crate) fn precincts(&self) -> Option<impl Iterator<Item = PrecinctPlace> + use<'a>> {
        let y_count = self.y_precinct_count();
        let x_count = self.x_precinct_count();
        let mut x_exponent = self.x_precinct_exponent();
        let mut y_exponent = self.y_precinct_exponent();
        let mut x_start = u64::from(self.rectangle.x0 >> x_exponent) << x_exponent;
        let mut y_start = u64::from(self.rectangle.y0 >> y_exponent) << y_exponent;
        // The standard only halves the exponents for code-blocks, but the
        // precincts within a sub-band need it too.
        if self.resolution > 0 {
            x_exponent = x_exponent.checked_sub(1)?;
            y_exponent = y_exponent.checked_sub(1)?;
            x_start /= 2;
            y_start /= 2;
        }
        let x_step = 1_u32 << x_exponent;
        let y_step = 1_u32 << y_exponent;
        let tile = self.component_tile.rectangle;
        let size = self.component_tile.component.size;
        let level = self.decomposition_level;
        let x_scale = u64::from(size.horizontal_resolution) << level;
        let y_scale = u64::from(size.vertical_resolution) << level;
        let narrow = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
        // `tile` is in the component's grid; the reference grid's place is
        // the component's scaled back.
        let tile_x = u64::from(tile.x0) * u64::from(size.horizontal_resolution);
        let tile_y = u64::from(tile.y0) * u64::from(size.vertical_resolution);
        Some((0..y_count).flat_map(move |y| {
            let y0 = y_start + u64::from(y) * u64::from(y_step);
            (0..x_count).map(move |x| {
                let x0 = x_start + u64::from(x) * u64::from(x_step);
                PrecinctPlace {
                    reference_x: narrow(tile_x.max(x0.saturating_mul(x_scale))),
                    reference_y: narrow(tile_y.max(y0.saturating_mul(y_scale))),
                    rectangle: Rectangle::from_corner(narrow(x0), narrow(y0), x_step, y_step),
                    index: u64::from(x_count) * u64::from(y) + u64::from(x),
                }
            })
        }))
    }

    /// The code-blocks' width at this resolution (T.800 equation B-17).
    pub(crate) fn code_block_width(&self) -> u32 {
        let exponent = self
            .component_tile
            .component
            .coding_style
            .parameters
            .code_block_width;
        1 << exponent.min(self.code_block_limit(self.x_precinct_exponent()))
    }

    /// The code-blocks' height at this resolution (T.800 equation B-18).
    pub(crate) fn code_block_height(&self) -> u32 {
        let exponent = self
            .component_tile
            .component
            .coding_style
            .parameters
            .code_block_height;
        1 << exponent.min(self.code_block_limit(self.y_precinct_exponent()))
    }

    fn code_block_limit(&self, precinct_exponent: u8) -> u8 {
        if self.resolution > 0 {
            precinct_exponent.saturating_sub(1)
        } else {
            precinct_exponent
        }
    }

    fn precinct_exponents(&self) -> (u8, u8) {
        self.component_tile
            .component
            .coding_style
            .parameters
            .precinct_exponents
            .get(usize::from(self.resolution))
            .copied()
            .unwrap_or_default()
    }

    fn x_precinct_exponent(&self) -> u8 {
        self.precinct_exponents().0
    }

    fn y_precinct_exponent(&self) -> u8 {
        self.precinct_exponents().1
    }

    fn x_precinct_count(&self) -> u32 {
        precinct_count(
            self.rectangle.x0,
            self.rectangle.x1,
            self.x_precinct_exponent(),
        )
    }

    fn y_precinct_count(&self) -> u32 {
        precinct_count(
            self.rectangle.y0,
            self.rectangle.y1,
            self.y_precinct_exponent(),
        )
    }
}

/// The precincts from `start` to `end` of size 2 to `exponent`: none where
/// the resolution is empty.
fn precinct_count(start: u32, end: u32, exponent: u8) -> u32 {
    if start == end {
        0
    } else {
        end.div_ceil(1 << exponent) - (start >> exponent)
    }
}

/// Reads a tile-part: SOT, its header's markers, SOD and its bytes.
fn read_tile_part<'a>(
    reader: &mut CodestreamReader<'a>,
    header: &'a Header,
    tiles: &mut Tiles<'a>,
    tile_part_index: usize,
    budget: &Budget,
) -> Result<(), Error> {
    budget.spend(1)?;
    // The main header and each tile-part before stop at an SOT.
    reader.read_marker()?;
    reader.segment_fits("inside an SOT marker segment")?;
    let (tile_index, length) = sot_marker(reader).ok_or(Error::BrokenMarker("SOT"))?;
    let place = tiles
        .places
        .get_mut(usize::from(tile_index))
        .filter(|_| u32::from(tile_index) < header.size.tile_count().unwrap_or(0))
        .ok_or(Error::TileIndexBeyond)?;
    if *place == u32::MAX {
        *place = u32::try_from(tiles.tiles.len()).map_err(|_| Error::TileIndexBeyond)?;
        let tile = Tile::new(u32::from(tile_index), header, budget)?;
        tiles.tiles.push(tile)?;
    }
    let tile = tiles
        .tiles
        .get_mut(usize::try_from(*place).unwrap_or(usize::MAX))
        .ok_or(Error::TileIndexBeyond)?;

    // Psot counts the twelve bytes of SOT; 0 means up to the end of the
    // data, which therefore end the header before its SOD as a cut.
    let data_length = if length == 0 {
        usize::MAX
    } else {
        usize::try_from(length)
            .ok()
            .and_then(|length| length.checked_sub(12))
            .ok_or(Error::BrokenMarker("SOT"))?
    };
    let start = reader.offset();
    let mut ppt_headers: HeldVec<(u8, &[u8])> = HeldVec::new(budget);

    loop {
        // A tile-part may end without SOD; it then adds no data.
        if reader.offset() - start >= data_length {
            return Ok(());
        }
        if reader.at_end() {
            return Err(Error::Truncated("inside a tile-part header"));
        }
        // Bytes that are no marker end the header: the tile-part adds no
        // data.
        let marker = match reader.next_marker() {
            Ok(marker) => marker,
            Err(Error::NoMarker) => return Ok(()),
            Err(error) => return Err(error),
        };
        if marker == markers::EOC {
            break;
        }
        reader.read_marker()?;
        if marker == markers::SOD {
            break;
        }
        tile_part_marker(marker, reader, header, tile, &mut ppt_headers, budget)?;
    }

    // A header longer than Psot leaves no data.
    let Some(remaining) = data_length.checked_sub(reader.offset() - start) else {
        return Ok(());
    };
    ppt_headers.sort_by_key(|(index, _)| *index);
    let mut headers = HeldVec::new(budget);
    for (_, data) in ppt_headers.iter() {
        headers.push(*data)?;
    }
    if let Some(range) = header.ppm_packets.get(tile_part_index) {
        headers.push(header.ppm_data.get(range.clone()).unwrap_or_default())?;
    }
    // A Psot past the end takes what is there.
    let body = if let Some(body) = reader.read_bytes(remaining) {
        body
    } else {
        let body = reader.tail().unwrap_or_default();
        reader.jump_to_end();
        body
    };
    tile.parts.push(TilePart { headers, body })?;
    Ok(())
}

/// Reads a marker segment of a tile-part header (T.800 A.4.2): its
/// coding style, quantisation, packet headers, region of interest and
/// progression order changes go to `tile`. Each costs a unit of work, and
/// a COD or QCD, which sets every component's, a unit more per component
/// (REQ-PDF-18): a header may repeat them, seven bytes each, over as many
/// as 65,535 components.
fn tile_part_marker<'a>(
    marker: u8,
    reader: &mut CodestreamReader<'a>,
    header: &Header,
    tile: &mut Tile<'a>,
    ppt_headers: &mut HeldVec<(u8, &'a [u8])>,
    budget: &Budget,
) -> Result<(), Error> {
    // SIZ counts its components in a u16 (T.800 A.5.1).
    let csiz = u16::try_from(tile.components.len()).unwrap_or(u16::MAX);
    let every_component = matches!(marker, markers::COD | markers::QCD);
    budget.spend(1 + if every_component { u64::from(csiz) } else { 0 })?;
    if let Some(segment) = segment(marker) {
        reader.segment_fits(segment)?;
    }
    match marker {
        markers::COD => {
            let cod = cod_marker(reader).ok_or(Error::BrokenMarker("COD"))?;
            tile.component_transform = cod.component_transform;
            tile.layers = cod.layers;
            tile.progression_order = cod.progression_order;
            for component in tile.components.iter_mut() {
                component.coding_style = cod.component;
            }
        }
        markers::COC => {
            let (index, coc) = coc_marker(reader, csiz).ok_or(Error::BrokenMarker("COC"))?;
            let component = tile
                .components
                .get_mut(usize::from(index))
                .ok_or(Error::ComponentInvalid)?;
            component.coding_style.parameters = coc.parameters;
            component.coding_style.flags.raw |= coc.flags.raw;
        }
        markers::QCD => {
            let qcd = qcd_marker(reader).ok_or(Error::BrokenMarker("QCD"))?;
            for component in tile.components.iter_mut() {
                component.quantisation = qcd;
            }
        }
        markers::QCC => {
            let (index, qcc) = qcc_marker(reader, csiz).ok_or(Error::BrokenMarker("QCC"))?;
            tile.components
                .get_mut(usize::from(index))
                .ok_or(Error::ComponentInvalid)?
                .quantisation = qcc;
        }
        markers::PPT => {
            if !header.ppm_packets.is_empty() {
                return Err(Error::PpmBesidePpt);
            }
            let ppt = ppt_marker(reader).ok_or(Error::BrokenMarker("PPT"))?;
            ppt_headers.push(ppt)?;
        }
        markers::RGN => {
            let (index, shift) = rgn_marker(reader, csiz).ok_or(Error::BrokenMarker("RGN"))?;
            tile.components
                .get_mut(usize::from(index))
                .ok_or(Error::ComponentInvalid)?
                .roi_shift = shift;
        }
        markers::POC => poc_marker(reader, csiz, &mut tile.progression_changes)?,
        markers::PLT => skip_marker_segment(reader).ok_or(Error::BrokenMarker("PLT"))?,
        markers::COM => skip_marker_segment(reader).ok_or(Error::BrokenMarker("COM"))?,
        // The reserved markers of T.800 A.1.4 carry no segment.
        0x30..=0x3F => {}
        _ => return Err(Error::UnknownMarker),
    }
    Ok(())
}

/// Reads a PPT marker segment (T.800 A.7.5): its Zppt and its bytes.
fn ppt_marker<'a>(reader: &mut CodestreamReader<'a>) -> Option<(u8, &'a [u8])> {
    let length = reader.read_u16()?.checked_sub(3)?;
    let index = reader.read_byte()?;
    Some((index, reader.read_bytes(usize::from(length))?))
}

/// Reads an SOT marker segment (T.800 A.4.2): Isot and Psot.
fn sot_marker(reader: &mut CodestreamReader<'_>) -> Option<(u16, u32)> {
    reader.read_u16()?;
    let tile_index = reader.read_u16()?;
    let length = reader.read_u32()?;
    reader.read_byte()?;
    reader.read_byte()?;
    Some((tile_index, length))
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};

    use super::{ComponentTile, Tile};
    use crate::Settings;
    use crate::codestream::header::read_header;
    use crate::reader::CodestreamReader;

    /// A main header after SOC: SIZ of T.800 B.4's example, an image of
    /// 1432 by 954 with its area at (152, 234) and tiles of 396 by 297,
    /// one component at full resolution and one subsampled by two; COD
    /// and QCD with no decomposition.
    fn example_header() -> Vec<u8> {
        let mut bytes = vec![0xFF, 0x51, 0, 44, 0, 0];
        for value in [1432_u32, 954, 152, 234, 396, 297, 0, 0] {
            bytes.extend(value.to_be_bytes());
        }
        bytes.extend([0, 2, 7, 1, 1, 7, 2, 2]);
        bytes.extend([0xFF, 0x52, 0, 12, 0, 0, 0, 1, 0, 0, 4, 4, 0, 1]);
        bytes.extend([0xFF, 0x5C, 0, 4, 0, 0x40]);
        bytes.extend([0xFF, 0x90]);
        bytes
    }

    /// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
    /// (T.800 B.4's example of an image's tiles and their tile-components,
    /// as its figures B.7 and B.8 give them.)
    #[test]
    fn the_tiles_of_t800_b4_have_the_rectangles_the_standard_gives() {
        let budget = Budget::new(Limits::UNLIMITED);
        let bytes = example_header();
        let header = read_header(
            &mut CodestreamReader::new(&bytes),
            &Settings::default(),
            &budget,
        )
        .expect("the header reads");
        assert_eq!(header.size.image_width(), 1280);
        assert_eq!(header.size.image_height(), 720);
        assert_eq!(header.size.x_tile_count(), 4);
        assert_eq!(header.size.y_tile_count(), 4);
        assert_eq!(header.size.tile_count(), Ok(16));
        let full = &header.components[0];
        let half = &header.components[1];
        for (index, component, expected) in [
            (0, full, (152, 234, 396, 297)),
            (1, full, (396, 234, 792, 297)),
            (4, full, (152, 297, 396, 594)),
            (5, full, (396, 297, 792, 594)),
            (15, full, (1188, 891, 1432, 954)),
            (0, half, (76, 117, 198, 149)),
            (1, half, (198, 117, 396, 149)),
            (4, half, (76, 149, 198, 297)),
            (5, half, (198, 149, 396, 297)),
            (6, half, (396, 149, 594, 297)),
        ] {
            let tile = Tile::new(index, &header, &budget).expect("the tile is made");
            let rectangle = ComponentTile::new(tile.rectangle, component).rectangle;
            assert_eq!(
                (rectangle.x0, rectangle.y0, rectangle.x1, rectangle.y1),
                expected,
                "tile {index}"
            );
        }
    }
}
