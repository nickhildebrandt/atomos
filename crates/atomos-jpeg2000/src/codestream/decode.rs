// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::decode` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the decode drawing on a budget (the planes allocated
// in the bytes the caller reserved, every other buffer held as it grows),
// the work spent per tile, code-block and row, the tiles no tile-part
// names decoded as empty ones, the copy in place of the swap of a whole
// plane and the reading without a strict mode are atomos's own.

//! The decode of a codestream's tiles into the image's component planes:
//! each tile's structure built, its packets read, each component's
//! code-blocks decoded, dequantised (T.800 E.1) and inverse transformed
//! (Annex F), then stored into the planes, the multiple component
//! transformation undone (Annex G) and the DC level shifted back (G.1.2).

use atomos_budget::Budget;

use super::bitplane::{BitPlaneDecoder, reconstruct_row};
use super::header::{ComponentInfo, Header, QuantisationStyle, Wavelet};
use super::packet::read_packets;
use super::progression::progression;
use super::rectangle::Rectangle;
use super::structure::{Storage, SubBandType, build};
use super::tile::{ComponentTile, ResolutionTile, Tile, read_tiles};
use super::wavelet::{self, WaveletBuffers};
use super::{ComponentData, component_transform, power_of_two};
use crate::Error;
use crate::reader::CodestreamReader;
use crate::work::{spend, spend_rows, wide};

/// The buffers a tile's decode works in, kept from tile to tile.
#[derive(Debug)]
struct Work {
    wavelet: WaveletBuffers,
    bitplane: BitPlaneDecoder,
}

/// The planes a decode gave, and whether it read every packet the
/// headers promise.
#[derive(Debug)]
pub(crate) struct Planes {
    pub(crate) planes: Vec<ComponentData>,
    /// False where the data end, or a packet cannot be read, before every
    /// packet of every tile was read: the planes hold what was.
    pub(crate) complete: bool,
}

/// Decodes the tile-parts in `data` into one plane for each component
/// of `header`, the planes of the decoded image's size, allocated in the
/// bytes the caller reserved for them.
pub(crate) fn decode(data: &[u8], header: &Header, budget: &Budget) -> Result<Planes, Error> {
    let mut reader = CodestreamReader::new(data);
    let tiles = read_tiles(&mut reader, header, budget)?;
    let samples = header.size.image_width() as usize * header.size.image_height() as usize;
    let mut planes = header
        .size
        .components
        .iter()
        .map(|component| ComponentData {
            samples: vec![0.0; samples],
            bit_depth: component.precision,
            is_signed: component.is_signed,
        })
        .collect::<Vec<_>>();
    let mut storage = Storage::new(budget);
    let mut work = Work {
        wavelet: WaveletBuffers::new(budget),
        bitplane: BitPlaneDecoder::new(budget),
    };
    let mut complete = true;
    for index in 0..header.size.tile_count()? {
        budget.spend(1)?;
        // A tile no tile-part names decodes as one with no packets.
        let empty;
        let tile = if let Some(tile) = tiles.get(index) {
            tile
        } else {
            empty = Tile::new(index, header, budget)?;
            &empty
        };
        complete &= decode_tile(tile, header, &mut work, &mut planes, &mut storage, budget)?;
        if tile.component_transform {
            component_transform::apply_inverse(&mut planes, tile, header, budget)?;
        }
    }
    for plane in &mut planes {
        spend_rows(
            budget,
            u64::from(header.size.image_width()),
            u64::from(header.size.image_height()),
        )?;
        plane.level_shift_and_clamp();
    }
    Ok(Planes { planes, complete })
}

/// Where a component's tile lands in the image's planes, at the decoded
/// resolution.
pub(crate) fn output_rectangle(
    tile: &Tile<'_>,
    info: &ComponentInfo,
    header: &Header,
) -> Rectangle {
    let size = &header.size;
    let (x_scale, y_scale) = size.output_scale(info.size);
    let top = info
        .resolution_levels()
        .saturating_sub(1)
        .saturating_sub(header.reduction);
    let rectangle = ResolutionTile::new(ComponentTile::new(tile.rectangle, info), top).rectangle;
    let x = |x: u32| {
        x.saturating_mul(x_scale)
            .saturating_sub(size.image_x_offset())
            .min(size.image_width())
    };
    let y = |y: u32| {
        y.saturating_mul(y_scale)
            .saturating_sub(size.image_y_offset())
            .min(size.image_height())
    };
    // A subsampled component's first sample covers the image area before
    // it too.
    let x0 = if tile.rectangle.x0 == size.image_area_x_offset {
        0
    } else {
        x(rectangle.x0)
    };
    let y0 = if tile.rectangle.y0 == size.image_area_y_offset {
        0
    } else {
        y(rectangle.y0)
    };
    Rectangle::from_edges(x0, y0, x(rectangle.x1), y(rectangle.y1))
}

/// Decodes `tile` into `planes`; whether every packet it promises was
/// read.
fn decode_tile<'a>(
    tile: &Tile<'a>,
    header: &Header,
    work: &mut Work,
    planes: &mut [ComponentData],
    storage: &mut Storage<'a>,
    budget: &Budget,
) -> Result<bool, Error> {
    build(tile, storage, header.reduction, budget)?;
    let packets = progression(tile, header, budget)?;
    let complete = read_packets(tile, packets, storage, budget)?;
    for (index, (info, plane)) in tile.components.iter().zip(planes.iter_mut()).enumerate() {
        if index > 0 {
            // The components share the coefficients' room, one at a time.
            let count = storage
                .tile_decompositions
                .get(index)
                .map_or(0, |decompositions| decompositions.coefficient_count);
            spend(budget, wide(count))?;
            storage
                .coefficients
                .iter_mut()
                .take(count)
                .for_each(|coefficient| *coefficient = 0.0);
        }
        decode_component_bitplanes(index, info, work, storage, header, budget)?;
        wavelet::apply(
            storage,
            &mut work.wavelet,
            index,
            header.reduction,
            info.wavelet(),
            budget,
        )?;
        store(tile, header, &work.wavelet, plane, info, budget)?;
    }
    Ok(complete)
}

fn decode_component_bitplanes(
    component: usize,
    info: &ComponentInfo,
    work: &mut Work,
    storage: &mut Storage<'_>,
    header: &Header,
    budget: &Budget,
) -> Result<(), Error> {
    // Each component of the tile has its decompositions.
    let decompositions = storage
        .tile_decompositions
        .get(component)
        .cloned()
        .unwrap_or_default();
    for resolution in 0..info.resolution_levels().saturating_sub(header.reduction) {
        for sub_band in decompositions.sub_bands(resolution, &storage.decompositions) {
            decode_sub_band(sub_band, resolution, info, work, storage, budget)?;
        }
    }
    Ok(())
}

/// The step that dequantises a sub-band (T.800 equation E-3): 1 where
/// the coefficients are not quantised.
fn dequantisation_step(
    info: &ComponentInfo,
    sub_band_type: SubBandType,
    resolution: u8,
) -> Result<f32, Error> {
    if info.quantisation.style == QuantisationStyle::None {
        return Ok(1.0);
    }
    let (exponent, mantissa) = info.exponent_mantissa(sub_band_type, resolution)?;
    // T.800 Table E.1: the band's gain.
    let gain = match sub_band_type {
        SubBandType::LowLow => 0,
        SubBandType::LowHigh | SubBandType::HighLow => 1,
        SubBandType::HighHigh => 2,
    };
    let dynamic_range = i32::from(info.size.precision) + gain;
    Ok(power_of_two(dynamic_range - i32::from(exponent)) * (1.0 + f32::from(mantissa) / 2048.0))
}

fn decode_sub_band(
    sub_band_index: usize,
    resolution: u8,
    info: &ComponentInfo,
    work: &mut Work,
    storage: &mut Storage<'_>,
    budget: &Budget,
) -> Result<(), Error> {
    // The sub-band is one the tile's decompositions name.
    let sub_band = storage
        .sub_bands
        .get(sub_band_index)
        .cloned()
        .unwrap_or_default();
    let irreversible = info.wavelet() == Wavelet::Irreversible97;
    let step = dequantisation_step(info, sub_band.kind, resolution)?;
    // T.800 equation E-2, with the region's shift (H.1); each code-block
    // is held to the bit-planes it uses of them.
    let (exponent, _) = info.exponent_mantissa(sub_band.kind, resolution)?;
    let bitplanes = u16::from(info.quantisation.guard_bits)
        .checked_add(exponent)
        .and_then(|bitplanes| bitplanes.checked_sub(1))
        .and_then(|bitplanes| bitplanes.checked_add(u16::from(info.roi_shift)))
        .ok_or(Error::BitplaneCountInvalid)?;
    let style = info.code_block_style();
    let band_width = sub_band.rectangle.width() as usize;

    for precinct in storage
        .precincts
        .get(sub_band.precincts.clone())
        .unwrap_or_default()
    {
        for code_block in storage
            .code_blocks
            .get(precinct.code_blocks.clone())
            .unwrap_or_default()
        {
            let area = code_block.rectangle.area();
            spend(
                budget,
                area.saturating_mul(u64::from(code_block.coding_passes.max(1))),
            )?;
            // An empty code-block's coefficients stay zero.
            if code_block.coding_passes == 0 {
                continue;
            }
            work.bitplane.decode(
                code_block,
                sub_band.kind,
                bitplanes,
                style,
                &storage.segments,
            )?;
            // The code-block lies within its sub-band (T.800 B.7).
            let x = code_block
                .rectangle
                .x0
                .saturating_sub(sub_band.rectangle.x0) as usize;
            let y = code_block
                .rectangle
                .y0
                .saturating_sub(sub_band.rectangle.y0) as usize;
            let block_width = code_block.rectangle.width() as usize;
            let band = storage
                .coefficients
                .get_mut(sub_band.coefficients.clone())
                .unwrap_or_default();
            let rows = band.chunks_exact_mut(band_width.max(1)).skip(y);
            for (row, (coefficients, states)) in rows.zip(work.bitplane.coefficient_rows()) {
                reconstruct_row(
                    row.iter_mut().skip(x).take(block_width),
                    coefficients,
                    states,
                    irreversible,
                    info.roi_shift,
                    step,
                );
            }
        }
    }
    Ok(())
}

/// Copies the transformed tile-component into its plane, each sample
/// repeated over the image samples a subsampled component covers.
fn store(
    tile: &Tile<'_>,
    header: &Header,
    wavelet: &WaveletBuffers,
    plane: &mut ComponentData,
    info: &ComponentInfo,
    budget: &Budget,
) -> Result<(), Error> {
    let input = wavelet.rectangle;
    if input.width() == 0 || input.height() == 0 {
        return Ok(());
    }
    let size = &header.size;
    let output = output_rectangle(tile, info, header);
    spend_rows(
        budget,
        u64::from(output.width()),
        u64::from(output.height()),
    )?;
    let (x_scale, y_scale) = size.output_scale(info.size);
    let (x_scale, y_scale) = (x_scale.max(1), y_scale.max(1));
    let input_width = input.width() as usize;
    let image_width = size.image_width() as usize;
    let (x_offset, y_offset) = (size.image_x_offset(), size.image_y_offset());
    let output_rows = plane
        .samples
        .chunks_exact_mut(image_width.max(1))
        .skip(output.y0 as usize);
    for (y, output_row) in (output.y0..output.y1).zip(output_rows) {
        // The rows and columns the output covers lie within the
        // transformed tile-component.
        let input_y = ((y + y_offset) / y_scale).max(input.y0) - input.y0;
        let input_row = wavelet
            .output
            .chunks_exact(input_width)
            .nth(input_y as usize)
            .unwrap_or_default();
        let output_row = output_row
            .iter_mut()
            .skip(output.x0 as usize)
            .take(output.width() as usize);
        if x_scale == 1 {
            for (sample, value) in output_row.zip(input_row) {
                *sample = *value;
            }
        } else {
            for (x, sample) in (output.x0..output.x1).zip(output_row) {
                let input_x = ((x + x_offset) / x_scale).max(input.x0) - input.x0;
                *sample = input_row.get(input_x as usize).copied().unwrap_or(*sample);
            }
        }
    }
    Ok(())
}
