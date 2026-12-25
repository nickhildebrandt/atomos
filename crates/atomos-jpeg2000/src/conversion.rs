// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `lib.rs` (its palette resolution, colour
// conversions and interleaving) at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// their scalar paths alone, the work spent per plane, the channels
// reordered by moving them where upstream cloned them, and the planes
// allocated in the bytes the decode reserved are atomos's own.

//! What turns the decoded components into the image's samples: the
//! palette's indices resolved (T.800 I.5.3.4), the channels put in their
//! colours' order (I.5.3.6), sYCC, YCCK and `CIELab` brought to the spaces
//! the image names (T.801 M.11.7), and the planes interleaved into 8-bit
//! samples.

use atomos_budget::Budget;

use crate::Error;
use crate::codestream::{ComponentData, power_of_two};
use crate::held::{spend, wide};
use crate::jp2::ImageBoxes;
use crate::jp2::colour::{CieLab, ColourSpecification, EnumeratedColourSpace};
use crate::jp2::component_mapping::MappingKind;

/// The planes of the component mapping's channels, each palette column
/// looked up by its component's samples as indices; the planes' bytes are
/// in the decode's reservation.
pub(crate) fn resolve_palette_indices(
    components: Vec<ComponentData>,
    boxes: &ImageBoxes<'_>,
    budget: &Budget,
) -> Result<Vec<ComponentData>, Error> {
    let (Some(palette), Some(mapping)) = (&boxes.palette, &boxes.component_mapping) else {
        return Ok(components);
    };
    let highest = i64::try_from(palette.entry_count()).unwrap_or(i64::MAX) - 1;
    let mut resolved = Vec::with_capacity(mapping.len());
    for entry in mapping.iter() {
        let component = components
            .get(usize::from(entry.component))
            .ok_or(Error::PaletteUnresolvable)?;
        spend(budget, wide(component.samples.len()))?;
        match entry.kind {
            MappingKind::Direct => resolved.push(ComponentData {
                samples: component.samples.clone(),
                bit_depth: component.bit_depth,
                is_signed: component.is_signed,
            }),
            MappingKind::Palette { column } => {
                let column = usize::from(column);
                let depth = *palette
                    .depths
                    .get(column)
                    .ok_or(Error::PaletteUnresolvable)?;
                let mut samples = Vec::with_capacity(component.samples.len());
                for sample in &component.samples {
                    // A lossy decode may make an index outside the palette.
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "a saturating conversion of a sample, held to the palette after"
                    )]
                    let index = (*sample + 0.5) as i64;
                    let index = usize::try_from(index.clamp(0, highest)).unwrap_or(0);
                    let value = palette
                        .map(index, column)
                        .ok_or(Error::PaletteUnresolvable)?;
                    #[expect(
                        clippy::cast_precision_loss,
                        reason = "an entry of at most 31 bits, rounded to the f32 the planes hold"
                    )]
                    samples.push(value as f32);
                }
                resolved.push(ComponentData {
                    samples,
                    bit_depth: depth,
                    is_signed: false,
                });
            }
        }
    }
    Ok(resolved)
}

/// The channels in the order of the colours their definitions associate
/// them with, the whole image's last; channels without a definition are
/// dropped.
pub(crate) fn order_channels(
    components: Vec<ComponentData>,
    boxes: &ImageBoxes<'_>,
) -> Vec<ComponentData> {
    let Some(definitions) = &boxes.channel_definition else {
        return components;
    };
    let mut paired = components
        .into_iter()
        .zip(definitions.iter().map(|definition| definition.association))
        .collect::<Vec<_>>();
    paired.sort_by_key(|(_, association)| *association);
    paired.into_iter().map(|(component, _)| component).collect()
}

/// Brings sYCC to RGB, YCCK to CMYK and `CIELab` to the range of the `CIELab`
/// profile, where the colour specification names them.
pub(crate) fn convert_colour_space(
    components: &mut [ComponentData],
    boxes: &ImageBoxes<'_>,
    budget: &Budget,
) -> Result<(), Error> {
    let Some(ColourSpecification::Enumerated(space)) = boxes.colour_specification else {
        return Ok(());
    };
    let samples = components
        .first()
        .map_or(0, |component| wide(component.samples.len()));
    match space {
        EnumeratedColourSpace::Sycc => {
            make_unsigned(components);
            spend(budget, samples)?;
            sycc_to_rgb(components)
        }
        EnumeratedColourSpace::CieLab(lab) => {
            make_unsigned(components);
            spend(budget, samples)?;
            normalise_lab(components, &lab)
        }
        EnumeratedColourSpace::Ycck => {
            make_unsigned(components);
            spend(budget, samples.saturating_mul(2))?;
            ycck_to_cmyk(components)
        }
        _ => Ok(()),
    }
}

fn make_unsigned(components: &mut [ComponentData]) {
    for component in components
        .iter_mut()
        .filter(|component| component.is_signed)
    {
        component.is_signed = false;
        component.level_shift_and_clamp();
    }
}

/// sYCC to RGB (T.801 M.11.7.2, the matrix of IEC 61966-2-1 Amendment 1):
/// the chroma centred and scaled to the luma's depth first.
fn sycc_to_rgb(components: &mut [ComponentData]) -> Result<(), Error> {
    let [luma, blue, red, ..] = components else {
        return Err(Error::YcbcrUnconvertible);
    };
    let luma_depth = luma.bit_depth;
    let maximum = power_of_two(i32::from(luma_depth)) - 1.0;
    let blue_offset = power_of_two(i32::from(blue.bit_depth) - 1);
    let red_offset = power_of_two(i32::from(red.bit_depth) - 1);
    let blue_scale = maximum / (power_of_two(i32::from(blue.bit_depth)) - 1.0);
    let red_scale = maximum / (power_of_two(i32::from(red.bit_depth)) - 1.0);
    for ((y, cb), cr) in luma
        .samples
        .iter_mut()
        .zip(blue.samples.iter_mut())
        .zip(red.samples.iter_mut())
    {
        let blue_difference = (*cb - blue_offset) * blue_scale;
        let red_difference = (*cr - red_offset) * red_scale;
        let r = red_difference * 1.402 + *y;
        let g = red_difference * -0.714_136 + (blue_difference * -0.344_136 + *y);
        let b = blue_difference * 1.772 + *y;
        *y = r.min(maximum).max(0.0);
        *cb = g.min(maximum).max(0.0);
        *cr = b.min(maximum).max(0.0);
    }
    blue.bit_depth = luma_depth;
    red.bit_depth = luma_depth;
    Ok(())
}

/// `CIELab` to the ranges the `CIELab` profile reads (T.801 M.11.7.4, its
/// default ranges and offsets where the box gives none), L* to 0 to 100
/// and a* and b* to -128 to 127, scaled to the first component's depth;
/// the conversion to colour itself is the profile's. As `OpenJPEG` does it.
fn normalise_lab(components: &mut [ComponentData], lab: &CieLab) -> Result<(), Error> {
    let [l, a, b, ..] = components else {
        return Err(Error::LabUnconvertible);
    };
    let depths = [l.bit_depth, a.bit_depth, b.bit_depth];
    // Fewer than four bits would leave the default offsets no room.
    if depths.iter().any(|depth| *depth < 4) {
        return Err(Error::LabUnconvertible);
    }
    let depth = i32::from(l.bit_depth);
    let parameter = |given: Option<u32>, default: f32| {
        #[expect(
            clippy::cast_precision_loss,
            reason = "a range or offset of the box, rounded to the f32 the planes hold"
        )]
        let given = given.map(|value| value as f32);
        given.unwrap_or(default)
    };
    let range_l = parameter(lab.range_l, 100.0);
    let range_a = parameter(lab.range_a, 170.0);
    let range_b = parameter(lab.range_b, 200.0);
    let offset_l = parameter(lab.offset_l, 0.0);
    let offset_a = parameter(lab.offset_a, power_of_two(depth - 1));
    let offset_b = parameter(
        lab.offset_b,
        power_of_two(depth - 2) + power_of_two(depth - 3),
    );
    let divisor = |depth: u8| power_of_two(i32::from(depth)) - 1.0;
    let (divisor_l, divisor_a, divisor_b) =
        (divisor(depths[0]), divisor(depths[1]), divisor(depths[2]));
    let minimum_l = -(range_l * offset_l) / divisor_l;
    let minimum_a = -(range_a * offset_a) / divisor_a;
    let minimum_b = -(range_b * offset_b) / divisor_b;
    let full = power_of_two(depth) - 1.0;
    let scale_l = full / 100.0;
    let scale_ab = full / 255.0;
    let (l_offset, l_scale) = (minimum_l * scale_l, range_l / divisor_l * scale_l);
    let (a_offset, a_scale) = (
        (minimum_a + 128.0) * scale_ab,
        range_a / divisor_a * scale_ab,
    );
    let (b_offset, b_scale) = (
        (minimum_b + 128.0) * scale_ab,
        range_b / divisor_b * scale_ab,
    );
    for ((l, a), b) in l
        .samples
        .iter_mut()
        .zip(a.samples.iter_mut())
        .zip(b.samples.iter_mut())
    {
        *l = *l * l_scale + l_offset;
        *a = *a * a_scale + a_offset;
        *b = *b * b_scale + b_offset;
    }
    Ok(())
}

/// YCCK to CMYK (T.801 M.11.7.2): YCC to RGB, then each of the three
/// inverted.
fn ycck_to_cmyk(components: &mut [ComponentData]) -> Result<(), Error> {
    sycc_to_rgb(components)?;
    let maximum = components
        .first()
        .map_or(0.0, |first| power_of_two(i32::from(first.bit_depth)) - 1.0);
    for component in components.iter_mut().take(3) {
        for sample in &mut component.samples {
            *sample = maximum - *sample;
        }
    }
    Ok(())
}

/// The planes interleaved into 8-bit samples, each component scaled
/// from its depth to 8 bits and rounded, a signed one shifted to be
/// unsigned first, into `output`.
pub(crate) fn interleave(components: &[ComponentData], output: &mut [u8]) {
    // An image has one component at least (T.800 A.5.1).
    let channels = components.len().max(1);
    let conversions = components
        .iter()
        .map(|component| {
            let offset = if component.is_signed {
                power_of_two(i32::from(component.bit_depth) - 1)
            } else {
                0.0
            };
            (
                offset,
                255.0 / (power_of_two(i32::from(component.bit_depth)) - 1.0),
            )
        })
        .collect::<Vec<_>>();
    for (index, pixel) in output.chunks_exact_mut(channels).enumerate() {
        for ((value, component), (offset, scale)) in
            pixel.iter_mut().zip(components).zip(&conversions)
        {
            let sample = component.samples.get(index).copied().unwrap_or(0.0);
            *value = round_to_u8((sample + offset) * scale);
        }
    }
}

/// `value` rounded to the nearest of 0 to 255, saturating.
fn round_to_u8(value: f32) -> u8 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "Rust's float-to-integer conversion saturates at 0 and 255"
    )]
    let rounded = (value + 0.5) as u8;
    rounded
}
