// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jpeg2000`: `hayro-jpeg2000/src/j2c/mct.rs`; its scalar path
//! alone, the work spent per row, the rows walked so that nothing can panic
//! and the irreversible transform's linear part taken from `atomos-colour`
//! are atomos's own.
//!
//! The inverse multiple component transformations of T.800 Annex G: the
//! reversible one (G.2.2, equation G-6) after the 5-3 wavelet, the
//! irreversible one (G.3.2, equation G-7) after the 9-7, on the first
//! three components of a tile. The irreversible one is BT.601's Y'CbCr in
//! full range on samples whose DC level shift (G.1.2) is still to come:
//! its linear part alone, as `atomos-colour`'s one conversion of Y'CbCr
//! holds it.

use atomos_budget::Budget;
use atomos_colour::YcbcrConversion;

use super::ComponentData;
use super::decode::output_rectangle;
use super::header::{Header, Wavelet};
use super::rectangle::Rectangle;
use super::tile::Tile;
use crate::Error;
use crate::work::spend_rows;

/// Transforms the first three of `components` back where `tile` lies; a
/// tile of fewer components is left as it is.
pub(crate) fn apply_inverse(
    components: &mut [ComponentData],
    tile: &Tile<'_>,
    header: &Header,
    budget: &Budget,
) -> Result<(), Error> {
    let ([first, second, third, ..], [info, second_info, third_info, ..]) =
        (components, &tile.components[..])
    else {
        return Ok(());
    };
    let wavelet = info.wavelet();
    if wavelet != second_info.wavelet() || wavelet != third_info.wavelet() {
        return Err(Error::ComponentTransformImpossible);
    }
    let rectangle = output_rectangle(tile, info, header);
    spend_rows(
        budget,
        u64::from(rectangle.width()),
        u64::from(rectangle.height()),
    )?;
    let image_width = header.size.image_width() as usize;
    // R' of Cr, G' of Cb and of Cr, B' of Cb.
    let [red, green_by_blue, green_by_red, blue] = irreversible();
    let first = rows(&mut first.samples, image_width, rectangle);
    let second = rows(&mut second.samples, image_width, rectangle);
    let third = rows(&mut third.samples, image_width, rectangle);
    for ((first, second), third) in first.zip(second).zip(third) {
        for ((y0, y1), y2) in first.zip(second).zip(third) {
            let (i0, i1, i2) = match wavelet {
                Wavelet::Irreversible97 => (
                    *y2 * red + *y0,
                    *y2 * green_by_red + (*y1 * green_by_blue + *y0),
                    *y1 * blue + *y0,
                ),
                Wavelet::Reversible53 => {
                    let i1 = *y0 - ((*y2 + *y1) * 0.25).floor();
                    (*y2 + i1, i1, *y1 + i1)
                }
            };
            *y0 = i0;
            *y1 = i1;
            *y2 = i2;
        }
    }
    Ok(())
}

/// The irreversible transform's weights of its colour differences (T.800
/// equation G-7): R' of Cr, G' of Cb and of Cr, and B' of Cb, as BT.601's
/// matrix in full range gives them.
fn irreversible() -> [f32; 4] {
    let [red, green, blue] = YcbcrConversion::bt601_full_range().colour_differences();
    [red[2], green[1], green[2], blue[1]].map(single)
}

/// A weight below two as the single float nearest to it.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a weight below two, whose single float is the nearest to it"
)]
fn single(weight: f64) -> f32 {
    weight as f32
}

/// The samples of `rectangle` in a plane of `image_width`, row by row.
fn rows(
    samples: &mut [f32],
    image_width: usize,
    rectangle: Rectangle,
) -> impl Iterator<Item = impl Iterator<Item = &mut f32>> {
    samples
        .chunks_exact_mut(image_width.max(1))
        .skip(rectangle.y0 as usize)
        .take(rectangle.height() as usize)
        .map(move |row| {
            row.iter_mut()
                .skip(rectangle.x0 as usize)
                .take(rectangle.width() as usize)
        })
}
