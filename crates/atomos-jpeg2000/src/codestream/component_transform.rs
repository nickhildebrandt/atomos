// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::mct` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// its scalar path alone, the work spent per row and the rows walked so
// that nothing can panic are atomos's own.

//! The inverse multiple component transformations of T.800 Annex G: the
//! reversible one (G.2.2, equation G-6) after the 5-3 wavelet, the
//! irreversible one (G.3.2, equation G-7) after the 9-7, on the first
//! three components of a tile.

use atomos_budget::Budget;

use super::ComponentData;
use super::decode::output_rectangle;
use super::header::{Header, Wavelet};
use super::rectangle::Rectangle;
use super::tile::Tile;
use crate::Error;
use crate::held::spend_rows;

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
    let first = rows(&mut first.samples, image_width, rectangle);
    let second = rows(&mut second.samples, image_width, rectangle);
    let third = rows(&mut third.samples, image_width, rectangle);
    for ((first, second), third) in first.zip(second).zip(third) {
        for ((y0, y1), y2) in first.zip(second).zip(third) {
            let (i0, i1, i2) = match wavelet {
                Wavelet::Irreversible97 => (
                    *y2 * 1.402 + *y0,
                    *y2 * -0.71414 + (*y1 * -0.34413 + *y0),
                    *y1 * 1.772 + *y0,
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
