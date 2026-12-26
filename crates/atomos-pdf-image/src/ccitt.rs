// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::ccitt` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); every parameter of Table 11 read, the rows kept
// packed and the fuel of the decode are atomos's own.

//! `CCITTFaxDecode` (ISO 32000-2 section 7.4.6): Group 3 and Group 4 fax
//! pictures, by `atomos-ccitt`, under every parameter of Table 11.
//!
//! The rows stay packed one bit a pixel, each padded to a whole byte, as a
//! PDF image of one bit a component holds them (REQ-PDF-24): a black
//! pixel is 0 unless `/BlackIs1` says 1. The image dictionary's `/Height`
//! is the picture's where it states one, before `/Rows` (as hayro and
//! pdf.js read it); a picture whose data breaks keeps the rows decoded
//! before the break, as long as there is one, and the rows a stated
//! height has beyond what the data held are white.

use atomos_budget::Budget;
use atomos_ccitt::{Coding, Error, PackedRows, Parameters};
use atomos_pdf_syntax::filter::{DecodedImage, ImageDescription, ImageRefusal, SampleLayout};
use atomos_pdf_syntax::object::Dictionary;
use atomos_pdf_syntax::object::keys::{
    BLACK_IS_1, COLUMNS, DAMAGED_ROWS_BEFORE_ERROR, ENCODED_BYTE_ALIGN, END_OF_BLOCK, END_OF_LINE,
    K, ROWS,
};

use crate::{ImageAttributes, Work, coded, fuelled};

/// `/Columns`' default (Table 11).
const DEFAULT_COLUMNS: u32 = 1728;

/// The parameters of Table 11 that `parameters` holds, each at its default
/// where it is absent, for an image `attributes` describe.
pub(crate) fn fax_parameters(
    parameters: &Dictionary<'_>,
    attributes: &ImageAttributes,
) -> Parameters {
    let k = parameters.get::<i64>(K).unwrap_or(0);
    let rows = if attributes.height > 0 {
        attributes.height
    } else {
        parameters.get::<u32>(ROWS).unwrap_or(0)
    };
    Parameters {
        columns: parameters
            .get::<u32>(COLUMNS)
            .filter(|columns| *columns > 0)
            .unwrap_or(DEFAULT_COLUMNS),
        rows: (rows > 0).then_some(rows),
        coding: match k {
            ..0 => Coding::Group4,
            0 => Coding::Group3OneDimensional,
            1.. => Coding::Group3TwoDimensional,
        },
        end_of_line: parameters.get::<bool>(END_OF_LINE).unwrap_or(false),
        encoded_byte_align: parameters.get::<bool>(ENCODED_BYTE_ALIGN).unwrap_or(false),
        end_of_block: parameters.get::<bool>(END_OF_BLOCK).unwrap_or(true),
        damaged_rows_before_error: parameters
            .get::<u32>(DAMAGED_ROWS_BEFORE_ERROR)
            .unwrap_or(0),
    }
}

/// Decodes `data`, a fax picture, with the stream's `parameters`, for an image
/// `attributes` describe.
pub(crate) fn decode(
    data: &[u8],
    parameters: &Dictionary<'_>,
    attributes: &ImageAttributes,
    budget: &Budget,
) -> Result<DecodedImage, ImageRefusal> {
    let fax = fax_parameters(parameters, attributes);
    let black = parameters.get::<bool>(BLACK_IS_1).unwrap_or(false);
    // Every row the data holds costs at least a bit of it, so the data's
    // length bounds the rows decoded; the rows a height states beyond them
    // are filled white, reserved and not computed.
    let rows = coded(data).saturating_mul(8);
    let fuel = fuelled(
        budget,
        Work {
            samples: u64::from(fax.columns).saturating_mul(rows),
            rows,
            coded_bytes: coded(data),
        },
    );
    let mut rows = PackedRows::new(fax.columns, black, &fuel);
    let decoded = atomos_ccitt::decode(data, &fax, &mut rows, &fuel);
    let complete = match decoded {
        Ok(_) => true,
        Err(Error::Stopped(stop)) => return Err(ImageRefusal::Stopped(stop)),
        Err(_) if rows.rows() == 0 => return Err(ImageRefusal::Broken),
        Err(_) => false,
    };
    // The rows the picture states and its data did not hold are white, as
    // a fax receiver fills the rest of a page.
    if let Some(stated) = fax.rows {
        rows.fill_to(stated)?;
    }
    let height = rows.rows();
    let (samples, reservation) = rows.into_parts();
    Ok(DecodedImage {
        samples,
        reservation,
        description: ImageDescription {
            layout: SampleLayout {
                width: fax.columns,
                height,
                components: 1,
                bits_per_component: 1,
            },
            alpha: None,
            colour: None,
        },
        complete,
    })
}
