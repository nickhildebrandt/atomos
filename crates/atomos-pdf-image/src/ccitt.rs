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
//! pdf.js read it); a picture whose data break or end inside a row keeps
//! the rows decoded before, as long as there is one, and is incomplete;
//! the rows a stated height has beyond what the data held are white. A
//! picture of no row is refused.

use atomos_budget::{Budget, Resource};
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
    let fuel = fuelled(budget, work(fax.columns, coded(data), holdable(budget)));
    let mut rows = PackedRows::new(fax.columns, black, &fuel);
    let decoded = atomos_ccitt::decode(data, &fax, &mut rows, &fuel);
    // The decode says whether its data ended inside a row: the rest is
    // white and the picture incomplete. Data that end after a whole row,
    // before the rows the picture states, end as a fax ends its page:
    // the rows beyond are white, and nothing broke.
    let complete = match decoded {
        Ok(extent) => !extent.truncated,
        Err(Error::Stopped(stop)) => return Err(ImageRefusal::Stopped(stop)),
        Err(_) => false,
    };
    // A picture of no row is no picture: data that are empty, or end
    // before their first row, are refused as truncated; data whose first
    // row breaks the coding, as malformed.
    if rows.rows() == 0 {
        return Err(match decoded {
            Err(error @ (Error::InvalidCode | Error::DamagedRows)) => {
                ImageRefusal::Malformed(error.sentence())
            }
            Ok(_) | Err(Error::Truncated | Error::Stopped(_)) => {
                ImageRefusal::Truncated(Error::Truncated.sentence())
            }
        });
    }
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

/// The bytes `budget`'s reservations may hold at once: its own limit,
/// where it states one -- the bytes a store holds of it count, as a
/// refusal asks the store to give them back --, else what its ancestors
/// leave now.
fn holdable(budget: &Budget) -> u64 {
    match budget.limits().bytes {
        u64::MAX => budget.available(Resource::Bytes),
        limit => limit,
    }
}

/// The work a fax picture of `columns` pixels a row may cost, its data
/// `coded` bytes long, of a budget that can hold `available` bytes. Every row
/// costs at least a bit of the data, and every row's bytes are reserved
/// before it is decoded, so the rows decoded are no more than the data's
/// bits and no more than the rows the budget can hold: the work a stated
/// `/Columns` buys is paid for by the bytes of the rows it makes, as
/// [`Work`] asks, never by the statement alone. The rows a height states
/// beyond them are filled white, reserved and not computed.
fn work(columns: u32, coded: u64, available: u64) -> Work {
    let row_bytes = u64::from(columns.div_ceil(8)).max(1);
    let rows = coded.saturating_mul(8).min(available / row_bytes);
    Work {
        samples: u64::from(columns).saturating_mul(rows),
        rows,
        coded_bytes: coded,
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource};

    use super::{holdable, work};
    use crate::Work;

    /// Verifies: REQ-PDF-18. Technique: partition (a budget of a limit of
    /// its own with most of it held, and a child of none under a parent's).
    /// Oracle: specification. What a budget can hold is its own limit,
    /// whatever its reservations hold now, as a store's relief gives held
    /// bytes back; a budget of no limit of its own holds what its
    /// ancestors leave.
    #[test]
    fn a_budget_holds_its_own_limit_or_what_its_ancestors_leave() {
        let budget = Budget::new(Limits {
            bytes: 1 << 20,
            work: u64::MAX,
        });
        let _held = budget.reserve(1 << 19).expect("half of the budget");
        assert_eq!(holdable(&budget), 1 << 20);
        let child = budget.child(Limits::UNLIMITED);
        assert_eq!(holdable(&child), 1 << 19);
        assert_eq!(holdable(&child), child.available(Resource::Bytes));
    }

    /// Verifies: REQ-PDF-18. Technique: boundary value analysis (data that
    /// hold fewer rows than the budget, and a budget that holds fewer rows
    /// than the data). Oracle: specification (the rows bought are the
    /// fewer of the data's bits and the rows of `ceil(columns / 8)` bytes
    /// the budget can hold).
    #[test]
    fn a_stated_width_buys_only_the_rows_the_budget_can_hold() {
        assert_eq!(
            work(16, 2, 1 << 20),
            Work {
                samples: 16 * 16,
                rows: 16,
                coded_bytes: 2,
            }
        );
        // 4,000,000 columns: 500,000 bytes a row; 1 MiB holds 2 rows,
        // whatever the 1 KiB of data could code.
        assert_eq!(
            work(4_000_000, 1024, 1 << 20),
            Work {
                samples: 8_000_000,
                rows: 2,
                coded_bytes: 1024,
            }
        );
        assert_eq!(work(0, 1, 0).rows, 0);
    }
}
