// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `decode/text.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the symbol code lengths and contexts held to the
// budget, the fuel of every strip and instance, the lenient reading as
// the only one and the code base's names are atomos's own.

//! Text region decoding (T.88 section 6.4) and the text region segment
//! (section 7.4.3): symbols placed in strips, each instance optionally
//! refined.

use std::sync::Arc;

use atomos_budget::HeldVec;

use super::generic_refinement::{self, Refinement};
use super::{
    CombinationOperator, RefinementConfig, RefinementTemplate, RegionSegmentInfo, ceil_log2,
    read_region_segment_info, resized,
};
use crate::arithmetic_decoder::{ArithmeticDecoder, Context};
use crate::bitmap::Bitmap;
use crate::decode::generic;
use crate::error::Error;
use crate::fuel::{self, Fuel};
use crate::huffman_table::{
    HeldTable, HuffmanTable, TABLE_A, TABLE_F, TABLE_G, TABLE_H, TABLE_I, TABLE_J, TABLE_K,
    TABLE_L, TABLE_M, TABLE_N, TABLE_O, TableLine, TableSelection,
};
use crate::integer_decoder::{IntegerDecoder, SymbolIdDecoder};
use crate::segment_reader::SegmentReader;

/// Decodes a text region segment's data into `region`, with `symbols`
/// the symbols of the dictionaries it refers to and `referred_tables`
/// the custom Huffman tables it refers to.
///
/// # Errors
///
/// What [`decode_with`] refuses, and what selecting the tables refuses.
pub(crate) fn decode(
    header: &TextRegionHeader<'_>,
    cut: bool,
    symbols: &[&Arc<Bitmap>],
    referred_tables: &[&HuffmanTable],
    region: &mut Bitmap,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    let mut refinement_contexts = match header.parameters.refinement {
        Some(refinement) => generic::contexts(refinement.template.context_bits(), budget)?,
        None => HeldVec::new(budget),
    };

    let mut reader;
    let mut decoder;
    let mut contexts;
    let coding = match &header.coding {
        TextRegionCoding::Huffman {
            table_flags,
            symbol_ids,
        } => {
            reader = SegmentReader::new(header.data);
            TextCoding::Huffman {
                reader: &mut reader,
                tables: TextRegionHuffmanTables::select(*table_flags, referred_tables)?,
                symbol_ids: SymbolIdCodes::Table(symbol_ids.table()),
            }
        }
        TextRegionCoding::Arithmetic => {
            decoder = ArithmeticDecoder::new(header.data).cut_short(cut);
            // At most 2^20 symbols, as the dictionaries were gathered.
            let count = u32::try_from(symbols.len()).unwrap_or(u32::MAX);
            contexts = TextRegionContexts::new(ceil_log2(count), budget)?;
            TextCoding::Arithmetic {
                decoder: &mut decoder,
                contexts: &mut contexts,
            }
        }
    };

    decode_with(
        coding,
        &mut refinement_contexts,
        SymbolBitmaps::new(symbols, &[]),
        &header.parameters,
        region,
        budget,
    )
}

/// A text region segment's header, `symbol_count` the symbols its
/// dictionaries hold.
///
/// # Errors
///
/// [`Error::Truncated`] when the data ends in the header,
/// [`Error::HuffmanCode`] for a broken table of symbol ID codes, and what
/// the region segment information field refuses.
pub(crate) fn read<'a>(
    reader: &mut SegmentReader<'a>,
    symbol_count: u32,
    budget: &Fuel<'_>,
) -> Result<TextRegionHeader<'a>, Error> {
    let region_info = read_region_segment_info(reader)?;

    let flags = reader.read_u16().ok_or(Error::Truncated)?;
    let [high, low] = flags.to_be_bytes();
    let use_huffman = flags & 0x0001 != 0;
    let use_refinement = flags & 0x0002 != 0;
    let log_strip_size = (low >> 2) & 0x03;
    let reference_corner = ReferenceCorner::from_byte((low >> 4) & 0x03);
    let transposed = flags & 0x0040 != 0;
    let combination_operator = CombinationOperator::from_value((low >> 7) | ((high & 1) << 1))?;
    let default_pixel = flags & 0x0200 != 0;
    // SBDSOFFSET: 5 bits, two's complement.
    let delta_s_offset = super::signed(((high >> 2) & 0x1F) << 3) >> 3;
    let refinement_template = RefinementTemplate::from_byte(high >> 7);

    let table_flags = if use_huffman {
        Some(reader.read_u16().ok_or(Error::Truncated)?)
    } else {
        None
    };

    let refinement = if use_refinement {
        Some(RefinementConfig::read(reader, refinement_template)?)
    } else {
        None
    };

    let instance_count = reader.read_u32().ok_or(Error::Truncated)?;

    let coding = match table_flags {
        Some(table_flags) => TextRegionCoding::Huffman {
            table_flags,
            symbol_ids: read_symbol_id_table(reader, symbol_count, budget)?,
        },
        None => TextRegionCoding::Arithmetic,
    };

    let data = reader.tail().ok_or(Error::Truncated)?;

    Ok(TextRegionHeader {
        region_info,
        default_pixel,
        parameters: TextRegionParameters {
            instance_count,
            log_strip_size,
            reference_corner,
            transposed,
            combination_operator,
            delta_s_offset,
            refinement,
        },
        coding,
        data,
    })
}

/// Places the instances of a text region into `region` (section 6.4.5),
/// the symbols drawn from `symbols`. Each strip and each instance spends
/// a unit of work, and each placement the work of its pixels.
///
/// # Errors
///
/// [`Error::Truncated`] when the data is exhausted early,
/// [`Error::OutOfBand`] where a value is OOB, [`Error::StripDelta`] and
/// [`Error::Placement`] where the placement overflows,
/// [`Error::Stopped`] when the budget refuses.
pub(crate) fn decode_with(
    mut coding: TextCoding<'_, '_>,
    refinement_contexts: &mut [Context],
    symbols: SymbolBitmaps<'_>,
    parameters: &TextRegionParameters,
    region: &mut Bitmap,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    let strip_size = 1_i32 << parameters.log_strip_size;

    let mut strip_t = coding
        .read_strip_delta_t(strip_size)?
        .checked_neg()
        .ok_or(Error::Placement)?;
    let mut first_s: i32 = 0;
    let mut instance_count = 0;

    while instance_count < parameters.instance_count {
        budget.charge(fuel::STEP)?;
        let delta_t = coding.read_strip_delta_t(strip_size)?;
        strip_t = strip_t.checked_add(delta_t).ok_or(Error::Placement)?;

        let mut first_symbol_in_strip = true;
        let mut current_s = 0;

        loop {
            budget.charge(fuel::STEP)?;
            coding.ensure_data()?;

            if first_symbol_in_strip {
                let delta_first_s = coding.read_no_out_of_band(TextInteger::FirstS)?;
                first_s = first_s.checked_add(delta_first_s).ok_or(Error::Placement)?;
                current_s = first_s;
                first_symbol_in_strip = false;
            } else if instance_count == parameters.instance_count {
                // The strip's end, after the last instance: its OOB may
                // be missing, as some encoders leave it out.
                let _ = coding.read(TextInteger::DeltaS);
                break;
            } else {
                let Some(delta_s) = coding.read(TextInteger::DeltaS)? else {
                    break;
                };

                current_s = current_s
                    .checked_add(delta_s)
                    .and_then(|s| s.checked_add(i32::from(parameters.delta_s_offset)))
                    .ok_or(Error::Placement)?;
            }

            let current_t = coding.read_symbol_t(parameters.log_strip_size)?;
            let symbol_t = strip_t.checked_add(current_t).ok_or(Error::Placement)?;
            let symbol_id = coding.read_symbol_id()?;

            let refined = refined_instance(
                &mut coding,
                refinement_contexts,
                symbols,
                parameters,
                symbol_id,
                budget,
            )?;
            instance_count += 1;
            // Data cut short and read past its end may have given the
            // instance's place or symbol: it is left off.
            if coding.past_cut() {
                return Err(Error::Truncated);
            }

            // A symbol ID past the symbols places nothing.
            let Some(symbol) = refined.as_ref().or_else(|| symbols.get(symbol_id)) else {
                continue;
            };
            current_s = place(region, symbol, current_s, symbol_t, parameters, budget)?;
        }
    }

    Ok(())
}

/// Places `symbol` at `current_s`, `symbol_t` with the region's corner and
/// orientation (section 6.4.5, steps 3 c vi to x), and returns the S
/// after it.
fn place(
    region: &mut Bitmap,
    symbol: &Bitmap,
    current_s: i32,
    symbol_t: i32,
    parameters: &TextRegionParameters,
    budget: &Fuel<'_>,
) -> Result<i32, Error> {
    // A bitmap is at most 2^22 pixels wide and high, so both fit `i32`.
    let width = i32::try_from(symbol.width).unwrap_or(i32::MAX);
    let height = i32::try_from(symbol.height).unwrap_or(i32::MAX);
    let corner = parameters.reference_corner;
    let (extent, at_far_end) = if parameters.transposed {
        (height, corner.is_bottom())
    } else {
        (width, corner.is_right())
    };

    let mut current_s = current_s;
    if at_far_end {
        current_s = current_s.checked_add(extent - 1).ok_or(Error::Placement)?;
    }

    let start = |end: i32, size: i32| end.checked_sub(size - 1).ok_or(Error::Placement);
    let (x, y) = if parameters.transposed {
        (symbol_t, current_s)
    } else {
        (current_s, symbol_t)
    };
    let x = if corner.is_right() {
        start(x, width)?
    } else {
        x
    };
    let y = if corner.is_bottom() {
        start(y, height)?
    } else {
        y
    };

    region.combine(symbol, x, y, parameters.combination_operator, budget)?;

    if !at_far_end {
        current_s = current_s.checked_add(extent - 1).ok_or(Error::Placement)?;
    }

    Ok(current_s)
}

/// A text region segment's header (section 7.4.3.1) and its data.
#[derive(Debug)]
pub(crate) struct TextRegionHeader<'a> {
    /// The region's information field.
    pub(crate) region_info: RegionSegmentInfo,
    /// SBDEFPIXEL.
    pub(crate) default_pixel: bool,
    /// The parameters of the placement.
    pub(crate) parameters: TextRegionParameters,
    /// How the data is coded.
    pub(crate) coding: TextRegionCoding,
    /// The coded data.
    pub(crate) data: &'a [u8],
}

/// The parameters of a text region's placement (section 6.4.2).
#[derive(Debug, Clone, Copy)]
pub(crate) struct TextRegionParameters {
    /// SBNUMINSTANCES.
    pub(crate) instance_count: u32,
    /// LOGSBSTRIPS.
    pub(crate) log_strip_size: u8,
    /// REFCORNER.
    pub(crate) reference_corner: ReferenceCorner,
    /// TRANSPOSED.
    pub(crate) transposed: bool,
    /// SBCOMBOP.
    pub(crate) combination_operator: CombinationOperator,
    /// SBDSOFFSET.
    pub(crate) delta_s_offset: i8,
    /// SBREFINE's template and adaptive pixels; none without it.
    pub(crate) refinement: Option<RefinementConfig>,
}

/// How a text region is coded.
#[derive(Debug)]
pub(crate) enum TextRegionCoding {
    /// Huffman coded, the tables its flags select, its symbol IDs coded
    /// by a table of its own (section 7.4.3.1.7).
    Huffman {
        /// The table selection's flags.
        table_flags: u16,
        /// The table of symbol ID codes.
        symbol_ids: HeldTable,
    },
    /// Arithmetic coded.
    Arithmetic,
}

/// The source of a text region's integers, Huffman or arithmetic.
#[derive(Debug)]
pub(crate) enum TextCoding<'a, 'b> {
    /// Huffman coded.
    Huffman {
        /// The data.
        reader: &'a mut SegmentReader<'b>,
        /// The tables.
        tables: TextRegionHuffmanTables<'a>,
        /// How symbol IDs are coded.
        symbol_ids: SymbolIdCodes<'a>,
    },
    /// Arithmetic coded.
    Arithmetic {
        /// The decoder.
        decoder: &'a mut ArithmeticDecoder<'b>,
        /// The integer decoders' contexts.
        contexts: &'a mut TextRegionContexts,
    },
}

impl TextCoding<'_, '_> {
    /// The next integer, which must not be OOB.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBand`] for OOB, and what the Huffman table refuses.
    pub(crate) fn read_no_out_of_band(&mut self, integer: TextInteger) -> Result<i32, Error> {
        self.read(integer)?.ok_or(Error::OutOfBand)
    }

    /// The next symbol ID.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the data ends in it, and what the table
    /// of symbol ID codes refuses.
    pub(crate) fn read_symbol_id(&mut self) -> Result<usize, Error> {
        match self {
            Self::Huffman {
                reader,
                symbol_ids: SymbolIdCodes::Table(table),
                ..
            } => table
                .decode_no_out_of_band(reader)
                .map(|id| usize::try_from(id).unwrap_or(usize::MAX)),
            Self::Huffman {
                reader,
                symbol_ids: SymbolIdCodes::Uniform(length),
                ..
            } => reader
                .read_bits(*length)
                .map(|id| id as usize)
                .ok_or(Error::Truncated),
            Self::Arithmetic { decoder, contexts } => {
                Ok(contexts.symbol_ids.decode(decoder) as usize)
            }
        }
    }

    /// Decodes `refined` by refinement against `refinement`'s reference:
    /// with the region's arithmetic decoder, or, Huffman coded, from the
    /// bytes the next size names (section 6.4.11.1).
    ///
    /// # Errors
    ///
    /// What the refinement refuses, and [`Error::Truncated`] when the
    /// data is shorter than its size.
    pub(crate) fn decode_refinement_bitmap(
        &mut self,
        contexts: &mut [Context],
        refined: &mut Bitmap,
        refinement: &Refinement<'_>,
        budget: &Fuel<'_>,
    ) -> Result<(), Error> {
        let mut huffman_decoder;
        let decoder = match self {
            Self::Huffman { reader, tables, .. } => {
                let size = tables.refinement_size.decode_no_out_of_band(reader)?;
                reader.align();
                let data = usize::try_from(size)
                    .ok()
                    .and_then(|size| reader.read_bytes(size))
                    .ok_or(Error::Truncated)?;

                huffman_decoder = ArithmeticDecoder::new(data);
                &mut huffman_decoder
            }
            Self::Arithmetic { decoder, .. } => &mut **decoder,
        };

        generic_refinement::decode_bitmap(decoder, contexts, refined, refinement, budget)
    }

    /// Refuses to go on once the arithmetic decoder is exhausted; Huffman
    /// data never is, its reads fail at its end.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] once the arithmetic decoder is exhausted.
    fn ensure_data(&self) -> Result<(), Error> {
        match self {
            Self::Huffman { .. } => Ok(()),
            Self::Arithmetic { decoder, .. } => decoder.ensure_data(),
        }
    }

    /// Whether arithmetic data cut short was read past its end
    /// ([`ArithmeticDecoder::past_cut`]); Huffman reads fail at the end.
    fn past_cut(&self) -> bool {
        match self {
            Self::Huffman { .. } => false,
            Self::Arithmetic { decoder, .. } => decoder.past_cut(),
        }
    }

    /// The next integer; none for OOB.
    fn read(&mut self, integer: TextInteger) -> Result<Option<i32>, Error> {
        match self {
            Self::Huffman { reader, tables, .. } => tables.get(integer).decode(reader),
            Self::Arithmetic { decoder, contexts } => contexts.get(integer).decode(decoder),
        }
    }

    /// The next strip delta T, times the strip size.
    fn read_strip_delta_t(&mut self, strip_size: i32) -> Result<i32, Error> {
        self.read_no_out_of_band(TextInteger::DeltaT)?
            .checked_mul(strip_size)
            .ok_or(Error::StripDelta)
    }

    /// The next instance's T within its strip.
    fn read_symbol_t(&mut self, log_strip_size: u8) -> Result<i32, Error> {
        if log_strip_size == 0 {
            return Ok(0);
        }

        match self {
            Self::Huffman { reader, .. } => reader
                .read_bits(log_strip_size)
                .and_then(|t| i32::try_from(t).ok())
                .ok_or(Error::HuffmanCode),
            Self::Arithmetic { decoder, contexts } => {
                contexts.instance_t.decode(decoder)?.ok_or(Error::OutOfBand)
            }
        }
    }

    /// The next instance's refinement flag, `R_I`.
    fn read_refinement_flag(&mut self) -> Result<bool, Error> {
        match self {
            Self::Huffman { reader, .. } => reader
                .read_bit()
                .map(|bit| bit != 0)
                .ok_or(Error::Truncated),
            Self::Arithmetic { decoder, contexts } => contexts
                .refinement
                .decode(decoder)?
                .map(|flag| flag != 0)
                .ok_or(Error::OutOfBand),
        }
    }
}

/// A text region's integers.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TextInteger {
    /// IAFS.
    FirstS,
    /// IADS.
    DeltaS,
    /// IADT.
    DeltaT,
    /// IARDW.
    RefinementWidth,
    /// IARDH.
    RefinementHeight,
    /// IARDX.
    RefinementX,
    /// IARDY.
    RefinementY,
}

/// The Huffman tables of a text region (section 7.4.3.1.2).
#[derive(Debug, Clone, Copy)]
pub(crate) struct TextRegionHuffmanTables<'a> {
    /// SBHUFFFS.
    pub(crate) first_s: &'a HuffmanTable,
    /// SBHUFFDS.
    pub(crate) delta_s: &'a HuffmanTable,
    /// SBHUFFDT.
    pub(crate) delta_t: &'a HuffmanTable,
    /// SBHUFFRDW.
    pub(crate) refinement_width: &'a HuffmanTable,
    /// SBHUFFRDH.
    pub(crate) refinement_height: &'a HuffmanTable,
    /// SBHUFFRDX.
    pub(crate) refinement_x: &'a HuffmanTable,
    /// SBHUFFRDY.
    pub(crate) refinement_y: &'a HuffmanTable,
    /// SBHUFFRSIZE.
    pub(crate) refinement_size: &'a HuffmanTable,
}

impl<'a> TextRegionHuffmanTables<'a> {
    /// The tables of a symbol dictionary's refinement and aggregation
    /// (section 6.5.8.2.2).
    pub(crate) fn of_symbol_dictionary() -> Self {
        Self {
            first_s: &TABLE_F,
            delta_s: &TABLE_H,
            delta_t: &TABLE_K,
            refinement_width: &TABLE_O,
            refinement_height: &TABLE_O,
            refinement_x: &TABLE_O,
            refinement_y: &TABLE_O,
            refinement_size: &TABLE_A,
        }
    }

    /// The tables `flags` select.
    fn select(flags: u16, custom_tables: &'a [&'a HuffmanTable]) -> Result<Self, Error> {
        let mut selection = TableSelection::new(flags, custom_tables);
        let refinement_tables = [&TABLE_N, &TABLE_O];

        Ok(Self {
            first_s: selection.select(0, 2, &[&TABLE_F, &TABLE_G])?,
            delta_s: selection.select(2, 2, &[&TABLE_H, &TABLE_I, &TABLE_J])?,
            delta_t: selection.select(4, 2, &[&TABLE_K, &TABLE_L, &TABLE_M])?,
            refinement_width: selection.select(6, 2, &refinement_tables)?,
            refinement_height: selection.select(8, 2, &refinement_tables)?,
            refinement_x: selection.select(10, 2, &refinement_tables)?,
            refinement_y: selection.select(12, 2, &refinement_tables)?,
            refinement_size: selection.select(14, 1, &[&TABLE_A])?,
        })
    }

    fn get(&self, integer: TextInteger) -> &'a HuffmanTable {
        match integer {
            TextInteger::FirstS => self.first_s,
            TextInteger::DeltaS => self.delta_s,
            TextInteger::DeltaT => self.delta_t,
            TextInteger::RefinementWidth => self.refinement_width,
            TextInteger::RefinementHeight => self.refinement_height,
            TextInteger::RefinementX => self.refinement_x,
            TextInteger::RefinementY => self.refinement_y,
        }
    }
}

/// How Huffman-coded symbol IDs are coded.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SymbolIdCodes<'a> {
    /// By the region's own table.
    Table(&'a HuffmanTable),
    /// In fixed-length codes of so many bits (section 6.5.8.2.3).
    Uniform(u8),
}

/// The symbols a text region draws from: those of the dictionaries it
/// refers to, then, in a symbol dictionary's aggregation, the dictionary's
/// new symbols so far.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SymbolBitmaps<'a> {
    first: &'a [&'a Arc<Bitmap>],
    second: &'a [Arc<Bitmap>],
}

impl<'a> SymbolBitmaps<'a> {
    /// `first`, then `second`.
    pub(crate) fn new(first: &'a [&'a Arc<Bitmap>], second: &'a [Arc<Bitmap>]) -> Self {
        Self { first, second }
    }

    /// Symbol `index`.
    fn get(self, index: usize) -> Option<&'a Bitmap> {
        match self.first.get(index) {
            Some(bitmap) => Some(bitmap),
            None => self
                .second
                .get(index - self.first.len())
                .map(|bitmap| &**bitmap),
        }
    }
}

/// The contexts of a text region's integer decoders (section 7.4.3.2).
#[derive(Debug)]
pub(crate) struct TextRegionContexts {
    delta_t: IntegerDecoder,
    first_s: IntegerDecoder,
    delta_s: IntegerDecoder,
    instance_t: IntegerDecoder,
    symbol_ids: SymbolIdDecoder,
    refinement: IntegerDecoder,
    refinement_width: IntegerDecoder,
    refinement_height: IntegerDecoder,
    refinement_x: IntegerDecoder,
    refinement_y: IntegerDecoder,
}

impl TextRegionContexts {
    /// The contexts, symbol IDs of `symbol_code_length` bits.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses the symbol IDs'
    /// contexts.
    pub(crate) fn new(symbol_code_length: u32, budget: &Fuel<'_>) -> Result<Self, Error> {
        Ok(Self {
            delta_t: IntegerDecoder::new(),
            first_s: IntegerDecoder::new(),
            delta_s: IntegerDecoder::new(),
            instance_t: IntegerDecoder::new(),
            symbol_ids: SymbolIdDecoder::new(symbol_code_length, budget)?,
            refinement: IntegerDecoder::new(),
            refinement_width: IntegerDecoder::new(),
            refinement_height: IntegerDecoder::new(),
            refinement_x: IntegerDecoder::new(),
            refinement_y: IntegerDecoder::new(),
        })
    }

    fn get(&mut self, integer: TextInteger) -> &mut IntegerDecoder {
        match integer {
            TextInteger::FirstS => &mut self.first_s,
            TextInteger::DeltaS => &mut self.delta_s,
            TextInteger::DeltaT => &mut self.delta_t,
            TextInteger::RefinementWidth => &mut self.refinement_width,
            TextInteger::RefinementHeight => &mut self.refinement_height,
            TextInteger::RefinementX => &mut self.refinement_x,
            TextInteger::RefinementY => &mut self.refinement_y,
        }
    }
}

/// REFCORNER: the corner of a symbol placed at its S and T.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReferenceCorner {
    /// 0.
    BottomLeft,
    /// 1.
    TopLeft,
    /// 2.
    BottomRight,
    /// 3.
    TopRight,
}

impl ReferenceCorner {
    fn is_right(self) -> bool {
        matches!(self, Self::TopRight | Self::BottomRight)
    }

    fn is_bottom(self) -> bool {
        matches!(self, Self::BottomLeft | Self::BottomRight)
    }

    /// The corner of the low 2 bits of `value`.
    fn from_byte(value: u8) -> Self {
        match value & 0x03 {
            0 => Self::BottomLeft,
            1 => Self::TopLeft,
            2 => Self::BottomRight,
            _ => Self::TopRight,
        }
    }
}

/// The refined bitmap of an instance whose `R_I` is 1 (section 6.4.11);
/// none for an instance that places its symbol as it is.
fn refined_instance(
    coding: &mut TextCoding<'_, '_>,
    contexts: &mut [Context],
    symbols: SymbolBitmaps<'_>,
    parameters: &TextRegionParameters,
    symbol_id: usize,
    budget: &Fuel<'_>,
) -> Result<Option<Bitmap>, Error> {
    let Some(config) = &parameters.refinement else {
        return Ok(None);
    };

    if !coding.read_refinement_flag()? {
        return Ok(None);
    }

    let reference = symbols.get(symbol_id).ok_or(Error::SymbolOutOfRange)?;

    let width_delta = coding.read_no_out_of_band(TextInteger::RefinementWidth)?;
    let height_delta = coding.read_no_out_of_band(TextInteger::RefinementHeight)?;
    let x_delta = coding.read_no_out_of_band(TextInteger::RefinementX)?;
    let y_delta = coding.read_no_out_of_band(TextInteger::RefinementY)?;

    let refined_width = resized(reference.width, width_delta)?;
    let refined_height = resized(reference.height, height_delta)?;

    let mut refined = Bitmap::new(refined_width, refined_height, budget)?;
    coding.decode_refinement_bitmap(
        contexts,
        &mut refined,
        &Refinement {
            reference,
            x_offset: i64::from(width_delta.div_euclid(2)) + i64::from(x_delta),
            y_offset: i64::from(height_delta.div_euclid(2)) + i64::from(y_delta),
            config,
            typical_prediction: false,
        },
        budget,
    )?;

    Ok(Some(refined))
}

/// The table of a text region's symbol ID codes (section 7.4.3.1.7):
/// run codes of 35 lengths, then the code length of each symbol in them.
/// The lengths and the table are reserved before they are allocated.
fn read_symbol_id_table(
    reader: &mut SegmentReader<'_>,
    symbol_count: u32,
    budget: &Fuel<'_>,
) -> Result<HeldTable, Error> {
    let mut run_code_lines = Vec::with_capacity(35);
    for run_code in 0..35 {
        let prefix_length = reader
            .read_bits(4)
            .and_then(|length| u8::try_from(length).ok())
            .ok_or(Error::HuffmanCode)?;
        run_code_lines.push(TableLine::new(run_code, prefix_length, 0));
    }

    let run_codes = HuffmanTable::build(&run_code_lines, budget)?;
    // At most 2^20 symbols, as the dictionaries were gathered.
    let symbol_count = symbol_count as usize;
    let mut lengths: HeldVec<u8> = HeldVec::with_capacity(Some(&**budget), symbol_count)?;

    while lengths.len() < symbol_count {
        let (length, repeat) = match run_codes.table().decode_no_out_of_band(reader)? {
            // A code length of 0 to 31 bits.
            run_code @ 0..=31 => (u8::try_from(run_code).unwrap_or(0), 1),
            // The previous length, 3 to 6 times.
            32 => {
                let previous = *lengths.last().ok_or(Error::HuffmanCode)?;
                (previous, 3 + read_repeat(reader, 2)?)
            }
            // No code, 3 to 10 times.
            33 => (0, 3 + read_repeat(reader, 3)?),
            // 34, the last of the table's run codes: no code, 11 to 138
            // times.
            _ => (0, 11 + read_repeat(reader, 7)?),
        };
        for _ in 0..repeat {
            lengths.push(length)?;
        }
    }

    if lengths.len() != symbol_count {
        return Err(Error::HuffmanCode);
    }

    reader.align();

    let mut lines = HeldVec::with_capacity(Some(&**budget), symbol_count)?;
    for (symbol, &length) in lengths.iter().enumerate() {
        lines.push(TableLine::new(
            i32::try_from(symbol).unwrap_or(i32::MAX),
            length,
            0,
        ))?;
    }
    HuffmanTable::build(&lines, budget)
}

/// The repeat count of a run code, in `bits` bits.
fn read_repeat(reader: &mut SegmentReader<'_>, bits: u8) -> Result<usize, Error> {
    reader
        .read_bits(bits)
        .map(|repeat| repeat as usize)
        .ok_or(Error::HuffmanCode)
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};

    use super::{
        ReferenceCorner, SymbolBitmaps, TextCoding, TextRegionContexts, TextRegionParameters,
        decode_with,
    };
    use crate::arithmetic_decoder::ArithmeticDecoder;
    use crate::bitmap::Bitmap;
    use crate::decode::CombinationOperator;
    use crate::error::Error;
    use crate::fuel::Fuel;

    /// Verifies: REQ-PDF-25. Technique: state-transition. Oracle:
    /// specification. (A decoder that has read the data's end as often as
    /// a stream may, met at an instance: the text region stops rather than
    /// place on.)
    #[test]
    fn an_exhausted_decoder_stops_the_text_region_at_its_next_instance() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let mut decoder = ArithmeticDecoder::exhausted(&[]);
        let mut contexts = TextRegionContexts::new(0, &fuel).expect("the contexts");
        let parameters = TextRegionParameters {
            instance_count: 1,
            log_strip_size: 0,
            reference_corner: ReferenceCorner::TopLeft,
            transposed: false,
            combination_operator: CombinationOperator::Or,
            delta_s_offset: 0,
            refinement: None,
        };
        let mut region = Bitmap::new(8, 8, &fuel).expect("a region");
        let coding = TextCoding::Arithmetic {
            decoder: &mut decoder,
            contexts: &mut contexts,
        };
        assert_eq!(
            decode_with(
                coding,
                &mut [],
                SymbolBitmaps::new(&[], &[]),
                &parameters,
                &mut region,
                &fuel,
            ),
            Err(Error::Truncated)
        );
    }
}
