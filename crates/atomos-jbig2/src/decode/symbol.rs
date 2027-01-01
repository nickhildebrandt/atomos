// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jbig2`: `hayro-jbig2/src/decode/symbol.rs`; the symbols,
//! widths and contexts held to the budget with the dictionary that keeps them,
//! each symbol at its whole size, the fuel of every height class, symbol and
//! export run, and the code base's names are atomos's own.
//!
//! Symbol dictionary decoding (T.88 section 6.5) and the symbol
//! dictionary segment (section 7.4.2).
//!
//! A dictionary decodes its new symbols height class by height class:
//! each symbol as a generic region, as a refinement of one symbol, as an
//! aggregate of several (a text region), or, Huffman coded, all the
//! symbols of a height class as one collective bitmap. It then exports
//! some of its input and new symbols for the segments after it.

use std::ops::Deref;
use std::sync::Arc;

use atomos_budget::HeldVec;

use super::generic_refinement::Refinement;
use super::text::{
    ReferenceCorner, SymbolBitmaps, SymbolIdCodes, TextCoding, TextInteger, TextRegionContexts,
    TextRegionHuffmanTables, TextRegionParameters, decode_with,
};
use super::{
    AdaptivePixel, CombinationOperator, RefinementConfig, RefinementTemplate, Template, ceil_log2,
    resized,
};
use crate::arithmetic_decoder::{ArithmeticDecoder, Context};
use crate::bitmap::{Bitmap, WORD_BITS, Word};
use crate::decode::generic::{self, decode_bitmap_mmr, read_adaptive_pixels};
use crate::error::Error;
use crate::fuel::{self, Fuel};
use crate::huffman_table::{
    HuffmanTable, TABLE_A, TABLE_B, TABLE_C, TABLE_D, TABLE_E, TableSelection,
};
use crate::integer_decoder::IntegerDecoder;
use crate::segment_reader::SegmentReader;

/// The most symbols a dictionary decodes or exports, and a region draws
/// from.
pub(crate) const MAX_SYMBOLS: u32 = 1 << 20;

/// The bytes a symbol's allocation holds beside its bitmap's words: the
/// bitmap itself and the strong and weak counts its `Arc` keeps with it.
pub(crate) const SYMBOL_BYTES: usize = size_of::<Bitmap>() + 2 * size_of::<usize>();

/// A symbol: a bitmap a dictionary decoded, shared by the dictionaries
/// that export it and the regions that draw it, and held to the budget at
/// its whole size -- its words and [`SYMBOL_BYTES`] -- for as long as one
/// of them keeps it. A list of symbols holds a pointer each, so a symbol
/// of no pixels, whose words are none, costs its allocation all the same:
/// 2^20 of them in one dictionary are 80 MiB, not the 8 MiB of their
/// pointers (attack-r30, pdf.md F7).
#[derive(Debug, Clone)]
pub(crate) struct Symbol(Arc<Bitmap>);

impl Symbol {
    /// `bitmap` as a symbol, [`SYMBOL_BYTES`] more held on the reservation
    /// of its words first.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses them.
    pub(crate) fn new(mut bitmap: Bitmap) -> Result<Self, Error> {
        bitmap
            .reservation
            .grow(u64::try_from(SYMBOL_BYTES).unwrap_or(u64::MAX))?;
        Ok(Self(Arc::new(bitmap)))
    }
}

impl Deref for Symbol {
    type Target = Bitmap;

    fn deref(&self) -> &Bitmap {
        &self.0
    }
}

/// Decodes a symbol dictionary segment: its new symbols, drawn on
/// `input_symbols` (those of the dictionaries it refers to) and
/// `referred_tables`, and the contexts of the last dictionary it refers
/// to where it reuses them.
///
/// # Errors
///
/// [`Error::OutOfBand`], [`Error::MoreSymbolsThanStated`],
/// [`Error::SymbolDictionary`], [`Error::ExportedCount`] and
/// [`Error::SymbolOutOfRange`] where the data contradicts the header, and
/// what decoding a symbol refuses.
pub(crate) fn decode(
    header: &SymbolDictionaryHeader<'_>,
    input_symbols: &[&Symbol],
    referred_tables: &[&HuffmanTable],
    input_contexts: Option<&RetainedContexts>,
    budget: &Fuel<'_>,
) -> Result<SymbolDictionary, Error> {
    let new_symbol_count = header.new_symbol_count;
    let capacity = (new_symbol_count as usize).min(header.data.len());

    let (generic_contexts, refinement_contexts) = initial_contexts(header, input_contexts, budget)?;
    // Selected for arithmetic coding too, which uses none of them, so
    // that a selection of tables that does not exist is refused alike.
    let tables = SymbolHuffmanTables::select(header.flags.table_flags, referred_tables)?;
    let coding = if header.flags.huffman {
        SymbolCoding::Huffman {
            reader: SegmentReader::new(header.data),
            tables,
        }
    } else {
        SymbolCoding::Arithmetic {
            decoder: ArithmeticDecoder::new(header.data),
            integers: Box::new(SymbolIntegerDecoders::new()),
            text_contexts: None,
        }
    };

    let mut state = SymbolDecode {
        header,
        coding,
        generic_contexts,
        refinement_contexts,
        symbols: Symbols {
            input: input_symbols,
            new: HeldVec::with_capacity(Some(&**budget), capacity)?,
        },
        symbol_widths: HeldVec::with_capacity(Some(&**budget), capacity)?,
        height_class_first_symbol: 0,
        decoded_count: 0,
        total_width: 0,
        height_class_height: 0,
        budget,
    };

    let mut remaining_empty_height_classes = new_symbol_count;

    while state.decoded_count < new_symbol_count {
        budget.charge(fuel::STEP)?;
        let height_delta = state
            .coding
            .read(SymbolInteger::HeightClassDelta)?
            .ok_or(Error::OutOfBand)?;
        state.height_class_height = resized(state.height_class_height, height_delta)?;

        let mut symbol_width: u32 = 0;
        state.total_width = 0;
        state.height_class_first_symbol = state.decoded_count;

        while let Some(width_delta) = state.coding.read(SymbolInteger::SymbolWidthDelta)? {
            // A stream that never ends its height class.
            if state.decoded_count >= new_symbol_count {
                return Err(Error::MoreSymbolsThanStated);
            }

            budget.charge(fuel::STEP)?;
            symbol_width = resized(symbol_width, width_delta)?;
            state.total_width = state
                .total_width
                .checked_add(symbol_width)
                .ok_or(Error::BitmapTooLarge)?;

            state.decode_symbol(symbol_width)?;
            state.decoded_count += 1;
        }

        if state.decoded_count == state.height_class_first_symbol {
            remaining_empty_height_classes = remaining_empty_height_classes
                .checked_sub(1)
                .ok_or(Error::SymbolDictionary)?;
        }

        if !header.flags.refinement_aggregation
            && let SymbolCoding::Huffman { reader, tables } = &mut state.coding
        {
            let collective = decode_collective_bitmap(
                reader,
                tables.collective_bitmap_size,
                state.total_width,
                state.height_class_height,
                budget,
            )?;
            state.split_collective_bitmap(&collective)?;
        }
    }

    let exported_symbols = state.export_symbols()?;

    let retained_contexts = header
        .flags
        .bitmap_context_retained
        .then(|| RetainedContexts {
            template: header.flags.template,
            refinement_template: header.refinement.template,
            generic_region: state.generic_contexts,
            refinement_region: state.refinement_contexts,
        });

    Ok(SymbolDictionary {
        exported_symbols,
        retained_contexts,
    })
}

/// A symbol dictionary segment's header.
///
/// # Errors
///
/// [`Error::Truncated`] when the data ends in the header,
/// [`Error::AdaptivePixel`] for an adaptive pixel at or after the pixel
/// decoded, [`Error::TooManySymbols`] for more than 2^20 symbols.
pub(crate) fn read<'a>(
    reader: &mut SegmentReader<'a>,
) -> Result<SymbolDictionaryHeader<'a>, Error> {
    let flags = reader.read_u16().ok_or(Error::Truncated)?;
    let [high, low] = flags.to_be_bytes();

    let huffman = flags & 0x0001 != 0;
    let refinement_aggregation = flags & 0x0002 != 0;
    let template = Template::from_byte(high >> 2);
    let refinement_template = RefinementTemplate::from_byte(high >> 4);

    let flags = SymbolDictionaryFlags {
        huffman,
        refinement_aggregation,
        table_flags: u16::from(low),
        bitmap_context_used: high & 0x01 != 0,
        bitmap_context_retained: high & 0x02 != 0,
        template,
    };

    let adaptive_pixels = if huffman {
        [AdaptivePixel::default(); 4]
    } else {
        read_adaptive_pixels(reader, template)?
    };

    let refinement = if refinement_aggregation {
        RefinementConfig::read(reader, refinement_template)?
    } else {
        RefinementConfig {
            template: refinement_template,
            adaptive_pixels: [AdaptivePixel::default(); 2],
        }
    };
    let exported_symbol_count = reader.read_u32().ok_or(Error::Truncated)?;
    let new_symbol_count = reader.read_u32().ok_or(Error::Truncated)?;

    if exported_symbol_count > MAX_SYMBOLS || new_symbol_count > MAX_SYMBOLS {
        return Err(Error::TooManySymbols);
    }

    let data = reader.tail().ok_or(Error::Truncated)?;

    Ok(SymbolDictionaryHeader {
        flags,
        adaptive_pixels,
        refinement,
        exported_symbol_count,
        new_symbol_count,
        data,
    })
}

/// A decoded symbol dictionary: its exported symbols and, where it
/// retains them, its contexts, each held to the budget for as long as the
/// dictionary lives.
#[derive(Debug)]
pub(crate) struct SymbolDictionary {
    /// The symbols it exports, in order.
    pub(crate) exported_symbols: HeldVec<Symbol>,
    /// Its contexts, where it retains them for the next dictionary.
    pub(crate) retained_contexts: Option<RetainedContexts>,
}

/// A dictionary's contexts, retained (section 7.4.2.2, step 6).
#[derive(Debug)]
pub(crate) struct RetainedContexts {
    /// The generic template they are of.
    pub(crate) template: Template,
    /// The refinement template they are of.
    pub(crate) refinement_template: RefinementTemplate,
    /// The generic region contexts.
    pub(crate) generic_region: HeldVec<Context>,
    /// The refinement contexts.
    pub(crate) refinement_region: HeldVec<Context>,
}

/// A symbol dictionary segment's header (section 7.4.2.1) and its data.
#[derive(Debug, Clone)]
pub(crate) struct SymbolDictionaryHeader<'a> {
    /// The flags.
    pub(crate) flags: SymbolDictionaryFlags,
    /// SDAT.
    pub(crate) adaptive_pixels: [AdaptivePixel; 4],
    /// The refinement's template and adaptive pixels.
    pub(crate) refinement: RefinementConfig,
    /// SDNUMEXSYMS.
    pub(crate) exported_symbol_count: u32,
    /// SDNUMNEWSYMS.
    pub(crate) new_symbol_count: u32,
    /// The coded data.
    pub(crate) data: &'a [u8],
}

/// A symbol dictionary's flags (section 7.4.2.1.1).
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the flags of section 7.4.2.1.1, bit by bit"
)]
pub(crate) struct SymbolDictionaryFlags {
    /// SDHUFF.
    pub(crate) huffman: bool,
    /// SDREFAGG.
    pub(crate) refinement_aggregation: bool,
    /// The table selections, the flags' low byte.
    pub(crate) table_flags: u16,
    /// Whether it reuses the contexts of the dictionary it refers to.
    pub(crate) bitmap_context_used: bool,
    /// Whether it retains its contexts.
    pub(crate) bitmap_context_retained: bool,
    /// SDTEMPLATE.
    pub(crate) template: Template,
}

/// The contexts a dictionary starts with: those it reuses, copied and
/// held to the budget, or new ones.
fn initial_contexts(
    header: &SymbolDictionaryHeader<'_>,
    input_contexts: Option<&RetainedContexts>,
    budget: &Fuel<'_>,
) -> Result<(HeldVec<Context>, HeldVec<Context>), Error> {
    if header.flags.bitmap_context_used {
        let contexts = input_contexts.ok_or(Error::SymbolDictionary)?;

        if contexts.template != header.flags.template
            || contexts.refinement_template != header.refinement.template
        {
            return Err(Error::SymbolDictionary);
        }

        Ok((
            contexts.generic_region.copied(budget)?,
            contexts.refinement_region.copied(budget)?,
        ))
    } else {
        Ok((
            generic::contexts(header.flags.template.context_bits(), budget)?,
            generic::contexts(header.refinement.template.context_bits(), budget)?,
        ))
    }
}

/// The state of a dictionary's decode.
struct SymbolDecode<'a> {
    header: &'a SymbolDictionaryHeader<'a>,
    coding: SymbolCoding<'a>,
    generic_contexts: HeldVec<Context>,
    refinement_contexts: HeldVec<Context>,
    symbols: Symbols<'a>,
    symbol_widths: HeldVec<u32>,
    height_class_first_symbol: u32,
    decoded_count: u32,
    total_width: u32,
    height_class_height: u32,
    budget: &'a Fuel<'a>,
}

impl SymbolDecode<'_> {
    /// The input symbols and the new ones together.
    fn total_symbols(&self) -> u32 {
        self.symbols.input_count() + self.header.new_symbol_count
    }

    /// Decodes the next symbol of `width` pixels, or, Huffman coded
    /// without refinement, notes its width for the collective bitmap.
    fn decode_symbol(&mut self, width: u32) -> Result<(), Error> {
        if self.header.flags.refinement_aggregation {
            let symbol = self.decode_refinement_aggregation_bitmap(width)?;
            self.symbols.new.push(Symbol::new(symbol)?)?;
            return Ok(());
        }

        match &mut self.coding {
            SymbolCoding::Huffman { .. } => self.symbol_widths.push(width)?,
            SymbolCoding::Arithmetic { decoder, .. } => {
                let mut symbol = Bitmap::new(width, self.height_class_height, self.budget)?;
                generic::decode_bitmap_arithmetic_coding(
                    &mut symbol,
                    decoder,
                    &mut self.generic_contexts,
                    self.header.flags.template,
                    false,
                    &self.header.adaptive_pixels,
                    self.budget,
                )?;
                self.symbols.new.push(Symbol::new(symbol)?)?;
            }
        }

        Ok(())
    }

    /// A symbol refined from one symbol or aggregated from several
    /// (section 6.5.8.2).
    fn decode_refinement_aggregation_bitmap(&mut self, width: u32) -> Result<Bitmap, Error> {
        let instance_count = self
            .coding
            .read(SymbolInteger::AggregationInstanceCount)?
            .ok_or(Error::OutOfBand)?;

        match u32::try_from(instance_count) {
            Ok(1) => self.decode_refinement_bitmap(width),
            Ok(count @ 2..) => self.decode_aggregation_bitmap(width, count),
            _ => Err(Error::SymbolDictionary),
        }
    }

    /// A symbol refined from one symbol (section 6.5.8.2.2).
    fn decode_refinement_bitmap(&mut self, width: u32) -> Result<Bitmap, Error> {
        let symbol_code_length = ceil_log2(self.total_symbols());
        let mut coding = self.coding.text_coding(symbol_code_length, self.budget)?;

        let symbol_id = coding.read_symbol_id()?;
        let x_offset = coding.read_no_out_of_band(TextInteger::RefinementX)?;
        let y_offset = coding.read_no_out_of_band(TextInteger::RefinementY)?;

        let reference = self.symbols.get(symbol_id).ok_or(Error::SymbolOutOfRange)?;
        let mut symbol = Bitmap::new(width, self.height_class_height, self.budget)?;

        coding.decode_refinement_bitmap(
            &mut self.refinement_contexts,
            &mut symbol,
            &Refinement {
                reference,
                x_offset: i64::from(x_offset),
                y_offset: i64::from(y_offset),
                config: &self.header.refinement,
                typical_prediction: false,
            },
            self.budget,
        )?;

        Ok(symbol)
    }

    /// A symbol aggregated from `instance_count` symbols, a text region
    /// of its own (section 6.5.8.2.1).
    fn decode_aggregation_bitmap(
        &mut self,
        width: u32,
        instance_count: u32,
    ) -> Result<Bitmap, Error> {
        let symbol_code_length = ceil_log2(self.total_symbols());

        let parameters = TextRegionParameters {
            instance_count,
            log_strip_size: 0,
            reference_corner: ReferenceCorner::TopLeft,
            transposed: false,
            combination_operator: CombinationOperator::Or,
            delta_s_offset: 0,
            refinement: Some(self.header.refinement),
        };

        let mut symbol = Bitmap::new(width, self.height_class_height, self.budget)?;
        decode_with(
            self.coding.text_coding(symbol_code_length, self.budget)?,
            &mut self.refinement_contexts,
            SymbolBitmaps::new(self.symbols.input, &self.symbols.new),
            &parameters,
            &mut symbol,
            self.budget,
        )?;
        Ok(symbol)
    }

    /// Cuts the height class's symbols out of its collective bitmap
    /// (section 6.5.9), each spending the work of its pixels.
    fn split_collective_bitmap(&mut self, collective: &Bitmap) -> Result<(), Error> {
        let mut x_offset: u32 = 0;
        let height = self.height_class_height;
        let first = self.height_class_first_symbol as usize;
        let last = self.decoded_count as usize;

        for index in first..last {
            let width = self.symbol_widths.get(index).copied().unwrap_or(0);
            self.budget
                .charge(fuel::STEP.saturating_add(fuel::words(width, height)))?;
            let mut symbol = Bitmap::new(width, height, self.budget)?;
            let bit_offset = x_offset % WORD_BITS;
            let source_word = x_offset / WORD_BITS;
            let stride = symbol.stride as usize;

            for (y, row) in (0..height).zip(symbol.data.chunks_exact_mut(stride.max(1))) {
                for (word_index, word) in (source_word..).zip(row.iter_mut()) {
                    let first = collective.get_word(y, word_index);
                    *word = if bit_offset == 0 {
                        first
                    } else {
                        let second = collective.get_word(y, word_index + 1);
                        (first << bit_offset) | (second >> (WORD_BITS - bit_offset))
                    };
                }
            }
            // The next symbol's pixels, taken with the last word.
            symbol.clear_padding();

            self.symbols.new.push(Symbol::new(symbol)?)?;
            x_offset = x_offset.checked_add(width).ok_or(Error::Index)?;
        }

        Ok(())
    }

    /// The exported symbols (section 6.5.10): runs of symbols not
    /// exported and exported in turn. Each run is charged a step's work.
    fn export_symbols(&mut self) -> Result<HeldVec<Symbol>, Error> {
        let total_symbols = self.total_symbols();
        let capacity = self.header.exported_symbol_count.min(total_symbols) as usize;
        let mut exported = HeldVec::with_capacity(Some(&**self.budget), capacity)?;
        let mut index: u32 = 0;
        let mut export = false;
        let mut remaining_runs = total_symbols.saturating_mul(2).saturating_add(2);

        while index < total_symbols {
            self.budget.charge(fuel::STEP)?;
            remaining_runs = remaining_runs
                .checked_sub(1)
                .ok_or(Error::SymbolDictionary)?;
            let run_length = self
                .coding
                .read(SymbolInteger::ExportRunLength)?
                .ok_or(Error::OutOfBand)?;
            let run_length = u32::try_from(run_length).map_err(|_| Error::HuffmanCode)?;

            let end = index.checked_add(run_length).ok_or(Error::Index)?;
            if end > total_symbols {
                return Err(Error::SymbolOutOfRange);
            }

            if export {
                for symbol in index..end {
                    let symbol = self
                        .symbols
                        .get(symbol as usize)
                        .ok_or(Error::SymbolOutOfRange)?;
                    exported.push(symbol.clone())?;
                }
            }

            index = end;
            export = !export;
        }

        if exported.len() != self.header.exported_symbol_count as usize {
            return Err(Error::ExportedCount);
        }

        Ok(exported)
    }
}

/// How a dictionary is coded.
enum SymbolCoding<'a> {
    /// Huffman coded.
    Huffman {
        reader: SegmentReader<'a>,
        tables: SymbolHuffmanTables<'a>,
    },
    /// Arithmetic coded.
    Arithmetic {
        decoder: ArithmeticDecoder<'a>,
        integers: Box<SymbolIntegerDecoders>,
        text_contexts: Option<Box<TextRegionContexts>>,
    },
}

impl<'a> SymbolCoding<'a> {
    /// The next integer; none for OOB.
    fn read(&mut self, integer: SymbolInteger) -> Result<Option<i32>, Error> {
        match self {
            Self::Huffman { reader, tables } => tables.get(integer).decode(reader),
            Self::Arithmetic {
                decoder, integers, ..
            } => integers.get(integer).decode(decoder),
        }
    }

    /// The coding as a text region's, for refinement and aggregation:
    /// symbol IDs of `symbol_code_length` bits. The text region contexts
    /// are made once and shared by all of the dictionary's symbols.
    fn text_coding(
        &mut self,
        symbol_code_length: u32,
        budget: &Fuel<'_>,
    ) -> Result<TextCoding<'_, 'a>, Error> {
        match self {
            Self::Huffman { reader, .. } => Ok(TextCoding::Huffman {
                reader,
                tables: TextRegionHuffmanTables::of_symbol_dictionary(),
                // At most 21 bits, as a dictionary draws on at most 2^21
                // symbols.
                symbol_ids: SymbolIdCodes::Uniform(
                    u8::try_from(symbol_code_length.max(1)).unwrap_or(u8::MAX),
                ),
            }),
            Self::Arithmetic {
                decoder,
                text_contexts,
                ..
            } => {
                let contexts = match text_contexts {
                    Some(contexts) => contexts,
                    slot @ None => slot.insert(Box::new(TextRegionContexts::new(
                        symbol_code_length,
                        budget,
                    )?)),
                };
                Ok(TextCoding::Arithmetic { decoder, contexts })
            }
        }
    }
}

/// A dictionary's integers.
#[derive(Debug, Clone, Copy)]
enum SymbolInteger {
    /// IADH.
    HeightClassDelta,
    /// IADW.
    SymbolWidthDelta,
    /// IAEX.
    ExportRunLength,
    /// IAAI.
    AggregationInstanceCount,
}

/// The Huffman tables of a dictionary (section 7.4.2.1.6).
struct SymbolHuffmanTables<'a> {
    height_class_delta: &'a HuffmanTable,
    symbol_width_delta: &'a HuffmanTable,
    collective_bitmap_size: &'a HuffmanTable,
    aggregation_instance_count: &'a HuffmanTable,
}

impl<'a> SymbolHuffmanTables<'a> {
    fn select(flags: u16, custom_tables: &'a [&'a HuffmanTable]) -> Result<Self, Error> {
        let mut selection = TableSelection::new(flags, custom_tables);

        Ok(Self {
            height_class_delta: selection.select(2, 2, &[&TABLE_D, &TABLE_E])?,
            symbol_width_delta: selection.select(4, 2, &[&TABLE_B, &TABLE_C])?,
            collective_bitmap_size: selection.select(6, 1, &[&TABLE_A])?,
            aggregation_instance_count: selection.select(7, 1, &[&TABLE_A])?,
        })
    }

    fn get(&self, integer: SymbolInteger) -> &'a HuffmanTable {
        match integer {
            SymbolInteger::HeightClassDelta => self.height_class_delta,
            SymbolInteger::SymbolWidthDelta => self.symbol_width_delta,
            SymbolInteger::ExportRunLength => &TABLE_A,
            SymbolInteger::AggregationInstanceCount => self.aggregation_instance_count,
        }
    }
}

/// A dictionary's arithmetic integer decoders.
struct SymbolIntegerDecoders {
    height_class_delta: IntegerDecoder,
    symbol_width_delta: IntegerDecoder,
    export_run_length: IntegerDecoder,
    aggregation_instance_count: IntegerDecoder,
}

impl SymbolIntegerDecoders {
    fn new() -> Self {
        Self {
            height_class_delta: IntegerDecoder::new(),
            symbol_width_delta: IntegerDecoder::new(),
            export_run_length: IntegerDecoder::new(),
            aggregation_instance_count: IntegerDecoder::new(),
        }
    }

    fn get(&mut self, integer: SymbolInteger) -> &mut IntegerDecoder {
        match integer {
            SymbolInteger::HeightClassDelta => &mut self.height_class_delta,
            SymbolInteger::SymbolWidthDelta => &mut self.symbol_width_delta,
            SymbolInteger::ExportRunLength => &mut self.export_run_length,
            SymbolInteger::AggregationInstanceCount => &mut self.aggregation_instance_count,
        }
    }
}

/// A dictionary's input symbols and its new ones.
struct Symbols<'a> {
    input: &'a [&'a Symbol],
    new: HeldVec<Symbol>,
}

impl Symbols<'_> {
    /// The input symbols, at most 2^20.
    fn input_count(&self) -> u32 {
        u32::try_from(self.input.len()).unwrap_or(u32::MAX)
    }

    /// Symbol `index`: an input symbol, then a new one.
    fn get(&self, index: usize) -> Option<&Symbol> {
        match self.input.get(index) {
            Some(symbol) => Some(symbol),
            None => self.new.get(index - self.input.len()),
        }
    }
}

/// A height class's collective bitmap (section 6.5.9): uncompressed
/// where its size is 0, else MMR coded in so many bytes. Each row spends
/// a unit of work at least.
fn decode_collective_bitmap(
    reader: &mut SegmentReader<'_>,
    size_table: &HuffmanTable,
    width: u32,
    height: u32,
    budget: &Fuel<'_>,
) -> Result<Bitmap, Error> {
    let size = size_table.decode_no_out_of_band(reader)?;
    let size = usize::try_from(size).map_err(|_| Error::BitmapTooLarge)?;

    reader.align();
    let mut bitmap = Bitmap::new(width, height, budget)?;

    if size > 0 {
        let data = reader.read_bytes(size).ok_or(Error::Truncated)?;
        decode_bitmap_mmr(&mut bitmap, data, budget)?;
        return Ok(bitmap);
    }

    let row_bytes = width.div_ceil(8) as usize;
    let data = row_bytes
        .checked_mul(height as usize)
        .and_then(|len| reader.read_bytes(len))
        .ok_or(Error::Truncated)?;
    let stride = bitmap.stride as usize;

    // A collective bitmap of no column has nothing to read.
    if row_bytes > 0 {
        for (bytes, row) in data
            .chunks_exact(row_bytes)
            .zip(bitmap.data.chunks_exact_mut(stride))
        {
            budget.charge(fuel::words(width, 1))?;
            // Four bytes to a word, the first the most significant.
            for (word, bytes) in row.iter_mut().zip(bytes.chunks(4)) {
                for (shift, &byte) in [24, 16, 8, 0].into_iter().zip(bytes) {
                    *word |= Word::from(byte) << shift;
                }
            }
        }
        // The bits of the last byte past the width.
        bitmap.clear_padding();
    }

    Ok(bitmap)
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Exhausted, Limits, Resource, Stop};

    use super::{SYMBOL_BYTES, Symbol};
    use crate::bitmap::Bitmap;
    use crate::error::Error;

    /// The bytes of `symbol_bytes` as the budget counts them.
    fn counted(symbol_bytes: usize) -> u64 {
        u64::try_from(symbol_bytes).expect("a size fits")
    }

    /// Verifies: REQ-PDF-17. Technique: boundary (a symbol of no pixels, one
    /// of 33 by 2 -- two words a row --, and a budget a byte short of a
    /// symbol's allocation). Oracle: specification (a symbol holds its
    /// words and its allocation beside them, the bitmap and its `Arc`'s two
    /// counts, whatever its words; its clones share both, and the last one
    /// dropped gives every byte back).
    #[test]
    fn a_symbol_holds_its_whole_allocation_beside_its_words() {
        let budget = Budget::new(Limits::UNLIMITED);
        let empty = Symbol::new(Bitmap::new(0, 1, &budget).expect("no words")).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Bytes), counted(SYMBOL_BYTES));
        let shared = empty.clone();
        let wide =
            Symbol::new(Bitmap::new(33, 2, &budget).expect("four words")).expect("unlimited");
        assert_eq!((wide.width, wide.height), (33, 2));
        assert_eq!(
            budget.drawn(Resource::Bytes),
            2 * counted(SYMBOL_BYTES) + 4 * 4
        );
        drop((empty, wide));
        assert_eq!(budget.drawn(Resource::Bytes), counted(SYMBOL_BYTES));
        drop(shared);
        assert_eq!(budget.drawn(Resource::Bytes), 0);

        let budget = Budget::new(Limits {
            bytes: counted(SYMBOL_BYTES) - 1,
            work: 0,
        });
        let refused = Symbol::new(Bitmap::new(0, 1, &budget).expect("no words"));
        assert!(matches!(
            refused,
            Err(Error::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Bytes,
                ..
            })))
        ));
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }
}
