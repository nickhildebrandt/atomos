// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jbig2`: `hayro-jbig2/src/lib.rs`; the lists held to the
//! budget, the fuel of every segment and of every symbol gathered for one, the
//! lenient reading as the only one and the code base's names are atomos's own.
//!
//! The decoding of a page's segments (T.88 Annex C.2's decoding
//! procedure): dictionaries kept for the segments after them, regions
//! combined onto the page or kept for a refinement, until the end of the
//! page.

use atomos_budget::{Budget, HeldVec};

use crate::bitmap::{self, Bitmap};
use crate::decode::halftone;
use crate::decode::pattern::{self, PatternDictionary};
use crate::decode::symbol::{self, MAX_SYMBOLS, Symbol, SymbolDictionary};
use crate::decode::text;
use crate::decode::{CombinationOperator, RegionSegmentInfo, generic, generic_refinement};
use crate::error::Error;
use crate::fuel::{self, Fuel};
use crate::huffman_table::{HeldTable, HuffmanTable};
use crate::page_info;
use crate::segment::{RegionKind, Segment, SegmentType};
use crate::segment_reader::SegmentReader;

/// A page's size and the colour of what no region paints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PageSize {
    /// The page's width.
    pub(crate) width: u32,
    /// The page's height.
    pub(crate) height: u32,
    /// Whether its pixels start black.
    pub(crate) default_pixel: bool,
}

impl PageSize {
    /// The size of the page of `segments`: its page information's, the
    /// height of a striped page of unknown height taken from its last
    /// end-of-stripe segment.
    ///
    /// # Errors
    ///
    /// [`Error::NoPageInformation`] without a page information segment,
    /// [`Error::UnknownPageHeight`] for an open height without stripes,
    /// [`Error::EmptyPage`] for a page of no pixel,
    /// [`Error::BitmapTooLarge`] for one past 2^22 pixels a side, and what the
    /// page information refuses.
    pub(crate) fn new<'s>(
        segments: &(impl Iterator<Item = &'s Segment<'s>> + Clone),
    ) -> Result<Self, Error> {
        let height_from_stripes = segments
            .clone()
            .filter(|segment| segment.header.segment_type == SegmentType::EndOfStripe)
            .filter_map(|segment| {
                u32::from_be_bytes(<[u8; 4]>::try_from(segment.data).ok()?).checked_add(1)
            })
            .max();

        let information = segments
            .clone()
            .find(|segment| segment.header.segment_type == SegmentType::PageInformation)
            .ok_or(Error::NoPageInformation)?;
        let information = page_info::read(&mut SegmentReader::new(information.data))?;

        let height = if information.height == 0xFFFF_FFFF {
            height_from_stripes.ok_or(Error::UnknownPageHeight)?
        } else {
            information.height
        };

        Self::checked(information.width, height, information.default_pixel)
    }

    /// A page of `width` by `height` pixels.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyPage`] for no pixel, [`Error::BitmapTooLarge`] past 2^22
    /// pixels a side.
    pub(crate) fn checked(width: u32, height: u32, default_pixel: bool) -> Result<Self, Error> {
        if width == 0 || height == 0 {
            return Err(Error::EmptyPage);
        }

        bitmap::check_size(width, height)?;

        Ok(Self {
            width,
            height,
            default_pixel,
        })
    }
}

/// The dictionaries and tables of a page or of the globals, by segment
/// number, each held to the budget for as long as they are kept.
#[derive(Debug)]
pub(crate) struct Dictionaries {
    patterns: HeldVec<(u32, PatternDictionary)>,
    symbols: HeldVec<(u32, SymbolDictionary)>,
    tables: HeldVec<(u32, HeldTable)>,
}

impl Dictionaries {
    /// No dictionary, drawing on `budget`.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            patterns: HeldVec::new(budget),
            symbols: HeldVec::new(budget),
            tables: HeldVec::new(budget),
        }
    }

    fn pattern_dictionary<'a>(
        &'a self,
        number: u32,
        globals: Option<&'a Self>,
    ) -> Option<&'a PatternDictionary> {
        find(&self.patterns, number).or_else(|| find(&globals?.patterns, number))
    }

    fn symbol_dictionary<'a>(
        &'a self,
        number: u32,
        globals: Option<&'a Self>,
    ) -> Option<&'a SymbolDictionary> {
        find(&self.symbols, number).or_else(|| find(&globals?.symbols, number))
    }

    fn huffman_table<'a>(
        &'a self,
        number: u32,
        globals: Option<&'a Self>,
    ) -> Option<&'a HeldTable> {
        find(&self.tables, number).or_else(|| find(&globals?.tables, number))
    }

    /// The symbols of the dictionaries and the tables `referred` names,
    /// in its order; a reference to neither is passed over. The lists are
    /// held to the budget, and each symbol gathered is charged
    /// [`fuel::CELL`] of its work (REQ-PDF-18): every segment that refers
    /// to a dictionary
    /// gathers its symbols anew, and a text region then sets up its
    /// symbol codes' contexts by their count, so that segments of a few
    /// bytes referring to a dictionary of a million symbols would
    /// otherwise each buy a million steps.
    fn symbols_and_tables<'a>(
        &'a self,
        referred: &[u32],
        globals: Option<&'a Self>,
        budget: &Fuel<'_>,
    ) -> Result<(HeldVec<&'a Symbol>, HeldVec<&'a HuffmanTable>), Error> {
        let mut symbols = HeldVec::new(budget);
        let mut tables = HeldVec::new(budget);

        for &number in referred {
            if let Some(dictionary) = self.symbol_dictionary(number, globals) {
                if symbols.len() + dictionary.exported_symbols.len() > MAX_SYMBOLS as usize {
                    return Err(Error::TooManySymbols);
                }
                budget.charge(
                    u64::try_from(dictionary.exported_symbols.len())
                        .unwrap_or(u64::MAX)
                        .saturating_mul(fuel::CELL),
                )?;
                for symbol in dictionary.exported_symbols.iter() {
                    symbols.push(symbol)?;
                }
            } else if let Some(table) = self.huffman_table(number, globals) {
                tables.push(table.table())?;
            }
        }

        Ok((symbols, tables))
    }

    /// Decodes a dictionary or table segment and keeps what it defines.
    /// Other segments are read past.
    ///
    /// # Errors
    ///
    /// What decoding the dictionary or the table refuses.
    pub(crate) fn decode_segment(
        &mut self,
        segment: &Segment<'_>,
        globals: Option<&Self>,
        budget: &Fuel<'_>,
    ) -> Result<(), Error> {
        let mut reader = SegmentReader::new(segment.data);
        let number = segment.header.segment_number;

        match segment.header.segment_type {
            SegmentType::PatternDictionary => {
                let header = pattern::read(&mut reader)?;
                let dictionary = pattern::decode(&header, budget)?;
                self.patterns.push((number, dictionary))?;
            }
            SegmentType::SymbolDictionary => {
                let referred = &segment.header.referred_to_segments;
                let (input_symbols, referred_tables) =
                    self.symbols_and_tables(referred, globals, budget)?;
                let retained_contexts = referred
                    .iter()
                    .rev()
                    .find_map(|&number| self.symbol_dictionary(number, globals))
                    .and_then(|dictionary| dictionary.retained_contexts.as_ref());

                let header = symbol::read(&mut reader)?;
                let dictionary = symbol::decode(
                    &header,
                    &input_symbols,
                    &referred_tables,
                    retained_contexts,
                    budget,
                )?;
                drop((input_symbols, referred_tables));
                self.symbols.push((number, dictionary))?;
            }
            SegmentType::Tables => {
                let table = HuffmanTable::read_custom(&mut reader, budget)?;
                self.tables.push((number, table))?;
            }
            _ => {}
        }

        Ok(())
    }
}

/// The entry of `number` in a list sorted by segment number.
fn find<T>(entries: &[(u32, T)], number: u32) -> Option<&T> {
    entries
        .binary_search_by_key(&number, |(entry, _)| *entry)
        .ok()
        .and_then(|index| entries.get(index))
        .map(|(_, value)| value)
}

/// What a page's decode keeps between its segments.
#[derive(Debug)]
struct PageState {
    default_pixel: bool,
    /// Whether no region has been put on the page yet.
    pristine: bool,
    /// The intermediate regions, for the refinements that refer to them.
    regions: HeldVec<(u32, Bitmap)>,
    dictionaries: Dictionaries,
}

impl PageState {
    /// Whether a region can be decoded into the page itself: the page is
    /// untouched, the region covers it, and its operator over the page's
    /// colour gives the region's own pixels.
    fn can_decode_directly(
        &self,
        page: &Bitmap,
        region_info: &RegionSegmentInfo,
        region_default_pixel: bool,
    ) -> bool {
        if !self.pristine
            || region_info.x_location != 0
            || region_info.y_location != 0
            || region_info.width != page.width
            || region_info.height != page.height
            || region_default_pixel != self.default_pixel
        {
            return false;
        }

        match region_info.combination_operator {
            CombinationOperator::Replace => true,
            CombinationOperator::Or | CombinationOperator::Xor => !self.default_pixel,
            CombinationOperator::And | CombinationOperator::Xnor => self.default_pixel,
        }
    }

    /// The intermediate region of segment `number`.
    fn region(&self, number: u32) -> Option<&Bitmap> {
        find(&self.regions, number)
    }
}

/// How a region goes onto the page.
#[derive(Debug, Clone, Copy)]
struct Placement<'a> {
    /// Whether it goes onto the page at once.
    immediate: bool,
    /// Whether it may be decoded into the page itself.
    allow_direct: bool,
    /// Its information field.
    region_info: &'a RegionSegmentInfo,
    /// Its colour before it is decoded.
    default_pixel: bool,
    /// Its kind: a text or halftone region's pixels are placed, each
    /// where the stream says, rather than decoded each from those before,
    /// so only its part on the page is made when it goes onto the page.
    kind: RegionKind,
}

/// Decodes the page of `segments` at `size`: each segment spends a unit
/// of work, an immediate region that fails is left out but for the rows
/// it decoded before its data ended, an intermediate region the data end
/// inside is left out, and the page ends at its end-of-page segment. Says
/// whether the page was decoded whole: no segment of it cut and no
/// region's data ended before its last row.
///
/// # Errors
///
/// [`Error::Stopped`] when the budget refuses, and what a dictionary or a
/// whole intermediate region refuses.
pub(crate) fn decode_segments<'s>(
    segments: impl Iterator<Item = &'s Segment<'s>>,
    globals: Option<&Dictionaries>,
    size: PageSize,
    budget: &Fuel<'_>,
) -> Result<(Bitmap, bool), Error> {
    let mut page = Bitmap::new_with(size.width, size.height, 0, 0, size.default_pixel, budget)?;
    let mut complete = true;
    let mut state = PageState {
        default_pixel: size.default_pixel,
        pristine: true,
        regions: HeldVec::new(budget),
        dictionaries: Dictionaries::new(budget),
    };

    for segment in segments {
        budget.spend(1)?;
        complete &= !segment.cut;
        let segment_type = segment.header.segment_type;

        match segment_type {
            SegmentType::Region { kind, immediate } => {
                match decode_region_segment(
                    segment, kind, immediate, &mut page, &state, globals, budget,
                ) {
                    Ok(Some(region)) => {
                        state
                            .regions
                            .push((segment.header.segment_number, region))?;
                    }
                    Ok(None) => {}
                    // Nothing refers to an immediate region, so the page
                    // does not depend on one that failed; it is left out,
                    // and the page is no longer what its data state.
                    Err(error) if immediate && !matches!(error, Error::Stopped(_)) => {
                        complete = false;
                    }
                    // An intermediate region whose data end inside it is
                    // the stream's last segment read, though not always
                    // its last by number: it is left out, the segments
                    // numbered after it decoded as the page's others, a
                    // refinement of it refining the page beneath, as one
                    // that refers to no region (T.88 7.4.7.5).
                    Err(error) if segment.cut && !matches!(error, Error::Stopped(_)) => {
                        complete = false;
                    }
                    Err(error) => return Err(error),
                }

                if immediate {
                    state.pristine = false;
                }
            }
            SegmentType::EndOfPage | SegmentType::EndOfFile => break,
            _ => state
                .dictionaries
                .decode_segment(segment, globals, budget)?,
        }
    }

    Ok((page, complete))
}

/// Decodes a region segment: onto the page where it is immediate, else
/// returned for the refinements after it.
fn decode_region_segment(
    segment: &Segment<'_>,
    kind: RegionKind,
    immediate: bool,
    page: &mut Bitmap,
    state: &PageState,
    globals: Option<&Dictionaries>,
    budget: &Fuel<'_>,
) -> Result<Option<Bitmap>, Error> {
    let mut reader = SegmentReader::new(segment.data);
    let referred = &segment.header.referred_to_segments;

    match kind {
        RegionKind::Generic => {
            let had_unknown_length = immediate && segment.header.data_length.is_none();
            let header = generic::read(&mut reader, had_unknown_length)?;
            let placement = Placement {
                immediate,
                allow_direct: true,
                region_info: &header.region_info,
                default_pixel: false,
                kind,
            };

            decode_region(page, state, placement, budget, |region| {
                generic::decode(&header, segment.cut, region, budget)
            })
        }
        RegionKind::Text => {
            let (symbols, tables) = state
                .dictionaries
                .symbols_and_tables(referred, globals, budget)?;
            // At most 2^20 symbols, as they were gathered.
            let count = u32::try_from(symbols.len()).unwrap_or(u32::MAX);
            let header = text::read(&mut reader, count, budget)?;
            let placement = Placement {
                immediate,
                allow_direct: true,
                region_info: &header.region_info,
                default_pixel: header.default_pixel,
                kind,
            };

            decode_region(page, state, placement, budget, |region| {
                text::decode(&header, segment.cut, &symbols, &tables, region, budget)
            })
        }
        RegionKind::Halftone => {
            let dictionary = referred
                .first()
                .and_then(|&number| state.dictionaries.pattern_dictionary(number, globals))
                .ok_or(Error::MissingPatternDictionary)?;
            let header = halftone::read(&mut reader)?;
            let placement = Placement {
                immediate,
                allow_direct: true,
                region_info: &header.region_info,
                default_pixel: header.flags.default_pixel,
                kind,
            };

            decode_region(page, state, placement, budget, |region| {
                halftone::decode(&header, segment.cut, dictionary, region, budget)
            })
        }
        RegionKind::Refinement => {
            // A refinement refines the region it refers to, or, with no
            // such region, the page beneath it (section 7.4.7.5).
            let referred_region = referred.first().and_then(|&number| state.region(number));
            let header = generic_refinement::read(&mut reader)?;

            let page_area;
            let reference = if let Some(region) = referred_region {
                region
            } else {
                page_area = page_area_of(page, &header.region_info, budget)?;
                &page_area
            };
            let placement = Placement {
                immediate,
                allow_direct: referred_region.is_some(),
                region_info: &header.region_info,
                default_pixel: false,
                kind,
            };

            decode_region(page, state, placement, budget, |region| {
                generic_refinement::decode(&header, segment.cut, reference, region, budget)
            })
        }
    }
}

/// Decodes a region with `decode`: into the page itself where it may be,
/// else into a bitmap of its own, combined onto the page where it is
/// immediate and returned where it is not. A placed region going onto the
/// page is made only as large as its part on the page, from its top left
/// corner, which lies at the page's origin or to the right and below: what
/// is placed past that part would be cut off on the page, and a region
/// wholly off the page is not decoded at all. A text region of a few bytes
/// may state 49,833 by 2,097,152 pixels, 13 GB of words, off a page of 163
/// by 109.
fn decode_region(
    page: &mut Bitmap,
    state: &PageState,
    placement: Placement<'_>,
    budget: &Fuel<'_>,
    decode: impl FnOnce(&mut Bitmap) -> Result<(), Error>,
) -> Result<Option<Bitmap>, Error> {
    let region_info = placement.region_info;
    if placement.immediate
        && placement.allow_direct
        && state.can_decode_directly(page, region_info, placement.default_pixel)
    {
        decode(page)?;
        return Ok(None);
    }

    let placed =
        placement.immediate && matches!(placement.kind, RegionKind::Text | RegionKind::Halftone);
    let (width, height) = if placed {
        (
            on_page(region_info.x_location, region_info.width, page.width),
            on_page(region_info.y_location, region_info.height, page.height),
        )
    } else {
        (region_info.width, region_info.height)
    };
    if placed && (width == 0 || height == 0) {
        return Ok(None);
    }

    let mut region = Bitmap::new_with(
        width,
        height,
        region_info.x_location,
        region_info.y_location,
        placement.default_pixel,
        budget,
    )?;
    let decoded = decode(&mut region);

    if !placement.immediate {
        return decoded.map(|()| Some(region));
    }

    // The rows decoded before the region's data ended or broke stand; a
    // halftone's cells are drawn only once all its grey values are read,
    // so one that failed holds nothing of its data and is left out.
    let partial = matches!(decoded, Err(Error::Truncated | Error::MmrCode))
        && placement.kind != RegionKind::Halftone;
    if decoded.is_ok() || partial {
        page.combine(
            &region,
            region.x_location,
            region.y_location,
            region_info.combination_operator,
            budget,
        )?;
    }

    decoded.map(|()| None)
}

/// The pixels of a region at `location` of `size` pixels that lie on a page
/// of `page` pixels, along one axis: none from a location past the page.
fn on_page(location: i32, size: u32, page: u32) -> u32 {
    u32::try_from(location).map_or(0, |location| page.saturating_sub(location).min(size))
}

/// The part of the page a refinement of no region refines, as a bitmap
/// of its own at the region's place.
fn page_area_of(
    page: &Bitmap,
    region_info: &RegionSegmentInfo,
    budget: &Fuel<'_>,
) -> Result<Bitmap, Error> {
    let mut area = Bitmap::new_with(
        region_info.width,
        region_info.height,
        region_info.x_location,
        region_info.y_location,
        false,
        budget,
    )?;
    // Locations are at least 0, so their negations fit `i32`.
    area.combine(
        page,
        -region_info.x_location,
        -region_info.y_location,
        CombinationOperator::Replace,
        budget,
    )?;

    Ok(area)
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, HeldVec, Limits, Resource};

    use super::Dictionaries;
    use crate::bitmap::Bitmap;
    use crate::decode::symbol::{Symbol, SymbolDictionary};
    use crate::fuel::{CELL, Fuel, PIXELS_PER_UNIT};

    /// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
    /// (Each symbol a segment gathers from the dictionaries it refers to is
    /// charged, gathered anew for every segment: a dictionary of 1,000
    /// symbols referred to once costs 1,000 times `CELL` pixels' work,
    /// twice 2,000 times, and a reference to no dictionary none -- a few
    /// bytes a segment could otherwise refer to a million symbols each, for
    /// free.)
    #[test]
    fn every_symbol_a_segment_gathers_is_paid() {
        let budget = Budget::new(Limits::UNLIMITED);
        let symbol = Symbol::new(Bitmap::new(1, 1, &budget).expect("a bitmap")).expect("a symbol");
        let mut exported = HeldVec::new(&budget);
        for _ in 0..1000 {
            exported.push(symbol.clone()).expect("unlimited");
        }
        let mut dictionaries = Dictionaries::new(&budget);
        dictionaries
            .symbols
            .push((
                1,
                SymbolDictionary {
                    exported_symbols: exported,
                    retained_contexts: None,
                },
            ))
            .expect("unlimited");
        for (referred, gathered) in [(&[7][..], 0), (&[1][..], 1000), (&[1, 1][..], 2000)] {
            let spending = Budget::new(Limits::UNLIMITED);
            let fuel = Fuel::new(&spending);
            let (symbols, _) = dictionaries
                .symbols_and_tables(referred, None, &fuel)
                .expect("unlimited");
            assert_eq!(u64::try_from(symbols.len()).expect("fits"), gathered);
            assert_eq!(
                spending.drawn(Resource::Work),
                gathered * CELL / PIXELS_PER_UNIT
            );
        }
    }
}
