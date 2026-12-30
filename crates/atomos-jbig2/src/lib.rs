// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jbig2`: `hayro-jbig2/src/lib.rs`; the budget every decode
//! draws on, the packed page with its reservation, the globals decoded with a
//! file and the code base's names are atomos's own.
//!
//! No product crate calls this crate yet: it is linked only through
//! `atomos-pdf-image`, which no program but the fuzz targets links before
//! roadmap M22.402 is done (its row in `ci/dependency-direction.tsv`), and the
//! code that will call it is the PDF interpreter of roadmap M22.192.
//!
//! The one decoder of JBIG2 (ITU-T T.88), adopted from hayro-jbig2
//! (ATTRIBUTION.md): the bilevel images of scanned pages that PDF's
//! `JBIG2Decode` filter holds (ISO 32000-2 section 7.4.7), and the files
//! of T.88 Annex D.
//!
//! - [`Globals`]: the segments a PDF stream's `/JBIG2Globals` holds,
//!   decoded once and shared by the pages that refer to them.
//! - [`Page`]: a page of an embedded stream (Annex D.3), as a PDF image
//!   holds it, or of a [`File`] (Annex D.1 and D.2); decoded at its own
//!   size or at the size its PDF image states.
//! - [`PageBitmap`]: the decoded page, packed one bit a pixel, 1 black
//!   as T.88 has it, each row whole bytes, most significant bit first,
//!   with the reservation that holds its bytes (REQ-PDF-24).
//!
//! Every byte the decoder is handed comes from outside the machine, and
//! a stream of a few hundred bytes can ask for a page of gigapixels or
//! for billions of placed symbols. So every bitmap -- a page, a region, a
//! symbol, a pattern, a grey-scale plane, a collective bitmap -- and
//! every list whose length the stream states is reserved from the
//! decode's [`Budget`] before it is allocated, and held for as long as it
//! lives (REQ-PDF-17); and every loop whose count the stream chooses
//! spends the budget's work, priced by time: a unit is the work of 1,024
//! pixels decoded with the arithmetic decoder, and a row, a symbol, an
//! instance, a grid cell and a word copied are each charged their own
//! measured share of it, so that a decode of `n` units ends within about
//! `n` times 10 us of a build machine whatever the stream holds; a spend
//! also stops the decode once its request is stale (REQ-PDF-18). The
//! decode is lenient where PDF readers are: a region that fails is left
//! off its page but for the rows it decoded before its data ended, and
//! [`PageBitmap::complete`] says whether the data was read to its end.
//!
//! # Examples
//!
//! A page of 8 by 2 pixels whose default pixel is black, and nothing
//! painted on it:
//!
//! ```
//! use atomos_budget::{Budget, Limits};
//! use atomos_jbig2::Page;
//!
//! let stream = [
//!     // Segment 0, page information, of page 1, 19 bytes: 8 by 2
//!     // pixels, no resolution, the default pixel black, no stripes.
//!     0, 0, 0, 0, 0x30, 0x00, 1, 0, 0, 0, 19,
//!     0, 0, 0, 8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0,
//!     // Segment 1, end of page.
//!     0, 0, 0, 1, 0x31, 0x00, 1, 0, 0, 0, 0,
//! ];
//! let budget = Budget::new(Limits { bytes: 1 << 20, work: 1 << 20 });
//! let page = Page::embedded(&stream, None, &budget)?;
//! let bitmap = page.decode(&budget)?;
//! assert_eq!((bitmap.width(), bitmap.height()), (8, 2));
//! assert_eq!(bitmap.bytes(), [0xFF, 0xFF]);
//! # Ok::<(), atomos_jbig2::Error>(())
//! ```

#![forbid(unsafe_code)]

mod arithmetic_decoder;
mod bitmap;
mod decode;
mod error;
mod file;
mod fuel;
mod grey_scale;
mod huffman_table;
mod integer_decoder;
mod page;
mod page_info;
mod segment;
mod segment_reader;

use atomos_budget::{Budget, HeldVec, Reservation};

use crate::bitmap::Bitmap;
use crate::fuel::Fuel;
use crate::page::{Dictionaries, PageSize};
use crate::segment::{Segment, SegmentType};
use crate::segment_reader::SegmentReader;

pub use error::Error;

/// A JBIG2 file (T.88 Annex D.1 or D.2): its pages, and its global
/// segments decoded.
#[derive(Debug)]
pub struct File<'a> {
    segments: HeldVec<Segment<'a>>,
    /// The indices of the pages' segments, page by page.
    order: HeldVec<usize>,
    pages: HeldVec<FilePage>,
    globals: Globals,
    /// Whether the file's data ended inside a segment.
    cut: bool,
}

/// A page of a file: its number, its segments' place in the file's
/// order, and its size.
#[derive(Debug)]
struct FilePage {
    number: u32,
    start: usize,
    end: usize,
    size: PageSize,
}

impl<'a> File<'a> {
    /// The file of `data`: its segments read, sorted, grouped by page,
    /// and its global segments (those of no page) decoded. Every list and
    /// every global dictionary is held to `budget`.
    ///
    /// # Errors
    ///
    /// [`Error::NotAFile`] without the file header's identifier,
    /// [`Error::ReservedBits`] and [`Error::Truncated`] for a broken file
    /// header, what a page's size and a segment's header refuse, what
    /// decoding a global dictionary refuses, and [`Error::Stopped`] when
    /// the budget refuses.
    pub fn read(data: &'a [u8], budget: &Budget) -> Result<Self, Error> {
        let (segments, cut) = file::read(data, budget)?;

        let globals = Globals::from_segments(
            segments
                .iter()
                .filter(|segment| segment.header.page_association == 0),
            budget,
        )?;

        let mut order = HeldVec::with_capacity(Some(budget), segments.len())?;
        for (index, segment) in segments.iter().enumerate() {
            if segment.header.page_association != 0 {
                order.push(index)?;
            }
        }
        // By page, and by segment number within a page, the segments
        // being sorted by number.
        order.sort_unstable_by_key(|&index| {
            let page = segments
                .get(index)
                .map_or(0, |segment| segment.header.page_association);
            (page, index)
        });

        let mut pages = HeldVec::new(budget);
        let mut start = 0;
        while start < order.len() {
            let number = page_of(&segments, &order, start);
            let end = (start..order.len())
                .find(|&position| page_of(&segments, &order, position) != number)
                .unwrap_or(order.len());
            let size = PageSize::new(
                &order[start..end]
                    .iter()
                    .filter_map(|&index| segments.get(index)),
            )?;
            pages.push(FilePage {
                number,
                start,
                end,
                size,
            })?;
            start = end;
        }

        Ok(Self {
            segments,
            order,
            pages,
            globals,
            cut,
        })
    }

    /// The number of pages in the file.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// The page at `index`, in the order of the page numbers. Where the
    /// file's data ended inside a segment, the page that holds it is cut,
    /// and the last page where the data ended inside a segment's header.
    #[must_use]
    pub fn page(&self, index: usize) -> Option<Page<'_>> {
        let page = self.pages.get(index)?;
        let indices = self.order.get(page.start..page.end)?;
        let holds_cut = indices
            .iter()
            .filter_map(|&segment| self.segments.get(segment))
            .any(|segment| segment.cut);

        Some(Page {
            number: page.number,
            segments: PageSegments::Indexed {
                all: &self.segments,
                indices,
            },
            globals: Some(&self.globals),
            size: page.size,
            cut: holds_cut || (self.cut && index + 1 == self.pages.len()),
        })
    }

    /// The pages of the file, in the order of their numbers.
    pub fn pages(&self) -> impl Iterator<Item = Page<'_>> {
        (0..self.page_count()).filter_map(|index| self.page(index))
    }
}

/// The page number of the segment at `position` of `order`.
fn page_of(segments: &[Segment<'_>], order: &[usize], position: usize) -> u32 {
    order
        .get(position)
        .and_then(|&index| segments.get(index))
        .map_or(0, |segment| segment.header.page_association)
}

/// Global segments decoded: the symbol dictionaries, pattern
/// dictionaries and tables that the pages referring to them share, held
/// to the budget they were decoded with for as long as they live.
#[derive(Debug)]
pub struct Globals {
    dictionaries: Dictionaries,
    /// Whether the data ended inside a global segment: a page drawing on
    /// them is then not what its data state.
    cut: bool,
}

impl Globals {
    /// The global segments of a PDF stream's `/JBIG2Globals`, read and
    /// decoded.
    ///
    /// # Errors
    ///
    /// What a segment's header refuses, what decoding a dictionary or a
    /// table refuses, and [`Error::Stopped`] when the budget refuses.
    pub fn read(data: &[u8], budget: &Budget) -> Result<Self, Error> {
        // A cut global segment keeps what was there, which its decode
        // reads or refuses.
        let (mut segments, cut) = segment::read_sequential(&mut SegmentReader::new(data), budget)?;
        segment::sort(&mut segments);

        let mut globals = Self::from_segments(segments.iter(), budget)?;
        globals.cut |= cut;
        Ok(globals)
    }

    /// The dictionaries of `segments`, decoded in their order, each
    /// segment spending a unit of work.
    fn from_segments<'s>(
        segments: impl Iterator<Item = &'s Segment<'s>>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let mut dictionaries = Dictionaries::new(budget);
        let fuel = Fuel::new(budget);
        let mut cut = false;

        for segment in segments {
            budget.spend(1)?;
            cut |= segment.cut;
            dictionaries.decode_segment(segment, None, &fuel)?;
        }

        Ok(Self { dictionaries, cut })
    }
}

/// A JBIG2 page, embedded in a PDF stream or of a [`File`].
#[derive(Debug)]
pub struct Page<'a> {
    number: u32,
    segments: PageSegments<'a>,
    globals: Option<&'a Globals>,
    size: PageSize,
    /// Whether the data ended inside one of the page's segments.
    cut: bool,
}

/// A page's segments: its own, or those of a file it names.
#[derive(Debug)]
enum PageSegments<'a> {
    /// An embedded page's segments.
    Owned(HeldVec<Segment<'a>>),
    /// A file page's segments, by their indices in the file.
    Indexed {
        all: &'a [Segment<'a>],
        indices: &'a [usize],
    },
}

impl PageSegments<'_> {
    /// The segments, in order.
    fn iter(&self) -> impl Iterator<Item = &Segment<'_>> + Clone {
        let (all, indices): (&[Segment<'_>], Option<&[usize]>) = match self {
            Self::Owned(segments) => (segments, None),
            Self::Indexed { all, indices } => (all, Some(indices)),
        };
        let count = indices.map_or(all.len(), <[usize]>::len);

        (0..count).filter_map(move |position| match indices {
            Some(indices) => indices.get(position).and_then(|&index| all.get(index)),
            None => all.get(position),
        })
    }
}

impl<'a> Page<'a> {
    /// The page of an embedded stream (T.88 Annex D.3), as a PDF image
    /// holds it, drawing on `globals` where its `/JBIG2Globals` names
    /// them. Its segments are read and held to `budget`.
    ///
    /// # Errors
    ///
    /// What a segment's header refuses, [`Error::NoPageInformation`],
    /// [`Error::UnknownPageHeight`], [`Error::EmptyPage`] and
    /// [`Error::BitmapTooLarge`] for a page without a size --
    /// [`Error::Truncated`] in place of the first where the data are empty
    /// or end inside a segment -- and [`Error::Stopped`] when the budget
    /// refuses.
    pub fn embedded(
        data: &'a [u8],
        globals: Option<&'a Globals>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let (mut segments, cut) = segment::read_sequential(&mut SegmentReader::new(data), budget)?;
        segment::sort(&mut segments);

        // A page whose data end before its page information is a cut
        // stream, not one that lacks it.
        let size = PageSize::new(&segments.iter()).map_err(|error| match error {
            Error::NoPageInformation if cut || data.is_empty() => Error::Truncated,
            error => error,
        })?;
        let number = segments
            .iter()
            .find(|segment| segment.header.segment_type == SegmentType::PageInformation)
            .map_or(1, |segment| segment.header.page_association);

        Ok(Self {
            number,
            segments: PageSegments::Owned(segments),
            globals,
            size,
            cut,
        })
    }

    /// The page's number, from its segments' headers.
    #[must_use]
    pub fn number(&self) -> u32 {
        self.number
    }

    /// The page's width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.size.width
    }

    /// The page's height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.size.height
    }

    /// Decodes the page at its own size.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when `budget` refuses the page's bytes or its
    /// work, or the request is stale; what a dictionary or an
    /// intermediate region refuses. A failing immediate region is left
    /// off the page.
    pub fn decode(&self, budget: &Budget) -> Result<PageBitmap, Error> {
        self.decode_page(self.size, budget)
    }

    /// Decodes the page at `width` by `height` pixels, as the PDF image
    /// that holds it states its size (ISO 32000-2 section 8.9.5): the
    /// page stays at the top left, cut off or filled with its default
    /// pixel at the right and the bottom. Only that size is allocated,
    /// whatever size the stream states.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyPage`] for a size of no pixel, [`Error::BitmapTooLarge`]
    /// for one past 2^22 pixels a side, and what [`Self::decode`] refuses.
    pub fn decode_at_size(
        &self,
        width: u32,
        height: u32,
        budget: &Budget,
    ) -> Result<PageBitmap, Error> {
        self.decode_page(
            PageSize::checked(width, height, self.size.default_pixel)?,
            budget,
        )
    }

    fn decode_page(&self, size: PageSize, budget: &Budget) -> Result<PageBitmap, Error> {
        let globals = self.globals.map(|globals| &globals.dictionaries);
        let fuel = Fuel::new(budget);
        let (page, complete) = page::decode_segments(self.segments.iter(), globals, size, &fuel)?;
        let globals_cut = self.globals.is_some_and(|globals| globals.cut);
        PageBitmap::packed(page, complete && !self.cut && !globals_cut, &fuel)
    }
}

/// A decoded page, packed: one bit a pixel, 1 black, each row
/// `(width + 7) / 8` bytes, its first pixel in the first byte's most
/// significant bit and the bits past its width 0. Its bytes are held of
/// the budget it was decoded with for as long as it lives, or as long as
/// [`Self::into_parts`]'s reservation does.
#[derive(Debug)]
pub struct PageBitmap {
    width: u32,
    height: u32,
    bytes: Vec<u8>,
    reservation: Reservation,
    complete: bool,
}

impl PageBitmap {
    /// The page of words `page`, packed into bytes: the bytes reserved
    /// before they are allocated, the words given back after, each row
    /// charged its work. Words and bytes are held together while it packs:
    /// safe Rust turns no vector of words into one of bytes in its own
    /// allocation, as their alignments differ.
    fn packed(page: Bitmap, complete: bool, budget: &Fuel<'_>) -> Result<Self, Error> {
        let Bitmap {
            width,
            height,
            stride,
            data,
            mut reservation,
            ..
        } = page;
        let row_bytes = width.div_ceil(8) as usize;
        let len = row_bytes * height as usize;
        // The page's words fit the address space, and its rows are fewer.
        let len_bytes = u64::try_from(len).unwrap_or(u64::MAX);
        reservation.grow(len_bytes)?;

        let mut bytes = Vec::with_capacity(len);
        let padding = if width % 8 == 0 {
            0xFF
        } else {
            0xFF_u8 << (8 - width % 8)
        };
        for row in data.chunks_exact(stride as usize) {
            budget.charge(fuel::words(width, 1))?;
            bytes.extend(
                row.iter()
                    .flat_map(|word| word.to_be_bytes())
                    .take(row_bytes),
            );
        }
        // A page is a pixel wide at least, so each row has a last byte.
        for last in bytes.iter_mut().skip(row_bytes - 1).step_by(row_bytes) {
            *last &= padding;
        }

        drop(data);
        reservation.shrink_to(len_bytes);

        Ok(Self {
            width,
            height,
            bytes,
            reservation,
            complete,
        })
    }

    /// The width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// The height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Whether the page was decoded from its data whole: false where the
    /// data ended inside one of its segments, its globals' or a region's
    /// coded data, and the page was made of what had been read -- the rows
    /// of a generic or refinement region decoded before its data ended
    /// stand, never one drawn from past their end; a text region keeps
    /// the instances placed before; a halftone region is left out -- and
    /// false where a region failed and was left out of the page.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.complete
    }

    /// The bytes of a row.
    #[must_use]
    pub fn row_bytes(&self) -> usize {
        self.width.div_ceil(8) as usize
    }

    /// The rows, one after another.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The rows, each [`Self::row_bytes`] long.
    pub fn rows(&self) -> std::slice::ChunksExact<'_, u8> {
        self.bytes.chunks_exact(self.row_bytes())
    }

    /// The rows and the reservation that holds their bytes, for a caller
    /// that keeps them, as a PDF image's samples are kept.
    pub fn into_parts(self) -> (Vec<u8>, Reservation) {
        (self.bytes, self.reservation)
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource};

    use super::PageBitmap;
    use crate::bitmap::Bitmap;
    use crate::fuel::Fuel;

    /// Verifies: REQ-PDF-17, REQ-PDF-24. Technique: boundary value
    /// analysis (33 pixels a row: two words a row, five bytes, the last of
    /// them one pixel). Oracle: specification (while it packs, the budget
    /// holds the words' bytes and the rows' bytes, as both are allocated;
    /// after packing the rows' bytes; each row's pixels are where they
    /// were, the bits past the width 0).
    #[test]
    fn a_page_is_packed_into_its_rows_reserved_before_they_are_made() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let mut page = Bitmap::new_with(33, 3, 0, 0, false, &fuel).expect("a page");
        for (x, y) in [(0, 0), (32, 1), (31, 2), (7, 2)] {
            page.set_pixel(x, y, 1);
        }
        // A bit past the width, which packing clears.
        page.data[1] |= 0x4000_0000;
        let packed = PageBitmap::packed(page, true, &fuel).expect("unlimited");
        assert_eq!(budget.most_held(), 2 * 3 * 4 + 5 * 3, "words and rows");
        assert_eq!(budget.drawn(Resource::Bytes), 5 * 3, "the rows' bytes");
        assert_eq!(
            packed.bytes(),
            [
                [0x80, 0, 0, 0, 0],
                [0, 0, 0, 0, 0x80],
                [0x01, 0, 0, 0x01, 0]
            ]
            .concat()
        );
        assert_eq!(packed.rows().count(), 3);
    }
}
