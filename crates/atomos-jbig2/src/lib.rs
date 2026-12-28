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
//! spends the budget's work, one unit per 1,024 pixels and at least one
//! per row, symbol, instance, grid cell and segment, which also stops the
//! decode once its request is stale (REQ-PDF-18). The decode is lenient
//! where PDF readers are: a region that fails is left off its page.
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
mod held;
mod huffman_table;
mod integer_decoder;
mod page;
mod page_info;
mod reader;
mod segment;

use atomos_budget::{Budget, Reservation};

use crate::bitmap::Bitmap;
use crate::held::Held;
use crate::page::{Dictionaries, PageSize};
use crate::reader::Reader;
use crate::segment::{Segment, SegmentType};

pub use error::Error;

/// A JBIG2 file (T.88 Annex D.1 or D.2): its pages, and its global
/// segments decoded.
#[derive(Debug)]
pub struct File<'a> {
    segments: Held<Segment<'a>>,
    /// The indices of the pages' segments, page by page.
    order: Held<usize>,
    pages: Held<FilePage>,
    globals: Globals,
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
    pub fn new(data: &'a [u8], budget: &Budget) -> Result<Self, Error> {
        let segments = file::read(data, budget)?;

        let globals = Globals::from_segments(
            segments
                .iter()
                .filter(|segment| segment.header.page_association == 0),
            budget,
        )?;

        let mut order = Held::with_capacity(budget, segments.len())?;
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

        let mut pages = Held::new(budget);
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
        })
    }

    /// The number of pages in the file.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// The page at `index`, in the order of the page numbers.
    #[must_use]
    pub fn page(&self, index: usize) -> Option<Page<'_>> {
        let page = self.pages.get(index)?;

        Some(Page {
            number: page.number,
            segments: PageSegments::Indexed {
                all: &self.segments,
                indices: self.order.get(page.start..page.end)?,
            },
            globals: Some(&self.globals),
            size: page.size,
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
}

impl Globals {
    /// The global segments of a PDF stream's `/JBIG2Globals`, read and
    /// decoded.
    ///
    /// # Errors
    ///
    /// What a segment's header refuses, what decoding a dictionary or a
    /// table refuses, and [`Error::Stopped`] when the budget refuses.
    pub fn new(data: &[u8], budget: &Budget) -> Result<Self, Error> {
        let mut segments = segment::read_sequential(&mut Reader::new(data), budget)?;
        segment::sort(&mut segments);

        Self::from_segments(segments.iter(), budget)
    }

    /// The dictionaries of `segments`, decoded in their order, each
    /// segment spending a unit of work.
    fn from_segments<'s>(
        segments: impl Iterator<Item = &'s Segment<'s>>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let mut dictionaries = Dictionaries::new(budget);

        for segment in segments {
            budget.spend(1)?;
            dictionaries.decode_segment(segment, None, budget)?;
        }

        Ok(Self { dictionaries })
    }
}

/// A JBIG2 page, embedded in a PDF stream or of a [`File`].
#[derive(Debug)]
pub struct Page<'a> {
    number: u32,
    segments: PageSegments<'a>,
    globals: Option<&'a Globals>,
    size: PageSize,
}

/// A page's segments: its own, or those of a file it names.
#[derive(Debug)]
enum PageSegments<'a> {
    /// An embedded page's segments.
    Owned(Held<Segment<'a>>),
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
    /// [`Error::BitmapSize`] for a page without a size, and
    /// [`Error::Stopped`] when the budget refuses.
    pub fn embedded(
        data: &'a [u8],
        globals: Option<&'a Globals>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let mut segments = segment::read_sequential(&mut Reader::new(data), budget)?;
        segment::sort(&mut segments);

        let size = PageSize::new(&segments.iter())?;
        let number = segments
            .iter()
            .find(|segment| segment.header.segment_type == SegmentType::PageInformation)
            .map_or(1, |segment| segment.header.page_association);

        Ok(Self {
            number,
            segments: PageSegments::Owned(segments),
            globals,
            size,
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
    /// [`Error::EmptyPage`] for a size of no pixel, [`Error::BitmapSize`]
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
        let page = page::decode_segments(self.segments.iter(), globals, size, budget)?;
        PageBitmap::packed(page, budget)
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
}

impl PageBitmap {
    /// The page of words `page`, packed into bytes: the bytes reserved
    /// before they are allocated, the words given back after, each row
    /// spending its work.
    fn packed(page: Bitmap, budget: &Budget) -> Result<Self, Error> {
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
        reservation.grow(held::bytes::<u8>(len))?;

        let mut bytes = Vec::with_capacity(len);
        let padding = if width % 8 == 0 {
            0xFF
        } else {
            0xFF_u8 << (8 - width % 8)
        };
        for row in data.chunks_exact(stride as usize) {
            fuel::spend_rows(budget, width, 1)?;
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
        reservation.shrink_to(held::bytes::<u8>(len));

        Ok(Self {
            width,
            height,
            bytes,
            reservation,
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
