// SPDX-License-Identifier: Apache-2.0

//! The stream: its beginning, then page by page each page's header and
//! its lines, compressed as they come, band by band, each band's lines in
//! one write. It holds the last line of a page, to be counted again while
//! the next is the same, and a band's lines compressed until they are
//! written -- never a page.

use std::io::Write;
use std::num::NonZeroU32;

use crate::dither::inked;
use crate::headers;
use crate::lines::{REPEAT_LIMIT, compressed};
use crate::page::{Bitmap, Encoding, Format, Halftone, Page, Refused, Tone};

/// A stream of pages in one of the printers' raster formats, written into
/// `W` as its bands come.
#[derive(Debug)]
pub struct Writer<W: Write> {
    sink: W,
    format: Format,
    stated: Option<u32>,
    begun: u32,
    open: Option<Open>,
    broken: bool,
}

/// The page under way.
#[derive(Debug)]
struct Open {
    encoding: Encoding,
    lines: u32,
    given: u32,
    band_line: usize,
    pixel: usize,
    held: Vec<u8>,
    repeats: usize,
    converted: Vec<u8>,
    written: Vec<u8>,
}

impl<W: Write> Writer<W> {
    /// A stream of PWG Raster into `sink`, of `pages` pages where they are
    /// known (`TotalPageCount`; 0 where not): its synchronisation word
    /// written.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`] where `sink` takes no bytes.
    pub fn pwg(sink: W, pages: Option<NonZeroU32>) -> Result<Self, Error> {
        let mut writer = Self::new(sink, Format::Pwg, pages.map(NonZeroU32::get));
        writer.written(headers::PWG_SYNCHRONISATION)?;
        Ok(writer)
    }

    /// A stream of Apple Raster into `sink`, of `pages` pages, which its
    /// beginning states and a printer holds it to: its beginning written.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`] where `sink` takes no bytes.
    pub fn apple(sink: W, pages: NonZeroU32) -> Result<Self, Error> {
        let mut writer = Self::new(sink, Format::Apple, Some(pages.get()));
        writer.written(&headers::apple_stream(pages.get()))?;
        Ok(writer)
    }

    /// A stream not yet begun.
    fn new(sink: W, format: Format, stated: Option<u32>) -> Self {
        Self {
            sink,
            format,
            stated,
            begun: 0,
            open: None,
            broken: false,
        }
    }

    /// The format it writes.
    #[must_use]
    pub fn format(&self) -> Format {
        self.format
    }

    /// `page` begun: its header written. Its lines follow as bands
    /// ([`Writer::band`]), from its first line to its last.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the page cannot be written in this format,
    /// [`Error::Unfinished`] where the page before it has lines to come,
    /// [`Error::Count`] where the stream said it holds fewer pages, and as
    /// [`Writer::band`] for its writing.
    pub fn page(&mut self, page: &Page) -> Result<Bitmap, Error> {
        self.usable()?;
        if let Some(open) = &self.open {
            return Err(Error::Unfinished {
                given: open.given,
                lines: open.lines,
            });
        }
        let bitmap = page.bitmap(self.format)?;
        if let Some(stated) = self.stated
            && self.begun == stated
        {
            return Err(Error::Count {
                stated,
                begun: stated.saturating_add(1),
            });
        }
        match self.format {
            Format::Pwg => {
                self.written(&headers::pwg(page, &bitmap, self.stated.unwrap_or(0)))?;
            }
            Format::Apple => self.written(&headers::apple(page, &bitmap))?,
        }
        self.begun += 1;
        let columns = to_usize(bitmap.columns);
        let bytes = to_usize(bitmap.bytes);
        self.open = Some(Open {
            encoding: page.encoding,
            lines: bitmap.lines,
            given: 0,
            band_line: columns * page.encoding.space().samples(),
            pixel: match page.encoding {
                Encoding::Black(_) => 1,
                encoding => encoding.space().samples(),
            },
            held: Vec::with_capacity(bytes),
            repeats: 0,
            converted: Vec::with_capacity(bytes),
            written: Vec::with_capacity(bytes + bytes.div_ceil(128) + 1),
        });
        Ok(bitmap)
    }

    /// `band`, whole lines of the page under way in the space its encoding
    /// names ([`Encoding::space`]), 8 bits a sample, a line's pixels from
    /// its first column to its last: converted to the stream's encoding,
    /// compressed and written. The page is over with its last line.
    ///
    /// # Errors
    ///
    /// [`Error::NoPage`] with no page under way, [`Error::Uneven`] for a
    /// band of no whole number of lines, [`Error::PastPage`] for one past
    /// the page's last line, [`Error::Unwritten`] where the sink takes no
    /// more and [`Error::Broken`] once it has not.
    pub fn band(&mut self, band: &[u8]) -> Result<(), Error> {
        self.usable()?;
        let Self {
            sink,
            open: under_way,
            broken,
            ..
        } = self;
        let Some(open) = under_way else {
            return Err(Error::NoPage);
        };
        if !band.len().is_multiple_of(open.band_line) {
            return Err(Error::Uneven {
                length: band.len(),
                line: open.band_line,
            });
        }
        let count = band.len() / open.band_line;
        let left = open.lines - open.given;
        if count > to_usize(left) {
            return Err(Error::PastPage { count, left });
        }
        for line in band.chunks_exact(open.band_line) {
            open.converted.clear();
            converted(
                open.encoding,
                line,
                to_usize(open.given),
                &mut open.converted,
            );
            open.given += 1;
            if open.repeats > 0 && open.repeats < REPEAT_LIMIT && open.converted == open.held {
                open.repeats += 1;
            } else {
                if open.repeats > 0 {
                    compressed(&open.held, open.pixel, open.repeats, &mut open.written);
                }
                std::mem::swap(&mut open.held, &mut open.converted);
                open.repeats = 1;
            }
            if open.given == open.lines {
                compressed(&open.held, open.pixel, open.repeats, &mut open.written);
            }
        }
        // The band's lines in one write, so that a sink that frames each
        // write (a TLS record, an HTTP chunk) frames a band, not a line.
        if !open.written.is_empty()
            && let Err(source) = sink.write_all(&open.written)
        {
            *broken = true;
            return Err(Error::Unwritten(source));
        }
        open.written.clear();
        if open.given == open.lines {
            *under_way = None;
        }
        Ok(())
    }

    /// The stream ended: every page it began whole, and as many as it
    /// stated.
    ///
    /// # Errors
    ///
    /// [`Error::Unfinished`] where the last page has lines to come,
    /// [`Error::Count`] where the stream stated more pages than it holds,
    /// [`Error::Unwritten`] where the sink cannot be flushed and
    /// [`Error::Broken`] where a write failed before.
    pub fn finish(mut self) -> Result<W, Error> {
        self.usable()?;
        if let Some(open) = &self.open {
            return Err(Error::Unfinished {
                given: open.given,
                lines: open.lines,
            });
        }
        if let Some(stated) = self.stated
            && stated != self.begun
        {
            return Err(Error::Count {
                stated,
                begun: self.begun,
            });
        }
        self.sink.flush().map_err(Error::Unwritten)?;
        Ok(self.sink)
    }

    /// Whether a write has failed before: then the stream is broken, and
    /// nothing more is written into it.
    fn usable(&self) -> Result<(), Error> {
        if self.broken {
            Err(Error::Broken)
        } else {
            Ok(())
        }
    }

    /// `bytes` written into the sink.
    fn written(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.sink.write_all(bytes).map_err(|source| {
            self.broken = true;
            Error::Unwritten(source)
        })
    }
}

/// `line`, a line of a band at line `y` of its page, in the bytes
/// `encoding` gives it in the stream, appended to `into`.
fn converted(encoding: Encoding, line: &[u8], y: usize, into: &mut Vec<u8>) {
    match encoding {
        Encoding::Grey(Tone::Continuous)
        | Encoding::Rgb(Tone::Continuous)
        | Encoding::Cmyk(Tone::Continuous) => into.extend_from_slice(line),
        Encoding::Grey(Tone::Thresholded)
        | Encoding::Rgb(Tone::Thresholded)
        | Encoding::Cmyk(Tone::Thresholded) => {
            into.extend(
                line.iter()
                    .map(|&sample| if sample >= 128 { 255 } else { 0 }),
            );
        }
        Encoding::Black(halftone) => {
            for (byte, greys) in line.chunks(8).enumerate() {
                let mut packed = 0;
                for (bit, &grey) in greys.iter().enumerate() {
                    let ink = match halftone {
                        Halftone::Dither => inked(byte * 8 + bit, y, grey),
                        Halftone::Threshold => grey < 128,
                    };
                    packed |= u8::from(ink) << (7 - bit);
                }
                into.push(packed);
            }
        }
    }
}

/// A count of a page's pixels or bytes as an index: the bounds of
/// [`crate::MEDIA_LIMIT`] and [`crate::RESOLUTION_LIMIT`] keep it far
/// within any address space atomos runs on.
fn to_usize(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

atomos_error::error! {
    /// Why a stream could not be written on.
    #[derive(Debug)]
    pub enum Error {
        /// The page cannot be written in the stream's format.
        #[error("the page cannot be written")]
        Refused(#[from] Refused),
        /// The sink took no more bytes.
        #[error("the stream could not be written")]
        Unwritten(#[source] std::io::Error),
        /// A write failed before, which left the stream broken.
        #[error("the stream was left broken by a write that failed")]
        Broken,
        /// A page begun, or the stream ended, while the page before had lines
        /// to come.
        #[error("the page under way has {given} of its {lines} lines")]
        Unfinished {
            /// The lines it was given.
            given: u32,
            /// The lines it has.
            lines: u32,
        },
        /// Lines given with no page under way.
        #[error("a band was given with no page under way")]
        NoPage,
        /// A band of no whole number of lines.
        #[error("a band of {length} bytes is no whole number of lines of {line} bytes")]
        Uneven {
            /// Its length.
            length: usize,
            /// A line's.
            line: usize,
        },
        /// A band past the page's last line.
        #[error("a band of {count} lines is past the {left} lines its page has left")]
        PastPage {
            /// Its lines.
            count: usize,
            /// The page's lines still to come.
            left: u32,
        },
        /// A stream that holds another number of pages than it states.
        #[error("the stream states {stated} pages and holds {begun}")]
        Count {
            /// The pages it states.
            stated: u32,
            /// The pages it holds.
            begun: u32,
        },
    }
}
