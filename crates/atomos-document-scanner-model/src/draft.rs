// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/autosave-manager.vala`; ported to Rust, the pages kept as the
//! scanner sent them with a bounded index in place of raw decoded pixels and a key file.
//!
//! The draft: the document's pages kept between runs until it is saved
//! (rulebook R22.13; upstream's `AutosaveManager`,
//! `src/autosave-manager.vala`).
//!
//! A draft is a directory: each page as the scanner sent it, in a file of
//! its own written once, and an index of a few lines naming them in the
//! document's order with what was done to each -- its media type, its
//! resolution, its turn, and its crop:
//!
//! ```text
//! atomos-document-scanner draft
//! page page-1.png image/png 300 0
//! page page-2.jpg image/jpeg 150 90 crop A4 12 20 1240 1754
//! page page-3.jpg image/jpeg 150 0 crop custom 0 0 600 800
//! ```
//!
//! Upstream kept every page's decoded pixels, a raw file a page, with a
//! key file of the pages' settings under `$XDG_CACHE_HOME/simple-scan/
//! autosaves`, and asked whether to open them again; the draft keeps what
//! the scanner sent -- a tenth of the pixels or less -- and is opened
//! without a question, as R22.13 asks. The index is a file any program of
//! the person's may have changed, so [`read`] bounds it: [`LONGEST`]
//! bytes, UTF-8, at most [`MOST_PAGES`] pages, no file named twice, each
//! file named `page-<n>.png` or `page-<n>.jpg` and nothing
//! else -- no path -- and every value in its range.

use std::fmt::Write as _;

use crate::page::{Crop, Page, PaperSize};
use crate::pixels::{Format, Rectangle, Rotation};

/// The first line of every draft's index.
pub const HEADER: &str = "atomos-document-scanner draft";

/// The name of the index in the draft's directory.
pub const INDEX: &str = "index";

/// The most pages a draft holds.
pub const MOST_PAGES: usize = 1000;

/// The longest line [`write()`] writes, in bytes, with its line feed: a
/// page's file of the longest number, every number of ten digits, and a
/// crop of the person's own (115 bytes), rounded up.
pub const LONGEST_LINE: usize = 128;

/// The longest index read, in bytes: the header and [`MOST_PAGES`] of the
/// longest lines, so that every index of a draft [`read`] takes is one
/// [`write()`] may write.
pub const LONGEST: usize = HEADER.len() + 1 + MOST_PAGES * LONGEST_LINE;

/// A page of a draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The file its bytes are in, in the draft's directory.
    pub file: String,
    /// Its media type.
    pub media: String,
    /// Its resolution in dots per inch.
    pub resolution: u32,
    /// Its turn.
    pub rotation: Rotation,
    /// Its crop.
    pub crop: Option<Crop>,
}

impl Entry {
    /// The entry of `page`, its bytes in `file`.
    #[must_use]
    pub fn of(page: &Page, file: &str) -> Self {
        Self {
            file: file.to_owned(),
            media: page.scan().media().to_owned(),
            resolution: page.scan().resolution(),
            rotation: page.rotation(),
            crop: page.crop(),
        }
    }

    /// `page`, scanned as the entry says, turned and cropped as it says.
    #[must_use]
    pub fn applied(&self, mut page: Page) -> Page {
        while page.rotation() != self.rotation {
            page.rotate_right();
        }
        if let Some(crop) = self.crop {
            page.restore_crop(crop);
        }
        page
    }
}

/// The name of the file of the page numbered `number`, scanned in `media`.
#[must_use]
pub fn file_name(number: u64, media: &str) -> String {
    let extension = match Format::of(media) {
        Some(Format::Jpeg) => "jpg",
        _ => "png",
    };
    format!("page-{number}.{extension}")
}

/// Whether `name` is a page's file of a draft: `page-<n>.png` or
/// `page-<n>.jpg`, `n` a number without a leading nought.
#[must_use]
pub fn is_page_file(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("page-") else {
        return false;
    };
    let Some((number, extension)) = rest.split_once('.') else {
        return false;
    };
    matches!(extension, "png" | "jpg")
        && !number.is_empty()
        && number.len() <= 19
        && number.bytes().all(|digit| digit.is_ascii_digit())
        && !(number.len() > 1 && number.starts_with('0'))
}

/// The index of `entries`.
#[must_use]
pub fn write(entries: &[Entry]) -> String {
    let mut index = format!("{HEADER}\n");
    for entry in entries {
        let _ = write!(
            index,
            "page {} {} {} {}",
            entry.file,
            entry.media,
            entry.resolution,
            entry.rotation.degrees()
        );
        if let Some(crop) = entry.crop {
            let rectangle = crop.rectangle;
            let _ = write!(
                index,
                " crop {} {} {} {} {}",
                crop.paper.map_or("custom", PaperSize::word),
                rectangle.x,
                rectangle.y,
                rectangle.width,
                rectangle.height
            );
        }
        index.push('\n');
    }
    index
}

/// What makes an index no draft's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Longer than [`LONGEST`].
    #[error("the draft's index is longer than {LONGEST} bytes")]
    TooLong,
    /// Not UTF-8.
    #[error("the draft's index is not UTF-8")]
    NotText,
    /// Its first line is not [`HEADER`].
    #[error("the draft's index does not begin with its header")]
    Header,
    /// More pages than [`MOST_PAGES`].
    #[error("the draft names more than {MOST_PAGES} pages")]
    TooMany,
    /// A line that is no page's, by its number from one.
    #[error("line {0} of the draft's index is no page's")]
    Line(usize),
}

/// The pages of the index `input`.
///
/// # Errors
///
/// [`Error`] as named: an index is taken whole or not at all.
pub fn read(input: &[u8]) -> Result<Vec<Entry>, Error> {
    if input.len() > LONGEST {
        return Err(Error::TooLong);
    }
    let text = std::str::from_utf8(input).map_err(|_| Error::NotText)?;
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err(Error::Header);
    }
    let mut entries: Vec<Entry> = Vec::new();
    for (number, line) in lines.enumerate() {
        if entries.len() == MOST_PAGES {
            return Err(Error::TooMany);
        }
        // A file named twice would be read twice: each page has its own.
        let read = entry(line)
            .filter(|read| entries.iter().all(|entry| entry.file != read.file))
            .ok_or(Error::Line(number + 2))?;
        entries.push(read);
    }
    Ok(entries)
}

/// The page `line` names, if it names one: its file's extension the one
/// its media type is kept with.
fn entry(line: &str) -> Option<Entry> {
    let mut words = line.split(' ');
    if words.next()? != "page" {
        return None;
    }
    let (file, media) = (words.next()?, words.next()?);
    let (resolution, rotation) = (words.next()?, words.next()?);
    let rest: Vec<&str> = words.collect();
    let rotation = match rotation {
        "0" => Rotation::Upright,
        "90" => Rotation::Right,
        "180" => Rotation::Half,
        "270" => Rotation::Left,
        _ => return None,
    };
    let crop = match rest.as_slice() {
        [] => None,
        ["crop", paper, x, y, width, height] => Some(Crop {
            paper: match *paper {
                "custom" => None,
                word => Some(PaperSize::of(word)?),
            },
            rectangle: Rectangle {
                x: number(x)?,
                y: number(y)?,
                width: number(width)?,
                height: number(height)?,
            },
        }),
        _ => return None,
    };
    Format::of(media)?;
    let resolution = number(resolution).filter(|resolution| *resolution > 0)?;
    let kept_as = file_name(0, media);
    let fitting = is_page_file(file) && file.rsplit('.').next() == kept_as.rsplit('.').next();
    fitting.then(|| Entry {
        file: file.to_owned(),
        media: media.to_owned(),
        resolution,
        rotation,
        crop,
    })
}

/// A whole number of 32 bits, written without a sign or a leading nought.
fn number(word: &str) -> Option<u32> {
    if word.len() > 1 && word.starts_with('0') || word.starts_with('+') {
        return None;
    }
    word.parse().ok()
}
