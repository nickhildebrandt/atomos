// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/autosave-manager.vala`; ported to Rust, the pages kept as the
//! scanner sent them with a bounded index in place of raw decoded pixels and a key file.
//!
//! The draft's record: what was done to each page of the document kept
//! between runs until it is saved (rulebook R22.13; upstream's
//! `AutosaveManager`, `src/autosave-manager.vala`).
//!
//! The draft is kept in the one store of unsaved work (`atomos-drafts`): a
//! part labelled [`RECORD`] holds this record, and a part labelled
//! [`PAGE`] each page as the scanner sent it, in the document's order,
//! written once. The record is a few lines, one a page in the same order,
//! with what was done to it -- its media type, its resolution, its turn,
//! and its crop:
//!
//! ```text
//! atomos-document-scanner draft
//! page image/png 300 0
//! page image/jpeg 150 90 crop iso_a4_210x297mm 12 20 1240 1754
//! page image/jpeg 150 0 crop custom 0 0 600 800
//! ```
//!
//! Upstream kept every page's decoded pixels, a raw file a page, with a
//! key file of the pages' settings under `$XDG_CACHE_HOME/simple-scan/
//! autosaves`, and asked whether to open them again; the draft keeps what
//! the scanner sent -- a tenth of the pixels or less -- and is opened
//! without a question, as R22.13 asks. The record is a file any program of
//! the person's may have changed, so [`read`] bounds it: [`LONGEST`]
//! bytes, UTF-8, at most [`MOST_PAGES`] pages, each a media type the
//! document takes and every value in its range.

use std::fmt::Write as _;

use atomos_quantity_notation::paper::Paper;

use crate::page::{Crop, Page};
use crate::pixels::{Format, Rectangle, Rotation};

/// The first line of every draft's record.
pub const HEADER: &str = "atomos-document-scanner draft";

/// The label of the record's part in the draft.
pub const RECORD: &str = "record";

/// The label of a page's part in the draft.
pub const PAGE: &str = "page";

/// The most pages a draft holds.
pub const MOST_PAGES: usize = 1000;

/// The longest line [`write()`] writes, in bytes, with its line feed:
/// every number of ten digits and a crop of the person's own (89 bytes),
/// rounded up.
pub const LONGEST_LINE: usize = 96;

/// The longest record read, in bytes: the header and [`MOST_PAGES`] of the
/// longest lines, so that every record [`read`] takes is one [`write()`]
/// may write.
pub const LONGEST: usize = HEADER.len() + 1 + MOST_PAGES * LONGEST_LINE;

/// A page of a draft, as its record says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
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
    /// The entry of `page`.
    #[must_use]
    pub fn of(page: &Page) -> Self {
        Self {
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

/// The record of `entries`.
#[must_use]
pub fn write(entries: &[Entry]) -> String {
    let mut record = format!("{HEADER}\n");
    for entry in entries {
        let _ = write!(
            record,
            "page {} {} {}",
            entry.media,
            entry.resolution,
            entry.rotation.degrees()
        );
        if let Some(crop) = entry.crop {
            let rectangle = crop.rectangle;
            let _ = write!(
                record,
                " crop {} {} {} {} {}",
                crop.paper.map_or("custom", |paper| paper.name),
                rectangle.x,
                rectangle.y,
                rectangle.width,
                rectangle.height
            );
        }
        record.push('\n');
    }
    record
}

/// What makes a record no draft's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Longer than [`LONGEST`].
    #[error("the draft's record is longer than {LONGEST} bytes")]
    TooLong,
    /// Not UTF-8.
    #[error("the draft's record is not UTF-8")]
    NotText,
    /// Its first line is not [`HEADER`].
    #[error("the draft's record does not begin with its header")]
    Header,
    /// More pages than [`MOST_PAGES`].
    #[error("the draft names more than {MOST_PAGES} pages")]
    TooMany,
    /// A line that is no page's, by its number from one.
    #[error("line {0} of the draft's record is no page's")]
    Line(usize),
}

/// The pages of the record `input`.
///
/// # Errors
///
/// [`Error`] as named: a record is taken whole or not at all.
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
        let read = entry(line).ok_or(Error::Line(number + 2))?;
        entries.push(read);
    }
    Ok(entries)
}

/// The page `line` names, if it names one.
fn entry(line: &str) -> Option<Entry> {
    let mut words = line.split(' ');
    if words.next()? != "page" {
        return None;
    }
    let media = words.next()?;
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
                name => Some(Paper::named(name)?),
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
    Some(Entry {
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
