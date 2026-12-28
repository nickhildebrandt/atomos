// SPDX-License-Identifier: Apache-2.0

//! The Netscape bookmark file format: the HTML every browser exports its
//! bookmarks in and imports them from -- Firefox, Chromium, Safari, GNOME
//! Web -- read and written.
//!
//! **The format** has no specification of its own; Microsoft's description
//! of it ("Netscape Bookmark File Format", for Internet Explorer) and what
//! the browsers write are the reference. A file begins with the doctype
//! `<!DOCTYPE NETSCAPE-Bookmark-file-1>`; a list (`<DL>`) holds entries
//! (`<DT>`), each a folder -- its name in an `<H3>`, its own list after it
//! -- or a bookmark, an `<A>` whose `HREF` is the address, `ADD_DATE` the
//! seconds since the epoch it was added at, `TAGS` its tags separated by
//! commas (Firefox's), and whose text is its title. The markup is HTML's,
//! not XML's: `<DT>` and `<p>` are never closed, names are in any case,
//! and a value may stand unquoted.
//!
//! **What is read.** A bookmark's tags are those its `TAGS` names and the
//! name of the folder it stands in, as GNOME Web imports a folder: as a
//! tag. A bookmark of an address read before adds its tags to the first,
//! whose title and time stay. A comment, a declaration and every element
//! but those above are passed over; text outside a folder's name and a
//! bookmark's title too. HTML's character references are read in values
//! and text -- the five of XML (`&amp;`, `&lt;`, `&gt;`, `&quot;`,
//! `&apos;`), `&nbsp;`, and any by its number; another named one stays as
//! it is written, a limit of this reader beside HTML's two thousand names,
//! none of which a browser writes into this file. A time beyond what a
//! moment holds -- GNOME Web writes its microseconds where the format has
//! seconds -- is read as no time.
//!
//! **What is refused:** a file that is not UTF-8, one that does not begin
//! with the doctype (after a byte-order mark and white space), one larger
//! than [`LARGEST`], one with more than [`MOST_BOOKMARKS`] bookmarks, a
//! bookmark with more tags than the bookmarks keep ([`MOST_TAGS`]), folders
//! whose names, given to each bookmark in them, come to more than
//! [`LARGEST`] bytes, folders nested deeper than [`DEEPEST`], and a tag
//! that is never closed.
//!
//! An address is read as the text it is: the engine makes it canonical, or
//! refuses it, before it is bookmarked ([`crate::address`]).
//!
//! **What is written**: the doctype, the declaration of UTF-8, one list
//! of every bookmark with its address, time and tags -- the favourites
//! under the word the caller gives for them -- as Firefox writes `TAGS`, in
//! the bookmarks' order. A tag whose name holds a comma is read back as
//! two: `TAGS` has no way to write one, a limit of the format.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use super::{Bookmarks, MOST_TAGS, Tag};
use crate::import::Bookmark;
use crate::moment::Moment;

/// The doctype a file begins with.
pub const DOCTYPE: &str = "<!DOCTYPE NETSCAPE-Bookmark-file-1>";

/// The largest file read: 64 MiB.
pub const LARGEST: usize = 64 * 1024 * 1024;

/// The most bookmarks a file may hold.
pub const MOST_BOOKMARKS: usize = super::MOST_BOOKMARKS;

/// The deepest folders nest.
pub const DEEPEST: usize = 64;

/// Why bytes are no Netscape bookmark file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Larger than is read.
    #[error("the file is {0} bytes long, more than the {LARGEST} read")]
    TooLarge(usize),
    /// Not UTF-8.
    #[error("the file is not UTF-8 at byte {0}")]
    Encoding(usize),
    /// No doctype first.
    #[error("the file does not begin with {DOCTYPE}")]
    Doctype,
    /// A tag never closed.
    #[error("the tag at byte {0} is never closed")]
    Unclosed(usize),
    /// Folders nested too deep.
    #[error("folders are nested more than {DEEPEST} deep at byte {0}")]
    TooDeep(usize),
    /// Too many bookmarks.
    #[error("more than {MOST_BOOKMARKS} bookmarks")]
    TooMany,
    /// A bookmark with too many tags.
    #[error("a bookmark with more than {MOST_TAGS} tags")]
    TooManyTags,
    /// Folders' names given to their bookmarks longer together than a file
    /// is read.
    #[error("the folders' names given to their bookmarks come to more than {LARGEST} bytes")]
    FolderNames,
}

/// What the reader is reading the text of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Nothing whose text is kept.
    Nothing,
    /// A folder's name.
    Folder,
    /// A bookmark's title: the index of the bookmark among those read, or
    /// none for one whose address was read before.
    Title(Option<usize>),
}

/// The bookmarks a Netscape bookmark file's `input` holds, in its order.
///
/// # Errors
///
/// Where the input is no such file, or is larger, more numerous or deeper
/// than is read.
pub fn read(input: &[u8]) -> Result<Vec<Bookmark>, Error> {
    if input.len() > LARGEST {
        return Err(Error::TooLarge(input.len()));
    }
    let text = std::str::from_utf8(input).map_err(|error| Error::Encoding(error.valid_up_to()))?;
    let start = text.strip_prefix('\u{feff}').unwrap_or(text).trim_start();
    if !start
        .get(..DOCTYPE.len())
        .is_some_and(|first| first.eq_ignore_ascii_case(DOCTYPE))
    {
        return Err(Error::Doctype);
    }
    let offset = text.len() - start.len() + DOCTYPE.len();
    let mut reader = Reader {
        bookmarks: Vec::new(),
        addresses: HashMap::new(),
        tag_sets: Vec::new(),
        given: 0,
        folders: Vec::new(),
        named: None,
        reading: Reading::Nothing,
        text: String::new(),
    };
    let mut at = offset;
    while at < text.len() {
        let rest = &text[at..];
        let Some(open) = rest.find('<') else {
            break;
        };
        // Text is kept only while a name or a title is read: what stands
        // elsewhere is passed over, and read once.
        if reader.reading != Reading::Nothing {
            reader.text.push_str(&rest[..open]);
        }
        at += open;
        at = reader.markup(text, at)?;
    }
    Ok(reader.bookmarks)
}

/// The reader's state.
struct Reader {
    /// The bookmarks read.
    bookmarks: Vec<Bookmark>,
    /// Each one's index, by its address.
    addresses: HashMap<String, usize>,
    /// Each one's tags, as a set, in the bookmarks' order.
    tag_sets: Vec<HashSet<String>>,
    /// The bytes of the folders' names given to the bookmarks so far.
    given: usize,
    /// The folders the reader is in, innermost last: each its name, none
    /// for a list that follows no name.
    folders: Vec<Option<String>>,
    /// The name of the folder whose list comes next.
    named: Option<String>,
    /// What the text is read for.
    reading: Reading,
    /// The text read since the last tag.
    text: String,
}

impl Reader {
    /// The markup at `at` -- a comment, a declaration or a tag -- read, and
    /// the byte after it.
    fn markup(&mut self, text: &str, at: usize) -> Result<usize, Error> {
        let rest = &text[at..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            let end = comment.find("-->").ok_or(Error::Unclosed(at))?;
            return Ok(at + 4 + end + 3);
        }
        let end = closing(rest).ok_or(Error::Unclosed(at))?;
        let inside = &rest[1..end];
        if !inside.starts_with('!') && !inside.starts_with('?') {
            self.tag(inside, at)?;
        }
        Ok(at + end + 1)
    }

    /// The tag `inside` its angle brackets, at `at`, read.
    fn tag(&mut self, inside: &str, at: usize) -> Result<(), Error> {
        let (closing, inside) = inside
            .strip_prefix('/')
            .map_or((false, inside), |rest| (true, rest));
        let name_end = inside
            .find(|character: char| !character.is_ascii_alphanumeric())
            .unwrap_or(inside.len());
        let name = inside[..name_end].to_ascii_uppercase();
        match (closing, name.as_str()) {
            (false, "H3") => self.begin(Reading::Folder),
            (true, "H3") => {
                if self.reading == Reading::Folder {
                    self.named = Some(unescaped(self.text.trim()));
                }
                self.begin(Reading::Nothing);
            }
            (false, "DL") => {
                if self.folders.len() >= DEEPEST {
                    return Err(Error::TooDeep(at));
                }
                self.folders.push(self.named.take());
            }
            (true, "DL") => {
                self.folders.pop();
            }
            (false, "A") => {
                let attributes = attributes(&inside[name_end..]);
                let reading = match attributes.iter().find(|(name, _)| name == "HREF") {
                    Some((_, address)) => Reading::Title(self.bookmark(address, &attributes)?),
                    None => Reading::Nothing,
                };
                self.begin(reading);
            }
            (true, "A") => {
                if let Reading::Title(Some(index)) = self.reading {
                    let title = unescaped(self.text.trim());
                    self.bookmarks[index].title = (!title.is_empty()).then_some(title);
                }
                self.begin(Reading::Nothing);
            }
            _ => {}
        }
        Ok(())
    }

    /// Text read from here on for `reading`.
    fn begin(&mut self, reading: Reading) {
        self.reading = reading;
        self.text.clear();
    }

    /// The bookmark of `address` with `attributes` read: its index, none
    /// where its address was read before and it only added its tags.
    fn bookmark(
        &mut self,
        address: &str,
        attributes: &[(String, String)],
    ) -> Result<Option<usize>, Error> {
        let mut tags: Vec<String> = attributes
            .iter()
            .find(|(name, _)| name == "TAGS")
            .map_or_else(Vec::new, |(_, tags)| {
                tags.split(',')
                    .map(str::trim)
                    .filter(|tag| !tag.is_empty())
                    .map(str::to_owned)
                    .collect()
            });
        if let Some(Some(folder)) = self.folders.last() {
            // A folder's name is read once and given to each bookmark in
            // it: the names given are held to the file's largest length.
            self.given = self
                .given
                .checked_add(folder.len())
                .filter(|&given| given <= LARGEST)
                .ok_or(Error::FolderNames)?;
            tags.push(folder.clone());
        }
        if let Some(&index) = self.addresses.get(address) {
            merged(
                &mut self.bookmarks[index].tags,
                &mut self.tag_sets[index],
                tags,
            )?;
            return Ok(None);
        }
        if self.bookmarks.len() >= MOST_BOOKMARKS {
            return Err(Error::TooMany);
        }
        let mut unique = Vec::new();
        let mut set = HashSet::new();
        merged(&mut unique, &mut set, tags)?;
        let added = attributes
            .iter()
            .find(|(name, _)| name == "ADD_DATE")
            .and_then(|(_, seconds)| seconds.trim().parse::<i64>().ok())
            .and_then(Moment::from_seconds);
        self.addresses
            .insert(address.to_owned(), self.bookmarks.len());
        self.bookmarks.push(Bookmark {
            address: address.to_owned(),
            title: None,
            tags: unique,
            added,
        });
        self.tag_sets.push(set);
        Ok(Some(self.bookmarks.len() - 1))
    }
}

/// `tags` added to a bookmark's `kept` tags, those `set` -- what it holds
/// -- does not hold yet.
fn merged(
    kept: &mut Vec<String>,
    set: &mut HashSet<String>,
    tags: Vec<String>,
) -> Result<(), Error> {
    for tag in tags {
        if !set.contains(&tag) {
            if kept.len() == MOST_TAGS {
                return Err(Error::TooManyTags);
            }
            set.insert(tag.clone());
            kept.push(tag);
        }
    }
    Ok(())
}

/// Where the tag `rest` begins with ends: its `>`, outside a quoted value.
fn closing(rest: &str) -> Option<usize> {
    let mut quote = None;
    for (index, character) in rest.char_indices().skip(1) {
        match (quote, character) {
            (None, '"' | '\'') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            (None, '>') => return Some(index),
            _ => {}
        }
    }
    None
}

/// The attributes after a tag's name: each its name in upper case and its
/// value read, empty where it has none.
fn attributes(text: &str) -> Vec<(String, String)> {
    let mut attributes = Vec::new();
    let mut rest =
        text.trim_start_matches(|character: char| character.is_whitespace() || character == '/');
    while !rest.is_empty() {
        let name_end = rest
            .find(|character: char| character.is_whitespace() || matches!(character, '=' | '/'))
            .unwrap_or(rest.len());
        let name = rest[..name_end].to_ascii_uppercase();
        rest = rest[name_end..].trim_start();
        let value = if let Some(after) = rest.strip_prefix('=') {
            let after = after.trim_start();
            let (value, remaining) = if let Some(quote @ ('"' | '\'')) = after.chars().next() {
                let inner = &after[1..];
                let end = inner.find(quote).unwrap_or(inner.len());
                (&inner[..end], inner.get(end + 1..).unwrap_or(""))
            } else {
                let end = after.find(char::is_whitespace).unwrap_or(after.len());
                (&after[..end], &after[end..])
            };
            rest = remaining;
            unescaped(value)
        } else {
            String::new()
        };
        if !name.is_empty() {
            attributes.push((name, value));
        }
        rest = rest
            .trim_start_matches(|character: char| character.is_whitespace() || character == '/');
    }
    attributes
}

/// `text` with its character references read: XML's five, `&nbsp;`, and
/// any by its number; another stays as it is written.
fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        // A reference's name is at most ten characters: its `;` is looked
        // for that far alone, so that a text of many `&` is read once.
        let end = after.bytes().take(11).position(|byte| byte == b';');
        let read = end.and_then(|end| reference(&after[..end]).map(|character| (character, end)));
        if let Some((character, end)) = read {
            out.push(character);
            rest = &after[end + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// The character a reference's `name` -- what stands between its `&` and
/// its `;` -- reads as.
fn reference(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{a0}'),
        _ => {
            let number = name.strip_prefix('#')?;
            let value = match number.strip_prefix(['x', 'X']) {
                Some(hexadecimal) => u32::from_str_radix(hexadecimal, 16).ok()?,
                None => number.parse::<u32>().ok()?,
            };
            char::from_u32(value).filter(|character| *character != '\0')
        }
    }
}

/// `text` escaped for an attribute's value or an element's text: markup's
/// four characters and the apostrophe as their references, and every space
/// a reader would change or drop -- white space but a space between two
/// other characters -- by its number, so that it reads back as itself.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let last = text.chars().count().saturating_sub(1);
    for (index, character) in text.chars().enumerate() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            ' ' if index != 0 && index != last => out.push(' '),
            other if other.is_whitespace() || other.is_control() => {
                out.push_str("&#");
                out.push_str(&u32::from(other).to_string());
                out.push(';');
            }
            other => out.push(other),
        }
    }
    out
}

/// The Netscape bookmark file of `bookmarks`, the favourites tagged with
/// the word `favourites`.
#[must_use]
pub fn written(bookmarks: &Bookmarks, favourites: &str) -> String {
    let mut out = String::new();
    out.push_str(DOCTYPE);
    out.push_str(
        "\n<!-- This is an automatically generated file.\n     It will be read and overwritten.\n     DO NOT EDIT! -->\n\
         <META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n\
         <TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n",
    );
    for bookmark in bookmarks.bookmarks() {
        let tags: Vec<String> = bookmark
            .tags()
            .iter()
            .map(|tag| match tag {
                Tag::Favourites => favourites.to_owned(),
                Tag::Named(name) => name.clone(),
            })
            .collect();
        // Writing to a string cannot fail.
        let _ = writeln!(
            out,
            "    <DT><A HREF=\"{}\" ADD_DATE=\"{}\" TAGS=\"{}\">{}</A>",
            escaped(bookmark.address().text()),
            bookmark.added().seconds(),
            escaped(&tags.join(",")),
            escaped(bookmark.title()),
        );
    }
    out.push_str("</DL><p>\n");
    out
}

#[cfg(test)]
mod tests;
