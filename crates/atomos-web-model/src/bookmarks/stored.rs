// SPDX-License-Identifier: Apache-2.0

//! The bookmarks' file, `atomos-web-bookmarks`: the tags in their order
//! and the bookmarks in theirs, written whole by replacement.
//!
//! A tag is written as its name, the favourites as `true`, so that no name
//! a person gives can be taken for GNOME Web's own tag. The reader holds
//! the file to what the bookmarks keep true -- the favourites first among
//! the tags and every tag once, one bookmark an address, each of its tags
//! one of the list's and in its order, no more bookmarks than are kept --
//! and refuses one that breaks it, naming where.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use atomos_cbor::Value;

use super::{Bookmark, Bookmarks, MOST_BOOKMARKS, MOST_TAGS, Tag};
use crate::stored::{
    Error, Fields, Format, address_of, address_value, map, moment_of, moment_value, text_value,
};

/// The format: its name, and at most 1 GiB.
const FORMAT: Format = Format {
    magic: b"atomos-web-bookmarks\n",
    most: 1024 * 1024 * 1024,
};

/// A tag as a value.
fn tag_value(tag: &Tag) -> Value {
    match tag {
        Tag::Favourites => Value::Bool(true),
        Tag::Named(name) => text_value(name),
    }
}

/// The tag at `place`.
fn tag_of(value: &Value, place: &str) -> Result<Tag, Error> {
    match value {
        Value::Bool(true) => Ok(Tag::Favourites),
        Value::Text(name) => Tag::named(name).map_err(|_| Error::malformed(place, "a tag's name")),
        _ => Err(Error::malformed(place, "a tag's name or true")),
    }
}

impl Bookmarks {
    /// The bookmarks `bytes` hold.
    ///
    /// # Errors
    ///
    /// Where they are no bookmarks' file, or one that breaks what the
    /// bookmarks keep true.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let value = FORMAT.read(bytes)?;
        let fields = Fields::of(&value, "bookmarks")?;
        let tags = fields
            .array("tags")?
            .iter()
            .enumerate()
            .map(|(index, tag)| tag_of(tag, &format!("bookmarks.tags[{index}]")))
            .collect::<Result<Vec<_>, _>>()?;
        if tags.first() != Some(&Tag::Favourites) {
            return Err(Error::malformed("bookmarks.tags", "the favourites first"));
        }
        if tags.len() > MOST_TAGS {
            return Err(Error::malformed("bookmarks.tags", "at most 1000 tags"));
        }
        let mut positions = HashMap::with_capacity(tags.len());
        for (index, tag) in tags.iter().enumerate() {
            if positions.insert(tag.clone(), index).is_some() {
                return Err(Error::malformed("bookmarks.tags", "each tag once"));
            }
        }
        let listed = fields.array("bookmarks")?;
        if listed.len() > MOST_BOOKMARKS {
            return Err(Error::malformed(
                "bookmarks.bookmarks",
                "at most 100000 bookmarks",
            ));
        }
        let mut bookmarks = Self {
            list: Vec::with_capacity(listed.len()),
            addresses: HashSet::with_capacity(listed.len()),
            tags,
            places: HashMap::new(),
        };
        for (index, value) in listed.iter().enumerate() {
            let place = format!("bookmarks.bookmarks[{index}]");
            let bookmark = bookmark_of(value, &place, &positions)?;
            if !bookmarks
                .addresses
                .insert(bookmark.address.text().to_owned())
            {
                return Err(Error::malformed(
                    format!("{place}.address"),
                    "an address bookmarked once",
                ));
            }
            bookmarks.list.push(bookmark);
        }
        bookmarks.places = positions;
        Ok(bookmarks)
    }

    /// The bytes of the bookmarks' file.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        FORMAT.written(&map([
            (
                "bookmarks",
                Value::Array(
                    self.list
                        .iter()
                        .map(|bookmark| {
                            map([
                                ("added", moment_value(bookmark.added)),
                                ("address", address_value(&bookmark.address)),
                                (
                                    "tags",
                                    Value::Array(bookmark.tags.iter().map(tag_value).collect()),
                                ),
                                ("title", text_value(&bookmark.title)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "tags",
                Value::Array(self.tags.iter().map(tag_value).collect()),
            ),
        ]))
    }

    /// The bookmarks the file at `path` holds; none, and the favourites
    /// alone among the tags, where there is no file.
    ///
    /// # Errors
    ///
    /// Where the file cannot be read, or is no bookmarks' file.
    pub fn open(path: &Path) -> Result<Self, Error> {
        FORMAT
            .contents(path)?
            .map_or_else(|| Ok(Self::new()), |bytes| Self::read(&bytes))
    }

    /// The bookmarks written to the file at `path`, replacing it whole.
    ///
    /// # Errors
    ///
    /// Where they cannot be written, or would be larger than their file
    /// may be ([`Error::TooLarge`]); the file is then as it was.
    pub fn write(&self, path: &Path) -> Result<(), Error> {
        FORMAT.replace(path, &self.written())
    }
}

/// The bookmark at `place`, its tags held to the tags' `positions`.
fn bookmark_of(
    value: &Value,
    place: &str,
    positions: &HashMap<Tag, usize>,
) -> Result<Bookmark, Error> {
    let fields = Fields::of(value, place)?;
    let own = fields
        .array("tags")?
        .iter()
        .enumerate()
        .map(|(index, tag)| tag_of(tag, &format!("{place}.tags[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    let positions = own
        .iter()
        .map(|tag| positions.get(tag).copied())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| Error::malformed(format!("{place}.tags"), "tags of the list"))?;
    if positions.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(Error::malformed(
            format!("{place}.tags"),
            "each tag once, in the list's order",
        ));
    }
    Ok(Bookmark {
        address: address_of(fields.get("address")?, &format!("{place}.address"))?,
        title: fields.text("title")?.to_owned(),
        added: moment_of(fields.get("added")?, &format!("{place}.added"))?,
        tags: own,
    })
}
