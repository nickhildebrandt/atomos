// SPDX-License-Identifier: Apache-2.0

//! GNOME Web's bookmarks file, `bookmarks.gvdb`, read: its tags and its
//! bookmarks (the profile's reading is [`super::open`]'s).

use super::Error;
use crate::import::{Bookmark, gvdb};
use crate::moment::Moment;

/// What GNOME Web's bookmarks file holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bookmarks {
    /// Every tag's name, those no bookmark has among them, by name.
    pub tags: Vec<String>,
    /// The bookmarks, in the order they were added.
    pub bookmarks: Vec<Bookmark>,
}

/// The tags and the bookmarks GNOME Web's bookmarks file `bytes` holds.
///
/// # Errors
///
/// Where they are no GVDB file, lack a table GNOME Web writes, or hold a
/// bookmark that is no `(xssxbas)`.
pub fn read(bytes: &[u8]) -> Result<Bookmarks, Error> {
    let root = gvdb::read(bytes).map_err(Error::Bookmarks)?;
    let tags = root
        .table("tags")
        .ok_or(Error::MissingTable("tags"))?
        .map_err(Error::Bookmarks)?;
    let tags = tags.names().into_iter().map(str::to_owned).collect();
    let table = root
        .table("bookmarks")
        .ok_or(Error::MissingTable("bookmarks"))?
        .map_err(Error::Bookmarks)?;
    let mut bookmarks = Vec::new();
    for address in table.names() {
        let Some(value) = table.value(address) else {
            continue;
        };
        let (content, kind) = value.map_err(Error::Bookmarks)?;
        if kind != "(xssxbas)" {
            return Err(Error::Bookmarks(gvdb::Error::Value("(xssxbas)")));
        }
        let record = gvdb::record(content, table.order()).map_err(Error::Bookmarks)?;
        bookmarks.push(Bookmark {
            address: address.to_owned(),
            title: (!record.title.is_empty()).then_some(record.title),
            tags: record.tags,
            added: Some(Moment::from_microseconds(record.added)),
        });
    }
    bookmarks.sort_by(|left, right| {
        left.added
            .cmp(&right.added)
            .then(left.address.cmp(&right.address))
    });
    Ok(Bookmarks { tags, bookmarks })
}
