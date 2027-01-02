// SPDX-License-Identifier: Apache-2.0

//! Bookmarks, as GNOME Web has them: one for an address, with its title,
//! the time it was added and its tags; the tags a list of their own, which
//! the person orders, a tag standing with no bookmark until it is deleted.
//! GNOME Web's own tag, the favourites, is always there and first
//! ([`Tag::Favourites`]); its word is the surface's to translate.
//!
//! Kept in one file, `atomos-web-bookmarks`, written whole by replacement
//! as it changes ([`Bookmarks::write`]); exported and imported in the
//! Netscape bookmark file format every browser reads and writes
//! ([`netscape`]); imported from GNOME Web's own file by
//! [`crate::import::gnome_web`].

pub mod netscape;
mod stored;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::address::Address;
use crate::moment::Moment;

/// The longest a tag's name is, in characters.
pub const LONGEST_TAG: usize = 256;

/// The most bookmarks kept: far beyond a person's, short of a file a
/// reader could not hold.
pub const MOST_BOOKMARKS: usize = 100_000;

/// The most tags kept, the favourites among them.
pub const MOST_TAGS: usize = 1000;

/// A tag.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tag {
    /// The favourites, GNOME Web's own tag: always there, and first.
    Favourites,
    /// A tag the person named.
    Named(String),
}

impl Tag {
    /// The tag named `name`, held to a name's form: not empty, no longer
    /// than [`LONGEST_TAG`] characters, no control character, and no space
    /// at either end.
    ///
    /// # Errors
    ///
    /// Where the name is not of that form.
    pub fn named(name: &str) -> Result<Self, Error> {
        let refused = || Error::TagName(name.to_owned());
        if name.is_empty()
            || name.trim() != name
            || name.chars().count() > LONGEST_TAG
            || name.chars().any(char::is_control)
        {
            return Err(refused());
        }
        Ok(Self::Named(name.to_owned()))
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Favourites => f.write_str("the favourites"),
            Self::Named(name) => f.write_str(name),
        }
    }
}

/// A bookmark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bookmark {
    /// Its address.
    address: Address,
    /// Its title.
    title: String,
    /// When it was added.
    added: Moment,
    /// Its tags, in the order of the tags' list.
    tags: Vec<Tag>,
}

impl Bookmark {
    /// Its address.
    #[must_use]
    pub const fn address(&self) -> &Address {
        &self.address
    }

    /// Its title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// When it was added.
    #[must_use]
    pub const fn added(&self) -> Moment {
        self.added
    }

    /// Its tags, in the order of the tags' list.
    #[must_use]
    pub fn tags(&self) -> &[Tag] {
        &self.tags
    }

    /// Whether it has `tag`.
    #[must_use]
    pub fn has(&self, tag: &Tag) -> bool {
        self.tags.contains(tag)
    }
}

atomos_error::error! {
    /// Why a change to the bookmarks was refused. An address and a tag's name
    /// are a person's content: each is kept as a field its text does not say
    /// (decision 0122).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A bookmark of the address is there already.
        Present(String),
        /// No bookmark of the address is there.
        Absent(String),
        /// A tag's name not of a name's form.
        TagName(String),
        /// No such tag.
        NoTag(Tag),
        /// The favourites renamed or deleted.
        Favourites,
        /// More bookmarks than are kept.
        TooMany,
        /// More tags than are kept.
        TooManyTags,
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Present(..) => formatter.write_str("the address is bookmarked already"),
            Self::Absent(..) => formatter.write_str("the address is not bookmarked"),
            Self::TagName(..) => formatter.write_str("the tag's name is empty, longer than 256 characters, or holds a control character or a space at an end"),
            Self::NoTag(..) => formatter.write_str("there is no tag of that name"),
            Self::Favourites => formatter.write_str("the favourites cannot be renamed or deleted"),
            Self::TooMany => write!(formatter, "more than {MOST_BOOKMARKS} bookmarks"),
            Self::TooManyTags => write!(formatter, "more than {MOST_TAGS} tags"),
        }
    }
}

/// The bookmarks and the tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bookmarks {
    /// The bookmarks, in the person's order.
    list: Vec<Bookmark>,
    /// Their addresses' texts, so that a bookmark is added in a time that
    /// grows with the logarithm of the bookmarks, not with them.
    addresses: BTreeSet<String>,
    /// The tags, the favourites first, then in the person's order.
    tags: Vec<Tag>,
    /// Each tag's place among them, so that a tag is found in a time that
    /// grows with the logarithm of the tags, not with them.
    places: BTreeMap<Tag, usize>,
}

impl Default for Bookmarks {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            addresses: BTreeSet::new(),
            tags: vec![Tag::Favourites],
            places: BTreeMap::from([(Tag::Favourites, 0)]),
        }
    }
}

impl Bookmarks {
    /// No bookmark, and the favourites alone among the tags.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The bookmarks, in the person's order.
    #[must_use]
    pub fn bookmarks(&self) -> &[Bookmark] {
        &self.list
    }

    /// The tags, the favourites first.
    #[must_use]
    pub fn tags(&self) -> &[Tag] {
        &self.tags
    }

    /// The bookmark of `address`, if there is one.
    #[must_use]
    pub fn find(&self, address: &str) -> Option<&Bookmark> {
        self.list
            .iter()
            .find(|bookmark| bookmark.address.text() == address)
    }

    /// The bookmarks with `tag`, in the person's order.
    pub fn tagged<'a>(&'a self, tag: &'a Tag) -> impl Iterator<Item = &'a Bookmark> {
        self.list.iter().filter(move |bookmark| bookmark.has(tag))
    }

    /// The index of the bookmark of `address`.
    fn index(&self, address: &str) -> Result<usize, Error> {
        self.list
            .iter()
            .position(|bookmark| bookmark.address.text() == address)
            .ok_or_else(|| Error::Absent(address.to_owned()))
    }

    /// A bookmark of `address` titled `title`, added at `now`, last.
    ///
    /// # Errors
    ///
    /// Where the address is bookmarked already, or the bookmarks are full.
    pub fn add(&mut self, address: Address, title: &str, now: Moment) -> Result<(), Error> {
        if self.addresses.contains(address.text()) {
            return Err(Error::Present(address.text().to_owned()));
        }
        if self.list.len() >= MOST_BOOKMARKS {
            return Err(Error::TooMany);
        }
        self.addresses.insert(address.text().to_owned());
        self.list.push(Bookmark {
            address,
            title: title.to_owned(),
            added: now,
            tags: Vec::new(),
        });
        Ok(())
    }

    /// The bookmark of `address` taken away. Whether there was one.
    pub fn remove(&mut self, address: &str) -> bool {
        if !self.addresses.remove(address) {
            return false;
        }
        self.list
            .retain(|bookmark| bookmark.address.text() != address);
        true
    }

    /// The bookmark of `address` titled `title`.
    ///
    /// # Errors
    ///
    /// Where there is none.
    pub fn retitle(&mut self, address: &str, title: &str) -> Result<(), Error> {
        let index = self.index(address)?;
        title.clone_into(&mut self.list[index].title);
        Ok(())
    }

    /// The bookmark of `address` given the address `to`.
    ///
    /// # Errors
    ///
    /// Where there is none, or `to` is bookmarked already.
    pub fn readdress(&mut self, address: &str, to: Address) -> Result<(), Error> {
        let index = self.index(address)?;
        if address != to.text() && self.addresses.contains(to.text()) {
            return Err(Error::Present(to.text().to_owned()));
        }
        self.addresses.remove(address);
        self.addresses.insert(to.text().to_owned());
        self.list[index].address = to;
        Ok(())
    }

    /// The bookmark at `address` moved to `index` among the bookmarks, or
    /// last where `index` is beyond them.
    ///
    /// # Errors
    ///
    /// Where there is none.
    pub fn move_to(&mut self, address: &str, index: usize) -> Result<(), Error> {
        let from = self.index(address)?;
        let moving = self.list.remove(from);
        let place = index.min(self.list.len());
        self.list.insert(place, moving);
        Ok(())
    }

    /// `tag` among the tags, last, where it is not yet.
    ///
    /// # Errors
    ///
    /// Where it is not, and the tags are full.
    pub fn create_tag(&mut self, tag: Tag) -> Result<(), Error> {
        if !self.places.contains_key(&tag) {
            if self.tags.len() >= MOST_TAGS {
                return Err(Error::TooManyTags);
            }
            self.places.insert(tag.clone(), self.tags.len());
            self.tags.push(tag);
        }
        Ok(())
    }

    /// The bookmark of `address` given `tag`, which is made where it is
    /// not yet there.
    ///
    /// # Errors
    ///
    /// Where there is no bookmark of the address, or `tag` is not yet
    /// there and the tags are full.
    pub fn tag(&mut self, address: &str, tag: Tag) -> Result<(), Error> {
        let index = self.index(address)?;
        self.create_tag(tag.clone())?;
        if !self.list[index].tags.contains(&tag) {
            self.list[index].tags.push(tag);
            self.order_tags(index);
        }
        Ok(())
    }

    /// The bookmark of `address` without `tag`.
    ///
    /// # Errors
    ///
    /// Where there is no bookmark of the address.
    pub fn untag(&mut self, address: &str, tag: &Tag) -> Result<(), Error> {
        let index = self.index(address)?;
        self.list[index].tags.retain(|kept| kept != tag);
        Ok(())
    }

    /// `tag` taken away, and from every bookmark.
    ///
    /// # Errors
    ///
    /// Where it is the favourites, or there is no such tag.
    pub fn delete_tag(&mut self, tag: &Tag) -> Result<(), Error> {
        if *tag == Tag::Favourites {
            return Err(Error::Favourites);
        }
        let place = self
            .tags
            .iter()
            .position(|kept| kept == tag)
            .ok_or_else(|| Error::NoTag(tag.clone()))?;
        self.tags.remove(place);
        self.placed();
        for bookmark in &mut self.list {
            bookmark.tags.retain(|kept| kept != tag);
        }
        Ok(())
    }

    /// `tag` given the name of `to`: where `to` is a tag already, the two
    /// become one, in `to`'s place.
    ///
    /// # Errors
    ///
    /// Where either is the favourites, or there is no tag `tag`.
    pub fn rename_tag(&mut self, tag: &Tag, to: &Tag) -> Result<(), Error> {
        if *tag == Tag::Favourites || *to == Tag::Favourites {
            return Err(Error::Favourites);
        }
        let place = self
            .tags
            .iter()
            .position(|kept| kept == tag)
            .ok_or_else(|| Error::NoTag(tag.clone()))?;
        if tag == to {
            // Its own name again: nothing to merge, nothing to change.
            return Ok(());
        }
        if self.places.contains_key(to) {
            self.tags.remove(place);
        } else {
            self.tags[place] = to.clone();
        }
        self.placed();
        for index in 0..self.list.len() {
            let tags = &mut self.list[index].tags;
            if let Some(at) = tags.iter().position(|kept| kept == tag) {
                tags.remove(at);
                if !tags.contains(to) {
                    tags.push(to.clone());
                }
                self.order_tags(index);
            }
        }
        Ok(())
    }

    /// `tag` moved to `index` among the tags, never before the favourites.
    ///
    /// # Errors
    ///
    /// Where it is the favourites, or there is no such tag.
    pub fn move_tag(&mut self, tag: &Tag, index: usize) -> Result<(), Error> {
        if *tag == Tag::Favourites {
            return Err(Error::Favourites);
        }
        let place = self
            .tags
            .iter()
            .position(|kept| kept == tag)
            .ok_or_else(|| Error::NoTag(tag.clone()))?;
        let moving = self.tags.remove(place);
        self.tags.insert(index.clamp(1, self.tags.len()), moving);
        self.placed();
        for bookmark in 0..self.list.len() {
            self.order_tags(bookmark);
        }
        Ok(())
    }

    /// The tags of the bookmark at `index` put in the tags' list's order.
    fn order_tags(&mut self, index: usize) {
        let places = &self.places;
        self.list[index]
            .tags
            .sort_by_key(|tag| places.get(tag).copied());
    }

    /// Each tag's place made again from the tags' list, after it changed
    /// other than at its end.
    fn placed(&mut self) {
        self.places = self
            .tags
            .iter()
            .enumerate()
            .map(|(place, tag)| (tag.clone(), place))
            .collect();
    }

    /// A bookmark another browser kept, added where its address is not
    /// bookmarked yet, with its tags -- each made where it is not there --
    /// and its time, `now` where it had none; a tag named `favourites` is
    /// the favourites. None where the address was bookmarked already, which
    /// is left as it is.
    ///
    /// # Errors
    ///
    /// Where the bookmarks are full.
    pub fn add_imported(
        &mut self,
        address: Address,
        imported: &crate::import::Bookmark,
        favourites: &str,
        now: Moment,
    ) -> Result<Option<Taken>, Error> {
        if self.addresses.contains(address.text()) {
            return Ok(None);
        }
        let text = address.text().to_owned();
        let title = imported.title.as_deref().unwrap_or(&text).to_owned();
        self.add(address, &title, imported.added.unwrap_or(now))?;
        // Each name looked up once among the tags' places: an import is
        // bounded by its names, never by them times the tags.
        let mut own = BTreeMap::new();
        let mut taken = Taken::default();
        for name in &imported.tags {
            let tag = if name == favourites {
                Ok(Tag::Favourites)
            } else {
                Tag::named(name)
            };
            let Ok(tag) = tag else {
                taken.refused_tags.push(name.clone());
                continue;
            };
            let place = if let Some(&place) = self.places.get(&tag) {
                place
            } else if self.tags.len() < MOST_TAGS {
                self.places.insert(tag.clone(), self.tags.len());
                self.tags.push(tag.clone());
                self.tags.len() - 1
            } else {
                taken.refused_tags.push(name.clone());
                continue;
            };
            own.insert(tag, place);
        }
        let mut own: Vec<(Tag, usize)> = own.into_iter().collect();
        own.sort_unstable_by_key(|&(_, place)| place);
        // The bookmark added last.
        let last = self.list.len() - 1;
        self.list[last].tags = own.into_iter().map(|(tag, _)| tag).collect();
        Ok(Some(taken))
    }
}

/// A bookmark taken from another browser, and what of it was not.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Taken {
    /// The names of its tags no tag here can have ([`Tag::named`]), or
    /// that would be one more than [`MOST_TAGS`], which the bookmark is
    /// kept without.
    pub refused_tags: Vec<String>,
}

#[cfg(test)]
mod tests;
