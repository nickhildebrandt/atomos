// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/rs/map.rs`; the reserved id and the bound
//! on each side's ids are atomos's own.
//!
//! A client's objects by their ids: those the client made, from 1, and
//! those the server made, from [`SERVER_IDS`].
//!
//! Each side holds at most the ids its owner -- the compositor -- gives
//! the display for one client: the client names its ids, and a map of
//! slots grows to the highest it named, whatever it still holds, so the
//! bound is on the ids, never on the objects alone. A client's highest id
//! is the most ids it held at once, freed ones taken again first, as
//! libwayland's and wayland-rs' clients take them; the server takes its
//! own first free id. Past the bound, the next id is refused
//! ([`Untaken::PastBound`]), and the server ends the client with
//! `wl_display.no_memory`.
//!
//! An id a request names for a new object is reserved while the request is
//! served -- the request's handler makes the object of it, with its data,
//! or refuses it -- and a reserved id is no object: it is never read, sent
//! on or handed a request, so no object without its data is ever served
//! (the porting record's P-1: wayland-backend 0.3.17 held an object of no
//! data from the request's parse until its handler gave it some, and
//! panicked under its lock where the handler gave none).

use std::sync::Arc;

use wayland_backend::protocol::Interface;

use crate::state::ObjectData;

/// The first id of the objects the server makes: the ids below are the
/// client's.
pub(crate) const SERVER_IDS: u32 = 0xFF00_0000;

/// What a served object is to the backend.
pub(crate) enum Role<D: 'static> {
    /// The client's `wl_display`, id 1, which the backend serves itself.
    Display,
    /// A `wl_registry`, which the backend serves itself.
    Registry,
    /// An object a handler serves, with its data.
    Served(Arc<dyn ObjectData<D>>),
}

impl<D> Role<D> {
    /// The data of an object a handler serves; none for one the backend
    /// serves itself, or an id reserved.
    pub(crate) fn served(role: Option<&Self>) -> Option<&Arc<dyn ObjectData<D>>> {
        match role {
            Some(Self::Served(data)) => Some(data),
            _ => None,
        }
    }
}

impl<D> Clone for Role<D> {
    fn clone(&self) -> Self {
        match self {
            Self::Display => Self::Display,
            Self::Registry => Self::Registry,
            Self::Served(data) => Self::Served(Arc::clone(data)),
        }
    }
}

impl<D> std::fmt::Debug for Role<D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Display => "Display",
            Self::Registry => "Registry",
            Self::Served(_) => "Served",
        })
    }
}

/// An object, or an id reserved for one.
pub(crate) struct Entry<D: 'static> {
    /// Its interface.
    pub(crate) interface: &'static Interface,
    /// The version of it the client speaks.
    pub(crate) version: u32,
    /// Which object of its id it is.
    pub(crate) serial: u32,
    /// What it is; none while its id is reserved.
    pub(crate) role: Option<Role<D>>,
}

impl<D> Clone for Entry<D> {
    fn clone(&self) -> Self {
        Self {
            interface: self.interface,
            version: self.version,
            serial: self.serial,
            role: self.role.clone(),
        }
    }
}

impl<D> std::fmt::Debug for Entry<D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Entry")
            .field("interface", &self.interface.name)
            .field("version", &self.version)
            .field("serial", &self.serial)
            .field("role", &self.role)
            .finish()
    }
}

/// Why an id was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Untaken {
    /// 0, an id of the other side, one in use, or one past the next: no
    /// id the client may take.
    Unavailable,
    /// The next id of a side that holds every id the bound gives it.
    PastBound,
}

/// A client's objects.
pub(crate) struct ObjectMap<D: 'static> {
    client: Vec<Option<Entry<D>>>,
    server: Vec<Option<Entry<D>>>,
    /// The most ids each side may hold: the length neither slot vector
    /// grows past.
    ids: usize,
}

impl<D> std::fmt::Debug for ObjectMap<D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ObjectMap")
            .field("objects", &self.len())
            .finish_non_exhaustive()
    }
}

impl<D> ObjectMap<D> {
    /// The client's `display` at id 1 and no other object, each side to
    /// hold at most `ids` ids, the display's among the client's.
    pub(crate) fn new(display: Entry<D>, ids: usize) -> Self {
        Self {
            client: vec![Some(display)],
            server: Vec::new(),
            ids,
        }
    }

    /// The slot of `id` and the side it is on; none for 0.
    fn slot(&self, id: u32) -> Option<&Option<Entry<D>>> {
        if id >= SERVER_IDS {
            self.server.get(usize::try_from(id - SERVER_IDS).ok()?)
        } else {
            self.client.get(usize::try_from(id.checked_sub(1)?).ok()?)
        }
    }

    /// The slot of `id`, to change; none for 0.
    fn slot_mut(&mut self, id: u32) -> Option<&mut Option<Entry<D>>> {
        if id >= SERVER_IDS {
            self.server.get_mut(usize::try_from(id - SERVER_IDS).ok()?)
        } else {
            self.client
                .get_mut(usize::try_from(id.checked_sub(1)?).ok()?)
        }
    }

    /// The entry of `id`, an object or a reserved id.
    pub(crate) fn entry(&self, id: u32) -> Option<&Entry<D>> {
        self.slot(id)?.as_ref()
    }

    /// The object of `id`: none for an id free or reserved.
    pub(crate) fn object(&self, id: u32) -> Option<&Entry<D>> {
        self.entry(id).filter(|entry| entry.role.is_some())
    }

    /// The entry of `id`, to change.
    pub(crate) fn entry_mut(&mut self, id: u32) -> Option<&mut Entry<D>> {
        self.slot_mut(id)?.as_mut()
    }

    /// `id` freed.
    pub(crate) fn remove(&mut self, id: u32) -> Option<Entry<D>> {
        self.slot_mut(id)?.take()
    }

    /// `entry` put at the client's `id`: the next id of its side, or one
    /// freed before. Refused for 0, an id the server's side holds, one in
    /// use, or one past the next ([`Untaken::Unavailable`]), and for the
    /// next where the client's side holds the bound's ids
    /// ([`Untaken::PastBound`]).
    pub(crate) fn insert_at(&mut self, id: u32, entry: Entry<D>) -> Result<(), Untaken> {
        if id == 0 || id >= SERVER_IDS {
            return Err(Untaken::Unavailable);
        }
        // An index past every slot, where none could hold it, is refused
        // below as one past the next.
        let index = usize::try_from(id - 1).unwrap_or(usize::MAX);
        if index == self.client.len() {
            if index >= self.ids {
                return Err(Untaken::PastBound);
            }
            self.client.push(Some(entry));
            return Ok(());
        }
        match self.client.get_mut(index) {
            Some(slot @ None) => {
                *slot = Some(entry);
                Ok(())
            }
            _ => Err(Untaken::Unavailable),
        }
    }

    /// `entry` put at the server's first free id, which is returned;
    /// refused where the server's side holds the bound's ids, every one in
    /// use, or every id its range has.
    pub(crate) fn insert_new(&mut self, entry: Entry<D>) -> Result<u32, Untaken> {
        let index = self
            .server
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.server.len());
        let id = server_id(index)
            .filter(|_| index < self.ids)
            .ok_or(Untaken::PastBound)?;
        match self.server.get_mut(index) {
            Some(slot) => *slot = Some(entry),
            None => self.server.push(Some(entry)),
        }
        Ok(id)
    }

    /// Every object and reserved id, with its id: the client's, then the
    /// server's.
    pub(crate) fn all(&self) -> impl Iterator<Item = (u32, &Entry<D>)> {
        let client = self
            .client
            .iter()
            .zip(1_u32..)
            .filter_map(|(slot, id)| Some((id, slot.as_ref()?)));
        let server = self
            .server
            .iter()
            .zip(SERVER_IDS..)
            .filter_map(|(slot, id)| Some((id, slot.as_ref()?)));
        client.chain(server)
    }

    /// How many objects and reserved ids it holds.
    pub(crate) fn len(&self) -> usize {
        self.all().count()
    }
}

/// The id of the server's slot `index`; none past its range's last id.
fn server_id(index: usize) -> Option<u32> {
    SERVER_IDS.checked_add(u32::try_from(index).ok()?)
}

#[cfg(test)]
mod tests;
