// SPDX-License-Identifier: Apache-2.0
//
// From wayland-backend 0.3.17's `rs/map.rs` by Elinor Berger and the
// wayland-rs contributors, under the MIT licence (ATTRIBUTION.md); the
// reserved id is atomos's own.

//! A client's objects by their ids: those the client made, from 1, and
//! those the server made, from [`SERVER_IDS`].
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

/// A client's objects.
pub(crate) struct ObjectMap<D: 'static> {
    client: Vec<Option<Entry<D>>>,
    server: Vec<Option<Entry<D>>>,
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
    /// No object.
    pub(crate) const fn new() -> Self {
        Self {
            client: Vec::new(),
            server: Vec::new(),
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
    /// use, or one past the next.
    pub(crate) fn insert_at(&mut self, id: u32, entry: Entry<D>) -> Result<(), Entry<D>> {
        if id == 0 || id >= SERVER_IDS {
            return Err(entry);
        }
        // An index past every slot, where none could hold it, is refused
        // below as one past the next.
        let index = usize::try_from(id - 1).unwrap_or(usize::MAX);
        if index == self.client.len() {
            self.client.push(Some(entry));
            return Ok(());
        }
        match self.client.get_mut(index) {
            Some(slot @ None) => {
                *slot = Some(entry);
                Ok(())
            }
            _ => Err(entry),
        }
    }

    /// `entry` put at the server's first free id, which is returned; none
    /// where every id of the server's side is taken.
    pub(crate) fn insert_new(&mut self, entry: Entry<D>) -> Option<u32> {
        let index = if let Some(index) = self.server.iter().position(Option::is_none) {
            let slot = self.server.get_mut(index)?;
            *slot = Some(entry);
            index
        } else {
            self.server.push(Some(entry));
            self.server.len() - 1
        };
        let id = SERVER_IDS.checked_add(u32::try_from(index).ok()?)?;
        Some(id)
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

#[cfg(test)]
mod tests;
