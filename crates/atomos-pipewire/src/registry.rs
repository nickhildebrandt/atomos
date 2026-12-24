// SPDX-License-Identifier: Apache-2.0

//! A client's view of the daemon's registry: every global the client may
//! see, by its id, with its type, version, the client's permissions on it
//! and its properties -- what `Registry::Global` told and
//! `Registry::GlobalRemove` took back, and nothing else.
//!
//! The view is the daemon's word for this client alone: a global the
//! client has no `R` on is not in it, and one it loses `R` on leaves it,
//! as the daemon tells it so.

use std::collections::BTreeMap;

use crate::permissions::Permissions;
use crate::pod::Text;
use crate::properties::Properties;
use crate::protocol::Interface;

/// A global: an object of the daemon's that clients may bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Global {
    /// Its id, which the daemon may give another global once it is gone.
    pub id: u32,
    /// What the client may do with it.
    pub permissions: Permissions,
    /// Its type, as the protocol names it (`PipeWire:Interface:Node`).
    pub kind: Text,
    /// The version of its interface the daemon speaks.
    pub version: u32,
    /// Its properties, those the daemon shows of it to every client that
    /// sees it.
    pub properties: Properties,
}

impl Global {
    /// Its interface, where this client knows it.
    #[must_use]
    pub fn interface(&self) -> Option<Interface> {
        Interface::of(&self.kind)
    }
}

/// The globals a client sees.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Registry {
    /// Each global, by its id.
    globals: BTreeMap<u32, Global>,
}

impl Registry {
    /// The global `id`, where the client sees it.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<&Global> {
        self.globals.get(&id)
    }

    /// Every global, in the order of their ids.
    pub fn iter(&self) -> impl Iterator<Item = &Global> {
        self.globals.values()
    }

    /// The globals of `interface`, in the order of their ids.
    pub fn of(&self, interface: Interface) -> impl Iterator<Item = &Global> {
        self.globals
            .values()
            .filter(move |global| global.interface() == Some(interface))
    }

    /// How many globals the client sees.
    #[must_use]
    pub fn len(&self) -> usize {
        self.globals.len()
    }

    /// Whether it sees none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.globals.is_empty()
    }

    /// `global` seen: added, or what was seen of its id replaced.
    pub(crate) fn add(&mut self, global: Global) {
        self.globals.insert(global.id, global);
    }

    /// The global `id` no longer seen.
    pub(crate) fn remove(&mut self, id: u32) {
        self.globals.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::{Global, Registry};
    use crate::permissions::Permissions;
    use crate::pod::Text;
    use crate::properties::Properties;
    use crate::protocol::Interface;

    fn global(id: u32, kind: &str) -> Global {
        Global {
            id,
            permissions: Permissions::READ,
            kind: Text::new(kind).expect("no zero"),
            version: 3,
            properties: Properties::new(),
        }
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_view_holds_what_the_registry_told_until_it_took_it_back() {
        let mut registry = Registry::default();
        assert!(registry.is_empty());
        registry.add(global(31, "PipeWire:Interface:Node"));
        registry.add(global(30, "PipeWire:Interface:Client"));
        registry.add(global(32, "PipeWire:Interface:Metadata"));
        assert_eq!(registry.len(), 3);
        let ids: Vec<u32> = registry.iter().map(|global| global.id).collect();
        assert_eq!(ids, [30, 31, 32]);
        let nodes: Vec<u32> = registry
            .of(Interface::Node)
            .map(|global| global.id)
            .collect();
        assert_eq!(nodes, [31]);
        assert_eq!(registry.get(32).and_then(Global::interface), None);
        registry.add(global(31, "PipeWire:Interface:Port"));
        assert_eq!(
            registry.get(31).and_then(Global::interface),
            Some(Interface::Port),
            "an id given to another global replaces what was seen of it"
        );
        registry.remove(31);
        assert_eq!(registry.get(31), None);
        assert_eq!(registry.len(), 2);
    }
}
