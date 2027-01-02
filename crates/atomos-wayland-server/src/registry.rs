// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/rs/server_impl/registry.rs`,
//! `src/types/server.rs`; the globals held whatever the state's type, their
//! names never taken again, and the bind judged as libwayland's
//! `registry_bind` judges it, are atomos's own.
//!
//! The globals of a display, and the `wl_registry` objects that are told of
//! them.
//!
//! A global's name in `wl_registry` is the next of a count from 1, never
//! given again while the display lives, as libwayland's `wl_global_create`
//! gives it (`display->id++`): a client that binds a name it was told
//! before its global went is refused, never bound to another global that
//! took the name -- which wayland-backend 0.3.17, giving a global the
//! first free slot, did. Each global is told to every registry whose
//! client may see it ([`GlobalHandler::can_view`]), when it is made and
//! when a registry is made; one disabled is told removed, and is bound no
//! more.
//!
//! A global's handler is held as what it is to any state type, so that a
//! global is made, disabled and removed whatever the state type of the
//! display's handlers; it is read back as a handler of the display's state
//! where it is used, and a handler of another state type is no handler: its
//! global is told to no client and bound by none. A global's version is
//! advertised as it is made: one above its interface's table binds an
//! object whose requests the table lacks are `invalid_method`, as any
//! request the table does not have.

use std::any::Any;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::sync::Arc;

use wayland_backend::protocol::{Argument, Interface};

use crate::client::ClientState;
use crate::core::{REGISTRY_GLOBAL, REGISTRY_GLOBAL_REMOVE};
use crate::state::{ClientData, GlobalHandler};
use crate::{ClientId, GlobalId, InvalidId, ObjectId};

atomos_error::error! {
    /// Why a client may not bind a global, judged in the order libwayland
    /// 1.23.1's `registry_bind` (`src/wayland-server.c:991-1029`) judges it, and
    /// said after the bind it refuses (`wl_registry#2.bind: ...`). The words
    /// hold nothing the client sent but numbers, so that they stay within what
    /// the wire carries whatever it sent; it knows what it asked for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Unbindable {
        /// No global of the name, or one the client may not bind.
        #[error("there is no global {name}")]
        Unknown {
            /// The global's name the client named.
            name: u32,
        },
        /// The global is of another interface than the client named.
        #[error("global {name} is a {has}")]
        Interface {
            /// The global's name.
            name: u32,
            /// The global's interface.
            has: &'static str,
        },
        /// The client asked for version 0, which no object has.
        #[error("no object is of version 0")]
        NoVersion,
        /// The client asked for a version above the global's.
        #[error("global {name} is of version {has}, below {wanted}")]
        Version {
            /// The global's name.
            name: u32,
            /// The global's version.
            has: u32,
            /// The version the client asked for.
            wanted: u32,
        },
    }
}

/// A global.
pub(crate) struct Global {
    id: GlobalId,
    interface: &'static Interface,
    version: u32,
    /// Its handler, an `Arc<dyn GlobalHandler<D>>` of the state type it
    /// was made with.
    handler: Box<dyn Any + Send + Sync>,
    disabled: bool,
}

impl Global {
    /// Its handler, as a handler of the state `D`: none for a handler of
    /// another state type.
    fn handler<D: 'static>(&self) -> Option<&Arc<dyn GlobalHandler<D>>> {
        self.handler.downcast_ref()
    }

    /// Whether the client `client` of `data` may bind it: a global
    /// disabled is bound still, until it is removed, as libwayland binds a
    /// global removed until it is destroyed -- a client that had not read
    /// of its removal binds it late.
    fn bindable<D: 'static>(&self, client: &ClientId, data: &Arc<dyn ClientData>) -> bool {
        self.handler::<D>()
            .is_some_and(|handler| handler.can_view(client.clone(), data, self.id.clone()))
    }

    /// Whether the client `client` of `data` is told of it: one it may
    /// bind, and not disabled.
    fn viewable<D: 'static>(&self, client: &ClientId, data: &Arc<dyn ClientData>) -> bool {
        !self.disabled && self.bindable::<D>(client, data)
    }
}

/// A global a client may bind: its interface, id and handler.
pub(crate) type Bound<D> = (&'static Interface, GlobalId, Arc<dyn GlobalHandler<D>>);

/// What a display's registry holds.
pub(crate) struct Registry<D: 'static> {
    /// Every global not removed, by its name.
    globals: BTreeMap<u32, Global>,
    /// The name the next global is given, but where a global still holds
    /// it, after the count of names went round.
    next_name: u32,
    state: std::marker::PhantomData<fn(&mut D)>,
    /// Every `wl_registry` object of every client, told of each global.
    known: Vec<ObjectId>,
    last_serial: u32,
}

impl<D> std::fmt::Debug for Registry<D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Registry")
            .field("globals", &self.globals.len())
            .field("registries", &self.known.len())
            .finish_non_exhaustive()
    }
}

/// What a global is: its interface, its version and whether it is
/// disabled ([`crate::Handle::global_info`], whose callers it has).
#[derive(Debug, Clone, Copy)]
pub struct GlobalInfo {
    /// Its interface.
    pub interface: &'static Interface,
    /// Its version, the highest a client may bind.
    pub version: u32,
    /// Whether it was disabled: told removed, and bound no more.
    pub disabled: bool,
}

impl<D> Registry<D> {
    /// No global.
    pub(crate) const fn new() -> Self {
        Self {
            globals: BTreeMap::new(),
            next_name: 1,
            state: std::marker::PhantomData,
            known: Vec::new(),
            last_serial: 0,
        }
    }

    /// The global `id` names.
    fn global(&self, id: &GlobalId) -> Result<&Global, InvalidId> {
        self.globals
            .get(&id.name)
            .filter(|global| global.id == *id)
            .ok_or(InvalidId)
    }

    /// A name no global was given before: the next of the count, past 0
    /// and past any a global holds still once the count went round -- after
    /// 2^32 globals, which no display makes in its life.
    fn new_name(&mut self) -> u32 {
        let mut name = self.next_name;
        while name == 0 || self.globals.contains_key(&name) {
            name = name.wrapping_add(1);
        }
        self.next_name = name.wrapping_add(1);
        name
    }

    /// A global of `interface` at `version`, bound by `handler` -- an
    /// `Arc<dyn GlobalHandler<D>>` --, told to every registry whose client
    /// may see it.
    pub(crate) fn create(
        &mut self,
        interface: &'static Interface,
        version: u32,
        handler: Box<dyn Any + Send + Sync>,
        clients: &mut [Option<ClientState<D>>],
    ) -> GlobalId {
        self.last_serial = self.last_serial.wrapping_add(1);
        let id = GlobalId {
            name: self.new_name(),
            serial: self.last_serial,
        };
        let global = Global {
            id: id.clone(),
            interface,
            version,
            handler,
            disabled: false,
        };
        for registry in &self.known {
            if let Some(client) = client_of(clients, &registry.client)
                && global.viewable::<D>(&client.id, &client.data)
            {
                tell_global(client, &global, registry);
            }
        }
        self.globals.insert(id.name, global);
        id
    }

    /// What the global `id` is.
    pub(crate) fn info(&self, id: &GlobalId) -> Result<GlobalInfo, InvalidId> {
        let global = self.global(id)?;
        Ok(GlobalInfo {
            interface: global.interface,
            version: global.version,
            disabled: global.disabled,
        })
    }

    /// The global of `name` a client of `client` and `data` may bind as
    /// `interface` at `version`: its interface, id and handler; or, where
    /// it may not, why, judged in the order of libwayland 1.23.1's
    /// `registry_bind` (`src/wayland-server.c:991-1029`) but for one
    /// departure.
    ///
    /// The departure: a global the client may not see is refused first, in
    /// the very words of a name no global has, whatever interface and
    /// version the client names. libwayland judges the interface and the
    /// version before whether the client may see the global, and so names a
    /// hidden global's interface and version to a client that asks by a
    /// wrong one: a confined client could probe what is kept from it. No
    /// well-behaved client binds a name it was not told, so none can tell
    /// the difference.
    pub(crate) fn check_bind(
        &self,
        client: &ClientId,
        data: &Arc<dyn ClientData>,
        name: u32,
        interface: &str,
        version: u32,
    ) -> Result<Bound<D>, Unbindable> {
        let unknown = || Unbindable::Unknown { name };
        let global = self.globals.get(&name).ok_or_else(unknown)?;
        // Hidden before anything of the global is judged: refused as absent.
        let handler = global
            .handler::<D>()
            .filter(|_| global.bindable::<D>(client, data))
            .ok_or_else(unknown)?;
        if global.interface.name != interface {
            return Err(Unbindable::Interface {
                name,
                has: global.interface.name,
            });
        }
        if version == 0 {
            return Err(Unbindable::NoVersion);
        }
        if global.version < version {
            return Err(Unbindable::Version {
                name,
                has: global.version,
                wanted: version,
            });
        }
        Ok((global.interface, global.id.clone(), Arc::clone(handler)))
    }

    /// The registry `registry` of `client` told every global the client
    /// may see, and every later one.
    pub(crate) fn new_registry(&mut self, registry: &ObjectId, client: &mut ClientState<D>) {
        for global in self.globals.values() {
            if global.viewable::<D>(&client.id, &client.data) {
                tell_global(client, global, registry);
            }
        }
        self.known.push(registry.clone());
    }

    /// The registries of the clients `ended` forgotten.
    pub(crate) fn forget(&mut self, ended: &[ClientId]) {
        self.known
            .retain(|registry| !ended.contains(&registry.client));
    }

    /// The global `id` disabled: every registry whose client may see it told
    /// it is removed, and it is bound no more. A global kept from a client
    /// is never named to it, not even as it goes -- a departure from
    /// wayland-backend 0.3.17's `disable_global`
    /// (`src/rs/server_impl/registry.rs:144-161`), which tells every
    /// registry and so names a hidden global's name to every client.
    pub(crate) fn disable(&mut self, id: &GlobalId, clients: &mut [Option<ClientState<D>>]) {
        let Some(global) = self
            .globals
            .get_mut(&id.name)
            .filter(|global| global.id == *id)
        else {
            return;
        };
        if global.disabled {
            return;
        }
        global.disabled = true;
        for registry in &self.known {
            if let Some(client) = client_of(clients, &registry.client)
                && global.bindable::<D>(&client.id, &client.data)
            {
                let name = global.id.name;
                let _told = client.send_event(
                    wayland_backend::protocol::Message {
                        sender_id: registry.clone(),
                        opcode: REGISTRY_GLOBAL_REMOVE,
                        args: [Argument::Uint(name)].into_iter().collect(),
                    },
                    &mut Vec::new(),
                );
            }
        }
    }

    /// The global `id` disabled and removed: its name given to no other.
    pub(crate) fn remove(
        &mut self,
        id: &GlobalId,
        clients: &mut [Option<ClientState<D>>],
    ) -> Option<Global> {
        self.disable(id, clients);
        if self.global(id).is_err() {
            return None;
        }
        self.globals.remove(&id.name)
    }
}

/// The client `id` of `clients`, while it is not ended.
fn client_of<'a, D>(
    clients: &'a mut [Option<ClientState<D>>],
    id: &ClientId,
) -> Option<&'a mut ClientState<D>> {
    clients
        .get_mut(usize::try_from(id.index).ok()?)?
        .as_mut()
        .filter(|client| client.id == *id && !client.killed)
}

/// `registry` of `client` told of `global`.
fn tell_global<D>(client: &mut ClientState<D>, global: &Global, registry: &ObjectId) {
    let name = CString::new(global.interface.name).unwrap_or_default();
    let _told = client.send_event(
        wayland_backend::protocol::Message {
            sender_id: registry.clone(),
            opcode: REGISTRY_GLOBAL,
            args: [
                Argument::Uint(global.id.name),
                Argument::Str(Some(Box::new(name))),
                Argument::Uint(global.version),
            ]
            .into_iter()
            .collect(),
        },
        &mut Vec::new(),
    );
}

#[cfg(test)]
mod tests {
    use super::Registry;
    use crate::core::WL_CALLBACK_INTERFACE;

    /// Verifies: R22.32. Technique: boundary -- the count of names at its
    /// end. Oracle: the registry module's rule: a name is never 0 nor one
    /// a global holds, the count going round past both.
    #[test]
    fn the_count_of_names_goes_round_past_nought_and_every_name_held() {
        let mut registry = Registry::<()>::new();
        let made = |registry: &mut Registry<()>| {
            registry
                .create(&WL_CALLBACK_INTERFACE, 1, Box::new(()), &mut [])
                .name
        };
        assert_eq!(made(&mut registry), 1);
        registry.next_name = u32::MAX;
        assert_eq!(made(&mut registry), u32::MAX);
        // Round: 0 is no name, 1 is held.
        assert_eq!(made(&mut registry), 2);
        assert_eq!(made(&mut registry), 3);
    }
}
