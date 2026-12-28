// SPDX-License-Identifier: Apache-2.0
//
// From wayland-backend 0.3.17's `rs/server_impl/registry.rs` by Elinor
// Berger and the wayland-rs contributors, under the MIT licence
// (ATTRIBUTION.md); the globals held whatever the state's type, and the
// bind judged as libwayland's `registry_bind` judges it, are atomos's own.

//! The globals of a display, and the `wl_registry` objects that are told of
//! them.
//!
//! A global's name in `wl_registry` is its slot counted from 1; a name freed
//! is taken again, and the serial beside it tells the globals of one name
//! apart. Each global is told to every registry whose client may see it
//! ([`GlobalHandler::can_view`]), when it is made and when a registry is
//! made; one disabled is told removed, and is bound no more.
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
use std::ffi::CString;
use std::sync::Arc;

use wayland_backend::protocol::{Argument, Interface};

use crate::client::ClientState;
use crate::core::{REGISTRY_GLOBAL, REGISTRY_GLOBAL_REMOVE};
use crate::state::{ClientData, GlobalHandler};
use crate::{ClientId, GlobalId, InvalidId, ObjectId};

/// Why a client may not bind a global, in the words libwayland 1.23.1's
/// `registry_bind` (`src/wayland-server.c:991-1029`) posts on the registry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Unbindable {
    /// No global of the name, or one the client may not bind.
    #[error("invalid global {interface} ({name})")]
    Unknown {
        /// The interface the client named.
        interface: String,
        /// The global's name the client named.
        name: u32,
    },
    /// The global is of another interface than the client named.
    #[error("invalid interface for global {name}: have {asked}, wanted {has}")]
    Interface {
        /// The global's name.
        name: u32,
        /// The interface the client named.
        asked: String,
        /// The global's interface.
        has: &'static str,
    },
    /// The client asked for version 0, which no object has.
    #[error("invalid version for global {interface} ({name}): 0 is not a valid version")]
    NoVersion {
        /// The interface the client named.
        interface: String,
        /// The global's name.
        name: u32,
    },
    /// The client asked for a version above the global's.
    #[error("invalid version for global {interface} ({name}): have {has}, wanted {wanted}")]
    Version {
        /// The interface the client named.
        interface: String,
        /// The global's name.
        name: u32,
        /// The global's version.
        has: u32,
        /// The version the client asked for.
        wanted: u32,
    },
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
    globals: Vec<Option<Global>>,
    state: std::marker::PhantomData<fn(&mut D)>,
    /// Every `wl_registry` object of every client, told of each global.
    known: Vec<ObjectId>,
    last_serial: u32,
}

impl<D> std::fmt::Debug for Registry<D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Registry")
            .field("globals", &self.globals.iter().flatten().count())
            .field("registries", &self.known.len())
            .finish_non_exhaustive()
    }
}

/// What a global is: its interface, its version and whether it is
/// disabled.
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
            globals: Vec::new(),
            state: std::marker::PhantomData,
            known: Vec::new(),
            last_serial: 0,
        }
    }

    /// The slot of `id`'s name.
    fn index(id: &GlobalId) -> Option<usize> {
        usize::try_from(id.name.checked_sub(1)?).ok()
    }

    /// The global `id` names.
    fn global(&self, id: &GlobalId) -> Result<&Global, InvalidId> {
        Self::index(id)
            .and_then(|index| self.globals.get(index))
            .and_then(Option::as_ref)
            .filter(|global| global.id == *id)
            .ok_or(InvalidId)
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
        // A name freed is taken again; none freed, one more.
        let index = self
            .globals
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.globals.len());
        let id = GlobalId {
            // A display holds fewer globals than a name counts.
            name: u32::try_from(index)
                .ok()
                .and_then(|index| index.checked_add(1))
                .unwrap_or(u32::MAX),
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
        if let Some(slot) = self.globals.get_mut(index) {
            *slot = Some(global);
        } else {
            self.globals.push(Some(global));
        }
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
    /// it may not, the words libwayland 1.23.1's `registry_bind`
    /// (`src/wayland-server.c:991-1029`) refuses it with, judged in its
    /// order but for one departure.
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
        let unknown = || Unbindable::Unknown {
            interface: interface.to_owned(),
            name,
        };
        let global = name
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| self.globals.get(index))
            .and_then(Option::as_ref)
            .ok_or_else(unknown)?;
        // Hidden before anything of the global is judged: refused as absent.
        let handler = global
            .handler::<D>()
            .filter(|_| global.bindable::<D>(client, data))
            .ok_or_else(unknown)?;
        if global.interface.name != interface {
            return Err(Unbindable::Interface {
                name,
                asked: interface.to_owned(),
                has: global.interface.name,
            });
        }
        if version == 0 {
            return Err(Unbindable::NoVersion {
                interface: interface.to_owned(),
                name,
            });
        }
        if global.version < version {
            return Err(Unbindable::Version {
                interface: interface.to_owned(),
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
        for global in self.globals.iter().flatten() {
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
        let Some(global) = Self::index(id)
            .and_then(|index| self.globals.get_mut(index))
            .and_then(Option::as_mut)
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

    /// The global `id` disabled and removed: its name free again.
    pub(crate) fn remove(
        &mut self,
        id: &GlobalId,
        clients: &mut [Option<ClientState<D>>],
    ) -> Option<Global> {
        self.disable(id, clients);
        Self::index(id)
            .and_then(|index| self.globals.get_mut(index))
            .filter(|slot| slot.as_ref().is_some_and(|global| global.id == *id))
            .and_then(Option::take)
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
