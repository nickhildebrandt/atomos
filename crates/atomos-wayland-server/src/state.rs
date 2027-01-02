// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/rs/server_impl/handle.rs`,
//! `src/server_api.rs`; a lock that no panic poisons, the refusals in place of
//! its panics and the descriptors counted are atomos's own.
//!
//! What a display holds -- its clients, its globals, the destructors still
//! to run -- behind one lock, and the handle every object reaches it by.
//!
//! **No panic under the lock.** wayland-backend 0.3.17 panicked under its
//! lock where an id was of another display's state, an event of an opcode
//! its interface lacks was sent, or a handler left a new object without
//! data; a panic there poisoned the lock, and every later call into the
//! backend panicked in turn, which ended the session (the porting record's
//! F-15). Here nothing done under the lock panics: an id that names
//! nothing is [`InvalidId`], an event the interface does not have is
//! refused ([`Unsent`]), and every number is checked; the one assertion, of
//! an event newer than its object, is made after the lock is let go. The lock is taken through
//! [`locked`] all the same, which takes a poisoned lock as any other: a
//! handler's panic is never under it -- the lock is let go before a
//! handler is called and taken again after.

use std::any::Any;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use atomos_syscall::event::epoll::{self, Event, EventFlags, Events};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use wayland_backend::protocol::{Interface, Message, ObjectInfo, same_interface};

use crate::client::ClientState;
use crate::ledger::{Descriptors, Kept};
use crate::registry::{GlobalInfo, Registry};
use crate::{ClientId, DisconnectReason, GlobalId, InvalidId, ObjectId, Unsent};

/// `mutex`, locked, poisoned or not.
pub(crate) fn locked<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What serves the requests of an object: its handler, and its data.
pub(crate) trait ObjectData<D>: Any + Send + Sync {
    /// `message`, a request on the object of `client`, handled.
    fn request(
        self: Arc<Self>,
        handle: &Handle,
        data: &mut D,
        client: ClientId,
        message: Message<ObjectId, Kept<OwnedFd>>,
    );

    /// The object `object` of `client` destroyed: by a destructor, or with
    /// its client.
    fn destroyed(
        self: Arc<Self>,
        handle: &Handle,
        data: &mut D,
        client: ClientId,
        object: ObjectId,
    );
}

/// What binds a global.
pub(crate) trait GlobalHandler<D>: Any + Send + Sync {
    /// Whether the client `client` of `data` is told of the global, and
    /// may bind it.
    fn can_view(&self, client: ClientId, data: &Arc<dyn ClientData>, global: GlobalId) -> bool;

    /// `object`, the object a client bound of the global, made by the
    /// handler or refused.
    fn bind(
        self: Arc<Self>,
        handle: &Handle,
        data: &mut D,
        client: ClientId,
        global: GlobalId,
        object: ObjectId,
    );
}

/// What the compositor keeps of a client.
pub trait ClientData: Any + Send + Sync {
    /// The client `client` was inserted.
    fn initialised(&self, _client: ClientId) {}

    /// The client `client` was ended, for `reason`. Called under the
    /// display's lock: it calls no method of the display's handle.
    fn disconnected(&self, _client: ClientId, _reason: DisconnectReason) {}

    /// Where the compositor shut the client's socket for reading -- from
    /// another thread, to end a dispatch that would not -- the
    /// `wl_display.error` the client is told as the display reads the end
    /// that made: its code and words. None for a client the compositor did
    /// not shut: one whose socket ends hung up, and is told nothing.
    /// Called under the display's lock, as [`ClientData::disconnected`].
    fn shut_with(&self) -> Option<(u32, &'static str)> {
        None
    }
}

impl ClientData for () {}

/// An object's destructor still to run: its data, its client and its id.
pub(crate) type Destructor<D> = (Arc<dyn ObjectData<D>>, ClientId, ObjectId);

/// What a display holds.
pub(crate) struct State<D: 'static> {
    /// Its clients by their slots: a slot freed is taken again.
    pub(crate) clients: Vec<Option<ClientState<D>>>,
    last_client_serial: u32,
    /// Its globals.
    pub(crate) registry: Registry<D>,
    /// The destructors of objects destroyed since the last clean-up.
    pub(crate) destructors: Vec<Destructor<D>>,
    /// The descriptors each client has it keep.
    pub(crate) ledger: Descriptors,
    /// The epoll instance its clients' sockets are watched by, each
    /// numbered by its client.
    pub(crate) poll: Arc<OwnedFd>,
}

impl<D> std::fmt::Debug for State<D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("State")
            .field(
                "clients",
                &self.clients.iter().flatten().collect::<Vec<_>>(),
            )
            .field("registry", &self.registry)
            .finish_non_exhaustive()
    }
}

/// The number a client's socket is watched by: its slot and its serial.
pub(crate) const fn watched_as(id: &ClientId) -> u64 {
    ((id.index as u64) << 32) | id.serial as u64
}

impl<D> State<D> {
    /// No client and no global, its clients watched by `poll`.
    pub(crate) fn new(poll: Arc<OwnedFd>) -> Self {
        Self {
            clients: Vec::new(),
            last_client_serial: 0,
            registry: Registry::new(),
            destructors: Vec::new(),
            ledger: Descriptors::new(),
            poll,
        }
    }

    /// The client `id`, ended or not.
    pub(crate) fn client(&self, id: &ClientId) -> Result<&ClientState<D>, InvalidId> {
        self.clients
            .get(usize::try_from(id.index).map_err(|_| InvalidId)?)
            .and_then(Option::as_ref)
            .filter(|client| client.id == *id)
            .ok_or(InvalidId)
    }

    /// The client `id`, ended or not, to change.
    pub(crate) fn client_mut(&mut self, id: &ClientId) -> Result<&mut ClientState<D>, InvalidId> {
        self.clients
            .get_mut(usize::try_from(id.index).map_err(|_| InvalidId)?)
            .and_then(Option::as_mut)
            .filter(|client| client.id == *id)
            .ok_or(InvalidId)
    }

    /// The clients ended -- every one, or `only` that one where it is
    /// named -- taken out with their objects' destructors and those queued
    /// since the last clean-up: to be run, and the clients dropped, outside
    /// the lock. A client ended but not named stays, read no more, until a
    /// clean-up of them all.
    pub(crate) fn clean_up(
        &mut self,
        only: Option<&ClientId>,
    ) -> (Vec<Destructor<D>>, Vec<ClientState<D>>) {
        let mut ended = Vec::new();
        for slot in &mut self.clients {
            if slot
                .as_ref()
                .is_some_and(|client| client.killed && only.is_none_or(|id| client.id == *id))
                && let Some(client) = slot.take()
            {
                // Watched no longer, though another holds its descriptor.
                let _unwatched = epoll::delete(&*self.poll, client.connection.socket());
                self.destructors.extend(client.destructors());
                ended.push(client);
            }
        }
        let ids: Vec<ClientId> = ended.iter().map(|client| client.id.clone()).collect();
        self.registry.forget(&ids);
        (std::mem::take(&mut self.destructors), ended)
    }

    /// The clients whose sockets have something to read, or were hung up,
    /// asked without a wait.
    pub(crate) fn ready(&self) -> Result<Vec<ClientId>, Errno> {
        let watched = self.clients.iter().flatten().count();
        let mut events = Events::with_capacity(watched);
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        epoll::wait(&*self.poll, &mut events, Some(&now))?;
        Ok(events
            .iter()
            .filter_map(|event| {
                let index = u32::try_from(event.data >> 32).ok()?;
                let serial = u32::try_from(event.data & u64::from(u32::MAX)).ok()?;
                let id = ClientId { index, serial };
                self.client(&id).ok().filter(|client| !client.killed)?;
                Some(id)
            })
            .collect())
    }
}

/// What a handle reaches of a display's state, whatever the state type of
/// its handlers.
pub(crate) trait ErasedState: Any + Send {
    fn object_info(&self, id: &ObjectId) -> Result<ObjectInfo, InvalidId>;
    fn insert_client(
        &mut self,
        socket: UnixStream,
        data: Arc<dyn ClientData>,
    ) -> Result<ClientId, io::Error>;
    fn client_data(&self, id: &ClientId) -> Result<Arc<dyn ClientData>, InvalidId>;
    fn all_objects_of(&self, id: &ClientId) -> Result<Vec<ObjectId>, InvalidId>;
    fn object_for_protocol_id(
        &self,
        id: &ClientId,
        interface: &'static Interface,
        protocol_id: u32,
    ) -> Result<ObjectId, InvalidId>;
    fn object_data_any(&self, id: &ObjectId) -> Result<Arc<dyn Any + Send + Sync>, InvalidId>;
    fn send_event(&mut self, message: Message<ObjectId, BorrowedFd<'_>>) -> Result<(), Unsent>;
    fn post_error(&mut self, object: &ObjectId, code: u32, message: &str);
    fn kill_client(&mut self, id: &ClientId, reason: DisconnectReason);
    fn global_info(&self, id: &GlobalId) -> Result<GlobalInfo, InvalidId>;
    fn create_global(
        &mut self,
        interface: &'static Interface,
        version: u32,
        handler: Box<dyn Any + Send + Sync>,
    ) -> GlobalId;
    fn disable_global(&mut self, id: &GlobalId);
    fn remove_global(&mut self, id: &GlobalId) -> Option<crate::registry::Global>;
    fn flush(&mut self, id: Option<&ClientId>) -> Result<(), io::Error>;
    fn unsent(&self, id: &ClientId) -> usize;
    fn unsent_descriptors(&self, id: &ClientId) -> usize;
    fn queued_descriptors(&self, id: &ClientId) -> usize;
    fn ledger(&self) -> Descriptors;
}

impl<D> ErasedState for State<D> {
    fn object_info(&self, id: &ObjectId) -> Result<ObjectInfo, InvalidId> {
        let entry = self.client(&id.client)?.entry(id)?;
        Ok(ObjectInfo {
            id: id.protocol_id,
            interface: entry.interface,
            version: entry.version,
        })
    }

    fn insert_client(
        &mut self,
        socket: UnixStream,
        data: Arc<dyn ClientData>,
    ) -> Result<ClientId, io::Error> {
        self.last_client_serial = self.last_client_serial.wrapping_add(1);
        // A slot freed is taken again; none freed, one more.
        let index = self
            .clients
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.clients.len());
        let id = ClientId {
            index: u32::try_from(index).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?,
            serial: self.last_client_serial,
        };
        epoll::add(
            &*self.poll,
            &socket,
            Event {
                flags: EventFlags::IN,
                data: watched_as(&id),
            },
        )
        .map_err(io::Error::from)?;
        let client = ClientState::new(socket, id.clone(), data);
        if let Some(slot) = self.clients.get_mut(index) {
            *slot = Some(client);
        } else {
            self.clients.push(Some(client));
        }
        Ok(id)
    }

    fn client_data(&self, id: &ClientId) -> Result<Arc<dyn ClientData>, InvalidId> {
        Ok(Arc::clone(&self.client(id)?.data))
    }

    fn all_objects_of(&self, id: &ClientId) -> Result<Vec<ObjectId>, InvalidId> {
        Ok(self.client(id)?.all_objects().collect())
    }

    fn object_for_protocol_id(
        &self,
        id: &ClientId,
        interface: &'static Interface,
        protocol_id: u32,
    ) -> Result<ObjectId, InvalidId> {
        let object = self.client(id)?.object_for_protocol_id(protocol_id)?;
        if same_interface(interface, object.interface) {
            Ok(object)
        } else {
            Err(InvalidId)
        }
    }

    fn object_data_any(&self, id: &ObjectId) -> Result<Arc<dyn Any + Send + Sync>, InvalidId> {
        let entry = self.client(&id.client)?.object(id)?;
        crate::map::Role::served(entry.role.as_ref())
            .map(|data| Arc::clone(data) as Arc<dyn Any + Send + Sync>)
            .ok_or(InvalidId)
    }

    fn send_event(&mut self, message: Message<ObjectId, BorrowedFd<'_>>) -> Result<(), Unsent> {
        let client = message.sender_id.client.clone();
        let mut destructors = std::mem::take(&mut self.destructors);
        let sent = self
            .client_mut(&client)
            .map_err(Unsent::from)
            .and_then(|client| client.send_event(message, &mut destructors));
        self.destructors = destructors;
        sent
    }

    fn post_error(&mut self, object: &ObjectId, code: u32, message: &str) {
        if let Ok(client) = self.client_mut(&object.client) {
            client.post_error(object, code, message);
        }
    }

    fn kill_client(&mut self, id: &ClientId, reason: DisconnectReason) {
        if let Ok(client) = self.client_mut(id) {
            match reason {
                // Told, as any client the protocol ends: on the object it
                // names, where the client still holds it, else on its
                // display.
                DisconnectReason::ProtocolError(error) => {
                    let object = client
                        .object_for_protocol_id(error.object_id)
                        .unwrap_or_else(|InvalidId| client.display());
                    client.post_error(&object, error.code, &error.message);
                }
                DisconnectReason::ConnectionClosed | DisconnectReason::Backlogged => {
                    client.kill(reason);
                }
            }
        }
    }

    fn global_info(&self, id: &GlobalId) -> Result<GlobalInfo, InvalidId> {
        self.registry.info(id)
    }

    fn create_global(
        &mut self,
        interface: &'static Interface,
        version: u32,
        handler: Box<dyn Any + Send + Sync>,
    ) -> GlobalId {
        self.registry
            .create(interface, version, handler, &mut self.clients)
    }

    fn disable_global(&mut self, id: &GlobalId) {
        self.registry.disable(id, &mut self.clients);
    }

    fn remove_global(&mut self, id: &GlobalId) -> Option<crate::registry::Global> {
        self.registry.remove(id, &mut self.clients)
    }

    fn flush(&mut self, id: Option<&ClientId>) -> Result<(), io::Error> {
        if let Some(id) = id {
            // A client ended takes nothing more: it is sent nothing.
            return match self.client_mut(id) {
                Ok(client) if client.killed => Err(io::ErrorKind::BrokenPipe.into()),
                Ok(client) => client.connection.flush().map_err(io::Error::from),
                Err(InvalidId) => Ok(()),
            };
        }
        for client in self
            .clients
            .iter_mut()
            .flatten()
            .filter(|client| !client.killed)
        {
            // A client whose socket takes nothing now is sent the rest at
            // its next flush.
            let _sent = client.connection.flush();
        }
        Ok(())
    }

    fn unsent(&self, id: &ClientId) -> usize {
        self.client(id)
            .map_or(0, |client| client.connection.unsent())
    }

    fn unsent_descriptors(&self, id: &ClientId) -> usize {
        self.client(id)
            .map_or(0, |client| client.connection.unsent_descriptors())
    }

    fn queued_descriptors(&self, id: &ClientId) -> usize {
        self.client(id)
            .map_or(0, |client| client.connection.queued_descriptors())
    }

    fn ledger(&self) -> Descriptors {
        self.ledger.clone()
    }
}

/// A display's state, reached from its objects: what a handler sends,
/// makes and destroys by.
#[derive(Clone)]
pub struct Handle {
    pub(crate) state: Arc<Mutex<dyn ErasedState>>,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Handle").finish_non_exhaustive()
    }
}

/// A handle that keeps no display alive.
#[derive(Clone)]
pub struct WeakHandle {
    state: Weak<Mutex<dyn ErasedState>>,
}

impl std::fmt::Debug for WeakHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("WeakHandle").finish_non_exhaustive()
    }
}

impl WeakHandle {
    /// The handle, while its display lives.
    #[must_use]
    pub fn upgrade(&self) -> Option<Handle> {
        self.state.upgrade().map(|state| Handle { state })
    }
}

impl Handle {
    /// The display's state, of handlers of `D`: none for a display of
    /// another state type.
    fn typed<D: 'static, T>(&self, act: impl FnOnce(&mut State<D>) -> T) -> Result<T, InvalidId> {
        let mut state = locked(&self.state);
        let any: &mut dyn Any = &mut *state;
        any.downcast_mut::<State<D>>().map(act).ok_or(InvalidId)
    }

    /// A handle that keeps no display alive.
    #[must_use]
    pub fn downgrade(&self) -> WeakHandle {
        WeakHandle {
            state: Arc::downgrade(&self.state),
        }
    }

    /// The interface and version of the object, or reserved id, `id`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an id the display does not hold.
    pub fn object_info(&self, id: &ObjectId) -> Result<ObjectInfo, InvalidId> {
        locked(&self.state).object_info(id)
    }

    /// `socket` served as a client of `data`.
    ///
    /// # Errors
    ///
    /// Where the socket cannot be watched.
    pub fn insert_client(
        &self,
        socket: UnixStream,
        data: Arc<dyn ClientData>,
    ) -> Result<ClientId, io::Error> {
        locked(&self.state).insert_client(socket, data)
    }

    /// The client of the object `id`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an object the display does not hold.
    pub(crate) fn get_client(&self, id: ObjectId) -> Result<ClientId, InvalidId> {
        let state = locked(&self.state);
        state.object_info(&id)?;
        Ok(id.client)
    }

    /// What the compositor keeps of the client `id`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for a client gone.
    pub fn get_client_data(&self, id: &ClientId) -> Result<Arc<dyn ClientData>, InvalidId> {
        locked(&self.state).client_data(id)
    }

    /// `act` done with each object of the client `id`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for a client gone.
    pub fn with_all_objects_for(
        &self,
        id: &ClientId,
        mut act: impl FnMut(ObjectId),
    ) -> Result<(), InvalidId> {
        let objects = locked(&self.state).all_objects_of(id)?;
        objects.into_iter().for_each(&mut act);
        Ok(())
    }

    /// The object of `protocol_id` and `interface` of the client `id`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] where it holds none.
    pub fn object_for_protocol_id(
        &self,
        id: &ClientId,
        interface: &'static Interface,
        protocol_id: u32,
    ) -> Result<ObjectId, InvalidId> {
        locked(&self.state).object_for_protocol_id(id, interface, protocol_id)
    }

    /// An object of `interface` and `version` the server makes for the
    /// client `id`, served by `data`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for a client gone, a display of another state type, or
    /// the server's ids used up.
    pub(crate) fn create_object<D: 'static>(
        &self,
        id: &ClientId,
        interface: &'static Interface,
        version: u32,
        data: Arc<dyn ObjectData<D>>,
    ) -> Result<ObjectId, InvalidId> {
        self.typed::<D, _>(|state| {
            state
                .client_mut(id)?
                .create_object(interface, version, data)
        })?
    }

    /// The reserved id `id` made an object, served by `data`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an id not reserved, of a client gone, or a display
    /// of another state type.
    pub(crate) fn initialise<D: 'static>(
        &self,
        id: &ObjectId,
        data: Arc<dyn ObjectData<D>>,
    ) -> Result<(), InvalidId> {
        self.typed::<D, _>(|state| state.client_mut(&id.client)?.initialise(id, data))?
    }

    /// The object `id` destroyed by the server: its client told, its
    /// destructor run at the display's next clean-up. Called from outside
    /// by `atomos-wayland`'s `tests/clients.rs` (rule 47).
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an object the display does not hold.
    pub fn destroy_object<D: 'static>(&self, id: &ObjectId) -> Result<(), InvalidId> {
        self.typed::<D, _>(|state| {
            let mut destructors = std::mem::take(&mut state.destructors);
            let destroyed = state
                .client_mut(&id.client)
                .and_then(|client| client.destroy_object(id, &mut destructors));
            state.destructors = destructors;
            destroyed
        })?
    }

    /// `message` sent on its object. An event newer than its object is a
    /// fault of the handler that sends it: a build with debug assertions
    /// stops at it, once the display's lock is let go.
    ///
    /// # Errors
    ///
    /// [`Unsent::Invalid`] for an object the display does not hold, or an
    /// event or arguments its interface does not have; [`Unsent::Newer`]
    /// for an event newer than its object, which is not sent.
    pub fn send_event(&self, message: Message<ObjectId, BorrowedFd<'_>>) -> Result<(), Unsent> {
        let sent = self.offer_event(message);
        let newer = match &sent {
            Err(newer @ Unsent::Newer { .. }) => Some(newer.to_string()),
            _ => None,
        };
        debug_assert!(newer.is_none(), "{}", newer.unwrap_or_default());
        sent
    }

    /// `message` sent on its object, or why not, as [`Handle::send_event`]
    /// sends it without its assertion: the handle's own call, and the
    /// display's tests of the refusal itself.
    pub(crate) fn offer_event(
        &self,
        message: Message<ObjectId, BorrowedFd<'_>>,
    ) -> Result<(), Unsent> {
        locked(&self.state).send_event(message)
    }

    /// The data of the object `id`, as its handler's type.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an object the display does not hold, or of data of
    /// another type.
    pub(crate) fn get_object_data_any(
        &self,
        id: &ObjectId,
    ) -> Result<Arc<dyn Any + Send + Sync>, InvalidId> {
        locked(&self.state).object_data_any(id)
    }

    /// The client of `object` told `wl_display.error` `code` on it, with
    /// `message`, and ended.
    pub fn post_error(&self, object: &ObjectId, code: u32, message: &str) {
        locked(&self.state).post_error(object, code, message);
    }

    /// The client `id` told `wl_display.error` `code` on its `wl_display`,
    /// with `message`, and ended: nothing for a client gone.
    pub fn post_display_error(&self, id: &ClientId, code: u32, message: &str) {
        let mut state = locked(&self.state);
        if let Ok(display) = state.object_for_protocol_id(id, &crate::core::WL_DISPLAY_INTERFACE, 1)
        {
            state.post_error(&display, code, message);
        }
    }

    /// The client `id` ended for `reason`: read and sent no more, the
    /// display's wait woken for its clean-up, and its socket closed at that
    /// clean-up, after its objects' destructors. Ended for a protocol
    /// error, it is told it first, as [`Handle::post_error`] tells it: on
    /// the object the error names, where the client holds it, else on its
    /// `wl_display` -- wayland-backend 0.3.17 told it nothing -- and the
    /// reason its data is given names the object it was told on.
    pub fn kill_client(&self, id: &ClientId, reason: DisconnectReason) {
        locked(&self.state).kill_client(id, reason);
    }

    /// A global of `interface` at `version`, bound by `handler`: told to
    /// no client and bound by none where the display's handlers are of
    /// another state type than `D`.
    pub(crate) fn create_global<D: 'static>(
        &self,
        interface: &'static Interface,
        version: u32,
        handler: Arc<dyn GlobalHandler<D>>,
    ) -> GlobalId {
        locked(&self.state).create_global(interface, version, Box::new(handler))
    }

    /// The global `id` disabled: told removed, and bound no more.
    pub fn disable_global(&self, id: &GlobalId) {
        locked(&self.state).disable_global(id);
    }

    /// The global `id` removed: its name given to no other global.
    pub fn remove_global(&self, id: &GlobalId) {
        // The global's handler is dropped outside the lock.
        let removed = locked(&self.state).remove_global(id);
        drop(removed);
    }

    /// What the global `id` is. Called from outside by `atomos-wayland`'s
    /// tests of the versions its globals are made at (`tests/viewporter.rs`
    /// and the others; rule 47).
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for a global gone.
    pub fn global_info(&self, id: &GlobalId) -> Result<GlobalInfo, InvalidId> {
        locked(&self.state).global_info(id)
    }

    /// What is queued for the client `id` sent, as much as its socket
    /// takes; for every client where `id` is none.
    ///
    /// # Errors
    ///
    /// `WouldBlock` where the client's socket took less than all of it;
    /// what the kernel answered where it failed.
    pub fn flush(&self, id: Option<&ClientId>) -> Result<(), io::Error> {
        locked(&self.state).flush(id)
    }

    /// The bytes queued for the client `id`, not yet sent.
    #[must_use]
    pub fn unsent(&self, id: &ClientId) -> usize {
        locked(&self.state).unsent(id)
    }

    /// The descriptors of the server's own queued for the client `id`, not
    /// yet sent: while the display serves the client, at most
    /// [`crate::bounds::OUTGOING_DESCRIPTORS`], as its bytes
    /// ([`Self::unsent`]) are at most [`crate::bounds::OUTGOING_BYTES`] --
    /// the message that comes past either ends it, and its queue stays
    /// until the clean-up. Called from outside by the fuzz targets that
    /// withhold what their client is sent (`atomos_fuzz::wayland`, which
    /// `drive_compositor` and the harness's `drive_*` targets share).
    #[must_use]
    pub fn unsent_descriptors(&self, id: &ClientId) -> usize {
        locked(&self.state).unsent_descriptors(id)
    }

    /// The descriptors the client `id` sent that no request has taken yet.
    /// Called from outside by the fuzz target `read_wire_message`, which
    /// holds the ledger to them (rule 47).
    #[must_use]
    pub fn queued_descriptors(&self, id: &ClientId) -> usize {
        locked(&self.state).queued_descriptors(id)
    }

    /// The display's one ledger of the descriptors each client has it
    /// keep: the one every keeper counts in.
    #[must_use]
    pub fn descriptors(&self) -> Descriptors {
        locked(&self.state).ledger()
    }
}
