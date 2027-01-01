// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/rs/server_impl/common_poll.rs`,
//! `src/types/server.rs`; `wayland-server`: `src/display.rs`; the dispatch of
//! one client at a time and the clean-up of its own are atomos's own, and
//! `InitError` is named `Unmade`.
//!
//! A display: the server's side of every client's connection, and the
//! dispatch of their requests.
//!
//! A client is dispatched on its own ([`Display::dispatch_client`]): its
//! requests are read and handed to their objects' handlers, those one read
//! of its socket brings ([`crate::bounds::READS`]), and each handler is
//! called with the lock let go, so
//! that what it sends, makes and destroys reaches the display's state. A
//! request that names a new object reserves its id, and its handler answers
//! with the receipt of the object made ([`crate::DataInit::init`]) or
//! refused ([`crate::DataInit::refuse`]), which nothing else gives
//! ([`crate::Taken`]): an id is left reserved only where its client was
//! ended before its handler was reached -- its request unread, or the
//! client gone -- so no object without its data is ever served, and the
//! server never panics for a handler's omission (the porting record's P-1).
//! An object a request makes and its handler destroys at once is as any
//! other destroyed.
//!
//! A client ended -- by a protocol error, its hang-up, a bound -- is read
//! and sent no more, and its socket shut for reading, which wakes the
//! display's wait without another client's activity; its objects'
//! destructors run at the next clean-up ([`Display::clean_up`]), outside
//! the lock, which every dispatch ends with, and its socket is closed
//! after them: the client reads its end once nothing of it is left, as
//! libwayland's `wl_client_destroy` closes a connection after it destroyed
//! the client's resources.

use std::any::Any;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use wayland_backend::protocol::ObjectInfo;

use crate::client::Next;
use crate::core::WL_DISPLAY_INTERFACE;
use crate::global::{GlobalData, GlobalDispatch};
use crate::ledger::Descriptors;
use crate::meter::{Handled, Handling, Meter, Part};
use crate::state::{ClientData, Handle, State, locked};
use crate::{Client, ClientId, GlobalId, InvalidId, ObjectId, Resource};

/// The server's side of the connections of clients, whose requests are
/// handled by `D`.
#[derive(Debug)]
pub struct Display<D: 'static> {
    state: Arc<Mutex<State<D>>>,
    /// The epoll instance its clients' sockets are watched by, which its
    /// state adds each to and takes each out of.
    poll: Arc<OwnedFd>,
}

atomos_error::error! {
    /// Why a display could not be made.
    #[error("the display's epoll instance could not be made")]
    #[derive(Debug)]
    pub struct Unmade(#[source] pub io::Error);
}

impl<D: 'static> Display<D> {
    /// A display of no client and no global, whose clients may each take
    /// at most `ids` ids of each side -- of those a client names, its
    /// `wl_display` among them, and of those the server names -- which its
    /// owner states: a map of a client's objects grows to the highest id
    /// it named, so past the bound the next id ends the client with
    /// `wl_display.no_memory` (`atomos_wayland::quota::IDS`).
    ///
    /// # Errors
    ///
    /// Where no epoll instance can be made.
    pub fn new(ids: usize) -> Result<Self, Unmade> {
        let poll = Arc::new(
            atomos_syscall::event::epoll::create()
                .map_err(|errno| Unmade(io::Error::from(errno)))?,
        );
        Ok(Self {
            state: Arc::new(Mutex::new(State::new(Arc::clone(&poll), ids))),
            poll,
        })
    }

    /// The handle its objects reach it by.
    #[must_use]
    pub fn handle(&self) -> DisplayHandle {
        DisplayHandle {
            handle: self.backend_handle(),
        }
    }

    /// The handle, as the protocol's generated code takes it.
    fn backend_handle(&self) -> Handle {
        let state: Arc<Mutex<dyn crate::state::ErasedState>> =
            Arc::<Mutex<State<D>>>::clone(&self.state);
        Handle { state }
    }

    /// The clients whose sockets have something to read, or were hung up,
    /// asked without a wait: the display's epoll instance names them, so
    /// that a wake costs what the clients ready cost, whatever the number
    /// served.
    ///
    /// # Errors
    ///
    /// Where the kernel refused the wait.
    pub fn ready_clients(&self) -> Result<Vec<ClientId>, io::Error> {
        locked(&self.state).ready().map_err(io::Error::from)
    }

    /// The descriptor readable while a client has something to read: a
    /// source of the compositor's loop.
    #[must_use]
    pub fn poll_fd(&self) -> BorrowedFd<'_> {
        self.poll.as_fd()
    }

    /// Reads the requests of the client `id` and hands each to its
    /// object's handler with `data`, those whole in one read of its socket
    /// ([`crate::bounds::READS`]) -- what more it holds is read at the
    /// client's next dispatch, the display's epoll instance naming it ready
    /// meanwhile --; then the clean-up ([`Display::clean_up`]) of the destructors queued
    /// and of this client where it was ended, never of another ended
    /// meanwhile -- by an event this client's request sent it, say -- whose
    /// destructors are not this client's to run: that one waits for the
    /// next [`Display::clean_up`]. Every handler is run by `meter`, in the
    /// part of the call it belongs to, and every request the server answers
    /// itself handed to it once answered ([`crate::meter`]). How many
    /// requests were read.
    ///
    /// # Errors
    ///
    /// `WouldBlock` where nothing was read; `NotFound` for a client gone;
    /// `ConnectionAborted` for a client that was ended in this dispatch
    /// before any request of it was read.
    pub fn dispatch_client(
        &mut self,
        data: &mut D,
        id: &ClientId,
        meter: &impl Meter,
    ) -> Result<usize, io::Error> {
        let dispatched = self.dispatch_requests(data, id, meter);
        self.clean_up_of(data, Some(id), meter);
        dispatched
    }

    /// Every client ready dispatched ([`Display::dispatch_client`]), each
    /// once, in the order the epoll instance names them; then the
    /// clean-up. How many requests were read, of them all.
    ///
    /// # Errors
    ///
    /// Where the kernel refused the wait for the clients ready; a client
    /// ended or with nothing to read is no error.
    pub fn dispatch_clients(&mut self, data: &mut D) -> Result<usize, io::Error> {
        let mut dispatched = 0;
        for id in self.ready_clients()? {
            dispatched += self.dispatch_requests(data, &id, &()).unwrap_or(0);
        }
        self.clean_up(data, &());
        Ok(dispatched)
    }

    /// The requests of the client `id`, read and handed on, each handler
    /// run by `meter`, each request the server answers itself handed to it
    /// once answered.
    fn dispatch_requests(
        &self,
        data: &mut D,
        id: &ClientId,
        meter: &impl Meter,
    ) -> Result<usize, io::Error> {
        let handle = self.backend_handle();
        let mut dispatched = 0;
        let mut reads = crate::bounds::READS;
        loop {
            let next = {
                let mut state = locked(&self.state);
                let State {
                    clients,
                    registry,
                    ledger,
                    ..
                } = &mut *state;
                let client = clients
                    .get_mut(usize::try_from(id.index).unwrap_or(usize::MAX))
                    .and_then(Option::as_mut)
                    .filter(|client| client.id == *id)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                client.next(ledger, registry, &mut reads)
            };
            match next {
                Next::Wait if dispatched == 0 => return Err(io::ErrorKind::WouldBlock.into()),
                Next::Ended if dispatched == 0 => {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                Next::Wait | Next::Ended => return Ok(dispatched),
                Next::Served { opcode } => {
                    dispatched += 1;
                    // Answered under the lock, with nothing left to run: a
                    // meter counts a handler from the end of the one before
                    // it, so the reading and the answer of this request are
                    // what it counts here.
                    let handled = Handled {
                        interface: &WL_DISPLAY_INTERFACE,
                        handling: Handling::Request(opcode),
                        client: id,
                        part: Part::Requests,
                    };
                    meter.run(&handled, || {});
                }
                Next::Request {
                    handler,
                    message,
                    destructor,
                } => {
                    dispatched += 1;
                    let sender = message.sender_id.clone();
                    let handled = Handled {
                        interface: sender.interface(),
                        handling: Handling::Request(message.opcode),
                        client: id,
                        part: Part::Requests,
                    };
                    meter.run(&handled, || {
                        Arc::clone(&handler).request(&handle, data, id.clone(), message);
                    });
                    // A handler that ended the object itself queued its
                    // destructor already: it runs once, at the clean-up.
                    if destructor && self.holds(id, &sender) {
                        let handled = Handled {
                            handling: Handling::Destruction,
                            ..handled
                        };
                        meter.run(&handled, || {
                            Arc::clone(&handler).destroyed(
                                &handle,
                                data,
                                id.clone(),
                                sender.clone(),
                            );
                        });
                    }
                    if destructor {
                        self.forget_destroyed(id, &sender);
                    }
                }
                Next::Bind {
                    handler,
                    global,
                    object,
                } => {
                    dispatched += 1;
                    let handled = Handled {
                        interface: object.interface(),
                        handling: Handling::Bind,
                        client: id,
                        part: Part::Requests,
                    };
                    meter.run(&handled, || {
                        handler.bind(&handle, data, id.clone(), global, object);
                    });
                }
            }
        }
    }

    /// Whether the client `id` still holds `object`.
    fn holds(&self, id: &ClientId, object: &ObjectId) -> bool {
        locked(&self.state)
            .client(id)
            .is_ok_and(|client| client.object(object).is_ok())
    }

    /// The object `destroyed`, which a request of the client `id` destroyed,
    /// freed and its client told, where the handler did not already.
    fn forget_destroyed(&self, id: &ClientId, destroyed: &ObjectId) {
        let mut state = locked(&self.state);
        if let Ok(client) = state.client_mut(id)
            && client.object(destroyed).is_ok()
        {
            client.delete(destroyed.protocol_id);
        }
    }

    /// The clients ended taken out, and the destructors of their objects
    /// and of the objects destroyed since the last clean-up run with
    /// `data`, outside the lock, each by `meter` as the clean-up's.
    pub fn clean_up(&mut self, data: &mut D, meter: &impl Meter) {
        self.clean_up_of(data, None, meter);
    }

    /// The clean-up of every client ended, or of `only` that one.
    fn clean_up_of(&mut self, data: &mut D, only: Option<&ClientId>, meter: &impl Meter) {
        let handle = self.backend_handle();
        let (destructors, ended) = locked(&self.state).clean_up(only);
        for (object_data, client, object) in destructors {
            let handled = Handled {
                interface: object.interface(),
                handling: Handling::Destruction,
                client: &client,
                part: Part::CleanUp,
            };
            meter.run(&handled, || {
                object_data.destroyed(&handle, data, client.clone(), object);
            });
        }
        drop(ended);
    }

    /// What is queued for every client sent, as much as each socket takes.
    ///
    /// # Errors
    ///
    /// None: a client whose socket takes nothing now is sent the rest at
    /// its next flush.
    pub fn flush_clients(&mut self) -> Result<(), io::Error> {
        self.backend_handle().flush(None)
    }
}

/// A display, as its objects and handlers reach it.
#[derive(Clone)]
pub struct DisplayHandle {
    pub(crate) handle: Handle,
}

impl std::fmt::Debug for DisplayHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DisplayHandle")
            .finish_non_exhaustive()
    }
}

impl From<Handle> for DisplayHandle {
    fn from(handle: Handle) -> Self {
        Self { handle }
    }
}

impl DisplayHandle {
    /// The display's handle.
    #[must_use]
    pub fn backend_handle(&self) -> Handle {
        self.handle.clone()
    }

    /// `socket` served as a client of `data`.
    ///
    /// # Errors
    ///
    /// Where the socket cannot be watched.
    pub fn insert_client(
        &mut self,
        socket: UnixStream,
        data: Arc<dyn ClientData>,
    ) -> Result<Client, io::Error> {
        let id = self.handle.insert_client(socket, Arc::clone(&data))?;
        Ok(Client { id, data })
    }

    /// A global of `I` at `version`, bound by `D`'s [`GlobalDispatch`] with
    /// `data`.
    pub fn create_global<D, I: Resource + 'static, U: Send + Sync + 'static>(
        &self,
        version: u32,
        data: U,
    ) -> GlobalId
    where
        D: GlobalDispatch<I, U> + 'static,
    {
        self.handle.create_global::<D>(
            I::interface(),
            version,
            Arc::new(GlobalData::<I, U, D>::new(data)),
        )
    }

    /// The global `id` disabled: told removed, and bound no more.
    pub fn disable_global(&self, id: &GlobalId) {
        self.handle.disable_global(id);
    }

    /// The global `id` removed: its name given to no other global.
    pub fn remove_global(&self, id: &GlobalId) {
        self.handle.remove_global(id);
    }

    /// The interface and version of the object, or reserved id, `id`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an id the display does not hold.
    pub fn object_info(&self, id: &ObjectId) -> Result<ObjectInfo, InvalidId> {
        self.handle.object_info(id)
    }

    /// `event` sent on `resource`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an object gone.
    pub fn send_event<I: Resource>(
        &self,
        resource: &I,
        event: I::Event<'_>,
    ) -> Result<(), InvalidId> {
        let message = resource.write_event(self, event)?;
        self.handle.send_event(message).map_err(InvalidId::from)
    }

    /// The client of `resource` told `wl_display.error` `code` on it, with
    /// `message`, and ended.
    pub fn post_error<I: Resource>(&self, resource: &I, code: u32, message: &str) {
        self.handle.post_error(&resource.id(), code, message);
    }

    /// The data of the object `id`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an object gone, or one the server serves itself.
    pub fn get_object_data(
        &self,
        id: &ObjectId,
    ) -> Result<Arc<dyn Any + Send + Sync + 'static>, InvalidId> {
        self.handle.get_object_data_any(id)
    }

    /// The display's one ledger of the descriptors each client has it
    /// keep.
    #[must_use]
    pub fn descriptors(&self) -> Descriptors {
        self.handle.descriptors()
    }
}

#[cfg(test)]
pub(crate) mod tests;
