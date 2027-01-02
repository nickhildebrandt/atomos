// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/rs/server_impl/client.rs`; the reading of a
//! request in libwayland 1.23's order, the reserved ids, the refusals in place
//! of its panics and the words of every refusal are atomos's own.
//!
//! One client, as the server holds it: its connection, its objects, and the
//! reading of its next request.
//!
//! A request is judged as libwayland's `wl_client_connection_data` judges
//! it, each failure ending the client with `wl_display.error` and nothing
//! else: an object the client does not hold is `invalid_object`; an opcode
//! its interface has not, one newer than the object's version, a frame the
//! wire format refuses ([`crate::wire::Malformed`]) or an argument that
//! names no object of its type, or a new id the client may not take, is
//! `invalid_method`. Where wayland-backend 0.3.17 panicked under its lock --
//! an event of an opcode or signature the object's interface does not
//! have, an object of another client in an event -- the event is refused
//! here, and nothing is sent ([`Unsent::Invalid`]); so is an event newer
//! than the object's version, which wayland-backend refused by a panic too
//! ([`Unsent::Newer`], at which the handle stops a test build once the lock
//! is let go).
//!
//! The codes, and the object each is posted on, are libwayland's, which a
//! client reads; the words are atomos's, in one form: what the request was
//! sent on and which it was -- `interface#id.request`, or as much of it as
//! is known; what the connection carried, no one request, is said of its
//! display, `wl_display#1` -- then, after a colon, what was wrong.

use std::ffi::CString;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use wayland_backend::protocol::{
    ANONYMOUS_INTERFACE, Argument, ArgumentType, Interface, Message, MessageDesc, ProtocolError,
    same_interface,
};

use crate::connection::{Backlogged, Connection, Filled};
use crate::core::{
    CALLBACK_DONE, DISPLAY_DELETE_ID, DISPLAY_ERROR, DISPLAY_GET_REGISTRY, DISPLAY_ID,
    DISPLAY_SYNC, IMPLEMENTATION, INVALID_METHOD, INVALID_OBJECT, NO_MEMORY, WL_DISPLAY_INTERFACE,
};
use crate::ledger::{Descriptors, Kept};
use crate::map::{Entry, ObjectMap, Role, SERVER_IDS, Untaken};
use crate::registry::Registry;
use crate::state::{ClientData, Destructor, GlobalHandler, ObjectData};
use crate::wire::{self, Arguments, Framing, Header, Malformed};
use crate::{ClientId, DisconnectReason, GlobalId, InvalidId, ObjectId, Unsent};

/// A request's arguments, each object named and each new id reserved, with
/// the ids reserved.
type Named = (Arguments<ObjectId, Kept<OwnedFd>>, Vec<ObjectId>);

/// An argument of a request that names what it may not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Misnamed {
    /// An object the client does not hold.
    Absent(u32),
    /// An object of another interface than the argument's, by its id.
    Other(u32),
    /// A new id the client may not take: 0, one in use, one of the
    /// server's side, or more than one past the highest the client took.
    NewId(u32),
    /// The next id, past the ids the display keeps for one client.
    PastBound(u32),
}

impl Misnamed {
    /// The misnamed argument a new id `id` the map left `untaken` is.
    const fn new_id(id: u32, untaken: Untaken) -> Self {
        match untaken {
            Untaken::Unavailable => Self::NewId(id),
            Untaken::PastBound => Self::PastBound(id),
        }
    }

    /// The `wl_display.error` it ends the client with: `invalid_method`,
    /// as libwayland ends it, or `no_memory` for an id past the bound, the
    /// code of every bound past which the compositor gives a client no
    /// more.
    const fn code(self) -> u32 {
        match self {
            Self::Absent(_) | Self::Other(_) | Self::NewId(_) => INVALID_METHOD,
            Self::PastBound(_) => NO_MEMORY,
        }
    }
}

impl std::fmt::Display for Misnamed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No interface's name: the words stay within what the wire carries
        // whatever the objects are ([`ERROR_BYTES`]).
        match self {
            Self::Absent(id) => write!(formatter, "object {id} is none of the client's"),
            Self::Other(id) => write!(formatter, "object {id} is not of the argument's interface"),
            Self::NewId(id) => write!(formatter, "new id {id} is not the client's to take"),
            Self::PastBound(id) => {
                write!(formatter, "new id {id} is past the ids one client may take")
            }
        }
    }
}

/// What the server found wrong, in its own words -- beside the wire's
/// ([`Malformed`]), an argument's ([`Misnamed`]) and a bind's
/// ([`crate::registry::Unbindable`]) -- each said after what it was found
/// in ([`told`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wrong {
    /// A request on an id the client holds no object at.
    NoObject,
    /// A request of an opcode its interface has not.
    NoRequest(u16),
    /// A request newer than its object.
    Newer {
        /// The request's version.
        since: u32,
        /// The object's.
        version: u32,
    },
    /// A request the server read other than its own table says.
    Misread,
    /// An object the compositor holds with data of another type than its
    /// handler's.
    OtherData,
    /// An argument the generated parse refuses.
    BadArgument,
    /// An event longer than the wire carries.
    EventTooLong,
    /// An event whose descriptor could not be duplicated.
    Unduplicated,
    /// Descriptors the kernel closed (`MSG_CTRUNC`).
    Truncated,
    /// An object the compositor makes for the client, past the ids of the
    /// server's side the display keeps for one client.
    ServerIds,
}

impl std::fmt::Display for Wrong {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoObject => formatter.write_str("no object of the client has this id"),
            Self::NoRequest(opcode) => write!(formatter, "the interface has no request {opcode}"),
            Self::Newer { since, version } => write!(
                formatter,
                "the request is of version {since}, the object of version {version}"
            ),
            Self::Misread => {
                formatter.write_str("the compositor read it other than its own table says")
            }
            Self::OtherData => {
                formatter.write_str("the compositor holds the object with data of another type")
            }
            Self::BadArgument => formatter.write_str("an argument is not one the request takes"),
            Self::EventTooLong => {
                formatter.write_str("the event would be longer than the wire carries")
            }
            Self::Unduplicated => {
                formatter.write_str("a descriptor of the event could not be duplicated")
            }
            Self::Truncated => formatter.write_str(
                "the kernel closed descriptors the client sent: the compositor's table of \
                 descriptors was full (MSG_CTRUNC)",
            ),
            Self::ServerIds => formatter.write_str(
                "the objects the compositor made for the client are past the ids one may take",
            ),
        }
    }
}

/// `wrong` said of `subject` in the server's one form: `subject: wrong`.
pub(crate) fn told(subject: &str, wrong: &dyn std::fmt::Display) -> String {
    format!("{subject}: {wrong}")
}

/// What a request was sent on, and which it was, as far as it is known:
/// `interface#id.request`, `interface#id`, or `#id`.
pub(crate) fn subject(interface: Option<&str>, id: u32, request: Option<&str>) -> String {
    let object = format!("{}#{id}", interface.unwrap_or_default());
    match request {
        Some(request) => format!("{object}.{request}"),
        None => object,
    }
}

/// The most bytes of words libwayland sends in a `wl_display.error`: its
/// buffer of 128, less the NUL (`wl_resource_post_error_vargs`).
const ERROR_BYTES: usize = 127;

/// What a client's next request asks.
pub(crate) enum Next<D: 'static> {
    /// No request is whole: the client is to be read again once its socket
    /// has something.
    Wait,
    /// The client is ended, or was at this request.
    Ended,
    /// The server served the request itself: `wl_display`'s of `opcode`.
    Served {
        /// The request's opcode.
        opcode: u16,
    },
    /// A request for the handler of an object.
    Request {
        /// The object's data, which handles it.
        handler: Arc<dyn ObjectData<D>>,
        /// The request, its objects named.
        message: Message<ObjectId, Kept<OwnedFd>>,
        /// Whether it destroys the object it is sent on.
        destructor: bool,
    },
    /// A `wl_registry.bind`, for the global's handler.
    Bind {
        /// The global's handler.
        handler: Arc<dyn GlobalHandler<D>>,
        /// The global.
        global: GlobalId,
        /// The object to be made of it, its id reserved.
        object: ObjectId,
    },
}

/// One client of a display.
pub(crate) struct ClientState<D: 'static> {
    /// Its id.
    pub(crate) id: ClientId,
    /// Its connection.
    pub(crate) connection: Connection,
    /// Its objects.
    pub(crate) map: ObjectMap<D>,
    /// The serial of the last object made.
    last_serial: u32,
    /// Whether it was ended: nothing more is read from it or sent to it.
    pub(crate) killed: bool,
    /// What the compositor keeps of it.
    pub(crate) data: Arc<dyn ClientData>,
}

impl<D> std::fmt::Debug for ClientState<D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("id", &self.id)
            .field("objects", &self.map)
            .field("killed", &self.killed)
            .finish_non_exhaustive()
    }
}

impl<D> ClientState<D> {
    /// The client of `socket`, holding its `wl_display`, and at most `ids`
    /// ids of each side.
    pub(crate) fn new(
        socket: Arc<UnixStream>,
        id: ClientId,
        data: Arc<dyn ClientData>,
        ids: usize,
    ) -> Self {
        let display = Entry {
            interface: &WL_DISPLAY_INTERFACE,
            version: 1,
            serial: 0,
            role: Some(Role::Display),
        };
        let map = ObjectMap::new(display, ids);
        data.initialised(id.clone());
        Self {
            id,
            connection: Connection::new(socket),
            map,
            last_serial: 0,
            killed: false,
            data,
        }
    }

    /// A serial for the next object.
    fn next_serial(&mut self) -> u32 {
        self.last_serial = self.last_serial.wrapping_add(1);
        self.last_serial
    }

    /// The id of the object of `protocol_id` its entry names.
    fn object_id(&self, protocol_id: u32, entry: &Entry<D>) -> ObjectId {
        ObjectId {
            protocol_id,
            serial: entry.serial,
            client: self.id.clone(),
            interface: entry.interface,
        }
    }

    /// The entry of `id`, where it is the object or reserved id `id` names.
    pub(crate) fn entry(&self, id: &ObjectId) -> Result<&Entry<D>, InvalidId> {
        self.map
            .entry(id.protocol_id)
            .filter(|entry| entry.serial == id.serial && id.client == self.id)
            .ok_or(InvalidId)
    }

    /// The object `id` names: never a reserved id.
    pub(crate) fn object(&self, id: &ObjectId) -> Result<&Entry<D>, InvalidId> {
        self.entry(id)
            .ok()
            .filter(|entry| entry.role.is_some())
            .ok_or(InvalidId)
    }

    /// The id of the object of `protocol_id` the client holds.
    pub(crate) fn object_for_protocol_id(&self, protocol_id: u32) -> Result<ObjectId, InvalidId> {
        let entry = self.map.object(protocol_id).ok_or(InvalidId)?;
        Ok(self.object_id(protocol_id, entry))
    }

    /// Every object the client holds.
    pub(crate) fn all_objects(&self) -> impl Iterator<Item = ObjectId> + '_ {
        self.map
            .all()
            .filter(|(_, entry)| entry.role.is_some())
            .map(|(id, entry)| self.object_id(id, entry))
    }

    /// An object of `interface` and `version` the server makes for the
    /// client, served by `data`; none where the server's side holds every
    /// id the display keeps for one client, at which the client is ended
    /// with `no_memory`.
    pub(crate) fn create_object(
        &mut self,
        interface: &'static Interface,
        version: u32,
        data: Arc<dyn ObjectData<D>>,
    ) -> Result<ObjectId, InvalidId> {
        let serial = self.next_serial();
        let entry = Entry {
            interface,
            version,
            serial,
            role: Some(Role::Served(data)),
        };
        let Ok(protocol_id) = self.map.insert_new(entry) else {
            self.refuse_connection(NO_MEMORY, &Wrong::ServerIds);
            return Err(InvalidId);
        };
        Ok(ObjectId {
            protocol_id,
            serial,
            client: self.id.clone(),
            interface,
        })
    }

    /// The reserved id `id` made an object, served by `data`.
    pub(crate) fn initialise(
        &mut self,
        id: &ObjectId,
        data: Arc<dyn ObjectData<D>>,
    ) -> Result<(), InvalidId> {
        let entry = self
            .map
            .entry_mut(id.protocol_id)
            .filter(|entry| entry.serial == id.serial && entry.role.is_none())
            .ok_or(InvalidId)?;
        entry.role = Some(Role::Served(data));
        Ok(())
    }

    /// The object `id` destroyed by the server: its destructor queued, its
    /// id freed and the client told.
    pub(crate) fn destroy_object(
        &mut self,
        id: &ObjectId,
        destructors: &mut Vec<Destructor<D>>,
    ) -> Result<(), InvalidId> {
        let entry = self.object(id)?;
        destructors.extend(
            Role::served(entry.role.as_ref())
                .map(|data| (Arc::clone(data), self.id.clone(), id.clone())),
        );
        self.delete(id.protocol_id);
        Ok(())
    }

    /// `protocol_id` freed, and the client told where the id is its own.
    pub(crate) fn delete(&mut self, protocol_id: u32) {
        if protocol_id < SERVER_IDS {
            self.write(
                DISPLAY_ID,
                DISPLAY_DELETE_ID,
                [Argument::Uint(protocol_id)].into_iter().collect(),
            );
        }
        self.map.remove(protocol_id);
    }

    /// `message` sent on its object, the objects it names held by this
    /// client; where its event destroys the object, the object's destructor
    /// queued in `destructors` and its id freed.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an object the client does not hold, an opcode its
    /// interface has not, an event newer than the object's version,
    /// arguments of another signature than the event's, or an object named
    /// of another client or interface.
    pub(crate) fn send_event(
        &mut self,
        message: Message<ObjectId, BorrowedFd<'_>>,
        destructors: &mut Vec<Destructor<D>>,
    ) -> Result<(), Unsent> {
        if self.killed {
            return Ok(());
        }
        let Message {
            sender_id,
            opcode,
            args,
        } = message;
        let entry = self.object(&sender_id)?;
        let description = entry
            .interface
            .events
            .get(usize::from(opcode))
            .ok_or(InvalidId)?;
        // The client parses no event its object's version has not: a
        // handler's omission, refused -- where wayland-backend 0.3.17
        // panicked, under its lock, which no panic here is under; the
        // handle stops a test build at it once the lock is let go.
        if entry.version < description.since {
            return Err(Unsent::Newer {
                interface: entry.interface.name,
                id: sender_id.protocol_id,
                event: description.name,
                since: description.since,
                version: entry.version,
            });
        }
        let role = entry.role.clone();
        let written = self.event_arguments(description, args)?;
        self.write(sender_id.protocol_id, opcode, written);
        if description.is_destructor {
            destructors.extend(
                Role::served(role.as_ref())
                    .map(|data| (Arc::clone(data), self.id.clone(), sender_id.clone())),
            );
            self.delete(sender_id.protocol_id);
        }
        Ok(())
    }

    /// The arguments of an event of `description`, each object named by
    /// its id on the wire.
    fn event_arguments<'fd>(
        &self,
        description: &MessageDesc,
        arguments: Arguments<ObjectId, BorrowedFd<'fd>>,
    ) -> Result<Arguments<u32, BorrowedFd<'fd>>, InvalidId> {
        if arguments.len() != description.signature.len() {
            return Err(InvalidId);
        }
        let mut interfaces = description.arg_interfaces.iter();
        let mut written = Arguments::new();
        for (argument, kind) in arguments.into_iter().zip(description.signature) {
            if !argument.get_type().same_type(*kind) {
                return Err(InvalidId);
            }
            written.push(match argument {
                Argument::Object(object) => {
                    let expected = interfaces.next().copied();
                    Argument::Object(self.named(&object, *kind, expected)?)
                }
                Argument::NewId(object) => {
                    Argument::NewId(self.named(&object, *kind, description.child_interface)?)
                }
                Argument::Int(value) => Argument::Int(value),
                Argument::Uint(value) => Argument::Uint(value),
                Argument::Fixed(value) => Argument::Fixed(value),
                Argument::Str(text) => Argument::Str(text),
                Argument::Array(array) => Argument::Array(array),
                Argument::Fd(descriptor) => Argument::Fd(descriptor),
            });
        }
        Ok(written)
    }

    /// The id on the wire of `object`, named in an event as an argument of
    /// `kind` whose interface is `expected`: the null object only where
    /// the argument allows it, and otherwise an object this client holds,
    /// of that interface.
    fn named(
        &self,
        object: &ObjectId,
        kind: ArgumentType,
        expected: Option<&'static Interface>,
    ) -> Result<u32, InvalidId> {
        if object.is_null() {
            return match kind {
                ArgumentType::Object(wayland_backend::protocol::AllowNull::Yes) => Ok(0),
                _ => Err(InvalidId),
            };
        }
        let entry = self.object(object)?;
        match expected {
            Some(interface)
                if !same_interface(interface, &ANONYMOUS_INTERFACE)
                    && !same_interface(interface, entry.interface) =>
            {
                Err(InvalidId)
            }
            _ => Ok(object.protocol_id),
        }
    }

    /// A message written for the client: past a bound of its queue the
    /// client is ended without a word -- as one that hung up where its
    /// socket failed -- and a message that cannot be written ends it with
    /// `wl_display.error` `implementation`.
    fn write(&mut self, sender: u32, opcode: u16, args: Arguments<u32, BorrowedFd<'_>>) {
        let message = Message {
            sender_id: sender,
            opcode,
            args,
        };
        match self.connection.write(&message) {
            Ok(()) => {}
            Err(Backlogged::Unread) => self.kill(DisconnectReason::Backlogged),
            Err(Backlogged::Closed) => self.kill(DisconnectReason::ConnectionClosed),
            Err(Backlogged::Unwritable(why)) => {
                let wrong = match why {
                    wire::Unwritable::TooLong => Wrong::EventTooLong,
                    wire::Unwritable::Descriptor => Wrong::Unduplicated,
                };
                // Said of the event: its object, and which event it was.
                let interface = self.map.entry(sender).map(|entry| entry.interface);
                let event = interface
                    .and_then(|interface| interface.events.get(usize::from(opcode)))
                    .map(|event| event.name);
                let of = subject(interface.map(|interface| interface.name), sender, event);
                self.post_display_error(IMPLEMENTATION, &told(&of, &wrong));
            }
        }
    }

    /// The client's `wl_display`.
    pub(crate) fn display(&self) -> ObjectId {
        ObjectId {
            protocol_id: DISPLAY_ID,
            serial: 0,
            client: self.id.clone(),
            interface: &WL_DISPLAY_INTERFACE,
        }
    }

    /// The client told `wl_display.error` `code` on its `wl_display`, and
    /// ended.
    pub(crate) fn post_display_error(&mut self, code: u32, message: &str) {
        self.post_error(&self.display(), code, message);
    }

    /// The client ended with `code` for what its connection carried, not
    /// any one request: said of its display, `wl_display#1: what`.
    fn refuse_connection(&mut self, code: u32, what: &dyn std::fmt::Display) {
        let display = subject(Some(WL_DISPLAY_INTERFACE.name), DISPLAY_ID, None);
        self.post_display_error(code, &told(&display, what));
    }

    /// The client told `wl_display.error` `code` on `object`, which may be
    /// any of its ids, and ended. Nothing for a client already ended.
    pub(crate) fn post_error(&mut self, object: &ObjectId, code: u32, message: &str) {
        if self.killed {
            return;
        }
        // libwayland formats the words into 128 bytes, its last the NUL: a
        // client's long string in them never makes the error too long to
        // send. The compositor is told them whole.
        let said = message
            .get(..message.floor_char_boundary(ERROR_BYTES))
            .unwrap_or_default();
        let text = CString::new(said.replace('\0', " ")).unwrap_or_default();
        let arguments = [
            Argument::Object(object.protocol_id),
            Argument::Uint(code),
            Argument::Str(Some(Box::new(text))),
        ];
        self.write(DISPLAY_ID, DISPLAY_ERROR, arguments.into_iter().collect());
        // The error goes out before the end, where the socket takes it.
        let _sent = self.connection.flush();
        self.kill(DisconnectReason::ProtocolError(ProtocolError {
            code,
            object_id: object.protocol_id,
            object_interface: object.interface.name.to_owned(),
            message: message.to_owned(),
        }));
    }

    /// The client ended for `reason`: read and sent no more, its socket
    /// shut for reading alone, and its data told. The shut makes the socket
    /// readable to the loop that watches it, so that the clean-up comes
    /// without another client's activity; the client reads its end only
    /// once the clean-up closed the socket, after its objects' destructors
    /// ran, as libwayland's `wl_client_destroy` closes it after it
    /// destroyed the client's resources. Nothing for a client already
    /// ended.
    pub(crate) fn kill(&mut self, reason: DisconnectReason) {
        if self.killed {
            return;
        }
        self.killed = true;
        self.connection.shut_reading();
        self.data.disconnected(self.id.clone(), reason);
    }

    /// The destructors of every object the client holds, for its end.
    pub(crate) fn destructors(&self) -> Vec<Destructor<D>> {
        self.map
            .all()
            .filter_map(|(id, entry)| {
                Role::served(entry.role.as_ref())
                    .map(|data| (Arc::clone(data), self.id.clone(), self.object_id(id, entry)))
            })
            .collect()
    }

    /// The client's next request, read from what its socket holds, the
    /// socket read where none is whole and `reads` has one left, which it
    /// takes ([`crate::bounds::READS`]); any failure in it ends the client.
    pub(crate) fn next(
        &mut self,
        ledger: &Descriptors,
        registry: &mut Registry<D>,
        reads: &mut usize,
    ) -> Next<D> {
        loop {
            if self.killed {
                return Next::Ended;
            }
            match wire::frame(self.connection.held()) {
                Framing::Whole(header) => return self.read(header, registry),
                Framing::TooLong(header) => {
                    self.refuse(&header, None, Malformed::TooLong);
                    return Next::Ended;
                }
                Framing::Incomplete => {
                    // The dispatch's reads are made: what the socket holds
                    // is read at the next.
                    let Some(left) = reads.checked_sub(1) else {
                        return Next::Wait;
                    };
                    *reads = left;
                    if let Some(next) = self.filled(ledger) {
                        return next;
                    }
                }
            }
        }
    }

    /// The socket read once into what is held; where nothing more is to be
    /// read now, what the client's next request then is.
    fn filled(&mut self, ledger: &Descriptors) -> Option<Next<D>> {
        match self.connection.fill(ledger, &self.id) {
            Filled::Read => None,
            Filled::Empty => Some(Next::Wait),
            // The end of the file: the client hung up, or the compositor
            // shut the socket's read side, and tells it why on its write
            // side, still open.
            Filled::Closed => {
                match self.data.shut_with() {
                    Some((code, said)) => self.post_display_error(code, said),
                    None => self.kill(DisconnectReason::ConnectionClosed),
                }
                Some(Next::Ended)
            }
            Filled::PastBound => {
                self.refuse_connection(NO_MEMORY, &crate::bounds::EXHAUSTED);
                Some(Next::Ended)
            }
            Filled::Truncated => {
                self.refuse_connection(IMPLEMENTATION, &Wrong::Truncated);
                Some(Next::Ended)
            }
        }
    }

    /// The client ended with `invalid_method` for a frame `malformed`: the
    /// request, as far as it was read, and what in its frame was wrong.
    fn refuse(&mut self, header: &Header, message: Option<&MessageDesc>, malformed: Malformed) {
        let interface = self
            .map
            .entry(header.sender)
            .map(|entry| entry.interface.name);
        let of = subject(
            interface,
            header.sender,
            message.map(|message| message.name),
        );
        self.post_display_error(INVALID_METHOD, &told(&of, &malformed.said()));
    }

    /// The request whose whole frame `header` heads, judged and read.
    fn read(&mut self, header: Header, registry: &mut Registry<D>) -> Next<D> {
        // Each refusal with libwayland 1.23.1's code and in its order
        // (`src/wayland-server.c:389-418`), which a client reads; in
        // atomos's words, which it only prints.
        let Some(entry) = self.map.object(header.sender).cloned() else {
            let of = subject(None, header.sender, None);
            self.post_display_error(INVALID_OBJECT, &told(&of, &Wrong::NoObject));
            return Next::Ended;
        };
        let name = entry.interface.name;
        let Some(description) = entry.interface.requests.get(usize::from(header.opcode)) else {
            let of = subject(Some(name), header.sender, None);
            self.post_display_error(INVALID_METHOD, &told(&of, &Wrong::NoRequest(header.opcode)));
            return Next::Ended;
        };
        if entry.version < description.since {
            let of = subject(Some(name), header.sender, Some(description.name));
            let newer = Wrong::Newer {
                since: description.since,
                version: entry.version,
            };
            self.post_display_error(INVALID_METHOD, &told(&of, &newer));
            return Next::Ended;
        }
        let arguments = match self.connection.read(header.length, description.signature) {
            Ok(arguments) => arguments,
            Err(malformed) => {
                self.refuse(&header, Some(description), malformed);
                return Next::Ended;
            }
        };
        let sender = self.object_id(header.sender, &entry);
        match entry.role.clone() {
            Some(Role::Registry) => self.bind(&sender, arguments, registry),
            Some(Role::Served(handler)) => {
                let (args, _) = match self.named_arguments(&entry, description, arguments) {
                    Ok(named) => named,
                    Err(misnamed) => {
                        self.invalid_arguments(&sender, description, misnamed);
                        return Next::Ended;
                    }
                };
                Next::Request {
                    handler,
                    message: Message {
                        sender_id: sender,
                        opcode: header.opcode,
                        args,
                    },
                    destructor: description.is_destructor,
                }
            }
            // wl_display's requests; a reserved id is no object.
            Some(Role::Display) | None => {
                let (_, created) = match self.named_arguments(&entry, description, arguments) {
                    Ok(named) => named,
                    Err(misnamed) => {
                        self.invalid_arguments(&sender, description, misnamed);
                        return Next::Ended;
                    }
                };
                self.display_request(header.opcode, &created, registry)
            }
        }
    }

    /// The client ended for a request, `of`, the server read other than
    /// its own table says: a fault of the server's, never of the client's.
    fn misread(&mut self, of: &str) -> Next<D> {
        self.post_display_error(IMPLEMENTATION, &told(of, &Wrong::Misread));
        Next::Ended
    }

    /// The client ended for a request whose argument names what it may
    /// not, `misnamed`: with `invalid_method`, as libwayland 1.23.1 ends it
    /// (`src/wayland-server.c:430-434`), or with `no_memory` for a new id
    /// past the bound ([`Misnamed::code`]).
    fn invalid_arguments(
        &mut self,
        sender: &ObjectId,
        description: &MessageDesc,
        misnamed: Misnamed,
    ) {
        let of = subject(
            Some(sender.interface.name),
            sender.protocol_id,
            Some(description.name),
        );
        self.post_display_error(misnamed.code(), &told(&of, &misnamed));
    }

    /// `wl_display.sync`, answered at once, or `wl_display.get_registry`,
    /// told every global.
    fn display_request(
        &mut self,
        opcode: u16,
        created: &[ObjectId],
        registry: &mut Registry<D>,
    ) -> Next<D> {
        let request = WL_DISPLAY_INTERFACE
            .requests
            .get(usize::from(opcode))
            .map(|request| request.name);
        let of = subject(Some(WL_DISPLAY_INTERFACE.name), DISPLAY_ID, request);
        let Some(made) = created.first() else {
            return self.misread(&of);
        };
        match opcode {
            DISPLAY_SYNC => {
                // The callback is done at once, and its id freed: it is
                // never an object to send on.
                self.write(
                    made.protocol_id,
                    CALLBACK_DONE,
                    [Argument::Uint(0)].into_iter().collect(),
                );
                self.delete(made.protocol_id);
            }
            DISPLAY_GET_REGISTRY => {
                // The id just reserved for it.
                let _reserved = self
                    .map
                    .entry_mut(made.protocol_id)
                    .map(|entry| entry.role.replace(Role::Registry));
                registry.new_registry(made, self);
            }
            _ => return self.misread(&of),
        }
        Next::Served { opcode }
    }

    /// The arguments of a request of `description` on the object `entry`,
    /// each object named and each new id reserved, with the ids reserved;
    /// the first that names no object of its type or takes an id the client
    /// may not, where one does.
    fn named_arguments(
        &mut self,
        entry: &Entry<D>,
        description: &MessageDesc,
        arguments: Arguments<u32, Kept<OwnedFd>>,
    ) -> Result<Named, Misnamed> {
        let mut interfaces = description.arg_interfaces.iter();
        let mut named = Arguments::new();
        let mut created = Vec::new();
        for argument in arguments {
            named.push(match argument {
                Argument::Object(0) => {
                    let _expected = interfaces.next();
                    Argument::Object(ObjectId::null())
                }
                Argument::Object(id) => {
                    let object = self.map.object(id).ok_or(Misnamed::Absent(id))?;
                    if let Some(expected) = interfaces.next()
                        && !same_interface(expected, &ANONYMOUS_INTERFACE)
                        && !same_interface(expected, object.interface)
                    {
                        return Err(Misnamed::Other(id));
                    }
                    Argument::Object(self.object_id(id, object))
                }
                Argument::NewId(id) => {
                    // Every generated table names the interface a request's
                    // new id makes -- the bind's, which names none, is read
                    // apart --: one that does not is refused as wayland-
                    // backend refused it.
                    let interface = description.child_interface.ok_or(Misnamed::NewId(id))?;
                    let made = self
                        .reserve(id, interface, entry.version)
                        .map_err(|untaken| Misnamed::new_id(id, untaken))?;
                    created.push(made.clone());
                    Argument::NewId(made)
                }
                Argument::Int(value) => Argument::Int(value),
                Argument::Uint(value) => Argument::Uint(value),
                Argument::Fixed(value) => Argument::Fixed(value),
                Argument::Str(text) => Argument::Str(text),
                Argument::Array(array) => Argument::Array(array),
                Argument::Fd(descriptor) => Argument::Fd(descriptor),
            });
        }
        Ok((named, created))
    }

    /// The client's `id` reserved for an object of `interface` and
    /// `version`; refused where the client may not take it.
    fn reserve(
        &mut self,
        id: u32,
        interface: &'static Interface,
        version: u32,
    ) -> Result<ObjectId, Untaken> {
        let serial = self.next_serial();
        self.map.insert_at(
            id,
            Entry {
                interface,
                version,
                serial,
                role: None,
            },
        )?;
        Ok(ObjectId {
            protocol_id: id,
            serial,
            client: self.id.clone(),
            interface,
        })
    }

    /// `wl_registry.bind`: the global its name and interface name, at a
    /// version it has, the new id reserved for its handler; the client
    /// ended with `invalid_object` on the registry for a global it may not
    /// bind, as libwayland's `registry_bind` ends it -- `wl_display`'s
    /// code, which may be posted on any object.
    fn bind(
        &mut self,
        registry_object: &ObjectId,
        arguments: Arguments<u32, Kept<OwnedFd>>,
        registry: &Registry<D>,
    ) -> Next<D> {
        // The request, named only where it is refused.
        let bind = || {
            subject(
                Some(registry_object.interface.name),
                registry_object.protocol_id,
                Some("bind"),
            )
        };
        let mut arguments = arguments.into_iter();
        let (
            Some(Argument::Uint(name)),
            Some(Argument::Str(Some(interface))),
            Some(Argument::Uint(version)),
            Some(Argument::NewId(id)),
        ) = (
            arguments.next(),
            arguments.next(),
            arguments.next(),
            arguments.next(),
        )
        else {
            // The table's signature reads these four, the string never null.
            return self.misread(&bind());
        };
        // The new id first, as libwayland's reading reserves it before
        // `registry_bind` judges the global: of no interface yet.
        let reserved = match self.reserve(id, &ANONYMOUS_INTERFACE, version) {
            Ok(reserved) => reserved,
            Err(untaken) => {
                let misnamed = Misnamed::new_id(id, untaken);
                self.post_display_error(misnamed.code(), &told(&bind(), &misnamed));
                return Next::Ended;
            }
        };
        let interface = interface.to_string_lossy().into_owned();
        let (table, global, handler) =
            match registry.check_bind(&self.id, &self.data, name, &interface, version) {
                Ok(bound) => bound,
                Err(unbindable) => {
                    // On the registry, as libwayland's `registry_bind`
                    // posts it; the refusal has no cause under it.
                    let what = unbindable.to_string();
                    self.post_error(registry_object, INVALID_OBJECT, &told(&bind(), &what));
                    return Next::Ended;
                }
            };
        if let Some(entry) = self.map.entry_mut(id) {
            entry.interface = table;
        }
        let object = ObjectId {
            interface: table,
            ..reserved
        };
        Next::Bind {
            handler,
            global,
            object,
        }
    }
}

#[cfg(test)]
mod tests;
