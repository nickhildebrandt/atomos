// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The client's side of a fuzz input: requests written on the wire as a
//! client of libwayland writes them, each read from the input.
//!
//! The input is a sequence of records. A record's first byte picks what
//! happens:
//!
//! - **A request**, for a byte below [`ACT_BASE`]: the byte picks one of
//!   the objects the client holds, the next byte one of the requests its
//!   interface has at the object's version, and the arguments follow, each
//!   read as its type in the signature says (`Driver::argument`). A
//!   `new_id` is the client's next id, and the object is held with the
//!   interface the request makes; a destructor lets the object go.
//! - **An act of the compositor**, for a byte from [`ACT_BASE`] on and
//!   below [`WITHHOLD`]: [`Harness::act`] with the [`Act`] the byte picks.
//! - **The client stops reading**, for [`WITHHOLD`]: what it is sent waits
//!   for it, in its socket and then in the display's queue for it, across
//!   every record until the next [`WITHHOLD`], at which it reads all of it
//!   and reads on.
//!
//! After each record the display dispatches the client and flushes, and
//! whatever the client was sent is read, where it reads, and dropped,
//! descriptors closed; the caller is told of each turn ([`Turn`]), so that
//! it holds what the display holds for the client to the display's bounds
//! after every one. A run ends where the input does -- the client then
//! reads what waits for it -- or where the client was ended.
//!
//! The objects a run starts with are the display, its registry, and each
//! global the target asks for, bound at the version the compositor serves.
//! Objects of `wl_display` and `wl_registry` are never picked: their
//! requests are the backend's.

use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use atomos_syscall::fs::MemfdFlags;
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
use atomos_wayland_server::protocol::{AllowNull, ArgumentType, Interface};
use atomos_wayland_server::{Client, ClientId, Display};

use crate::access::{Access, ClientAccess};
use crate::harness::{Act, Harness};

/// The first record byte that is an act rather than a request.
pub const ACT_BASE: u8 = 0xF0;

/// The record byte at which the client stops reading what it is sent, or,
/// where it had stopped, reads all of it and reads on; those from
/// [`ACT_BASE`] below it are acts.
pub const WITHHOLD: u8 = 0xFF;

/// Bytes of a message's header: the object's id, then its size and opcode.
const HEADER: usize = 8;

/// The longest message the backend reads, as libwayland bounds it.
const MESSAGE_BYTES: usize = 4096;

/// The longest string or array an argument is read as: a few of them fill
/// a message.
const ARGUMENT_BYTES: usize = 300;

/// The ids of each side the display of a fuzz driver keeps for one client
/// -- this driver's, `drive_compositor`'s and `read_wire_message`'s -- in
/// place of the compositor's [`crate::quota::IDS`], whose 131,072 no input
/// of a fuzzer's size reaches: few enough that a seed of fresh ids meets
/// the bound -- in 2 KiB of this driver's records, 12 KiB of
/// `read_wire_message`'s raw syncs -- and twice what the corpora's inputs
/// take besides: those of every target this driver drives 486 ids at most
/// (measured 2026-12-31, block waylandidbound), and those of
/// `drive_compositor` and `read_wire_message` fewer than their bytes allow
/// at three and twelve bytes an id, 210 and 273.
pub const IDS: usize = 1024;

/// Every global the reference compositor serves, by its interface.
#[must_use]
pub fn globals() -> Vec<&'static Interface> {
    use atomos_wayland_protocols::wayland::server::{
        wl_compositor::WlCompositor, wl_data_device_manager::WlDataDeviceManager,
        wl_output::WlOutput, wl_seat::WlSeat, wl_shm::WlShm, wl_subcompositor::WlSubcompositor,
    };
    use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase;
    use atomos_wayland_server::Resource as _;
    vec![
        WlCompositor::interface(),
        WlSubcompositor::interface(),
        WlShm::interface(),
        WlOutput::interface(),
        WlSeat::interface(),
        WlDataDeviceManager::interface(),
        XdgWmBase::interface(),
        atomos_wayland_protocols::xdg_activation::server::xdg_activation_v1::XdgActivationV1::interface(),
        atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_manager_v1::ExtSessionLockManagerV1::interface(),
        atomos_wayland_protocols::security_context::server::wp_security_context_manager_v1::WpSecurityContextManagerV1::interface(),
        atomos_wayland_protocols::presentation_time::server::wp_presentation::WpPresentation::interface(),
        atomos_wayland_protocols::viewporter::server::wp_viewporter::WpViewporter::interface(),
        atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1::interface(),
        atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1::interface(),
        atomos_wayland_protocols::ext_data_control::server::ext_data_control_manager_v1::ExtDataControlManagerV1::interface(),
        atomos_wayland_protocols::atomos_clipboard_history::server::atomos_clipboard_history_v1::AtomosClipboardHistoryV1::interface(),
        atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gestures_v1::ZwpPointerGesturesV1::interface(),
        atomos_wayland_protocols::pointer_constraints::server::zwp_pointer_constraints_v1::ZwpPointerConstraintsV1::interface(),
        atomos_wayland_protocols::relative_pointer::server::zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1::interface(),
        atomos_wayland_protocols::fifo::server::wp_fifo_manager_v1::WpFifoManagerV1::interface(),
        atomos_wayland_protocols::commit_timing::server::wp_commit_timing_manager_v1::WpCommitTimingManagerV1::interface(),
        atomos_wayland_protocols::tearing_control::server::wp_tearing_control_manager_v1::WpTearingControlManagerV1::interface(),
        atomos_wayland_protocols::xdg_toplevel_tag::server::xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1::interface(),
        atomos_wayland_protocols::xdg_session_management::server::xdg_session_manager_v1::XdgSessionManagerV1::interface(),
        atomos_wayland_protocols::single_pixel_buffer::server::wp_single_pixel_buffer_manager_v1::WpSinglePixelBufferManagerV1::interface(),
        atomos_wayland_protocols::alpha_modifier::server::wp_alpha_modifier_v1::WpAlphaModifierV1::interface(),
        atomos_wayland_protocols::atomos_motion::server::atomos_motion_manager_v1::AtomosMotionManagerV1::interface(),
        atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_manager_v1::AtomosProtectedSurfaceManagerV1::interface(),
        atomos_wayland_protocols::xdg_dialog::server::xdg_wm_dialog_v1::XdgWmDialogV1::interface(),
    ]
}

/// What a run ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ending {
    /// The input was read to its end with the client still connected.
    Served,
    /// The compositor ended the client: the interface named and the code
    /// posted, or no protocol error where it only disconnected it.
    Ended(Option<(String, u32)>),
}

/// A turn of a run, after which the caller is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// The display dispatched the client and flushed what it had for it.
    Dispatched,
    /// The client read all it was sent.
    Read,
}

/// An object the client holds: its id, interface and version.
#[derive(Debug, Clone, Copy)]
struct Held {
    id: u32,
    interface: &'static Interface,
    version: u32,
}

/// A client speaking to a [`Harness`] over a socket pair, its requests
/// read from an input.
#[derive(Debug)]
pub struct Driver {
    display: Display<Harness>,
    harness: Harness,
    access: Arc<ClientAccess>,
    client: Client,
    socket: UnixStream,
    /// A second client, which only asks whether it is served: its end, and
    /// its id as the display serves it.
    neighbour: UnixStream,
    neighbour_id: ClientId,
    objects: Vec<Held>,
    next_id: u32,
    /// The globals the run binds.
    bound: Vec<&'static Interface>,
    /// What the client was sent and has not yet been read as whole
    /// events: a message may come in parts.
    incoming: Vec<u8>,
    /// Whether the client reads what it is sent after each record.
    reading: bool,
}

/// One message, as it is framed on the wire, and the descriptors that go
/// with it.
struct Message {
    words: Vec<u8>,
    descriptors: Vec<OwnedFd>,
}

/// A record's bytes, read from the front; what is missing reads as nought.
struct Bytes<'a> {
    data: &'a [u8],
}

impl Bytes<'_> {
    fn byte(&mut self) -> u8 {
        match self.data.split_first() {
            Some((first, rest)) => {
                self.data = rest;
                *first
            }
            None => 0,
        }
    }

    fn word(&mut self) -> u32 {
        u32::from_le_bytes([self.byte(), self.byte(), self.byte(), self.byte()])
    }

    fn take(&mut self, length: usize) -> &[u8] {
        let (taken, rest) = self.data.split_at(length.min(self.data.len()));
        self.data = rest;
        taken
    }

    const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// An abstract socket's name, new for each listening socket a run makes.
fn listener_name() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Ordering: Relaxed -- a sequence that only makes the socket names unique; nothing
    // else is published through it.
    format!(
        "atomos-wayland-harness-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

impl Driver {
    /// A display with the reference compositor, and a client of `access`
    /// that bound each global named in `globals` -- by its interface's name,
    /// one of [`globals`] -- that the compositor lets it see.
    ///
    /// # Errors
    ///
    /// Where the display, its sockets or its seat's keymap cannot be made:
    /// resources the kernel refuses, which no input changes.
    pub fn new(access: Access, globals: &[&str]) -> Result<Self, std::io::Error> {
        let display = Display::<Harness>::new(IDS);
        let harness = Harness::new(&display.handle())?;
        let (theirs, ours) = UnixStream::pair()?;
        ours.set_nonblocking(true)?;
        let access = Arc::new(ClientAccess::new(access));
        let client = display.handle().insert_client(theirs, access.clone())?;
        let (neighbours, neighbour) = UnixStream::pair()?;
        neighbour.set_nonblocking(true)?;
        let neighbour_id = display
            .handle()
            .insert_client(neighbours, Arc::new(ClientAccess::public()))?
            .id();
        let mut driver = Self {
            display,
            harness,
            access,
            client,
            socket: ours,
            neighbour,
            neighbour_id,
            objects: Vec::new(),
            next_id: 3,
            bound: self::globals()
                .into_iter()
                .filter(|global| globals.contains(&global.name))
                .collect(),
            incoming: Vec::new(),
            reading: true,
        };
        driver.bind_globals();
        Ok(driver)
    }

    /// The compositor.
    #[must_use]
    pub const fn harness(&self) -> &Harness {
        &self.harness
    }

    /// The client as the display holds it.
    #[must_use]
    pub const fn client(&self) -> &Client {
        &self.client
    }

    /// The registry asked for, its globals read, and each the target wants
    /// bound.
    fn bind_globals(&mut self) {
        // wl_display.get_registry, the registry's id 2; its globals are
        // read before anything else drains the socket.
        let _ = sendmsg(
            &self.socket,
            &frame(1, 1, &2u32.to_ne_bytes()),
            &[],
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        );
        self.dispatched();
        let _ = self.display.flush_clients();
        let announced = self.read_globals();
        for interface in self.bound.clone() {
            let Some((name, version)) = announced
                .iter()
                .find(|(_, named, _)| named == interface.name)
                .map(|(name, _, version)| (*name, (*version).min(interface.version)))
            else {
                continue;
            };
            let id = self.next_id;
            self.next_id += 1;
            let mut body = name.to_ne_bytes().to_vec();
            push_string(&mut body, interface.name.as_bytes());
            body.extend_from_slice(&version.to_ne_bytes());
            body.extend_from_slice(&id.to_ne_bytes());
            self.send(Message {
                words: frame(2, 0, &body),
                descriptors: Vec::new(),
            });
            self.dispatch();
            self.read();
            self.objects.push(Held {
                id,
                interface,
                version,
            });
        }
    }

    /// Each `wl_registry.global` the client was sent: name, interface and
    /// version.
    fn read_globals(&mut self) -> Vec<(u32, String, u32)> {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match recvmsg(&self.socket, &mut buffer, RecvFlags::DONTWAIT) {
                Ok(received) if received.length > 0 => {
                    bytes.extend_from_slice(&buffer[..received.length]);
                }
                _ => break,
            }
        }
        globals_of(&bytes)
    }

    /// Every record of `input` played, until the input ends or the client
    /// is ended, `turned` told after each turn; at the end the client reads
    /// what waits for it.
    pub fn run(&mut self, input: &[u8], mut turned: impl FnMut(&Self, Turn)) -> Ending {
        let mut bytes = Bytes { data: input };
        while !bytes.is_empty() {
            if self.access.is_disconnected() {
                break;
            }
            let pick = bytes.byte();
            if pick == WITHHOLD {
                self.reading = !self.reading;
                if self.reading {
                    self.read();
                    turned(self, Turn::Read);
                }
                continue;
            }
            if pick >= ACT_BASE {
                let act = Act::ALL[usize::from(pick - ACT_BASE) % Act::ALL.len()];
                self.harness.act(act);
            } else if let Some(message) = self.request(pick, &mut bytes) {
                self.send(message);
            } else {
                continue;
            }
            self.dispatch();
            turned(self, Turn::Dispatched);
            if self.reading {
                self.read();
                turned(self, Turn::Read);
            }
        }
        if !self.reading {
            self.reading = true;
            self.read();
            turned(self, Turn::Read);
        }
        self.ending()
    }

    /// The display the client is served on: what it holds for the client,
    /// written and not yet sent, is asked of its handle.
    #[must_use]
    pub const fn display(&self) -> &Display<Harness> {
        &self.display
    }

    /// The client's access, which says whether and why the display ended
    /// it.
    #[must_use]
    pub fn access(&self) -> &ClientAccess {
        &self.access
    }

    /// Whether the display still serves a second client, whatever the
    /// first did: it asks `wl_display.sync` and is answered `done`.
    #[must_use]
    pub fn is_still_serving(&mut self) -> bool {
        // wl_display.sync, the callback's id 2.
        let sent = sendmsg(
            &self.neighbour,
            &frame(1, 0, &2u32.to_ne_bytes()),
            &[],
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        );
        self.dispatched();
        let _ = self.display.flush_clients();
        let mut buffer = [0u8; 64];
        let answered = recvmsg(&self.neighbour, &mut buffer, RecvFlags::DONTWAIT)
            .is_ok_and(|received| received.length >= HEADER && buffer[..4] == 2u32.to_ne_bytes());
        sent.is_ok() && answered
    }

    /// What the run ended with, so far.
    #[must_use]
    pub fn ending(&self) -> Ending {
        if !self.access.is_disconnected() {
            return Ending::Served;
        }
        Ending::Ended(
            self.access
                .protocol_error()
                .map(|error| (error.object_interface, error.code)),
        )
    }

    /// The request a record names, framed; `None` where the client holds no
    /// object with a request.
    fn request(&mut self, pick: u8, bytes: &mut Bytes<'_>) -> Option<Message> {
        if self.objects.is_empty() {
            return None;
        }
        let held = self.objects[usize::from(pick) % self.objects.len()];
        let requests: Vec<usize> = held
            .interface
            .requests
            .iter()
            .enumerate()
            .filter(|(_, request)| request.since <= held.version)
            .map(|(opcode, _)| opcode)
            .collect();
        if requests.is_empty() {
            return None;
        }
        let opcode = requests[usize::from(bytes.byte()) % requests.len()];
        let request = &held.interface.requests[opcode];
        let mut body = Vec::new();
        let mut descriptors = Vec::new();
        for argument in request.signature {
            match argument {
                ArgumentType::NewId => {
                    let id = self.next_id;
                    self.next_id += 1;
                    body.extend_from_slice(&id.to_ne_bytes());
                    if let Some(interface) = request.child_interface {
                        self.objects.push(Held {
                            id,
                            interface,
                            version: held.version.min(interface.version),
                        });
                    }
                }
                ArgumentType::Fd => descriptors.extend(descriptor(bytes.byte())),
                _ => self.argument(*argument, bytes, &mut body),
            }
        }
        if request.is_destructor {
            self.objects.retain(|other| other.id != held.id);
        }
        let words = frame(held.id, opcode, &body);
        (words.len() <= MESSAGE_BYTES).then_some(Message { words, descriptors })
    }

    /// One argument of type `argument` read from the record and written
    /// into `body`:
    ///
    /// - an `int` or a `fixed`: four bytes;
    /// - a `uint`: a byte, then for an even one four bytes as they are,
    ///   for an odd one the compositor's latest serial -- so that an
    ///   acknowledgement or a grab can name the serial it was sent;
    /// - an object: a byte, nought for null where null is allowed (the
    ///   first object otherwise), else one of the objects the client holds;
    /// - a string: a byte for its length, 255 for null where null is
    ///   allowed, then the bytes;
    /// - an array: a byte for its length, then the bytes.
    fn argument(&self, argument: ArgumentType, bytes: &mut Bytes<'_>, body: &mut Vec<u8>) {
        match argument {
            ArgumentType::Int | ArgumentType::Fixed => {
                body.extend_from_slice(&bytes.word().to_ne_bytes());
            }
            ArgumentType::Uint => {
                let value = if bytes.byte().is_multiple_of(2) {
                    bytes.word()
                } else {
                    u32::from(self.harness.serials.latest())
                };
                body.extend_from_slice(&value.to_ne_bytes());
            }
            ArgumentType::Object(nullable) => {
                let pick = bytes.byte();
                let id = if self.objects.is_empty() || (pick == 0 && nullable == AllowNull::Yes) {
                    0
                } else {
                    self.objects[usize::from(pick) % self.objects.len()].id
                };
                body.extend_from_slice(&id.to_ne_bytes());
            }
            ArgumentType::Str(nullable) => {
                let length = bytes.byte();
                if length == u8::MAX && nullable == AllowNull::Yes {
                    body.extend_from_slice(&0u32.to_ne_bytes());
                } else {
                    let text = bytes.take(usize::from(length).min(ARGUMENT_BYTES));
                    push_string(body, text);
                }
            }
            ArgumentType::Array => {
                let length = usize::from(bytes.byte()).min(ARGUMENT_BYTES);
                let array = bytes.take(length);
                push_array(body, array);
            }
            // Read by the caller: a new id is the client's next, a
            // descriptor one of the harness's own.
            ArgumentType::NewId | ArgumentType::Fd => {}
        }
    }

    /// `message` sent.
    fn send(&mut self, message: Message) {
        let borrowed: Vec<BorrowedFd<'_>> = message.descriptors.iter().map(AsFd::as_fd).collect();
        // A client already ended cannot be written to; that is the run's
        // end, which the caller sees.
        let _ = sendmsg(
            &self.socket,
            &message.words,
            &borrowed,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        );
        drop(message);
    }

    /// Both clients dispatched, each read once: the harness drives both
    /// ends in its one thread, with no loop to name the one that wrote, so
    /// it names both, and one that wrote nothing is read nothing.
    fn dispatched(&mut self) {
        let served = [self.client.id(), self.neighbour_id.clone()];
        let _read = self.display.dispatch_clients(&mut self.harness, &served);
    }

    /// The display dispatched and flushed.
    fn dispatch(&mut self) {
        // A client the backend ended is said by what `ending` reads.
        self.dispatched();
        let _ = self.display.flush_clients();
    }

    /// All the client was sent read -- its socket emptied, and again after
    /// a flush while the display still holds bytes for it --: the objects
    /// its events make held, those they destroy let go, the rest dropped,
    /// descriptors closed.
    fn read(&mut self) {
        let mut buffer = [0u8; 4096];
        loop {
            let before = self.incoming.len();
            loop {
                match recvmsg(&self.socket, &mut buffer, RecvFlags::DONTWAIT) {
                    Ok(received) if received.length > 0 => {
                        self.incoming.extend_from_slice(&buffer[..received.length]);
                    }
                    Err(error) if error.kind() == ErrorKind::Interrupted => {}
                    Ok(_) | Err(_) => break,
                }
            }
            let handle = self.display.handle().backend_handle();
            if self.incoming.len() == before || handle.unsent(&self.client.id()) == 0 {
                break;
            }
            let _ = self.display.flush_clients();
        }
        self.read_events();
    }

    /// Each whole event of what came in read, as a client's library reads
    /// it: the object a `new_id` names held -- an offer the compositor
    /// makes, which the client may then ask of -- with the interface the
    /// event makes and its sender's version, and an object a destructor
    /// event names let go. An event of an object the client does not hold
    /// is passed over by its size.
    fn read_events(&mut self) {
        while let Some(header) = self.incoming.get(..HEADER) {
            let sender = word_at(header, 0);
            let sized = word_at(header, 4);
            let size = usize::try_from(sized >> 16).unwrap_or(usize::MAX);
            if size < HEADER {
                // Never written by the backend: nothing after it can be
                // framed.
                self.incoming.clear();
                return;
            }
            let Some(body) = self.incoming.get(HEADER..size) else {
                return;
            };
            let opcode = usize::try_from(sized & 0xFFFF).unwrap_or(usize::MAX);
            let held = self.objects.iter().find(|held| held.id == sender).copied();
            if let Some(event) = held.and_then(|held| held.interface.events.get(opcode)) {
                let made = new_ids(event.signature, body);
                if let (Some(held), Some(child)) = (held, event.child_interface) {
                    for id in made {
                        self.objects.push(Held {
                            id,
                            interface: child,
                            version: held.version,
                        });
                    }
                }
                if event.is_destructor {
                    self.objects.retain(|other| other.id != sender);
                }
            }
            self.incoming.drain(..size);
        }
    }
}

/// The word at `offset` of `bytes`, nought where they end before it.
fn word_at(bytes: &[u8], offset: usize) -> u32 {
    bytes
        .get(offset..offset.saturating_add(4))
        .and_then(|word| <[u8; 4]>::try_from(word).ok())
        .map_or(0, u32::from_ne_bytes)
}

/// The ids an event's `body`, of `signature`, names as new objects: each
/// argument's place found by its type -- a word for a number, an object or
/// a new id, a length and the padded bytes for a string or an array,
/// nothing for a descriptor, which comes beside the bytes.
fn new_ids(signature: &[ArgumentType], body: &[u8]) -> Vec<u32> {
    let mut made = Vec::new();
    let mut offset = 0;
    for argument in signature {
        match argument {
            ArgumentType::NewId => {
                made.push(word_at(body, offset));
                offset = offset.saturating_add(4);
            }
            ArgumentType::Str(_) | ArgumentType::Array => {
                let length = usize::try_from(word_at(body, offset)).unwrap_or(usize::MAX);
                offset = offset
                    .saturating_add(4)
                    .saturating_add(length.saturating_add(3) & !3);
            }
            ArgumentType::Fd => {}
            ArgumentType::Int
            | ArgumentType::Uint
            | ArgumentType::Fixed
            | ArgumentType::Object(_) => {
                offset = offset.saturating_add(4);
            }
        }
    }
    made
}

/// A message to object `id`: its header, then `body`.
fn frame(id: u32, opcode: usize, body: &[u8]) -> Vec<u8> {
    let size = HEADER + body.len();
    let mut words = Vec::with_capacity(size);
    words.extend_from_slice(&id.to_ne_bytes());
    let sized = (u32::try_from(size).unwrap_or(u32::MAX) << 16)
        | u32::try_from(opcode).unwrap_or(0) & 0xFFFF;
    words.extend_from_slice(&sized.to_ne_bytes());
    words.extend_from_slice(body);
    words
}

/// A string as the wire writes it: its length with the NUL, the bytes, the
/// NUL, and padding to four bytes.
fn push_string(body: &mut Vec<u8>, text: &[u8]) {
    let length = u32::try_from(text.len() + 1).unwrap_or(u32::MAX);
    body.extend_from_slice(&length.to_ne_bytes());
    body.extend_from_slice(text);
    body.push(0);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
}

/// Each `wl_registry.global` among the events `bytes` hold, as the client
/// was sent them: name, interface and version. A message cut short ends
/// the reading; an event of another object, or a global without a name, is
/// passed over.
fn globals_of(bytes: &[u8]) -> Vec<(u32, String, u32)> {
    let mut globals = Vec::new();
    let mut at = 0;
    while bytes.len() >= at + HEADER {
        let word = |offset: usize| {
            u32::from_ne_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ])
        };
        let (object, sized) = (word(at), word(at + 4));
        let size = (sized >> 16) as usize;
        if size < HEADER || bytes.len() < at + size {
            break;
        }
        if object == 2 && sized.trailing_zeros() >= 16 && size >= HEADER + 12 {
            let name = word(at + 8);
            let length = word(at + 12) as usize;
            let text_at = at + 16;
            let padded = length.div_ceil(4) * 4;
            if length > 0 && text_at + padded + 4 <= at + size {
                let text = &bytes[text_at..text_at + length - 1];
                let version = word(text_at + padded);
                globals.push((name, String::from_utf8_lossy(text).into_owned(), version));
            }
        }
        at += size;
    }
    globals
}

/// An array as the wire writes it: its length, the bytes, and padding.
fn push_array(body: &mut Vec<u8>, array: &[u8]) {
    let length = u32::try_from(array.len()).unwrap_or(u32::MAX);
    body.extend_from_slice(&length.to_ne_bytes());
    body.extend_from_slice(array);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
}

/// A descriptor of the kind `pick` names: a memfd of a page, a listening
/// Unix socket, the read end of a pipe, or one end of a socket pair --
/// each kind a request of the crate's protocols takes, or refuses.
fn descriptor(pick: u8) -> Option<OwnedFd> {
    match pick % 4 {
        0 => {
            let memory = atomos_syscall::fs::memfd_create(
                "atomos-wayland-harness",
                MemfdFlags::ALLOW_SEALING,
            )
            .ok()?;
            let file = std::fs::File::from(memory);
            file.set_len(4096).ok()?;
            Some(OwnedFd::from(file))
        }
        1 => {
            let address = SocketAddr::from_abstract_name(listener_name()).ok()?;
            UnixListener::bind_addr(&address).ok().map(OwnedFd::from)
        }
        2 => std::io::pipe()
            .ok()
            .map(|(reader, _writer)| OwnedFd::from(reader)),
        _ => UnixStream::pair()
            .ok()
            .map(|(one, _other)| OwnedFd::from(one)),
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::net::{RecvFlags, recvmsg};
    use atomos_wayland_protocols::wayland::interfaces::WL_REGISTRY_INTERFACE;
    use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
    use atomos_wayland_protocols::wayland::server::wl_data_device::WlDataDevice;
    use atomos_wayland_protocols::xdg_shell::server::xdg_surface::XdgSurface;
    use atomos_wayland_server::Resource as _;
    use atomos_wayland_server::bounds::OUTGOING_BYTES;
    use atomos_wayland_server::protocol::{AllowNull, ArgumentType};

    use super::{
        ACT_BASE, Bytes, Driver, Ending, Held, IDS, Turn, WITHHOLD, frame, globals_of, new_ids,
    };
    use crate::access::Access;
    use crate::activation::{ActivationHandler as _, TokenData};
    use crate::compositor::IMPLEMENTATION;
    use crate::locking::locked;
    use crate::selection::SelectionHandler;
    use crate::xdg::XdgSurfaceData;

    /// An event's arguments found by their types: a string's and an
    /// array's padded bytes passed over, a descriptor taking none, and the
    /// new id after them read.
    #[test]
    fn an_event_s_new_id_is_found_past_every_kind_of_argument() {
        let mut body = vec![3, 0, 0, 0, b'a', b'b', 0, 0];
        body.extend([5, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0, 0]);
        body.extend([7, 0, 0, 0]);
        body.extend(42u32.to_ne_bytes());
        let signature = [
            ArgumentType::Str(atomos_wayland_server::protocol::AllowNull::No),
            ArgumentType::Array,
            ArgumentType::Fd,
            ArgumentType::Int,
            ArgumentType::NewId,
        ];
        assert_eq!(new_ids(&signature, &body), [42]);
        // A body cut short reads as nought where it ends.
        assert_eq!(new_ids(&signature, &body[..4]), [0]);
    }

    /// What the client is sent is read as a client's library reads it: an
    /// offer a device is sent held, with the device's version, a callback
    /// let go once done, an event of an object not held passed over, a
    /// message in parts read once whole, and a size no message has ending
    /// the reading.
    #[test]
    fn the_objects_the_compositor_makes_are_held_and_those_it_ends_let_go() {
        let mut driver = Driver::new(Access::Public, &["wl_compositor"]).expect("the harness");
        let held = driver.objects.len();
        driver.objects.push(Held {
            id: 50,
            interface: WlDataDevice::interface(),
            version: 3,
        });
        driver.objects.push(Held {
            id: 51,
            interface: WlCallback::interface(),
            version: 1,
        });
        // wl_data_device.data_offer of a new offer, 0xff000000.
        let offer = frame(50, 0, &0xFF00_0000u32.to_ne_bytes());
        // wl_callback.done, its destructor.
        let done = frame(51, 0, &7u32.to_ne_bytes());
        // An event of an object the client never held.
        let stray = frame(999, 0, &[]);
        driver.incoming.extend(&stray);
        driver.incoming.extend(&offer[..6]);
        driver.read_events();
        assert_eq!(driver.incoming.len(), 6, "a message in parts waits");
        driver.incoming.extend(&offer[6..]);
        driver.incoming.extend(&done);
        driver.read_events();
        assert_eq!(driver.incoming, Vec::<u8>::new());
        let interfaces: Vec<(u32, &str, u32)> = driver.objects[held..]
            .iter()
            .map(|held| (held.id, held.interface.name, held.version))
            .collect();
        assert_eq!(
            interfaces,
            [(50, "wl_data_device", 3), (0xFF00_0000, "wl_data_offer", 3)]
        );
        // A size shorter than a header: nothing after it can be framed.
        driver.incoming.extend([1, 0, 0, 0, 0, 0, 4, 0]);
        driver.incoming.extend(&done);
        driver.read_events();
        assert_eq!(driver.incoming, Vec::<u8>::new());
        assert_eq!(driver.objects.len(), held + 2);
    }

    /// A window made, committed, configured and its configure
    /// acknowledged: the objects are, in the order the client holds them,
    /// the compositor (0), the shell (1), the surface (2), its
    /// `xdg_surface` (3) and its window (4).
    const WINDOW: [u8; 13] = [
        0, 0, // wl_compositor.create_surface
        1, 2, 2, // xdg_wm_base.get_xdg_surface on the surface
        3, 1, // xdg_surface.get_toplevel
        2, 6,        // wl_surface.commit
        ACT_BASE, // the compositor configures
        3, 4, 1, // xdg_surface.ack_configure of the latest serial
    ];

    /// Verifies: M0.831. Technique: scenario. Oracle: observation -- a
    /// client that reads after every record is told of a dispatch and a
    /// read at each; one that stops reading is told of each dispatch alone,
    /// what it was sent waiting in its socket, until it reads again at the
    /// next [`WITHHOLD`] or at the input's end, and it then reads all of
    /// it: the same window's objects as the client that read on.
    #[test]
    fn a_client_that_stops_reading_is_sent_all_once_it_reads_again() {
        let globals = ["wl_compositor", "xdg_wm_base"];
        let mut reading = Driver::new(Access::Public, &globals).expect("the harness");
        let mut turns = Vec::new();
        let ending = reading.run(&WINDOW, |_, turn| turns.push(turn));
        assert_eq!(ending, Ending::Served);
        assert_eq!(turns, [Turn::Dispatched, Turn::Read].repeat(6));
        let mut open = vec![WITHHOLD];
        open.extend(WINDOW);
        let mut closed = open.clone();
        closed.push(WITHHOLD);
        for input in [open, closed] {
            let mut driver = Driver::new(Access::Public, &globals).expect("the harness");
            let mut turns = Vec::new();
            let ending = driver.run(&input, |driver, turn| {
                let mut buffer = [0_u8; 64];
                let waiting = recvmsg(
                    &driver.socket,
                    &mut buffer,
                    RecvFlags::PEEK | RecvFlags::DONTWAIT,
                )
                .is_ok_and(|received| received.length > 0);
                let unsent = driver
                    .display
                    .handle()
                    .backend_handle()
                    .unsent(&driver.client.id());
                turns.push((turn, waiting, unsent));
            });
            assert_eq!(ending, Ending::Served);
            let (read, dispatched) = turns.split_last().expect("turns");
            assert_eq!(read, &(Turn::Read, false, 0));
            assert_eq!(dispatched.len(), 6);
            assert!(
                dispatched
                    .iter()
                    .all(|(turn, ..)| *turn == Turn::Dispatched)
            );
            assert!(dispatched.last().is_some_and(|(_, waiting, _)| *waiting));
            assert_eq!(driver.objects.len(), reading.objects.len());
        }
    }

    /// Verifies: M0.831. Technique: boundary. Oracle: specification -- a
    /// client that reads nothing while the compositor configures its 75
    /// windows again and again is ended by the display, without a word,
    /// once what the display holds for it comes past `OUTGOING_BYTES`,
    /// and was never held more while it was served: more than half of the
    /// bound at the last turn before its end.
    #[test]
    fn a_client_that_reads_nothing_while_told_ever_more_is_ended_past_the_outgoing_bound() {
        let mut driver = driver();
        let mut input = vec![WITHHOLD];
        for window in 0..75_u8 {
            // The compositor (0) makes a surface, the shell (1) its
            // xdg_surface, which makes its window: three objects a window.
            let surface = 2 + 3 * window;
            input.extend([0, 0, 1, 2, surface, surface + 1, 1]);
        }
        input.extend([ACT_BASE; 600]);
        let mut most = 0;
        let ending = driver.run(&input, |driver, _| {
            if !driver.access.is_disconnected() {
                let handle = driver.display.handle().backend_handle();
                most = most.max(handle.unsent(&driver.client.id()));
            }
        });
        assert_eq!(ending, Ending::Ended(None));
        assert!(driver.access.backlogged());
        assert!(
            most > OUTGOING_BYTES / 2 && most <= OUTGOING_BYTES,
            "{most}"
        );
    }

    /// Verifies: M0.831. Technique: scenario. Oracle: observation -- a
    /// client that stops reading while its 75 windows are configured 200
    /// times is sent more than its socket holds, the rest kept by the
    /// display within `OUTGOING_BYTES`; once it reads again, the display
    /// is flushed as often as the socket takes more, until it holds
    /// nothing for the client, which it still serves.
    #[test]
    fn a_client_that_reads_again_after_more_than_its_socket_holds_is_sent_the_rest() {
        let mut driver = driver();
        let mut input = vec![WITHHOLD];
        for window in 0..75_u8 {
            let surface = 2 + 3 * window;
            input.extend([0, 0, 1, 2, surface, surface + 1, 1]);
        }
        input.extend([ACT_BASE; 200]);
        input.push(WITHHOLD);
        let mut turns = Vec::new();
        let ending = driver.run(&input, |driver, turn| {
            let unsent = driver
                .display()
                .handle()
                .backend_handle()
                .unsent(&driver.client().id());
            turns.push((turn, unsent, driver.access().backlogged()));
        });
        assert_eq!(ending, Ending::Served);
        let (read, dispatched) = turns.split_last().expect("turns");
        assert_eq!(read, &(Turn::Read, 0, false));
        let (turn, held, backlogged) = *dispatched.last().expect("a dispatch");
        assert_eq!((turn, backlogged), (Turn::Dispatched, false));
        assert!(held > 0 && held <= OUTGOING_BYTES, "{held}");
    }

    /// `drive_xdg_activation`'s crash of 2026-12-21: a run that binds the
    /// seat, after which the dropped harness kept the seat's state -- and its
    /// keymap's memfd -- alive, one descriptor a run, until AFL's loop ran
    /// out of them.
    #[test]
    fn a_dropped_harness_frees_its_seat_and_the_keymap_s_descriptor() {
        let mut driver = Driver::new(
            Access::Public,
            &["wl_compositor", "wl_seat", "xdg_activation_v1"],
        )
        .expect("the harness");
        let _ending = driver.run(&[0x02, 0x01, 0x80, 0x03, 0x03, 0x10, 0x00], |_, _| {});
        let seat = driver.harness().seat.shared();
        assert!(seat.upgrade().is_some());
        drop(driver);
        assert!(seat.upgrade().is_none(), "the seat outlived its harness");
    }

    /// Verifies: M0.611. Technique: scenario. Oracle: observation.
    ///
    /// `drive_pointer_gestures`' crash of 2026-12-29, red only in the fuzz
    /// stage: a run that makes gesture objects, after which the dropped
    /// harness kept the seat's state alive -- each object's data holds the
    /// seat that holds the object -- and its keymap's memfd with it, one
    /// descriptor a run, until AFL's loop ran out of them and the next
    /// harness could not be made. Observed: the seat is freed with its
    /// harness once the client made a swipe, a pinch and a hold.
    #[test]
    fn a_dropped_harness_frees_its_seat_and_its_gesture_objects() {
        let mut driver = Driver::new(
            Access::Public,
            &["wl_compositor", "wl_seat", "zwp_pointer_gestures_v1"],
        )
        .expect("the harness");
        // wl_seat.get_pointer, then zwp_pointer_gestures_v1's swipe, pinch
        // and hold of that pointer, the fourth object held.
        let ending = driver.run(&[1, 0, 2, 0, 3, 2, 1, 3, 2, 3, 3], |_, _| {});
        assert_eq!(ending, Ending::Served);
        let made: Vec<&str> = driver
            .objects
            .iter()
            .map(|held| held.interface.name)
            .collect();
        assert_eq!(
            made[made.len() - 3..],
            [
                "zwp_pointer_gesture_swipe_v1",
                "zwp_pointer_gesture_pinch_v1",
                "zwp_pointer_gesture_hold_v1"
            ]
        );
        let seat = driver.harness().seat.shared();
        drop(driver);
        assert!(seat.upgrade().is_none(), "the seat outlived its harness");
    }

    fn driver() -> Driver {
        Driver::new(Access::Public, &["wl_compositor", "xdg_wm_base"]).expect("the harness")
    }

    /// Verifies: R22.37. Technique: boundary. Oracle: specification (a
    /// global the compositor does not show the client is bound to no
    /// object, and a client that holds no object sends no request and is
    /// served).
    #[test]
    fn a_global_the_client_is_not_shown_is_left_unbound() {
        let mut driver =
            Driver::new(Access::Public, &["ext_session_lock_manager_v1"]).expect("the harness");
        assert!(
            driver.objects.is_empty(),
            "the session lock is the shell's lock alone"
        );
        assert_eq!(driver.run(&[0, 1, 2], |_, _| {}), Ending::Served);
    }

    #[test]
    fn a_well_behaved_window_is_served() {
        let mut driver = driver();
        assert_eq!(driver.run(&WINDOW, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().toplevels.len(), 1);
        assert!(driver.harness().toplevels[0].acknowledged().is_some());
        assert!(driver.is_still_serving());
    }

    #[test]
    fn an_acknowledgement_of_a_serial_never_sent_ends_the_client() {
        let mut driver = driver();
        let mut input = WINDOW[..10].to_vec();
        // xdg_surface.ack_configure of a literal serial never sent.
        input.extend([3, 4, 0, 0x39, 0x30, 0, 0]);
        assert_eq!(
            driver.run(&input, |_, _| {}),
            Ending::Ended(Some(("xdg_surface".to_owned(), 4)))
        );
        assert!(driver.is_still_serving());
    }

    /// Verifies: R22.32. Technique: error guessing -- the role state's slot
    /// of an `xdg_surface` emptied before a role object is asked of it,
    /// which no client can do: the slot is filled as the object is made
    /// and emptied as it goes. Oracle: specification -- asking for a
    /// window or a popup then is the compositor's fault, and the client is
    /// ended with `wl_display.error` `implementation`; the neighbour is
    /// served on.
    #[test]
    fn a_role_object_asked_of_an_xdg_surface_without_its_role_state_ends_the_client() {
        // The window's first two requests, and a positioner made
        // (xdg_wm_base.create_positioner, the client's object 4); then
        // xdg_surface.get_toplevel, or get_popup of no parent placed by
        // that positioner.
        let made = [&WINDOW[..5], &[1, 1]].concat();
        for asked in [&[3_u8, 1][..], &[3, 2, 0, 4]] {
            let mut driver = driver();
            assert_eq!(driver.run(&made, |_, _| {}), Ending::Served);
            let handle = driver.display.handle();
            let object = handle
                .backend_handle()
                .object_for_protocol_id(
                    &driver.client().id(),
                    XdgSurface::interface(),
                    driver.objects[3].id,
                )
                .expect("the xdg_surface");
            let xdg_surface = XdgSurface::from_id(&handle, object).expect("an xdg_surface");
            let data = xdg_surface
                .data::<XdgSurfaceData>()
                .expect("an xdg_surface's data");
            assert!(locked(&data.role).take().is_some());
            assert_eq!(
                driver.run(asked, |_, _| {}),
                Ending::Ended(Some(("wl_display".to_owned(), IMPLEMENTATION)))
            );
            assert_eq!(driver.harness().toplevels.len(), 0, "no window made");
            assert!(driver.is_still_serving());
        }
    }

    /// The seeds of `drive_selections` reach what each is named for: an
    /// offer held and received from, a primary selection offered again once
    /// the focus came back, a drag dropped and finished -- a finish before
    /// its drop would end the client --, one left and cancelled, and a copy
    /// made while the field was sensitive set again once it was plain.
    #[test]
    fn the_selection_seeds_reach_their_states() {
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/drive_selections/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let selections = || {
            Driver::new(
                Access::Public,
                &[
                    "wl_compositor",
                    "wl_seat",
                    "wl_data_device_manager",
                    "zwp_primary_selection_device_manager_v1",
                ],
            )
            .expect("the harness")
        };
        let held = |driver: &Driver, interface: &str| {
            driver
                .objects
                .iter()
                .filter(|held| held.interface.name == interface)
                .count()
        };
        let copy = seed("a-copy-offered-and-received.bin");
        let (received, let_go) = copy.split_at(copy.len() - 2);
        let mut driver = selections();
        assert_eq!(driver.run(received, |_, _| {}), Ending::Served);
        assert_eq!(held(&driver, "wl_data_offer"), 1);
        assert_eq!(driver.run(let_go, |_, _| {}), Ending::Served);
        assert_eq!(held(&driver, "wl_data_offer"), 0);
        let mut driver = selections();
        let primary = seed("a-primary-selection-offered-and-received.bin");
        assert_eq!(driver.run(&primary, |_, _| {}), Ending::Served);
        // The first offer kept, the second let go.
        assert_eq!(held(&driver, "zwp_primary_selection_offer_v1"), 1);
        let dropped = seed("a-drag-dropped-and-finished.bin");
        let drop = dropped
            .iter()
            .position(|byte| *byte == ACT_BASE + 6)
            .expect("the drop");
        let (dragging, finished) = dropped.split_at(drop);
        let mut driver = selections();
        assert_eq!(driver.run(dragging, |_, _| {}), Ending::Served);
        assert!(driver.harness().seat.is_dragging());
        assert_eq!(held(&driver, "wl_data_offer"), 1);
        assert_eq!(driver.run(finished, |_, _| {}), Ending::Served);
        assert!(!driver.harness().seat.is_dragging());
        let cancelled = seed("a-drag-left-and-cancelled.bin");
        let (going, cancel) = cancelled.split_at(cancelled.len() - 1);
        let mut driver = selections();
        assert_eq!(driver.run(going, |_, _| {}), Ending::Served);
        assert!(driver.harness().seat.is_dragging());
        assert_eq!(held(&driver, "wl_data_offer"), 2);
        assert_eq!(driver.run(cancel, |_, _| {}), Ending::Served);
        assert!(!driver.harness().seat.is_dragging());
        let marked = seed("a-copy-from-a-sensitive-field-set-again-from-a-plain-one.bin");
        let again = marked.len() - 5;
        let (copied, set_again) = marked.split_at(again);
        let mut driver = selections();
        assert_eq!(driver.run(copied, |_, _| {}), Ending::Served);
        // The copy was asked for from a sensitive field, as the selection
        // core asks the compositor.
        assert!(SelectionHandler::copies_from_sensitive_field(
            driver.harness(),
            &driver.client.id()
        ));
        // Offered to the client with the focus, marked or not.
        assert_eq!(held(&driver, "wl_data_offer"), 1);
        assert_eq!(driver.run(set_again, |_, _| {}), Ending::Served);
        assert!(!SelectionHandler::copies_from_sensitive_field(
            driver.harness(),
            &driver.client.id()
        ));
        assert_eq!(held(&driver, "wl_data_offer"), 2);
    }

    /// The seeds of `drive_data_control` reach what each is named for: the
    /// history's own source set as the primary selection without the
    /// focus, told back to its device, received from through that offer
    /// and let go; and its source set as the clipboard and received from
    /// the same way -- its own window, with the focus, offered nothing, as
    /// decision 0303 has the history's role read through data-control
    /// alone.
    #[test]
    fn the_data_control_seeds_reach_their_states() {
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/drive_data_control/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let history = || {
            Driver::new(
                Access::Shell(atomos_wayland_protocols::role::ShellRole::ClipboardHistory),
                &[
                    "wl_compositor",
                    "wl_seat",
                    "wl_data_device_manager",
                    "zwp_primary_selection_device_manager_v1",
                    "ext_data_control_manager_v1",
                ],
            )
            .expect("the harness")
        };
        let held = |driver: &Driver, interface: &str| {
            driver
                .objects
                .iter()
                .filter(|held| held.interface.name == interface)
                .count()
        };
        let told = seed("the-history-sets-the-primary-selection-and-reads-it.bin");
        let (received, let_go) = told.split_at(told.len() - 2);
        let mut driver = history();
        assert_eq!(driver.run(received, |_, _| {}), Ending::Served);
        assert_eq!(held(&driver, "ext_data_control_offer_v1"), 1);
        assert_eq!(driver.run(let_go, |_, _| {}), Ending::Served);
        assert_eq!(held(&driver, "ext_data_control_offer_v1"), 0);
        let set = seed("the-history-sets-the-clipboard.bin");
        let mut driver = history();
        assert_eq!(driver.run(&set, |_, _| {}), Ending::Served);
        assert_eq!(held(&driver, "ext_data_control_offer_v1"), 1);
        assert_eq!(held(&driver, "wl_data_offer"), 0);
    }

    /// The seed of `drive_clipboard_history` reaches what it is named for:
    /// a source given to keep as the stand-in of the clipboard's copy is
    /// made the clipboard in the step the copy's source goes -- its device
    /// offered it anew, where without it the clipboard would be none and
    /// nothing offered (D-20261224-1413-13).
    #[test]
    fn the_clipboard_history_seed_reaches_its_state() {
        let seed = std::fs::read(format!(
            "{}/../../fuzz/corpus/drive_clipboard_history/\
             a-kept-source-stands-in-when-the-clipboard-s-source-goes.bin",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the seed");
        let mut driver = Driver::new(
            Access::Shell(atomos_wayland_protocols::role::ShellRole::ClipboardHistory),
            &[
                "wl_seat",
                "ext_data_control_manager_v1",
                "atomos_clipboard_history_v1",
            ],
        )
        .expect("the harness");
        let offers = |driver: &Driver| {
            driver
                .objects
                .iter()
                .filter(|held| held.interface.name == "ext_data_control_offer_v1")
                .count()
        };
        // The last record destroys the copy's source.
        let (kept, gone) = seed.split_at(seed.len() - 2);
        assert_eq!(driver.run(kept, |_, _| {}), Ending::Served);
        assert_eq!(offers(&driver), 1);
        assert_eq!(driver.run(gone, |_, _| {}), Ending::Served);
        assert_eq!(offers(&driver), 2);
        assert!(driver.is_still_serving());
    }

    /// The seeds of `drive_pointer_gestures` reach what each is named
    /// for: a gesture of each kind played to a surface whose client made an
    /// object of each kind, objects and the surface gone mid-gesture, and
    /// the object past the client's bound ending it.
    ///
    /// Verifies: M22.425. Technique: example. Oracle: the seeds' names.
    #[test]
    fn the_gesture_seeds_reach_their_states() {
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/drive_pointer_gestures/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let globals = ["wl_compositor", "wl_seat", "zwp_pointer_gestures_v1"];
        // The client's swipe, pinch and hold objects and its surfaces.
        let held = |driver: &Driver| {
            [
                "zwp_pointer_gesture_swipe_v1",
                "zwp_pointer_gesture_pinch_v1",
                "zwp_pointer_gesture_hold_v1",
                "wl_surface",
            ]
            .map(|interface| {
                driver
                    .objects
                    .iter()
                    .filter(|held| held.interface.name == interface)
                    .count()
            })
        };
        let mut driver = Driver::new(Access::Public, &globals).expect("the harness");
        let told = seed("a-gesture-of-each-kind-told.bin");
        assert_eq!(driver.run(&told, |_, _| {}), Ending::Served);
        assert_eq!(held(&driver), [1, 1, 1, 1]);
        // Every step of the gestures was played: eight a round.
        assert_eq!(driver.harness().gesture_steps, 8);
        let mut driver = Driver::new(Access::Public, &globals).expect("the harness");
        let gone = seed("an-object-and-the-surface-gone-mid-gesture.bin");
        assert_eq!(driver.run(&gone, |_, _| {}), Ending::Served);
        // The swipe object and the surface destroyed, the rest held.
        assert_eq!(held(&driver), [0, 1, 1, 0]);
        assert!(driver.harness().gesture_steps > 1);
        let mut driver = Driver::new(Access::Public, &globals).expect("the harness");
        let past = seed("gesture-objects-past-the-bound.bin");
        assert_eq!(
            driver.run(&past, |_, _| {}),
            Ending::Ended(Some(("wl_display".to_owned(), 2)))
        );
        assert!(driver.is_still_serving());
    }

    /// The seeds of `drive_pointer_constraints` reach what each is named
    /// for: a lock held -- motions moving the pointer not at all --, ended
    /// with the focus and held again, and let go of, the pointer put at its
    /// committed hint; a confinement held to the region its commit applied;
    /// and a second constraint of a surface ending the client.
    ///
    /// Verifies: M22.373. Technique: example. Oracle: the seeds' names.
    #[test]
    fn the_constraint_seeds_reach_their_states() {
        use crate::seat::Hold;
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/drive_pointer_constraints/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let globals = [
            "wl_compositor",
            "wl_shm",
            "wl_seat",
            "zwp_pointer_constraints_v1",
            "zwp_relative_pointer_manager_v1",
        ];
        let mut driver = Driver::new(Access::Public, &globals).expect("the harness");
        let lock = seed("a-lock-held-told-relative-motion-and-let-go-at-its-hint.bin");
        // Up to the lock's end: held again after the focus came back.
        let (held, rest) = lock.split_at(lock.len() - 3);
        let (let_go, moved) = rest.split_at(2);
        assert_eq!(driver.run(held, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().seat.pointer_hold(), Hold::Locked);
        // Four motions, none of which moved the pointer from the focus's
        // place.
        assert_eq!(driver.harness().pointer_motions, 4);
        assert_eq!(driver.harness().pointer_at, (1.0, 1.0));
        assert_eq!(driver.run(let_go, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().pointer_at, (2.5, 1.5));
        assert_eq!(driver.harness().seat.pointer_hold(), Hold::Free);
        // Free, the pointer moves from the hint.
        assert_eq!(driver.run(moved, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().pointer_at, (3.5, 3.5));
        let mut driver = Driver::new(Access::Public, &globals).expect("the harness");
        let confine = seed("a-confinement-held-to-its-committed-region.bin");
        assert_eq!(driver.run(&confine, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().seat.pointer_hold(), Hold::Confined);
        let (x, y) = driver.harness().pointer_at;
        assert!(
            (0.0..2.0).contains(&x) && (0.0..2.0).contains(&y),
            "the pointer left the region: {x}, {y}"
        );
        assert_ne!(driver.harness().pointer_at, (1.0, 1.0), "never moved");
        let mut driver = Driver::new(Access::Public, &globals).expect("the harness");
        let second = seed("a-second-constraint-of-a-surface.bin");
        assert_eq!(
            driver.run(&second, |_, _| {}),
            Ending::Ended(Some(("zwp_pointer_constraints_v1".to_owned(), 1)))
        );
        assert!(driver.is_still_serving());
    }

    /// The seeds of `drive_session_management` and `drive_toplevel_tag`
    /// reach what each is named for: a window named to be restored, told
    /// so with its first configure, renamed, removed from its session and
    /// the session removed; a session asked for again by its id, restored;
    /// a second window given the first's name refused; a window tagged, and
    /// a tag of the longest kept.
    #[test]
    fn the_session_seeds_reach_their_states() {
        let corpus = |target: &str, seed: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/{target}/{seed}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let sessions = || {
            Driver::new(
                Access::Public,
                &["wl_compositor", "xdg_wm_base", "xdg_session_manager_v1"],
            )
            .expect("the harness")
        };
        let restored = corpus(
            "drive_session_management",
            "a-window-restored-renamed-and-removed.bin",
        );
        let configure = restored
            .iter()
            .position(|byte| *byte == ACT_BASE)
            .expect("the configure");
        let (named, rest) = restored.split_at(configure);
        let mut driver = sessions();
        assert_eq!(driver.run(named, |_, _| {}), Ending::Served);
        let window = driver.harness().toplevels[0].clone();
        let name = window
            .session_name()
            .map(|named| (named.session, named.name, named.restoring));
        assert_eq!(
            name,
            Some(("session-0".to_owned(), "main".to_owned(), true))
        );
        assert_eq!(driver.run(rest, |_, _| {}), Ending::Served);
        assert_eq!(window.session_name().map(|named| named.name), None);
        assert_eq!(driver.harness().sessions.in_use(), Vec::<String>::new());
        assert_eq!(driver.harness().sessions_kept, Vec::<String>::new());

        let mut driver = sessions();
        let again = corpus("drive_session_management", "a-session-asked-for-again.bin");
        assert_eq!(driver.run(&again, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().sessions.in_use(), ["session-0"]);
        assert!(driver.is_still_serving());

        let mut driver = sessions();
        let twice = corpus("drive_session_management", "a-name-in-use.bin");
        assert_eq!(
            driver.run(&twice, |_, _| {}),
            Ending::Ended(Some(("xdg_session_v1".to_owned(), 1)))
        );

        let tags = || {
            Driver::new(
                Access::Public,
                &[
                    "wl_compositor",
                    "xdg_wm_base",
                    "xdg_toplevel_tag_manager_v1",
                ],
            )
            .expect("the harness")
        };
        let mut driver = tags();
        assert_eq!(
            driver.run(
                &corpus("drive_toplevel_tag", "a-window-tagged.bin"),
                |_, _| {}
            ),
            Ending::Served
        );
        assert_eq!(driver.harness().toplevels[0].tag(), Some("main".to_owned()));
        let mut driver = tags();
        assert_eq!(
            driver.run(
                &corpus("drive_toplevel_tag", "the-longest-tag.bin"),
                |_, _| {}
            ),
            Ending::Served
        );
        assert_eq!(
            driver.harness().toplevels[0].tag().map(|tag| tag.len()),
            Some(crate::quota::TAG_BYTES)
        );
    }

    /// Verifies: R22.33. Technique: boundary -- `drive_xdg_shell`'s seed
    /// of regions made at ever new ids, past the driver's bound of ids.
    /// Oracle: specification -- every id up to [`IDS`] is taken, the next
    /// ends the client with `wl_display.no_memory` in words that name the
    /// bound, and the neighbour is served on (archreview-r168-2).
    #[test]
    fn the_fresh_ids_seed_meets_the_bound_of_ids() {
        let seed = std::fs::read(format!(
            "{}/../../fuzz/corpus/drive_xdg_shell/fresh-ids-past-the-bound.bin",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the seed");
        let mut driver = Driver::new(Access::Public, &["wl_compositor", "wl_shm", "xdg_wm_base"])
            .expect("the harness");
        assert_eq!(
            driver.run(&seed, |_, _| {}),
            Ending::Ended(Some(("wl_display".to_owned(), 2)))
        );
        let past = u32::try_from(IDS).expect("ids") + 1;
        // The id past the bound was the last the client named.
        assert_eq!(driver.next_id, past + 1);
        assert_eq!(
            driver.access.protocol_error().map(|error| error.message),
            Some(format!(
                "wl_compositor#3.create_region: new id {past} is past the ids one client may take"
            ))
        );
        assert!(driver.is_still_serving());
    }

    /// The seeds of `drive_dialog` reach what each is named for: a window
    /// made a modal dialog, the compositor told; its hint unset, set again
    /// and taken back with its object; a second dialog object of one window
    /// refused with `already_used`; and the object of a window gone inert.
    #[test]
    fn the_dialog_seeds_reach_their_states() {
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/drive_dialog/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let dialogs = || {
            Driver::new(
                Access::Public,
                &["wl_compositor", "xdg_wm_base", "xdg_wm_dialog_v1"],
            )
            .expect("the harness")
        };
        let mut driver = dialogs();
        assert_eq!(
            driver.run(&seed("a-modal-dialog.bin"), |_, _| {}),
            Ending::Served
        );
        let window = driver.harness().toplevels[0].clone();
        assert!(window.is_modal());
        assert_eq!(driver.harness().modal, [window.wl_surface().clone()]);

        let mut driver = dialogs();
        assert_eq!(
            driver.run(&seed("a-dialog-unset-and-destroyed.bin"), |_, _| {}),
            Ending::Served
        );
        assert!(!driver.harness().toplevels[0].is_modal());
        assert_eq!(
            driver.harness().modal,
            Vec::<atomos_wayland_protocols::wayland::server::wl_surface::WlSurface>::new()
        );

        let mut driver = dialogs();
        assert_eq!(
            driver.run(&seed("a-second-dialog-of-a-window.bin"), |_, _| {}),
            Ending::Ended(Some(("xdg_wm_dialog_v1".to_owned(), 0)))
        );
        assert!(driver.is_still_serving());

        let mut driver = dialogs();
        assert_eq!(
            driver.run(&seed("a-window-gone-before-its-dialog.bin"), |_, _| {}),
            Ending::Served
        );
        let window = driver.harness().toplevels[0].clone();
        assert!(!window.is_alive());
        // Its hint went with it, and its dialog's requests after changed
        // nothing.
        assert!(!window.is_modal());
        assert_eq!(
            driver.harness().modal,
            Vec::<atomos_wayland_protocols::wayland::server::wl_surface::WlSurface>::new()
        );
    }

    /// The seeds of `drive_viewporter`, `drive_presentation` and
    /// `drive_fractional_scale` reach what each is named for.
    #[test]
    fn the_display_seeds_reach_their_states() {
        let corpus = |target: &str, seed: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/{target}/{seed}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let viewporter = [
            "wl_compositor",
            "wl_subcompositor",
            "wl_shm",
            "wp_viewporter",
        ];
        for (seed, ending) in [
            ("fits.bin", Ending::Served),
            (
                "out-of-buffer.bin",
                Ending::Ended(Some(("wp_viewport".to_owned(), 2))),
            ),
            (
                "fractional.bin",
                Ending::Ended(Some(("wp_viewport".to_owned(), 1))),
            ),
        ] {
            let mut driver = Driver::new(Access::Public, &viewporter).expect("the harness");
            assert_eq!(
                driver.run(&corpus("drive_viewporter", seed), |_, _| {}),
                ending,
                "{seed}"
            );
        }
        let presentation = [
            "wl_compositor",
            "wl_subcompositor",
            "wl_shm",
            "wp_presentation",
        ];
        for seed in ["presented.bin", "replaced.bin", "subsurface-cached.bin"] {
            let mut driver = Driver::new(Access::Public, &presentation).expect("the harness");
            assert_eq!(
                driver.run(&corpus("drive_presentation", seed), |_, _| {}),
                Ending::Served
            );
            // The frame presented took every feedback it showed.
            for surface in &driver.harness().surfaces {
                let held = crate::compositor::with_state(surface, |state| {
                    state.presentation_feedback.len()
                });
                assert_eq!(held, Some(0), "{seed}");
            }
        }
        let scale = ["wl_compositor", "wp_fractional_scale_manager_v1"];
        let mut driver = Driver::new(Access::Public, &scale).expect("the harness");
        assert_eq!(
            driver.run(&corpus("drive_fractional_scale", "told.bin"), |_, _| {}),
            Ending::Served
        );
        let surface = driver.harness().surfaces[0].clone();
        assert_eq!(
            crate::fractional_scale::preferred_scale(&surface),
            atomos_display_scale::Scale::from_120ths(240)
        );
        let mut driver = Driver::new(Access::Public, &scale).expect("the harness");
        assert_eq!(
            driver.run(
                &corpus("drive_fractional_scale", "second-object.bin"),
                |_, _| {}
            ),
            Ending::Ended(Some(("wp_fractional_scale_manager_v1".to_owned(), 0)))
        );
    }

    /// The seeds of `drive_motion` reach what each is named for: a fade
    /// applied with its parent's commit and told its end once a frame is
    /// shown, a pulse that runs on past a frame until its object goes, a
    /// layer whose factor its commit applied, and each refusal.
    #[test]
    fn the_motion_seeds_reach_their_states() {
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/drive_motion/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let motion = || {
            Driver::new(
                Access::Public,
                &[
                    "wl_compositor",
                    "wl_subcompositor",
                    "wp_single_pixel_buffer_manager_v1",
                    "wp_alpha_modifier_v1",
                    "atomos_motion_manager_v1",
                ],
            )
            .expect("the harness")
        };
        let faded = seed("a-fade-run-and-ended.bin");
        let (run, shown) = faded.split_at(faded.len() - 1);
        let mut driver = motion();
        assert_eq!(driver.run(run, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().motions.len(), 1);
        assert_eq!(driver.run(shown, |_, _| {}), Ending::Served);
        assert!(driver.harness().motions.is_empty(), "told its end");
        let pulse = seed("a-pulse-shown-and-stopped.bin");
        let (shown, stopped) = pulse.split_at(pulse.len() - 2);
        let mut driver = motion();
        assert_eq!(driver.run(shown, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().motions.len(), 1, "it repeats");
        assert_eq!(driver.run(stopped, |_, _| {}), Ending::Served);
        assert!(driver.harness().motions.is_empty(), "stopped as it went");
        let mut driver = motion();
        assert_eq!(
            driver.run(&seed("a-layer-at-half.bin"), |_, _| {}),
            Ending::Served
        );
        let layer = driver.harness().surfaces[1].clone();
        assert_eq!(
            crate::compositor::with_state(&layer, |state| state.alpha_multiplier),
            Some(0x7fff_ffff)
        );
        for (name, code) in [
            ("an-unknown-motion.bin", 2),
            ("a-window-s-own-surface.bin", 0),
            ("a-move-from-nowhere.bin", 3),
        ] {
            let mut driver = motion();
            assert_eq!(
                driver.run(&seed(name), |_, _| {}),
                Ending::Ended(Some(("atomos_motion_manager_v1".to_owned(), code))),
                "{name}"
            );
            assert!(driver.is_still_serving(), "{name}");
        }
    }

    /// Verifies: REQ-COMPOSITOR-25, REQ-COMPOSITOR-26. Technique:
    /// state-transition. Oracle: specification.
    ///
    /// The seeds of `drive_protected_surface` reach what each is named
    /// for: a mark granted while a secret's field has the focus and applied
    /// by the commit, then cleared by the next; a mark refused, the surface
    /// left unmarked; a mark cleared as its object ends; a second
    /// protection object of one surface, `already_constructed`; a mark
    /// after the surface went, `no_surface`; and a surface marked whose
    /// subsurface is left out with it.
    #[test]
    fn the_protected_surface_seeds_reach_their_states() {
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/drive_protected_surface/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let protecting = || {
            Driver::new(
                Access::Public,
                &[
                    "wl_compositor",
                    "wl_subcompositor",
                    "atomos_protected_surface_manager_v1",
                ],
            )
            .expect("the harness")
        };
        let marked =
            |driver: &Driver| crate::protected_surface::is_marked(&driver.harness().surfaces[0]);
        // The last two records, the clear and its commit, four bytes.
        let granted = seed("a-mark-granted-and-cleared.bin");
        let (applied, cleared) = granted.split_at(granted.len() - 4);
        let mut driver = protecting();
        assert_eq!(driver.run(applied, |_, _| {}), Ending::Served);
        assert!(marked(&driver));
        assert_eq!(driver.run(cleared, |_, _| {}), Ending::Served);
        assert!(!marked(&driver));
        assert_eq!(driver.harness().protections_granted, 1);
        assert_eq!(driver.harness().protections_refused, 0);
        let mut driver = protecting();
        // Refused, then the manager let go: what it made lives on.
        assert_eq!(
            driver.run(&seed("a-mark-refused.bin"), |_, _| {}),
            Ending::Served
        );
        assert!(!marked(&driver));
        assert!(!crate::protected_surface::is_protected(
            &driver.harness().surfaces[0]
        ));
        assert_eq!(driver.harness().protections_granted, 0);
        assert_eq!(driver.harness().protections_refused, 1);
        let ended = seed("a-mark-cleared-by-its-object-s-end.bin");
        let (applied, ended) = ended.split_at(ended.len() - 4);
        let mut driver = protecting();
        assert_eq!(driver.run(applied, |_, _| {}), Ending::Served);
        assert!(marked(&driver));
        assert_eq!(driver.run(ended, |_, _| {}), Ending::Served);
        assert!(!marked(&driver));
        // A subsurface is left out with the surface it hangs from, its own
        // state unmarked.
        let mut driver = protecting();
        assert_eq!(
            driver.run(&seed("a-marked-surface-s-subsurface.bin"), |_, _| {}),
            Ending::Served
        );
        let surfaces = &driver.harness().surfaces;
        assert!(!crate::protected_surface::is_marked(&surfaces[1]));
        assert!(crate::protected_surface::is_protected(&surfaces[0]));
        assert!(crate::protected_surface::is_protected(&surfaces[1]));
        for (name, interface) in [
            (
                "a-second-protection-object.bin",
                "atomos_protected_surface_manager_v1",
            ),
            (
                "a-mark-after-the-surface-went.bin",
                "atomos_protected_surface_v1",
            ),
        ] {
            let mut driver = protecting();
            assert_eq!(
                driver.run(&seed(name), |_, _| {}),
                Ending::Ended(Some((interface.to_owned(), 0))),
                "{name}"
            );
            assert!(driver.is_still_serving(), "{name}");
        }
    }

    /// Verifies: REQ-COMPOSITOR-26. Technique: state-transition. Oracle:
    /// specification -- the coordinator's ruling on the design's review,
    /// section 12 A10: a mark is the tree's it was granted in.
    ///
    /// The seed `a-marked-subsurface-leaves-its-tree.bin` of
    /// `drive_protected_surface`, record by record.
    #[test]
    fn a_marked_subsurface_s_mark_lapses_as_it_leaves_its_tree_and_is_asked_anew() {
        let leaving = std::fs::read(format!(
            "{}/../../fuzz/corpus/drive_protected_surface/a-marked-subsurface-leaves-its-tree.bin",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the seed");
        let mut driver = Driver::new(
            Access::Public,
            &[
                "wl_compositor",
                "wl_subcompositor",
                "atomos_protected_surface_manager_v1",
            ],
        )
        .expect("the harness");
        // A marked subsurface leaves its tree: its mark lapses as its
        // wl_subsurface goes, stays lapsed as it joins the tree again and
        // both commit, and a mark asked there anew is granted and applies.
        // The records: the tree made and the subsurface marked, applied by
        // its parent's commit (18 bytes); its wl_subsurface destroyed (2);
        // made a subsurface again, both committed (8); marked anew and
        // committed (6).
        let (marked_there, rest) = leaving.split_at(18);
        let (left, rest) = rest.split_at(2);
        let (joined, marked_anew) = rest.split_at(8);
        let child = |driver: &Driver| {
            let surfaces = &driver.harness().surfaces;
            (
                crate::protected_surface::is_marked(&surfaces[1]),
                crate::protected_surface::is_protected(&surfaces[1]),
            )
        };
        assert_eq!(driver.run(marked_there, |_, _| {}), Ending::Served);
        assert_eq!(child(&driver), (true, true), "marked in its tree");
        assert_eq!(driver.run(left, |_, _| {}), Ending::Served);
        assert_eq!(child(&driver), (false, false), "its tree left");
        assert_eq!(driver.run(joined, |_, _| {}), Ending::Served);
        assert_eq!(child(&driver), (false, false), "a tree joined");
        assert_eq!(driver.run(marked_anew, |_, _| {}), Ending::Served);
        assert_eq!(child(&driver), (true, true), "marked anew");
        assert_eq!(driver.harness().protections_granted, 2);
    }

    /// The objects of a client of the compositor, the seat, the shell and
    /// the activation global: 0, 1, 2 and 3.
    fn shell_and_seat() -> Driver {
        Driver::new(
            Access::Public,
            &[
                "wl_compositor",
                "wl_seat",
                "xdg_wm_base",
                "xdg_activation_v1",
            ],
        )
        .expect("the harness")
    }

    /// A token the compositor made itself, with the public access it chose,
    /// for no serial, app or surface.
    fn a_public_token() -> TokenData {
        TokenData {
            serial: None,
            app_id: None,
            surface: None,
            access: Access::Public,
            client: None,
            holder: None,
            created_us: 0,
            inputs: 0,
        }
    }

    /// Verifies: R22.37. Technique: scenario. Oracle: specification
    /// (xdg-shell and xdg-activation as the harness serves them).
    ///
    /// Every act of the compositor reaches its states: with no surface,
    /// the focus and a drag go nowhere; a window and a popup configured,
    /// the popup's grab for a serial never sent dismissed, the window
    /// maximised, both dismissed; the focus given, a cursor hidden for the
    /// entry's serial, a token granted for the latest serial, and one never
    /// made refused; the window unmaximised, which sizes nothing, and a
    /// second popup's grab for the latest serial granted.
    #[test]
    fn every_act_of_the_compositor_reaches_the_windows_popups_and_tokens() {
        let mut driver = shell_and_seat();
        assert_eq!(
            driver.run(&[ACT_BASE + 3, ACT_BASE + 5], |_, _| {}),
            Ending::Served
        );
        assert_eq!(driver.harness().seat.keyboard_focus(), None);
        let mut input = vec![
            0, 0, // wl_compositor.create_surface: 4
            2, 2, 4, // xdg_wm_base.get_xdg_surface: 5
            5, 1, // xdg_surface.get_toplevel: 6
            4, 6,        // wl_surface.commit
            ACT_BASE, // configured
            5, 4, 1, // acknowledged for the latest serial
            0, 0, // another surface: 7
            2, 2, 7, // its xdg_surface: 8
            2, 1, // xdg_wm_base.create_positioner: 9
        ];
        // xdg_positioner.set_size 10 by 10, set_anchor_rect 0, 0, 1 by 1.
        input.extend([9, 1, 10, 0, 0, 0, 10, 0, 0, 0]);
        input.extend([9, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        input.extend([
            8,
            2,
            5,
            9, // xdg_surface.get_popup of the window: 10
            10,
            1,
            1,
            0,
            57,
            0,
            0,
            0, // xdg_popup.grab for serial 57, never sent
            7,
            6,        // committed
            ACT_BASE, // the popup configured
            6,
            9,            // xdg_toplevel.set_maximized
            ACT_BASE + 2, // both dismissed
            1,
            0,            // wl_seat.get_pointer: 11
            ACT_BASE + 3, // the popup's surface given the focus
            11,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0, // wl_pointer.set_cursor: hidden
            3,
            1, // xdg_activation_v1.get_activation_token: 12
            12,
            0,
            1,
            1, // set_serial: the latest, the seat
            12,
            3, // committed: granted
            3,
            2,
            3,
            b'x',
            b'y',
            b'z',
            4, // activate by a token never made
            6,
            10, // xdg_toplevel.unset_maximized: nothing to size
            0,
            0, // a third surface: 13
            2,
            2,
            13, // its xdg_surface: 14
            14,
            2,
            5,
            9, // a popup of the window: 15
            15,
            1,
            1,
            1, // its grab for the latest serial: granted
        ]);
        assert_eq!(driver.run(&input, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().popups.len(), 2);
        assert_eq!(
            driver.harness().seat.keyboard_focus().as_ref(),
            driver.harness().surfaces.get(1),
            "the popup's surface, the last alive when the focus was given"
        );
        assert!(driver.is_still_serving());
        // A token used: its surface is given the keyboard.
        let first = driver.harness.surfaces[0].clone();
        driver
            .harness
            .activation_requested(a_public_token(), first.clone());
        assert_eq!(driver.harness().seat.keyboard_focus(), Some(first));
    }

    /// Verifies: R22.37. Technique: boundary. Oracle: specification (the
    /// wire's format, as libwayland writes it).
    ///
    /// What the driver reads and writes at its edges: an input that ends
    /// reads as nought; a null string, an array, and the arguments the
    /// caller reads itself; an object without requests asks nothing; a new
    /// id of no interface named holds no object; the registry's globals
    /// read past another object's event, a global without a name, and to a
    /// message cut short; an event whose body has not all come waits; and
    /// a client ended plays nothing more.
    #[test]
    fn the_driver_reads_and_writes_the_wire_at_its_edges() {
        let mut driver = driver();
        assert_eq!(Bytes { data: &[] }.byte(), 0);
        assert_eq!(crate::access::access_of(driver.client()), Access::Public);
        let mut body = Vec::new();
        let mut bytes = Bytes {
            data: &[u8::MAX, 3, 1, 2, 3],
        };
        driver.argument(ArgumentType::Str(AllowNull::Yes), &mut bytes, &mut body);
        driver.argument(ArgumentType::Array, &mut bytes, &mut body);
        driver.argument(ArgumentType::NewId, &mut bytes, &mut body);
        driver.argument(ArgumentType::Fd, &mut bytes, &mut body);
        assert_eq!(body, [0, 0, 0, 0, 3, 0, 0, 0, 1, 2, 3, 0]);
        let held = std::mem::replace(
            &mut driver.objects,
            vec![Held {
                id: 40,
                interface: WlCallback::interface(),
                version: 1,
            }],
        );
        assert!(driver.request(0, &mut Bytes { data: &[] }).is_none());
        driver.objects = vec![Held {
            id: 2,
            interface: &WL_REGISTRY_INTERFACE,
            version: 1,
        }];
        assert!(driver.request(0, &mut Bytes { data: &[0] }).is_some());
        assert_eq!(driver.objects.len(), 1, "a bind holds no object it names");
        driver.objects = held;
        // wl_registry.global: name 7, "wl_seat", version 9.
        let mut global = 7u32.to_ne_bytes().to_vec();
        global.extend(8u32.to_ne_bytes());
        global.extend(b"wl_seat\0");
        global.extend(9u32.to_ne_bytes());
        let mut events = frame(5, 0, &[0; 4]);
        events.extend(frame(2, 0, &[1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]));
        events.extend(frame(2, 0, &global));
        let whole = events.len();
        events.extend(&frame(2, 0, &global)[..12]);
        assert_eq!(globals_of(&events), [(7, "wl_seat".to_owned(), 9)]);
        assert_eq!(globals_of(&events[..whole - 4]).len(), 0);
        let callback = frame(1, 0, &[0; 8]);
        driver.incoming.extend(&callback[..12]);
        driver.read_events();
        assert_eq!(driver.incoming.len(), 12, "a body in parts waits");
        driver.incoming.clear();
        // An acknowledgement never sent ends the client; what follows it is
        // never played.
        let mut driver = super::tests::driver();
        let mut input = WINDOW[..10].to_vec();
        input.extend([3, 4, 0, 0x39, 0x30, 0, 0]);
        input.extend(WINDOW);
        assert_eq!(
            driver.run(&input, |_, _| {}),
            Ending::Ended(Some(("xdg_surface".to_owned(), 4)))
        );
        assert_eq!(driver.harness().toplevels.len(), 1);
    }

    /// Verifies: R22.62. Technique: state-transition. Oracle:
    /// specification -- the seeds of `drive_pacing` reach what each is
    /// named for: a barrier that a frame cleared set again, and an update
    /// held behind it; one held for a time far ahead; a whole second of
    /// nanoseconds refused; and the async presentation hint applied with
    /// its commit.
    #[test]
    fn the_pacing_seeds_reach_their_states() {
        use atomos_wayland_protocols::tearing_control::server::wp_tearing_control_v1::PresentationHint;
        let corpus = |seed: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/drive_pacing/{seed}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed")
        };
        let pacing = [
            "wl_compositor",
            "wl_subcompositor",
            "wl_shm",
            "wp_fifo_manager_v1",
            "wp_commit_timing_manager_v1",
            "wp_tearing_control_manager_v1",
        ];
        let run_seed = |seed: &str| {
            let mut driver = Driver::new(Access::Public, &pacing).expect("the harness");
            let ending = driver.run(&corpus(seed), |_, _| {});
            (driver, ending)
        };
        let (driver, ending) = run_seed("barrier-waited.bin");
        assert_eq!(ending, Ending::Served);
        let waiting = crate::compositor::waiting(&driver.harness().surfaces[0]);
        assert_eq!((waiting.updates, waiting.barrier), (1, true));
        let (driver, ending) = run_seed("timed.bin");
        assert_eq!(ending, Ending::Served);
        let waiting = crate::compositor::waiting(&driver.harness().surfaces[0]);
        assert_eq!(waiting.updates, 1);
        assert_eq!(
            waiting.target,
            Some(std::time::Duration::from_secs(u64::from(u32::MAX)))
        );
        let (_, ending) = run_seed("invalid-timestamp.bin");
        assert_eq!(
            ending,
            Ending::Ended(Some(("wp_commit_timer_v1".to_owned(), 0)))
        );
        let (driver, ending) = run_seed("async-hint.bin");
        assert_eq!(ending, Ending::Served);
        let hint = crate::compositor::with_state(&driver.harness().surfaces[0], |state| {
            state.presentation_hint
        });
        assert_eq!(hint, Some(PresentationHint::Async));
    }
}
