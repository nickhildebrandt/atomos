// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's session, as systemd-logind keeps it: the compositor runs
//! as the person logged in, never as root, and logind opens the devices of
//! the session's seat for it -- the DRM device, keyboards, mice and
//! touchpads -- takes them away while another session is in front, and
//! switches the virtual terminal when asked.
//!
//! The design is Mutter's, read in `src/backends/meta-launcher.c` and
//! `src/backends/native/meta-device-pool.c`; the code is atomos's own, over
//! the system bus through Debian's libdbus (decision 0041), synchronous:
//!
//! - **The session** is the one `XDG_SESSION_ID` names, asked of logind with
//!   `GetSession`; where it names none, the one logind keeps this process in
//!   (`GetSessionByPID`). Mutter falls back from a session it cannot find to
//!   the user's graphical one; here a named session logind does not know is
//!   an error, said, rather than another session taken in silence.
//! - **Control** is taken without force (`TakeControl(false)`): a session
//!   another compositor controls is refused, not taken from it.
//! - **Devices** are asked for by their numbers (`TakeDevice`), read from
//!   the device file, and given back (`ReleaseDevice`).
//! - **Being in front** is the session's `Active` property, read once and
//!   then from every `PropertiesChanged` logind says on the session, as
//!   Mutter pauses and resumes its whole backend by it.
//! - **A device paused** is said by logind's `PauseDevice`, and given again
//!   by `ResumeDevice`. Mutter ignores both; logind then waits in vain for
//!   the answer a `pause` asks for, which it asks only on a seat without
//!   virtual terminals. Here each is a [`Change`], and a `pause` is
//!   answered (`PauseDeviceComplete`) once the compositor says it stopped
//!   using the device ([`Logind::paused`]).
//! - **A switch of the virtual terminal** is the seat's `SwitchTo`, for
//!   Ctrl+Alt+F1 to F12.
//! - **logind leaving the bus** -- stopped, or restarted under a name of
//!   another owner -- is the bus's `NameOwnerChanged` for logind's name,
//!   taken only from the bus itself. It is [`Change::Lost`]: every signal
//!   of a new logind would be refused as no logind's, and the session could
//!   not follow its seat; it ends instead, said.
//!
//! Every call waits at most [`ANSWER`] for logind's answer. A signal is
//! taken only from logind -- the name's owner when the session was taken,
//! checked on each message, since the bus delivers a signal sent to the
//! compositor by name past every match rule -- so that no other process on
//! the bus can pause the compositor's devices or hand it a descriptor of its
//! own as a keyboard.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use atomos_syscall::fs::FileType;
use atomos_syscall::process::PidfdFlags;
use dbus::Message;
use dbus::arg::{PropMap, RefArg as _};
use dbus::blocking::stdintf::org_freedesktop_dbus::Properties as _;
use dbus::blocking::{LocalConnection, Proxy};
use dbus::channel::{BusType, Channel};
use dbus::message::{MatchRule, MessageType};

/// logind's name on the bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// The bus's own name and interface.
const BUS: &str = "org.freedesktop.DBus";

/// The bus's own object.
const BUS_PATH: &str = "/org/freedesktop/DBus";

/// The manager's object.
const MANAGER: &str = "/org/freedesktop/login1";

/// The manager's interface.
const MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";

/// A session's interface.
const SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";

/// A seat's interface.
const SEAT_INTERFACE: &str = "org.freedesktop.login1.Seat";

/// The interface whose signal says a property changed.
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";

/// The longest a call waits for logind's answer. logind answers from the
/// same machine at once; a call that waits longer finds it hung, and the
/// compositor says so rather than freezing with it.
pub const ANSWER: Duration = Duration::from_secs(5);

/// Why the session could not be had or asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bus could not be reached.
    #[error("the system bus could not be reached")]
    Connect(#[source] dbus::Error),
    /// logind refused, or did not answer, what it was asked.
    #[error("logind did not {asked}")]
    Refused {
        /// What it was asked, as a sentence's end.
        asked: &'static str,
        /// What the bus said.
        #[source]
        source: dbus::Error,
    },
    /// The bus refused to send the compositor its session's signals.
    #[error("the bus refused to send the compositor its session's signals")]
    Listen(#[source] dbus::Error),
    /// The session is on no seat: it has no screen or keyboard of its own.
    #[error("the session is on no seat")]
    NoSeat,
    /// The session has no virtual terminal to switch from.
    #[error("the session has no virtual terminal to switch from")]
    NoTerminal,
    /// A device's file could not be read.
    #[error("the device {path} could not be read")]
    Device {
        /// The file.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file asked for as a device is none.
    #[error("{path} is no character device")]
    NotADevice {
        /// The file.
        path: String,
    },
    /// The connection's socket could not be had for the event loop.
    #[error("the bus connection's socket could not be had for the event loop")]
    Watch(#[source] std::io::Error),
    /// The connection failed while what came was read.
    #[error("the bus connection failed while what logind said was read")]
    Read(#[source] dbus::Error),
    /// logind left the bus, or another process holds its name now.
    #[error("logind left the bus, and the session can no longer follow its seat")]
    Lost,
}

/// A device by the numbers the kernel knows it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceNumber {
    /// The driver's number.
    pub major: u32,
    /// The device's number under its driver.
    pub minor: u32,
}

impl DeviceNumber {
    /// The numbers of the character device at `path`.
    ///
    /// # Errors
    ///
    /// When the file cannot be read, or is no character device.
    pub fn of(path: &Path) -> Result<Self, Error> {
        let stat = atomos_syscall::fs::stat(path).map_err(|error| Error::Device {
            path: path.display().to_string(),
            source: error.into(),
        })?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::CharacterDevice {
            return Err(Error::NotADevice {
                path: path.display().to_string(),
            });
        }
        Ok(Self {
            major: atomos_syscall::fs::major(stat.st_rdev),
            minor: atomos_syscall::fs::minor(stat.st_rdev),
        })
    }
}

/// How logind took a device away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pausing {
    /// Asked: it waits for [`Logind::paused`] before it hands the device to
    /// another session, on a seat without virtual terminals (`pause`).
    Asked,
    /// Forced: it took the device already (`force`): on a switch of the virtual terminal,
    /// DRM's master dropped and an input device revoked. A kind of pause
    /// logind may add later is taken as this one: the device is gone from
    /// the session either way, and only an asked one is to be answered.
    Forced,
    /// The device was unplugged (`gone`).
    Gone,
}

/// What changed in the session since it was last asked.
#[derive(Debug)]
pub enum Change {
    /// The session came to the front, or left it.
    Active(bool),
    /// A device was taken away.
    Paused {
        /// The device.
        device: DeviceNumber,
        /// How.
        kind: Pausing,
    },
    /// A device was given back, opened again.
    Resumed {
        /// The device.
        device: DeviceNumber,
        /// Its new descriptor.
        fd: OwnedFd,
    },
    /// logind left the bus, or its name has another owner now: logind
    /// stopped or restarted, and what it says from now on is not taken.
    Lost,
}

/// The compositor's session, controlled through logind.
pub struct Logind {
    connection: LocalConnection,
    owner: String,
    session: dbus::Path<'static>,
    seat: String,
    seat_path: dbus::Path<'static>,
    terminal: Option<u32>,
    active: bool,
    changes: Vec<Change>,
}

impl std::fmt::Debug for Logind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Logind")
            .field("session", &self.session)
            .field("seat", &self.seat)
            .field("terminal", &self.terminal)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl Logind {
    /// The session of this process, controlled: on the system bus, or the
    /// bus at `address`; the session `XDG_SESSION_ID` names, or else the
    /// one logind keeps this process in.
    ///
    /// # Errors
    ///
    /// When the bus cannot be reached, logind knows no such session or
    /// refuses its control, or the session is on no seat.
    pub fn connect(address: Option<&str>) -> Result<Self, Error> {
        let named = std::env::var("XDG_SESSION_ID").ok();
        Self::connect_to_session(address, named.as_deref())
    }

    /// The session named `session`, or, where none is named, the one logind
    /// keeps this process in, controlled: [`Logind::connect`] with its
    /// environment read by the caller.
    ///
    /// # Errors
    ///
    /// As [`Logind::connect`].
    pub fn connect_to_session(address: Option<&str>, session: Option<&str>) -> Result<Self, Error> {
        let mut channel = match address {
            Some(address) => Channel::open_private(address).and_then(|mut channel| {
                channel.register()?;
                Ok(channel)
            }),
            None => Channel::get_private(BusType::System),
        }
        .map_err(Error::Connect)?;
        // The socket's number, which the event loop waits on, is kept only
        // where watching is on.
        channel.set_watch_enabled(true);
        let connection = LocalConnection::from(channel);
        // Who logind is on the bus now: a signal from anybody else, which
        // the bus delivers when it is sent to the compositor by name, is
        // not logind's.
        let (owner,): (String,) = connection
            .with_proxy(BUS, BUS_PATH, ANSWER)
            .method_call(BUS, "GetNameOwner", (LOGIND,))
            .map_err(refused("hold its name on the bus"))?;
        let manager = connection.with_proxy(LOGIND, MANAGER, ANSWER);
        let (path,): (dbus::Path<'static>,) = match session {
            Some(id) => manager.method_call(MANAGER_INTERFACE, "GetSession", (id,)),
            None => {
                manager.method_call(MANAGER_INTERFACE, "GetSessionByPID", (std::process::id(),))
            }
        }
        .map_err(refused("name the compositor's session"))?;
        // Listened for before anything is read, so that nothing said in
        // between is missed.
        for member in ["PauseDevice", "ResumeDevice"] {
            listen(
                &connection,
                &MatchRule::new_signal(SESSION_INTERFACE, member)
                    .with_sender(LOGIND)
                    .with_path(path.clone()),
            )?;
        }
        listen(
            &connection,
            &MatchRule::new_signal(PROPERTIES_INTERFACE, "PropertiesChanged")
                .with_sender(LOGIND)
                .with_path(path.clone()),
        )?;
        // Listened for before the owner is asked for, like the rest.
        let owners = MatchRule::new_signal(BUS, "NameOwnerChanged")
            .with_sender(BUS)
            .with_path(BUS_PATH);
        connection
            .add_match_no_cb(&format!("{},arg0='{LOGIND}'", owners.match_str()))
            .map_err(Error::Listen)?;
        let session = connection.with_proxy(LOGIND, path.clone(), ANSWER);
        let (seat, seat_path): (String, dbus::Path<'static>) = session
            .get(SESSION_INTERFACE, "Seat")
            .map_err(refused("name the session's seat"))?;
        if seat.is_empty() {
            return Err(Error::NoSeat);
        }
        let terminal: u32 = session
            .get(SESSION_INTERFACE, "VTNr")
            .map_err(refused("name the session's virtual terminal"))?;
        let active = is_active(&session)?;
        session
            .method_call::<(), _, _, _>(SESSION_INTERFACE, "TakeControl", (false,))
            .map_err(refused("give the compositor control of its session"))?;
        Ok(Self {
            connection,
            owner,
            session: path,
            seat,
            seat_path,
            terminal: (terminal != 0).then_some(terminal),
            active,
            changes: Vec::new(),
        })
    }

    /// The seat's name: `seat0`.
    #[must_use]
    pub fn seat(&self) -> &str {
        &self.seat
    }

    /// Whether the session is in front: its devices are the compositor's.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// The device at `path`, opened by logind for the session: a descriptor
    /// of it and its numbers. Whether it was given paused is the session's
    /// being in front ([`Logind::is_active`]), as Mutter reads it.
    ///
    /// # Errors
    ///
    /// When `path` is no character device, or logind refuses it.
    pub fn take_device(&mut self, path: &Path) -> Result<(OwnedFd, DeviceNumber), Error> {
        let device = DeviceNumber::of(path)?;
        let (fd, _inactive): (OwnedFd, bool) = self
            .session()
            .method_call(
                SESSION_INTERFACE,
                "TakeDevice",
                (device.major, device.minor),
            )
            .map_err(refused("open a device for the session"))?;
        self.gather()?;
        Ok((fd, device))
    }

    /// Gives `device` back to logind: the compositor closed it.
    ///
    /// # Errors
    ///
    /// When logind refuses it.
    pub fn release_device(&mut self, device: DeviceNumber) -> Result<(), Error> {
        self.session()
            .method_call::<(), _, _, _>(
                SESSION_INTERFACE,
                "ReleaseDevice",
                (device.major, device.minor),
            )
            .map_err(refused("take a device back"))?;
        self.gather()
    }

    /// Tells logind the compositor stopped using `device`, which a
    /// [`Pausing::Asked`] asked for.
    ///
    /// # Errors
    ///
    /// When logind refuses it.
    pub fn paused(&mut self, device: DeviceNumber) -> Result<(), Error> {
        self.session()
            .method_call::<(), _, _, _>(
                SESSION_INTERFACE,
                "PauseDeviceComplete",
                (device.major, device.minor),
            )
            .map_err(refused("take the answer to a device's pause"))?;
        self.gather()
    }

    /// Switches the seat to the virtual terminal `terminal`.
    ///
    /// # Errors
    ///
    /// When the session has no virtual terminal, or logind refuses.
    pub fn switch_to(&mut self, terminal: u32) -> Result<(), Error> {
        if self.terminal.is_none() {
            return Err(Error::NoTerminal);
        }
        self.connection
            .with_proxy(LOGIND, self.seat_path.clone(), ANSWER)
            .method_call::<(), _, _, _>(SEAT_INTERFACE, "SwitchTo", (terminal,))
            .map_err(refused("switch the virtual terminal"))?;
        self.gather()
    }

    /// A descriptor of the connection's socket, which is readable when the
    /// bus said something: what the compositor's event loop waits on before
    /// it asks for [`Logind::changes`]. What arrives while a call of this
    /// type waits for its answer is read then, and waits in
    /// [`Logind::changes`] too, so they are asked for after each call as
    /// well. The descriptor is a duplicate (`pidfd_getfd(2)` of this
    /// process's own), since libdbus hands out only its number; dropping it
    /// leaves the connection as it is, and the socket stays open until both
    /// are gone.
    ///
    /// # Errors
    ///
    /// When the kernel does not duplicate it.
    pub fn watch(&self) -> Result<OwnedFd, Error> {
        duplicate(self.connection.channel().watch().fd).map_err(Error::Watch)
    }

    /// What changed since the last call: everything the bus brought, read
    /// without waiting.
    ///
    /// # Errors
    ///
    /// When the connection failed.
    pub fn changes(&mut self) -> Result<Vec<Change>, Error> {
        self.gather()?;
        Ok(std::mem::take(&mut self.changes))
    }

    /// The session's object.
    fn session(&self) -> Proxy<'_, &LocalConnection> {
        self.connection
            .with_proxy(LOGIND, self.session.clone(), ANSWER)
    }

    /// Reads what came, without waiting, into the changes held.
    fn gather(&mut self) -> Result<(), Error> {
        while let Some(message) = self
            .connection
            .channel()
            .blocking_pop_message(Duration::ZERO)
            .map_err(Error::Read)?
        {
            self.take(&message)?;
        }
        Ok(())
    }

    /// One message the bus brought, taken: a signal of logind's on the
    /// session, or the bus's that logind's name changed hands, read into a
    /// change; anything else let go.
    fn take(&mut self, message: &Message) -> Result<(), Error> {
        if message.msg_type() == MessageType::Signal
            && message.sender().is_some_and(|sender| *sender == *BUS)
            && message.path().is_some_and(|path| *path == *BUS_PATH)
            && message
                .interface()
                .is_some_and(|interface| *interface == *BUS)
            && message
                .member()
                .is_some_and(|member| *member == *"NameOwnerChanged")
            && let Ok((name, _, owner)) = message.read3::<&str, &str, &str>()
            && name == LOGIND
            && owner != self.owner
        {
            self.changes.push(Change::Lost);
            return Ok(());
        }
        let from_session = message.path().is_some_and(|path| path == self.session);
        let from_logind = message
            .sender()
            .is_some_and(|sender| *sender == *self.owner);
        if message.msg_type() != MessageType::Signal || !from_session || !from_logind {
            return Ok(());
        }
        let member = message.member();
        match (message.interface().as_deref(), member.as_deref()) {
            (Some(SESSION_INTERFACE), Some("PauseDevice")) => {
                if let Ok((major, minor, kind)) = message.read3::<u32, u32, &str>() {
                    self.changes.push(Change::Paused {
                        device: DeviceNumber { major, minor },
                        kind: match kind {
                            "pause" => Pausing::Asked,
                            "gone" => Pausing::Gone,
                            _ => Pausing::Forced,
                        },
                    });
                }
            }
            (Some(SESSION_INTERFACE), Some("ResumeDevice")) => {
                if let Ok((major, minor, fd)) = message.read3::<u32, u32, OwnedFd>() {
                    self.changes.push(Change::Resumed {
                        device: DeviceNumber { major, minor },
                        fd,
                    });
                }
            }
            (Some(PROPERTIES_INTERFACE), Some("PropertiesChanged")) => {
                if let Ok((interface, changed, invalidated)) =
                    message.read3::<&str, PropMap, Vec<String>>()
                    && interface == SESSION_INTERFACE
                {
                    let active = match changed.get("Active").and_then(|value| value.0.as_u64()) {
                        Some(value) => Some(value != 0),
                        // Said changed without its value: asked for.
                        None if invalidated.iter().any(|name| name == "Active") => {
                            Some(is_active(&self.session())?)
                        }
                        None => None,
                    };
                    if let Some(active) = active
                        && active != self.active
                    {
                        self.active = active;
                        self.changes.push(Change::Active(active));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A descriptor of this process's own descriptor `number`, taken through
/// a pidfd of the process: the one way to an owned copy of a number a C
/// library hands out without `unsafe`.
fn duplicate(number: std::os::fd::RawFd) -> std::io::Result<OwnedFd> {
    let ourselves = atomos_syscall::process::getpid()?;
    let process = atomos_syscall::process::pidfd_open(ourselves, PidfdFlags::empty())?;
    atomos_syscall::process::pidfd_getfd(&process, number).map_err(std::io::Error::from)
}

/// What makes a bus error of the call that asked `asked` the error said.
fn refused(asked: &'static str) -> impl FnOnce(dbus::Error) -> Error {
    move |source| Error::Refused { asked, source }
}

/// Asks the bus to send the connection what `rule` matches.
fn listen(connection: &LocalConnection, rule: &MatchRule<'_>) -> Result<(), Error> {
    connection
        .add_match_no_cb(&rule.match_str())
        .map_err(Error::Listen)
}

/// Whether the session `session` is in front.
fn is_active(session: &Proxy<'_, &LocalConnection>) -> Result<bool, Error> {
    session
        .get(SESSION_INTERFACE, "Active")
        .map_err(refused("say whether the session is in front"))
}
