// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's session, as systemd-logind keeps it: the compositor runs
//! as the person logged in, never as root, and logind opens the devices of
//! the session's seat for it -- the DRM device, keyboards, mice and
//! touchpads -- takes them away while another session is in front, and
//! switches the virtual terminal when asked.
//!
//! The design is Mutter's, read in `src/backends/meta-launcher.c` and
//! `src/backends/native/meta-device-pool.c`; the code is atomos's own, over
//! the system bus through `atomos-dbus` (decision 0150), synchronous:
//!
//! - **The session** is the one `XDG_SESSION_ID` names, asked of logind with
//!   `GetSession`; where it names none, the one logind keeps this process in
//!   (`GetSessionByPID`). Mutter falls back from a session it cannot find to
//!   the user's graphical one; here a named session logind does not know is
//!   an error, said, rather than another session taken in silence.
//! - **Control** is taken without force (`TakeControl(false)`): a session
//!   another compositor controls is refused, not taken from it.
//! - **Devices** are asked for by their numbers (`TakeDevice`), read from
//!   what the kernel says of the device in sysfs -- never from a device
//!   file, which the compositor's own `/dev` does not hold (its unit gives
//!   it none of the seat's: a device is the session's only as logind opens
//!   it) -- and given back (`ReleaseDevice`).
//! - **Being in front** is the session's `Active` property, read once and
//!   then from every `PropertiesChanged` logind says on the session, as
//!   Mutter pauses and resumes its whole backend by it; and asked again
//!   where a wait for logind's word ran out ([`Logind::ask_active`]), so
//!   that what follows is logind's answer, never a guess.
//! - **A device paused** is said by logind's `PauseDevice`, and given again
//!   by `ResumeDevice`. Mutter ignores both; logind then waits in vain for
//!   the answer a `pause` asks for, which it asks only on a seat without
//!   virtual terminals. Here each is a [`Change`], and a `pause` is
//!   answered (`PauseDeviceComplete`) once the compositor says it stopped
//!   using the device ([`Logind::paused`]).
//! - **A switch of the virtual terminal** is the seat's `SwitchTo`, for
//!   Ctrl+Alt+F1 to F12.
//! - **Locking** is asked by logind's `Lock` on the session -- `loginctl
//!   lock-session`, a lock of every session, the person's idle policy
//!   (the settings daemon, roadmap M22.19) -- and is a [`Change::Lock`],
//!   as gnome-shell's screen shield takes it. logind's `Unlock` is read as
//!   well, a [`Change::Unlock`] that is to be said and refused, never
//!   followed (the session acts on both from roadmap M22.109): logind lets
//!   every process of the session's own person call `UnlockSession`
//!   without asking polkit, so an unlock by it would be an unlock without
//!   the password (rules R22.36). gnome-shell honours it.
//! - **Sleep** is logind's `PrepareForSleep` on the manager, a
//!   [`Change::Sleep`]; the compositor holds a `delay` inhibitor of sleep
//!   ([`Logind::inhibit_sleep`]) and lets it go once the lock is on the
//!   screen, so that the machine never sleeps with the session shown and
//!   wakes showing it (desktop-quality SE-22). logind refuses the
//!   inhibitor once a sleep runs ([`Error::SleepUnderway`]), which tells
//!   the compositor of the sleep before `PrepareForSleep` is read; an
//!   unlock then is undone (`screen_lock`). `LockedHint`
//!   ([`Logind::set_locked_hint`]) tells logind and every program asking it
//!   whether the session is locked.
//! - **logind leaving the bus** -- stopped, or restarted under a name of
//!   another owner -- is the bus's `NameOwnerChanged` for logind's name,
//!   taken only from the bus itself, as atomos-dbus's follower of a name's
//!   owner ([`atomos_dbus::owner::Followed`]) reads it; the follower asks
//!   for the change before it asks who holds the name, so that none falls
//!   between. **The compositor's one reaction** to logind's name changing
//!   hands is [`Change::Lost`]: the session it controls is the old
//!   logind's, every device it holds with it, and the session could not
//!   follow its seat; it ends instead, said.
//!
//! Every call waits at most [`ANSWER`] for logind's answer. A signal is
//! taken only from logind -- the name's owner when the session was taken,
//! checked on each message, since the bus delivers a signal sent to the
//! compositor by name past every match rule -- so that no other process on
//! the bus can pause the compositor's devices or hand it a descriptor of its
//! own as a keyboard.
//!
//! **A flood.** What arrives while a call waits is kept for after it, up
//! to the connection's bound. The bus's policy lets any process send the
//! compositor signals by name, so the connection keeps only logind's and
//! the bus's ([`Connection::keep_only_from`]) and discards a stranger's as
//! it comes: no flood of another's can make it lose logind's word. Where
//! logind itself said more than the bound -- which it never does -- what was
//! lost could be a device given back or a pause waiting for its answer, so
//! the session's devices are no longer known: [`Error::Overrun`], and the
//! session ends, said, for its unit to start it anew, rather than going on
//! with a keyboard that is dead or a logind that waits.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::owner::{Followed, Heard};
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

/// logind's name on the bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// The manager's object.
const MANAGER: &str = "/org/freedesktop/login1";

/// The manager's interface.
const MANAGER_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Manager");

/// A session's interface.
const SESSION_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");

/// A seat's interface.
const SEAT_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Seat");

/// logind's error for an inhibitor of an operation already running.
const OPERATION_IN_PROGRESS: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.login1.OperationInProgress",
);

/// Where the kernel says what it knows of its devices: a class directory
/// per kind of device (`class/input/event3`), and every character device
/// by its numbers (`dev/char/13:67`).
const SYSFS: &str = "/sys";

/// The longest a call waits for logind's answer. logind answers from the
/// same machine at once; a call that waits longer finds it hung, and the
/// compositor says so rather than freezing with it.
pub const ANSWER: Duration = Duration::from_secs(5);

/// Why the session could not be had or asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bus could not be reached.
    #[error("the system bus could not be reached")]
    Connect(#[source] connection::Error),
    /// logind refused, or did not answer, what it was asked.
    #[error("logind did not {asked}")]
    Refused {
        /// What it was asked, as a sentence's end.
        asked: &'static str,
        /// What the bus said.
        #[source]
        source: connection::Error,
    },
    /// logind refused an inhibitor of sleep, as the sleep runs already.
    #[error("logind did not let the compositor delay sleep: the sleep runs already")]
    SleepUnderway(#[source] connection::Error),
    /// The bus did not say who holds logind's name: it refused to send its
    /// changes, or to name its holder.
    #[error("the bus did not say who holds logind's name")]
    Follow(#[source] connection::Error),
    /// Nobody holds logind's name, as the bus said: logind is not running.
    #[error("nobody holds logind's name on the bus")]
    Absent,
    /// The bus refused to send the compositor its session's signals.
    #[error("the bus refused to send the compositor its session's signals")]
    Listen(#[source] connection::Error),
    /// The session is on no seat: it has no screen or keyboard of its own.
    #[error("the session is on no seat")]
    NoSeat,
    /// The session has no virtual terminal to switch from.
    #[error("the session has no virtual terminal to switch from")]
    NoTerminal,
    /// What the kernel says of a device could not be read.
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
    Read(#[source] connection::Error),
    /// logind left the bus, or another process holds its name now.
    #[error("logind left the bus, and the session can no longer follow its seat")]
    Lost,
    /// logind said more while a call waited than the connection keeps:
    /// what was let go is lost, and the session's devices with it.
    #[error(
        "logind said more while the compositor waited for an answer than its connection keeps; \
         {0} of its messages were let go, and what the session's devices are is no longer known"
    )]
    Overrun(u64),
}

impl Error {
    /// Whether logind did not answer within [`ANSWER`]: hung for a while,
    /// not gone, and to be asked again.
    #[must_use]
    pub const fn unanswered(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                source: connection::Error::TimedOut(_),
                ..
            }
        )
    }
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
    /// The numbers of the character device whose node is `path`, as the
    /// kernel says them in sysfs: the device of a class whose name is the
    /// path's last part and whose `DEVNAME` is the path below `/dev`
    /// (`/dev/input/event3`: `class/input/event3`, `DEVNAME=input/event3`).
    /// The node itself is never looked at, and need not be there: the
    /// compositor's `/dev` holds no input device, and its cards' nodes,
    /// though there, are refused to its account (decision 0293, rule 1).
    ///
    /// # Errors
    ///
    /// [`Error::NotADevice`] where `path` is not below `/dev` or names a
    /// block device, and [`Error::Device`] where sysfs cannot be read, no
    /// device of the kernel's has the name, or its numbers are not the
    /// kernel's `MAJOR:MINOR`.
    pub fn of(path: &Path) -> Result<Self, Error> {
        Self::of_in(Path::new(SYSFS), path)
    }

    /// [`DeviceNumber::of`], with sysfs at `sysfs`.
    fn of_in(sysfs: &Path, path: &Path) -> Result<Self, Error> {
        let said = || path.display().to_string();
        let not_a_device = || Error::NotADevice { path: said() };
        let unread = |source: std::io::Error| Error::Device {
            path: said(),
            source,
        };
        let name = path
            .strip_prefix("/dev")
            .ok()
            .and_then(Path::to_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(not_a_device)?;
        let sysname = name.rsplit('/').next().unwrap_or(name);
        let mut classes: Vec<std::path::PathBuf> = std::fs::read_dir(sysfs.join("class"))
            .map_err(unread)?
            .map(|class| class.map(|class| class.path()))
            .collect::<Result<_, _>>()
            .map_err(unread)?;
        classes.sort();
        let devname = format!("DEVNAME={name}");
        let device = classes
            .iter()
            .map(|class| class.join(sysname))
            .find(|device| {
                std::fs::read_to_string(device.join("uevent"))
                    .is_ok_and(|uevent| uevent.lines().any(|line| line == devname))
            })
            .ok_or_else(|| {
                unread(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no device of the kernel's has this name",
                ))
            })?;
        let text = std::fs::read_to_string(device.join("dev")).map_err(unread)?;
        let number = Self::read(&text).ok_or_else(|| {
            unread(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("the kernel's numbers of it, {text:?}, are no MAJOR:MINOR"),
            ))
        })?;
        // A block device has the same numbers in sysfs: only a character
        // device is linked under these.
        let character = sysfs
            .join("dev/char")
            .join(format!("{}:{}", number.major, number.minor));
        if std::fs::symlink_metadata(character).is_err() {
            return Err(not_a_device());
        }
        Ok(number)
    }

    /// The numbers the kernel writes in a device's `dev` file:
    /// `MAJOR:MINOR`, decimal, and a newline.
    fn read(text: &str) -> Option<Self> {
        let (major, minor) = text.strip_suffix('\n').unwrap_or(text).split_once(':')?;
        let number = |digits: &str| {
            digits
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| digits.parse().ok())
                .flatten()
        };
        Some(Self {
            major: number(major)?,
            minor: number(minor)?,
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
    /// logind asked the session to lock.
    Lock,
    /// logind asked the session to unlock, which only the lock screen does,
    /// once the person's password was right: said, and refused.
    Unlock,
    /// The machine is about to sleep (`true`), or woke (`false`).
    Sleep(bool),
    /// logind left the bus, or its name has another owner now: logind
    /// stopped or restarted, and what it says from now on is not taken.
    Lost,
}

/// The compositor's session, controlled through logind.
pub struct Logind {
    connection: Connection,
    /// Who holds logind's name, followed.
    holder: Followed,
    session: String,
    seat: String,
    seat_path: String,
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

/// The system bus's address: the one `DBUS_SYSTEM_BUS_ADDRESS` names -- the
/// D-Bus specification's word for the system bus elsewhere, which
/// `atomos-dbus` leaves to its caller -- or else the system bus. Where
/// logind is asked, and the system's manager, which names the person's
/// own manager ([`atomos_systemd_client::anchor`]).
#[must_use]
pub fn system_bus() -> String {
    system_bus_named(std::env::var("DBUS_SYSTEM_BUS_ADDRESS").ok())
}

/// The system bus's address where the environment names `named`, if any.
fn system_bus_named(named: Option<String>) -> String {
    named.unwrap_or_else(|| atomos_dbus::address::SYSTEM_BUS.to_owned())
}

impl Logind {
    /// The session of this process, controlled: on the bus at `address`,
    /// or else at the one `DBUS_SYSTEM_BUS_ADDRESS` names -- the D-Bus
    /// specification's word for the system bus elsewhere, which
    /// `atomos-dbus` leaves to its caller -- or else on the system bus; the
    /// session `XDG_SESSION_ID` names, or else the one logind keeps this
    /// process in.
    ///
    /// # Errors
    ///
    /// When the bus cannot be reached, logind knows no such session or
    /// refuses its control, or the session is on no seat.
    pub fn connect(address: Option<&str>) -> Result<Self, Error> {
        let named = std::env::var("XDG_SESSION_ID").ok();
        let system = system_bus();
        Self::connect_to_session(Some(address.unwrap_or(&system)), named.as_deref())
    }

    /// The session named `session`, or, where none is named, the one logind
    /// keeps this process in, controlled, on the bus at `address` or else
    /// the system bus: [`Logind::connect`] with its environment read by the
    /// caller.
    ///
    /// # Errors
    ///
    /// As [`Logind::connect`].
    pub fn connect_to_session(address: Option<&str>, session: Option<&str>) -> Result<Self, Error> {
        let address = address.unwrap_or(atomos_dbus::address::SYSTEM_BUS);
        let mut connection = Connection::open(address, ANSWER).map_err(Error::Connect)?;
        // Who logind is on the bus now, and each change of it: a signal
        // from anybody else, which the bus delivers when it is sent to the
        // compositor by name, is not logind's.
        let logind = Followed::follow(&mut connection, LOGIND, ANSWER).map_err(Error::Follow)?;
        if logind.owner().is_none() {
            return Err(Error::Absent);
        }
        // Nobody else's word is heeded, so nobody else's is kept while a
        // call waits: a stranger's flood is discarded as it comes.
        connection.keep_only_from(logind.heeded());
        let asked = match session {
            Some(id) => Call::new(
                LOGIND,
                MANAGER,
                MANAGER_INTERFACE,
                "GetSession",
                vec![id.into()],
            ),
            None => Call::new(
                LOGIND,
                MANAGER,
                MANAGER_INTERFACE,
                "GetSessionByPID",
                vec![std::process::id().into()],
            ),
        };
        let member = asked.member;
        let path = call(&mut connection, asked, "name the compositor's session")?;
        let path = text(&path, member, "name the compositor's session")?;
        // Listened for before anything is read, so that nothing said in
        // between is missed: logind's signals on the session and the
        // manager.
        let logind_signal = |path: &str, interface: ReverseDomainName, member: &str| {
            MatchRule::new()
                .kind(Kind::Signal)
                .interface(interface.word())
                .and_then(|rule| rule.member(member))
                .and_then(|rule| rule.sender(LOGIND))
                .and_then(|rule| rule.path(path))
        };
        let rules = [
            logind_signal(&path, SESSION_INTERFACE, "PauseDevice"),
            logind_signal(&path, SESSION_INTERFACE, "ResumeDevice"),
            logind_signal(&path, SESSION_INTERFACE, "Lock"),
            logind_signal(&path, SESSION_INTERFACE, "Unlock"),
            logind_signal(&path, PROPERTIES, "PropertiesChanged"),
            logind_signal(MANAGER, MANAGER_INTERFACE, "PrepareForSleep"),
        ];
        for rule in rules {
            listen(&mut connection, rule)?;
        }
        let seat = property(&mut connection, &path, "Seat", "name the session's seat")?;
        let (seat, seat_path) = seat
            .fields()
            .and_then(|fields| match fields {
                [name, path] => Some((name.string()?, path.object_path()?)),
                _ => None,
            })
            .map(|(name, path)| (name.to_owned(), path.to_string()))
            .ok_or_else(|| unexpected("Get", "name the session's seat"))?;
        if seat.is_empty() {
            return Err(Error::NoSeat);
        }
        let terminal = property(
            &mut connection,
            &path,
            "VTNr",
            "name the session's virtual terminal",
        )?
        .uint32()
        .ok_or_else(|| unexpected("Get", "name the session's virtual terminal"))?;
        let active = is_active(&mut connection, &path)?;
        call(
            &mut connection,
            Call::new(
                LOGIND,
                &path,
                SESSION_INTERFACE,
                "TakeControl",
                vec![false.into()],
            ),
            "give the compositor control of its session",
        )?;
        Ok(Self {
            connection,
            holder: logind,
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

    /// Asks logind whether the session is in front now, rather than taking
    /// its last signal for it: [`Logind::is_active`] is logind's answer
    /// from then on. logind answers after every word it said before, so a
    /// signal still on its way comes with the answer: what it said before
    /// answering is taken first, then the answer, then what came after it,
    /// each difference one of [`Logind::changes`], as a signal's is.
    /// Returns whether they changed the session's being in front.
    ///
    /// # Errors
    ///
    /// When logind does not answer within [`ANSWER`], answers of another
    /// shape, or what it said meanwhile was let go.
    pub fn ask_active(&mut self) -> Result<bool, Error> {
        let active = is_active(&mut self.connection, &self.session)?;
        let before = self.changes.len();
        while let Some(older) = self.connection.kept() {
            self.take(older)?;
        }
        self.became(active);
        self.gather()?;
        Ok(self
            .changes
            .iter()
            .skip(before)
            .any(|change| matches!(change, Change::Active(_))))
    }

    /// The session's virtual terminal, where it has one.
    #[must_use]
    pub const fn terminal(&self) -> Option<u32> {
        self.terminal
    }

    /// The device at `path`, opened by logind for the session: a descriptor
    /// of it and its numbers ([`DeviceNumber::of`]). Whether it was given
    /// paused is the session's being in front ([`Logind::is_active`]), as
    /// Mutter reads it.
    ///
    /// # Errors
    ///
    /// When `path` is no character device the kernel knows, or logind
    /// refuses it.
    pub fn take_device(&mut self, path: &Path) -> Result<(OwnedFd, DeviceNumber), Error> {
        let device = DeviceNumber::of(path)?;
        let asked = "open a device for the session";
        let mut answer = self.on_session("TakeDevice", device, asked)?;
        let index = answer.body().ok().and_then(|body| match body {
            [fd, inactive] if inactive.boolean().is_some() => fd.unix_fd(),
            _ => None,
        });
        let fd = index
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| answer.take_fds().into_iter().nth(index))
            .ok_or_else(|| unexpected("TakeDevice", asked))?;
        self.gather()?;
        Ok((fd, device))
    }

    /// Gives `device` back to logind: the compositor closed it.
    ///
    /// # Errors
    ///
    /// When logind refuses it.
    pub fn release_device(&mut self, device: DeviceNumber) -> Result<(), Error> {
        self.on_session("ReleaseDevice", device, "take a device back")?;
        self.gather()
    }

    /// Tells logind the compositor stopped using `device`, which a
    /// [`Pausing::Asked`] asked for.
    ///
    /// # Errors
    ///
    /// When logind refuses it.
    pub fn paused(&mut self, device: DeviceNumber) -> Result<(), Error> {
        self.on_session(
            "PauseDeviceComplete",
            device,
            "take the answer to a device's pause",
        )?;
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
        call(
            &mut self.connection,
            Call::new(
                LOGIND,
                &self.seat_path,
                SEAT_INTERFACE,
                "SwitchTo",
                vec![terminal.into()],
            ),
            "switch the virtual terminal",
        )?;
        self.gather()
    }

    /// A `delay` inhibitor of sleep, held as long as the descriptor is open:
    /// logind waits for it to close, or for `InhibitDelayMaxSec` (5 s by
    /// default), before the machine sleeps, so that the compositor can lock
    /// the screen first. Taken while the screen is not shown locked, and let
    /// go once it is.
    ///
    /// # Errors
    ///
    /// [`Error::SleepUnderway`] when logind refuses it as the sleep runs
    /// already, and [`Error::Refused`] when it refuses it otherwise.
    pub fn inhibit_sleep(&mut self) -> Result<OwnedFd, Error> {
        let asked = "let the compositor delay sleep";
        let mut answer = call(
            &mut self.connection,
            Call::new(
                LOGIND,
                MANAGER,
                MANAGER_INTERFACE,
                "Inhibit",
                vec![
                    "sleep".into(),
                    "atomos Desktop".into(),
                    "The screen is locked before the machine sleeps".into(),
                    "delay".into(),
                ],
            ),
            asked,
        )
        .map_err(|refused| match refused {
            Error::Refused { source, .. } if in_progress(&source) => Error::SleepUnderway(source),
            other => other,
        })?;
        let index = answer.body().ok().and_then(|body| match body {
            [fd] => fd.unix_fd(),
            _ => None,
        });
        let inhibitor = index
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| answer.take_fds().into_iter().nth(index))
            .ok_or_else(|| unexpected("Inhibit", asked))?;
        self.gather()?;
        Ok(inhibitor)
    }

    /// Tells logind whether the session is locked: `true` once the lock
    /// screen is on the screen, `false` once it unlocked.
    ///
    /// # Errors
    ///
    /// When logind refuses it.
    pub fn set_locked_hint(&mut self, locked: bool) -> Result<(), Error> {
        call(
            &mut self.connection,
            Call::new(
                LOGIND,
                &self.session,
                SESSION_INTERFACE,
                "SetLockedHint",
                vec![locked.into()],
            ),
            "take whether the session is locked",
        )?;
        self.gather()
    }

    /// A descriptor of the connection's socket, which is readable when the
    /// bus said something: what the compositor's event loop waits on before
    /// it asks for [`Logind::changes`]. What arrives while a call of this
    /// type waits for its answer is read then, and waits in
    /// [`Logind::changes`] too, so they are asked for after each call as
    /// well. The descriptor is a duplicate of the socket the connection
    /// owns (`F_DUPFD_CLOEXEC`); dropping it leaves the connection as it
    /// is, and the socket stays open until both are gone.
    ///
    /// # Errors
    ///
    /// When the kernel does not duplicate it.
    pub fn watch(&self) -> Result<OwnedFd, Error> {
        self.connection
            .as_fd()
            .try_clone_to_owned()
            .map_err(Error::Watch)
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

    /// The session's method `member` called with `device`'s numbers.
    fn on_session(
        &mut self,
        member: &'static str,
        device: DeviceNumber,
        asked: &'static str,
    ) -> Result<Message, Error> {
        call(
            &mut self.connection,
            Call::new(
                LOGIND,
                &self.session,
                SESSION_INTERFACE,
                member,
                vec![device.major.into(), device.minor.into()],
            ),
            asked,
        )
    }

    /// Reads what came, without waiting, into the changes held -- what a
    /// call made while reading brings is read in the same loop.
    ///
    /// # Errors
    ///
    /// [`Error::Overrun`] where any of logind's word was let go: a lost
    /// `ResumeDevice` or `PauseDevice` cannot be asked for again.
    fn gather(&mut self) -> Result<(), Error> {
        while let Some(message) = self
            .connection
            .receive(Duration::ZERO)
            .map_err(Error::Read)?
        {
            self.take(message)?;
        }
        match self.connection.let_go() {
            0 => Ok(()),
            lost => Err(Error::Overrun(lost)),
        }
    }

    /// The session's being in front is `active` now: a change where it was
    /// not before.
    fn became(&mut self, active: bool) {
        if active != self.active {
            self.active = active;
            self.changes.push(Change::Active(active));
        }
    }

    /// One message the bus brought, taken: a signal of logind's on the
    /// session, or the bus's that logind's name changed hands, read into a
    /// change; anything else let go.
    fn take(&mut self, mut message: Message) -> Result<(), Error> {
        // Every message heard, in order: the follower counts what came
        // before its answer.
        let heard = self.holder.heard(&message);
        if message.kind() != Kind::Signal {
            return Ok(());
        }
        match heard {
            // logind's name gone to another, or to nobody: the bus says
            // so, and nobody else.
            Heard::Owner(_) => {
                self.changes.push(Change::Lost);
                return Ok(());
            }
            Heard::FromOwner => {}
            Heard::Other => return Ok(()),
        }
        let path = message.path().map(ToString::to_string);
        let interface = message.interface().map(ToString::to_string);
        let member = message.member().map(ToString::to_string);
        // A body that does not read is one that says nothing taken.
        let body = message.body().unwrap_or(&[]);
        // The manager says only that the machine sleeps or woke.
        if path.as_deref() == Some(MANAGER) {
            if interface.as_deref() == Some(MANAGER_INTERFACE.word())
                && member.as_deref() == Some("PrepareForSleep")
                && let [sleeping] = body
                && let Some(sleeping) = sleeping.boolean()
            {
                self.changes.push(Change::Sleep(sleeping));
            }
            return Ok(());
        }
        if path.as_deref() != Some(self.session.as_str()) {
            return Ok(());
        }
        let of_session = interface.as_deref() == Some(SESSION_INTERFACE.word());
        let of_properties = interface.as_deref() == Some(PROPERTIES.word());
        match (of_session, of_properties, member.as_deref()) {
            (true, _, Some("Lock")) => self.changes.push(Change::Lock),
            (true, _, Some("Unlock")) => self.changes.push(Change::Unlock),
            (true, _, Some("PauseDevice")) => {
                if let [major, minor, kind] = body
                    && let (Some(major), Some(minor), Some(kind)) =
                        (major.uint32(), minor.uint32(), kind.string())
                {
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
            (true, _, Some("ResumeDevice")) => {
                if let [major, minor, fd] = body
                    && let (Some(major), Some(minor), Some(index)) =
                        (major.uint32(), minor.uint32(), fd.unix_fd())
                    && let Some(fd) = usize::try_from(index)
                        .ok()
                        .and_then(|index| message.take_fds().into_iter().nth(index))
                {
                    self.changes.push(Change::Resumed {
                        device: DeviceNumber { major, minor },
                        fd,
                    });
                }
            }
            (_, true, Some("PropertiesChanged")) => {
                if let [interface, changed, invalidated] = body
                    && interface.string() == Some(SESSION_INTERFACE.word())
                    && let (Some(changed), Some(invalidated)) =
                        (changed.array(), invalidated.array())
                {
                    let active = match changed
                        .entry("Active")
                        .and_then(Value::variant)
                        .and_then(Value::boolean)
                    {
                        Some(value) => Some(value),
                        // Said changed without its value: asked for.
                        None if invalidated
                            .items()
                            .iter()
                            .any(|name| name.string() == Some("Active")) =>
                        {
                            Some(is_active(&mut self.connection, &self.session)?)
                        }
                        None => None,
                    };
                    if let Some(active) = active {
                        self.became(active);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A method call, by whom, where and what.
struct Call<'a> {
    destination: &'a str,
    path: &'a str,
    interface: ReverseDomainName,
    member: &'static str,
    body: Vec<Value>,
}

impl<'a> Call<'a> {
    const fn new(
        destination: &'a str,
        path: &'a str,
        interface: ReverseDomainName,
        member: &'static str,
        body: Vec<Value>,
    ) -> Self {
        Self {
            destination,
            path,
            interface,
            member,
            body,
        }
    }
}

/// `asked` of `connection`, and its answer, within [`ANSWER`].
fn call(
    connection: &mut Connection,
    asked: Call<'_>,
    what: &'static str,
) -> Result<Message, Error> {
    Message::method_call(asked.path, asked.member)
        .and_then(|call| call.with_interface(asked.interface))
        .and_then(|call| call.with_destination(asked.destination))
        .and_then(|call| call.with_body(asked.body))
        .map_err(connection::Error::Message)
        .and_then(|message| connection.call(&message, ANSWER))
        .map_err(|source| Error::Refused {
            asked: what,
            source,
        })
}

/// Whether `refused` is logind's refusal of an inhibitor of an operation
/// that runs already.
fn in_progress(refused: &connection::Error) -> bool {
    matches!(refused, connection::Error::Refused { name, .. } if name == OPERATION_IN_PROGRESS.word())
}

/// The text -- a string or an object path -- an answer to `method` is.
fn text(answer: &Message, method: &'static str, asked: &'static str) -> Result<String, Error> {
    answer
        .body()
        .ok()
        .and_then(|body| match body {
            [text] => text.string_or_path(),
            _ => None,
        })
        .map(str::to_owned)
        .ok_or_else(|| unexpected(method, asked))
}

/// logind's answer to `method`, of another shape than the method's.
const fn unexpected(method: &'static str, asked: &'static str) -> Error {
    Error::Refused {
        asked,
        source: connection::Error::Unexpected { method },
    }
}

/// Asks the bus to send the connection what `rule` matches.
fn listen(
    connection: &mut Connection,
    rule: Result<MatchRule, atomos_dbus::matching::Error>,
) -> Result<(), Error> {
    let rule = rule.map_err(|error| Error::Listen(connection::Error::Rule(error)))?;
    connection.add_match(&rule, ANSWER).map_err(Error::Listen)
}

/// The session's property `name`, out of its variant.
fn property(
    connection: &mut Connection,
    session: &str,
    name: &str,
    asked: &'static str,
) -> Result<Value, Error> {
    connection
        .property(LOGIND, session, SESSION_INTERFACE, name, ANSWER)
        .map_err(|source| Error::Refused { asked, source })
}

/// Whether the session at `session` is in front.
fn is_active(connection: &mut Connection, session: &str) -> Result<bool, Error> {
    let asked = "say whether the session is in front";
    property(connection, session, "Active", asked)?
        .boolean()
        .ok_or_else(|| unexpected("Get", asked))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{DeviceNumber, Error, system_bus_named};

    /// Verifies: the system bus is the one the environment names, or else
    /// the D-Bus specification's. Technique: partition (named, not).
    /// Oracle: the D-Bus Specification's system bus address.
    #[test]
    fn the_system_bus_is_the_one_named_or_else_the_specification_s() {
        assert_eq!(
            system_bus_named(None),
            "unix:path=/run/dbus/system_bus_socket"
        );
        assert_eq!(
            system_bus_named(Some("unix:path=/run/a/bus".to_owned())),
            "unix:path=/run/a/bus"
        );
    }

    /// A sysfs of the test's own: `class/<class>/<name>` with its `uevent`
    /// and `dev`, and the character devices linked by their numbers.
    struct Sysfs(tempfile::TempDir);

    impl Sysfs {
        fn new() -> Self {
            let sysfs = Self(tempfile::tempdir().expect("a directory"));
            std::fs::create_dir_all(sysfs.0.path().join("class")).expect("class");
            std::fs::create_dir_all(sysfs.0.path().join("dev/char")).expect("dev/char");
            sysfs
        }

        fn device(&self, class: &str, name: &str, devname: &str, dev: &str) -> &Self {
            let device = self.0.path().join("class").join(class).join(name);
            std::fs::create_dir_all(&device).expect("the device");
            std::fs::write(
                device.join("uevent"),
                format!("MAJOR=1\nDEVNAME={devname}\nDEVMODE=0660\n"),
            )
            .expect("uevent");
            std::fs::write(device.join("dev"), dev).expect("dev");
            self
        }

        fn character(&self, numbers: &str) -> &Self {
            std::fs::write(self.0.path().join("dev/char").join(numbers), "").expect("linked");
            self
        }

        fn of(&self, path: &str) -> Result<DeviceNumber, Error> {
            DeviceNumber::of_in(self.0.path(), Path::new(path))
        }
    }

    fn said(error: &Error) -> String {
        atomos_error::said(error)
    }

    #[test]
    fn a_device_s_numbers_are_the_kernel_s_for_its_name_with_no_node_needed() {
        let sysfs = Sysfs::new();
        sysfs
            .device("input", "event3", "input/event3", "13:67\n")
            .device("drm", "card0", "dri/card0", "226:0\n")
            .character("13:67")
            .character("226:0");
        assert_eq!(
            sysfs.of("/dev/input/event3").expect("found"),
            DeviceNumber {
                major: 13,
                minor: 67
            }
        );
        assert_eq!(
            sysfs.of("/dev/dri/card0").expect("found"),
            DeviceNumber {
                major: 226,
                minor: 0
            }
        );
    }

    #[test]
    fn a_device_of_the_same_name_elsewhere_is_not_the_one_asked_for() {
        let sysfs = Sysfs::new();
        // `card0` of another class, whose node is not /dev/dri/card0.
        sysfs
            .device("aaa", "card0", "snd/card0", "116:1")
            .device("drm", "card0", "dri/card0", "226:0")
            .character("116:1")
            .character("226:0");
        assert_eq!(
            sysfs.of("/dev/dri/card0").expect("found"),
            DeviceNumber {
                major: 226,
                minor: 0
            }
        );
    }

    #[test]
    fn a_path_outside_dev_or_a_block_device_is_no_character_device() {
        let sysfs = Sysfs::new();
        sysfs.device("block", "loop0", "loop0", "7:0\n");
        for path in ["/tmp/event3", "/dev", "/dev/loop0"] {
            let refused = sysfs.of(path).expect_err(path);
            assert!(matches!(refused, Error::NotADevice { .. }), "{refused:?}");
            assert_eq!(said(&refused), format!("{path} is no character device"));
        }
    }

    #[test]
    fn a_name_the_kernel_does_not_know_is_said_unread() {
        let sysfs = Sysfs::new();
        let refused = sysfs.of("/dev/input/event9").expect_err("no such device");
        assert_eq!(
            said(&refused),
            "the device /dev/input/event9 could not be read: no device of the kernel's has \
             this name"
        );
        // A device without its numbers.
        let device = sysfs.0.path().join("class/input/event4");
        std::fs::create_dir_all(&device).expect("the device");
        std::fs::write(device.join("uevent"), "DEVNAME=input/event4\n").expect("uevent");
        let refused = sysfs.of("/dev/input/event4").expect_err("no dev");
        assert!(
            matches!(&refused, Error::Device { path, source }
                if path == "/dev/input/event4"
                    && source.kind() == std::io::ErrorKind::NotFound),
            "{refused:?}"
        );
        // No sysfs at all.
        let refused = DeviceNumber::of_in(Path::new("/nonexistent/sys"), Path::new("/dev/null"))
            .expect_err("no sysfs");
        assert!(
            matches!(&refused, Error::Device { source, .. }
                if source.kind() == std::io::ErrorKind::NotFound),
            "{refused:?}"
        );
    }

    #[test]
    fn numbers_that_are_not_the_kernel_s_major_and_minor_are_refused() {
        for garbled in [
            "13-67\n",
            "13:\n",
            ":67",
            "x:1",
            "13:67:1",
            "-1:2",
            "13:67\n\n",
            "",
        ] {
            let sysfs = Sysfs::new();
            sysfs.device("input", "event3", "input/event3", garbled);
            let refused = sysfs.of("/dev/input/event3").expect_err(garbled);
            assert!(
                matches!(&refused, Error::Device { source, .. }
                    if source.kind() == std::io::ErrorKind::InvalidData
                        && source.to_string().contains(&format!("{garbled:?}"))),
                "{garbled:?}: {refused:?}"
            );
        }
        // Beyond 32 bits.
        assert_eq!(DeviceNumber::read("4294967296:0"), None);
        assert_eq!(
            DeviceNumber::read("4294967295:7"),
            Some(DeviceNumber {
                major: u32::MAX,
                minor: 7
            })
        );
    }

    #[test]
    fn the_machine_s_own_null_device_is_read_from_its_sysfs() {
        assert_eq!(
            DeviceNumber::of(Path::new("/dev/null")).expect("the kernel's"),
            DeviceNumber { major: 1, minor: 3 }
        );
    }
}
