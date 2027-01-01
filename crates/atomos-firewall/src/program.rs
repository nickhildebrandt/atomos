// SPDX-License-Identifier: Apache-2.0

//! The program's course (roadmap M21.59, decision 0450): the build's
//! declaration read, the table taken on the owner's socket -- the one
//! systemd kept across the last restart, or a new one handed to systemd to
//! keep --, the packet filter read back against the declaration and every
//! difference said, then `de.ts13.atomos.Firewall` served on the socket
//! systemd hands it until systemd's word to stop; each change of a table
//! or a set the kernel announces, whoever made it, read back and said.
//!
//! **The socket that owns the table never closes while the machine
//! runs.** A new socket is handed to systemd's file-descriptor store
//! (`FDSTORE=1`, `FDNAME=`[`KEPT`]) before the table is taken on it --
//! `FDPOLL=0`, so that systemd does not close it for an error the socket
//! reports, an overrun of its queue (`ENOBUFS`) among them --, and the
//! unit keeps the store across a stop and a restart
//! (`FileDescriptorStorePreserve=yes`): the next start is handed it back
//! (`LISTEN_FDNAMES`) and takes the table on it again, so that no other
//! socket ever finds the table an orphan, which any process with
//! `CAP_NET_ADMIN` could change or adopt and `nft flush ruleset` would
//! delete (decision 0450 point 1). A store that did not take it is said
//! ([`FIREWALL_SOCKET_NOT_KEPT`]).
//!
//! **Drift, said once each** (REQ-FIREWALL-156): at the start and after
//! each change of a table or a set the kernel announces to `nf_tables`'
//! group ([`atomos_netlink::nftables::GROUP`]) -- or an overrun that may
//! have lost one --, the packet filter is read back ([`Owner::report`]);
//! each difference is said as it is found ([`FIREWALL_DRIFT`]) and once
//! more as it is gone ([`FIREWALL_DRIFT_ENDED`]), never again while it
//! stays. An element's change is no drift and reads nothing back.
//!
//! What it says goes to the journal, each line an instance of the
//! catalogue's messages (`atomos_journal::message::firewall`).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::ffi::OsString;
use std::io::{self, Read as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_event_loop::{Generic, LoopHandle, PostAction};
use atomos_firewall_interface::file::{LONGEST, NAME, Written};
use atomos_journal::message::firewall::{
    FIREWALL_CONNECTION_ENDED, FIREWALL_DRIFT, FIREWALL_DRIFT_ENDED, FIREWALL_NOT_SERVING,
    FIREWALL_SOCKET_NOT_KEPT, FIREWALL_STOPPING, FIREWALL_TAKEN, FIREWALL_WRITER_ABSENT,
};
use atomos_journal::notify::{NotTaken, Supervisor};
use atomos_journal::{Journal, Priority, Said};
use atomos_netlink::nftables::{Changed, GROUP};
use atomos_netlink::{Error as Unreadable, announced};
use atomos_serving::{Ended, Handed, Served, Serving};
use atomos_syscall::net::netlink::{NETFILTER, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_terminal_text::Foreign;

use crate::compile::{Compiled, Machine, compile};
use crate::file;
use crate::owner::{Drift, Failed, Owner};
use crate::server::{self, Server};

/// The name the owner's socket is kept under in systemd's store.
pub const KEPT: &str = "netlink";

/// The name of the listening socket of `de.ts13.atomos.Firewall` systemd
/// hands the program (`FileDescriptorName=` of its socket unit).
pub const LISTENING: &str = atomos_firewall_interface::LISTENING;

/// The places the program reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The build's declaration.
    pub declaration: PathBuf,
    /// The image's accounts, passwd(5).
    pub passwd: PathBuf,
    /// The connection table's size, as the unit hands it
    /// ([`atomos_firewall_interface::TABLE_SIZE`]); none where it hands
    /// none.
    pub table_size: Option<PathBuf>,
}

impl Places {
    /// The places of the program its unit starts: the declaration in the
    /// configuration directory systemd names, `configuration`
    /// (`CONFIGURATION_DIRECTORY`, [`atomos_firewall_interface::file::DIRECTORY`] under `/etc` on a
    /// machine, [`atomos_firewall_interface::file::PLACE`]); the image's accounts; the connection
    /// table's size among the credentials systemd hands, in `credentials`
    /// (`CREDENTIALS_DIRECTORY`), where it hands them.
    ///
    /// # Errors
    ///
    /// [`Error::Unconfigured`] where systemd named no directory: a program
    /// started otherwise than by its unit.
    pub fn of_the_unit(
        configuration: Option<OsString>,
        credentials: Option<OsString>,
    ) -> Result<Self, Error> {
        let directory = configuration
            .filter(|directory| !directory.is_empty())
            .ok_or(Error::Unconfigured)?;
        Ok(Self {
            declaration: Path::new(&directory).join(NAME),
            passwd: PathBuf::from("/etc/passwd"),
            table_size: credentials
                .filter(|directory| !directory.is_empty())
                .map(|directory| Path::new(&directory).join(atomos_firewall_interface::TABLE_SIZE)),
        })
    }
}

/// Why the program cannot serve.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What systemd handed in could not be taken.
    #[error(transparent)]
    Inherited(#[from] NotTaken),
    /// systemd handed two descriptors under one name.
    #[error("systemd handed more than one descriptor named {0}")]
    Twice(String),
    /// systemd named no configuration directory.
    #[error(
        "systemd named no configuration directory (CONFIGURATION_DIRECTORY): the owner is started \
         by its unit"
    )]
    Unconfigured,
    /// The build's declaration could not be read.
    #[error("the build's declaration {} could not be read", .0.display())]
    Unread(PathBuf, #[source] io::Error),
    /// The build's declaration is not one.
    #[error("the build's declaration {} is none", .0.display())]
    Declaration(PathBuf, #[source] file::Error),
    /// The image's accounts could not be read.
    #[error("the image's accounts {} could not be read", .0.display())]
    Passwd(PathBuf, #[source] io::Error),
    /// The build's ruleset could not be made the kernel's.
    #[error("the build's ruleset in {} cannot be loaded", .0.display())]
    Compiled(PathBuf, #[source] crate::compile::Refusal),
    /// The table could not be taken.
    #[error("the table could not be taken")]
    Taken(#[source] Failed),
    /// systemd handed no listening socket.
    #[error("systemd handed no socket named {LISTENING}: the owner is started by its socket unit")]
    NoSocket,
    /// What systemd handed is not the listening socket.
    #[error("systemd's socket {LISTENING} is not the owner's")]
    Handed(#[source] Handed),
    /// The kernel's announcements could not be listened to or read.
    #[error("the kernel's announcements of nf_tables could not be listened to")]
    Announcements(#[source] Errno),
    /// The serving loop failed.
    #[error(transparent)]
    Loop(#[from] atomos_serving::Error),
    /// The serving loop ended with no stop signal and no failure said.
    #[error("the owner's loop ended with no stop asked")]
    Ended,
    /// A descriptor could not be duplicated for the loop.
    #[error("a descriptor of the owner could not be waited for")]
    Duplicated(#[source] io::Error),
    /// The socket could not be made not to wait.
    #[error("the owner's socket of de.ts13.atomos.Firewall could not be made not to wait")]
    Socket(#[source] io::Error),
}

/// Where the program is told what systemd keeps: the notification socket
/// (`NOTIFY_SOCKET`), none where systemd keeps nothing for it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Store {
    /// The socket, as the environment named it.
    pub socket: Option<String>,
}

impl Store {
    /// `socket` handed to systemd to keep under [`KEPT`]; why not, where it
    /// was not -- a datagram sent is not a socket kept, which systemd does
    /// not answer.
    fn keep(&self, socket: impl AsFd) -> Result<(), NotKept> {
        let path = (self.socket.as_deref())
            .filter(|path| !path.is_empty())
            .ok_or(NotKept::NoStore)?;
        atomos_journal::notify::notify_with(
            Some(path),
            &format!("FDSTORE=1\nFDNAME={KEPT}\nFDPOLL=0"),
            &[socket.as_fd()],
        )
        .map_err(NotKept::Unsent)
    }
}

/// Why the owner's socket was not handed to systemd to keep.
#[derive(Debug, thiserror::Error)]
pub enum NotKept {
    /// No store was named (`NOTIFY_SOCKET`).
    #[error("no store of systemd's was there to keep it (NOTIFY_SOCKET)")]
    NoStore,
    /// The socket could not be sent to the store.
    #[error("it could not be sent to systemd's store")]
    Unsent(#[source] io::Error),
}

/// The file at `path`, at most `longest` bytes and one more, which the
/// reader refuses.
fn bounded(path: &Path, longest: usize) -> Result<Vec<u8>, io::Error> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(u64::try_from(longest).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The longest the connection table's size is written, in bytes.
const SIZE_LONGEST: usize = 32;

/// The connection table's size the unit handed, where it handed one, it
/// is at most [`SIZE_LONGEST`] bytes and it reads as a number.
fn table_size(places: &Places) -> Option<u64> {
    let path = places.table_size.as_ref()?;
    let bytes = bounded(path, SIZE_LONGEST)
        .ok()
        .filter(|bytes| bytes.len() <= SIZE_LONGEST)?;
    std::str::from_utf8(&bytes).ok()?.trim().parse().ok()
}

/// The declaration at `places`, its writers resolved against the image's
/// accounts -- each writer whose account is absent said to `journal` --,
/// and its ruleset compiled for the machine: its accounts, and the
/// connection table's size where known.
fn declared(
    places: &Places,
    journal: &mut dyn Journal,
) -> Result<(crate::declaration::Declaration, Compiled, Option<u64>), Error> {
    let refused = |error: file::Error| Error::Declaration(places.declaration.clone(), error);
    let bytes = bounded(&places.declaration, LONGEST)
        .map_err(|error| Error::Unread(places.declaration.clone(), error))?;
    let written: Written = atomos_firewall_interface::file::read(&bytes)
        .map_err(file::Error::from)
        .map_err(refused)?;
    let passwd = std::fs::read_to_string(&places.passwd)
        .map_err(|error| Error::Passwd(places.passwd.clone(), error))?;
    let (declaration, absent) = file::declaration(&written, &passwd).map_err(refused)?;
    for absent in absent {
        journal.say(Priority::Warning, &FIREWALL_WRITER_ABSENT, absent);
    }
    let entries = table_size(places);
    // Of one table: the file's reader refused any other count above.
    let table = written
        .table()
        .map_err(file::Error::from)
        .map_err(refused)?;
    let compiled = compile(
        table,
        &Machine {
            passwd: &passwd,
            entries,
        },
    )
    .map_err(|refusal| Error::Compiled(places.declaration.clone(), refusal))?;
    Ok((declaration, compiled, entries))
}

/// The table of the declaration at `places` taken: on the socket systemd
/// kept, where it handed one under [`KEPT`], or on a new one handed to
/// `store` before the take; said to `journal`. Whether the owner's socket
/// went through systemd's store: the one it handed back, or the new one
/// handed to it -- systemd answers no hand-over, so whether it keeps the
/// socket is its unit's (`FileDescriptorStoreMax=`), never known here.
fn taken(
    places: &Places,
    kept: Option<OwnedFd>,
    store: &Store,
    journal: &mut dyn Journal,
) -> Result<(Owner, bool), Error> {
    let (declaration, ruleset, entries) = declared(places, journal)?;
    let table = declaration.table().clone();
    let loaded = format!(
        "its ruleset loaded -- {} chains, {} rules, {} objects, {} sets --{}",
        ruleset.chains.len(),
        ruleset.rules.len(),
        ruleset.objects.len(),
        ruleset.sets.len(),
        if entries.is_some() {
            ""
        } else {
            " with the SYN proxy's thresholds of the least connection table, as the unit handed \
             no size of the table in force"
        }
    );
    let was_kept = kept.is_some();
    let (socket, stored) = if let Some(socket) = kept {
        (socket, true)
    } else {
        let socket = Owner::opened().map_err(Error::Taken)?;
        let stored = store.keep(&socket).map_err(|why| {
            journal.say(
                Priority::Warning,
                &FIREWALL_SOCKET_NOT_KEPT,
                format!(
                    "the owner's socket was not handed to systemd to keep, and the table is an \
                     orphan between this owner's end and the next one's start: {}",
                    said(&why)
                ),
            );
        });
        (socket, stored.is_ok())
    };
    let owner = Owner::take_loading(socket, declaration, Some(ruleset)).map_err(Error::Taken)?;
    let port = owner.port().map_err(Error::Taken)?;
    let how = match (was_kept, owner.found() == Some(port)) {
        (true, true) => {
            "which systemd kept across the owner's restart: the table was owned throughout"
        }
        (true, false) => {
            "which systemd kept across the owner's restart, but which did not own the table: it \
             created the table or adopted it with its elements"
        }
        (false, _) => "a new one, which created the table or adopted it with its elements",
    };
    journal.say(
        Priority::Info,
        &FIREWALL_TAKEN,
        format!(
            "table {} {} taken on the socket of port {port}, {how}; {loaded}",
            table.family.word(),
            Foreign::new(table.name.as_bytes()).quoted(),
        ),
    );
    Ok((owner, stored))
}

/// The drift said last: each difference once, as it is found, and once
/// more as it is gone.
#[derive(Debug, Default)]
pub struct Reported {
    standing: Vec<Drift>,
    /// Whether the last read-back failed, which was said.
    unread: bool,
}

impl Reported {
    /// What `now`, the packet filter's drift as read back, says that was
    /// not said: each difference new since the last report, then each gone;
    /// a read-back that failed, once until one succeeds again, the drift
    /// said last standing.
    #[must_use]
    pub fn told(&mut self, now: Result<Vec<Drift>, Failed>) -> Vec<Said> {
        let now = match now {
            Ok(now) => now,
            Err(failed) => {
                let first = !std::mem::replace(&mut self.unread, true);
                return (first.then(|| {
                    let why = format!(
                        "the packet filter could not be read back: {}",
                        said(&failed)
                    );
                    drift_said(Priority::Error, why)
                }))
                .into_iter()
                .collect();
            }
        };
        self.unread = false;
        let found = now
            .iter()
            .filter(|drift| !self.standing.contains(drift))
            .map(|drift| drift_said(Priority::Warning, drift.to_string()));
        let gone = self
            .standing
            .iter()
            .filter(|drift| !now.contains(drift))
            .map(|drift| {
                (
                    Priority::Notice,
                    &FIREWALL_DRIFT_ENDED,
                    format!("no longer so: {drift}"),
                )
            });
        let told = found.chain(gone).collect();
        self.standing = now;
        told
    }
}

/// The kernel's announcements of `nf_tables`, on a socket of their own
/// joined to [`GROUP`], which does not wait.
#[derive(Debug)]
pub struct Announcements {
    socket: OwnedFd,
    buffer: Vec<u8>,
}

impl Announcements {
    /// Listening to them.
    ///
    /// # Errors
    ///
    /// [`Error::Announcements`], where the kernel refuses.
    pub fn listen() -> Result<Self, Error> {
        let socket = atomos_syscall::net::netlink::socket(NETFILTER, Waiting::Returns)
            .map_err(Error::Announcements)?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))
            .map_err(Error::Announcements)?;
        atomos_syscall::net::netlink::add_membership(&socket, GROUP)
            .map_err(Error::Announcements)?;
        Ok(Self {
            socket,
            buffer: vec![0; 64 * 1024],
        })
    }

    /// Every announcement waiting, read; whether one was of a table's or
    /// a set's change, or some were lost to an overrun of the socket's
    /// queue (`ENOBUFS`), which may have held one.
    fn drained(&mut self) -> Result<bool, Errno> {
        let mut changed = false;
        loop {
            match atomos_syscall::net::recv(&self.socket, &mut self.buffer, RecvFlags::empty()) {
                Ok((size, _)) => {
                    changed |= heard(&self.buffer[..size]);
                }
                Err(errno) if errno == Errno::AGAIN => return Ok(changed),
                Err(errno) if errno == Errno::NOBUFS => changed = true,
                Err(errno) => return Err(errno),
            }
        }
    }
}

/// Whether `datagram`, the kernel's announcements of `nf_tables`, says a
/// table or a set changed: one that does not read is read as one that
/// may have.
#[must_use]
pub fn heard(datagram: &[u8]) -> bool {
    let mut changed = false;
    let read: Result<(), Unreadable> = announced::<Changed>(datagram, |_| changed = true);
    changed || read.is_err()
}

/// What the program's loop holds between its rounds.
struct Firewall {
    owner: Owner,
    server: Server,
    announcements: Announcements,
    reported: Reported,
    /// Whether the packet filter is to be read back.
    changed: bool,
    /// What the socket said.
    accepting: Vec<Said>,
    /// Why the program cannot go on, once something said so.
    failed: Option<Error>,
    /// Whether the owner's socket went through systemd's store, which,
    /// where it keeps it, holds the table once the program ends.
    kept: bool,
}

impl Firewall {
    /// One round between two waits: every call that came answered, the
    /// packet filter read back where a change was announced, what is
    /// queued sent, every line said, and the loop's sources of the
    /// connections set as they now are. Nought where a call waits whole
    /// already, so that the loop does not wait.
    fn round(
        &mut self,
        journal: &mut dyn Journal,
        handle: &LoopHandle<Self>,
    ) -> Option<std::time::Duration> {
        self.server.serve(&mut self.owner);
        if std::mem::take(&mut self.changed) {
            report(&mut self.owner, &mut self.reported, journal);
        }
        self.server.flush();
        for (priority, message, line) in self.accepting.drain(..) {
            journal.say(priority, message, line);
        }
        let (entries, notes) = self.server.said();
        for (priority, message, line) in entries {
            journal.say(priority, message, line);
        }
        for (priority, note) in notes {
            journal.say(priority, &FIREWALL_CONNECTION_ENDED, note);
        }
        let registrations = self.server.registrations();
        let removed = (registrations.left.into_iter()).try_for_each(|token| handle.remove(token));
        let updated =
            (registrations.changed.into_iter()).try_for_each(|token| handle.update(token));
        if let Err(error) = removed.and(updated) {
            self.failed = self
                .failed
                .take()
                .or(Some(Error::Loop(atomos_serving::Error::from(error))));
        }
        self.server.ready().then_some(std::time::Duration::ZERO)
    }
}

/// The packet filter read back by `owner` and what is new or gone since
/// `reported` said to `journal`; a read-back that failed said as such.
fn report(owner: &mut Owner, reported: &mut Reported, journal: &mut dyn Journal) {
    for (priority, message, line) in reported.told(owner.report()) {
        journal.say(priority, message, line);
    }
}

/// The program run until it cannot go on or one of `stop_on` comes: the
/// signals blocked first; what systemd handed in -- `inherited`, the
/// owner's socket it kept ([`KEPT`]) and the listening socket
/// ([`LISTENING`]) -- taken; the table of the declaration at `places`
/// taken, a new socket handed to `store`; the packet filter read back and
/// its drift said; `supervisor` told it is ready, and every call and
/// announcement served. The exit status: 0 where a stop signal ended it, 1
/// where it could not start or go on, said to `journal`.
pub fn serve(
    places: Result<Places, Error>,
    inherited: Result<Vec<(String, OwnedFd)>, NotTaken>,
    store: &Store,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Journal,
    stop_on: &[Signal],
) -> u8 {
    // The stop signals blocked first, while the program runs its one
    // thread.
    let serving = atomos_serving::Service::new(stop_on);
    match places
        .and_then(|places| started(&places, inherited, store, journal))
        .and_then(|(firewall, listener)| {
            let serving = serving?;
            served(firewall, serving, listener, supervisor, journal)
        }) {
        Ok((signal, kept)) => {
            let table = if kept {
                "the owner's socket was handed to systemd's store under netlink"
            } else {
                "no socket of the owner's was handed to systemd's store, and the table is an \
                 orphan until the next start"
            };
            journal.say(
                Priority::Notice,
                &FIREWALL_STOPPING,
                format!("stopping, as {signal} asked: {table}"),
            );
            0
        }
        Err(error) => {
            not_serving(journal, said(&error));
            1
        }
    }
}

/// What systemd handed, by their names: two of one name -- a store that
/// kept the owner's socket twice -- refused, as either might be the one
/// that owns the table.
fn named(handed: Vec<(String, OwnedFd)>) -> Result<BTreeMap<String, OwnedFd>, Error> {
    let mut named = BTreeMap::new();
    for (name, descriptor) in handed {
        named
            .insert(name.clone(), descriptor)
            .map_or(Ok(()), |_| Err(Error::Twice(name)))?;
    }
    Ok(named)
}

/// What the program serves with, taken: the table, the announcements and
/// the listening socket.
fn started(
    places: &Places,
    inherited: Result<Vec<(String, OwnedFd)>, NotTaken>,
    store: &Store,
    journal: &mut dyn Journal,
) -> Result<(Firewall, UnixListener), Error> {
    let mut handed = named(inherited?)?;
    let listener = handed.remove(LISTENING).ok_or(Error::NoSocket)?;
    let listener = atomos_serving::handed(listener).map_err(Error::Handed)?;
    let announcements = Announcements::listen()?;
    let (mut owner, kept) = taken(places, handed.remove(KEPT), store, journal)?;
    let mut reported = Reported::default();
    report(&mut owner, &mut reported, journal);
    Ok((
        Firewall {
            owner,
            server: Server::default(),
            announcements,
            reported,
            changed: false,
            accepting: Vec::new(),
            failed: None,
            kept,
        },
        listener,
    ))
}

/// `firewall` served on `serving` until one of its stop signals comes --
/// which one, and whether systemd keeps the owner's socket -- or it cannot
/// go on.
fn served(
    mut firewall: Firewall,
    mut serving: atomos_serving::Service<Firewall>,
    listener: UnixListener,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> Result<(Signal, bool), Error> {
    let handle = serving.handle();
    let socket = Serving::new(listener, atomos_firewall_interface::SOCKET, server::caps())
        .map_err(Error::Socket)?;
    let inner = handle.clone();
    handle
        .insert_source(
            socket,
            move |served, firewall: &mut Firewall| match served {
                Served::Connection(connection) => {
                    firewall.server.admit(connection, |conversation, id| {
                        inner.insert_source(conversation, move |_, firewall: &mut Firewall| {
                            firewall.server.turn(id)
                        })
                    });
                }
                Served::Said(said) => firewall.accepting.push(said),
            },
        )
        .map_err(atomos_serving::Error::from)?;
    let announcements = firewall
        .announcements
        .socket
        .try_clone()
        .map_err(Error::Duplicated)?;
    handle
        .insert_source(Generic::new(announcements), |_, firewall: &mut Firewall| {
            match firewall.announcements.drained() {
                Ok(changed) => firewall.changed |= changed,
                Err(errno) => {
                    firewall.failed = firewall.failed.take().or(Some(Error::Announcements(errno)));
                }
            }
            Ok::<_, Infallible>(PostAction::Continue)
        })
        .map_err(atomos_serving::Error::from)?;
    let stop = serving.stop();
    let ended = serving.serve(&mut firewall, supervisor, |firewall| {
        let wait = (firewall.failed.is_none())
            .then(|| firewall.round(journal, &handle))
            .flatten();
        if firewall.failed.is_some() {
            stop.stop();
        }
        wait
    })?;
    match ended {
        Ended::Signalled(signal) => Ok((signal, firewall.kept)),
        Ended::Stopped => Err(firewall.failed.take().unwrap_or(Error::Ended)),
    }
}

/// A difference of the packet filter from the declaration, or that it could
/// not be read back, said `text` at `priority` ([`FIREWALL_DRIFT`]): the one
/// place the message is made.
fn drift_said(priority: Priority, text: String) -> Said {
    (priority, &FIREWALL_DRIFT, text)
}

/// Says to `journal`, an error, that the firewall's owner could not serve,
/// `text` why ([`FIREWALL_NOT_SERVING`]): the one place the message is said,
/// by the program and by its start alike.
#[track_caller]
pub fn not_serving(journal: &mut dyn Journal, text: impl std::fmt::Display) {
    journal.say(Priority::Error, &FIREWALL_NOT_SERVING, text);
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::path::{Path, PathBuf};

    use atomos_firewall_interface::TABLE_SIZE;
    use atomos_firewall_interface::file::{PLACE, Writers, Written};
    use atomos_journal::Priority;
    use atomos_netlink::nftables::{TableFamily, TableName};
    use atomos_ruleset::rules::make;
    use atomos_ruleset::rules::{Chain, Field, Key, Rule, Ruleset, Set, Table};
    use atomos_syscall::net::RecvFlags;

    use super::{
        Error, NotKept, Places, Reported, Store, bounded, declared, heard, named, table_size,
    };
    use crate::owner::{Drift, Failed};

    /// What `journal` was told, each entry's priority, message and text.
    fn entries(journal: &[u8]) -> String {
        String::from_utf8_lossy(journal).into_owned()
    }

    /// Verifies: REQ-FIREWALL-156. Technique: state-transition, drift
    /// found, standing and gone. Oracle: specification, the program's
    /// report (each difference said once as it is found and once as it is
    /// gone).
    /// A difference is said at warning as it is found, not again while it
    /// stays, and at notice once as it is gone; a report that finds the
    /// same says nothing.
    #[test]
    fn each_drift_is_said_once_as_it_is_found_and_once_as_it_is_gone() {
        let mut reported = Reported::default();
        let stray = Drift::Table {
            table: TableName {
                family: TableFamily::Inet,
                name: "stray".to_owned(),
            },
            owner: None,
        };
        let missing = Drift::Missing("steer".to_owned());
        let told = |said: Vec<atomos_journal::Said>| {
            said.into_iter()
                .map(|(priority, message, line)| (priority, message.id, line))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            told(reported.told(Ok(vec![stray.clone(), missing.clone()]))),
            [
                (
                    Priority::Warning,
                    "firewall-drift",
                    "table inet \"stray\" is there and the build does not declare it".to_owned()
                ),
                (
                    Priority::Warning,
                    "firewall-drift",
                    "the declared set \"steer\" is not there".to_owned()
                ),
            ]
        );
        assert_eq!(
            told(reported.told(Ok(vec![stray.clone(), missing.clone()]))),
            []
        );
        // A read-back that failed is said once, and the drift said last
        // stands: nothing is said gone.
        assert_eq!(
            told(reported.told(Err(Failed::Unanswered))),
            [(
                Priority::Error,
                "firewall-drift",
                "the packet filter could not be read back: the kernel's answer had not come when \
                 it was read"
                    .to_owned()
            )]
        );
        assert_eq!(told(reported.told(Err(Failed::Unanswered))), []);
        assert_eq!(
            told(reported.told(Ok(vec![missing.clone()]))),
            [(
                Priority::Notice,
                "firewall-drift-ended",
                "no longer so: table inet \"stray\" is there and the build does not declare it"
                    .to_owned()
            )]
        );
        assert_eq!(
            told(reported.told(Ok(Vec::new()))),
            [(
                Priority::Notice,
                "firewall-drift-ended",
                "no longer so: the declared set \"steer\" is not there".to_owned()
            )]
        );
        // Said again where it fails again after a read-back that did not.
        assert_eq!(told(reported.told(Err(Failed::Unanswered))).len(), 1);
    }

    /// One message of the kernel's announcements of `message_type`.
    fn announcement(message_type: u16) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&20_u32.to_ne_bytes());
        bytes.extend_from_slice(&message_type.to_ne_bytes());
        bytes.extend_from_slice(&[0; 10]);
        bytes.extend_from_slice(&[1, 0, 0, 0]);
        bytes
    }

    /// Verifies: REQ-FIREWALL-156. Technique: partition, a table's change,
    /// an element's alone, and a datagram that does not read. Oracle:
    /// specification, `linux/netfilter/nf_tables.h`.
    /// A table's or a set's change is heard as one, an element's alone is
    /// not, and what does not read is heard as one that may have been.
    #[test]
    fn a_table_s_change_is_heard_an_element_s_not_and_what_does_not_read_is() {
        assert!(heard(&announcement(0x0a00)));
        assert!(heard(
            &[announcement(0x0a0c), announcement(0x0a0b)].concat()
        ));
        assert!(!heard(&announcement(0x0a0c)));
        assert!(heard(&[1, 2, 3]));
    }

    /// Verifies: REQ-FIREWALL-155. Technique: partition, no store, a store
    /// that listens and one that does not. Oracle: specification,
    /// `sd_notify(3)` (`FDSTORE=1`, `FDNAME=`, `FDPOLL=0`, the descriptor
    /// beside it).
    /// A socket is handed to the store under its name with the descriptor
    /// beside it; with no store named, or one nobody listens on, why it
    /// was not is said.
    #[test]
    fn the_owner_s_socket_is_handed_to_the_store_under_its_name() {
        let (socket, _other) = UnixDatagram::pair().expect("a pair");
        assert!(matches!(
            Store::default().keep(&socket),
            Err(NotKept::NoStore)
        ));
        assert_eq!(
            Store {
                socket: Some(String::new())
            }
            .keep(&socket)
            .map_err(|why| why.to_string()),
            Err("no store of systemd's was there to keep it (NOTIFY_SOCKET)".to_owned())
        );
        let directory = atomos_testkit::shallow::directory("store").expect("a directory");
        let path = directory.path().join("notify");
        let systemd = UnixDatagram::bind(&path).expect("systemd's socket");
        let store = Store {
            socket: Some(path.to_str().expect("a path").to_owned()),
        };
        store.keep(&socket).expect("handed");
        let mut buffer = [0; 64];
        let received = atomos_syscall::net::recvmsg(&systemd, &mut buffer, RecvFlags::empty())
            .expect("a message");
        assert_eq!(
            &buffer[..received.length],
            b"FDSTORE=1\nFDNAME=netlink\nFDPOLL=0"
        );
        assert_eq!(received.descriptors.len(), 1);
        drop(systemd);
        assert!(matches!(store.keep(&socket), Err(NotKept::Unsent(_))));
    }

    /// Verifies: REQ-FIREWALL-229. Technique: partition, the unit's
    /// directory named, empty and none; the credentials' directory named,
    /// empty and none. Oracle: specification, systemd.exec(5)
    /// (`ConfigurationDirectory=`, `CONFIGURATION_DIRECTORY`,
    /// `CREDENTIALS_DIRECTORY`).
    /// The declaration is read in the directory systemd names, the
    /// connection table's size among the credentials where it names their
    /// directory; none named is a start outside the unit, said.
    #[test]
    fn the_declaration_is_read_where_the_unit_s_directory_is() {
        let places =
            Places::of_the_unit(Some("/etc/atomos-firewall".into()), None).expect("places");
        assert_eq!(places.declaration, Path::new(PLACE));
        assert_eq!(places.passwd, Path::new("/etc/passwd"));
        assert_eq!(places.table_size, None);
        let credentials = "/run/credentials/atomos-firewall.service";
        for (handed, table_size) in [
            (credentials, Some(Path::new(credentials).join(TABLE_SIZE))),
            ("", None),
        ] {
            assert_eq!(
                Places::of_the_unit(Some("/etc/atomos-firewall".into()), Some(handed.into()))
                    .expect("places")
                    .table_size,
                table_size
            );
        }
        for none in [None, Some(String::new().into())] {
            assert!(matches!(
                Places::of_the_unit(none, None),
                Err(Error::Unconfigured)
            ));
        }
        assert_eq!(
            atomos_error::said(&Error::Unconfigured),
            "systemd named no configuration directory (CONFIGURATION_DIRECTORY): the owner is \
             started by its unit"
        );
    }

    /// Verifies: REQ-FIREWALL-229. Technique: boundary, fault-injection.
    /// Oracle: specification, the file's bound and each refusal of the
    /// start.
    /// A file is read to its bound and one byte more, which its reader
    /// refuses; a declaration not there, not one, or with no accounts to
    /// resolve against is refused, said with its place; a writer whose
    /// account is absent is said and grants nothing; and a ruleset whose
    /// rule names an account the image lacks is refused as one that
    /// cannot be loaded, said with the declaration's place.
    #[test]
    fn a_declaration_is_read_bounded_and_each_refusal_said_with_its_place() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("long");
        std::fs::write(&file, vec![b' '; 10]).expect("written");
        assert_eq!(bounded(&file, 4).expect("read").len(), 5);
        assert_eq!(bounded(&file, 10).expect("read").len(), 10);
        let places = Places {
            declaration: directory.path().join("declaration.json"),
            passwd: directory.path().join("passwd"),
            table_size: None,
        };
        let mut journal = Vec::new();
        let refused = declared(&places, &mut journal).expect_err("not there");
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "the build's declaration {} could not be read: ",
                places.declaration.display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
        std::fs::write(&places.declaration, "{}").expect("written");
        assert!(matches!(
            declared(&places, &mut journal),
            Err(Error::Declaration(..))
        ));
        let mut steer = Set::new("steer", Key::Ipv4);
        steer.size = Some(8);
        let written = Written {
            ruleset: Ruleset {
                tables: vec![Table {
                    name: "atomos".to_owned(),
                    line: 0,
                    sets: vec![steer],
                    limits: Vec::new(),
                    counters: Vec::new(),
                    timeouts: Vec::new(),
                    chains: Vec::new(),
                }],
            },
            writers: vec![Writers {
                set: "steer".to_owned(),
                accounts: vec!["atomos-link-agent".to_owned(), "root".to_owned()],
            }],
        };
        std::fs::write(&places.declaration, written.json()).expect("written");
        assert!(matches!(
            declared(&places, &mut journal),
            Err(Error::Passwd(..))
        ));
        std::fs::write(&places.passwd, "root:x:0:0::/root:/bin/sh\n").expect("written");
        assert!(matches!(
            declared(&places, &mut journal),
            Err(Error::Declaration(..))
        ));
        let mut absent = written;
        absent.writers[0].accounts.pop();
        std::fs::write(&places.declaration, absent.json()).expect("written");
        let (declaration, _, _) = declared(&places, &mut journal).expect("declared");
        assert!(
            declaration
                .set("steer")
                .is_some_and(|set| set.writers.is_empty())
        );
        assert_eq!(
            entries(&journal),
            "<4>[firewall-writer-absent] the image has no account \"atomos-link-agent\", which the \
             build names a writer of set \"steer\": it writes nothing\n"
        );
        absent.ruleset.tables[0].chains.push(Chain {
            name: "output".to_owned(),
            line: 0,
            comment: None,
            base: None,
            rules: vec![Rule::of(vec![make::names(Field::SocketUser, &["ghost"])])],
        });
        std::fs::write(&places.declaration, absent.json()).expect("written");
        let refused = declared(&places, &mut journal).expect_err("not compiled");
        assert!(matches!(refused, Error::Compiled(..)));
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "the build's ruleset in {} cannot be loaded: ",
                places.declaration.display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-FIREWALL-87. Technique: partition and boundary, a
    /// size handed, none, a file not there, not text, not a number, a
    /// number of the bound's length and one a byte past it. Oracle:
    /// specification, the program's start (the size the SYN proxy's
    /// thresholds are worked out from, where it is handed, within its
    /// bound and reads as a number, else none).
    /// The connection table's size is read where the unit hands it and it
    /// reads as a number within its bound; anything else is no size.
    #[test]
    fn the_table_s_size_is_read_where_handed_and_reads_as_a_number() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join(TABLE_SIZE);
        let places = |table_size| Places {
            declaration: PathBuf::new(),
            passwd: PathBuf::new(),
            table_size,
        };
        assert_eq!(table_size(&places(None)), None);
        assert_eq!(table_size(&places(Some(file.clone()))), None);
        for (written, size) in [
            (b"1048576\n".to_vec(), Some(1_048_576)),
            (b"many".to_vec(), None),
            (vec![0xff, b'1'], None),
            (vec![b'1'; 40], None),
            (
                [b"1048576".to_vec(), vec![b' '; 25]].concat(),
                Some(1_048_576),
            ),
            ([b"1048576".to_vec(), vec![b' '; 26]].concat(), None),
        ] {
            std::fs::write(&file, written).expect("written");
            assert_eq!(table_size(&places(Some(file.clone()))), size);
        }
    }

    /// Verifies: REQ-FIREWALL-155. Technique: partition, names once each
    /// and one twice. Oracle: specification, `sd_notify(3)` (`FDNAME=`,
    /// `LISTEN_FDNAMES`).
    /// What systemd handed is taken by its names; two of one name are
    /// refused, said with the name.
    #[test]
    fn what_systemd_handed_is_taken_by_name_and_a_name_twice_refused() {
        let descriptor = || std::os::fd::OwnedFd::from(UnixDatagram::pair().expect("a pair").0);
        let handed = named(vec![
            ("varlink".to_owned(), descriptor()),
            ("netlink".to_owned(), descriptor()),
        ])
        .expect("named");
        assert_eq!(handed.keys().collect::<Vec<_>>(), ["netlink", "varlink"]);
        let twice = named(vec![
            ("netlink".to_owned(), descriptor()),
            ("netlink".to_owned(), descriptor()),
        ])
        .expect_err("refused");
        assert_eq!(
            twice.to_string(),
            "systemd handed more than one descriptor named netlink"
        );
    }

    /// Verifies: REQ-FIREWALL-155. Technique: partition, each failure of
    /// the program's own that ends it. Oracle: specification, the
    /// catalogue's `firewall-not-serving` (the entry says why).
    /// Each way the owner cannot serve is said as its sentence, and a
    /// socket not kept as why.
    #[test]
    fn each_failure_to_serve_is_said_as_its_sentence() {
        let failed = || std::io::Error::from(std::io::ErrorKind::Other);
        let looped = atomos_event_loop::Error::Kernel {
            call: "epoll_wait",
            errno: atomos_syscall_process::Errno::PERM,
        };
        for (error, sentence) in [
            (
                Error::Taken(Failed::Unanswered),
                "the table could not be taken",
            ),
            (
                Error::NoSocket,
                "systemd handed no socket named varlink: the owner is started by its socket unit",
            ),
            (
                Error::Handed(atomos_serving::Handed::Other),
                "systemd's socket varlink is not the owner's",
            ),
            (
                Error::Announcements(atomos_syscall_process::Errno::PERM),
                "the kernel's announcements of nf_tables could not be listened to",
            ),
            (
                Error::Loop(atomos_serving::Error::Loop(looped)),
                "the service's loop failed",
            ),
            (Error::Ended, "the owner's loop ended with no stop asked"),
            (
                Error::Duplicated(failed()),
                "a descriptor of the owner could not be waited for",
            ),
            (
                Error::Socket(failed()),
                "the owner's socket of de.ts13.atomos.Firewall could not be made not to wait",
            ),
            (
                Error::Passwd(Path::new("/etc/passwd").to_path_buf(), failed()),
                "the image's accounts /etc/passwd could not be read",
            ),
        ] {
            assert_eq!(error.to_string(), sentence);
        }
        assert_eq!(
            NotKept::Unsent(failed()).to_string(),
            "it could not be sent to systemd's store"
        );
    }
}
