// SPDX-License-Identifier: Apache-2.0

//! The store on the session's bus and on its views' devices: the name
//! `org.freedesktop.portal.Documents`, its one object
//! `/org/freedesktop/portal/documents`, and every request that comes --
//! a call on the bus, a file system request of an app's view -- answered
//! in order on one thread (decision 0334).
//!
//! **One thread, no executor.** The store waits on the bus's socket and on
//! every view's FUSE device at once (`poll(2)`) and answers each in turn:
//! a call reads or changes the table of documents, a file system request
//! reads or writes one document's file. The one question the store asks
//! while it answers, who a caller is, the bus answers itself; the
//! connection keeps what else comes meanwhile, in order (`atomos-dbus`,
//! decision 0150). What a caller's descriptors are, which only their file
//! systems can say, a worker asks ([`crate::inspection`]): the call is
//! answered when it has, or refused at its deadline, while the store goes
//! on answering everything else. A document's own file on a file system
//! that hangs -- a dead NFS mount -- still stalls the store while a view
//! reads it, as it stalls the portal's Trash (decision 0227).
//!
//! **What it answers.** `org.freedesktop.portal.Documents` version 3
//! ([`VERSION`]): `GetMountPoint`, `Add`, `AddNamed`, `AddFull`,
//! `AddNamedFull`, `GrantPermissions`, `RevokePermissions`, `Delete`,
//! `Lookup`, `Info` and `List`, as xdg-document-portal answers them, by
//! the rules of [`crate::documents`]; `de.ts13.atomos.DocumentStore.Mount`,
//! which hands an app's sandbox helper the app's view ([`crate::mount`]);
//! `org.freedesktop.DBus.Properties` and `.Introspectable`, whose
//! description names exactly those. Everything else is refused with the
//! error the D-Bus specification names for it ([`crate::request`]).
//!
//! **What waits** (roadmap M22.343, M22.344): directories as documents
//! (version 4's `EXPORT_DIRECTORY`) and `GetHostPaths` (version 5),
//! `org.freedesktop.portal.FileTransfer`, a document saved by a new file
//! renamed over it, and documents kept across the store's restarts, which
//! the one permission store keeps (decision 0274's `files`): until then a
//! document lasts while the store runs, `PERSISTENT` or not.

use std::ffi::OsStr;
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read as _, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection, REPLY_TIMEOUT};
use atomos_dbus::message::{self, Flags, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{self, Array, Value};
use atomos_error::said;
use atomos_journal::message::document_store::{
    DOCUMENT_STORE_CALLER_REFUSED, DOCUMENT_STORE_DOCUMENT_DELETED, DOCUMENT_STORE_DOCUMENT_MADE,
    DOCUMENT_STORE_FILES_UNANSWERED, DOCUMENT_STORE_PERMISSIONS_CHANGED,
    DOCUMENT_STORE_REQUEST_UNREADABLE, DOCUMENT_STORE_VIEW_ENDED, DOCUMENT_STORE_VIEW_GIVEN,
    DOCUMENT_STORE_VIEW_NOT_GIVEN, DOCUMENT_STORE_WORKER_ENDED,
};
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Principal;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::documents::{self, Changes, Documents, Permissions};
use crate::inspection::{self, DEADLINE, INSPECTIONS, INSPECTIONS_PER_CALLER, Seen};
use crate::request::{self, FLAGS, REUSE_EXISTING, Request};
use crate::view::{Node, View};
use crate::{caller, mount, protocol, say};

/// The store's name on the bus, the Documents portal's.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Documents");

/// The version of the Documents portal served: version 3, whose methods
/// are served whole; version 4's directories and version 5's
/// `GetHostPaths` come with roadmap M22.343.
pub const VERSION: u32 = 3;

/// What introspection answers: the interfaces served.
pub const INTROSPECTION: &str = include_str!("../data/introspection.xml");

/// How long the bus is given to answer the store and to take a message:
/// every D-Bus library's patience by default.
pub const PATIENCE: Duration = REPLY_TIMEOUT;

/// The most views open at once: each a mount and a device, and every app's
/// instance one.
pub const VIEWS: usize = 256;

/// The most views open at once of one app: no app takes the store's whole
/// [`VIEWS`] from the others.
pub const VIEWS_PER_APP: usize = 16;

/// The most requests of one view answered before the bus and the other
/// views are heard again: no app's view keeps the store to itself.
const BATCH: usize = 64;

/// How long one wait lasts before the next.
const IDLE: Duration = Duration::from_secs(3600);

/// `org.freedesktop.portal.Error.NotAllowed`.
pub const NOT_ALLOWED: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.Error.NotAllowed",
);
/// `org.freedesktop.portal.Error.NotFound`.
pub const NOT_FOUND: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.Error.NotFound",
);
/// `org.freedesktop.portal.Error.InvalidArgument`.
pub const INVALID_ARGUMENT: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.Error.InvalidArgument",
);
/// `org.freedesktop.portal.Error.Failed`.
pub const FAILED: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Error.Failed");
/// `org.freedesktop.DBus.Error.UnknownProperty`.
const UNKNOWN_PROPERTY: ReverseDomainName = atomos_dbus::specified::UNKNOWN_PROPERTY;
/// `org.freedesktop.DBus.Error.PropertyReadOnly`.
const PROPERTY_READ_ONLY: ReverseDomainName = atomos_dbus::specified::PROPERTY_READ_ONLY;

atomos_error::error! {
    /// Why the store stopped answering.
    #[derive(Debug)]
    pub enum Error {
        /// The connection failed.
        #[error("the session's bus failed")]
        Connection(#[from] connection::Error),
        /// An answer made no message.
        #[error("an answer made no message")]
        Message(#[from] message::Error),
        /// Values made no array.
        #[error("an answer's values made no array")]
        Value(#[from] value::Error),
        /// The wait failed.
        #[error("the store could not wait for its bus and its views")]
        Unwaited(#[source] Errno),
        /// No socket was made for the workers to wake the store by.
        #[error("the store could not make the socket its workers wake it by")]
        Waking(#[source] std::io::Error),
    }
}

/// Where the store finds the person and the processes.
#[derive(Debug, Clone)]
pub struct Places {
    /// The person's user.
    pub uid: u32,
    /// The person's group.
    pub gid: u32,
    /// `$XDG_RUNTIME_DIR`, whose `doc` is where an app sees its view.
    pub runtime: PathBuf,
    /// The processes' files, `/proc`.
    pub processes: PathBuf,
}

/// One view: its file system, the device it is served on, and the
/// number of the file system's device, which every file of it is on.
#[derive(Debug)]
struct Served {
    view: View,
    device: Arc<File>,
    file_system: u64,
}

/// A notice for a view's kernel, and the device it is written to.
type Notice = (Arc<File>, Vec<u8>);

/// The store: where it reads, its documents and its views.
#[derive(Debug)]
pub struct Store {
    places: Places,
    valid: Duration,
    documents: Documents,
    views: Vec<Served>,
    buffer: Vec<u8>,
    notices: Option<mpsc::Sender<Notice>>,
    waker: Option<Arc<UnixStream>>,
    pending: Vec<Pending>,
    left: Vec<Left>,
}

/// What a worker tells of a call's descriptors ([`inspection::inspected`]).
type Told = Vec<Result<Seen, documents::Error>>;

/// A call whose descriptors a worker is telling: who asked, what, and
/// since when; the worker's answer comes on `seen`.
#[derive(Debug)]
struct Inspection {
    caller: Principal,
    asked: Asked,
    requested: Permissions,
    since: Instant,
    seen: mpsc::Receiver<Told>,
}

/// A call waiting for its worker.
#[derive(Debug)]
struct Pending {
    call: Message,
    inspection: Inspection,
}

/// A worker whose call was refused at its deadline, left to end when its
/// file system answers.
#[derive(Debug)]
struct Left {
    caller: Principal,
    since: Instant,
    seen: mpsc::Receiver<Told>,
}

/// What a call comes to: its answer now, or a worker's to wait for.
enum Answering {
    /// The answer.
    Now(Answer),
    /// The call's descriptors handed to a worker.
    Later(Box<Inspection>),
}

/// What a call is answered.
enum Answer {
    /// A return of these values, and these descriptors.
    Return(Vec<Value>, Vec<OwnedFd>),
    /// A refusal: the error's name, and its text.
    Refusal(ReverseDomainName, String),
}

impl Answer {
    /// A return of `values` alone.
    const fn values(values: Vec<Value>) -> Self {
        Self::Return(values, Vec::new())
    }
}

impl Store {
    /// The store over `places`, holding no document and no view, each of
    /// its views telling the kernel to keep what it was told for `valid`
    /// ([`crate::view::VALID`] for the program's).
    #[must_use]
    pub fn new(places: Places, valid: Duration) -> Self {
        Self {
            places,
            valid,
            documents: Documents::new(),
            views: Vec::new(),
            buffer: vec![0_u8; protocol::BUFFER],
            notices: None,
            waker: None,
            pending: Vec::new(),
            left: Vec::new(),
        }
    }

    /// A new view of `app`'s: its files the person's, what it tells the
    /// kernel kept for the store's validity.
    fn view(&self, app: &str) -> View {
        View::new(app, (self.places.uid, self.places.gid), self.valid)
    }

    /// Answers everything that comes on `connection` and on every view
    /// until the bus closes it, which ends the person's session.
    ///
    /// # Errors
    ///
    /// What failed on the connection but its close, the wait, and the
    /// socket the workers wake the store by.
    pub fn serve(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn Journal,
    ) -> Result<(), Error> {
        // A worker that ends writes a byte; one the socket has no room for
        // is one the store is woken by already.
        let (woken, waker) = UnixStream::pair().map_err(Error::Waking)?;
        woken.set_nonblocking(true).map_err(Error::Waking)?;
        waker.set_nonblocking(true).map_err(Error::Waking)?;
        self.waker = Some(Arc::new(waker));
        loop {
            // A message read whole while an answer was waited for is not
            // shown by the socket: it is heard before any wait.
            let bus = connection.pending() || {
                let (bus, views) = self.wait(connection, &woken)?;
                for index in views.into_iter().rev() {
                    self.serve_view(index, journal);
                }
                bus
            };
            self.settle(connection, &woken, journal)?;
            if bus && !self.heard(connection, journal)? {
                return Ok(());
            }
        }
    }

    /// Waits for the bus, a view or a worker, no longer than the nearest
    /// call's deadline: whether the bus is ready, and the views that are,
    /// in order.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 04-servingusers4b takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn wait(
        &self,
        connection: &Connection,
        woken: &UnixStream,
    ) -> Result<(bool, Vec<usize>), Error> {
        let wanted = PollFlags::IN;
        let mut watched = vec![PollFd::new(connection, wanted)];
        watched.extend(
            self.views
                .iter()
                .map(|served| PollFd::new(&served.device, wanted)),
        );
        watched.push(PollFd::new(woken, wanted));
        let idle = self
            .pending
            .iter()
            .map(|pending| DEADLINE.saturating_sub(pending.inspection.since.elapsed()))
            .fold(IDLE, Duration::min);
        let idle = Timespec {
            tv_sec: i64::try_from(idle.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(idle.subsec_nanos()),
        };
        atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut watched, Some(&idle))
        })
        .map_err(Error::Unwaited)?;
        let ready: Vec<bool> = watched.iter().map(|fd| !fd.revents().is_empty()).collect();
        let views = ready
            .iter()
            .skip(1)
            .take(self.views.len())
            .enumerate()
            .filter(|(_, ready)| **ready)
            .map(|(index, _)| index)
            .collect();
        Ok((ready.first().copied().unwrap_or(false), views))
    }

    /// The next message on the bus handled: false where the bus closed.
    fn heard(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn Journal,
    ) -> Result<bool, Error> {
        match connection.receive(Duration::ZERO) {
            Err(connection::Error::Closed) => Ok(false),
            received => {
                // None where the bytes so far make no whole message yet.
                let handled = received?.map(|message| self.handle(connection, message, journal));
                handled.transpose()?;
                Ok(true)
            }
        }
    }

    /// The requests waiting on the view `index` answered, at most
    /// [`BATCH`] of them; the view let go where its device says it ended
    /// -- its mount gone.
    fn serve_view(&mut self, index: usize, journal: &mut dyn Journal) {
        for _ in 0..BATCH {
            let turn = self.views.get_mut(index).map_or(Turn::Idle, |served| {
                answered(served, &self.documents, &mut self.buffer, journal)
            });
            match turn {
                Turn::Answered => {}
                Turn::Idle => break,
                Turn::Ended(error) => {
                    let served = self.views.remove(index);
                    say(
                        journal,
                        Priority::Info,
                        &DOCUMENT_STORE_VIEW_ENDED,
                        format_args!("app {}'s view ended: {}", served.view.app(), said(&error)),
                    );
                    break;
                }
            }
        }
    }

    /// One message: a call answered, or held for its worker; anything
    /// else passed over.
    ///
    /// # Errors
    ///
    /// What failed on the connection.
    fn handle(
        &mut self,
        connection: &mut Connection,
        mut message: Message,
        journal: &mut dyn Journal,
    ) -> Result<(), Error> {
        if message.kind() != Kind::MethodCall {
            return Ok(());
        }
        let answer = match self.answered(connection, &mut message, journal)? {
            Answering::Now(answer) => answer,
            Answering::Later(inspection) => {
                self.pending.push(Pending {
                    call: message,
                    inspection: *inspection,
                });
                return Ok(());
            }
        };
        reply(connection, &message, answer)
    }

    /// Every call whose worker has answered answered, in the order the
    /// calls came; every call past its deadline refused, saying so, and its
    /// worker left; every worker left before that has ended said.
    ///
    /// # Errors
    ///
    /// What failed on the connection, and values that made no array.
    fn settle(
        &mut self,
        connection: &mut Connection,
        woken: &UnixStream,
        journal: &mut dyn Journal,
    ) -> Result<(), Error> {
        // What woke the store is read away: what each worker has told is
        // on its own channel.
        let mut bytes = [0_u8; 64];
        while (&*woken).read(&mut bytes).is_ok_and(|read| read > 0) {}
        for Pending { call, inspection } in std::mem::take(&mut self.pending) {
            match inspection.seen.try_recv() {
                Ok(seen) => {
                    let answer = self.completed(&inspection, seen, journal)?;
                    reply(connection, &call, answer)?;
                }
                Err(TryRecvError::Empty) if inspection.since.elapsed() < DEADLINE => {
                    self.pending.push(Pending { call, inspection });
                }
                Err(_) => {
                    let text = format!(
                        "the files of {}'s call did not say what they are within {} s: their file system does not answer",
                        inspection.caller,
                        DEADLINE.as_secs()
                    );
                    say(
                        journal,
                        Priority::Warning,
                        &DOCUMENT_STORE_FILES_UNANSWERED,
                        format_args!("{text}; the call is refused and its worker left waiting"),
                    );
                    reply(connection, &call, Answer::Refusal(FAILED, text))?;
                    self.left.push(Left {
                        caller: inspection.caller,
                        since: inspection.since,
                        seen: inspection.seen,
                    });
                }
            }
        }
        let (ended, waiting): (Vec<Left>, Vec<Left>) = std::mem::take(&mut self.left)
            .into_iter()
            .partition(|left| !matches!(left.seen.try_recv(), Err(TryRecvError::Empty)));
        self.left = waiting;
        for left in ended {
            say(
                journal,
                Priority::Info,
                &DOCUMENT_STORE_WORKER_ENDED,
                format_args!(
                    "the worker left waiting on the files of {}'s call ended after {} s",
                    left.caller,
                    left.since.elapsed().as_secs()
                ),
            );
        }
        Ok(())
    }

    /// What the call `call` is answered.
    ///
    /// # Errors
    ///
    /// Values that made no array.
    fn answered(
        &mut self,
        connection: &mut Connection,
        call: &mut Message,
        journal: &mut dyn Journal,
    ) -> Result<Answering, value::Error> {
        let request = request::read(call);
        let caller = match request {
            Request::Introspect
            | Request::Get { .. }
            | Request::GetAll { .. }
            | Request::Set
            | Request::Refused(..) => Principal::Host,
            _ => match self.caller(connection, call, journal) {
                Ok(caller) => caller,
                Err(refusal) => return Ok(Answering::Now(refusal)),
            },
        };
        Ok(Answering::Now(match request {
            Request::Introspect => Answer::values(vec![INTROSPECTION.into()]),
            Request::Get {
                interface,
                property,
            } => match (interface.as_str(), property.as_str()) {
                (request::named::DOCUMENTS, "version") => {
                    Answer::values(vec![variant(Value::Uint32(VERSION))])
                }
                (request::named::DOCUMENTS, _) => Answer::Refusal(
                    UNKNOWN_PROPERTY,
                    format!("{interface} has no property {property}"),
                ),
                _ => unserved(&interface),
            },
            Request::GetAll { interface } => match interface.as_str() {
                request::named::DOCUMENTS => Answer::values(vec![Value::Array(
                    Array::variant_dictionary([("version".to_owned(), Value::Uint32(VERSION))]),
                )]),
                request::named::STORE => {
                    Answer::values(vec![Value::Array(Array::variant_dictionary(Vec::new()))])
                }
                _ => unserved(&interface),
            },
            Request::Set => Answer::Refusal(
                PROPERTY_READ_ONLY,
                "the store's properties are read-only".to_owned(),
            ),
            Request::Refused(name, text) => Answer::Refusal(name, text),
            Request::MountPoint => match self.mount_point(&caller) {
                Some(point) => Answer::values(vec![point]),
                None => Answer::Refusal(
                    NOT_ALLOWED,
                    "the host has no view of the store: it reaches each file by its own path"
                        .to_owned(),
                ),
            },
            Request::Add {
                descriptors,
                name,
                flags,
                app,
                permissions,
                full,
            } => {
                let asked = Asked {
                    descriptors,
                    name,
                    flags,
                    app,
                    permissions,
                    full,
                };
                return Ok(self.add(caller, asked, call.take_fds()));
            }
            Request::Permissions {
                id,
                app,
                permissions,
                revoke,
            } => self.permissions(&caller, &id, &app, &permissions, revoke, journal),
            Request::Delete { id } => self.deleted(&id, &caller, journal),
            Request::Lookup { path } => {
                match self.documents.lookup(std::path::Path::new(&path), &caller) {
                    Ok(id) => Answer::values(vec![id.unwrap_or_default().into()]),
                    Err(error) => refused(&error),
                }
            }
            Request::Info { id } => self.info(&id, &caller)?,
            Request::List { app } => self.list(&app, &caller)?,
            Request::Mount => self.mounted(&caller, journal),
        }))
    }

    /// Who sent `call`, told by the bus and the kernel; the refusal it is
    /// answered where it cannot be told, which is said.
    fn caller(
        &self,
        connection: &mut Connection,
        call: &Message,
        journal: &mut dyn Journal,
    ) -> Result<Principal, Answer> {
        let sender = call.sender().map_or_else(String::new, ToString::to_string);
        caller::of(
            connection,
            &sender,
            self.places.uid,
            &self.places.processes,
            PATIENCE,
        )
        .map_err(|error| {
            say(
                journal,
                Priority::Warning,
                &DOCUMENT_STORE_CALLER_REFUSED,
                format_args!("a call of {sender} was refused: {}", said(&error)),
            );
            Answer::Refusal(NOT_ALLOWED, "the caller could not be told".to_owned())
        })
    }

    /// `Delete`'s answer: the document deleted, every view's handles of it
    /// let go and its kernel told.
    fn deleted(&mut self, id: &str, caller: &Principal, journal: &mut dyn Journal) -> Answer {
        match self.documents.delete(id, caller) {
            Ok(document) => {
                for served in &mut self.views {
                    served.view.forget(document.serial());
                }
                self.invalidate(document.serial(), id);
                say(
                    journal,
                    Priority::Info,
                    &DOCUMENT_STORE_DOCUMENT_DELETED,
                    format_args!("{caller} deleted document {id}"),
                );
                Answer::values(Vec::new())
            }
            Err(error) => refused(&error),
        }
    }

    /// `Info`'s answer: the document's path, and each app's permissions.
    ///
    /// # Errors
    ///
    /// Values that made no array.
    fn info(&self, id: &str, caller: &Principal) -> Result<Answer, value::Error> {
        let document = match self.documents.info(id, caller) {
            Ok(document) => document,
            Err(error) => return Ok(refused(&error)),
        };
        let mut entries = Vec::new();
        for (app, granted) in document.grants() {
            let words = granted.words().into_iter().map(Value::from).collect();
            let words = Array::new(Type::String, words)?;
            entries.push((Value::from(app.as_str()), Value::Array(words)));
        }
        let words = Type::Array(Box::new(Type::String));
        let apps = Array::dictionary(Type::String, words, entries)?;
        Ok(Answer::values(vec![
            path_bytes(document.path().as_os_str()),
            Value::Array(apps),
        ]))
    }

    /// `List`'s answer: every document of `app`'s, and its path.
    ///
    /// # Errors
    ///
    /// Values that made no array.
    fn list(&self, app: &str, caller: &Principal) -> Result<Answer, value::Error> {
        let listed = match self.documents.list(app, caller) {
            Ok(listed) => listed,
            Err(error) => return Ok(refused(&error)),
        };
        let entries = listed
            .into_iter()
            .map(|(id, path)| (Value::from(id), path_bytes(path.as_os_str())))
            .collect();
        let bytes = Type::Array(Box::new(Type::Byte));
        let listed = Array::dictionary(Type::String, bytes, entries)?;
        Ok(Answer::values(vec![Value::Array(listed)]))
    }

    /// Where `caller` sees its view, as a byte string: none for the host,
    /// which has none.
    fn mount_point(&self, caller: &Principal) -> Option<Value> {
        match caller {
            Principal::Host => None,
            Principal::App(_) => Some(path_bytes(self.places.runtime.join("doc").as_os_str())),
        }
    }

    /// `Add`, `AddNamed`, `AddFull` or `AddNamedFull` of `caller`, as
    /// `asked`, of the call's `fds`: refused at once where the call breaks
    /// the interface or `caller`'s calls wait on as many workers as one
    /// caller's may; its descriptors handed to a worker otherwise
    /// ([`inspection`]), and the call answered once the worker has told
    /// them ([`completed`](Self::completed)).
    fn add(&mut self, caller: Principal, asked: Asked, fds: Vec<OwnedFd>) -> Answering {
        if asked.flags & !FLAGS != 0 {
            return Answering::Now(Answer::Refusal(
                INVALID_ARGUMENT,
                format!(
                    "flags {:#x} are not version {VERSION}'s: directories come with version 4",
                    asked.flags & !FLAGS
                ),
            ));
        }
        let requested = match Permissions::read(&asked.permissions) {
            Ok(requested) => requested,
            Err(error) => return Answering::Now(refused(&error)),
        };
        let waiting = self
            .pending
            .iter()
            .map(|pending| &pending.inspection.caller)
            .chain(self.left.iter().map(|left| &left.caller));
        let (all, own) = waiting.fold((0, 0), |(all, own), waiting| {
            (all + 1, own + usize::from(*waiting == caller))
        });
        if all >= INSPECTIONS || own >= INSPECTIONS_PER_CALLER {
            return Answering::Now(Answer::Refusal(
                NOT_ALLOWED,
                format!(
                    "the files of {own} calls of {caller}'s, and of {all} in all, are being told already: \
                     {INSPECTIONS_PER_CALLER} of a caller's, and {INSPECTIONS} in all, are as many as wait at once"
                ),
            ));
        }
        let views: Vec<u64> = self.views.iter().map(|served| served.file_system).collect();
        let (told, seen) = mpsc::channel();
        let waker = self.waker.clone();
        let (indices, name) = (asked.descriptors.clone(), asked.name.clone());
        let asking = caller.clone();
        std::thread::spawn(move || {
            // A call refused at its deadline takes no answer any more.
            let _ = told.send(inspection::inspected(
                &fds,
                &indices,
                name.as_deref(),
                &views,
                &asking,
            ));
            let _ = waker.as_deref().map(|waker| (&*waker).write(&[1]));
        });
        Answering::Later(Box::new(Inspection {
            caller,
            asked,
            requested,
            since: Instant::now(),
            seen,
        }))
    }

    /// The answer to the call `inspection` holds, its descriptors told as
    /// `seen`: a document of each, in order -- or, where one is refused,
    /// the refusal, and the table as it was before the call (REQ-DOC-4: a
    /// call is refused whole).
    ///
    /// # Errors
    ///
    /// Values that made no array.
    fn completed(
        &mut self,
        inspection: &Inspection,
        seen: Told,
        journal: &mut dyn Journal,
    ) -> Result<Answer, value::Error> {
        let mut changes = Changes::default();
        let mut ids = Vec::new();
        let mut lines = Vec::new();
        for seen in seen {
            match self.made(inspection, seen, &mut changes) {
                Ok((id, line)) => {
                    ids.push(Value::from(id));
                    lines.extend(line);
                }
                Err(refusal) => {
                    self.documents.undo(changes);
                    return Ok(refusal);
                }
            }
        }
        for line in lines {
            say(
                journal,
                Priority::Info,
                &DOCUMENT_STORE_DOCUMENT_MADE,
                format_args!("{line}"),
            );
        }
        let asked = &inspection.asked;
        let entries = self
            .mount_point(&inspection.caller)
            .map(|point| ("mountpoint".to_owned(), point));
        let extra = Value::Array(Array::variant_dictionary(entries));
        Ok(Answer::values(match (asked.full, asked.name.is_some()) {
            (true, false) => vec![Value::Array(Array::new(Type::String, ids)?), extra],
            (true, true) => {
                ids.push(extra);
                ids
            }
            (false, _) => ids,
        }))
    }

    /// One document of a descriptor told as `seen`, for the call
    /// `inspection` holds, its changes written into `changes`: its id, and
    /// the journal's line of a document made; or the refusal the call is
    /// answered.
    fn made(
        &mut self,
        inspection: &Inspection,
        seen: Result<Seen, documents::Error>,
        changes: &mut Changes,
    ) -> Result<(String, Option<String>), Answer> {
        let (target, proven) = match seen.map_err(|error| refused(&error))? {
            Seen::Viewed(node) => {
                return self.viewed(inspection, node, changes).map(|id| (id, None));
            }
            Seen::Named(target, proven) => (target, proven),
        };
        let (caller, asked) = (&inspection.caller, &inspection.asked);
        // A new name a confined app gave is its own alone, reused or not.
        let reuse = asked.flags & REUSE_EXISTING != 0 && !target.fresh();
        let grants = grants(caller, asked, inspection.requested, proven, reuse)
            .map_err(|error| refused(&error))?;
        let path = target.path();
        let mut random = || {
            let mut bytes = [0_u8; 4];
            atomos_syscall_process::random::fill(&mut bytes).map(|()| u32::from_ne_bytes(bytes))
        };
        let id = self
            .documents
            .add(target, reuse, caller, &grants, &mut random, changes)
            .map_err(|error| refused(&error))?;
        let line = format!(
            "{caller} made document {id} of {} for {}",
            path.display(),
            granted_to(&grants)
        );
        Ok((id, Some(line)))
    }

    /// The document a file of a view is, the node numbered `node` -- an app
    /// handing on a file of its own view, as a portal hands on what an app
    /// gave it: its id, and the app the call names granted what it asks as
    /// [`Documents::grant`] lets `caller`. A view's directory is no
    /// document, and none is made in it.
    fn viewed(
        &mut self,
        inspection: &Inspection,
        node: u64,
        changes: &mut Changes,
    ) -> Result<String, Answer> {
        let asked = &inspection.asked;
        let found = match (&asked.name, Node::of(node)) {
            (None, Some(Node::File(serial))) => self.documents.by_serial(serial),
            _ => None,
        };
        let Some((id, _)) = found else {
            return Err(Answer::Refusal(
                NOT_ALLOWED,
                "a view holds documents and makes none: a file of it is one already".to_owned(),
            ));
        };
        let id = id.to_owned();
        if !asked.app.is_empty() {
            self.documents.keep(&id, changes);
            self.documents
                .grant(&id, &asked.app, inspection.requested, &inspection.caller)
                .map_err(|error| refused(&error))?;
        }
        Ok(id)
    }

    /// `permissions` on `id` granted to or taken back from `app` by
    /// `caller`.
    fn permissions(
        &mut self,
        caller: &Principal,
        id: &str,
        app: &str,
        permissions: &[String],
        revoke: bool,
        journal: &mut dyn Journal,
    ) -> Answer {
        let words = match Permissions::read(permissions) {
            Ok(words) => words,
            Err(error) => return refused(&error),
        };
        let changed = if revoke {
            self.documents.revoke(id, app, words, caller)
        } else {
            self.documents.grant(id, app, words, caller)
        };
        match changed {
            Ok(()) => {
                if revoke && let Some(document) = self.documents.get(id) {
                    self.invalidate(document.serial(), id);
                }
                say(
                    journal,
                    Priority::Info,
                    &DOCUMENT_STORE_PERMISSIONS_CHANGED,
                    format_args!(
                        "{caller} {} app {app} {:?} on document {id}",
                        if revoke { "took back from" } else { "granted" },
                        words.words()
                    ),
                );
                Answer::values(Vec::new())
            }
            Err(error) => refused(&error),
        }
    }

    /// The kernel told by every view that what it keeps of the document
    /// `serial`, `id`, may be stale: its name in the root and its file's
    /// pages, so that a permission taken back or a document deleted ends
    /// what the kernel's caches gave.
    ///
    /// The notices are written by a thread of their own ([`notifier`]):
    /// the kernel takes a notice only under the lock of the directory or
    /// the pages it names, which a request waiting for the store's answer
    /// may hold, so the one thread that answers must never wait on one.
    fn invalidate(&mut self, serial: u64, id: &str) {
        if self.views.is_empty() {
            return;
        }
        let notices = self.notices.get_or_insert_with(notifier);
        for served in &self.views {
            for notice in [
                protocol::invalidated_entry(protocol::ROOT, id.as_bytes()),
                protocol::invalidated_inode(Node::File(serial).number()),
                protocol::invalidated_inode(Node::Directory(serial).number()),
            ] {
                // The thread ends only with the store.
                let _ = notices.send((Arc::clone(&served.device), notice));
            }
        }
    }

    /// `Mount`: a new view for the calling app, its mount's descriptor
    /// handed over.
    fn mounted(&mut self, caller: &Principal, journal: &mut dyn Journal) -> Answer {
        let Principal::App(app) = caller else {
            return Answer::Refusal(
                NOT_ALLOWED,
                "the host has no view of the store: a view is an app's".to_owned(),
            );
        };
        if self.views.len() >= VIEWS {
            return Answer::Refusal(
                NOT_ALLOWED,
                format!("the store serves {VIEWS} views, as many as it keeps"),
            );
        }
        if self
            .views
            .iter()
            .filter(|served| served.view.app() == app)
            .count()
            >= VIEWS_PER_APP
        {
            return Answer::Refusal(
                NOT_ALLOWED,
                format!("app {app} has {VIEWS_PER_APP} views, as many as one app is given"),
            );
        }
        match mount::connected(self.places.uid, self.places.gid) {
            Ok(connected) => {
                self.views.push(Served {
                    view: self.view(app),
                    device: Arc::new(File::from(connected.device)),
                    file_system: connected.file_system,
                });
                say(
                    journal,
                    Priority::Info,
                    &DOCUMENT_STORE_VIEW_GIVEN,
                    format_args!("app {app} was given its view"),
                );
                Answer::Return(vec![Value::UnixFd(0)], vec![connected.mount])
            }
            Err(error) => {
                let error = said(&error);
                say(
                    journal,
                    Priority::Error,
                    &DOCUMENT_STORE_VIEW_NOT_GIVEN,
                    format_args!("app {app} was given no view: {error}"),
                );
                Answer::Refusal(FAILED, error)
            }
        }
    }
}

/// The thread that writes notices to the views' kernels, one after
/// another, as they are sent: a notice the kernel refuses -- of a node it
/// no longer knows -- has nothing left to do. It ends when the store does.
fn notifier() -> mpsc::Sender<Notice> {
    let (sender, receiver) = mpsc::channel::<Notice>();
    std::thread::spawn(move || {
        for (device, notice) in receiver {
            let _ = (&*device).write(&notice);
        }
    });
    sender
}

/// What one turn on a view's device came to.
#[derive(Debug)]
enum Turn {
    /// A request answered: more may wait.
    Answered,
    /// None waits now, or the kernel took it back.
    Idle,
    /// The device ended: the view's file system is gone.
    Ended(std::io::Error),
}

/// The next request waiting on `served`'s device answered over
/// `documents`, read into `buffer`.
fn answered(
    served: &mut Served,
    documents: &Documents,
    buffer: &mut [u8],
    journal: &mut dyn Journal,
) -> Turn {
    let read = match (&*served.device).read(buffer) {
        Ok(read) => read,
        Err(error) => {
            return match Errno::from_io_error(&error) {
                // Nothing now, a request the kernel took back, or a signal
                // before any: the next wait tells again.
                Some(Errno::AGAIN | Errno::NOENT | Errno::INTR) => Turn::Idle,
                _ => Turn::Ended(error),
            };
        }
    };
    let bytes = buffer.get(..read).unwrap_or_default();
    let reply = match protocol::read(bytes) {
        Ok((header, operation)) => served.view.answer(documents, &header, &operation),
        Err(malformed) => {
            say(
                journal,
                Priority::Warning,
                &DOCUMENT_STORE_REQUEST_UNREADABLE,
                format_args!(
                    "app {}'s view sent a request that does not read: {}",
                    served.view.app(),
                    said(&malformed)
                ),
            );
            unique(bytes).map(|unique| protocol::error(unique, Errno::INVAL))
        }
    };
    if let Some(reply) = reply {
        // A request the kernel took back while it was answered is refused
        // by it as unknown: nothing to do.
        let _ = (&*served.device).write(&reply);
    }
    Turn::Answered
}

/// What an `Add` call asks.
#[derive(Debug)]
struct Asked {
    descriptors: Vec<u32>,
    name: Option<OsString>,
    flags: u32,
    app: String,
    permissions: Vec<String>,
    full: bool,
}

/// `answer` sent as the reply to `call`, unless the call wants none.
///
/// # Errors
///
/// What failed on the connection, and an answer that made no message.
fn reply(connection: &mut Connection, call: &Message, answer: Answer) -> Result<(), Error> {
    let answer = match answer {
        Answer::Return(body, fds) => Message::method_return(call)
            .and_then(|answer| answer.with_body(body))
            .map(|answer| answer.with_fds(fds))?,
        Answer::Refusal(name, text) => Message::error(call, name, &text)?,
    };
    if !call.flags().contains(Flags::NO_REPLY_EXPECTED) {
        connection.send(&answer, PATIENCE)?;
    }
    Ok(())
}

/// What a new document grants, and to whom, as xdg-document-portal grants
/// it. A confined caller is granted what its descriptor `proven` --
/// `read`, `write` -- and `grant-permissions`, and `delete` where the
/// document is its own alone, not one asked to be `reuse`d -- a new name it
/// gives in a directory always its own; on a document the table reuses,
/// `grant-permissions` only where the caller held it already
/// ([`Documents::add`]). The app an `AddFull` names is granted what the
/// call asks, which the table bounds by what the caller grants itself.
/// The host is
/// granted nothing: it reaches the file by its own path.
fn grants(
    caller: &Principal,
    asked: &Asked,
    requested: Permissions,
    proven: Permissions,
    reuse: bool,
) -> Result<Vec<(String, Permissions)>, documents::Error> {
    let named = (!asked.app.is_empty()).then(|| (asked.app.clone(), requested));
    let Principal::App(own) = caller else {
        return Ok(named.into_iter().collect());
    };
    let mut itself = proven | Permissions::GRANT_PERMISSIONS;
    if !reuse {
        itself |= Permissions::DELETE;
    }
    let beyond = named
        .as_ref()
        .is_some_and(|(app, requested)| app == own && !itself.contains(*requested));
    if !proven.contains(Permissions::READ) || beyond {
        return Err(documents::Error::Refused {
            caller: caller.clone(),
            what: format!(
                "be granted {:?} through a descriptor that proves {:?}",
                requested.words(),
                proven.words()
            ),
        });
    }
    // `AS_NEEDED_BY_APP` asks for no document where the app reaches the
    // file itself; the store does not know what an app's confinement lets
    // it reach, so it always makes one.
    Ok(std::iter::once((own.clone(), itself))
        .chain(named)
        .collect())
}

/// Who `grants` names, as a journal line says it.
fn granted_to(grants: &[(String, Permissions)]) -> String {
    if grants.is_empty() {
        return "no app".to_owned();
    }
    grants
        .iter()
        .map(|(app, permissions)| format!("app {app} {:?}", permissions.words()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The answer to a refusal of the table's.
fn refused(error: &documents::Error) -> Answer {
    let name = match error {
        documents::Error::Unknown(_) => NOT_FOUND,
        documents::Error::Refused { .. }
        | documents::Error::Exists(_)
        | documents::Error::PathAlone
        | documents::Error::AppFull(_)
        | documents::Error::Crowded(_) => NOT_ALLOWED,
        documents::Error::Full | documents::Error::Random(_) => FAILED,
        documents::Error::Permission(_)
        | documents::Error::Unreadable
        | documents::Error::Unresolved(_)
        | documents::Error::Unreached { .. }
        | documents::Error::Moved(_)
        | documents::Error::NoFile(_)
        | documents::Error::Name(_)
        | documents::Error::App(_) => INVALID_ARGUMENT,
    };
    Answer::Refusal(name, said(error))
}

/// An interface the store does not serve, refused.
fn unserved(interface: &str) -> Answer {
    Answer::Refusal(
        atomos_dbus::specified::UNKNOWN_INTERFACE,
        format!("the store serves no {interface}"),
    )
}

/// `path` as a byte string ending in a NUL, as GLib writes one.
fn path_bytes(path: &OsStr) -> Value {
    let mut bytes = path.as_bytes().to_vec();
    bytes.push(0);
    Value::Array(Array::of_bytes(&bytes))
}

/// `value` in a variant.
fn variant(value: Value) -> Value {
    Value::Variant(Box::new(value))
}

/// The number of the request `bytes` begin, where they hold its header's.
fn unique(bytes: &[u8]) -> Option<u64> {
    bytes
        .get(8..16)
        .and_then(|unique| unique.try_into().ok())
        .map(u64::from_ne_bytes)
}

#[cfg(test)]
mod tests {
    //! Technique: partition of what a view's device gives -- a request
    //! that does not read, nothing, an end. Oracle: fuse.h's error reply,
    //! the journal's line.

    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use atomos_dbus::value::Value;
    use atomos_error::said;
    use atomos_peer::unit::Principal;
    use atomos_syscall_process::Errno;

    use super::{
        Answer, Asked, FAILED, INVALID_ARGUMENT, Inspection, NOT_ALLOWED, NOT_FOUND, Places,
        Served, Store, Turn, answered, refused,
    };
    use crate::documents::{Documents, Error, Permissions};
    use crate::inspection;
    use crate::protocol::{self, Header, Operation};
    use crate::request::REUSE_EXISTING;
    use crate::view::{VALID, View};

    /// An app.
    const EDITOR: &str = "org.example.Editor";

    /// Verifies: REQ-DOC-6. Technique: partition (the program's validity,
    /// none). Oracle: specification -- `fuse_attr_out`'s `attr_valid` and
    /// `attr_valid_nsec`, after the 16 bytes of `fuse_out_header`.
    ///
    /// What a store's view tells the kernel to keep, read from the reply
    /// the kernel gets and no clock: the validity the store was made with,
    /// the program's constant as the program makes it.
    #[test]
    fn a_store_s_view_tells_the_kernel_to_keep_an_answer_for_the_validity_it_was_made_with() {
        for valid in [VALID, Duration::ZERO] {
            let store = Store::new(
                Places {
                    uid: 1000,
                    gid: 1000,
                    runtime: PathBuf::from("/run/user/1000"),
                    processes: PathBuf::from("/proc"),
                },
                valid,
            );
            let header = Header {
                unique: 7,
                node: protocol::ROOT,
                uid: 1000,
                gid: 1000,
                pid: 1,
            };
            let reply = store
                .view("org.example.Editor")
                .answer(
                    &Documents::new(),
                    &header,
                    &Operation::GetAttr { handle: None },
                )
                .expect("a reply");
            assert_eq!(reply[16..24], valid.as_secs().to_ne_bytes());
            assert_eq!(reply[24..28], valid.subsec_nanos().to_ne_bytes());
        }
    }

    /// A view of `org.example.Editor` whose device is `device`.
    fn served(device: OwnedFd) -> Served {
        Served {
            view: View::new("org.example.Editor", (1000, 1000), VALID),
            device: Arc::new(File::from(device)),
            file_system: 0,
        }
    }

    /// Verifies: REQ-DOC-12. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_request_that_does_not_read_is_refused_as_invalid_and_said() {
        let (device, kernel) = UnixDatagram::pair().expect("a pair");
        device.set_nonblocking(true).expect("set");
        let mut served = served(device.into());
        let mut buffer = vec![0_u8; protocol::BUFFER];
        let mut journal = Vec::new();
        // A header that says 99 bytes, of a request 40 long, number 7.
        let mut request = vec![0_u8; 40];
        request[..4].copy_from_slice(&99_u32.to_ne_bytes());
        request[8..16].copy_from_slice(&7_u64.to_ne_bytes());
        kernel.send(&request).expect("sent");
        let turn = answered(&mut served, &Documents::new(), &mut buffer, &mut journal);
        assert!(matches!(turn, Turn::Answered), "{turn:?}");
        let mut reply = [0_u8; 64];
        let length = kernel.recv(&mut reply).expect("answered");
        assert_eq!(reply[..length], protocol::error(7, Errno::INVAL)[..]);
        let journal = String::from_utf8(journal).expect("text");
        assert!(
            journal.contains("sent a request that does not read"),
            "{journal}"
        );
        // Nothing more: idle; too short to say its number: no answer.
        let turn = answered(&mut served, &Documents::new(), &mut buffer, &mut Vec::new());
        assert!(matches!(turn, Turn::Idle), "{turn:?}");
        kernel.send(&[1, 2, 3]).expect("sent");
        let turn = answered(&mut served, &Documents::new(), &mut buffer, &mut Vec::new());
        assert!(matches!(turn, Turn::Answered), "{turn:?}");
        kernel.set_nonblocking(true).expect("set");
        assert!(kernel.recv(&mut reply).is_err());
    }

    /// Verifies: REQ-DOC-12. Technique: fault-injection. Oracle: specification.
    /// Verifies: REQ-DOC-1. Technique: decision-table. Oracle: specification.
    #[test]
    fn each_refusal_of_the_table_is_answered_by_its_portal_error() {
        let editor = Principal::App("org.example.Editor".to_owned());
        for (error, name) in [
            (Error::Unknown("1".to_owned()), NOT_FOUND),
            (
                Error::Refused {
                    caller: editor,
                    what: "delete".to_owned(),
                },
                NOT_ALLOWED,
            ),
            (Error::AppFull("a.b".to_owned()), NOT_ALLOWED),
            (Error::Crowded("1".to_owned()), NOT_ALLOWED),
            (Error::Full, FAILED),
            (Error::Random(Errno::IO), FAILED),
            (Error::Permission("x".to_owned()), INVALID_ARGUMENT),
            (Error::Unreadable, INVALID_ARGUMENT),
            (Error::Unresolved(Errno::BADF), INVALID_ARGUMENT),
            (
                Error::Unreached {
                    path: "/a".into(),
                    source: Errno::NOENT,
                },
                INVALID_ARGUMENT,
            ),
            (Error::Moved("/a".into()), INVALID_ARGUMENT),
            (Error::Exists("/a".into()), NOT_ALLOWED),
            (Error::PathAlone, NOT_ALLOWED),
            (Error::NoFile("/a".into()), INVALID_ARGUMENT),
            (Error::Name("".into()), INVALID_ARGUMENT),
            (Error::App("x".to_owned()), INVALID_ARGUMENT),
        ] {
            let refusal = refused(&error);
            let text = said(&error);
            assert!(
                matches!(refusal, Answer::Refusal(got, ref given) if got == name && *given == text),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-DOC-14. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_app_s_new_name_is_its_own_alone_and_one_there_already_is_not_allowed() {
        let home = tempfile::tempdir().expect("a directory");
        std::fs::write(home.path().join("there.txt"), b"the person's").expect("written");
        let mut store = Store::new(
            Places {
                uid: 1000,
                gid: 1000,
                runtime: PathBuf::from("/run/user/1000"),
                processes: PathBuf::from("/proc"),
            },
            VALID,
        );
        let editor = Principal::App(EDITOR.to_owned());
        // AddNamed of `name` in `home` by `caller`, asking to reuse, its
        // descriptor told as the worker tells it: the values answered, or
        // the refusal's name and text.
        let mut named = |caller: &Principal, name: &str| {
            let folder: OwnedFd = File::open(home.path()).expect("opened").into();
            let told = inspection::inspected(&[folder], &[0], Some(OsStr::new(name)), &[], caller);
            let asked = Inspection {
                caller: caller.clone(),
                asked: Asked {
                    descriptors: vec![0],
                    name: Some(name.into()),
                    flags: REUSE_EXISTING,
                    app: String::new(),
                    permissions: Vec::new(),
                    full: false,
                },
                requested: Permissions::empty(),
                since: Instant::now(),
                seen: mpsc::channel().1,
            };
            match store
                .completed(&asked, told, &mut Vec::new())
                .expect("values")
            {
                Answer::Return(values, _) => Ok(values),
                Answer::Refusal(error, text) => Err((error, text)),
            }
        };
        // There already: not allowed to an app, and the host's as before.
        let (error, text) = named(&editor, "there.txt").expect_err("refused");
        assert_eq!(error, NOT_ALLOWED);
        assert!(text.contains("is there already"), "{text}");
        assert!(named(&Principal::Host, "there.txt").is_ok());
        // New: its own alone -- `delete` granted though it asked to reuse.
        let made = named(&editor, "new.txt").expect("made");
        let [Value::String(id)] = made.as_slice() else {
            panic!("an id, not {made:?}");
        };
        assert_eq!(
            store.documents.get(id).expect("there").granted(EDITOR),
            Permissions::READ | Permissions::GRANT_PERMISSIONS | Permissions::DELETE
        );
    }

    /// Verifies: REQ-DOC-12. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_device_that_fails_ends_its_view() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("written");
        let written_only: OwnedFd = File::create(&path).expect("made").into();
        let mut served = served(written_only);
        let mut buffer = vec![0_u8; protocol::BUFFER];
        let turn = answered(&mut served, &Documents::new(), &mut buffer, &mut Vec::new());
        assert!(
            matches!(turn, Turn::Ended(ref error) if error.raw_os_error() == Some(Errno::BADF.raw_os_error())),
            "{turn:?}"
        );
    }
}
