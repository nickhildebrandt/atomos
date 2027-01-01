// SPDX-License-Identifier: Apache-2.0

//! libpq's C interface and the calls into it: the only module of atomos
//! that may say `unsafe` for PostgreSQL's client library (CONTRIBUTING §3,
//! the table of binding crates; decision 0422).
//!
//! `ffi` is bindgen's translation of libpq 17's headers for exactly the
//! symbols of `bindings.list`, and `handles` the owners of its C objects,
//! written from `handles.list` (`cargo xtask build binding atomos-libpq`,
//! decision 0422 sections 3 and 4). Every function here makes one call into the
//! library in one `unsafe` block -- a connection's start makes two, the
//! start and the notice receiver's registration, so that no notice can come
//! before the receiver is atomos's -- and hands the safe layer owners and
//! copies, never a pointer.
//!
//! # Preconditions
//!
//! Each `SAFETY:` comment names which of these its call rests on and why it
//! holds there.
//!
//! - **PQ-1** The declarations are libpq's own: `ffi` is generated from the
//!   headers of the release libpq.so.5 is built from, and the crate asks
//!   `PQlibVersion()` -- a constant of the library's build, which takes
//!   nothing and touches no state, so it is declared `safe` -- before its
//!   first connection, refusing a release older than the headers'
//!   ([`RELEASE`]).
//! - **PQ-2** A connection handed to the library is live: a [`Pgconn`] is
//!   made from what `PQconnectStartParams()` answers, and finished once by
//!   `PQfinish()` when dropped -- after a failed start too, as libpq asks
//!   (PostgreSQL 17's documentation, section 32.1). A call that changes the
//!   connection takes it by `&mut`; one that reads it by `&`. It may go to
//!   another thread and is used from one at a time: "no two threads
//!   attempt to manipulate the same `PGconn` object at the same time"
//!   (section 32.20, "Behavior in Threaded Programs"), so it is `Send` and
//!   not `Sync`. Once made it is set not to block (`PQsetnonblocking()`),
//!   and a command is sent and its results read by the calls of section
//!   32.4 alone -- `PQgetResult()` asked only where `PQisBusy()` says it
//!   will not wait --, so that no call waits inside libpq: the safe layer
//!   waits on the socket, bounded. libpq's blocking calls, `PQexec()` and
//!   its siblings, are not declared.
//! - **PQ-3** A result handed to the library is live: a [`Pgresult`] is made
//!   from what `PQgetResult()` or `PQmakeEmptyPGresult()` answers, and cleared
//!   once by `PQclear()` when dropped. "`PGresult` objects are normally
//!   read-only after creation, and so can be passed around freely between
//!   threads" (section 32.20): it is `Send` and `Sync`, and the two calls
//!   that change one, `PQsetResultAttrs()` and `PQsetvalue()` (section
//!   32.12), take it by `&mut`, before it is lent to anything.
//! - **PQ-4** A text handed to the library is a `CStr`, ended by its one
//!   NUL, borrowed for the call; the arrays of a connection's keywords and
//!   values end in a null pointer, as `PQconnectStartParams()` reads them,
//!   and libpq copies what it keeps of them before it returns (PostgreSQL
//!   17.12, `src/interfaces/libpq/fe-connect.c`: `conninfo_array_parse()`
//!   duplicates each value).
//! - **PQ-5** A text the library answers ends in a NUL, as its
//!   documentation of each call says, and is read before the next call on
//!   its object: the connection's message is copied at once, as the next
//!   call on the connection replaces it; a result's -- a field of its
//!   error, a column's name, the command's tag -- is borrowed for no longer
//!   than the result lives, of which it is part.
//! - **PQ-6** A value is read only at a row below `PQntuples()` and a column
//!   below `PQnfields()`, each checked before the call, as the `PQgetlength()`
//!   bytes at `PQgetvalue()`'s pointer, "storage that is part of the
//!   `PGresult` structure" (section 32.3.2), borrowed for the result's
//!   lifetime; a column's name, type and format likewise only below
//!   `PQnfields()`. Both counts are asked once, when the result is owned,
//!   and again after each call that changes it, so that a value's read
//!   makes no call to count. So no call reaches libpq's own refusal of an
//!   index, which it says as a notice.
//! - **PQ-7** A command's parameters are as many in each of the arrays
//!   handed over -- values, lengths, formats and types -- as their count
//!   says, which fits a `c_int` and the protocol's 16 bits; every value is
//!   given in binary (format 1), so its length is read, and that length
//!   fits a `c_int`; a value of none is a null pointer, SQL's NULL. The
//!   arrays and the values are borrowed for the call.
//! - **PQ-8** The notice receiver's argument is the [`Notices`] a
//!   connection holds in an `Arc`, and every result made by the connection
//!   holds a clone of the same `Arc`: libpq copies a connection's receiver
//!   into each result it makes, and "you should expect that that function
//!   could be called as long as either the `PGconn` object or `PGresult`
//!   objects made from it exist" (section 32.13). Each owner drops its
//!   `PGconn` or `PGresult` before its `Arc` (the fields' order), so the
//!   argument outlives every call. [`Notices`] is `Sync`, as a result may
//!   be read on several threads; the receiver runs its body contained
//!   ([`atomos_foreign::contain`]), and reads the result it is handed only
//!   during the call. A panic it caught is resumed when the call that
//!   called it has returned -- for a command, once its exchange has ended,
//!   every result read or the connection closed, so that the next command
//!   finds no command in progress.
//! - **PQ-9** A connection's descriptor, as `PQsocket()` answers it, is
//!   libpq's: it is lent as a `BorrowedFd` for no longer than a borrow of
//!   the connection, never closed by atomos, and asked again before every
//!   wait, as `PQconnectPoll()` may change it (section 32.1) and a
//!   connection lost has none.
//! - **PQ-10** The options `PQconninfoParse()` answers are an array ended by
//!   an entry whose keyword is null, each keyword and value a text ended by
//!   a NUL or, for a value, null where none was given; a [`Pqconninfooption`]
//!   owns the array and frees it once by `PQconninfoFree()`. The message it
//!   writes where it refuses is `malloc`'d, copied at once and freed once by
//!   `PQfreemem()` (section 32.1).
//!
//! # Held
//!
//! Each precondition is held by a test of this module's or of the crate's
//! `tests/stand_in.rs`, which runs the library against a server the test
//! plays byte by byte, and fails where it is broken; `tests/postgresql.rs`
//! holds the same calls to PostgreSQL 17 as Debian packages it (decision
//! 0077), run by the mechanism stage. The sanitizers stage runs them under
//! AddressSanitizer and ThreadSanitizer (decision 0422 section 7.6).

// The one place this crate lifts the lint, and the reason §3 names this module.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, decision 0422: the calls into libpq, and nothing beyond them.

#[expect(
    unreachable_pub,
    dead_code,
    reason = "bindgen's translation of libpq's headers keeps their names and declares every constant of an enumeration the safe layer maps"
)]
pub(crate) mod ffi;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "handles.list's owners each lend both forms of their object; the options of a connection string are only read, so their owner's own pointer is taken by a test alone"
    )
)]
pub(crate) mod handles;

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::fd::BorrowedFd;
use std::ptr::{self, NonNull};
use std::sync::Arc;

use atomos_foreign::{Caught, contain};

use crate::answer::Status;
use crate::connection::{Polling, State, Transaction};
use crate::diagnostic::{Diagnostic, Field};

pub(crate) use handles::{Pgconn, Pgresult, Pqconninfooption};

/// The release whose headers `ffi` is generated from, as `PQlibVersion()`
/// answers it: 17.0, written `170000` (PQ-1).
pub(crate) const RELEASE: c_int = 170_000;

/// The most parameters a command takes: the protocol counts them in 16 bits
/// (PostgreSQL 17's documentation, section 53.7, `Bind`).
pub(crate) const MOST_PARAMETERS: usize = 65_535;

/// The release of the libpq linked, `PQlibVersion()`: its major release
/// times 10,000 and its minor release (section 32.11).
#[must_use]
pub(crate) fn library_version() -> c_int {
    ffi::PQlibVersion()
}

/// What a connection's notice receiver hands a notice to, and where its
/// panic is kept (PQ-8).
pub(crate) struct Notices {
    /// The panic of a receiver, kept until the call that called it returns.
    /// One slot for the connection and every result of it: a result read on
    /// another thread while the connection's own call runs may resume the
    /// panic of that call's notice, which is then resumed once, on the
    /// reading thread. libpq calls the receiver from a result only for a
    /// tag it cannot read (`PQcmdTuples()`), which a server never sends.
    caught: Caught,
    /// What each notice is handed to.
    receiver: Box<dyn Fn(&Diagnostic) + Send + Sync>,
}

impl Notices {
    /// Notices handed to `receiver`.
    pub(crate) fn new(receiver: Box<dyn Fn(&Diagnostic) + Send + Sync>) -> Self {
        Self {
            caught: Caught::new(),
            receiver,
        }
    }
}

impl std::fmt::Debug for Notices {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Notices")
            .field("caught", &self.caught)
            .finish_non_exhaustive()
    }
}

/// A connection and the notices its receiver hands on, dropped in this
/// order: the connection is finished before the receiver's argument goes
/// (PQ-8).
#[derive(Debug)]
pub(crate) struct Connection {
    /// The connection.
    connection: Pgconn,
    /// The receiver's argument, shared with every result it makes.
    notices: Arc<Notices>,
}

/// The keywords and values a connection is started with, each ended by a
/// null pointer (PQ-4).
fn terminated(texts: &[CString]) -> Vec<*const c_char> {
    texts
        .iter()
        .map(|text| text.as_ptr())
        .chain(std::iter::once(ptr::null()))
        .collect()
}

impl Connection {
    /// `PQconnectStartParams()` and `PQsetNoticeReceiver()` (`libpq-fe.h`;
    /// sections 32.1 and 32.13): a connection begun with `keywords` and
    /// their `values`, none of them expanded, its notices handed to
    /// `notices` from before the first byte is read. None where libpq
    /// could not allocate the connection.
    pub(crate) fn start(
        keywords: &[CString],
        values: &[CString],
        notices: Arc<Notices>,
    ) -> Option<Self> {
        let keywords = terminated(keywords);
        let values = terminated(values);
        // SAFETY: PQ-4: both arrays end in a null pointer, every pointer
        // before it a `CString` borrowed for the call, which libpq copies.
        let started = unsafe { ffi::PQconnectStartParams(keywords.as_ptr(), values.as_ptr(), 0) };
        // SAFETY: PQ-2: a pointer libpq answered is a connection handed
        // over, finished by the owner once.
        let connection = unsafe { Pgconn::from_owned(NonNull::new(started)?) };
        let argument = Arc::as_ptr(&notices).cast_mut().cast::<c_void>();
        // SAFETY: PQ-2, PQ-8: the connection is live; the argument is the
        // `Arc` the owner keeps past `PQfinish()` and every result clones.
        unsafe { ffi::PQsetNoticeReceiver(connection.as_ptr(), Some(receive), argument) };
        Some(Self {
            connection,
            notices,
        })
    }

    /// `PQstatus()` (section 32.2): the connection's state.
    pub(crate) fn state(&self) -> State {
        // SAFETY: PQ-2: the owner's live connection, read.
        state(unsafe { ffi::PQstatus(self.connection.borrowed().as_ptr()) })
    }

    /// `PQconnectPoll()` (section 32.1): the connection's start carried on
    /// as far as its socket lets it, and what it waits for next. A panic of
    /// the receiver is resumed once it has returned (PQ-8).
    pub(crate) fn poll(&mut self) -> Polling {
        // SAFETY: PQ-2: the owner's live connection, changed through its
        // `&mut`.
        let polled = unsafe { ffi::PQconnectPoll(self.connection.as_ptr()) };
        self.notices.caught.resume();
        polling(polled)
    }

    /// `PQsocket()` (section 32.2): the connection's descriptor, lent for
    /// the borrow of the connection; none where it has none (PQ-9).
    pub(crate) fn socket(&self) -> Option<BorrowedFd<'_>> {
        // SAFETY: PQ-2: the owner's live connection, read.
        let descriptor = unsafe { ffi::PQsocket(self.connection.borrowed().as_ptr()) };
        (descriptor >= 0).then(|| {
            // SAFETY: PQ-9: libpq's open descriptor, which it keeps open
            // while the connection lives and is not changed: the borrow of
            // the connection holds both.
            unsafe { BorrowedFd::borrow_raw(descriptor) }
        })
    }

    /// `PQerrorMessage()` (section 32.2): the connection's last message,
    /// copied (PQ-5); its bytes kept where they are not UTF-8.
    pub(crate) fn error_message(&self) -> Vec<u8> {
        // SAFETY: PQ-2: the owner's live connection, read.
        let message = unsafe { ffi::PQerrorMessage(self.connection.borrowed().as_ptr()) };
        NonNull::new(message).map_or_else(Vec::new, |message| {
            // SAFETY: PQ-5: libpq's message ends in a NUL and lives until
            // the next call on the connection, which the copy is made
            // before.
            unsafe { CStr::from_ptr(message.as_ptr()) }
                .to_bytes()
                .to_vec()
        })
    }

    /// `PQtransactionStatus()` (section 32.2): where the connection stands
    /// in a transaction, as libpq last heard it.
    pub(crate) fn transaction(&self) -> Transaction {
        // SAFETY: PQ-2: the owner's live connection, read.
        transaction(unsafe { ffi::PQtransactionStatus(self.connection.borrowed().as_ptr()) })
    }

    /// `PQsetnonblocking()` (section 32.4): the connection set not to
    /// block on sending, so that a command is sent as far as the socket
    /// takes it and the rest by [`Connection::flush`]; false where libpq
    /// refuses.
    pub(crate) fn set_nonblocking(&mut self) -> bool {
        // SAFETY: PQ-2: the owner's live connection, changed through its
        // `&mut`.
        let set = unsafe { ffi::PQsetnonblocking(self.connection.as_ptr(), 1) };
        set == 0
    }

    /// `PQsendQuery()` (section 32.4): `command`, one or more statements,
    /// handed to libpq to send in the simple protocol; false where libpq
    /// could not, its message then the connection's.
    pub(crate) fn send(&mut self, command: &CStr) -> bool {
        // SAFETY: PQ-2, PQ-4: the owner's live connection, changed through
        // its `&mut`; the command a `CStr` borrowed for the call.
        let sent = unsafe { ffi::PQsendQuery(self.connection.as_ptr(), command.as_ptr()) };
        sent != 0
    }

    /// `PQsendQueryParams()` (section 32.4): `command` with `parameters`,
    /// its result asked for in binary.
    pub(crate) fn send_with(&mut self, command: &CStr, parameters: &Parameters<'_>) -> bool {
        // SAFETY: PQ-2, PQ-4, PQ-7: the owner's live connection, changed
        // through its `&mut`; the command a `CStr` and the parameters'
        // arrays of one count, borrowed for the call, which copies them.
        let sent = unsafe {
            ffi::PQsendQueryParams(
                self.connection.as_ptr(),
                command.as_ptr(),
                parameters.count,
                parameters.types.as_ptr(),
                parameters.values.as_ptr(),
                parameters.lengths.as_ptr(),
                parameters.formats.as_ptr(),
                1,
            )
        };
        sent != 0
    }

    /// `PQsendPrepare()` (section 32.4): `command` to be prepared as the
    /// statement `name`, its parameters of the types of `parameters`.
    pub(crate) fn send_prepare(
        &mut self,
        name: &CStr,
        command: &CStr,
        parameters: &Parameters<'_>,
    ) -> bool {
        // SAFETY: PQ-2, PQ-4, PQ-7: the owner's live connection, changed
        // through its `&mut`; the name and the command `CStr`s and the
        // parameters' types of their count, borrowed for the call.
        let sent = unsafe {
            ffi::PQsendPrepare(
                self.connection.as_ptr(),
                name.as_ptr(),
                command.as_ptr(),
                parameters.count,
                parameters.types.as_ptr(),
            )
        };
        sent != 0
    }

    /// `PQsendQueryPrepared()` (section 32.4): the prepared statement
    /// `name` to be run with `parameters`, its result asked for in binary.
    pub(crate) fn send_prepared(&mut self, name: &CStr, parameters: &Parameters<'_>) -> bool {
        // SAFETY: PQ-2, PQ-4, PQ-7: the owner's live connection, changed
        // through its `&mut`; the name a `CStr` and the parameters' arrays
        // of one count, borrowed for the call, which copies them.
        let sent = unsafe {
            ffi::PQsendQueryPrepared(
                self.connection.as_ptr(),
                name.as_ptr(),
                parameters.count,
                parameters.values.as_ptr(),
                parameters.lengths.as_ptr(),
                parameters.formats.as_ptr(),
                1,
            )
        };
        sent != 0
    }

    /// `PQflush()` (section 32.4): what libpq holds of a command sent as
    /// far as the socket takes it, without waiting.
    pub(crate) fn flush(&mut self) -> Flushed {
        // SAFETY: PQ-2: the owner's live connection, changed through its
        // `&mut`.
        flushed(unsafe { ffi::PQflush(self.connection.as_ptr()) })
    }

    /// `PQconsumeInput()` (section 32.4): what the socket holds read into
    /// libpq's buffer, without waiting; false where the read failed, the
    /// connection then lost.
    pub(crate) fn consume(&mut self) -> bool {
        // SAFETY: PQ-2: the owner's live connection, changed through its
        // `&mut`.
        let consumed = unsafe { ffi::PQconsumeInput(self.connection.as_ptr()) };
        consumed != 0
    }

    /// `PQisBusy()` (section 32.4): whether the next result is still being
    /// read, so that `PQgetResult()` would wait for the socket -- what
    /// libpq's buffer holds parsed first, its notices handed on.
    pub(crate) fn busy(&mut self) -> bool {
        // SAFETY: PQ-2: the owner's live connection, changed through its
        // `&mut`.
        let busy = unsafe { ffi::PQisBusy(self.connection.as_ptr()) };
        busy != 0
    }

    /// `PQgetResult()` (section 32.4): the command's next result, or none
    /// once it has answered all; asked only once [`Connection::busy`] says
    /// none is being read, so that it does not wait.
    pub(crate) fn next_result(&mut self) -> Option<Answer> {
        // SAFETY: PQ-2: the owner's live connection, changed through its
        // `&mut`.
        let result = unsafe { ffi::PQgetResult(self.connection.as_ptr()) };
        self.answered(result)
    }

    /// The result `result` a command answered, owned with a clone of the
    /// receiver's argument (PQ-8).
    fn answered(&self, result: *mut ffi::PGresult) -> Option<Answer> {
        NonNull::new(result).map(|result| {
            // SAFETY: PQ-3: a result libpq answered is handed over, cleared
            // by the owner once -- also where a resumed panic unwinds.
            let result = unsafe { Pgresult::from_owned(result) };
            Answer::owned(result, Some(Arc::clone(&self.notices)))
        })
    }

    /// A panic of the receiver caught during a command's calls, resumed
    /// once its exchange has ended (PQ-8): libpq has then read the whole
    /// command, or the connection is closed, so that the unwind leaves no
    /// connection in the middle of a command.
    pub(crate) fn resume(&self) {
        self.notices.caught.resume();
    }
}

/// The state `PQstatus()` answered, `status` (`ConnStatusType`, section
/// 32.2): every state but the two it ends in is a start under way.
fn state(status: ffi::ConnStatusType) -> State {
    match status {
        ffi::CONNECTION_OK => State::Connected,
        ffi::CONNECTION_BAD => State::Failed,
        _ => State::Starting,
    }
}

/// What the start waits for next, as `PQconnectPoll()` answered it,
/// `polled` (`PostgresPollingStatusType`, section 32.1).
fn polling(polled: ffi::PostgresPollingStatusType) -> Polling {
    match polled {
        ffi::PGRES_POLLING_OK => Polling::Connected,
        ffi::PGRES_POLLING_READING => Polling::Reading,
        // `PGRES_POLLING_ACTIVE` is "unused" (libpq-fe.h): the start goes on
        // as at its first step, which waits to write.
        ffi::PGRES_POLLING_WRITING | ffi::PGRES_POLLING_ACTIVE => Polling::Writing,
        _ => Polling::Failed,
    }
}

/// Where the connection stands in a transaction, as
/// `PQtransactionStatus()` answered it, `status` (`PGTransactionStatusType`,
/// section 32.2).
fn transaction(status: ffi::PGTransactionStatusType) -> Transaction {
    match status {
        ffi::PQTRANS_IDLE => Transaction::Idle,
        ffi::PQTRANS_ACTIVE => Transaction::Active,
        ffi::PQTRANS_INTRANS => Transaction::Open,
        ffi::PQTRANS_INERROR => Transaction::Failed,
        _ => Transaction::Unknown,
    }
}

/// What `PQflush()` came to, as it answered, `flushed` (section 32.4): 0
/// where all is sent, 1 where some is left, -1 where it failed.
fn flushed(answered: c_int) -> Flushed {
    match answered {
        0 => Flushed::Sent,
        1 => Flushed::Waiting,
        _ => Flushed::Failed,
    }
}

/// What `PQflush()` came to (section 32.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flushed {
    /// All of it is sent.
    Sent,
    /// Some is left, to be sent once the socket takes more.
    Waiting,
    /// The send failed, the connection's message says why.
    Failed,
}

/// A command's parameters as libpq reads them: as many values, lengths,
/// formats and types, each value in binary (PQ-7).
#[derive(Debug)]
pub(crate) struct Parameters<'a> {
    /// How many.
    count: c_int,
    /// Each one's type, `0` where the server infers it.
    types: &'a [ffi::Oid],
    /// Each value's bytes, or a null pointer for SQL's NULL.
    values: Vec<*const c_char>,
    /// Each value's length.
    lengths: Vec<c_int>,
    /// Each value's format: binary.
    formats: Vec<c_int>,
}

/// Why parameters cannot be handed to libpq.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unbound {
    /// More parameters than the protocol counts.
    Count(usize),
    /// A value of more bytes than a `c_int` counts.
    Length(usize),
    /// Not as many types as values.
    Types {
        /// The types given.
        types: usize,
        /// The values given.
        values: usize,
    },
}

impl<'a> Parameters<'a> {
    /// `values` of `types`, as libpq reads them (PQ-7).
    pub(crate) fn new(
        types: &'a [ffi::Oid],
        values: &'a [Option<&'a [u8]>],
    ) -> Result<Self, Unbound> {
        if types.len() != values.len() {
            return Err(Unbound::Types {
                types: types.len(),
                values: values.len(),
            });
        }
        if values.len() > MOST_PARAMETERS {
            return Err(Unbound::Count(values.len()));
        }
        // At most `MOST_PARAMETERS`, which a `c_int` holds.
        let count = c_int::try_from(values.len()).unwrap_or(c_int::MAX);
        let mut pointers = Vec::with_capacity(values.len());
        let mut lengths = Vec::with_capacity(values.len());
        for value in values {
            let (pointer, length) = match value {
                Some(bytes) => (
                    bytes.as_ptr().cast::<c_char>(),
                    c_int::try_from(bytes.len()).map_err(|_| Unbound::Length(bytes.len()))?,
                ),
                None => (ptr::null(), 0),
            };
            pointers.push(pointer);
            lengths.push(length);
        }
        Ok(Self {
            count,
            types,
            values: pointers,
            lengths,
            formats: vec![1; values.len()],
        })
    }
}

/// A command's result, owned, and the receiver's argument it may call with,
/// dropped in this order (PQ-8); none for a result made apart from a
/// connection, whose notices are libpq's own and never raised (PQ-6).
#[derive(Debug)]
pub(crate) struct Answer {
    /// The result.
    result: Pgresult,
    /// Its rows, `PQntuples()`, asked once: a result libpq answers never
    /// changes, and one made changes only through `&mut self` (PQ-3).
    rows: usize,
    /// Its columns, `PQnfields()`, asked likewise.
    columns: usize,
    /// The argument of the receiver libpq copied into the result.
    notices: Option<Arc<Notices>>,
}

/// A column of a result made by [`Answer::made`]: its name, its type and
/// whether its values are binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attribute {
    /// The column's name.
    pub(crate) name: CString,
    /// Its type.
    pub(crate) kind: ffi::Oid,
    /// Whether its values are binary, else text.
    pub(crate) binary: bool,
}

impl Answer {
    /// `PQmakeEmptyPGresult()` (section 32.12): an empty result of
    /// `status`, made apart from any connection; none where libpq could not
    /// allocate it.
    pub(crate) fn made(status: Status) -> Option<Self> {
        // SAFETY: PQ-3: a null connection is the documented form of a result
        // made apart from one; what is answered is handed over.
        let result = unsafe { ffi::PQmakeEmptyPGresult(ptr::null_mut(), exec_status(status)) };
        // SAFETY: PQ-3: a result libpq answered is handed over, cleared by
        // the owner once.
        let result = unsafe { Pgresult::from_owned(NonNull::new(result)?) };
        Some(Self::owned(result, None))
    }

    /// `result` owned, with the receiver's argument it may call with, and
    /// its shape asked once (`PQntuples()`, `PQnfields()`, section 32.3.2).
    fn owned(result: Pgresult, notices: Option<Arc<Notices>>) -> Self {
        let mut answer = Self {
            result,
            rows: 0,
            columns: 0,
            notices,
        };
        answer.measure();
        answer
    }

    /// The result's shape asked again, after a change of it.
    fn measure(&mut self) {
        // SAFETY: PQ-3: the owner's live result, read.
        let rows = unsafe { ffi::PQntuples(self.result.borrowed().as_ptr()) };
        // SAFETY: PQ-3: the owner's live result, read.
        let columns = unsafe { ffi::PQnfields(self.result.borrowed().as_ptr()) };
        self.rows = usize::try_from(rows).unwrap_or(0);
        self.columns = usize::try_from(columns).unwrap_or(0);
    }

    /// `PQsetResultAttrs()` (section 32.12): the result's columns, once,
    /// before any value; false where libpq refuses them.
    pub(crate) fn set_attributes(&mut self, attributes: &[Attribute]) -> bool {
        // libpq reads no more descriptions than there are.
        let count = c_int::try_from(attributes.len()).unwrap_or(c_int::MAX);
        let mut descriptions: Vec<ffi::PGresAttDesc> = attributes
            .iter()
            .map(|attribute| ffi::PGresAttDesc {
                name: attribute.name.as_ptr().cast_mut(),
                tableid: 0,
                columnid: 0,
                format: c_int::from(attribute.binary),
                typid: attribute.kind,
                typlen: -1,
                atttypmod: -1,
            })
            .collect();
        // SAFETY: PQ-3, PQ-4: the owner's result, changed through its
        // `&mut` before it is lent; `count` descriptions whose names are
        // `CStr`s borrowed for the call, which libpq copies into the result.
        let set = unsafe {
            ffi::PQsetResultAttrs(self.result.as_ptr(), count, descriptions.as_mut_ptr())
        };
        self.measure();
        set != 0
    }

    /// `PQsetvalue()` (section 32.12): `value` -- none for SQL's NULL -- at
    /// `row` and `column`, a row at most one past the last, which adds it;
    /// false where the place is out of the result or libpq refuses it.
    pub(crate) fn set_value(&mut self, row: usize, column: usize, value: Option<&[u8]>) -> bool {
        if row > self.rows() || column >= self.columns() {
            return false;
        }
        // Inside the result or one row past it, so within a `c_int`.
        let row = c_int::try_from(row).unwrap_or(c_int::MAX);
        let column = c_int::try_from(column).unwrap_or(c_int::MAX);
        let (pointer, length) = match value {
            // libpq allocates the length and one byte more, counted in a
            // `c_int`: the most it counts is refused.
            Some(bytes) => {
                let Some(length) = c_int::try_from(bytes.len())
                    .ok()
                    .filter(|length| *length < c_int::MAX)
                else {
                    return false;
                };
                (bytes.as_ptr().cast::<c_char>().cast_mut(), length)
            }
            None => (ptr::null_mut(), -1),
        };
        // SAFETY: PQ-3, PQ-6: the owner's result, changed through its
        // `&mut` before it is lent, at a place checked to be in it or one
        // row past it; `length` bytes at `pointer`, which libpq copies.
        let set = unsafe { ffi::PQsetvalue(self.result.as_ptr(), row, column, pointer, length) };
        self.measure();
        set != 0
    }

    /// `PQresultStatus()` (section 32.3.1): what the command came to.
    pub(crate) fn status(&self) -> Status {
        // SAFETY: PQ-3: the owner's live result, read.
        status(unsafe { ffi::PQresultStatus(self.result.borrowed().as_ptr()) })
    }

    /// `PQntuples()` (section 32.3.2): how many rows, as asked when the
    /// result was owned or last changed.
    pub(crate) fn rows(&self) -> usize {
        self.rows
    }

    /// `PQnfields()` (section 32.3.2): how many columns, likewise.
    pub(crate) fn columns(&self) -> usize {
        self.columns
    }

    /// `column` as libpq takes it, where the result has it (PQ-6).
    fn column(&self, column: usize) -> Option<c_int> {
        if column < self.columns() {
            c_int::try_from(column).ok()
        } else {
            None
        }
    }

    /// `PQfname()` (section 32.3.2): `column`'s name, borrowed from the
    /// result; none where the result has no such column.
    pub(crate) fn column_name(&self, column: usize) -> Option<&CStr> {
        let column = self.column(column)?;
        // SAFETY: PQ-3, PQ-6: the owner's live result, read at a column
        // checked to be in it.
        let name = NonNull::new(unsafe { ffi::PQfname(self.result.borrowed().as_ptr(), column) })?;
        // SAFETY: PQ-5: a column's name ends in a NUL and is part of the
        // result, which the borrow of `self` keeps.
        Some(unsafe { CStr::from_ptr(name.as_ptr()) })
    }

    /// `PQftype()` (section 32.3.2): `column`'s type.
    pub(crate) fn column_type(&self, column: usize) -> Option<ffi::Oid> {
        let column = self.column(column)?;
        // SAFETY: PQ-3, PQ-6: the owner's live result, read at a column
        // checked to be in it.
        Some(unsafe { ffi::PQftype(self.result.borrowed().as_ptr(), column) })
    }

    /// `PQfformat()` (section 32.3.2): whether `column`'s values are binary
    /// (`1`), else text (`0`).
    pub(crate) fn column_format(&self, column: usize) -> Option<c_int> {
        let column = self.column(column)?;
        // SAFETY: PQ-3, PQ-6: the owner's live result, read at a column
        // checked to be in it.
        Some(unsafe { ffi::PQfformat(self.result.borrowed().as_ptr(), column) })
    }

    /// `row` and `column` as libpq takes them, where the result has both
    /// (PQ-6).
    fn place(&self, row: usize, column: usize) -> Option<(c_int, c_int)> {
        let column = self.column(column)?;
        if row < self.rows() {
            Some((c_int::try_from(row).ok()?, column))
        } else {
            None
        }
    }

    /// `PQgetisnull()`, `PQgetvalue()` and `PQgetlength()` (section 32.3.2):
    /// the value at `row` and `column` -- none inside for SQL's NULL --,
    /// borrowed from the result; none where the result has no such place.
    #[expect(
        clippy::option_option,
        reason = "a place outside the result and SQL's NULL inside it are two answers, as libpq's own calls tell them apart"
    )]
    pub(crate) fn value(&self, row: usize, column: usize) -> Option<Option<&[u8]>> {
        let (row, column) = self.place(row, column)?;
        // SAFETY: PQ-3, PQ-6: the owner's live result, read at a place
        // checked to be in it.
        let null = unsafe { ffi::PQgetisnull(self.result.borrowed().as_ptr(), row, column) };
        if null != 0 {
            return Some(None);
        }
        // SAFETY: PQ-3, PQ-6: as above.
        let value = unsafe { ffi::PQgetvalue(self.result.borrowed().as_ptr(), row, column) };
        let value = NonNull::new(value)?;
        // SAFETY: PQ-3, PQ-6: as above.
        let length = usize::try_from(unsafe {
            ffi::PQgetlength(self.result.borrowed().as_ptr(), row, column)
        })
        .ok()?;
        // SAFETY: PQ-6: `length` bytes at libpq's pointer, part of the
        // result, which the borrow of `self` keeps and nothing changes.
        Some(Some(unsafe {
            std::slice::from_raw_parts(value.as_ptr().cast::<u8>(), length)
        }))
    }

    /// `PQresultErrorField()` (section 32.3.1): the fields of the result's
    /// error or notice, copied (PQ-5).
    pub(crate) fn diagnostic(&self) -> Diagnostic {
        // SAFETY: PQ-3: the owner's live result, borrowed for the call.
        unsafe { diagnostic(self.result.borrowed().as_ptr()) }
    }

    /// `PQcmdTuples()` (section 32.3.3): the rows the command touched, as
    /// the text of its tag, borrowed from the result; empty where it says
    /// none. A notice libpq raises reading a tag it cannot read is handed
    /// to the receiver, and its panic resumed (PQ-8).
    pub(crate) fn command_tuples(&self) -> &CStr {
        // SAFETY: PQ-3: the owner's live result, read; libpq writes nothing
        // into it here.
        let tuples = unsafe { ffi::PQcmdTuples(self.result.borrowed().as_ptr()) };
        if let Some(notices) = &self.notices {
            notices.caught.resume();
        }
        NonNull::new(tuples).map_or(c"", |tuples| {
            // SAFETY: PQ-5: the tag's count ends in a NUL and is part of
            // the result, which the borrow of `self` keeps.
            unsafe { CStr::from_ptr(tuples.as_ptr()) }
        })
    }
}

/// `PQresultErrorField()` of `result`, the field `code`: its first
/// character, or none.
///
/// # Safety
///
/// PQ-3: `result` is a live result, which stays so while the answer is
/// read.
// SAFETY: PQ-3: its `# Safety` says what the caller holds.
unsafe fn field(result: *const ffi::PGresult, code: u8) -> Option<NonNull<c_char>> {
    // SAFETY: PQ-3: the caller's live result, read.
    NonNull::new(unsafe { ffi::PQresultErrorField(result, c_int::from(code)) })
}

/// The fields of `result`'s error or notice, copied (PQ-5).
///
/// # Safety
///
/// PQ-3: `result` is a live result, which stays so for the call.
// SAFETY: PQ-3: its `# Safety` says what the caller holds.
unsafe fn diagnostic(result: *const ffi::PGresult) -> Diagnostic {
    let read = |kind: Field| -> Option<Vec<u8>> {
        // SAFETY: PQ-3: the caller's live result.
        let field = unsafe { field(result, code(kind)) }?;
        // SAFETY: PQ-5: a field ends in a NUL and lives while the result
        // does, which outlives the copy.
        let text = unsafe { CStr::from_ptr(field.as_ptr()) };
        Some(text.to_bytes().to_vec())
    };
    Diagnostic::read(read)
}

/// The code `PQresultErrorField()` names `field` by (`postgres_ext.h`).
pub(crate) fn code(field: Field) -> u8 {
    match field {
        Field::Severity => ffi::PG_DIAG_SEVERITY_NONLOCALIZED,
        Field::Code => ffi::PG_DIAG_SQLSTATE,
        Field::Message => ffi::PG_DIAG_MESSAGE_PRIMARY,
        Field::Detail => ffi::PG_DIAG_MESSAGE_DETAIL,
        Field::Hint => ffi::PG_DIAG_MESSAGE_HINT,
        Field::Position => ffi::PG_DIAG_STATEMENT_POSITION,
        Field::Schema => ffi::PG_DIAG_SCHEMA_NAME,
        Field::Table => ffi::PG_DIAG_TABLE_NAME,
        Field::Column => ffi::PG_DIAG_COLUMN_NAME,
        Field::Constraint => ffi::PG_DIAG_CONSTRAINT_NAME,
    }
}

/// The notice receiver: the fields of the notice libpq hands it, copied
/// and handed to the connection's receiver, its body contained (PQ-8).
///
/// # Safety
///
/// PQ-8: `argument` is the [`Notices`] of the connection that made
/// `result`, live for the call, and `result` a live notice's result.
// SAFETY: PQ-8: its `# Safety` says what libpq holds when it calls back.
unsafe extern "C" fn receive(argument: *mut c_void, result: *const ffi::PGresult) {
    // SAFETY: PQ-8: the argument the connection registered, the `Arc`'s
    // `Notices`, live while the connection or a result of it lives, and
    // only ever lent shared.
    let notices = unsafe { &*argument.cast_const().cast::<Notices>() };
    contain(&notices.caught, (), || {
        if !result.is_null() {
            // SAFETY: PQ-8: libpq's live notice, read during the call.
            let diagnostic = unsafe { diagnostic(result) };
            (notices.receiver)(&diagnostic);
        }
    });
}

/// The status libpq's `status` names (`ExecStatusType`, section 32.3.1).
fn status(status: ffi::ExecStatusType) -> Status {
    match status {
        ffi::PGRES_EMPTY_QUERY => Status::EmptyQuery,
        ffi::PGRES_COMMAND_OK => Status::CommandOk,
        ffi::PGRES_TUPLES_OK => Status::TuplesOk,
        ffi::PGRES_COPY_OUT => Status::CopyOut,
        ffi::PGRES_COPY_IN => Status::CopyIn,
        ffi::PGRES_BAD_RESPONSE => Status::BadResponse,
        ffi::PGRES_NONFATAL_ERROR => Status::NonfatalError,
        ffi::PGRES_FATAL_ERROR => Status::FatalError,
        ffi::PGRES_COPY_BOTH => Status::CopyBoth,
        ffi::PGRES_SINGLE_TUPLE => Status::SingleTuple,
        ffi::PGRES_PIPELINE_SYNC => Status::PipelineSync,
        ffi::PGRES_PIPELINE_ABORTED => Status::PipelineAborted,
        ffi::PGRES_TUPLES_CHUNK => Status::TuplesChunk,
        other => Status::Other(other),
    }
}

/// The value libpq names `status` by: [`status`] turned round.
fn exec_status(status: Status) -> ffi::ExecStatusType {
    match status {
        Status::EmptyQuery => ffi::PGRES_EMPTY_QUERY,
        Status::CommandOk => ffi::PGRES_COMMAND_OK,
        Status::TuplesOk => ffi::PGRES_TUPLES_OK,
        Status::CopyOut => ffi::PGRES_COPY_OUT,
        Status::CopyIn => ffi::PGRES_COPY_IN,
        Status::BadResponse => ffi::PGRES_BAD_RESPONSE,
        Status::NonfatalError => ffi::PGRES_NONFATAL_ERROR,
        Status::FatalError => ffi::PGRES_FATAL_ERROR,
        Status::CopyBoth => ffi::PGRES_COPY_BOTH,
        Status::SingleTuple => ffi::PGRES_SINGLE_TUPLE,
        Status::PipelineSync => ffi::PGRES_PIPELINE_SYNC,
        Status::PipelineAborted => ffi::PGRES_PIPELINE_ABORTED,
        Status::TuplesChunk => ffi::PGRES_TUPLES_CHUNK,
        Status::Other(other) => other,
    }
}

/// Each keyword a connection string gives, with its value, as libpq's bytes.
pub(crate) type Given = Vec<(Vec<u8>, Vec<u8>)>;

/// `PQconninfoParse()` (section 32.1): the keywords and values `conninfo`
/// gives, in libpq's order of its keywords, each it gives a value of; its
/// message where it refuses `conninfo`.
pub(crate) fn conninfo(conninfo: &CStr) -> Result<Given, Vec<u8>> {
    let options = parsed(conninfo)?;
    let mut given = Vec::new();
    let mut entry = options.borrowed().as_ptr().cast_const();
    loop {
        // SAFETY: PQ-10: `entry` is within the array, at most its last
        // entry, which the loop stops at; the owner keeps it live.
        let option = unsafe { &*entry };
        let Some(keyword) = NonNull::new(option.keyword) else {
            break;
        };
        if let Some(value) = NonNull::new(option.val) {
            // SAFETY: PQ-10: a keyword ends in a NUL, part of the array.
            let keyword = unsafe { CStr::from_ptr(keyword.as_ptr()) };
            // SAFETY: PQ-10: a value ends in a NUL, part of the array.
            let value = unsafe { CStr::from_ptr(value.as_ptr()) };
            given.push((keyword.to_bytes().to_vec(), value.to_bytes().to_vec()));
        }
        // SAFETY: PQ-10: the entry is not the last, which has no keyword, so
        // the next is within the array.
        entry = unsafe { entry.add(1) };
    }
    Ok(given)
}

/// `PQconninfoParse()` (section 32.1): the array of the options `conninfo`
/// gives, its owner's; the message where libpq refuses `conninfo`.
fn parsed(conninfo: &CStr) -> Result<Pqconninfooption, Vec<u8>> {
    let mut message: *mut c_char = ptr::null_mut();
    // SAFETY: PQ-4, PQ-10: the text a `CStr` borrowed for the call; the
    // message's place a local, written by libpq.
    let options = unsafe { ffi::PQconninfoParse(conninfo.as_ptr(), &raw mut message) };
    let Some(options) = NonNull::new(options) else {
        return Err(refusal(message));
    };
    // SAFETY: PQ-10: libpq's array, handed over, freed by the owner once.
    Ok(unsafe { Pqconninfooption::from_owned(options) })
}

/// The message `PQconninfoParse()` wrote, copied and freed; libpq's word
/// for no message, which it gives where it ran out of memory (PQ-10).
fn refusal(message: *mut c_char) -> Vec<u8> {
    // No message is libpq's word for memory it could not allocate.
    NonNull::new(message).map_or(b"out of memory".to_vec(), |message| {
        // SAFETY: PQ-10: libpq's `malloc`'d message ends in a NUL;
        // copied before it is freed.
        let copied = unsafe { CStr::from_ptr(message.as_ptr()) }
            .to_bytes()
            .to_vec();
        // SAFETY: PQ-10: the message is freed once, by libpq's own free.
        unsafe { ffi::PQfreemem(message.as_ptr().cast::<c_void>()) };
        copied
    })
}

#[cfg(test)]
mod tests;
