// SPDX-License-Identifier: Apache-2.0

//! What the keyring keeps for the machine (Q-016, Q-128): an entry a unit
//! hands it, in the device vault -- the first of them the SSH host
//! key Debian's `sshd-keygen` makes on the first boot.
//!
//! A unit connects, writes the entry's name, a line break and the secret,
//! and closes its side; the keyring answers `kept`, or `refused:` and why. Which
//! unit it is, the kernel says: the process on the other end, named by its
//! pidfd, and the unit of the system's manager whose control group holds it,
//! the process still there after (`atomos-peer`, decision 0216) -- never what
//! the unit says it is. The table
//! says which unit may keep which entry. What a unit hands over here is kept
//! once: a machine's key is made once, and a name the device vault holds
//! already is refused, never replaced by a unit (decision 0033).
//!
//! [`Kept::keep`] itself keeps a name it holds already as well, the entry
//! replaced: the keyring's own use, a router pair member's certificate kept
//! anew each time it is issued (decision 0128, [`crate::issue`]). Either
//! way the device vault changes only once the change is written, and a
//! write that fails leaves the entry it was to replace held and on the pool.
//!
//! What goes over the socket is read and written here alone (C-FORMATS-1):
//! the unit's request by [`Request::read`] and [`Request::write`], the
//! keyring's answer by [`Answer::of`] and [`Answer::written`] -- each
//! reader a pure function, fuzzed as `read_keep_request`.

use std::cell::RefCell;
use std::fmt;
use std::io::{Read as _, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_event_loop::EventLoop;
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_ENTRY_KEPT, KEYRING_ENTRY_NOT_KEPT, KEYRING_REFUSING_ENDED,
};
use atomos_journal::{Journal, Priority, Said};
use atomos_secret::Buffer;
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_vault::Vault;

use crate::credentials::Table;
use crate::device_vault::Kept;

/// Where a unit hands the keyring something to keep.
pub const SOCKET: &str = "/run/atomos-keyring/keep";

/// The most an entry kept may be: far past a key.
pub const MOST: usize = 64 << 10;

/// The longest request: the longest name the vault takes
/// ([`atomos_vault::LONGEST_NAME`]), its line break and the most an entry
/// may be. The keyring reads one byte past it, so that a longer
/// request -- whatever its name -- is one whose secret is too long, and no
/// secret is ever kept cut short.
pub const LONGEST: usize = atomos_vault::LONGEST_NAME + 1 + MOST;

/// How long a unit may take to hand an entry over, and how long it waits
/// for the keyring to take each part of it and to answer.
const PATIENCE: Duration = Duration::from_secs(10);

/// What is kept, and for whom.
#[derive(Debug)]
pub struct Keeper {
    /// Which unit may keep which entry.
    pub table: Table,
    /// The vault the image carries: a name it holds is not kept as well.
    pub vault: Arc<Vault>,
    /// The device vault.
    pub kept: Arc<Mutex<Kept>>,
    /// Where the kernel's processes are read, the unit a process is in
    /// among them: [`crate::PROCESSES`] -- or, where a test is the one
    /// asking, a directory of the test's own that says the unit it stands
    /// for.
    pub processes: PathBuf,
}

/// Answers whoever connects to `listener` for as long as it is there, each
/// in turn, each read and write waiting no longer than `PATIENCE`, which
/// no signal ends sooner. What it keeps is said in `journal` as an audit
/// record, and what it refuses as a warning; a connection that could not be
/// accepted is waited out and said as [`atomos_serving::accepting`] has it.
pub fn serve(listener: &UnixListener, keeper: &Keeper, journal: &mut dyn Journal) {
    let journal = RefCell::new(journal);
    #[expect(
        clippy::disallowed_methods,
        reason = "a failed accept's backoff (atomos_serving::accepting): the descriptor or the \
                  memory it wanted comes back when something is closed, which no event says"
    )]
    serve_from(
        listener
            .incoming()
            .map(|stream| stream.map(|stream| Uninterrupted::new(stream, PATIENCE))),
        |mut stream| answer(&mut stream, keeper, &mut **journal.borrow_mut()),
        std::thread::sleep,
        &journal,
    );
}

/// Answers whoever connects to `listener` while the vault is shut (Q-499,
/// roadmap M7.34): what it hands over is read into a buffer that is wiped
/// when it goes, kept nowhere, and refused, saying `why` -- each in turn,
/// on the calling thread, which it holds for as long as the socket is
/// there. It accepts as a source of an event loop of the thread's own
/// ([`atomos_serving::accepting::Accepting`]): a connection that could not
/// be accepted pauses the socket for a timer of the loop, and is said in
/// `journal` as [`atomos_serving::accepting`] has it; nothing sleeps. A
/// socket shut for reading, or a loop the kernel refuses, ends it, said.
pub fn refuse(listener: UnixListener, why: String, journal: &mut dyn Journal) {
    if let Err(error) = refusing(listener, why, journal) {
        journal.say(
            Priority::Error,
            &KEYRING_REFUSING_ENDED,
            format_args!(
                "{SOCKET}: what is handed over while the vault is shut is answered no more: {}",
                atomos_error::said(&error)
            ),
        );
    }
}

/// What [`refuse`]'s loop holds between its callbacks: whether the socket
/// was shut, and the lines to say, said in the journal after each turn.
#[derive(Debug, Default)]
struct Refusing {
    shut: bool,
    said: Vec<Said>,
}

/// [`refuse`]'s loop: until the socket is shut, or the loop fails.
fn refusing(
    listener: UnixListener,
    why: String,
    journal: &mut dyn Journal,
) -> Result<(), atomos_event_loop::Error> {
    listener
        .set_nonblocking(true)
        .map_err(|error| atomos_event_loop::Error::Source(Box::new(error)))?;
    let mut event_loop = EventLoop::<Refusing>::new()?;
    event_loop.handle().insert_source(
        Accepting::new(listener, SOCKET),
        move |accepted, refusing: &mut Refusing| match accepted {
            // Accepted from a socket that does not wait, the connection
            // itself waits, each read and write no longer than `PATIENCE`.
            Accepted::Connection(stream) => {
                refused(&mut Uninterrupted::new(stream, PATIENCE), &why);
            }
            Accepted::Resumed(said)
            | Accepted::Refused {
                said: Some(said), ..
            } => refusing.said.push(said),
            Accepted::Refused { said: None, .. } => {}
            Accepted::Shut(said) => {
                refusing.said.push(said);
                refusing.shut = true;
            }
        },
    )?;
    let mut refusing = Refusing::default();
    while !refusing.shut {
        let dispatched = event_loop.dispatch(None, &mut refusing);
        for (priority, message, line) in refusing.said.drain(..) {
            journal.say(priority, message, line);
        }
        dispatched?;
    }
    Ok(())
}

/// What `stream` is answered while the vault is shut: refused, saying `why`,
/// once what it hands over is read -- so that the unit reads the refusal
/// rather than a socket closed under its writing.
fn refused<S: std::io::Read + std::io::Write>(stream: &mut S, why: &str) {
    let longest = MOST + 128;
    // Read to its end, or to the bound, and let go: wiped as it goes.
    let _ = atomos_secret::whole(
        &mut (&mut *stream).take(u64::try_from(longest).unwrap_or(u64::MAX)),
        longest,
    );
    let refused = Answer::Refused(Refused {
        why: format!("the vault is not open at this start: {why}"),
    });
    let _ = stream.write_all(refused.written().as_bytes());
}

/// [`serve`]: each of `connections` answered by `answer`, and one that could
/// not be accepted waited out by `pause` and said in `journal`.
fn serve_from<S>(
    connections: impl IntoIterator<Item = Result<S, std::io::Error>>,
    answer: impl FnMut(S),
    pause: impl FnMut(Duration),
    journal: &RefCell<&mut dyn Journal>,
) {
    atomos_serving::accepting::serve(
        connections,
        SOCKET,
        answer,
        pause,
        |priority, message, line| journal.borrow_mut().say(priority, message, line),
    );
}

/// What `stream` is answered: kept, or refused and why -- said in
/// `journal`.
fn answer(stream: &mut Uninterrupted<UnixStream>, keeper: &Keeper, journal: &mut dyn Journal) {
    let answer = match keep(stream, keeper) {
        Ok((priority, said)) => {
            journal.record(&Entry::new(priority, &KEYRING_ENTRY_KEPT, &said).audited());
            Answer::Kept
        }
        Err(error) => {
            journal.say(
                Priority::Warning,
                &KEYRING_ENTRY_NOT_KEPT,
                format_args!("something was not kept: {}", atomos_error::said(&error)),
            );
            Answer::Refused(Refused {
                why: atomos_error::said(&error),
            })
        }
    };
    // A unit that left before the answer is told nothing.
    let _ = stream.write_all(answer.written().as_bytes());
}

/// What a unit hands the keyring to keep, as it goes over [`SOCKET`]: the
/// entry's name, a line break, and the secret, which runs to the end of
/// what the unit writes. The unit's shutdown of its side of the socket ends
/// the request, so that every request cut short after the line break is the
/// same entry with less of its secret -- the framing is the socket's.
/// Its `Debug` says the entry and how long the secret is, never the secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// The entry's name: text, without a line break.
    pub entry: &'a str,
    /// What is kept as the entry: at most [`MOST`] bytes.
    pub secret: &'a [u8],
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Request")
            .field("entry", &self.entry)
            .field(
                "secret",
                &format_args!("{} bytes, withheld", self.secret.len()),
            )
            .finish()
    }
}

/// Why the bytes a unit handed over are no [`Request`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// No line break ends a name.
    #[error("no line break ends a name")]
    Unnamed,
    /// What stands before the first line break is no UTF-8 text.
    #[error("the name is no text")]
    NotText,
    /// A name longer than [`atomos_vault::LONGEST_NAME`] bytes.
    #[error("a name longer than {} bytes", atomos_vault::LONGEST_NAME)]
    LongName,
    /// More than an entry kept may be.
    #[error("more than {MOST} bytes for {entry}")]
    TooMuch {
        /// The entry.
        entry: String,
    },
}

impl<'a> Request<'a> {
    /// The request `bytes` hold: the entry named by what stands before the
    /// first line break, and the secret every byte after it -- line breaks
    /// among them. A pure function, the one reader of the request.
    ///
    /// # Errors
    ///
    /// [`Malformed::Unnamed`] where no line break is in `bytes`,
    /// [`Malformed::NotText`] where the name is no UTF-8,
    /// [`Malformed::LongName`] where it is longer than [`atomos_vault::LONGEST_NAME`]
    /// bytes, and [`Malformed::TooMuch`] where the secret is longer than
    /// [`MOST`], in that order.
    pub fn read(bytes: &'a [u8]) -> Result<Self, Malformed> {
        let mut parts = bytes.splitn(2, |&byte| byte == b'\n');
        let (Some(name), Some(secret)) = (parts.next(), parts.next()) else {
            return Err(Malformed::Unnamed);
        };
        let Ok(entry) = std::str::from_utf8(name) else {
            return Err(Malformed::NotText);
        };
        if entry.len() > atomos_vault::LONGEST_NAME {
            return Err(Malformed::LongName);
        }
        if secret.len() > MOST {
            return Err(Malformed::TooMuch {
                entry: entry.to_owned(),
            });
        }
        Ok(Self { entry, secret })
    }

    /// Writes the request to `to` in its three parts -- the name, the line
    /// break, the secret -- each as it is: the secret is copied into no
    /// buffer here that nothing would wipe. A secret longer than [`MOST`] is
    /// written all the same, for the keyring to refuse and say so.
    ///
    /// # Errors
    ///
    /// `InvalidInput`, nothing written, where the entry's name holds a line
    /// break, which would read as another entry; else what `to` says.
    pub fn write(&self, to: &mut impl Write) -> Result<(), std::io::Error> {
        if self.entry.contains('\n') {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        to.write_all(self.entry.as_bytes())?;
        to.write_all(b"\n")?;
        to.write_all(self.secret)
    }
}

/// What a unit is told where the keyring's answer is neither `kept` nor
/// `refused:` and why.
const SAID_NOTHING: &str = "the keyring said nothing";

/// What the keyring answers a unit that handed it something to keep, the
/// one line it writes back on [`SOCKET`]: `kept`, or `refused: ` and why.
/// Written by [`Answer::written`], read by [`Answer::of`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// It was kept.
    Kept,
    /// It was refused, and why.
    Refused(Refused),
}

impl Answer {
    /// The answer `text` says, its line breaks at the end trimmed: `kept`
    /// is [`Answer::Kept`], `refused: ` and why is [`Answer::Refused`] with
    /// that why, and every other text -- none at all among them -- is
    /// refused, the keyring having said nothing. A pure function that
    /// refuses no text: what a unit was answered is always one of the two.
    #[must_use]
    pub fn of(text: &str) -> Self {
        match text.trim_end_matches('\n') {
            "kept" => Self::Kept,
            answer => Self::Refused(Refused {
                why: answer
                    .strip_prefix("refused: ")
                    .unwrap_or(SAID_NOTHING)
                    .to_owned(),
            }),
        }
    }

    /// The answer's line: `kept`, or `refused: ` and why, and a line break.
    /// A why that ends in a line break reads back without it.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Kept => "kept\n".to_owned(),
            Self::Refused(refused) => format!("refused: {}\n", refused.why),
        }
    }
}

/// Why what a unit handed over was not kept.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// Who asked was refused before anything else was asked of it: not
    /// named, or gone, or its group not read.
    #[error(transparent)]
    Untold(#[from] atomos_peer::Refusal),
    /// A process in no unit.
    #[error("process {pid} of user {uid} asked, and is in no unit of the system's manager")]
    Unitless {
        /// The process, as numbered while it was judged.
        pid: u32,
        /// Its user.
        uid: u32,
    },
    /// Nothing could be read.
    #[error("{unit} handed nothing over: {why}")]
    Nothing {
        /// The unit.
        unit: String,
        /// What the system said.
        why: std::io::Error,
    },
    /// No line break after a name.
    #[error("{unit} handed over no name")]
    Unnamed {
        /// The unit.
        unit: String,
    },
    /// A name that is no text.
    #[error("{unit} handed over a name that is no text")]
    NotText {
        /// The unit.
        unit: String,
    },
    /// A name longer than a request's may be.
    #[error(
        "{unit} handed over a name longer than {} bytes",
        atomos_vault::LONGEST_NAME
    )]
    LongName {
        /// The unit.
        unit: String,
    },
    /// More than an entry kept may be.
    #[error("{unit} handed over more than {MOST} bytes for {entry}")]
    TooMuch {
        /// The unit.
        unit: String,
        /// The entry.
        entry: String,
    },
    /// An entry the table does not let the unit keep.
    #[error("{unit} may not keep {entry}")]
    Forbidden {
        /// The unit.
        unit: String,
        /// The entry.
        entry: String,
    },
    /// An entry in the vault the image carries.
    #[error(
        "{entry} is in the vault this image was built with, and a name is in one half or the \
         other (Q-128)"
    )]
    InTheVault {
        /// The entry.
        entry: String,
    },
    /// An entry kept already.
    #[error("{entry} is kept already, and what is kept is never replaced")]
    KeptAlready {
        /// The entry.
        entry: String,
    },
    /// The device vault did not take it; said with every cause under it.
    #[error("{}", atomos_error::said(why))]
    Unkept {
        /// What the device vault said.
        why: crate::device_vault::Failure,
    },
}

/// What the keyring answered a unit that handed it something to keep: it was
/// refused, and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{why}")]
pub struct Refused {
    /// Why, as the keyring said it.
    pub why: String,
}

/// Keeps what the unit on the other end of `stream` hands over, and says
/// so, with the priority to say it at: the process that asked judged first
/// -- the system unit it runs in, by its pidfd
/// ([`atomos_peer::Caller::system_unit`]) --, then answered.
fn keep(
    stream: &mut Uninterrupted<UnixStream>,
    keeper: &Keeper,
) -> Result<(Priority, String), Error> {
    let judged = atomos_peer::Caller::of(stream.get_ref())?.system_unit(&keeper.processes)?;
    kept(stream, keeper, &judged)
}

/// [`keep`] for a caller `judged`: what its unit hands over.
fn kept(
    stream: &mut Uninterrupted<UnixStream>,
    keeper: &Keeper,
    judged: &atomos_peer::Judged<Option<atomos_peer::unit::Placement>>,
) -> Result<(Priority, String), Error> {
    let unit = judged
        .verdict()
        .as_ref()
        .ok_or(Error::Unitless {
            pid: judged.pid(),
            uid: judged.user().uid(),
        })?
        .unit
        .clone();
    // Read into a buffer made once, which never grows and is wiped when it
    // goes: the secret passes through it, and is read in place. One byte
    // past the longest request is read and no more: a request that long has
    // a name too long, or a secret too long, as the reader finds it.
    let longest = LONGEST + 1;
    let handed = atomos_secret::whole(
        &mut (&mut *stream).take(u64::try_from(longest).unwrap_or(u64::MAX)),
        longest,
    )
    .map_err(|why| Error::Nothing {
        unit: unit.clone(),
        why,
    })?;
    let request = match Request::read(handed.expose_secret()) {
        Ok(request) => request,
        Err(Malformed::Unnamed) => return Err(Error::Unnamed { unit }),
        Err(Malformed::NotText) => return Err(Error::NotText { unit }),
        Err(Malformed::LongName) => return Err(Error::LongName { unit }),
        Err(Malformed::TooMuch { entry }) => return Err(Error::TooMuch { unit, entry }),
    };
    let entry = request.entry.to_owned();
    let secret = request.secret;
    if !keeper.table.keeps(&unit, &entry) {
        return Err(Error::Forbidden { unit, entry });
    }
    if keeper.vault.holds(&entry) {
        return Err(Error::InTheVault { entry });
    }
    let mut kept = keeper.kept.lock().unwrap_or_else(PoisonError::into_inner);
    if kept.holds(&entry) {
        return Err(Error::KeptAlready { entry });
    }
    match kept.keep(&[(&entry, &Buffer::from(secret))]) {
        Ok(()) => Ok((Priority::Info, format!("{entry} was kept for {unit}"))),
        // Kept, written and held: the unit is answered so, and what was
        // left undone is said.
        Err(failure) if failure.is_kept() => Ok((
            Priority::Warning,
            format!(
                "{entry} was kept for {unit}: {}",
                atomos_error::said(&failure)
            ),
        )),
        Err(why) => Err(Error::Unkept { why }),
    }
}

/// Hands the keyring at `socket` `secret` to keep as `entry`: what it answered,
/// kept or why not.
///
/// # Errors
///
/// Where the keyring could not be reached or did not answer; what it
/// answered is [`Refused`] where it did not keep it.
pub fn hand_over(
    socket: &Path,
    entry: &str,
    secret: &[u8],
) -> Result<Result<(), Refused>, std::io::Error> {
    handed_over(
        Uninterrupted::new(UnixStream::connect(socket)?, PATIENCE),
        entry,
        secret,
    )
}

/// [`hand_over`] over `stream`, its writes bounded as its read is: a keyring
/// that stopped reading holds the unit no longer than one that does not
/// answer (2026-12-14; before, only the answer was waited for within
/// [`PATIENCE`]). An entry of at most [`MOST`] fits in the socket's buffer,
/// so it is the answer that is waited for in all but a keyring gone wrong.
fn handed_over(
    mut stream: Uninterrupted<UnixStream>,
    entry: &str,
    secret: &[u8],
) -> Result<Result<(), Refused>, std::io::Error> {
    Request { entry, secret }.write(&mut stream)?;
    stream.get_ref().shutdown(Shutdown::Write)?;
    let mut answer = String::new();
    stream.take(4096).read_to_string(&mut answer)?;
    Ok(match Answer::of(&answer) {
        Answer::Kept => Ok(()),
        Answer::Refused(refused) => Err(refused),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::{ErrorKind, Write};
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED, SOCKET_SHUT};
    use atomos_journal::message::keyring::KEYRING_REFUSING_ENDED;
    use atomos_journal::{Journal, Recording};
    use atomos_testkit::golden;

    use super::{
        Answer, MOST, Malformed, Refused, Request, handed_over, refuse, refusing, serve_from,
    };

    /// Requirement: Q-499 and M7.34 -- a keyring whose vault did not open
    /// answers a hand-over with a typed refusal that says why, never a hang
    /// or a socket closed under the writer, and keeps nothing. Technique:
    /// state transition -- two hand-overs answered in turn by the shut
    /// keyring. Oracle: the protocol's `refused:` answer as `hand_over`
    /// reads it.
    #[test]
    fn a_shut_vault_refuses_each_hand_over_and_says_why() {
        let at = atomos_testkit::shallow::directory("keep-shut").expect("a directory");
        let socket = at.path().join("keep");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
        std::thread::spawn(move || {
            refuse(
                listener,
                "nothing is sealed".to_owned(),
                &mut Recording::default(),
            );
        });
        for entry in ["ssh_host_key", "another"] {
            let refused = super::hand_over(&socket, entry, b"a secret")
                .expect("answered")
                .expect_err("refused");
            assert_eq!(
                refused.why,
                "the vault is not open at this start: nothing is sealed"
            );
        }
    }

    /// Requirement: Q-499 and M7.34 -- the shut keyring's answering ends,
    /// said, once its socket is shut for reading, rather than turning
    /// without end. Technique: state transition, the socket shut before the
    /// first wait. Oracle: `atomos_serving::accepting`'s word of a shut
    /// socket (`POLLRDHUP` with nothing to accept): `refuse` returns.
    #[test]
    fn a_shut_vault_s_socket_shut_for_reading_ends_its_answering() {
        let at = atomos_testkit::shallow::directory("keep-shut-read").expect("a directory");
        let listener =
            std::os::unix::net::UnixListener::bind(at.path().join("keep")).expect("bound");
        let copy = listener.try_clone().expect("a copy");
        UnixStream::from(OwnedFd::from(copy))
            .shutdown(Shutdown::Read)
            .expect("shut for reading");
        let mut said = Recording::default();
        refuse(listener, "nothing is sealed".to_owned(), &mut said);
        assert_eq!(said.said(), [SOCKET_SHUT.name]);
    }

    /// Requirement: CONTRIBUTING §6a (every failure said). Technique:
    /// fault-injection, a descriptor epoll refuses: a regular file in place
    /// of the socket. Oracle: `epoll_ctl(2)`, `EPERM` for a file that does not
    /// support poll; the loop's error, and `refuse` returning once it said
    /// it.
    #[test]
    fn a_socket_the_loop_cannot_watch_ends_the_answering_said() {
        let at = atomos_testkit::shallow::directory("keep-unwatched").expect("a directory");
        let file = || {
            let file = std::fs::File::create(at.path().join("no-socket")).expect("a file");
            std::os::unix::net::UnixListener::from(OwnedFd::from(file))
        };
        let refused = refusing(
            file(),
            "nothing is sealed".to_owned(),
            &mut Recording::default(),
        );
        assert!(
            matches!(refused, Err(atomos_event_loop::Error::Kernel { .. })),
            "{refused:?}"
        );
        let mut said = Recording::default();
        refuse(file(), "nothing is sealed".to_owned(), &mut said);
        assert_eq!(said.said(), [KEYRING_REFUSING_ENDED.name]);
    }

    /// `entry` and `secret` as a unit writes them.
    fn written(entry: &str, secret: &[u8]) -> Vec<u8> {
        let mut written = Vec::new();
        Request { entry, secret }
            .write(&mut written)
            .expect("a name without a line break is written");
        written
    }

    /// A writer that keeps each part it is handed apart.
    #[derive(Default)]
    struct Parts(Vec<Vec<u8>>);

    impl Write for Parts {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.push(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Technique: equivalence partitioning and boundary value -- a
    /// secret of line breaks and NULs, an empty name, an empty secret, a
    /// secret of [`MOST`] bytes and one past it. Oracle: specification --
    /// the name is what stands before the first line break, the secret
    /// every byte after it.
    #[test]
    fn a_request_is_a_name_a_line_break_and_every_byte_after_it() {
        for (bytes, entry, secret) in [
            (
                &b"ssh_host_ed25519_key\nthe host key"[..],
                "ssh_host_ed25519_key",
                &b"the host key"[..],
            ),
            (&b"e\n\nkey\n\0"[..], "e", &b"\nkey\n\0"[..]),
            (&b"\nx"[..], "", &b"x"[..]),
            (&b"e\n"[..], "e", &b""[..]),
        ] {
            assert_eq!(Request::read(bytes), Ok(Request { entry, secret }));
        }
        let most = written("e", &vec![b'x'; MOST]);
        assert_eq!(
            Request::read(&most).map(|request| request.secret.len()),
            Ok(MOST)
        );
        assert_eq!(
            Request::read(&written("e", &vec![b'x'; MOST + 1])),
            Err(Malformed::TooMuch {
                entry: "e".to_owned()
            })
        );
    }

    /// Technique: equivalence partitioning -- nothing, no line break, a
    /// name of no UTF-8, and both refusals at once. Oracle: specification
    /// -- the line break is looked for first, the name's text second.
    #[test]
    fn a_request_without_a_line_break_or_with_a_name_of_no_text_is_refused() {
        let mut unnamed_too_much = b"\xff\n".to_vec();
        unnamed_too_much.extend(vec![b'x'; MOST + 1]);
        for (bytes, refused) in [
            (&b""[..], Malformed::Unnamed),
            (&b"no line break"[..], Malformed::Unnamed),
            (&b"\xff"[..], Malformed::Unnamed),
            (&b"\xff\nsecret"[..], Malformed::NotText),
            (unnamed_too_much.as_slice(), Malformed::NotText),
        ] {
            assert_eq!(Request::read(bytes), Err(refused), "{bytes:?}");
        }
    }

    /// Technique: boundary value -- a name of [`atomos_vault::LONGEST_NAME`] bytes and
    /// one past it, and the longest name with a secret past [`MOST`] cut
    /// where the keyring stops reading, one byte past [`LONGEST`]. Oracle:
    /// specification -- a request past the longest is never read as one
    /// with its secret cut short.
    #[test]
    fn a_name_past_the_longest_is_refused_and_no_secret_is_read_cut_short() {
        let longest = "e".repeat(atomos_vault::LONGEST_NAME);
        assert_eq!(
            Request::read(&written(&longest, b"key")),
            Ok(Request {
                entry: &longest,
                secret: b"key"
            })
        );
        let past = "e".repeat(atomos_vault::LONGEST_NAME + 1);
        assert_eq!(
            Request::read(&written(&past, b"key")),
            Err(Malformed::LongName)
        );
        // What the keyring reads of a request past the longest: one byte
        // past it, the secret then one byte past the most.
        for name in [longest.as_str(), "e"] {
            let handed = written(name, &vec![b'x'; super::LONGEST]);
            let read = &handed[..=super::LONGEST];
            assert_eq!(
                Request::read(read),
                Err(Malformed::TooMuch {
                    entry: name.to_owned()
                }),
                "{name}"
            );
        }
    }

    /// Technique: specification-based -- a request written to a writer
    /// that keeps its parts apart, and one whose name holds a line break.
    /// Oracle: specification -- the secret goes as a part of its own, and
    /// a name that would read as another entry is not written at all.
    #[test]
    fn a_request_is_written_in_its_three_parts_and_its_secret_never_said() {
        let mut parts = Parts::default();
        let request = Request {
            entry: "ssh_host_ed25519_key",
            secret: b"the host key",
        };
        request.write(&mut parts).expect("written");
        assert_eq!(
            parts.0,
            [
                b"ssh_host_ed25519_key".to_vec(),
                b"\n".to_vec(),
                b"the host key".to_vec()
            ]
        );
        assert_eq!(
            format!("{request:?}"),
            "Request { entry: \"ssh_host_ed25519_key\", secret: 12 bytes, withheld }"
        );
        let mut nothing = Parts::default();
        let two = Request {
            entry: "a\nb",
            secret: b"x",
        }
        .write(&mut nothing)
        .expect_err("a name of two lines");
        assert_eq!(two.kind(), ErrorKind::InvalidInput);
        assert_eq!(nothing.0, Vec::<Vec<u8>>::new(), "nothing written");
    }

    /// Technique: equivalence partitioning -- each answer the keyring
    /// writes, with and without its line break, and texts it never
    /// writes. Oracle: specification -- `kept`, `refused: ` and why, and
    /// every other text the keyring having said nothing.
    #[test]
    fn an_answer_is_kept_or_refused_and_any_other_text_said_nothing() {
        let refused = |why: &str| {
            Answer::Refused(Refused {
                why: why.to_owned(),
            })
        };
        for (text, answer) in [
            ("kept\n", Answer::Kept),
            ("kept", Answer::Kept),
            ("kept\n\n", Answer::Kept),
            ("refused: may not\n", refused("may not")),
            ("refused: two\nlines\n", refused("two\nlines")),
            ("refused: \n", refused("")),
            ("", refused("the keyring said nothing")),
            ("Kept\n", refused("the keyring said nothing")),
            ("refused:x\n", refused("the keyring said nothing")),
        ] {
            assert_eq!(Answer::of(text), answer, "{text:?}");
        }
        assert_eq!(Answer::Kept.written(), "kept\n");
        assert_eq!(refused("may not").written(), "refused: may not\n");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property -- any name without a line break, any
        /// secret, written, and every proper prefix of what is written.
        /// Oracle: the reader and the writer held to each other: a request
        /// written reads back as itself; a prefix within the name is
        /// unnamed, and every prefix that holds the line break reads as the
        /// same entry with a shorter secret -- the socket's framing, the
        /// unit's shutdown ending the request -- the one request whose
        /// writing is that prefix.
        #[test]
        fn a_request_written_reads_back_and_each_cut_of_it_is_unnamed_or_less_secret(
            entry in "[^\n]{0,24}",
            secret in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
        ) {
            let whole = written(&entry, &secret);
            proptest::prop_assert_eq!(
                Request::read(&whole),
                Ok(Request { entry: &entry, secret: &secret })
            );
            for end in 0..whole.len() {
                let cut = Request::read(&whole[..end]);
                if end <= entry.len() {
                    proptest::prop_assert_eq!(cut, Err(Malformed::Unnamed));
                } else {
                    let shorter = Request {
                        entry: &entry,
                        secret: &secret[..end - entry.len() - 1],
                    };
                    proptest::prop_assert_eq!(cut, Ok(shorter));
                    let again = written(shorter.entry, shorter.secret);
                    proptest::prop_assert_eq!(again.as_slice(), &whole[..end]);
                }
            }
        }

        /// Technique: property -- any answer whose why does not end in a
        /// line break, written, and every proper prefix of it. Oracle: the
        /// reader and the writer held to each other: an answer written
        /// reads back as itself, and no cut of it reads as kept but the
        /// four letters of `kept` -- a cut refusal is never kept.
        #[test]
        fn an_answer_written_reads_back_and_no_cut_of_a_refusal_reads_as_kept(
            kept in proptest::bool::ANY,
            why in "[^\n]{0,12}(\n[^\n]{1,12})?",
        ) {
            let answer = if kept { Answer::Kept } else { Answer::Refused(Refused { why }) };
            let whole = answer.written();
            proptest::prop_assert_eq!(Answer::of(&whole), answer.clone());
            for end in (0..whole.len()).filter(|&end| whole.is_char_boundary(end)) {
                proptest::prop_assert_eq!(
                    Answer::of(&whole[..end]) == Answer::Kept,
                    kept && &whole[..end] == "kept"
                );
            }
        }
    }

    /// The seeds of the fuzz target `read_keep_request`, each held to its
    /// file of the corpus; `ATOMOS_BLESS=1` writes them again. Technique:
    /// golden -- the corpus's files. Oracle: the module's writers -- a
    /// request of a host key, one of a secret of line breaks and NULs, one
    /// of an empty secret and one of an empty name, a request cut within
    /// its name; the keyring's two answers, and a refusal cut short.
    #[test]
    fn the_keep_request_s_seeds_are_what_its_writers_write() {
        let host_key = written("ssh_host_ed25519_key", b"the host key");
        let refused = Answer::Refused(Refused {
            why: "keeper.service may not keep another".to_owned(),
        })
        .written()
        .into_bytes();
        let seeds = [
            ("host-key", host_key.clone()),
            ("lines-and-nuls", written("wireguard", b"\0\n\xff\nline\n")),
            ("empty-secret", written("e", b"")),
            ("empty-name", written("", b"x")),
            ("cut-in-the-name", host_key[..8].to_vec()),
            ("kept", Answer::Kept.written().into_bytes()),
            ("refused", refused.clone()),
            ("cut-refusal", refused[..12].to_vec()),
        ];
        let corpus =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_keep_request");
        for (file, seed) in &seeds {
            golden::held(corpus.join(file), seed);
        }
    }

    #[test]
    fn a_keyring_that_takes_nothing_or_answers_nothing_is_waited_for_within_the_bound() {
        let within = Duration::from_millis(50);
        // A keyring that never reads: the hand over fails once the socket's
        // buffer is full and the bound has passed, rather than waiting on.
        let (unit, keyring) = UnixStream::pair().expect("a pair");
        let unread = handed_over(Uninterrupted::new(unit, within), "e", &vec![0; 4 << 20])
            .expect_err("never taken");
        assert_eq!(unread.kind(), ErrorKind::TimedOut);
        assert_eq!(unread.to_string(), "nothing could be sent within 50ms");
        drop(keyring);
        // A keyring that takes it all and never answers.
        let (unit, keyring) = UnixStream::pair().expect("a pair");
        let unanswered = handed_over(Uninterrupted::new(unit, within), "e", b"secret")
            .expect_err("never answered");
        assert_eq!(unanswered.kind(), ErrorKind::TimedOut);
        assert_eq!(unanswered.to_string(), "nothing arrived within 50ms");
        drop(keyring);
    }

    #[test]
    fn a_connection_not_accepted_is_waited_out_and_the_next_answered() {
        // Out of descriptors twice, then a connection, then once more: each
        // failure waited out, twice as long as the one before, a run begun
        // again after the connection between -- and the connection answered.
        let connections = vec![
            Err(std::io::Error::from_raw_os_error(24)),
            Err(std::io::Error::from_raw_os_error(24)),
            Ok("asked"),
            Err(std::io::Error::from_raw_os_error(24)),
        ];
        let (mut answered, mut paused) = (Vec::new(), Vec::new());
        let mut said = Recording::default();
        serve_from(
            connections,
            |stream| answered.push(stream),
            |pause: std::time::Duration| paused.push(pause.as_millis()),
            &RefCell::new(&mut said as &mut dyn Journal),
        );
        assert_eq!(answered, ["asked"]);
        assert_eq!(paused, [10, 20, 10]);
        // Each failure of a run said at its first and second, the run's end
        // when the connection came, each by its message.
        assert_eq!(
            said.said(),
            [
                CONNECTION_NOT_ACCEPTED.name,
                CONNECTION_NOT_ACCEPTED.name,
                ACCEPTING_AGAIN.name,
                CONNECTION_NOT_ACCEPTED.name
            ]
        );
    }
}
