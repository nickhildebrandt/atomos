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

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_event_loop::EventLoop;
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_ENTRY_KEPT, KEYRING_ENTRY_NOT_KEPT, KEYRING_REFUSING_ENDED,
};
use atomos_journal::notify::{Heartbeat, Supervisor};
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
/// `supervisor` is told the keyring is alive at every beat of its watchdog
/// ([`Heartbeat`], D-20261224-1434-20) from the turns of this loop, which
/// waits no longer: a refusal that hangs holds the beat, and systemd takes
/// the shut keyring for hung while its callers wait.
pub fn refuse(
    listener: UnixListener,
    why: String,
    journal: &mut dyn Journal,
    supervisor: &mut dyn Supervisor,
) {
    if let Err(error) = refusing(listener, why, journal, supervisor) {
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

/// [`refuse`]'s loop: until the socket is shut, or the loop fails; each
/// turn's beat told `supervisor` where it is due.
fn refusing(
    listener: UnixListener,
    why: String,
    journal: &mut dyn Journal,
    supervisor: &mut dyn Supervisor,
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
    let mut heartbeat = Heartbeat::of(supervisor, Instant::now());
    while !refusing.shut {
        let dispatched = event_loop.dispatch(heartbeat.due_in(Instant::now()), &mut refusing);
        for (priority, message, line) in refusing.said.drain(..) {
            journal.say(priority, message, line);
        }
        dispatched?;
        heartbeat.beat(supervisor, Instant::now());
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
    let _ = stream
        .write_all(format!("refused: the vault is not open at this start: {why}\n").as_bytes());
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
            "kept\n".to_owned()
        }
        Err(error) => {
            journal.say(
                Priority::Warning,
                &KEYRING_ENTRY_NOT_KEPT,
                format_args!("something was not kept: {}", atomos_error::said(&error)),
            );
            format!("refused: {}\n", atomos_error::said(&error))
        }
    };
    // A unit that left before the answer is told nothing.
    let _ = stream.write_all(answer.as_bytes());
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
    // goes: the secret passes through it. What is past the longest request
    // is not read, and is found too much below.
    let longest = MOST + 128;
    let request = atomos_secret::whole(
        &mut (&mut *stream).take(u64::try_from(longest).unwrap_or(u64::MAX)),
        longest,
    )
    .map_err(|why| Error::Nothing {
        unit: unit.clone(),
        why,
    })?;
    let request = request.expose_secret();
    let Some(at) = request.iter().position(|&byte| byte == b'\n') else {
        return Err(Error::Unnamed { unit });
    };
    let Ok(entry) = std::str::from_utf8(&request[..at]) else {
        return Err(Error::NotText { unit });
    };
    let entry = entry.to_owned();
    let secret = &request[at + 1..];
    if secret.len() > MOST {
        return Err(Error::TooMuch { unit, entry });
    }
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
    stream.write_all(entry.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.write_all(secret)?;
    stream.get_ref().shutdown(Shutdown::Write)?;
    let mut answer = String::new();
    stream.take(4096).read_to_string(&mut answer)?;
    Ok(match answer.trim_end_matches('\n') {
        "kept" => Ok(()),
        answer => Err(Refused {
            why: answer
                .strip_prefix("refused: ")
                .unwrap_or("the keyring said nothing")
                .to_owned(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::ErrorKind;
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED, SOCKET_SHUT};
    use atomos_journal::message::keyring::KEYRING_REFUSING_ENDED;
    use atomos_journal::notify::{SHORTEST_BEAT, Systemd, Told};
    use atomos_journal::{Journal, Recording};

    use super::{handed_over, refuse, refusing, serve_from};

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
                &mut Systemd::default(),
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
        refuse(
            listener,
            "nothing is sealed".to_owned(),
            &mut said,
            &mut Systemd::default(),
        );
        assert_eq!(said.said(), [SOCKET_SHUT.name]);
    }

    /// Requirement: D-20261224-1434-20 -- the shut keyring tells systemd it
    /// is alive from the turns of the loop that refuses, so that a refusal
    /// that hangs holds the beat and systemd takes the keyring for hung
    /// while its callers wait, and the beat comes again once the refusal is
    /// answered. Technique: state transition -- beating, held by a unit that
    /// hands over nothing (each read waits up to `PATIENCE`), let go by the
    /// unit's end of writing, beating again; a watchdog of 20 ms, a beat
    /// every 10 ms. Oracle: the words told: none within fifty beats while
    /// held, and the refusal's answer as `hand_over` reads it.
    #[test]
    fn a_shut_keyring_held_by_a_refusal_beats_no_more_until_it_answers() {
        let at = atomos_testkit::shallow::directory("keep-shut-beat").expect("a directory");
        let socket = at.path().join("keep");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
        let shut = listener.try_clone().expect("a copy");
        let told = Told::watched(SHORTEST_BEAT * 20);
        let mut telling = told.clone();
        let refusing = std::thread::spawn(move || {
            let mut said = Recording::default();
            refuse(
                listener,
                "nothing is sealed".to_owned(),
                &mut said,
                &mut telling,
            );
            said
        });
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        told.awaited_where("three beats", patience, |states| states.len() >= 3)
            .expect("beating before a unit holds it");
        // A unit that hands over nothing yet: the refusal reads, and holds
        // the loop's thread, up to `PATIENCE`.
        let mut unit = UnixStream::connect(&socket).expect("connected");
        let gap = SHORTEST_BEAT * 10 * 50;
        let held = std::time::Instant::now();
        let quiet = loop {
            let beats = told.states().len();
            if told
                .awaited_where("a beat after", gap, |states| states.len() > beats)
                .is_err()
            {
                break beats;
            }
            assert!(
                held.elapsed() < super::PATIENCE / 2,
                "beating on while a refusal holds the loop"
            );
        };
        unit.shutdown(Shutdown::Write).expect("written to its end");
        let mut answer = String::new();
        std::io::Read::read_to_string(&mut unit, &mut answer).expect("answered");
        assert_eq!(
            answer,
            "refused: the vault is not open at this start: nothing is sealed\n"
        );
        let again = told
            .awaited_where("a beat once answered", patience, |states| {
                states.len() > quiet
            })
            .expect("beating again once answered");
        assert!(again.iter().all(|state| state == "WATCHDOG=1"), "{again:?}");
        UnixStream::from(OwnedFd::from(shut))
            .shutdown(Shutdown::Read)
            .expect("shut for reading");
        let said = refusing.join().expect("the refusing thread");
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
            &mut Systemd::default(),
        );
        assert!(
            matches!(refused, Err(atomos_event_loop::Error::Kernel { .. })),
            "{refused:?}"
        );
        let mut said = Recording::default();
        refuse(
            file(),
            "nothing is sealed".to_owned(),
            &mut said,
            &mut Systemd::default(),
        );
        assert_eq!(said.said(), [KEYRING_REFUSING_ENDED.name]);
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
