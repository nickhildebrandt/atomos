// SPDX-License-Identifier: Apache-2.0

//! The program around [`Service`]: the socket systemd hands it, a thread
//! for each connection on it, and the end once nobody connected for
//! [`IDLE`] and no job is left to send or follow.
//!
//! **Each connection is judged once, as it is accepted**: the kernel names
//! its user (`SO_PEERCRED`, [`atomos_peer::User`]), which the machine's
//! accounts name ([`atomos_peer::accounts`]), before a byte of it is read.
//! At most [`CONNECTIONS`] are answered at once, [`CONNECTIONS_A_USER`] of
//! one account's -- and as many of all users no account names together,
//! so that the many users of a container's range take no more than one
//! person: one more is answered `503` and closed. A connection that
//! cannot be accepted is waited out and said as every serving loop of
//! atomos does ([`atomos_serving::accepting`]).
//!
//! **Each request** is an HTTP request (RFC 8010 section 4): a `POST` of
//! `application/ipp` is an IPP request, its attributes read whole -- at
//! most [`atomos_ipp::message::LONGEST`] -- and its document streamed into
//! the job's spool; a `GET` is answered `404`, as CUPS answers a client
//! asking a printer's PPD that the printer has none, which tells GTK's and
//! libcups's clients to build a job's choices from IPP; any other method
//! is answered `405`. A connection that says nothing for [`QUIET`] is
//! closed, and so is one whose request's head and attributes have not come
//! whole within [`QUIET`] of their first wait: a caller sending a byte now
//! and then holds no connection for long.

use std::collections::BTreeMap;
use std::io::BufReader;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_ipp::message::{self, Message};
use atomos_journal::Priority;
use atomos_journal::message::printd::{
    PRINT_CONNECTION_TURNED_AWAY, PRINT_REQUEST_FAILED, PRINT_SOCKET_LOST,
};
use atomos_journal::notify::{Supervisor, last_words};
use atomos_peer::Refusal;
use atomos_peer::User;
use atomos_peer::accounts::Accounts;
use atomos_serving::accepting::Failures;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::http::{self, Framing};
use crate::service::{Caller, LONGEST_DOCUMENT, Service};

/// The socket systemd listens on for the service (`atomos-printd.socket`,
/// which the desktop's printing module writes).
pub const SOCKET: &str = "/run/atomos-printd/ipp";

/// How long the program waits for a connection, with no job left, before
/// it ends.
pub const IDLE: Duration = Duration::from_secs(60);

/// The most connections answered at once: two accounts' worth
/// ([`CONNECTIONS_A_USER`]), the build's own count
/// (`atomos_config::printing::PRINTD_CONNECTIONS`).
pub const CONNECTIONS: usize = 16;

/// The most connections of one account's answered at once, and of all
/// users no account names together.
pub const CONNECTIONS_A_USER: usize = 8;

/// How many threads the program runs at most: its own, which accepts; one
/// for each connection it answers at once ([`CONNECTIONS`]); and one worker
/// for each printer with a job ([`crate::directory::MOST_PRINTERS`]). No
/// thread resolves a name beside them: a printer's name is resolved on the
/// thread that asks it, and the HTTPS client is handed the address taken,
/// which it resolves on no thread of its own. This is the build's count
/// for the most printers (`atomos_config::printing::PRINTD_THREADS`),
/// which the tests hold this to; the printing module sets the unit's
/// `TasksMax=` from the count for the printers the machine names, as the
/// directory it lays holds those alone (`atomos_config::printing::threads`).
pub const MOST_THREADS: usize = 1 + CONNECTIONS + crate::directory::MOST_PRINTERS;

/// How long a connection may say nothing, or take nothing of its answer,
/// before it is closed.
pub const QUIET: Duration = Duration::from_secs(60);

/// The most of a request read before its attributes are: IPP's bound on a
/// message's attributes ([`message::LONGEST`]), in the body's unit.
pub const LONGEST_ATTRIBUTES: u64 = 4 * 1024 * 1024;

/// systemd's socket, as the service is handed it (`StandardInput=socket`):
/// a Unix socket, or an error saying what it is not.
///
/// # Errors
///
/// What the kernel said of `socket`, or that it is no Unix socket.
pub fn listener(socket: OwnedFd) -> Result<UnixListener, std::io::Error> {
    let family = atomos_syscall::net::sockopt::socket_domain(&socket)?;
    if family != atomos_syscall::net::AddressFamily::UNIX {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "it is no Unix socket",
        ));
    }
    Ok(UnixListener::from(socket))
}

/// Why the program stopped serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// Nobody connected for the idle time, and no job was left.
    Idle,
    /// The socket was shut down.
    Closed,
}

/// The connections being answered, by their holder, and when the last of
/// them ended.
#[derive(Debug)]
struct Open {
    by_user: BTreeMap<Holder, usize>,
    ended: Instant,
}

/// Whose connections a connection is counted among: an account's user,
/// or all users no account names, together.
type Holder = Option<u32>;

/// Why a connection is not answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum Crowded {
    /// The service answers [`CONNECTIONS`] already.
    #[error("{CONNECTIONS} connections are answered already")]
    Service,
    /// The user's programs hold [`CONNECTIONS_A_USER`] already.
    #[error("the user {0}'s programs hold {CONNECTIONS_A_USER} connections already")]
    User(u32),
    /// The users no account names hold [`CONNECTIONS_A_USER`] already.
    #[error("users no account names hold {CONNECTIONS_A_USER} connections already")]
    Unnamed,
    /// The kernel could not say who connected.
    #[error("the kernel could not say who connected")]
    Unknown,
}

/// A connection of `user`, as the kernel named it and `accounts` name its
/// user, admitted to `open` -- the caller its requests are answered for --
/// or why not.
fn admission(
    open: &mut Open,
    user: Result<User, Refusal>,
    accounts: &Accounts,
) -> Result<Caller, Crowded> {
    let user = user.map_err(|_| Crowded::Unknown)?;
    let account = accounts.name(user.uid()).map(str::to_owned);
    admitted(open, account.as_ref().map(|_| user.uid()))?;
    Ok(Caller {
        uid: user.uid(),
        account,
    })
}

/// A connection of `holder` admitted to `open`, or why not.
fn admitted(open: &mut Open, holder: Holder) -> Result<Holder, Crowded> {
    if open.by_user.values().sum::<usize>() >= CONNECTIONS {
        return Err(Crowded::Service);
    }
    let held = open.by_user.entry(holder).or_default();
    if *held >= CONNECTIONS_A_USER {
        return Err(holder.map_or(Crowded::Unnamed, Crowded::User));
    }
    *held += 1;
    Ok(holder)
}

/// A connection of `user` that ended: let go of in `open`.
fn left(open: &mut Open, user: Holder) {
    if let Some(held) = open.by_user.get_mut(&user) {
        *held -= 1;
        if *held == 0 {
            open.by_user.remove(&user);
        }
    }
    open.ended = Instant::now();
}

/// A connection admitted, let go of when its thread ends however it ends.
struct Leaving {
    open: Arc<Mutex<Open>>,
    user: Holder,
}

impl Drop for Leaving {
    fn drop(&mut self) {
        left(
            &mut self.open.lock().unwrap_or_else(PoisonError::into_inner),
            self.user,
        );
    }
}

/// `listener`, the socket `socket` names, served by `service` -- each
/// caller's account read from `passwd` ([`atomos_peer::accounts::PASSWD`]
/// on a machine) as it connects -- until nobody connected for `idle` since
/// the last ended and no job is left, or the socket is shut down.
///
/// # Errors
///
/// What the kernel said where the socket could not be waited on.
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, 03-servingusers3's to move (decision 0381)"
)]
pub fn serve(
    listener: &UnixListener,
    socket: &str,
    service: &Arc<Service>,
    passwd: &Path,
    idle: Duration,
) -> Result<Ended, Errno> {
    let open = Arc::new(Mutex::new(Open {
        by_user: BTreeMap::new(),
        ended: Instant::now(),
    }));
    let mut backoff = Failures::default();
    loop {
        service.woken();
        let waiting = {
            let open = open.lock().unwrap_or_else(PoisonError::into_inner);
            match idle.checked_sub(open.ended.elapsed()) {
                // A connection open, or a job left, keeps the service; it
                // looks again once a period.
                _ if !open.by_user.is_empty() || !service.is_idle() => idle,
                Some(left) if !left.is_zero() => left,
                _ => return Ok(Ended::Idle),
            }
        };
        let mut waited = [PollFd::new(listener, PollFlags::IN)];
        if polled(&mut waited, waiting)? == 0 {
            continue;
        }
        if waited[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERROR | PollFlags::NVAL)
        {
            return Ok(Ended::Closed);
        }
        let stream = match listener.accept() {
            Ok((stream, _)) => {
                if let Some((priority, message, line)) = backoff.accepted(socket) {
                    service.journal(|journal| journal.say(priority, message, line));
                }
                stream
            }
            Err(error) => {
                let (pause, line) = backoff.failed(socket, &error);
                if let Some((priority, message, line)) = line {
                    service.journal(|journal| journal.say(priority, message, line));
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a failed accept's backoff (atomos_serving::accepting): the descriptor or the \
                              memory it wanted comes back when something is closed, which no event says"
                )]
                std::thread::sleep(pause);
                continue;
            }
        };
        // Who connected, as the kernel says (decision 0216): the account
        // the connections are counted by and the requests are answered
        // for.
        let accounts = std::fs::read(passwd).map_or_else(
            |_| Accounts::default(),
            |text| Accounts::read(&String::from_utf8_lossy(&text)),
        );
        let admission = admission(
            &mut open.lock().unwrap_or_else(PoisonError::into_inner),
            User::of(&stream),
            &accounts,
        );
        let caller = match admission {
            Ok(caller) => caller,
            Err(crowded) => {
                turned_away(service, stream, format_args!("{crowded}"));
                continue;
            }
        };
        let leaving = Leaving {
            open: Arc::clone(&open),
            user: caller.account.as_ref().map(|_| caller.uid),
        };
        let answering = Arc::clone(service);
        // The connection is handed to its thread once the thread runs: one
        // the machine could start no thread for stays here, answered busy,
        // its place let go with the work that was to hold it.
        let (hand, handed) = mpsc::channel::<UnixStream>();
        let started = service.thread(Box::new(move || {
            let _leaving = leaving;
            let _answered = handed
                .recv()
                .map(|stream| connection(&answering, &caller, stream, QUIET));
        }));
        match started {
            Ok(()) => {
                // Its thread waits for it, and so takes it.
                let _handed = hand.send(stream);
            }
            Err(error) => turned_away(
                service,
                stream,
                format_args!(
                    "no thread could be started to answer it: {}",
                    atomos_error::said(&error)
                ),
            ),
        }
    }
}

/// `stream`, a connection not answered for `why`, said on the journal and
/// answered busy (RFC 9110's 503) as it is closed.
fn turned_away(service: &Service, mut stream: UnixStream, why: std::fmt::Arguments<'_>) {
    service.journal(|journal| {
        journal.say(
            Priority::Warning,
            &PRINT_CONNECTION_TURNED_AWAY,
            format_args!("a connection is closed: {why}"),
        );
    });
    let _ = http::answer(&mut stream, (503, "Service Unavailable"), None, true);
}

/// `waited` polled for `within` at most.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until lane servingusers3 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn polled(waited: &mut [PollFd<'_>], within: Duration) -> Result<usize, Errno> {
    atomos_syscall::event::poll(waited, Some(&Timespec::from(within)))
}

/// The exit status of a run that ended as `ended` says, said on `journal`
/// and told to `systemd`.
pub fn ended(
    ended: &Result<Ended, Errno>,
    journal: &mut dyn atomos_journal::Journal,
    systemd: &mut dyn Supervisor,
) -> u8 {
    // Every end tells systemd it stops first: its last line, where it says
    // one, goes by its stream and keeps its unit (decision 0256 §1).
    last_words(systemd, || match ended {
        Ok(Ended::Idle) => 0,
        Ok(Ended::Closed) => {
            journal.say(
                Priority::Error,
                &PRINT_SOCKET_LOST,
                "its socket was shut down",
            );
            1
        }
        Err(errno) => {
            journal.say(
                Priority::Error,
                &PRINT_SOCKET_LOST,
                format_args!(
                    "its socket could not be waited on: {}",
                    atomos_error::said(&std::io::Error::from(*errno))
                ),
            );
            1
        }
    })
}

/// Each request on `stream` answered for `caller`, until the caller closes
/// it, asks to, says nothing for `quiet` ([`QUIET`] on a machine), or has
/// not said a request's head and attributes whole within `quiet` of their
/// first wait: each read and write on it bounded, a signal ending none
/// (atomos-cryptography's `Uninterrupted`).
pub fn connection(service: &Arc<Service>, caller: &Caller, stream: UnixStream, quiet: Duration) {
    // One socket, read through the buffer and written to beneath it: what
    // is written never touches what was read ahead.
    let mut reader = BufReader::new(Uninterrupted::new(stream, quiet));
    loop {
        // The head and the attributes come whole within one quiet span of
        // their first wait; the document then streams, each read bounded.
        reader.get_mut().set_deadline(Some(Instant::now() + quiet));
        let head = match http::read_head(&mut reader) {
            Ok(Some(head)) => head,
            Ok(None) => return,
            Err(refused) => {
                let _ = http::answer(reader.get_mut(), refused.status(), None, true);
                return;
            }
        };
        if head.expects_continue
            && head.framing != Framing::Empty
            && http::go_on(reader.get_mut()).is_err()
        {
            return;
        }
        let mut body = http::Body::new(
            &mut reader,
            head.framing,
            LONGEST_DOCUMENT + LONGEST_ATTRIBUTES,
        );
        let answered = match (head.method.as_str(), head.content_type.as_deref()) {
            ("POST", Some("application/ipp")) => ipp(service, caller, &mut body),
            ("POST", _) => Answered::Status((415, "Unsupported Media Type")),
            ("GET", _) => Answered::Status((404, "Not Found")),
            _ => Answered::Status((405, "Method Not Allowed")),
        };
        // What the caller still sends of its body is read past, so that its
        // next request can be: within the body's bound, or the connection
        // closes.
        let drained = body.drain();
        let closes = head.closes || drained.is_err();
        let written = match &answered {
            Answered::Ipp(bytes) => http::answer(
                reader.get_mut(),
                (200, "OK"),
                Some(("application/ipp", bytes)),
                closes,
            ),
            Answered::Status(status) => http::answer(reader.get_mut(), *status, None, closes),
        };
        if written.is_err() || closes {
            return;
        }
    }
}

/// What a request is answered with: an IPP message, or a status of HTTP's
/// alone.
enum Answered {
    Ipp(Vec<u8>),
    Status((u16, &'static str)),
}

/// The IPP request `body` holds, answered for `caller`.
fn ipp(
    service: &Arc<Service>,
    caller: &Caller,
    body: &mut http::Body<'_, BufReader<Uninterrupted<UnixStream>>>,
) -> Answered {
    // The attributes alone are read within the deadline: the document
    // then streams as its caller writes it, each read bounded.
    let attributes = match message::attributes(body) {
        Ok(attributes) => attributes,
        Err(error) => {
            return Answered::Status(
                http::refusal(&error).map_or((400, "Bad Request"), http::Refused::status),
            );
        }
    };
    body.get_mut().get_mut().set_deadline(None);
    let Ok(request) = message::read(&attributes) else {
        return Answered::Status((400, "Bad Request"));
    };
    encoded(service, &service.answer(caller, &request, body))
}

/// `answer` written as IPP; a status of HTTP's alone, said, where it
/// cannot be -- a value a printer said that its type does not hold.
fn encoded(service: &Service, answer: &Message) -> Answered {
    match answer.bytes() {
        Ok(bytes) => Answered::Ipp(bytes),
        Err(error) => {
            service.journal(|journal| {
                journal.say(
                    Priority::Error,
                    &PRINT_REQUEST_FAILED,
                    format_args!(
                        "an answer could not be written: {}",
                        atomos_error::said(&error)
                    ),
                );
            });
            Answered::Status((500, "Internal Server Error"))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::mpsc;
    use std::time::Instant;

    use atomos_ipp::message::{Attribute, Group, Message, Tag, Value};
    use atomos_journal::message::printd::{
        PRINT_CONNECTION_TURNED_AWAY, PRINT_REQUEST_FAILED, PRINT_SOCKET_LOST,
    };
    use atomos_journal::notify::Told;
    use atomos_journal::{Recorded, Recording, Sending};
    use atomos_peer::accounts::Accounts;

    use super::{
        Answered, CONNECTIONS, CONNECTIONS_A_USER, Crowded, Ended, Open, admission, admitted,
        encoded, ended, left,
    };
    use crate::jobs::PATIENCE;
    use crate::service::{Places, Service};

    /// Verifies: decision 0249 (the program's socket and bounds its own,
    /// held to those the build lays its unit by: the socket the printing
    /// module listens on, the unit's `TasksMax=`). Technique:
    /// specification. Oracle: the configuration's `printing`.
    #[test]
    fn the_socket_and_the_threads_are_those_the_unit_is_laid_by() {
        assert_eq!(super::SOCKET, atomos_config::printing::PRINTD_SOCKET);
        assert_eq!(CONNECTIONS, atomos_config::printing::PRINTD_CONNECTIONS);
        assert_eq!(super::MOST_THREADS, atomos_config::printing::PRINTD_THREADS);
    }

    /// Verifies: M12.72 (the service's end told to systemd or said, with
    /// the status systemd restarts it by). Technique: equivalence
    /// partitioning of the ends. Oracle: `sd_notify(3)`'s `STOPPING=1`, and
    /// the lines said.
    #[test]
    fn each_end_is_told_or_said_with_its_status() {
        let mut journal = Recording::default();
        let mut told = Told::default();
        assert_eq!(ended(&Ok(Ended::Idle), &mut journal, &mut told), 0);
        assert_eq!(told.states(), ["STOPPING=1"]);
        assert!(journal.entries.is_empty(), "{journal:?}");
        assert_eq!(ended(&Ok(Ended::Closed), &mut journal, &mut told), 1);
        assert_eq!(
            ended(
                &Err(atomos_syscall_process::Errno::BADF),
                &mut journal,
                &mut told
            ),
            1
        );
        assert_eq!(
            told.states(),
            ["STOPPING=1"; 3],
            "every end tells systemd it stops, before its line"
        );
        assert_eq!(journal.said(), ["print-socket-lost", "print-socket-lost"]);
        let lost = journal.of(&PRINT_SOCKET_LOST);
        assert!(
            lost.iter()
                .all(|entry| entry.priority == atomos_journal::Priority::Error)
        );
        // The second with the kernel's cause.
        assert!(
            lost[1].text.ends_with(&format!(
                ": {}",
                std::io::Error::from(atomos_syscall_process::Errno::BADF)
            )),
            "{journal:?}"
        );
    }

    /// Verifies: M12.72 (connections bounded for the service and for each
    /// user, a connection that ends making room). Technique: boundary
    /// value analysis. Oracle: the bounds.
    #[test]
    fn connections_are_admitted_up_to_the_service_s_and_each_user_s_bound() {
        let mut open = Open {
            by_user: BTreeMap::new(),
            ended: Instant::now(),
        };
        for _ in 0..CONNECTIONS_A_USER {
            assert_eq!(admitted(&mut open, Some(1000)), Ok(Some(1000)));
        }
        assert_eq!(admitted(&mut open, Some(1000)), Err(Crowded::User(1000)));
        // The users no account names share one bound, met below the
        // service's: one account's and theirs together are the service's
        // own, so one of the account's ends first.
        left(&mut open, Some(1000));
        for _ in 0..CONNECTIONS_A_USER {
            assert_eq!(admitted(&mut open, None), Ok(None));
        }
        assert!(open.by_user.values().sum::<usize>() < CONNECTIONS);
        assert_eq!(admitted(&mut open, None), Err(Crowded::Unnamed));
        let mut user = 2000;
        while open.by_user.values().sum::<usize>() < CONNECTIONS {
            assert_eq!(admitted(&mut open, Some(user)), Ok(Some(user)));
            user += 1;
        }
        assert_eq!(admitted(&mut open, Some(user)), Err(Crowded::Service));
        assert_eq!(
            Crowded::Service.to_string(),
            format!("{CONNECTIONS} connections are answered already")
        );
        assert_eq!(
            Crowded::User(1000).to_string(),
            format!("the user 1000's programs hold {CONNECTIONS_A_USER} connections already")
        );
        assert_eq!(
            Crowded::Unnamed.to_string(),
            format!("users no account names hold {CONNECTIONS_A_USER} connections already")
        );
        // One that ends makes room, and a user with none left is forgotten.
        let before = open.ended;
        left(&mut open, Some(2000));
        assert!(!open.by_user.contains_key(&Some(2000)));
        assert!(open.ended >= before);
        assert_eq!(admitted(&mut open, Some(user)), Ok(Some(user)));
        left(&mut open, Some(1000));
        assert_eq!(
            open.by_user.get(&Some(1000)),
            Some(&(CONNECTIONS_A_USER - 2))
        );
        // A user unknown to it changes nothing but the time.
        left(&mut open, Some(7));
        assert_eq!(open.by_user.values().sum::<usize>(), CONNECTIONS - 1);
    }

    /// Verifies: REQ-PRINT-57 (the journal's explanation of a connection
    /// turned away names the bounds the service keeps). Technique:
    /// equivalence partitioning. Oracle: the bounds.
    #[test]
    fn a_connection_turned_away_is_explained_by_the_bounds_the_service_keeps() {
        let explanation = PRINT_CONNECTION_TURNED_AWAY.explanation;
        assert!(
            explanation.contains(&format!("at most {CONNECTIONS} connections at once")),
            "{explanation}"
        );
        assert!(
            explanation.contains(&format!("at most {CONNECTIONS_A_USER} of one account's")),
            "{explanation}"
        );
    }

    /// Verifies: decision 0216 (a connection admitted as the user the
    /// kernel names at its other end; one it names nobody at closed).
    /// Technique: equivalence partitioning -- a socket of this process's,
    /// a descriptor that is no socket. Oracle: getuid(2), and socket(7)'s
    /// ENOTSOCK.
    #[test]
    fn a_connection_is_admitted_as_the_user_the_kernel_names() {
        let mut open = Open {
            by_user: BTreeMap::new(),
            ended: Instant::now(),
        };
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let own = atomos_syscall::process::getuid().as_raw();
        let named = Accounts::read(&format!("tester:x:{own}:{own}::/:/bin/false\n"));
        let caller = admission(&mut open, atomos_peer::User::of(&ours), &named).expect("admitted");
        assert_eq!(
            (caller.uid, caller.account.as_deref()),
            (own, Some("tester"))
        );
        // A user no account names: counted with all such users.
        let caller = admission(
            &mut open,
            atomos_peer::User::of(&ours),
            &Accounts::default(),
        )
        .expect("admitted");
        assert_eq!((caller.uid, caller.account), (own, None));
        assert_eq!(open.by_user.get(&None), Some(&1));
        let file = std::fs::File::open("/dev/null").expect("a file");
        assert!(matches!(
            admission(&mut open, atomos_peer::User::of(&file), &named),
            Err(Crowded::Unknown)
        ));
        assert_eq!(
            Crowded::Unknown.to_string(),
            "the kernel could not say who connected"
        );
        assert_eq!(open.by_user.values().sum::<usize>(), 2);
    }

    /// Verifies: §6 (an answer that cannot be written is said, and the
    /// caller told so in HTTP's words). Technique: error guessing -- a
    /// keyword a printer could say as text, which no keyword holds.
    /// Oracle: RFC 9110's 500, and the line said.
    #[test]
    fn an_answer_that_cannot_be_written_is_said_and_answered_500() {
        let directory = tempfile::tempdir().expect("a directory");
        let (sender, journal) = mpsc::channel::<Recorded>();
        let service = Service::new(
            // No printer is named, and no address admitted.
            Box::new(|_| false),
            Places {
                printers: directory.path().join("printers"),
                rights: directory.path().join("rights"),
                // Its own: the service empties it as it starts.
                spool: directory.path().join("jobs"),
                longest: 1024,
                budget: 4096,
            },
            PATIENCE,
            Box::new(Sending(sender)),
        );
        let mut answer = Message::new(0, 1);
        answer.groups.push(Group {
            tag: Tag::Printer,
            attributes: vec![Attribute::new(
                "media-supported",
                vec![Value::keyword("A4 \u{e4}")],
            )],
        });
        assert!(matches!(
            encoded(&service, &answer),
            Answered::Status((500, "Internal Server Error"))
        ));
        let said = Recording {
            entries: journal.try_iter().collect(),
        };
        assert_eq!(said.said(), ["print-request-failed"]);
        assert_eq!(
            said.of(&PRINT_REQUEST_FAILED)[0].priority,
            atomos_journal::Priority::Error
        );
        answer.groups.clear();
        assert!(matches!(encoded(&service, &answer), Answered::Ipp(_)));
    }
}
