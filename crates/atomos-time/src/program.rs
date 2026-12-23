// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`'s roles, each the work of one unit (decision 0207), their
//! journal lines and exit codes:
//!
//! - `check [FILE]`: the configuration the build wrote read as the service
//!   reads it, and refused as it would refuse it -- what the build's own
//!   tests ask of every file it writes (CONTRIBUTING §7);
//! - `status`: the record the synchronising process keeps, printed whole;
//! - `wait SECONDS`: until the kernel says the clock is synchronised, or
//!   the seconds are up;
//! - `steer`: the steerer, on the socket systemd hands it.
//!
//! `synchronise` is [`crate::synchronise`]'s.

use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_publicsuffix::SuffixList;
use atomos_syscall::net::{RecvFlags, accept, recv, send};
use atomos_syscall::time;
use atomos_syscall_process::Errno;
use atomos_time_record::Status;

use crate::configuration::{self, Configuration};
use crate::lookup;
use crate::saved;
use crate::steering::{self, Bounds, Kernel, Leap, Refusal, Reply, Request, Steerer};
use crate::waiting;

/// How often `wait` asks the kernel again.
const ASKED_EVERY: Duration = Duration::from_millis(250);

/// Why a file the program reads is not what it reads.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be read or looked at.
    #[error("{path} could not be read")]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// The configuration is none.
    #[error(transparent)]
    Configuration(#[from] configuration::Error),
    /// The Public Suffix List is none.
    #[error("{path} is no Public Suffix List")]
    Suffixes {
        /// The file.
        path: PathBuf,
        /// Why.
        source: atomos_publicsuffix::Error,
    },
    /// The steerer's socket is no socket: a link, or a file put in its
    /// place.
    #[error("{path} is no socket")]
    NoSocket {
        /// The file.
        path: PathBuf,
    },
    /// The status record is none.
    #[error("{path} is no status record of the time service's")]
    Status {
        /// The file.
        path: PathBuf,
        /// Why.
        source: atomos_time_record::Malformed,
    },
}

/// The places the program reads and writes, the machine's or a test's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// The configuration, [`configuration::FILE`] on the machine.
    pub configuration: PathBuf,
    /// The status record, [`atomos_time_record::FILE`] on the machine.
    pub status: PathBuf,
    /// The steerer's socket, [`steering::SOCKET`] on the machine.
    pub socket: PathBuf,
    /// Where the machine names its resolvers, [`lookup::RESOLV_CONF`] on
    /// the machine.
    pub resolvers: PathBuf,
    /// The Public Suffix List operators are told by, Debian's
    /// ([`atomos_publicsuffix::DEBIAN`]) on the machine.
    pub suffixes: PathBuf,
    /// The port servers' key exchanges are asked on, RFC 8915's
    /// [`atomos_ntp::key_exchange::PORT`] on the machine.
    pub key_exchange: u16,
    /// The time the clock was last saved at, systemd's
    /// [`saved::FILE`] on the machine.
    pub saved: PathBuf,
}

impl Context {
    /// The machine's places.
    #[must_use]
    pub fn of_the_machine() -> Self {
        Self {
            configuration: PathBuf::from(configuration::FILE),
            status: PathBuf::from(atomos_time_record::FILE),
            socket: PathBuf::from(steering::SOCKET),
            resolvers: PathBuf::from(lookup::RESOLV_CONF),
            suffixes: PathBuf::from(atomos_publicsuffix::DEBIAN),
            key_exchange: atomos_ntp::key_exchange::PORT,
            saved: PathBuf::from(saved::FILE),
        }
    }
}

/// `atomos-time steer`: the steerer over `kernel`, bounded by the
/// configuration's epoch, on the socket systemd hands it as its standard
/// input (`StandardInput=socket`, as every socket the unit builder writes
/// is handed) -- `handed`, that descriptor taken -- answering only the
/// socket's owner.
pub fn steer_handed<K: Kernel>(
    context: &Context,
    handed: Result<OwnedFd, std::io::Error>,
    kernel: K,
    journal: &mut dyn Write,
) -> ExitCode {
    let configuration = match configuration(&context.configuration) {
        Ok(configuration) => configuration,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return ExitCode::FAILURE;
        }
    };
    let listener = match handed {
        Ok(listener) => listener,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!("the socket systemd hands the steerer: {}", said(&error)),
            );
            return ExitCode::FAILURE;
        }
    };
    let owner = match owner(&context.socket) {
        Ok(owner) => owner,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return ExitCode::FAILURE;
        }
    };
    let mut steerer = Steerer::new(kernel, Bounds::of_the_image(configuration.epoch));
    steer(&listener, owner, &mut steerer, journal)
}

/// Says `text` to the journal at `priority`, on `journal` -- the process's
/// standard error, which journald reads: the one place the program writes
/// a line (§5d rule 27).
pub fn say(journal: &mut dyn Write, priority: Priority, text: impl std::fmt::Display) {
    let _ = writeln!(journal, "{priority}atomos-time: {text}");
}

/// The configuration at `path`, read.
///
/// # Errors
///
/// [`Error::Unread`] or [`Error::Configuration`].
pub fn configuration(path: &Path) -> Result<Configuration, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Unread {
        path: path.to_owned(),
        source,
    })?;
    Ok(Configuration::read(&text)?)
}

/// The Public Suffix List at `path`, which tells servers' operators.
///
/// # Errors
///
/// [`Error::Unread`] where it cannot be read, [`Error::Suffixes`] where it
/// is no list.
pub fn suffixes(path: &Path) -> Result<SuffixList, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Unread {
        path: path.to_owned(),
        source,
    })?;
    atomos_publicsuffix::read(&text).map_err(|source| Error::Suffixes {
        path: path.to_owned(),
        source,
    })
}

/// `atomos-time check [FILE]`: the file read as the service reads it, its
/// servers' operators told by the list at `suffixes`.
pub fn check(path: &Path, suffixes: &Path, journal: &mut dyn Write) -> ExitCode {
    match configuration(path).and_then(|read| Ok((self::suffixes(suffixes)?, read))) {
        Ok((list, read)) => {
            say(
                journal,
                Priority::Info,
                format_args!(
                    "{} holds {} server(s) of {} known operator(s), {} of none known, \
                     {} known operator(s) and {} of none known to agree, the hypervisor's \
                     clock {}, and no clock before {} or after {}",
                    path.display(),
                    read.servers.len(),
                    read.operators(&list).len(),
                    read.unattributed(&list),
                    read.quorum(&list),
                    read.unattributed_quorum(&list),
                    read.hypervisor.map_or("unread", |_| "read"),
                    read.epoch,
                    Bounds::of_the_image(read.epoch).horizon
                ),
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            ExitCode::FAILURE
        }
    }
}

/// `atomos-time status`: the record printed whole on `out`, as it was
/// read -- or why there is none.
pub fn status(context: &Context, out: &mut dyn Write, journal: &mut dyn Write) -> ExitCode {
    let path = &context.status;
    let read = std::fs::read_to_string(path)
        .map_err(|source| Error::Unread {
            path: path.clone(),
            source,
        })
        .and_then(|text| {
            Status::read(&text).map_err(|source| Error::Status {
                path: path.clone(),
                source,
            })
        });
    match read {
        Ok(record) => {
            if out.write_all(record.written().as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!("no status of the time service: {}", said(&error)),
            );
            ExitCode::FAILURE
        }
    }
}

/// `atomos-time wait SECONDS`: the kernel asked by `read` -- whether the
/// clock is marked unsynchronised, and its maximum error -- every quarter
/// of a second until it is synchronised ([`time::synchronised`]), or
/// `within` is up, which it ends with [`waiting::NOT_YET`].
pub fn wait(
    within: Duration,
    read: &mut dyn FnMut() -> Result<(bool, i64), Errno>,
    journal: &mut dyn Write,
) -> ExitCode {
    let started = Instant::now();
    loop {
        match read() {
            Ok((unsynchronised, maximum_error))
                if time::synchronised(unsynchronised, maximum_error) =>
            {
                say(
                    journal,
                    Priority::Info,
                    format_args!("the clock is synchronised, within {maximum_error} microseconds"),
                );
                return ExitCode::SUCCESS;
            }
            Ok(_) => {}
            Err(error) => {
                say(
                    journal,
                    Priority::Error,
                    format_args!(
                        "the kernel would not say how the clock stands: {}",
                        said(&error)
                    ),
                );
                return ExitCode::FAILURE;
            }
        }
        if started.elapsed() >= within {
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "the clock is not synchronised after {} s: no source met the quorum yet",
                    within.as_secs()
                ),
            );
            return ExitCode::from(waiting::NOT_YET);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the kernel's synchronised mark every 250 ms; the event would be the time service's word that it set the clock, which the service that sets it knows the moment of"
        )]
        std::thread::sleep(ASKED_EVERY.min(within.saturating_sub(started.elapsed())));
    }
}

/// `atomos-time steer`: every connection to `listener` -- the socket
/// systemd made at [`Context::socket`] -- answered in turn, from the
/// socket's owner alone: the synchronising process's account, which
/// systemd gave the socket to. Returns only where no connection can be
/// taken any more.
pub fn steer<K: Kernel>(
    listener: &OwnedFd,
    owner: u32,
    steerer: &mut Steerer<K>,
    journal: &mut dyn Write,
) -> ExitCode {
    // The state of the clock last said, across connections: the steerer
    // runs once a boot.
    let mut told = None;
    loop {
        let connection = match accept(listener) {
            Ok(connection) => connection,
            Err(error) => {
                say(
                    journal,
                    Priority::Error,
                    format_args!("no connection can be taken: {}", said(&error)),
                );
                return ExitCode::FAILURE;
            }
        };
        // The kernel records a Unix socket's peer as it connects, and
        // `atomos-peer` reads it back, the one way a caller is named
        // (decision 0216); it fails only for a descriptor that is no
        // socket, and a peer not named is answered no more than a stranger.
        let peer = atomos_peer::User::of(&connection).map(atomos_peer::User::uid);
        if peer.as_ref().is_ok_and(|uid| *uid == owner) {
            answer(&connection, steerer, &mut told, journal);
        } else {
            let peer = peer.map_or_else(|error| said(&error), |uid| uid.to_string());
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "a connection from user {peer}, not the socket's owner {owner}, is closed \
                     unanswered"
                ),
            );
        }
    }
}

/// The owner of the socket at `path`: whom the steerer answers.
///
/// # Errors
///
/// [`Error::Unread`], where it cannot be looked at; [`Error::NoSocket`], where
/// it is no socket -- a link, or a file put in its place.
pub fn owner(path: &Path) -> Result<u32, Error> {
    // The file itself, never what a link there names: the directory is the
    // synchronising account's (`RuntimeDirectory=`), and a link it put in
    // the socket's place would name whom the steerer answers.
    let metadata = std::fs::symlink_metadata(path).map_err(|source| Error::Unread {
        path: path.to_owned(),
        source,
    })?;
    if !metadata.file_type().is_socket() {
        return Err(Error::NoSocket {
            path: path.to_owned(),
        });
    }
    Ok(metadata.uid())
}

/// Every request on `connection` answered, until the peer closes it; the
/// state of the clock last said kept in `told`.
fn answer<K: Kernel>(
    connection: impl AsFd,
    steerer: &mut Steerer<K>,
    told: &mut Option<Leap>,
    journal: &mut dyn Write,
) {
    let mut message = [0_u8; steering::REQUEST_LENGTH + 1];
    loop {
        let (put, came) = match recv(&connection, &mut message, RecvFlags::TRUNC) {
            Ok((_, 0)) => return,
            Ok(received) => received,
            Err(error) => {
                say(
                    journal,
                    Priority::Warning,
                    format_args!("a request could not be read: {}", said(&error)),
                );
                return;
            }
        };
        let read = Request::read(&message[..put.min(came)]);
        let reply = read.map_or(Reply::Refused(Refusal::Malformed), |request| {
            steerer.answer(request)
        });
        // The reply goes out before the journal is written: a journal slow
        // to take a line must not hold the synchroniser past the second it
        // waits, where a step made would be taken for one in doubt.
        let sent = send(&connection, &reply.written());
        match read {
            Ok(request) => said_of(request, (reply, steerer.raised()), told, journal),
            Err(malformed) => say(
                journal,
                Priority::Warning,
                format_args!(
                    "a request that is none, of {came} bytes: {}",
                    said(&malformed)
                ),
            ),
        }
        if let Err(error) = sent {
            say(
                journal,
                Priority::Warning,
                format_args!("a reply could not be sent: {}", said(&error)),
            );
            return;
        }
    }
}

/// The journal's line for a request: a step, a raise -- by how far the
/// steerer `raised` the clock -- and every refusal are said, the slew's
/// frequent requests are not -- nor the state of the clock the controller
/// tells again with each of its words, which is said where it is another
/// than the one last said, `told`.
fn said_of(
    request: Request,
    (reply, raised): (Reply, Option<i64>),
    told: &mut Option<Leap>,
    journal: &mut dyn Write,
) {
    match (request, reply, raised) {
        (_, Reply::Refused(refusal), _) => say(
            journal,
            Priority::Warning,
            format_args!("refused {request}: {}", said(&refusal)),
        ),
        (Request::Step(nanoseconds), Reply::Applied(_), _) => say(
            journal,
            Priority::Notice,
            format_args!("the clock stepped by {nanoseconds} nanoseconds"),
        ),
        (Request::Raise { to }, Reply::Applied(_), Some(by)) => say(
            journal,
            Priority::Notice,
            format_args!(
                "the clock raised to the time saved at {to}, by {}.{:03} seconds",
                by / 1_000_000_000,
                by % 1_000_000_000 / 1_000_000
            ),
        ),
        (Request::Leap(leap), Reply::Applied(_), _) if *told != Some(leap) => {
            *told = Some(leap);
            say(
                journal,
                Priority::Info,
                format_args!("the clock is now {}", Request::Leap(leap)),
            );
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::answer;
    use crate::steering::{Bounds, Change, Kernel, Leap, Moment, Request, Steerer};

    /// A kernel that takes every change and says the epoch's moment.
    #[derive(Debug, Default)]
    struct Taking(Vec<Change>);

    impl Kernel for Taking {
        fn now(&mut self) -> Result<Moment, i32> {
            Ok(Moment {
                seconds: 0,
                nanoseconds: 0,
            })
        }

        fn marked_synchronised(&mut self) -> Result<bool, i32> {
            Ok(false)
        }

        fn change(&mut self, change: Change) -> Result<(), i32> {
            self.0.push(change);
            Ok(())
        }
    }

    #[test]
    fn a_connection_that_cannot_be_read_or_answered_is_let_go() {
        let mut steerer = Steerer::new(Taking::default(), Bounds::of_the_image(0));
        // No socket at all: nothing read.
        let file = std::fs::File::open("/dev/null").expect("opened");
        let mut journal = Vec::new();
        answer(&file, &mut steerer, &mut None, &mut journal);
        let said = String::from_utf8(journal).expect("text");
        assert!(
            said.starts_with("<4>atomos-time: a request could not be read: "),
            "{said}"
        );
        // A request whose peer left before its reply: done, the reply not
        // sent.
        let (peer, connection) = UnixDatagram::pair().expect("a pair");
        peer.send(&Request::Frequency(1e-6).written())
            .expect("sent");
        drop(peer);
        let mut journal = Vec::new();
        answer(&connection, &mut steerer, &mut None, &mut journal);
        let said = String::from_utf8(journal).expect("text");
        assert!(
            said.contains("<4>atomos-time: a reply could not be sent: "),
            "{said}"
        );
        assert_eq!(steerer.kernel().0, [Change::Frequency(1e-6)]);
    }

    /// A journal that, at each write, notes whether the reply had already
    /// reached the peer.
    struct ReplyFirst {
        peer: UnixDatagram,
        waiting: Vec<bool>,
    }

    impl std::io::Write for ReplyFirst {
        fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
            let mut reply = [0_u8; 32];
            self.waiting.push(self.peer.recv(&mut reply).is_ok());
            Ok(line.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_step_is_answered_before_it_is_journalled() {
        let mut steerer = Steerer::new(Taking::default(), Bounds::of_the_image(0));
        let (peer, connection) = UnixDatagram::pair().expect("a pair");
        peer.send(&Request::Step(2_000_000_000).written())
            .expect("sent");
        // An empty message ends the connection as a close would.
        peer.send(&[]).expect("sent");
        let watching = peer.try_clone().expect("cloned");
        watching.set_nonblocking(true).expect("non-blocking");
        let mut journal = ReplyFirst {
            peer: watching,
            waiting: Vec::new(),
        };
        answer(&connection, &mut steerer, &mut None, &mut journal);
        std::io::Write::flush(&mut journal).expect("nothing held");
        assert_eq!(journal.waiting.first(), Some(&true));
        assert_eq!(steerer.kernel().0, [Change::Step(2_000_000_000)]);
    }

    #[test]
    fn the_state_of_the_clock_is_said_once_until_it_changes() {
        // The controller tells the kernel the clock's state with each of
        // its words, a second apart: said at the first, and again only
        // where it is another -- across connections, as the steerer runs
        // once a boot. A journal line a second, all day, said nothing.
        let mut steerer = Steerer::new(Taking::default(), Bounds::of_the_image(0));
        let mut told = None;
        let mut journal = Vec::new();
        for leaps in [
            &[Leap::Unsynchronised, Leap::None, Leap::None][..],
            &[Leap::None, Leap::Unsynchronised, Leap::Unsynchronised][..],
        ] {
            let (peer, connection) = UnixDatagram::pair().expect("a pair");
            for &leap in leaps {
                peer.send(&Request::Leap(leap).written()).expect("sent");
            }
            peer.send(&[]).expect("sent");
            answer(&connection, &mut steerer, &mut told, &mut journal);
        }
        let said = String::from_utf8(journal).expect("text");
        assert_eq!(
            said,
            "<6>atomos-time: the clock is now unsynchronised\n\
             <6>atomos-time: the clock is now synchronised, no leap second ahead\n\
             <6>atomos-time: the clock is now unsynchronised\n"
        );
        assert_eq!(steerer.kernel().0.len(), 6, "every state told the kernel");
    }
}
