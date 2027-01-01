// SPDX-License-Identifier: Apache-2.0

//! The broker's socket: each machine's request, and each test's
//! declaration of its machines, read on a thread of its own, and handed to
//! the run as an [`Event`] -- the request, and the connection's end, which
//! gives the reservation or the declaration back. The run answers on
//! the connection. The protocol is `atomos_qemu::reservation`'s, whose
//! side is the product's and is not linked by the driver, which builds
//! while the product does not: its words are said here again, and the
//! crate's test `tests/admission.rs` holds the two sides to each other,
//! a machine's real reservation asked of this broker.

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;

use super::ledger::{Account, Beside, Ticket};

/// The longest request read: `reserve` or `declare`, an account and a
/// count of mebibytes, each a word, and `apart` where it is.
const LONGEST: u64 = 128;

/// The word a machine's request starts with.
const RESERVE: &str = "reserve";

/// The word a request ends with where its test's other reservations end
/// without it ([`Beside::Apart`]).
const APART: &str = "apart";

/// The word a test's declaration of its machines starts with.
const DECLARE: &str = "declare";

/// The answer to a request granted.
pub const GRANTED: &str = "granted\n";

/// The answer to a request refused, `why` said.
#[must_use]
pub fn refused(why: &str) -> String {
    format!("refused {why}\n")
}

/// What happened at the broker's socket, or to a test.
#[derive(Debug)]
pub enum Event {
    /// A machine asked for its memory, or a test declared its machines:
    /// answered on `answer`.
    Asked {
        /// The request's ticket.
        ticket: Ticket,
        /// The account it asked under.
        account: Account,
        /// What it asked for.
        mebibytes: u64,
        /// What its test's other reservations do while it waits.
        beside: Beside,
        /// Whether it is a test's declaration of its machines.
        declares: bool,
        /// Where it is answered.
        answer: std::sync::Arc<UnixStream>,
    },
    /// A connection said what no request says: refused on `answer`.
    Unread {
        /// What it said.
        said: String,
        /// Where it is answered.
        answer: std::sync::Arc<UnixStream>,
    },
    /// The connection of `ticket` ended: its reservation given back, or its
    /// request given up.
    Gone(Ticket),
    /// The test of the account ended at the instant, and what its groups
    /// said as they were emptied after, where they could not be.
    Ended(Account, std::time::Instant, Option<String>),
}

/// Where the broker's directory is made where no directory is named.
const SHORT: &str = "/tmp";

/// The broker's socket, listening in a directory of its own.
#[derive(Debug)]
pub struct Broker {
    /// The directory, removed when this is dropped.
    _directory: tempfile::TempDir,
    /// The socket.
    socket: PathBuf,
}

impl Broker {
    /// A socket listening in a directory of its own below `parent` -- the
    /// user's runtime directory, short enough for a socket's address --
    /// or `/tmp` where none is named, each request handed to `events`:
    /// the system's own temporary directory, and not `TMPDIR`, which may
    /// lie deeper than a socket's address holds (archreview-r128 R128-2).
    ///
    /// # Errors
    ///
    /// Where the directory or the socket could not be made.
    #[expect(
        clippy::disallowed_methods,
        reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
    )]
    pub fn listening(parent: Option<&Path>, events: Sender<Event>) -> Result<Self, std::io::Error> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("atomos-memory-");
        let directory = match parent {
            Some(parent) => builder.tempdir_in(parent)?,
            None => builder.tempdir_in(SHORT)?,
        };
        let socket = directory.path().join("broker");
        let listener = UnixListener::bind(&socket)?;
        // A socket that can accept no more ends the listening, rather than
        // turn on its error: a machine that asks then is never answered,
        // and its test ends at its deadline.
        std::thread::spawn(move || {
            for (ticket, stream) in (0..).zip(listener.incoming().map_while(Result::ok)) {
                let events = events.clone();
                std::thread::spawn(move || read(stream, ticket, &events));
            }
        });
        Ok(Self {
            _directory: directory,
            socket,
        })
    }

    /// Its socket, which a test's machines are told.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }
}

/// The request of `stream`, ticket `ticket`, handed to `events`, and then
/// its end, when the other side closes it.
fn read(stream: UnixStream, ticket: Ticket, events: &Sender<Event>) {
    // One connection read here and answered by the run: shared, not
    // cloned, so that nothing of it can fail to be had twice.
    let stream = std::sync::Arc::new(stream);
    let answer = std::sync::Arc::clone(&stream);
    let mut reader = BufReader::new((&*stream).take(LONGEST));
    let mut line = String::new();
    let _ = reader.read_line(&mut line);
    let event = match parsed(&line) {
        Some((declares, account, mebibytes, beside)) => Event::Asked {
            ticket,
            account,
            mebibytes,
            beside,
            declares,
            answer,
        },
        None => Event::Unread { said: line, answer },
    };
    let asked = matches!(event, Event::Asked { .. });
    if events.send(event).is_err() || !asked {
        return;
    }
    // Held until the other side closes it, which gives the memory back;
    // nothing more is read than its end.
    let _ = std::io::copy(&mut &*stream, &mut std::io::sink());
    let _ = events.send(Event::Gone(ticket));
}

/// `reserve <account> <mebibytes>`, `reserve <account> <mebibytes>
/// apart` or `declare <account> <mebibytes>` and its line's end, read --
/// whether it declares, the account, the mebibytes, what its test's other
/// reservations do while it waits (a declaration's: held): none for any
/// other line.
fn parsed(line: &str) -> Option<(bool, Account, u64, Beside)> {
    let words: Vec<&str> = line.strip_suffix('\n')?.split(' ').collect();
    let (asked, beside) = match words.as_slice() {
        [asked @ .., apart] if *apart == APART => (asked, Beside::Apart),
        asked => (asked, Beside::Held),
    };
    match asked {
        [verb, account, mebibytes]
            if *verb == RESERVE || (*verb == DECLARE && beside == Beside::Held) =>
        {
            Some((
                *verb == DECLARE,
                account.parse().ok()?,
                mebibytes.parse().ok()?,
                beside,
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;

    use super::{Beside, Broker, Event, parsed};

    /// Verifies: REQ-CI-641. Technique: partition over what a connection
    /// says. Oracle: specification: a request is handed to the run and its
    /// connection's end after it; a line that is no request is handed to
    /// the run to refuse, and no end follows it.
    #[test]
    fn a_request_and_its_end_or_a_line_that_is_no_request_are_handed_to_the_run() {
        let directory =
            atomos_testkit::shallow::directory("ci-broker").expect("a directory of the test's own");
        let (sender, events) = std::sync::mpsc::channel();
        let broker = Broker::listening(Some(directory.path()), sender).expect("listening");
        let within = atomos_testkit::timeout::Timeout::Answer.duration();
        let mut asking = UnixStream::connect(broker.socket()).expect("connected");
        asking.write_all(b"reserve 2 512 apart\n").expect("asked");
        let Event::Asked {
            ticket,
            account,
            mebibytes,
            beside,
            declares,
            answer,
        } = events.recv_timeout(within).expect("its request")
        else {
            panic!("no request");
        };
        assert_eq!(
            (declares, account, mebibytes, beside),
            (false, 2, 512, Beside::Apart)
        );
        (&*answer).write_all(b"granted\n").expect("answered");
        let mut heard = [0; 8];
        asking.read_exact(&mut heard).expect("its answer");
        assert_eq!(&heard, b"granted\n");
        drop(asking);
        assert!(matches!(
            events.recv_timeout(within).expect("its end"),
            Event::Gone(gone) if gone == ticket
        ));
        let mut saying = UnixStream::connect(broker.socket()).expect("connected");
        saying.write_all(b"release 2\n").expect("said");
        let Event::Unread { said, .. } = events.recv_timeout(within).expect("its line") else {
            panic!("a request");
        };
        assert_eq!(said, "release 2\n");
    }

    /// The variable that tells the test's binary, run again, that it is
    /// the child of [`a_broker_named_no_directory_listens_in_tmp_whatever_tmpdir_says`].
    const CHILD: &str = "ATOMOS_CI_BROKER_CHILD";

    /// Verifies: REQ-CI-641. Technique: partition over the directory
    /// named, in a child whose `TMPDIR` lies 150 bytes deep. Oracle:
    /// specification -- named none, the broker's directory lies in `/tmp`
    /// whatever `TMPDIR` says, and its socket is bound and reached there
    /// and goes with it; named one, below it.
    #[test]
    fn a_broker_named_no_directory_listens_in_tmp_whatever_tmpdir_says() {
        if std::env::var_os(CHILD).is_some() {
            let (sender, _events) = std::sync::mpsc::channel();
            let broker = Broker::listening(None, sender).expect("listening");
            let socket = broker.socket().to_owned();
            let directory = socket.parent().expect("its directory");
            assert_eq!(directory.parent(), Some(std::path::Path::new("/tmp")));
            assert!(
                directory
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("atomos-memory-")),
                "{}",
                socket.display()
            );
            assert!(UnixStream::connect(&socket).is_ok(), "listening there");
            drop(broker);
            assert!(!socket.exists(), "its directory goes with it");
            let named = atomos_testkit::shallow::directory("ci-broker").expect("a directory");
            let (sender, _events) = std::sync::mpsc::channel();
            let broker = Broker::listening(Some(named.path()), sender).expect("listening");
            assert_eq!(
                broker.socket().parent().and_then(std::path::Path::parent),
                Some(named.path())
            );
            return;
        }
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let deep = crate::flakes::places::deepened(temporary.path());
        std::fs::create_dir_all(&deep).expect("made");
        let name = "admission::broker::tests::a_broker_named_no_directory_listens_in_tmp_whatever_tmpdir_says";
        let ran =
            atomos_testkit::run::Run::new(std::env::current_exe().expect("the test's binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(CHILD, "1")
                .env("TMPDIR", &deep)
                .timeout(atomos_testkit::timeout::Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(ran.status.success() && said.contains("1 passed"), "{said}");
    }

    /// Verifies: REQ-CI-641. Technique: partition over the request's
    /// forms. Oracle: specification (`atomos_qemu::reservation`'s
    /// protocol).
    #[test]
    fn a_request_is_reserve_or_declare_an_account_and_mebibytes_on_a_line_and_nothing_else() {
        assert_eq!(
            parsed("reserve 3 16384\n"),
            Some((false, 3, 16_384, Beside::Held))
        );
        assert_eq!(
            parsed("reserve 3 16384 apart\n"),
            Some((false, 3, 16_384, Beside::Apart))
        );
        assert_eq!(
            parsed("declare 3 16448\n"),
            Some((true, 3, 16_448, Beside::Held))
        );
        for unread in [
            "reserve 3 16384",
            "reserve 3 16384 apart",
            "reserve 3 apart\n",
            "reserve 3 16384 apart apart\n",
            "apart\n",
            "reserve 3\n",
            "reserve three 16384\n",
            "reserve 3 -1\n",
            "reserve  3 16384\n",
            "release 3 16384\n",
            "reserve 3 16384 more\n",
            "declare 3\n",
            "declare 3 16384 apart\n",
            "declared 3 16384\n",
            "",
        ] {
            assert_eq!(parsed(unread), None, "{unread:?}");
        }
    }
}
