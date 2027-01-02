// SPDX-License-Identifier: Apache-2.0

//! A load in a person's slice, started and stopped on the daemon's line
//! (decision 0414, points 2 and 4; roadmap M3.387): by her own service
//! manager, by itself.
//!
//! The fitting of a person's loads (`atomos-test-image`'s
//! `Fitting::SessionLoads`) lays, at rest, a socket unit of every person's
//! own manager, listening in her runtime directory on a socket of hers and
//! root's alone, and the load, an instance of which her manager starts for
//! each connection it accepts, the connection its standard input and output
//! (systemd.socket(5), `Accept=yes`). Asked `start <account> <unit>
//! <amount>`, the daemon connects to the account's socket as root and
//! says the amount; the load takes it from root alone, holds it, and says
//! so on the line ([`atomos_test_world::fitted::HOLDS`]) once it is started.
//! The daemon keeps the line. Asked `stop <account> <unit>`, it ends the
//! line's input: the load ends by itself, and the line's end is what the
//! daemon waits for.
//!
//! Nothing on the machine takes on a person's identity, and no manager of
//! hers is asked (CONTRIBUTING §7, the owner's D-20261227-1526-4): her
//! session's bus admits her alone (dbus-daemon(1)), and the daemon connects
//! only to a socket her manager listens on.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Generic, PostAction};
use atomos_test_world::fitted::{HOLDS, line_of};

use crate::answer::said_after;

/// Where a person's loads are asked for: the accounts, and where the
/// persons' runtime directories are -- hers is `<runtime>/<uid>`
/// (`pam_systemd(8)`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Persons<'a> {
    /// The accounts, passwd(5).
    pub(crate) passwd: &'a str,
    /// `/run/user`.
    pub(crate) runtime: &'a str,
}

/// The machine's own.
pub(crate) const PERSONS: Persons<'static> = Persons {
    passwd: "/etc/passwd",
    runtime: "/run/user",
};

/// The lines of the loads the daemon started, each by the account and the
/// unit it was asked for, until each is stopped.
#[derive(Debug, Default)]
pub(crate) struct Loads {
    lines: BTreeMap<(String, String), UnixStream>,
}

/// What a line said: everything up to the line that was waited for, and
/// whether it came, or the line ended first.
#[derive(Debug, PartialEq, Eq)]
struct Heard {
    /// Its lines, the one waited for last where it came.
    said: Vec<String>,
    /// Whether the line waited for came.
    came: bool,
}

impl Loads {
    /// `unit` of `account`'s started by her manager, asked for `amount`:
    /// her socket connected to as root ([`Self::started_on`]).
    ///
    /// # Errors
    ///
    /// Why not: the account none, her manager listening on no such socket,
    /// a listener there of another user's, or as [`Self::started_on`].
    pub(crate) fn started(
        &mut self,
        persons: Persons<'_>,
        (account, unit, amount): (&str, &str, &str),
        patience: Duration,
    ) -> Result<(), String> {
        let (uid, _) = crate::fitted::account_of(Path::new(persons.passwd), account)?;
        let socket = Path::new(persons.runtime)
            .join(uid.to_string())
            .join(line_of(unit));
        let hears = format!("her manager hears nothing at {}", socket.display());
        let line = UnixStream::connect(&socket).map_err(said_after(&hears))?;
        // Her runtime directory is hers: what listens there is held to be
        // her manager -- a listener of her user's -- before root says a
        // word on the line, as the load takes its word from root alone.
        let listening = atomos_syscall::net::sockopt::socket_peercred(&line)
            .map_err(said_after("who listens there could not be read"))?;
        if listening.uid.as_raw() != uid {
            return Err(format!(
                "{} is listened on by the user {}, not by {account}'s manager: nothing said there",
                socket.display(),
                listening.uid.as_raw()
            ));
        }
        self.started_on(line, (account, unit, amount), patience)
    }

    /// `unit` of `account`'s started on `line`, a connection her manager
    /// accepted for it: the amount said, and the load's word that it holds
    /// it waited for, `patience` at most; the line kept.
    ///
    /// # Errors
    ///
    /// Why not: the load ended or silent before it held the amount -- its
    /// line ended then, which ends it -- or started on this line already.
    fn started_on(
        &mut self,
        mut line: UnixStream,
        (account, unit, amount): (&str, &str, &str),
        patience: Duration,
    ) -> Result<(), String> {
        let key = (account.to_owned(), unit.to_owned());
        if self.lines.contains_key(&key) {
            return Err(format!("{unit} of {account}'s was started and not stopped"));
        }
        let heard = told(&mut line, amount)
            .map_err(said_after("the amount could not be said"))
            .and_then(|()| heard(&line, patience, |said| said.starts_with(HOLDS)));
        match heard {
            Ok(Heard { came: true, .. }) => {
                self.lines.insert(key, line);
                Ok(())
            }
            Ok(Heard { said, .. }) => Err(format!(
                "it ended before it held {amount}: {}",
                last_said(&said)
            )),
            Err(why) => {
                let _ = line.shutdown(Shutdown::Both);
                Err(why)
            }
        }
    }

    /// `unit` of `account`'s stopped: the input of its line ended, and the
    /// line's end, which is the load's, waited for, `patience` at most.
    ///
    /// # Errors
    ///
    /// Why not: not started on this line, or not ended within `patience`.
    pub(crate) fn stopped(
        &mut self,
        (account, unit): (&str, &str),
        patience: Duration,
    ) -> Result<(), String> {
        let line = self
            .lines
            .remove(&(account.to_owned(), unit.to_owned()))
            .ok_or_else(|| format!("{unit} of {account}'s was not started on this line"))?;
        line.shutdown(Shutdown::Write)
            .map_err(said_after("its line's input could not be ended"))?;
        heard(&line, patience, |_| false).map(drop)
    }
}

/// `amount` said on `line`, a line of its own, and the line then read
/// without waiting ([`heard`]).
fn told(line: &mut UnixStream, amount: &str) -> Result<(), std::io::Error> {
    line.write_all(format!("{amount}\n").as_bytes())?;
    line.set_nonblocking(true)
}

/// What `line`, a socket that does not wait to be read, says a line at a
/// time until `waited` takes one or the line ends -- `patience` at most,
/// each read waited for by the one loop a program waits by (decision
/// 0149).
fn heard(
    line: &UnixStream,
    patience: Duration,
    waited: impl Fn(&str) -> bool,
) -> Result<Heard, String> {
    let deadline = Instant::now() + patience;
    let unwatched = "its line could not be waited on";
    let mut readable: EventLoop<bool> = EventLoop::new().map_err(said_after(unwatched))?;
    let watched = line.try_clone().map_err(said_after(unwatched))?;
    readable
        .handle()
        .insert_source(Generic::new(watched), |_, ready: &mut bool| {
            *ready = true;
            Ok::<_, std::convert::Infallible>(PostAction::Continue)
        })
        .map_err(said_after(unwatched))?;
    let mut pending: Vec<u8> = Vec::new();
    let mut said = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
            let text = String::from_utf8_lossy(pending.get(..end).unwrap_or_default()).into_owned();
            pending.drain(..=end);
            let came = waited(&text);
            said.push(text);
            if came {
                return Ok(Heard { said, came: true });
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let mut ready = false;
        readable
            .dispatch(Some(left), &mut ready)
            .map_err(said_after(unwatched))?;
        if !ready {
            return Err(format!(
                "it said nothing more within {} s: {}",
                patience.as_secs(),
                last_said(&said)
            ));
        }
        let Some(read) = read_of((&*line).read(&mut chunk))? else {
            return Ok(Heard { said, came: false });
        };
        pending.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

/// What a read of a line came to: the bytes read -- none where the read
/// would have waited or was interrupted, and the line is waited on again
/// -- or nothing at all at its end; why not where it broke.
fn read_of(read: Result<usize, std::io::Error>) -> Result<Option<usize>, String> {
    match read {
        Ok(0) => Ok(None),
        Ok(read) => Ok(Some(read)),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) =>
        {
            Ok(Some(0))
        }
        Err(error) => Err(said_after("its line could not be read")(error)),
    }
}

/// The last of `said`, shortened, or that nothing was said.
fn last_said(said: &[String]) -> String {
    said.last().map_or_else(
        || "it said nothing".to_owned(),
        |last| crate::answer::shorten(last),
    )
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{HOLDS, Loads, Persons, heard, read_of, told};

    /// The ballast's end of a line, served by a thread of the test's own as
    /// the ballast serves it: the amount read, then `answer` -- `holds`,
    /// its word after a line of refusals, then held until its input ends
    /// and its last word said, or why it holds nothing.
    fn ballast(answer: &'static str) -> (UnixStream, std::thread::JoinHandle<String>) {
        let (daemon, load) = UnixStream::pair().expect("a line");
        let served = std::thread::spawn(move || {
            let mut read = BufReader::new(&load);
            let mut amount = String::new();
            read.read_line(&mut amount).expect("the amount");
            let mut said = &load;
            if answer == "holds" {
                said.write_all(b"atomos-testd asks again after 2 refusals\n")
                    .expect("a line");
                said.write_all(b"atomos-testd holds 32 chunks of 16 MiB\n")
                    .expect("its word");
                let mut rest = String::new();
                while read.read_line(&mut rest).expect("its input") > 0 {}
                said.write_all(b"atomos-testd held 32 chunks of 16 MiB\n")
                    .expect("its last word");
            } else {
                said.write_all(b"fill-memory: asked \"0\", no number of MiB\n")
                    .expect("why");
            }
            amount
        });
        (daemon, served)
    }

    /// Verifies: decision 0414, points 2 and 4; CONTRIBUTING §7. Technique:
    /// scenario over a pair of sockets, the load's end served by a thread
    /// of the test's own as the ballast serves it. Oracle: specification;
    /// unix(7), a connection's end read as the end of its input.
    /// The amount is said on the line the daemon connected, and the load
    /// is started once it says it holds it; the stop ends the line's input
    /// and waits for its end. A load that ends first, a second start, and
    /// a stop of a load not started are said.
    #[test]
    fn a_person_s_load_is_asked_on_its_line_held_then_ended_by_its_input() {
        let patience = Timeout::Answer.duration();
        let unit = "atomos-test-ballast.socket";
        let mut loads = Loads::default();
        let (line, served) = ballast("holds");
        assert_eq!(
            loads.started_on(line, ("ada", unit, "512"), patience),
            Ok(())
        );
        let (again, _) = UnixStream::pair().expect("a line");
        assert_eq!(
            loads.started_on(again, ("ada", unit, "512"), patience),
            Err(format!("{unit} of ada's was started and not stopped"))
        );
        assert_eq!(loads.stopped(("ada", unit), patience), Ok(()));
        assert_eq!(served.join().expect("the stand-in"), "512\n");
        assert_eq!(
            loads.stopped(("ada", unit), patience),
            Err(format!("{unit} of ada's was not started on this line"))
        );
        let (line, served) = ballast("ends");
        assert_eq!(
            loads.started_on(line, ("ada", unit, "0"), patience),
            Err("it ended before it held 0: fill-memory: asked \"0\", no number of MiB".to_owned())
        );
        assert_eq!(served.join().expect("the stand-in"), "0\n");
    }

    /// Verifies: decision 0414, point 2; CONTRIBUTING §7. Technique:
    /// example-based -- an account the machine has not, one whose manager
    /// listens on no such socket, and one whose socket another user listens
    /// on. Oracle: passwd(5); connect(2); unix(7), `SO_PEERCRED` of a
    /// connection its listener's.
    /// The daemon connects to the account's socket in her runtime
    /// directory, and says where nothing is; where what listens there is no
    /// listener of hers -- a socket of root's her link leads to -- it says
    /// nothing on the line and refuses.
    #[test]
    fn a_person_s_load_is_asked_at_her_runtime_directory_s_socket() {
        let directory = atomos_testkit::shallow::directory("loads-refused")
            .expect("a directory of the test's own");
        let passwd = directory.path().join("passwd");
        std::fs::write(&passwd, "ada:x:1000:1001::/home/ada:/bin/bash\n").expect("the accounts");
        let runtime = directory.path().join("user");
        let persons = Persons {
            passwd: passwd.to_str().expect("a path in UTF-8"),
            runtime: runtime.to_str().expect("a path in UTF-8"),
        };
        let patience = Timeout::Answer.duration();
        let unit = "atomos-test-ballast.socket";
        let mut loads = Loads::default();
        assert_eq!(
            loads.started(persons, ("eve", unit, "512"), patience),
            Err(format!("{} names no account eve", passwd.display()))
        );
        let why = loads
            .started(persons, ("ada", unit, "512"), patience)
            .expect_err("nobody listens");
        assert!(
            why.starts_with(&format!(
                "her manager hears nothing at {}/1000/atomos-test-ballast.line: ",
                runtime.display()
            )),
            "{why}"
        );
        // Bob's socket listened on by the test's user, which is not his.
        let mine =
            atomos_syscall::net::sockopt::socket_peercred(UnixStream::pair().expect("a line").0)
                .expect("the test's own user")
                .uid
                .as_raw();
        let his = mine.wrapping_add(1);
        std::fs::write(&passwd, format!("bob:x:{his}:1001::/home/bob:/bin/bash\n"))
            .expect("the accounts");
        std::fs::create_dir_all(runtime.join(his.to_string())).expect("his runtime directory");
        let line = runtime.join(format!("{his}/atomos-test-ballast.line"));
        let _listening = std::os::unix::net::UnixListener::bind(&line).expect("another's socket");
        assert_eq!(
            loads.started(persons, ("bob", unit, "512"), patience),
            Err(format!(
                "{} is listened on by the user {mine}, not by bob's manager: nothing said there",
                line.display()
            ))
        );
    }

    /// Verifies: decision 0414, point 2. Technique: boundary -- a load
    /// that says no more within no wait at all. Oracle: specification.
    /// A load silent past the wait is said so, with what it said last.
    #[test]
    fn a_load_silent_past_the_wait_is_said() {
        let (line, mut load) = UnixStream::pair().expect("a line");
        line.set_nonblocking(true).expect("reads that do not wait");
        load.write_all(b"atomos-testd asks again after 2 refusals\n")
            .expect("a line");
        assert_eq!(
            heard(&line, Duration::ZERO, |said| said.starts_with(HOLDS)),
            Err(
                "it said nothing more within 0 s: atomos-testd asks again after 2 refusals"
                    .to_owned()
            )
        );
    }

    /// Verifies: decision 0414, point 2. Technique: example-based over a
    /// pair of sockets, the load's end gone or never answering. Oracle:
    /// unix(7): a write to a connection whose other end no longer reads is
    /// refused (`EPIPE`), and one whose other end went with what it was
    /// sent unread is reset (`ECONNRESET`).
    /// A load that went before it was told the amount, or before it read
    /// it, is said so, and its line let go; as is one that listens and
    /// never answers.
    #[test]
    fn a_load_gone_or_mute_before_it_holds_is_said_and_its_line_let_go() {
        let unit = "atomos-test-ballast.socket";
        let mut loads = Loads::default();
        // Its end shut for reading, not dropped: a copy of the descriptor in
        // a child another test forks, until that child executes, would keep
        // a dropped end open, and the amount would be written after all.
        let (line, load) = UnixStream::pair().expect("a line");
        load.shutdown(Shutdown::Read)
            .expect("its end shut for reading");
        let why = loads
            .started_on(line, ("ada", unit, "512"), Timeout::Answer.duration())
            .expect_err("nobody to tell");
        assert!(why.starts_with("the amount could not be said: "), "{why}");
        drop(load);
        let (mut line, load) = UnixStream::pair().expect("a line");
        assert_eq!(told(&mut line, "512").map_err(|error| error.kind()), Ok(()));
        drop(load);
        let why = heard(&line, Timeout::Answer.duration(), |_| true).expect_err("reset");
        assert!(why.starts_with("its line could not be read: "), "{why}");
        // Her manager's socket, listening and never accepting: the
        // connection stands, and the amount is said to nobody who answers.
        // The test's own user stands for ada, and listens for her manager.
        let mine =
            atomos_syscall::net::sockopt::socket_peercred(UnixStream::pair().expect("a line").0)
                .expect("the test's own user")
                .uid
                .as_raw();
        let directory = atomos_testkit::shallow::directory("loads-started")
            .expect("a directory of the test's own");
        let passwd = directory.path().join("passwd");
        std::fs::write(&passwd, format!("ada:x:{mine}:1001::/home/ada:/bin/bash\n"))
            .expect("the accounts");
        let runtime = directory.path().join("user");
        std::fs::create_dir_all(runtime.join(mine.to_string())).expect("her runtime directory");
        let _listening = std::os::unix::net::UnixListener::bind(
            runtime.join(format!("{mine}/atomos-test-ballast.line")),
        )
        .expect("her manager's socket");
        let persons = Persons {
            passwd: passwd.to_str().expect("a path in UTF-8"),
            runtime: runtime.to_str().expect("a path in UTF-8"),
        };
        assert_eq!(
            loads.started(persons, ("ada", unit, "512"), Duration::ZERO),
            Err("it said nothing more within 0 s: it said nothing".to_owned())
        );
        assert_eq!(
            loads.stopped(("ada", unit), Duration::ZERO),
            Err(format!("{unit} of ada's was not started on this line"))
        );
    }

    /// Verifies: decision 0414, point 2. Technique: partition of a read's
    /// outcomes. Oracle: read(2) on a socket that does not wait.
    /// A read that would wait or was interrupted is no end and no failure:
    /// the line is waited on again; any other failure is said.
    #[test]
    fn a_read_that_would_wait_is_waited_again_and_one_that_broke_is_said() {
        let failed = |kind| Err(std::io::Error::from(kind));
        assert_eq!(read_of(Ok(0)), Ok(None), "its end");
        assert_eq!(read_of(Ok(7)), Ok(Some(7)));
        assert_eq!(read_of(failed(std::io::ErrorKind::WouldBlock)), Ok(Some(0)));
        assert_eq!(
            read_of(failed(std::io::ErrorKind::Interrupted)),
            Ok(Some(0))
        );
        assert_eq!(
            read_of(failed(std::io::ErrorKind::ConnectionReset)),
            Err(format!(
                "its line could not be read: {}",
                atomos_error::said(&std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            ))
        );
    }
}
