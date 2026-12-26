// SPDX-License-Identifier: Apache-2.0

//! The machine under test's line to its daemon, lent by the run to the
//! hub's pulls beside it (Q-454, [`super::pulling`]): one line, which
//! QEMU's port takes one connection on, and whose turn it is on it.

use std::io::Write as _;
use std::ops::ControlFlow;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::Port;

use super::qemu::{Clock, Watched, followed, halted, not_as_far, read_said};
use super::report;

/// A machine's line to its daemon (docs/boot/testd.md, "Asked on its line"),
/// and what the machine says on its serial line: one line, which QEMU's port
/// takes one connection on, shared by everything that asks the machine --
/// the run, and the hub's pulls beside it ([`super::pulling`]) -- each line
/// said whole before the next. Nothing until the machine starts and takes
/// it up.
///
/// Whose turn it is on the line ([`Turn`]): the run's, until it lends the
/// line to the hub's pulls once it has read the machine's round
/// ([`super::qemu::Running::lend`]), and the run's again, for good, once
/// the prober has asked what it asks and each machine beside it that it
/// pulls has said its own round ([`super::qemu::Running::pulls_served`]),
/// or at the run's next word or act on the machine, whichever is first
/// ([`super::qemu::Running::take_back`]) -- the ask under way answered
/// before the run goes on, within an ask's time. Nothing the run asks
/// waits behind more than the one pull under way, no pull's answer stands
/// in what the run reads of the machine, and nothing is asked of a machine
/// the run disturbs.
#[derive(Debug, Default)]
pub(crate) struct DaemonLine {
    taken: Mutex<Option<Taken>>,
    turn: Mutex<Turn>,
    turned: Condvar,
    /// The machines beside it that it pulls, each by its name and its
    /// serial line's log, whose rounds the pulls serve.
    beside: Mutex<Vec<(String, PathBuf)>>,
}

/// Whose turn it is on a line to a daemon ([`DaemonLine`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Turn {
    /// The run's, before it lent the line.
    #[default]
    TheRun,
    /// The hub's pulls', lent by the run, no ask under way.
    Lent,
    /// The hub's pulls', an ask under way.
    Asking,
    /// The run's again, once the ask under way is answered.
    TakingBack,
    /// The run's again, for good.
    TakenBack,
}

/// A line to a daemon, as its machine started: the machine's name, the
/// socket below the directory QEMU was started in, held open, the serial
/// line's log, how much slower than the host's its clock runs, and the
/// connection, made the first time something is said.
#[derive(Debug)]
struct Taken {
    name: String,
    directory: Directory,
    socket: PathBuf,
    serial: PathBuf,
    slower: u32,
    stream: Option<UnixStream>,
}

impl DaemonLine {
    /// The line `asked`, where the machine `name` has one, taken up as the
    /// machine is started in `directory`, the run's: its socket, `port`'s,
    /// below it -- the directory held open from now on -- and its serial
    /// line's log `serial`, on `clock`. The line, shared with what asks on
    /// it; none where the machine has no line or no port for it.
    ///
    /// # Errors
    ///
    /// `directory` cannot be opened.
    pub(super) fn taken_by(
        asked: Option<&Arc<Self>>,
        (name, clock): (&str, Clock),
        (directory, port): (&Path, Option<&Port>),
        serial: &Path,
    ) -> Result<Option<Arc<Self>>, Error> {
        let Some((line, port)) = asked.zip(port) else {
            return Ok(None);
        };
        let held = Directory::open(directory)
            .with_context(|| format!("opening {}", directory.display()))?;
        line.taken_up(
            name,
            (held, port.socket.clone()),
            serial.to_path_buf(),
            clock,
        );
        Ok(Some(Arc::clone(line)))
    }

    /// The line, taken up by the machine `name` as it started: its `socket`
    /// below `directory`, the run's, and its serial line's log `serial`, on
    /// `clock`.
    pub(super) fn taken_up(
        &self,
        name: &str,
        (directory, socket): (Directory, PathBuf),
        serial: PathBuf,
        clock: Clock,
    ) {
        *self.held() = Some(Taken {
            name: name.to_owned(),
            directory,
            socket,
            serial,
            slower: clock.slower(),
            stream: None,
        });
    }

    /// What it holds: a holder that panicked held a line said whole or not
    /// at all, which the next says on.
    fn held(&self) -> std::sync::MutexGuard<'_, Option<Taken>> {
        self.taken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whose turn it is: a holder that panicked left a turn whole, which
    /// the next goes on from.
    fn turn(&self) -> std::sync::MutexGuard<'_, Turn> {
        self.turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The machines beside it that it pulls, `beside`, each by its name and
    /// its serial line's log: the line is the pulls' until each has said
    /// its round ([`Self::served`]).
    pub(super) fn pulls(&self, beside: Vec<(String, PathBuf)>) {
        *self
            .beside
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = beside;
    }

    /// Wait until each machine beside it that it pulls has said its round's
    /// summary -- each a round of claims, its `backup:` claims among them,
    /// which wait for what the pulls bring -- or `patience`, a round's time,
    /// is over on its clock.
    ///
    /// # Errors
    ///
    /// A machine beside it halted, or `patience` was over first: each that
    /// has not said its summary, with what it said last.
    pub(super) fn served(&self, patience: Duration) -> Result<(), Error> {
        let beside = self
            .beside
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let (hub, slower) = self.held().as_ref().map_or_else(
            || (String::from("its hub"), 1),
            |taken| (taken.name.clone(), taken.slower),
        );
        let waiting_for = format!("the summary of its round, pulled by {hub} meanwhile");
        let patience = patience.saturating_mul(slower);
        let came = followed(Instant::now().checked_add(patience), || {
            let mut unsaid = Vec::new();
            for (name, serial) in &beside {
                let said = read_said(serial);
                halted((name.as_str(), serial.as_path()), &waiting_for, &said)?;
                if !report::summed_up(&said, "TESTD ") {
                    unsaid.push(not_as_far(
                        (name.as_str(), serial.as_path()),
                        &waiting_for,
                        patience,
                        &said,
                    ));
                }
            }
            Ok::<_, Error>(if unsaid.is_empty() {
                ControlFlow::Break(unsaid)
            } else {
                ControlFlow::Continue(unsaid)
            })
        })?;
        match came {
            ControlFlow::Break(_) => Ok(()),
            ControlFlow::Continue(unsaid) => Err(anyhow!(
                "{}",
                unsaid
                    .iter()
                    .map(|error| atomos_error::said(error.as_ref()))
                    .collect::<Vec<_>>()
                    .join("\nand ")
            )),
        }
    }

    /// Whether the run waits for the ask under way to take the line back.
    #[cfg(test)]
    pub(super) fn taking_back(&self) -> bool {
        *self.turn() == Turn::TakingBack
    }

    /// The line lent to the hub's pulls, where the run has not lent it
    /// before.
    pub(super) fn lend(&self) {
        let mut turn = self.turn();
        if *turn == Turn::TheRun {
            *turn = Turn::Lent;
        }
    }

    /// The line the run's again, for good: once the ask under way, where
    /// there is one, is answered, or `patience` -- the time an ask is given
    /// -- is over.
    pub(super) fn take_back(&self, patience: Duration) {
        let mut turn = self.turn();
        if *turn == Turn::Asking {
            *turn = Turn::TakingBack;
            turn = self
                .turned
                .wait_timeout_while(turn, patience, |turn| *turn == Turn::TakingBack)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        *turn = Turn::TakenBack;
    }

    /// Whether the run has lent the line to the hub's pulls, and not taken
    /// it back.
    pub(crate) fn lent(&self) -> bool {
        matches!(*self.turn(), Turn::Lent | Turn::Asking | Turn::TakingBack)
    }

    /// Whether the run has taken the line back for good.
    pub(crate) fn taken_back(&self) -> bool {
        *self.turn() == Turn::TakenBack
    }

    /// Ask `line` of the daemon, as the hub's pulls do: only while the line
    /// is lent and no ask is under way, which it then is until
    /// [`Self::answered`].
    ///
    /// # Errors
    ///
    /// The line is not lent, an ask is under way, or as [`Self::tell`].
    pub(crate) fn ask(&self, line: &str) -> Result<(), Error> {
        {
            let mut turn = self.turn();
            if *turn != Turn::Lent {
                bail!(
                    "{line:?} is not the pulls' to ask now: the line is the run's, or an ask is under way"
                );
            }
            *turn = Turn::Asking;
        }
        // Said with the turn free, so that the run's take-back waits for
        // this ask within its patience however long the saying takes; an
        // ask not said is no ask under way.
        self.tell(line).inspect_err(|_| self.answered())
    }

    /// The ask under way answered, or given up: the line the pulls' again,
    /// or the run's where it is taking it back.
    pub(crate) fn answered(&self) {
        let mut turn = self.turn();
        *turn = match *turn {
            Turn::Asking => Turn::Lent,
            Turn::TakingBack => Turn::TakenBack,
            other => other,
        };
        self.turned.notify_all();
    }

    /// Say `line` to the daemon.
    ///
    /// # Errors
    ///
    /// Its machine has not started yet, its hypervisor has not made the
    /// socket yet, or the line cannot be written.
    pub(crate) fn tell(&self, line: &str) -> Result<(), Error> {
        let mut held = self.held();
        let Some(taken) = held.as_mut() else {
            bail!("no line to its daemon yet: its machine has not started");
        };
        let connected = match taken.stream.take() {
            Some(stream) => stream,
            None => taken
                .directory
                .address(&taken.socket)
                .map_err(std::io::Error::from)
                .and_then(UnixStream::connect)
                .with_context(|| format!("the line to {}'s daemon", taken.name))?,
        };
        let written = (&connected).write_all(format!("{line}\n").as_bytes());
        // A connection a line could not be written on is made anew for the
        // next.
        taken.stream = written.is_ok().then_some(connected);
        written.with_context(|| format!("saying {line:?} to {}'s daemon", taken.name))
    }

    /// Everything its machine said on its serial line so far: nothing
    /// before it started.
    pub(crate) fn said(&self) -> String {
        let serial = self.held().as_ref().map(|taken| taken.serial.clone());
        serial.map_or_else(String::new, |serial| read_said(&serial))
    }

    /// Wait until `enough` is true of what its machine said, or `patience`
    /// is over: everything it said, however the wait ended. A machine that
    /// halted -- a failed unit's `FailureAction=halt` -- ends the wait, as
    /// the run's own watch of it ends; its stop is the run's to see.
    ///
    /// # Errors
    ///
    /// Its machine halted before `waiting_for`.
    pub(crate) fn watch(
        &self,
        waiting_for: &str,
        patience: Duration,
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        let slower = self.held().as_ref().map_or(1, |taken| taken.slower);
        let came = followed(
            Instant::now().checked_add(patience.saturating_mul(slower)),
            || {
                let said = self.said();
                if enough(&said) {
                    return Ok(ControlFlow::Break(said));
                }
                if let Some(taken) = self.held().as_ref() {
                    halted(
                        (taken.name.as_str(), taken.serial.as_path()),
                        waiting_for,
                        &said,
                    )?;
                }
                Ok::<_, Error>(ControlFlow::Continue(said))
            },
        )?;
        Ok(match came {
            ControlFlow::Break(said) => Watched::Enough(said),
            ControlFlow::Continue(said) => Watched::Waited(said),
        })
    }

    /// [`Self::watch`], `waiting_for` said where `patience` is over first.
    ///
    /// # Errors
    ///
    /// As [`Self::watch`], or `patience` was over first: what its machine
    /// said last.
    pub(crate) fn until(
        &self,
        waiting_for: &str,
        patience: Duration,
        enough: impl FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        match self.watch(waiting_for, patience, enough)? {
            Watched::Enough(said) => Ok(said),
            Watched::Waited(said) => {
                let held = self.held();
                let Some(taken) = held.as_ref() else {
                    bail!("its machine did not start before {waiting_for}");
                };
                Err(not_as_far(
                    (taken.name.as_str(), taken.serial.as_path()),
                    waiting_for,
                    patience.saturating_mul(taken.slower),
                    &said,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use atomos_qemu::directory::Directory;
    use atomos_testkit::timeout::Timeout;

    #[test]
    fn the_line_to_a_daemon_is_held_before_its_machine_starts_and_shared_once_it_has() {
        // State transition: a line made before its machine starts -- what
        // the hub's pulls hold of the machine under test -- then taken up
        // by it, and the pulls' asks on it while the run lends it. Oracle:
        // the line's contract -- nothing said and nothing told before the
        // start, nothing asked before it is lent and while an ask is under
        // way, said whole once taken up, what the machine said watched, and
        // a wait whose patience is over said with the machine's name and its
        // log.
        use std::io::BufRead as _;

        use super::super::pulling::Line as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-daemon-line-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let mut line = Arc::new(super::DaemonLine::default());
        assert_eq!(line.said(), "");
        assert_eq!(
            super::DaemonLine::tell(&line, "ask")
                .expect_err("not started")
                .to_string(),
            "no line to its daemon yet: its machine has not started"
        );
        assert_eq!(
            line.tell("ask").expect_err("not lent").to_string(),
            "\"ask\" is not the pulls' to ask now: the line is the run's, or an ask is under way"
        );
        // Lent before its machine started: the ask not said is no ask under
        // way, and the next may be.
        line.lend();
        assert_eq!(
            line.tell("ask").expect_err("not started").to_string(),
            "no line to its daemon yet: its machine has not started"
        );
        assert!(line.lent() && *line.turn() == super::Turn::Lent);
        assert_eq!(
            line.watch("anything", std::time::Duration::ZERO, &mut |_| false)
                .expect("watched"),
            ""
        );
        assert_eq!(
            line.until("an answer", std::time::Duration::ZERO, &mut |_| false)
                .expect_err("not started")
                .to_string(),
            "its machine did not start before an answer"
        );
        // Started: its socket made and its log written by the machine.
        let serial = at.join("gw.serial.log");
        std::fs::write(&serial, "[ 1.0] booted\n").expect("written");
        let socket = at.join("gw.asked.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
        let mut shared = Arc::clone(&line);
        shared.taken_up(
            "gw",
            (Directory::open(at).expect("the run's directory"), socket),
            serial.clone(),
            super::Clock::Real,
        );
        line.lend();
        line.tell("ask a:b").expect("told");
        assert!(shared.tell("ask c:d").is_err(), "an ask under way");
        shared.answered();
        shared.tell("ask c:d").expect("told on the same line");
        let (stream, _) = listener.accept().expect("connected once");
        let heard: Vec<String> = std::io::BufReader::new(stream)
            .lines()
            .take(2)
            .map(|line| line.expect("a line"))
            .collect();
        assert_eq!(heard, ["ask a:b", "ask c:d"]);
        assert_eq!(line.said(), "[ 1.0] booted\n");
        assert_eq!(
            line.until("its boot", Timeout::Answer.duration(), &mut |said| said
                .contains("booted"))
                .expect("said"),
            "[ 1.0] booted\n"
        );
        let unanswered = line
            .until("an answer", std::time::Duration::ZERO, &mut |_| false)
            .expect_err("nothing answered")
            .to_string();
        assert!(
            unanswered.starts_with("gw did not get as far as an answer in ")
                && unanswered.ends_with(&format!("all it said is in {}", serial.display())),
            "{unanswered}"
        );
        // The run takes the line back while "ask c:d" is under way: it waits
        // for its answer, and nothing is asked after.
        std::thread::scope(|scope| {
            let taking = scope.spawn(|| line.take_back(Timeout::Answer.duration()));
            let until = Instant::now() + Timeout::Answer.duration();
            while *line.turn() != super::Turn::TakingBack {
                assert!(Instant::now() < until, "never taking it back");
                std::thread::yield_now();
            }
            assert!(!line.taken_back());
            shared.answered();
            taking.join().expect("taken back");
        });
        assert!(line.taken_back());
        assert!(shared.tell("ask e:f").is_err(), "the run's for good");
    }

    #[test]
    fn an_ask_unanswered_is_given_up_by_the_run_once_an_ask_s_time_is_over() {
        // Boundary: the run takes the line back while an ask is under way
        // and its patience is over at once; and an answer where no ask is
        // under way. Oracle: the turn the line says after each.
        let line = super::DaemonLine::default();
        line.answered();
        assert!(!line.lent() && !line.taken_back());
        line.lend();
        line.answered();
        assert!(line.lent());
        *line.turn() = super::Turn::Asking;
        line.take_back(std::time::Duration::ZERO);
        assert!(line.taken_back());
        line.answered();
        assert!(line.taken_back());
    }

    /// A line taken up in `at` by the machine `keeper`, its serial line's
    /// log saying `said`: the line, and the log.
    fn keeper_in(at: &std::path::Path, said: &str) -> (super::DaemonLine, std::path::PathBuf) {
        let serial = at.join("keeper.serial.log");
        std::fs::write(&serial, said).expect("written");
        let line = super::DaemonLine::default();
        line.taken_up(
            "keeper",
            (
                Directory::open(at).expect("the run's directory"),
                at.join("keeper.asked.sock"),
            ),
            serial.clone(),
            super::Clock::Real,
        );
        (line, serial)
    }

    #[test]
    fn a_machine_that_halts_while_its_line_is_watched_ends_the_wait_at_once() {
        // Requirement (pullasks fix 1): the pulls' watch of the machine
        // under test ends on its halt -- a failed pull's `FailureAction=halt`
        // -- as the run's own watch does, never by an ask's time waited
        // out. Technique: the log says the kernel's halt while an answer is
        // waited for, with a patience the test would not see end. Oracle:
        // the error names the halt, and the wait ended before the patience.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-line-halted-")
            .tempdir()
            .expect("a directory of the test's own");
        let (line, serial) = keeper_in(
            temporary.path(),
            "[ 1.0] booted\n[ 9.0] reboot: System halted\n",
        );
        let started = Instant::now();
        let halted = line
            .until("an answer", Timeout::Answer.duration(), |_| false)
            .expect_err("halted");
        assert!(started.elapsed() < Timeout::Answer.duration());
        assert_eq!(
            atomos_error::said(halted.as_ref()),
            format!(
                "keeper halted before an answer\nit said last:\n  [ 1.0] booted\n  [ 9.0] reboot: \
                 System halted\nall it said is in {}",
                serial.display()
            )
        );
        // What it waited for, said before the halt, is enough all the same.
        assert!(
            line.until("its boot", Timeout::Answer.duration(), |said| said
                .contains("booted"))
                .is_ok()
        );
    }

    #[test]
    fn the_rounds_the_pulls_serve_are_waited_for_within_a_round_s_time() {
        // Partition of the machines beside the hub that it pulls (pullasks
        // fix 1, the coordinator's ruling): none, each said its summary,
        // one that did not within the time, one that halted. Oracle: the
        // wait's end, and which machine an error names.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-line-served-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let (line, _) = keeper_in(at, "[ 1.0] booted\n");
        line.served(std::time::Duration::ZERO).expect("none beside");
        let beside = |name: &str, said: &str| {
            let serial = at.join(format!("{name}.serial.log"));
            std::fs::write(&serial, said).expect("written");
            (name.to_owned(), serial)
        };
        let files = beside(
            "files",
            "[ 50.0] atomos-testd[9]: TESTD summary 9 answered, 0 failed\n",
        );
        let desk = beside("desk", "[ 20.0] atomos-testd[9]: TESTD ok a:b [x]\n");
        line.pulls(vec![files.clone()]);
        line.served(Timeout::Answer.duration())
            .expect("said its round");
        line.pulls(vec![files.clone(), desk.clone()]);
        let unsaid = line
            .served(std::time::Duration::ZERO)
            .expect_err("desk did not say it");
        let unsaid = atomos_error::said(unsaid.as_ref());
        assert!(
            unsaid.starts_with(
                "desk did not get as far as the summary of its round, pulled by keeper \
                 meanwhile in "
            ) && unsaid.ends_with(&format!("all it said is in {}", desk.1.display()))
                && !unsaid.contains("\nand "),
            "{unsaid}"
        );
        let halted = beside("router", "[ 5.0] reboot: System halted\n");
        line.pulls(vec![desk, halted]);
        let started = Instant::now();
        let ended = line
            .served(Timeout::Answer.duration())
            .expect_err("router halted");
        assert!(started.elapsed() < Timeout::Answer.duration());
        assert!(
            atomos_error::said(ended.as_ref()).starts_with(
                "router halted before the summary of its round, pulled by keeper meanwhile"
            ),
            "{ended:?}"
        );
        // Two that did not say it, each named.
        let other = beside("other", "");
        let (line, _) = keeper_in(at, "");
        line.pulls(vec![beside("desk", ""), other]);
        let both = atomos_error::said(
            line.served(std::time::Duration::ZERO)
                .expect_err("neither said it")
                .as_ref(),
        );
        assert!(
            both.starts_with("desk did not get as far")
                && both.contains("\nand other did not get as far"),
            "{both}"
        );
    }

    #[test]
    fn a_line_is_taken_up_as_its_machine_starts_where_it_has_one_and_a_port() {
        // Partition of a machine started: no line, a line and no port for
        // it, a line and its port, and a run's directory that cannot be
        // opened. Oracle: the line taken up -- the same line, saying what
        // the machine says -- or none, and the directory said.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-line-taken-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("keeper.serial.log");
        std::fs::write(&serial, "[ 1.0] booted\n").expect("written");
        let port = atomos_qemu::machine::Port {
            name: "de.ts13.atomos.testd".to_owned(),
            socket: at.join("keeper.asked.sock"),
        };
        let line = Arc::new(super::DaemonLine::default());
        let taken = |asked, port, directory: &std::path::Path| {
            super::DaemonLine::taken_by(
                asked,
                ("keeper", super::Clock::Real),
                (directory, port),
                &serial,
            )
        };
        assert!(taken(None, Some(&port), at).expect("no line").is_none());
        assert!(taken(Some(&line), None, at).expect("no port").is_none());
        assert_eq!(line.said(), "");
        let up = taken(Some(&line), Some(&port), at)
            .expect("taken up")
            .expect("a line");
        assert!(Arc::ptr_eq(&up, &line));
        assert_eq!(line.said(), "[ 1.0] booted\n");
        let gone = at.join("gone");
        let refused = taken(Some(&line), Some(&port), &gone).expect_err("no directory");
        assert!(
            atomos_error::said(refused.as_ref())
                .starts_with(&format!("opening {}", gone.display())),
            "{refused:?}"
        );
    }
}
