// SPDX-License-Identifier: Apache-2.0

//! The daemon's side of the stopped runs: the process told what to run,
//! stopped and continued as it runs, each stop looked at where it fell,
//! and what it says read -- every wait bounded by one deadline. The
//! process itself is reached through [`Child`], whose every method is one
//! call to the kernel and decides nothing.

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::{MANY, ONES, STOPPED, Said, Stopped};

/// How long after the process says a run of many begins it is stopped:
/// time enough to have made its call, short of the call's end.
const BEGUN: Duration = Duration::from_millis(5);

/// How long the daemon lets the process run between a continue and its
/// next stop, while it makes runs of one.
const PACE: Duration = Duration::from_millis(1);

/// The fewest stops that must fall into runs of one for their never being
/// cut short to say anything: rounds of them are asked until as many did.
pub(crate) const FEWEST_STOPS: u32 = 10;

/// How long the daemon waits for the process, all its runs together.
pub(crate) const WITHIN: Duration = Duration::from_secs(30);

/// The number of the `bpf` call, as `/proc/<pid>/syscall` says it on
/// x86-64, the one architecture atomos builds for
/// (`arch/x86/entry/syscalls/syscall_64.tbl`).
const BPF: i64 = 321;

/// The `bpf` command that runs a program on a frame, its first argument
/// (`BPF_PROG_TEST_RUN`, `include/uapi/linux/bpf.h`).
const BPF_PROG_TEST_RUN: u64 = 10;

/// What the daemon sends the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signal {
    /// `SIGSTOP`.
    Stop,
    /// `SIGCONT`.
    Continue,
}

/// What became of a process sent `SIGSTOP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// It stopped.
    Stopped,
    /// It ended instead.
    Ended,
    /// Neither, by the time it was waited for.
    Running,
}

/// A child's stops and its end as the kernel tells them to its parent
/// (`waitid(2)` with `WSTOPPED`, `WEXITED` and `WNOWAIT`), on a thread of
/// their own, so that a wait for one is bounded: the thread waits on the
/// kernel each time it is asked, and the asker waits on the thread's answer
/// until its deadline. Each is left to be waited for again -- the end
/// above all, which the child's own reaper takes. The thread ends with the
/// child, or once this is dropped and it is asked nothing more.
pub(crate) struct Stops {
    ask: std::sync::mpsc::Sender<()>,
    told: Receiver<Result<Option<atomos_syscall_process::process::Signal>, String>>,
}

impl Stops {
    /// The stops of the child `pidfd` names -- one of this process's, not
    /// yet reaped -- waited for from now on. The daemon installs no signal
    /// handler, so that no wait of the kernel's is interrupted (`EINTR`).
    pub(crate) fn of(pidfd: std::os::fd::OwnedFd) -> Self {
        let (ask, asked) = std::sync::mpsc::channel::<()>();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while asked.recv().is_ok() {
                let waited = waited(atomos_syscall::process::waitid_pidfd_stopped(&pidfd));
                let ended = !matches!(waited, Ok(Some(_)));
                if tell.send(waited).is_err() || ended {
                    break;
                }
            }
        });
        Self { ask, told }
    }

    /// What became of the child, sent `SIGSTOP`, by `by`. One found
    /// running leaves the thread's wait standing, whose answer is then the
    /// next asking's: no caller asks again, a run whose process did not
    /// stop ending the asking (`Asking::stop_and_continue`).
    ///
    /// # Errors
    ///
    /// Why the kernel did not wait for it.
    pub(crate) fn by(&self, by: Instant) -> Result<Stop, String> {
        if self.ask.send(()).is_err() {
            return Ok(Stop::Ended);
        }
        match self
            .told
            .recv_timeout(by.saturating_duration_since(Instant::now()))
        {
            Ok(Ok(Some(_))) => Ok(Stop::Stopped),
            Ok(Ok(None)) | Err(RecvTimeoutError::Disconnected) => Ok(Stop::Ended),
            Ok(Err(why)) => Err(why),
            Err(RecvTimeoutError::Timeout) => Ok(Stop::Running),
        }
    }
}

/// What a wait for a child's stop answered, as [`Stops`] tells it: the
/// signal that stopped it, none for its end, or why the kernel did not wait.
fn waited(
    answered: Result<
        Option<atomos_syscall_process::process::Signal>,
        atomos_syscall_process::Errno,
    >,
) -> Result<Option<atomos_syscall_process::process::Signal>, String> {
    answered.map_err(crate::answer::failed(
        "the runs' process's stop was not waited for",
    ))
}

/// The process the runs are made in, as the daemon reaches it: each a
/// call to the kernel, nothing decided.
pub(crate) trait Child {
    /// `command` written on its standard input, a line.
    ///
    /// # Errors
    ///
    /// Why it could not be: its standard input is closed.
    fn tell(&mut self, command: &str) -> Result<(), String>;

    /// `signal` sent to it.
    ///
    /// # Errors
    ///
    /// Why the kernel did not send it.
    fn signal(&mut self, signal: Signal) -> Result<(), String>;

    /// What became of it, sent `SIGSTOP`, by `by`: stopped, ended, or
    /// neither yet.
    ///
    /// # Errors
    ///
    /// Why it was not waited for.
    fn stopped(&mut self, by: Instant) -> Result<Stop, String>;

    /// What `/proc/<pid>/<file>` says of it.
    ///
    /// # Errors
    ///
    /// Why it was not read.
    fn proc(&mut self, file: &str) -> Result<String, String>;

    /// How it ended, and what it complained of on its standard error,
    /// where it has ended: none while it runs.
    fn ended(&mut self) -> Option<(String, String)>;
}

/// The process asked: what reaches it, what it says -- each line read by
/// a thread of the caller's -- and when the asking must have ended.
struct Asking<'a> {
    child: &'a mut dyn Child,
    says: Receiver<Result<String, String>>,
    by: Instant,
    within: Duration,
}

impl Asking<'_> {
    /// `command` told it; where it could not be, why the process said it
    /// ended, if it said so before its standard output closed.
    fn tell(&mut self, command: &str) -> Result<(), String> {
        let Err(why) = self.child.tell(command) else {
            return Ok(());
        };
        while let Ok(Ok(line)) = self
            .says
            .recv_timeout(self.by.saturating_duration_since(Instant::now()))
        {
            if let Ok(Said::Failed(failed)) = Said::read(&line) {
                return Err(failed);
            }
        }
        Err(format!("{}: {why}", self.ended()))
    }

    /// The next line it says, waited for until `by`: none where it said
    /// none by then.
    fn said(&mut self, by: Instant) -> Result<Option<String>, String> {
        match self
            .says
            .recv_timeout(by.saturating_duration_since(Instant::now()))
        {
            Ok(line) => line.map(Some),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(self.ended()),
        }
    }

    /// The next line it says, by the deadline, as `wanted` takes it.
    fn next<T>(&mut self, wanted: impl Fn(Said) -> Option<T>) -> Result<T, String> {
        let line = self
            .said(self.by)?
            .ok_or_else(|| format!("the runs' process said nothing within {:?}", self.within))?;
        match Said::read(&line)? {
            Said::Failed(why) => Err(why),
            said => wanted(said).ok_or_else(|| unwanted(&line)),
        }
    }

    /// How it ended, said; or that it closed its standard output.
    fn ended(&mut self) -> String {
        match self.child.ended() {
            Some((how, complained)) if complained.trim().is_empty() => {
                format!("the runs' process ended: {how}")
            }
            Some((how, complained)) => {
                format!("the runs' process ended: {how}: {}", complained.trim())
            }
            None => "the runs' process closed its standard output".to_owned(),
        }
    }

    /// It stopped, waited for until it is, looked at where it stopped, and
    /// continued: whether the stop fell into a run, the `bpf` call that
    /// runs the program on a frame.
    fn stop_and_continue(&mut self) -> Result<bool, String> {
        self.child.signal(Signal::Stop)?;
        match self.child.stopped(self.by)? {
            Stop::Stopped => {}
            Stop::Ended => return Err(self.ended()),
            Stop::Running => {
                return Err(format!(
                    "the runs' process, sent SIGSTOP, had not stopped within {:?}",
                    self.within
                ));
            }
        }
        let landed = in_a_run(&self.child.proc("syscall")?)?;
        self.child.signal(Signal::Continue)?;
        Ok(landed)
    }
}

/// Runs of many, then rounds of runs of one, made by the process `child`
/// -- whose lines `says` brings -- while the daemon stops and continues
/// it, all of them `within`.
///
/// # Errors
///
/// Why they could not be made, what the process said instead, or that too
/// few stops fell into runs by then.
pub(crate) fn asked(
    child: &mut dyn Child,
    says: Receiver<Result<String, String>>,
    within: Duration,
) -> Result<Stopped, String> {
    let mut asking = Asking {
        child,
        says,
        by: Instant::now() + within,
        within,
    };
    let mut stopped = Stopped::default();
    loop {
        asking.tell(MANY)?;
        asking.next(|said| (said == Said::Running).then_some(()))?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the process let BEGUN into the run of many it said began, so that the stop \
                      falls inside its bpf call: nothing says that the call was entered"
        )]
        std::thread::sleep(BEGUN);
        let landed = asking.stop_and_continue()?;
        let ran = asking.next(|said| match said {
            Said::Ran(verdict, interruptions) => Some((verdict, interruptions)),
            _ => None,
        })?;
        stopped.rounds += 1;
        if landed {
            stopped.many = ran;
            break;
        }
        if Instant::now() >= asking.by {
            return Err(format!(
                "no stop fell into a run of {STOPPED} in {} rounds within {within:?}",
                stopped.rounds
            ));
        }
    }
    while stopped.stops.0 < FEWEST_STOPS {
        asking.tell(ONES)?;
        asking.next(|said| (said == Said::Running).then_some(()))?;
        loop {
            if let Some(line) = asking.said(Instant::now())? {
                match Said::read(&line)? {
                    Said::Ones(made, interruptions, verdicts) => {
                        stopped.ones += made;
                        stopped.ones_interrupted += interruptions;
                        stopped.ones_verdicts.extend(verdicts);
                        break;
                    }
                    Said::Failed(why) => return Err(why),
                    Said::Running | Said::Ran(..) => return Err(unwanted(&line)),
                }
            }
            if Instant::now() >= asking.by {
                return Err(format!("the runs of one did not end within {within:?}"));
            }
            let landed = asking.stop_and_continue()?;
            stopped.stops.0 += u32::from(landed);
            stopped.stops.1 += 1;
            #[expect(
                clippy::disallowed_methods,
                reason = "the process let run PACE between a continue and the next stop, so that \
                          the stops fall at varied points of its runs of one: the pace is the \
                          probe's own, no wait for anything"
            )]
            std::thread::sleep(PACE);
        }
        if stopped.stops.0 < FEWEST_STOPS && Instant::now() >= asking.by {
            return Err(format!(
                "{} of {} stops fell into runs of one within {within:?}, fewer than the \
                 {FEWEST_STOPS} that say they are never cut short",
                stopped.stops.0, stopped.stops.1
            ));
        }
    }
    Ok(stopped)
}

/// A line the process said out of turn.
fn unwanted(line: &str) -> String {
    format!("the runs' process said {line:?} out of turn")
}

/// Whether a stopped process stopped in a run: `/proc/<pid>/syscall` names
/// the `bpf` call, and its first argument the command that runs a program
/// on a frame. A process stopped from the code of its own says `-1` there;
/// one stopped on its way out of a call, the call's number and arguments.
///
/// # Errors
///
/// The text, where it says neither.
fn in_a_run(syscall: &str) -> Result<bool, String> {
    let unread = || format!("/proc/<pid>/syscall of the runs' process said {syscall:?}");
    let mut words = syscall.split_whitespace();
    let number: i64 = words
        .next()
        .and_then(|word| word.parse().ok())
        .ok_or_else(unread)?;
    if number != BPF {
        return Ok(false);
    }
    let command = words
        .next()
        .and_then(|word| word.strip_prefix("0x"))
        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        .ok_or_else(unread)?;
    Ok(command == BPF_PROG_TEST_RUN)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, VecDeque};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Duration;

    use super::{Child, FEWEST_STOPS, Signal, Stop, Stops, WITHIN, asked, in_a_run};
    use crate::ingress::PASS;
    use crate::ingress::stopped::{MANY, ONES};

    /// What a process says, as the daemon reads it.
    type Lines = Receiver<Result<String, String>>;

    /// `/proc/<pid>/syscall` of a process stopped in a run.
    const IN_A_RUN: &str = "321 0xa 0x7ffc1c2a0e40 0x50 0x0 0x0 0x0 0x7ffc1c2a0e28 0x7f0e8c71c6dd";
    /// And of one stopped reading what it is told.
    const READING: &str = "0 0x0 0x55d6 0x2000 0x0 0x0 0x0 0x7ffc 0x7f0e";
    /// And of one stopped from its own code.
    const OWN_CODE: &str = "-1 0x7ffc1c2a0e28 0x55d6c0a1b2c3";

    /// A stand-in process. Where it has `says`, it answers what it is told
    /// as the process does: a run of many at once, `many`'s next line or
    /// `ran 2 1`; a round of runs of one once it was stopped and continued
    /// `ones_after` times, at once where that is none. Without, the test has said its lines for it.
    /// What becomes of each stop, in turn -- stopped where none is left --,
    /// where it stopped, whether it takes what it is told and each signal,
    /// how it ended, and what it was told and sent, a wait for its stop
    /// counted in `sent` as the stop it waits for.
    struct Stand {
        says: Option<Sender<Result<String, String>>>,
        many: VecDeque<&'static str>,
        ones_after: u32,
        continued: Option<u32>,
        stops: VecDeque<Result<Stop, String>>,
        waited: Vec<usize>,
        syscalls: VecDeque<Result<String, String>>,
        deaf: bool,
        refused: Option<Signal>,
        ended: Option<(String, String)>,
        told: Vec<String>,
        sent: Vec<Signal>,
    }

    impl Stand {
        /// Stopped at once each time, in a run each time; saying nothing.
        fn new() -> Self {
            Self {
                says: None,
                many: VecDeque::new(),
                ones_after: 0,
                continued: None,
                stops: VecDeque::new(),
                waited: Vec::new(),
                syscalls: VecDeque::new(),
                deaf: false,
                refused: None,
                ended: None,
                told: Vec::new(),
                sent: Vec::new(),
            }
        }

        /// Answering, each round of runs of one after `ones_after` stops;
        /// and what it says.
        fn answering(ones_after: u32) -> (Self, Lines) {
            let (says, said) = channel();
            let stand = Self {
                says: Some(says),
                ones_after,
                ..Self::new()
            };
            (stand, said)
        }

        fn say(&self, line: &str) {
            if let Some(says) = &self.says {
                says.send(Ok(line.to_owned())).expect("said");
            }
        }
    }

    impl Child for Stand {
        fn tell(&mut self, command: &str) -> Result<(), String> {
            if self.deaf {
                return Err("Broken pipe (os error 32)".to_owned());
            }
            self.told.push(command.to_owned());
            self.say("running");
            if command == MANY {
                let ran = self.many.pop_front().unwrap_or("ran 2 1");
                self.say(ran);
            } else if self.ones_after == 0 {
                self.say("ones 900 0 2");
            } else {
                self.continued = Some(0);
            }
            Ok(())
        }

        fn signal(&mut self, signal: Signal) -> Result<(), String> {
            if self.refused == Some(signal) {
                return Err("No such process (os error 3)".to_owned());
            }
            self.sent.push(signal);
            if signal == Signal::Continue
                && let Some(continued) = self.continued.as_mut()
            {
                *continued += 1;
                if *continued == self.ones_after {
                    self.continued = None;
                    self.say("ones 900 0 2");
                }
            }
            Ok(())
        }

        fn stopped(&mut self, _by: std::time::Instant) -> Result<Stop, String> {
            self.waited.push(self.sent.len());
            self.stops.pop_front().unwrap_or(Ok(Stop::Stopped))
        }

        fn proc(&mut self, file: &str) -> Result<String, String> {
            assert_eq!(file, "syscall", "only where it stopped is read");
            self.syscalls
                .pop_front()
                .unwrap_or_else(|| Ok(IN_A_RUN.to_owned()))
        }

        fn ended(&mut self) -> Option<(String, String)> {
            self.ended.clone()
        }
    }

    /// `lines` said before the process is asked; the sender handed back,
    /// which ends them when it is dropped.
    fn saying(lines: &[&str]) -> (Sender<Result<String, String>>, Lines) {
        let (says, said) = channel();
        for line in lines {
            says.send(Ok((*line).to_owned())).expect("sent");
        }
        (says, said)
    }

    /// `child` asked, its lines `lines`, ended where the test ends them.
    fn ended_asking(child: &mut Stand, lines: &[&str], within: Duration) -> String {
        let (says, said) = saying(lines);
        drop(says);
        asked(child, said, within).expect_err("a failure")
    }

    #[test]
    fn rounds_of_runs_of_one_are_asked_until_enough_stops_fell_into_them() {
        let (mut child, said) = Stand::answering(4);
        let stopped = asked(&mut child, said, WITHIN).expect("asked");
        assert_eq!((stopped.rounds, stopped.many), (1, (PASS, 1)));
        // Three rounds of four stops each: the first round that reaches ten.
        assert_eq!(child.told, [MANY, ONES, ONES, ONES]);
        assert_eq!(stopped.stops, (12, 12));
        assert_eq!(stopped.ones, 2_700);
        assert_eq!(
            (stopped.ones_interrupted, stopped.ones_verdicts),
            (0, BTreeSet::from([PASS]))
        );
        // Each stop continued: one into the run of many, twelve into ones.
        assert_eq!(
            child.sent,
            [Signal::Stop, Signal::Continue].repeat(13),
            "{:?}",
            child.sent
        );
    }

    #[test]
    fn only_stops_that_fell_into_a_run_count() {
        // The first run of many was stopped reading, the second from its
        // own code, the third in its run; the first stop of the runs of
        // one reading again.
        let (mut child, said) = Stand::answering(4);
        child.many = VecDeque::from(["ran 2 0", "ran 2 0"]);
        child.syscalls = [READING, OWN_CODE, IN_A_RUN, READING]
            .into_iter()
            .map(|text| Ok(text.to_owned()))
            .collect();
        let stopped = asked(&mut child, said, WITHIN).expect("asked");
        assert_eq!((stopped.rounds, stopped.many), (3, (PASS, 1)));
        assert_eq!(child.told, [MANY, MANY, MANY, ONES, ONES, ONES]);
        assert_eq!(stopped.stops, (11, 12));
    }

    #[test]
    fn a_process_is_continued_only_once_its_stop_is_told() {
        let (mut child, said) = Stand::answering(FEWEST_STOPS);
        let stopped = asked(&mut child, said, WITHIN).expect("asked");
        assert_eq!(stopped.stops, (FEWEST_STOPS, FEWEST_STOPS));
        // Each stop waited for right after it was sent, and before the
        // continue that follows it.
        assert_eq!(child.waited.len() * 2, child.sent.len());
        for sent in &child.waited {
            assert_eq!(child.sent[sent - 1], Signal::Stop, "{:?}", child.sent);
            assert_eq!(child.sent.get(*sent), Some(&Signal::Continue));
        }
    }

    #[test]
    fn a_process_that_ends_is_unreadable_or_is_not_stopped_is_said_so() {
        let mut gone = Stand::new();
        gone.stops = VecDeque::from([Ok(Stop::Ended)]);
        gone.ended = Some(("signal: 9 (SIGKILL)".to_owned(), String::new()));
        assert_eq!(
            ended_asking(&mut gone, &["running"], WITHIN),
            "the runs' process ended: signal: 9 (SIGKILL)"
        );
        let mut gone = Stand::new();
        gone.stops = VecDeque::from([Ok(Stop::Ended)]);
        gone.ended = Some((
            "exit status: 1".to_owned(),
            "xdp-stopped: /usr/lib/atomos/xdp/ingress.o: not there\n".to_owned(),
        ));
        assert_eq!(
            ended_asking(&mut gone, &["running"], WITHIN),
            "the runs' process ended: exit status: 1: xdp-stopped: \
             /usr/lib/atomos/xdp/ingress.o: not there"
        );
        let unwaited =
            "the runs' process's stop was not waited for: No child processes (os error 10)";
        for (stop, syscall, why) in [
            (Err(unwaited), Ok(IN_A_RUN), unwaited),
            (
                Ok(Stop::Stopped),
                Err("/proc/812/syscall: Permission denied"),
                "/proc/812/syscall: Permission denied",
            ),
            (
                Ok(Stop::Stopped),
                Ok("running"),
                "/proc/<pid>/syscall of the runs' process said \"running\"",
            ),
            (
                Ok(Stop::Stopped),
                Ok("321 10"),
                "/proc/<pid>/syscall of the runs' process said \"321 10\"",
            ),
        ] {
            let mut unread = Stand::new();
            unread.stops = VecDeque::from([stop.map_err(str::to_owned)]);
            unread.syscalls = VecDeque::from([syscall.map(str::to_owned).map_err(str::to_owned)]);
            assert_eq!(ended_asking(&mut unread, &["running"], WITHIN), why);
        }
        for refused in [Signal::Stop, Signal::Continue] {
            let mut unsent = Stand::new();
            unsent.refused = Some(refused);
            assert_eq!(
                ended_asking(&mut unsent, &["running"], WITHIN),
                "No such process (os error 3)"
            );
        }
        // Not stopped by the deadline.
        let mut running = Stand::new();
        running.stops = VecDeque::from([Ok(Stop::Running)]);
        assert_eq!(
            ended_asking(&mut running, &["running"], Duration::ZERO),
            "the runs' process, sent SIGSTOP, had not stopped within 0ns"
        );
    }

    /// A process that is no child of this one is no stop's to wait for:
    /// the kernel's refusal is said, and the wait ends.
    #[test]
    fn a_process_that_is_no_child_is_said_unwaited() {
        let myself = atomos_syscall::process::pidfd_open(
            atomos_syscall::process::getpid().expect("this process"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("its pidfd");
        let stops = Stops::of(myself);
        let bound = atomos_testkit::timeout::Timeout::Answer.duration();
        assert_eq!(
            stops.by(std::time::Instant::now() + bound),
            Err(
                "the runs' process's stop was not waited for: No child processes (os error 10)"
                    .to_owned()
            )
        );
        assert_eq!(stops.by(std::time::Instant::now() + bound), Ok(Stop::Ended));
    }

    /// State transition, oracle `waitid(2)`: a child sent `SIGSTOP` is told
    /// stopped as soon as it stops, long before the bound, and left to be
    /// told again; continued, it is told running at the bound; ended, it
    /// is told ended, and its end is left to its reaper.
    #[test]
    fn a_child_s_stop_and_its_end_are_told_by_the_kernel_within_a_bound() {
        use std::time::Instant;

        use atomos_syscall_process::process::{Pid, Signal as Sent, kill_process};
        use atomos_testkit::timeout::Timeout;

        let mut child = atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("an ID");
        let pidfd =
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
                .expect("its pidfd");
        let stops = Stops::of(pidfd);
        let bound = Timeout::Answer.duration();
        kill_process(pid, Sent::STOP).expect("stopped");
        let began = Instant::now();
        assert_eq!(stops.by(began + bound), Ok(Stop::Stopped));
        assert!(began.elapsed() < bound, "woken by the stop");
        assert_eq!(
            stops.by(Instant::now() + bound),
            Ok(Stop::Stopped),
            "told again"
        );
        kill_process(pid, Sent::CONT).expect("continued");
        let short = Duration::from_millis(50);
        let began = Instant::now();
        assert_eq!(stops.by(began + short), Ok(Stop::Running));
        assert!(began.elapsed() >= short, "{:?}", began.elapsed());
        kill_process(pid, Sent::KILL).expect("killed");
        assert_eq!(stops.by(Instant::now() + bound), Ok(Stop::Ended));
        assert_eq!(stops.by(Instant::now() + bound), Ok(Stop::Ended));
        assert!(!child.wait().expect("reaped by its reaper").success());
    }

    #[test]
    fn a_process_that_cannot_be_told_says_why_it_ended_where_it_did() {
        let mut deaf = Stand::new();
        deaf.deaf = true;
        assert_eq!(
            ended_asking(
                &mut deaf,
                &["running", "failed /usr/lib/atomos/xdp/ingress.o: not there"],
                WITHIN
            ),
            "/usr/lib/atomos/xdp/ingress.o: not there"
        );
        deaf.ended = Some(("exit status: 1".to_owned(), String::new()));
        assert_eq!(
            ended_asking(&mut deaf, &[], WITHIN),
            "the runs' process ended: exit status: 1: Broken pipe (os error 32)"
        );
    }

    #[test]
    fn a_process_that_fails_or_says_out_of_turn_is_said_so() {
        let failing = |lines: &[&str]| ended_asking(&mut Stand::new(), lines, WITHIN);
        assert_eq!(failing(&["running", "failed refused"]), "refused");
        assert_eq!(
            failing(&[
                "running",
                "ran 2 1",
                "running",
                "failed the kernel cut its run of the program short 5 times in a row"
            ]),
            "the kernel cut its run of the program short 5 times in a row"
        );
        for (lines, out_of_turn) in [
            (&["ran 2 1"][..], "ran 2 1"),
            (&["running", "running"], "running"),
            (&["running", "ran 2 1", "running", "ran 2 1"], "ran 2 1"),
            (&["running", "ran 2 1", "running", "running"], "running"),
        ] {
            assert_eq!(
                failing(lines),
                format!("the runs' process said {out_of_turn:?} out of turn")
            );
        }
        assert_eq!(
            failing(&["running", "ran 2 1", "running", "ones 1"]),
            "the runs' process said \"ones 1\""
        );
        assert_eq!(
            failing(&["running", "ran 2 1", "running"]),
            "the runs' process closed its standard output"
        );
        let (says, said) = channel();
        says.send(Err("Input/output error (os error 5)".to_owned()))
            .expect("sent");
        assert_eq!(
            asked(&mut Stand::new(), said, WITHIN),
            Err("Input/output error (os error 5)".to_owned())
        );
    }

    #[test]
    fn a_deadline_spent_ends_each_wait_and_says_which() {
        let (_says, said) = saying(&[]);
        assert_eq!(
            asked(&mut Stand::new(), said, Duration::ZERO),
            Err("the runs' process said nothing within 0ns".to_owned())
        );
        // No stop fell into the run of many.
        let mut child = Stand::new();
        child.syscalls = VecDeque::from([Ok(OWN_CODE.to_owned())]);
        let (_says, said) = saying(&["running", "ran 2 0"]);
        assert_eq!(
            asked(&mut child, said, Duration::ZERO),
            Err("no stop fell into a run of 1000000 in 1 rounds within 0ns".to_owned())
        );
        // The runs of one not ended.
        let (_says, said) = saying(&["running", "ran 2 1", "running"]);
        assert_eq!(
            asked(&mut Stand::new(), said, Duration::ZERO),
            Err("the runs of one did not end within 0ns".to_owned())
        );
        // A round ended with too few stops into it: none.
        let (mut child, said) = Stand::answering(0);
        assert_eq!(
            asked(&mut child, said, Duration::ZERO),
            Err(format!(
                "0 of 0 stops fell into runs of one within 0ns, fewer than the {FEWEST_STOPS} \
                 that say they are never cut short"
            ))
        );
    }

    #[test]
    fn where_a_process_stopped_is_read_off_its_syscall_file() {
        assert_eq!(in_a_run(IN_A_RUN), Ok(true));
        // The bpf call doing something else: a map's element updated.
        assert_eq!(
            in_a_run("321 0x2 0x7ffc 0x50 0x0 0x0 0x0 0x7ffc 0x7f0e"),
            Ok(false)
        );
        assert_eq!(in_a_run(READING), Ok(false));
        assert_eq!(in_a_run(OWN_CODE), Ok(false));
        assert_eq!(
            in_a_run(""),
            Err("/proc/<pid>/syscall of the runs' process said \"\"".to_owned())
        );
    }
}
