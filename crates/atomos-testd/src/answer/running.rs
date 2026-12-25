// SPDX-License-Identifier: Apache-2.0

//! Running a program a claim asks: how long it is given, what it printed
//! and what it complained of beside it, and a program kept running to be
//! talked to; and `date`, asked of a zone.

use std::process::Command;

use atomos_error::said;

/// How long a command a claim runs may take.
///
/// Every claim's command answers in well under a second on a machine that
/// works; one that has not answered in this long is a question that will not
/// be answered, and waiting on it would leave every claim after it unasked and
/// the run without the summary a harness waits for.
pub(crate) const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

/// What a command printed, and what it complained of beside it.
///
/// Kept apart, because a claim about its answer is asked of what it printed:
/// an error names the thing it could not find -- `no such connection profile
/// office` -- and a needle of `office` found there passed a claim about a
/// profile that was not there. What it complained of is what a failure says.
pub(super) fn output_of(argv: &[&str]) -> Result<Ran, String> {
    output_within(argv, patience_of(argv))
}

/// How long `argv` is given: [`PATIENCE`] -- or, where it runs what it runs
/// under a `timeout` of its own, as an operator's test does for as long as
/// the test says (Q-186, up to ten minutes), that and ten seconds more, for
/// `timeout` to end it and say so.
pub(crate) fn patience_of(argv: &[&str]) -> std::time::Duration {
    argv.windows(2)
        .find_map(|pair| {
            (pair[0] == "timeout")
                .then(|| pair[1].parse::<u64>().ok())
                .flatten()
        })
        .map_or(PATIENCE, |seconds| {
            PATIENCE.max(std::time::Duration::from_secs(seconds + 10))
        })
}

/// A program that runs until it is dropped: what the prober keeps going while
/// it asks -- the DHCP server of a network the machine joins, the listeners a
/// probe reaches -- and a program the daemon talks to ([`talk_to`]).
#[derive(Debug)]
pub(crate) struct Running(std::process::Child);

/// How often [`Running::waited`] looks whether its program has ended: a
/// tenth of a millisecond, below what a cold start is told apart by.
const ENDING_LOOKED_FOR: std::time::Duration = std::time::Duration::from_micros(100);

impl Running {
    /// Its process's id: whether it is still there is the kernel's to say.
    pub(crate) fn id(&self) -> u32 {
        self.0.id()
    }

    /// Its standard input, where [`talk_to`] gave it one that is not taken
    /// yet.
    pub(crate) fn input(&mut self) -> Option<impl std::io::Write + Send + 'static> {
        self.0.stdin.take()
    }

    /// Its standard output, the same.
    pub(crate) fn output(&mut self) -> Option<impl std::io::Read + Send + 'static> {
        self.0.stdout.take()
    }

    /// Its standard error, the same: what it complained of, read once it
    /// ended, since nothing empties it before.
    pub(crate) fn errors(&mut self) -> Option<impl std::io::Read + Send + 'static> {
        self.0.stderr.take()
    }

    /// Waited for until it ends by itself, `patience` at most: how it
    /// ended, as the kernel says it, or none where it has not ended by
    /// then -- it is killed and reaped as it is dropped. A program whose
    /// end the kernel cannot say is waited for as one that has not ended.
    /// What a program started to be timed is asked; the time is known to
    /// within [`ENDING_LOOKED_FOR`].
    #[expect(
        clippy::disallowed_methods,
        reason = "the daemon's own child, a program a claim times, looked at and reaped by the daemon in the image -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
    )]
    pub(crate) fn waited(
        mut self,
        patience: std::time::Duration,
    ) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + patience;
        loop {
            if let Ok(Some(status)) = self.0.try_wait() {
                return Some(status);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the program's end every ENDING_LOOKED_FOR within its patience; the event would be its pidfd turning readable (pidfd_open(2), poll(2) bounded by the patience)"
            )]
            std::thread::sleep(ENDING_LOOKED_FOR);
        }
    }

    /// How it ended, said, where it has: none while it runs.
    #[expect(
        clippy::disallowed_methods,
        reason = "the daemon's own child, a program a claim times, looked at and reaped by the daemon in the image -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
    )]
    pub(crate) fn ended(&mut self) -> Option<String> {
        self.0
            .try_wait()
            .ok()
            .flatten()
            .map(|status| status.to_string())
    }
}

impl Drop for Running {
    #[expect(
        clippy::disallowed_methods,
        reason = "the daemon's own child, a program a claim times, looked at and reaped by the daemon in the image -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
    )]
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start `argv`, which runs until what is answered is dropped. Nothing it
/// says is read: a program kept running is asked through what it serves.
pub(crate) fn start(argv: &[&str]) -> Result<Running, String> {
    started(argv, std::process::Stdio::null)
}

/// Start `argv` to be talked to, a line at a time: its standard input,
/// output and error piped to the daemon ([`Running::input`],
/// [`Running::output`], [`Running::errors`]). It runs until what is
/// answered is dropped.
pub(crate) fn talk_to(argv: &[&str]) -> Result<Running, String> {
    started(argv, std::process::Stdio::piped)
}

/// `argv` started, its standard input, output and error each `pipe`.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
fn started(argv: &[&str], pipe: fn() -> std::process::Stdio) -> Result<Running, String> {
    let (program, arguments) = argv.split_first().ok_or("nothing to start")?;
    Command::new(program)
        .args(arguments)
        .stdin(pipe())
        .stdout(pipe())
        .stderr(pipe())
        .spawn()
        .map(Running)
        .map_err(|error| format!("{program} could not be started: {}", said(&error)))
}

/// What a command did: whether it worked, how it ended, and what it said.
#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) worked: bool,
    pub(super) status: String,
    /// What it printed: what a claim about its output is asked of.
    pub(crate) printed: String,
    /// That, and what it complained of: what a failure says.
    pub(crate) said: String,
    /// Whether it read all it was asked: not where a journal read left a
    /// file out in each of its reads ([`crate::journal::read_whole`]), so
    /// that what it did not print says nothing.
    pub(crate) whole: bool,
}

impl Ran {
    /// How it ended, as the standard library says it: `exit status: 1`.
    pub(crate) fn status(&self) -> &str {
        &self.status
    }

    /// What it complained of: its standard error, after what it printed.
    pub(crate) fn complained(&self) -> &str {
        self.said.get(self.printed.len()..).unwrap_or_default()
    }
}

/// [`output_of`], with how long it may take as an argument, so that a test
/// of the limit does not wait a minute -- every command the daemon runs, run
/// so: a journal read among them is read whole where it can be
/// ([`crate::journal::read_whole`]).
pub(crate) fn output_within(argv: &[&str], patience: std::time::Duration) -> Result<Ran, String> {
    crate::journal::read_whole(argv, patience, crate::journal::PAUSE)
}

/// `argv` run once, within `patience`: how it ended, and what it said.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
pub(crate) fn ran_once(argv: &[&str], patience: std::time::Duration) -> Result<Ran, String> {
    use std::io::Read as _;
    use std::process::Stdio;

    let (program, arguments) = argv
        .split_first()
        .ok_or("a command with no program in it")?;
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program} could not be run: {}", said(&error)))?;

    // Read while it runs: a program that fills a pipe nobody empties waits
    // for ever, and so would this.
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut said = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut said);
            }
            said
        })
    };
    let out = drain(child.stdout.take().map(|pipe| Box::new(pipe) as Box<_>));
    let stderr = drain(child.stderr.take().map(|pipe| Box::new(pipe) as Box<_>));

    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            break status;
        }
        if started.elapsed() > patience {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{} did not answer within {} seconds",
                argv.join(" "),
                patience.as_secs()
            ));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the program's end, every 10 ms within its patience; the event \
                      would be its pidfd turning readable (pidfd_open(2), poll(2) bounded by the \
                      patience)"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
    };

    let printed = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
    let mut said = printed.clone();
    said.push_str(&String::from_utf8_lossy(&stderr.join().unwrap_or_default()));
    Ok(Ran {
        worked: status.success(),
        status: status.to_string(),
        printed,
        said,
        whole: true,
    })
}

/// `date` asked for the offset and the abbreviation of the zone `zone`
/// names, or of the machine's own: `TZ` taken out of its environment, so
/// that `/etc/localtime` answers whatever zone this program was started in
/// -- a `TZ` of the caller's was taken for the machine's, and the claim
/// failed in a test run under another zone (the flake hunt, 2026-12-21).
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
pub(super) fn dated(zone: Option<&str>) -> Command {
    // Seconds are deliberately absent: the two runs are not simultaneous.
    let mut date = Command::new("date");
    date.arg("+%z %Z");
    match zone {
        Some(zone) => date.env("TZ", zone),
        None => date.env_remove("TZ"),
    };
    date
}

/// What `date` says of the zone `zone` names, or of the machine's own
/// ([`dated`]): run to its end in this module, the daemon's one way to
/// start a program.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, run to its end as the daemon's one way to start a program runs it: the machine's own `date`, which ends at once"
)]
pub(super) fn date_of(zone: Option<&str>) -> Result<std::process::Output, std::io::Error> {
    dated(zone).output()
}
