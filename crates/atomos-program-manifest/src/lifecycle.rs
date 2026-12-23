// SPDX-License-Identifier: Apache-2.0

//! How a program starts and ends: how its manager knows it is up, how it is
//! told to stop, and what follows its end.

/// How systemd decides a service has started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// It is up as soon as it is forked. The usual answer.
    Simple,
    /// As `Simple`, but up only once the program has been executed, so a
    /// failure to start is reported as one.
    Exec,
    /// It runs once and exits. Ordering waits for it.
    Oneshot,
    /// As `Oneshot`, and it stays active once it has exited
    /// (`RemainAfterExit`): what it set up -- its runtime directory among
    /// it -- lasts until the unit is stopped, and is gone with it.
    Standing,
    /// As `Standing`, and stopped once nothing that needs it runs
    /// (`StopWhenUnneeded=`): what it holds for another -- a backup's
    /// snapshots -- let go as soon as that one has ended, however it ended.
    Held,
    /// It tells systemd itself, over `sd_notify`.
    Notify,
    /// It is up once the program systemd started has handed itself to a
    /// child and exited (`Type=forking`): a daemon's own way of saying it is
    /// ready, for one with no other -- `ssh-agent`, which binds its socket
    /// before it forks, so that what is ordered after it finds the socket
    /// there.
    Forking,
}

/// How a service is told to stop.
///
/// A closed list, as everything else here is: how a program wants to be
/// stopped is the program's, and each way is decided once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// As systemd stops anything: `SIGTERM` to every process it has, and a
    /// minute and a half before the rest.
    AsAnything,
    /// As OpenSSH's `ssh-agent` stops: `SIGTERM`, which it answers by taking
    /// its socket away and exiting with status 2 -- the end of a stop that was
    /// asked for, said as one (`SuccessExitStatus=2`), never a failure.
    AsAnSshAgent,
    /// At once, by `SIGKILL` (`KillSignal=SIGKILL`): for the first process
    /// of a PID namespace of its own, which takes no signal it has no
    /// handler for but that one -- what a stop cuts short, a power cut
    /// could, and its next run tidies -- rather than after a minute and a
    /// half.
    AtOnce,
    /// Within seconds: `SIGTERM`, and `SIGKILL` to what is left five seconds
    /// after (`TimeoutStopSec=5s`), not a minute and a half. For a program
    /// that is the first of a PID namespace of its own
    /// ([`crate::Pids::Own`]) and may handle `SIGTERM` -- which then reaches it, as nothing else but
    /// `SIGKILL` does -- and whose stop stands between a screen and the next
    /// start: a kiosk's program, stopped with its compositor.
    WithinSeconds,
}

/// What happens when a service stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// Never. For something that is meant to run once.
    Never,
    /// Never, and never started a second time in a boot -- by its socket's
    /// next connection no more than by a restart: one start a boot
    /// (`StartLimitIntervalSec=infinity`, `StartLimitBurst=1`), which only
    /// an administrator lifts, by hand (`systemctl reset-failed`). For a
    /// service whose bounds live in its process and would be granted anew
    /// by another start -- the time service's steerer, which grants one
    /// step a boot, before the clock is set, and knows whether it did
    /// (decision 0207).
    OnceABoot,
    /// Whenever it stops, however it stopped.
    Always,
    /// Only when it failed.
    OnFailure,
    /// Only when it ended saying "again, later" ([`Backoff::status`]), after a
    /// wait that doubles from the first to the last: for a run that found
    /// the world not ready yet -- a network that came up late. Never for a
    /// failure of its own, which stays failed, and never past the run that
    /// says it no longer asks for one: the program counts its retries,
    /// systemd times them.
    Backing(Backoff),
    /// After every failure, for as long as it fails, after a wait that grows
    /// from the first to the last ([`Recovery`]) -- and never given up: no
    /// start limit (`StartLimitIntervalSec=0`). For a daemon a passing fault
    /// -- a packet that crashed it, a socket not there yet -- must not leave
    /// stopped for good, and whose every start is cheap: what the
    /// resilience research's G3 asks of a service that serves.
    Recovering(Recovery),
    /// Whenever it stops, however it stopped, after a wait that grows from
    /// the first to the last ([`Recovery`]) -- and never given up: no start
    /// limit (`StartLimitIntervalSec=0`). For what is to be on the screen
    /// whatever ended it -- a kiosk, which whoever walks past finds empty
    /// otherwise -- and whose crash loop must not take the processor. systemd
    /// counts the restarts for as long as the unit is not stopped, never
    /// from its last stable run: once it has ended `steps` times, every
    /// later end waits `last`, which is to be short.
    Persisting(Recovery),
}

/// The waits before each start of a [`Restart::Recovering`] service, as
/// [`Backoff`]'s grow (`RestartSec=`, `RestartSteps=`,
/// `RestartMaxDelaySec=`, systemd 254).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recovery {
    /// The wait before the first.
    pub first: &'static str,
    /// In how many steps the wait grows to `last`.
    pub steps: u32,
    /// The longest wait.
    pub last: &'static str,
}

/// How a service that asks to be started again is: the status it says so
/// with, and the waits before each start (`RestartForceExitStatus=`,
/// `RestartSec=`, `RestartSteps=`, `RestartMaxDelaySec=`, systemd 254).
///
/// The waits grow from `first` to `last` in `steps` equal factors, so that
/// `1min`, 3 and `8min` wait one, two, four and eight minutes. Each start
/// comes a minute or more after the one before, far inside systemd's start
/// limit of five in ten seconds. Only a service that is up once its program
/// was executed backs off ([`Kind::Exec`] and the like): its start job is
/// done before the run ends, so a boot does not wait for the world to
/// answer, and a try that ends asking for another is no failed start at
/// the console. A oneshot's start is its run, which a backoff would hold
/// for minutes or fail at every try; the unit writer refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// The exit status that asks for another start.
    pub status: u8,
    /// The wait before the first.
    pub first: &'static str,
    /// In how many steps the wait grows to `last`.
    pub steps: u32,
    /// The longest wait.
    pub last: &'static str,
}

/// How long a service's start may take ([`crate::ProgramManifest::start_patience`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Patience {
    /// As systemd writes a span: `1min`.
    Span(&'static str),
    /// As long as a person at the console takes to type: no limit.
    APerson,
    /// Until the program says it is ready, whatever it waits for first: no
    /// limit, for a unit that stops the machine where it fails and whose
    /// wait no span bounds -- the keyring handed its passphrase by the
    /// hypervisor, which waits for the runtime vault's pool beside the
    /// derivation of its key.
    ItsReadiness,
}

/// What a service failing does to the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failing {
    /// Nothing but the unit failed, said in the journal: what depends on it
    /// does not start, and the rest of the machine runs on.
    Said,
    /// The machine stops (`FailureAction=halt`), the reason on its console:
    /// for what nothing may be worked around, as a vault that does not open
    /// is not (decision 0031) -- the early key that does not load (Q-399).
    Halts,
}

impl Kind {
    /// Its `Type=`, as systemd names it.
    #[must_use]
    pub fn directive(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Exec => "exec",
            Self::Oneshot | Self::Standing | Self::Held => "oneshot",
            Self::Notify => "notify",
            Self::Forking => "forking",
        }
    }
}

impl Restart {
    /// Its `Restart=`, as systemd names it.
    #[must_use]
    pub fn directive(self) -> &'static str {
        match self {
            // A backoff starts it again on its status alone, which
            // `RestartForceExitStatus=` says beside `Restart=no`.
            Self::Never | Self::OnceABoot | Self::Backing(_) => "no",
            Self::Always | Self::Persisting(_) => "always",
            Self::OnFailure | Self::Recovering(_) => "on-failure",
        }
    }
}

/// What a service succeeding does to the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Succeeding {
    /// Nothing: it is done.
    Said,
    /// The machine starts again (`SuccessAction=reboot`): for what is put in
    /// place only as the machine starts, once what it needs is ready -- a
    /// restore (Q-300). Only a unit with no command of its own that decides
    /// whether it runs: `ExecCondition=` would end it in success, a condition
    /// of systemd's does not start it at all.
    Restarts,
}

/// Where what a service says goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// The journal: systemd's own default.
    Journal,
    /// The journal, and the machine's console (`journal+console`).
    JournalAndConsole,
}

/// A command of a program's beyond its one start, as its manager runs it:
/// its words, and the two ways a line may be run otherwise than as the
/// program is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The program and its arguments, as the program is to receive them,
    /// each escaped on the way into the unit as
    /// [`crate::ProgramManifest::start`]'s are.
    pub argv: Vec<String>,
    /// Run outside the unit's confinement (`+`), and why: a closed list of
    /// cases, each a reach the sandbox refuses even to root -- never a way
    /// to lift a directive. Only in a unit of root's: `+` runs a command as
    /// root whatever the unit's user.
    pub outside: Option<Outside>,
    /// Whether its failing is no failure of the unit (`-`): the next step
    /// runs all the same.
    pub may_fail: bool,
}

impl Command {
    /// A command run as the program is, whose failure fails the unit.
    #[must_use]
    pub fn of(argv: &[&str]) -> Self {
        Self {
            argv: argv.iter().map(|word| (*word).to_owned()).collect(),
            outside: None,
            may_fail: false,
        }
    }

    /// The same command, run outside the unit's confinement, for `why`.
    #[must_use]
    pub fn outside(mut self, why: Outside) -> Self {
        self.outside = Some(why);
        self
    }

    /// The same command, whose failing fails nothing.
    #[must_use]
    pub fn may_fail(mut self) -> Self {
        self.may_fail = true;
        self
    }
}

/// Why a command of a unit of root's runs outside its confinement: what it
/// reaches, which the sandbox refuses even to root, and which no directive
/// of the unit's could hand it without handing it to every other command.
/// A closed list, as [`crate::Root`] is (§12b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outside {
    /// It asks systemd, over its private socket, which a confined `/run`
    /// and its address families keep from the unit: `systemctl reboot`.
    AsksTheManager,
    /// It reads the firmware's variables and the ESP, which
    /// `ProtectKernelTunables=` and the device policy keep from the unit:
    /// whether the version that runs is marked good, or on trial.
    ReadsTheBootLoader,
}

impl Outside {
    /// Why, in the unit, for whoever reads it there.
    #[must_use]
    pub fn because(self) -> &'static str {
        match self {
            Self::AsksTheManager => "it asks systemd, which nothing in the sandbox reaches",
            Self::ReadsTheBootLoader => {
                "it reads the firmware's variables and the ESP, which the sandbox keeps from it"
            }
        }
    }
}
