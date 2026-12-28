// SPDX-License-Identifier: Apache-2.0

//! How a program starts and ends: how its manager knows it is up, how it is
//! told to stop, and what follows its end.

use std::time::Duration;

/// How systemd decides a service has started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// It is up as soon as it is forked. The usual answer.
    Simple,
    /// As `Simple`, but up only once the program has been executed, so a
    /// failure to start is reported as one.
    Exec,
    /// As `Exec`, and it ends by itself once its work is done: a batch run
    /// whose start does not wait for its end -- a fetch a timer starts,
    /// which neither the timer nor the boot waits for (decision 0089).
    Batch,
    /// As `Batch`, and it stays active once its program has ended
    /// (`RemainAfterExit`): an end systemd counts while the program still
    /// runs -- systemd 257 may, under `PrivatePIDs=` (the earlydone study,
    /// row S2) -- stops nothing of it, and what follows its work is started
    /// by the program's own mark, never by its unit's end: atomos Setup's
    /// install, which nothing waits for and which may not be cut short.
    StandingBatch,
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
    /// As `Notify`, and stopped once nothing that needs it runs
    /// (`StopWhenUnneeded=`), its start alone bounded (`TimeoutStartSec=`):
    /// what it holds for another until that one takes it over -- a GPU's
    /// render node, open until the session's compositor has the card --
    /// let go as soon as that one has ended for good, however it ended.
    Holding,
    /// As `Notify`, and reloaded by systemd's `SIGHUP` (`Type=notify-reload`):
    /// it says `RELOADING=1` with the monotonic clock's time as it begins
    /// and `READY=1` once done, and the reload is done only then -- no
    /// program run for it, and nothing ordered after the reload that runs
    /// before it is over. For a service whose reload is its own work.
    NotifyReload,
    /// As `Standing` -- it runs its act once to its end and stays active
    /// once it exited -- and its program says itself that the act is done
    /// (`Type=notify`, `NotifyAccess=main`, `RemainAfterExit=yes`):
    /// `READY=1`, followed by `sd_notify_barrier(3)`'s barrier, at the act's
    /// successful end and never before. A manager that counts the command
    /// done while its program still runs -- systemd, for a command that is
    /// the first of a PID namespace of its own (`PrivatePIDs=yes`, roadmap
    /// M24.79) -- then fails the start (`Result=protocol`), where a
    /// oneshot's start would pass in silence: whatever requires the unit
    /// does not start, and its `OnFailure=` does. Only for a unit whose one
    /// command is a program of atomos's own, with no command before it,
    /// after its start or deciding whether it runs (`ExecStartPre=`,
    /// `ExecStartPost=`, `ExecCondition=`), each of which systemd counts as
    /// it counts the start and none of which says it is ready: the unit
    /// module refuses any other.
    Act,
    /// It is up once the program systemd started has handed itself to a
    /// child and exited (`Type=forking`): a daemon's own way of saying it is
    /// ready, for one with no other -- `ssh-agent`, which binds its socket
    /// before it forks, so that what is ordered after it finds the socket
    /// there.
    Forking,
    /// As `Exec`, and its program is one blocking wait until it is stopped,
    /// for the reason the decision it names gives: no loop of its own that
    /// could stand still, and nothing a hang would leave undone -- one stuck
    /// in the kernel still does its whole work. Watched for no sign of life
    /// (`WatchdogSec=`) therefore, the one service of atomos's own that runs
    /// until it is stopped without it; and the unit module writes it only for
    /// what that decision covers, so that a second such unit states a
    /// decision of its own (D-20261224-1434-20 item 1; the coordinator,
    /// 2026-12-28).
    Waiting(&'static str),
}

/// How a service is told to stop.
///
/// A closed list, as everything else here is: how a program wants to be
/// stopped is the program's, and each way is decided once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// As systemd stops anything: `SIGTERM` to every process it has, which
    /// ends a program by its default action where the program has no
    /// handler for it, and a minute and a half before the rest. Where each
    /// command runs the first process of a PID namespace of its own
    /// (`PrivatePIDs=yes`) the kernel gives it no signal it has no
    /// handler for but `SIGKILL` (`pid_namespaces(7)`), so the same end is
    /// `SIGKILL`'s (`KillSignal=SIGKILL`): what a stop cuts short there, a
    /// power cut could, and its next run tidies -- never a stop that waits
    /// for the program's own end or systemd's limit, which held every halt
    /// and shutdown during such a unit's run (measurement 0358). A case of
    /// root's whose program handles `SIGTERM`
    /// ([`crate::Root::answers_its_stop`]) is the exception: the signal
    /// reaches it there too, and stops it as it stops it anywhere.
    AsAnything,
    /// As OpenSSH's `ssh-agent` stops: `SIGTERM`, which it answers by taking
    /// its socket away and exiting with status 2 -- the end of a stop that was
    /// asked for, said as one (`SuccessExitStatus=2`), never a failure. Its
    /// handler lets `SIGTERM` reach it as the first of a PID namespace too.
    AsAnSshAgent,
    /// Within its bound: `SIGTERM`, and `SIGKILL` to what is left the
    /// bound after (`TimeoutStopSec=`), not a minute and a half -- a bound
    /// of seconds, never nought, which systemd reads as no bound at all.
    /// For a program whose stop stands between a screen and the next
    /// start: a kiosk's program, the first of a PID namespace of its own
    /// ([`crate::Pids::Own`]) that may handle `SIGTERM` -- which then
    /// reaches it, as nothing else but `SIGKILL` does --, stopped with its
    /// compositor; and a program whose starts are tried
    /// ([`Patience::Tried`]) and whose own stop is bounded, or was
    /// measured, well within it, as each try that the kernel holds past
    /// its `SIGKILL` waits its stop timeout three times
    /// ([`Tries::window`]).
    Within(Duration),
    /// At once, by `SIGKILL` (`KillSignal=SIGKILL`), and given up where the
    /// kernel holds the process after each of systemd's four phases of a
    /// stop has waited five seconds for it (`TimeoutStopSec=5s`), twenty in
    /// all, not a minute and a half each. For a oneshot
    /// of root's that is the first of a PID namespace of its own -- which
    /// no `SIGTERM` reaches without a handler -- past its limit, whose end
    /// something waits for: a pool's looks, which the disk disturbance waits
    /// for, on a pool whose I/O may be suspended.
    KilledWithinSeconds,
    /// `SIGTERM`, which the program holds off: blocked, and read from a
    /// signal descriptor of its own (`signalfd(2)`), which the kernel lets
    /// reach the first process of a PID namespace too, at the points where
    /// its act may end -- so that a stop systemd waits for never cuts what
    /// a cut would leave half done -- and then ends; bounded by systemd's
    /// stop timeout of the unit, a minute and a half, after which
    /// `SIGKILL`. For a program whose act the next start finishes where a
    /// power cut or a kill cut it, but which a stop need not cut: the
    /// creation of a pool at the machine's first start.
    HeldOff,
}

/// How long systemd waits for a service's processes to end once it signals
/// them, where the unit says nothing (`DefaultTimeoutStopSec=`, ninety
/// seconds, which no atomos manager changes).
pub const STOP_DEFAULT: Duration = Duration::from_secs(90);

/// Each phase's bound of a stop [`Stopped::KilledWithinSeconds`]
/// (`TimeoutStopSec=5s`).
const KILLED_WITHIN: Duration = Duration::from_secs(5);

impl Stopped {
    /// How long systemd waits for the service's processes to end after
    /// each signal it sends them (`TimeoutStopSec=`).
    #[must_use]
    pub fn bound(self) -> Duration {
        match self {
            Self::AsAnything | Self::AsAnSshAgent | Self::HeldOff => STOP_DEFAULT,
            Self::Within(bound) => bound,
            Self::KilledWithinSeconds => KILLED_WITHIN,
        }
    }

    /// Why `SIGTERM` reaches the program, which then ends the stop itself:
    /// none where it is not sent, or ends the program by its default
    /// action.
    #[must_use]
    pub fn answered(self) -> Option<&'static str> {
        match self {
            Self::AsAnything | Self::KilledWithinSeconds => None,
            Self::AsAnSshAgent => {
                Some("ssh-agent handles SIGTERM: it takes its socket away and exits with status 2")
            }
            Self::Within(_) => Some(
                "its program may end at SIGTERM by a handler of its own, and what is left of it \
                 is killed once its stop bound has passed",
            ),
            Self::HeldOff => Some(
                "it blocks SIGTERM and reads it from a signal descriptor of its own \
                 (signalfd(2)), which the kernel lets reach the first process of a PID \
                 namespace, and ends at it once its act may end",
            ),
        }
    }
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
    /// Only when it failed, after the span it names (`RestartSec=`), and
    /// alone (`RestartMode=direct`): for a client of a unit that is bound
    /// to it and started again directly after 100 ms -- the login screen
    /// and its compositor. Alone, its restart restarts no unit bound to it,
    /// which keeps its session; after its span, its own start comes behind
    /// that unit's, which it is ordered after, when that unit's crash
    /// ended it too.
    OnFailureAfter(&'static str),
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
    /// otherwise -- or what the machine is reached by -- the SSH host key
    /// agent, without which `sshd` signs nothing -- and whose crash loop
    /// must not take the processor. systemd counts the restarts for as long
    /// as the unit is not stopped, never from its last stable run: once it
    /// has ended `steps` times, every later end waits `last`, which is to
    /// be short.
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
    /// Each start [`Tries::each`] at most, and [`Tries::count`] of them in a
    /// row ([`Tries`]): for a service systemd waits to hear it is up and
    /// starts again ([`Restart::Always`], [`Restart::OnFailure`]), whose
    /// start that never comes up fails it for good after its tries, rather
    /// than being started again for ever.
    Tried(Tries),
    /// As long as a person at the console takes to type: no limit.
    APerson,
    /// Until the program says it is ready, whatever it waits for first: no
    /// limit, for a unit whose wait no span bounds -- the keyring handed its
    /// passphrase by the hypervisor or the TPM, ready with its vault open or
    /// without it (Q-499), which waits for the runtime vault's pool beside
    /// the derivation of its key, and the early key,
    /// which stops the machine where it fails; k3s, whose start ends once its cluster answers, which takes as
    /// long as too few of the other members are there, and which, stopped
    /// at a time, would only start over (decision 0148).
    ItsReadiness,
}

/// How a start that never comes up is tried ([`Patience::Tried`]): each
/// start ended at once (`TimeoutStartFailureMode=kill`) once it has not said
/// it is up within [`Tries::each`] (`TimeoutStartSec=`), and started again
/// as the unit's `Restart=` says, until [`Tries::count`] starts came within
/// the window of systemd's start limit (`StartLimitIntervalSec=`,
/// `StartLimitBurst=`) -- then the unit fails for good, and what its
/// failure starts runs (`OnFailure=`).
///
/// systemd's own start limit, five starts in ten seconds, is never met by
/// starts that are each waited for longer than two seconds: six of them
/// never come within one window, and a start that hangs until its timeout
/// -- ninety seconds by default -- and is started again would be started
/// again for ever (systemd.unit(5), `StartLimitIntervalSec=`; the rate
/// limit counts the starts within a window that begins at the first start
/// past the last window, `src/basic/ratelimit.c`). The window is
/// [`Tries::window`], long enough that a window that begins with a start
/// that hangs is full before it ends.
///
/// A start ended at its timeout is killed, not asked to stop: a program
/// that hangs before its loop answers no `SIGTERM`, and asked would hold
/// each try a stop timeout longer. A process the kernel holds past its
/// `SIGKILL` -- one waiting uninterruptibly in a driver -- holds each try
/// three stop timeouts longer all the same: systemd waits the unit's stop
/// timeout after the kill, after the `SIGTERM` it sends what is left, and
/// after the `SIGKILL` that follows (its journal's "Processes still around
/// after SIGKILL", "State 'final-sigterm' timed out", "Processes still
/// around after final SIGKILL"), and then starts it again; the window
/// counts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tries {
    /// The longest one start may take (`TimeoutStartSec=`).
    pub each: Duration,
    /// How many starts in a row are tried (`StartLimitBurst=`).
    pub count: u32,
}

/// What passes between one try's end at its timeout and the next start, at
/// most: systemd's own wait before a restart (`RestartSec=`, 100 ms by
/// default), the kill and the reaping of the try's processes, and the
/// starts of the units the service requires, which come before its own.
/// Measured on a loaded build machine from a hung session's timeout to its
/// next start (systemd's journal, the restart of the drawing unit among
/// it): 0.22 to 0.39 s over 70 timeouts (measurement 0477); this is
/// five times the longest.
pub const BETWEEN_TRIES: Duration = Duration::from_secs(2);

impl Tries {
    /// The window of the start limit that holds [`Tries::count`] starts
    /// that hang, each ended at [`Tries::each`], its processes waited for
    /// three times the unit's stop timeout `stop` ([`Stopped::bound`]) at
    /// most, and followed by [`BETWEEN_TRIES`] (`StartLimitIntervalSec=`):
    /// the start after them comes within it, and is refused.
    #[must_use]
    pub fn window(self, stop: Duration) -> Duration {
        self.each
            .saturating_add(stop.saturating_mul(3))
            .saturating_add(BETWEEN_TRIES)
            .saturating_mul(self.count)
    }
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
    /// As [`Failing::Said`], and the updater's fallback started, by the
    /// target every check that fails reaches (`OnFailure=` it, the target
    /// wanting the fallback): a version on trial starts the version before, and
    /// one marked good runs on (decisions 0067, 0078) -- for a unit whose
    /// failure leaves the base serving and only what needs it down: the
    /// vault's gate, where the vault did not open for a cause that is the
    /// version's (Q-499, amending decision 0152 §7).
    FallsBack,
}

impl Kind {
    /// Its `Type=`, as systemd names it.
    #[must_use]
    pub fn directive(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Exec | Self::Batch | Self::StandingBatch | Self::Waiting(_) => "exec",
            Self::Oneshot | Self::Standing | Self::Held => "oneshot",
            Self::Notify | Self::Holding | Self::Act => "notify",
            Self::NotifyReload => "notify-reload",
            Self::Forking => "forking",
        }
    }

    /// Whether its program tells its manager over `sd_notify` that it is
    /// ready: one systemd waits for (`Type=notify`). Such a program writes
    /// to the manager's notify socket, which its unit shows it and its
    /// profile lets it write.
    #[must_use]
    pub const fn tells_its_manager(self) -> bool {
        match self {
            Self::Notify | Self::Holding | Self::Act => true,
            Self::Simple
            | Self::Exec
            | Self::Batch
            | Self::StandingBatch
            | Self::Oneshot
            | Self::Standing
            | Self::Held
            | Self::NotifyReload
            | Self::Forking
            | Self::Waiting(_) => false,
        }
    }

    /// Whether its start is its run: the manager counts it started once its
    /// program ended -- a oneshot's -- or, for [`Kind::Act`], once its
    /// program said that its act is done, at that act's end.
    #[must_use]
    pub const fn starts_as_it_runs(self) -> bool {
        match self {
            Self::Oneshot | Self::Standing | Self::Held | Self::Act => true,
            Self::Simple
            | Self::Exec
            | Self::Batch
            | Self::StandingBatch
            | Self::Notify
            | Self::NotifyReload
            | Self::Holding
            | Self::Forking
            | Self::Waiting(_) => false,
        }
    }

    /// Whether the program a service of this kind starts ends by itself
    /// once its work is done, where every other serves until it is stopped.
    #[must_use]
    pub const fn ends(self) -> bool {
        match self {
            Self::Batch
            | Self::StandingBatch
            | Self::Oneshot
            | Self::Standing
            | Self::Held
            | Self::Act => true,
            Self::Simple
            | Self::Exec
            | Self::Notify
            | Self::NotifyReload
            | Self::Holding
            | Self::Forking
            | Self::Waiting(_) => false,
        }
    }

    /// Whether a service of this kind stays active once its program has
    /// ended (`RemainAfterExit=yes`), where every other is done with it.
    #[must_use]
    pub const fn stays(self) -> bool {
        match self {
            Self::Standing | Self::Held | Self::StandingBatch | Self::Act => true,
            Self::Simple
            | Self::Exec
            | Self::Batch
            | Self::Oneshot
            | Self::Notify
            | Self::NotifyReload
            | Self::Holding
            | Self::Forking
            | Self::Waiting(_) => false,
        }
    }

    /// Whether its process keeps running once it is up, rather than run to
    /// its end as its start -- every kind that does not end by itself
    /// ([`Kind::ends`]): what systemd can watch for a sign of life, from
    /// its start's end on (`WatchdogSec=`).
    #[must_use]
    pub const fn keeps_running(self) -> bool {
        !self.ends()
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
            Self::OnFailure | Self::OnFailureAfter(_) | Self::Recovering(_) => "on-failure",
        }
    }

    /// Whether systemd starts it again after it failed -- crashed, ended
    /// with a status of failure, or was killed as hung: what the run after
    /// a crash is, which `RestartMode=debug` starts with the detail of a
    /// debug run. Not a backoff's, whose start again follows its own
    /// "again, later" alone, never a failure.
    #[must_use]
    pub fn after_a_failure(self) -> bool {
        match self {
            Self::Always
            | Self::OnFailure
            | Self::OnFailureAfter(_)
            | Self::Recovering(_)
            | Self::Persisting(_) => true,
            Self::Never | Self::OnceABoot | Self::Backing(_) => false,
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
    /// restore (Q-300), a version written or fallen back to (decisions 0067
    /// and 0098). Only a oneshot with no command at all, started on a
    /// condition of systemd's alone, which a unit that decided left for it:
    /// any end of a command but a failure -- an `ExecCondition=` that skips
    /// among them -- is a success, and would start the machine again
    /// whatever it said, where a condition of systemd's does not start the
    /// unit at all (measurement 0234, systemd 257).
    Restarts,
}

/// Where what a service reads comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// Nothing: systemd's own default, `/dev/null`.
    Nothing,
    /// The machine's console, where a person at the machine answers what
    /// the program asks (`StandardInput=tty`, `TTYPath=/dev/console`):
    /// atomos Setup's, the one program that asks a person at a machine
    /// that runs no session yet. systemd opens it as the program's
    /// controlling terminal, waiting while another holds it, and the unit
    /// grants the one device (`DeviceAllow=/dev/console rw`). Never beside
    /// a socket its unit hands it as its standard input, which the unit
    /// module refuses: systemd would take the last one it reads.
    Console,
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
/// its words, and whether its failing fails the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The program and its arguments, as the program is to receive them,
    /// each escaped on the way into the unit as
    /// [`crate::ProgramManifest::start`]'s are.
    pub argv: Vec<String>,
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
            may_fail: false,
        }
    }

    /// The same command, whose failing fails nothing.
    #[must_use]
    pub fn may_fail(mut self) -> Self {
        self.may_fail = true;
        self
    }
}
