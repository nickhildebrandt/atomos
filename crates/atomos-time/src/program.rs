// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`'s roles, each the work of one unit (decision 0207), their
//! journal lines and exit codes:
//!
//! - `check [FILE]`: the configuration the build wrote read as the service
//!   reads it, and refused as it would refuse it -- what the build's own
//!   tests ask of every file it writes (CONTRIBUTING §7);
//! - `status`: what the synchronising process knows of the clock, asked
//!   over the time service's interface ([`atomos_time_interface`]) and
//!   printed whole;
//! - `wait SECONDS`: until the time service says the clock is
//!   synchronised, or that nothing can set it, or the seconds are up; and
//!   `wait`, with no bound, until it says the clock is synchronised,
//!   however late -- each step of either with its deadline;
//! - `steer`: the steerer, on the socket systemd hands it;
//! - `retain-journal DAYS steered|unsettable [-]DIRECTORY...`: the
//!   journal kept for its days by the clock as the time service set it
//!   (decision 0295);
//! - `trusted`: the time trusted, for what destroys by the clock -- the
//!   backup's thinning -- or why none is ([`crate::trust`]).
//!
//! `synchronise` is [`crate::synchronise`]'s.

use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_error::said;
use atomos_journal::message::Message;
use atomos_journal::message::time::{
    CLOCK_CHANGE_REFUSED, CLOCK_CHANGES_UNWATCHED, CLOCK_NOT_SYNCHRONISED, CLOCK_RAISED,
    CLOCK_STATE_UNREADABLE, CLOCK_STEP_REFUSED, CLOCK_SYNCHRONISED, JOURNAL_FILE_NOT_REMOVED,
    JOURNAL_FILE_REMOVED, JOURNAL_FILES_HELD, JOURNAL_RETENTION_DEFERRED, JOURNAL_UNREAD,
    MACHINE_ID_UNREADABLE, RUNNING_BOOT_CLOCK_SET, RUNNING_BOOT_UNDATED, STEERER_ACCOUNT_UNREAD,
    STEERING_PEER_REFUSED, STEERING_REQUEST_FAILED, TIME_CLOCK_JUMPED, TIME_CONFIGURATION_CHECKED,
    TIME_CONFIGURATION_UNREADABLE, TIME_NOT_TRUSTED, TIME_SERVICE_AWAY, TIME_SERVICE_BACK,
    TIME_SERVICE_ENDED, TIME_SERVICE_NOT_STARTED, TIME_STATUS_UNREADABLE,
};
use atomos_journal::{Journal, Priority};
use atomos_publicsuffix::SuffixList;
use atomos_syscall::net::{RecvFlags, accept, recv, send};
use atomos_syscall_process::Errno;
use atomos_time_interface::client::{self, ANSWERED_WITHIN, Client, Presence, Waited};
use atomos_time_interface::{BootMoment, Synchronisation};

use crate::configuration::{self, Configuration};
use crate::lookup;
use crate::record::Record;
use crate::retention;
use crate::saved;
use crate::steering::{self, Bounds, Kernel, Leap, Refusal, Reply, Request, Steerer};
use crate::trust::{self, Trusted};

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
    /// The time service would not say how the clock stands: it could not
    /// be reached, did not answer within [`ANSWERED_WITHIN`], or answered
    /// what is no synchronisation.
    #[error("the time service at {interface} would not say how the clock stands")]
    Unsaid {
        /// Its socket.
        interface: PathBuf,
        /// Why.
        source: client::Error,
    },
    /// The machine's accounts name no steerer, whose number the time
    /// service's records are taken by (decision 0295).
    #[error(
        "{path} has no account {}, whose number the time service's records are taken by",
        retention::STEERER_ACCOUNT
    )]
    NoSteerer {
        /// The accounts' file.
        path: PathBuf,
    },
    /// The machine's accounts give the steerer another number than the one
    /// older boots' records were taken by (decision 0295).
    #[error(
        "{path} gives the account {} the number {id}, not {}, the number its name leads to and \
         older boots' records were taken by",
        retention::STEERER_ACCOUNT,
        retention::STEERER_NUMBER
    )]
    RenumberedSteerer {
        /// The accounts' file.
        path: PathBuf,
        /// The number it gives.
        id: u32,
    },
}

/// The places the program reads and writes, the machine's or a test's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// The configuration, [`configuration::FILE`] on the machine.
    pub configuration: PathBuf,
    /// The time service's interface, [`atomos_time_interface::SOCKET`] on
    /// the machine: what every role that asks how the clock stands asks.
    pub interface: PathBuf,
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
    /// The synchronising process's runtime directory, the interface's
    /// socket's -- `/run/atomos-time` on the machine: where it leaves this
    /// boot's last trusted moment for a process of its own started again
    /// in the same boot ([`crate::trust::REMEMBERED`]).
    #[must_use]
    pub fn runtime(&self) -> &Path {
        self.interface.parent().unwrap_or(&self.interface)
    }

    /// The machine's places.
    #[must_use]
    pub fn of_the_machine() -> Self {
        Self {
            configuration: PathBuf::from(configuration::FILE),
            interface: PathBuf::from(atomos_time_interface::SOCKET),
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
    journal: &mut dyn Journal,
) -> ExitCode {
    let configuration = match configuration(&context.configuration) {
        Ok(configuration) => configuration,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_CONFIGURATION_UNREADABLE,
                said(&error),
            );
            return ExitCode::FAILURE;
        }
    };
    let listener = match handed {
        Ok(listener) => listener,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_SERVICE_NOT_STARTED,
                format_args!("the socket systemd hands the steerer: {}", said(&error)),
            );
            return ExitCode::FAILURE;
        }
    };
    let owner = match owner(&context.socket) {
        Ok(owner) => owner,
        Err(error) => {
            journal.say(Priority::Error, &TIME_SERVICE_NOT_STARTED, said(&error));
            return ExitCode::FAILURE;
        }
    };
    let mut steerer = Steerer::new(kernel, Bounds::of_the_image(configuration.epoch));
    steer(&listener, owner, &mut steerer, journal)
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
pub fn check(path: &Path, suffixes: &Path, journal: &mut dyn Journal) -> ExitCode {
    match configuration(path).and_then(|read| Ok((self::suffixes(suffixes)?, read))) {
        Ok((list, read)) => {
            journal.say(
                Priority::Info,
                &TIME_CONFIGURATION_CHECKED,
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
            journal.say(
                Priority::Error,
                &TIME_CONFIGURATION_UNREADABLE,
                said(&error),
            );
            ExitCode::FAILURE
        }
    }
}

/// What the time service at `interface` says of the clock now, asked
/// over its interface, its call and its answer each within
/// [`ANSWERED_WITHIN`]: a service that cannot be reached or does not
/// answer in time is [`Error::Unsaid`], never a clock.
///
/// # Errors
///
/// [`Error::Unsaid`].
pub fn asked(interface: &Path) -> Result<Synchronisation, Error> {
    Client::connect(interface)
        .and_then(|mut client| client.status(ANSWERED_WITHIN))
        .map_err(|source| Error::Unsaid {
            interface: interface.to_owned(),
            source,
        })
}

/// `atomos-time status`: what the time service at `interface` says of the
/// clock, asked over its interface ([`asked`]) and printed whole on `out`
/// ([`Synchronisation::written`]) -- or why it said nothing, said on
/// `journal` as an error.
pub fn status(interface: &Path, out: &mut dyn Write, journal: &mut dyn Journal) -> ExitCode {
    match asked(interface) {
        Ok(synchronisation) => {
            if out.write_all(synchronisation.written().as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_STATUS_UNREADABLE,
                format_args!("no status of the time service: {}", said(&error)),
            );
            ExitCode::FAILURE
        }
    }
}

/// The role that answers whether anything may be destroyed by the clock,
/// and by what time.
pub const TRUSTED: &str = "trusted";

/// [`TRUSTED`]'s exit status where no time is trusted: nothing is to be
/// destroyed by the clock, and nothing dated by it.
pub const UNTRUSTED: u8 = 5;

/// [`TRUSTED`]'s exit status where the time is trusted but the clock
/// jumped ahead in this boot ([`crate::trust`]): nothing is to be destroyed
/// by the clock until the next boot, and what is dated may take the time.
pub const JUMPED: u8 = 6;

/// What [`TRUSTED`] says where no time is trusted, before why.
pub const NO_TRUSTED_TIME: &str = "no time is trusted";

/// What [`TRUSTED`] says where the clock jumped.
pub const CLOCK_JUMPED: &str = "the clock jumped ahead in this boot";

/// What [`TRUSTED`] says nothing is, where it answers no trusted time.
const DESTROYS_NOTHING: &str = "nothing is destroyed by the clock";

/// `atomos-time trusted`: the time trusted -- the clock read `reading`,
/// judged by what the time service at `interface` says ([`asked`],
/// [`trust::judged`]) -- in whole seconds since 1970 on `out`, and the exit
/// status success; where the clock jumped ahead in this boot, the time all
/// the same and [`JUMPED`], said on `journal` as a warning; and where no
/// time is trusted -- the clocks unread, the time service unreached or
/// silent, its clock keeping no time, or none trusted in this boot --
/// nothing on `out` and [`UNTRUSTED`], said as a warning with why.
pub fn trusted(
    interface: &Path,
    reading: Result<BootMoment, Errno>,
    out: &mut dyn Write,
    journal: &mut dyn Journal,
) -> ExitCode {
    let untrusted = |journal: &mut dyn Journal, why: &dyn std::fmt::Display| {
        journal.say(
            Priority::Warning,
            &TIME_NOT_TRUSTED,
            format_args!("{NO_TRUSTED_TIME}, as {why}: {DESTROYS_NOTHING}"),
        );
        ExitCode::from(UNTRUSTED)
    };
    let reading = match reading {
        Ok(reading) => reading,
        Err(error) => {
            return untrusted(
                journal,
                &format_args!("the clocks could not be read: {}", said(&error)),
            );
        }
    };
    let record = match asked(interface) {
        Ok(record) => record,
        Err(error) => return untrusted(journal, &said(&error)),
    };
    let (now, status) = match trust::judged(&record, reading) {
        Trusted::Now(now) => (now, ExitCode::SUCCESS),
        Trusted::Jumped { now, ahead } => {
            let by = ahead.map_or_else(String::new, |ahead| {
                format!(
                    ", {} s past the time since its last trusted moment",
                    ahead.div_euclid(1_000_000_000)
                )
            });
            journal.say(
                Priority::Warning,
                &TIME_CLOCK_JUMPED,
                format_args!("{CLOCK_JUMPED}{by}: {DESTROYS_NOTHING} until the next boot"),
            );
            (now, ExitCode::from(JUMPED))
        }
        Trusted::Untrusted(why) => return untrusted(journal, &why),
    };
    if writeln!(out, "{}", now.div_euclid(1_000_000_000)).is_err() {
        return untrusted(journal, &"its time could not be told");
    }
    status
}

/// The exit status of an `atomos-time wait` whose time ran out with the
/// clock not yet synchronised, or that the service told nothing can set
/// it: its own, apart from 1 -- the time service would not say how the
/// clock stands, a failure -- and 2, the usage, so that the waiter's unit
/// counts this one alone as no failure of its own (`SuccessExitStatus=3`).
pub const NOT_YET: u8 = 3;

/// `atomos-time wait SECONDS`: the time service at `interface` watched
/// over its interface ([`client::wait`], which the updater's check of the
/// minimum version waits by too) until it says the clock is synchronised
/// -- exit 0 -- or that nothing can set it, or `within` is up --
/// [`NOT_YET`] -- each said on `journal`; its first answer within
/// [`ANSWERED_WITHIN`] at least; its socket, where it is away -- not
/// there, or refusing -- waited for while the time is left, as the clock
/// is. A service that cannot be reached by then, gives no answer in time
/// or ends the connection before it answers is a failure of its own, said
/// as an error: 1, never the clock set.
pub fn wait(interface: &Path, within: Duration, journal: &mut dyn Journal) -> ExitCode {
    said_waited(
        interface,
        within,
        client::wait(interface, within, ANSWERED_WITHIN),
        journal,
    )
}

/// How a wait of `within` for the time service at `interface` ended,
/// `waited`, said on `journal` -- information where the service says the
/// clock is synchronised, a warning where the time ran out or nothing can
/// set the clock, never taken for synchronised -- and its exit status:
/// success, [`NOT_YET`], or a failure, said as an error with its cause,
/// where the service said nothing.
pub fn said_waited(
    interface: &Path,
    within: Duration,
    waited: Result<Waited, client::Error>,
    journal: &mut dyn Journal,
) -> ExitCode {
    match waited {
        Ok(Waited::Synchronised(synchronisation)) => {
            journal.say(
                Priority::Info,
                &CLOCK_SYNCHRONISED,
                format_args!("the clock is synchronised{}", exactness(&synchronisation)),
            );
            ExitCode::SUCCESS
        }
        Ok(Waited::Unsettable { reason }) => {
            journal.say(
                Priority::Warning,
                &CLOCK_NOT_SYNCHRONISED,
                format_args!(
                    "the clock is not synchronised, and nothing this machine reaches can set \
                     it: {reason}"
                ),
            );
            ExitCode::from(NOT_YET)
        }
        Ok(Waited::NotYet(synchronisation)) => {
            journal.say(
                Priority::Warning,
                &CLOCK_NOT_SYNCHRONISED,
                format_args!(
                    "the clock is not synchronised after {} s: the time service says it is {} \
                     (`atomos-time status` says what it has heard)",
                    within.as_secs(),
                    synchronisation.standing.word()
                ),
            );
            ExitCode::from(NOT_YET)
        }
        Err(error) => unanswered(interface, &error, journal),
    }
}

/// `atomos-time wait`, with no bound: the time service at `interface`
/// watched until it says the clock is synchronised, however late -- exit
/// 0, said on `journal` -- and through every other word it says meanwhile,
/// unsettable among them ([`client::synchronised`]). Its one good end:
/// the unit that runs it reaches `atomos-time-synchronised.target` by it
/// (`OnSuccess=`), and by nothing else. Every step of it has its deadline
/// -- each connection's first answer within [`ANSWERED_WITHIN`], each
/// later read within [`client::READ_AGAIN_AFTER`], the service then
/// watched anew -- so that a service that stops answering is a failure, 1,
/// which its unit answers by starting it again, never a wait without an
/// end. A socket away -- not there, or its unit stopped -- is waited for by
/// its directory's changes, said once as it goes and once as it is back.
pub fn until_synchronised(interface: &Path, journal: &mut dyn Journal) -> ExitCode {
    let waited =
        client::synchronised(
            interface,
            ANSWERED_WITHIN,
            &mut |presence: &Presence| match presence {
                Presence::Away(why) => journal.say(
                    Priority::Warning,
                    &TIME_SERVICE_AWAY,
                    format_args!(
                        "the time service at {} is away, and is waited for: {}",
                        interface.display(),
                        said(why)
                    ),
                ),
                Presence::Back => journal.say(
                    Priority::Info,
                    &TIME_SERVICE_BACK,
                    format_args!("the time service at {} is back", interface.display()),
                ),
            },
        );
    match waited {
        Ok(synchronisation) => {
            journal.say(
                Priority::Info,
                &CLOCK_SYNCHRONISED,
                format_args!("the clock is synchronised{}", exactness(&synchronisation)),
            );
            ExitCode::SUCCESS
        }
        Err(error) => unanswered(interface, &error, journal),
    }
}

/// A wait's failure, said on `journal`: the time service at `interface`
/// said nothing of the clock, for `error` -- its socket's directory
/// unwatched, or the service unreached or silent.
fn unanswered(interface: &Path, error: &client::Error, journal: &mut dyn Journal) -> ExitCode {
    let message = match error {
        client::Error::Unwatched(_) => &CLOCK_CHANGES_UNWATCHED,
        _ => &TIME_STATUS_UNREADABLE,
    };
    journal.say(
        Priority::Error,
        message,
        format_args!(
            "the time service at {} would not say how the clock stands: {}",
            interface.display(),
            said(error)
        ),
    );
    ExitCode::FAILURE
}

/// How exact a synchronised clock is, as the service said it: within its
/// uncertainty, where it said one.
fn exactness(synchronisation: &Synchronisation) -> String {
    synchronisation
        .uncertainty
        .map_or_else(String::new, |uncertainty| {
            format!(", within {} microseconds", uncertainty / 1000)
        })
}

/// The role that keeps the journal for its days, as its unit names it.
pub const RETAIN_JOURNAL: &str = "retain-journal";

/// The word that tells [`RETAIN_JOURNAL`] the time service's steerer keeps
/// the machine's clock and records each step and setting in the journal.
pub const STEERED: &str = "steered";

/// And the word that tells it nothing can set the clock, so that it judges
/// by the clock as it runs.
pub const UNSETTABLE: &str = "unsettable";

/// What [`RETAIN_JOURNAL`]'s exit code is where it holds archived files
/// that its days would remove by their stamps: the clock not set, or a
/// boot's never recorded -- the unit fails, and says so where a failed
/// unit is looked for, without removing them.
pub const HELD: u8 = 4;

/// What keeps the machine's clock, as the retention is told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeper {
    /// The time service's steerer, whose records date the journal: judged
    /// once the running boot is recorded set, or the kernel says the clock
    /// is synchronised.
    Steerer,
    /// Nothing: judged by the stamps and the clock as it runs, the only one
    /// the machine will ever have.
    Nothing,
}

impl Keeper {
    /// The keeper `word` names: [`STEERED`] or [`UNSETTABLE`].
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        match word {
            STEERED => Some(Self::Steerer),
            UNSETTABLE => Some(Self::Nothing),
            _ => None,
        }
    }
}

/// A directory of journald's, in which this machine's journal is the
/// directory its ID names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    /// Where it is: `/var/log/journal`, `/run/log/journal`.
    pub path: PathBuf,
    /// Whether this machine's journal must be there -- the pool's, where
    /// the journal is kept on one -- so that its absence is said; written
    /// `-` before the path where it may be missing, as systemd writes it.
    pub required: bool,
}

impl Directory {
    /// The directory a word of the command names.
    #[must_use]
    pub fn named(word: &str) -> Self {
        match word.strip_prefix('-') {
            Some(path) => Self {
                path: PathBuf::from(path),
                required: false,
            },
            None => Self {
                path: PathBuf::from(word),
                required: true,
            },
        }
    }
}

/// What `atomos-time retain-journal DAYS steered|unsettable
/// [-]DIRECTORY...` is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retained {
    /// How many days an entry is kept: `retention.security_evidence`.
    pub days: u32,
    /// What keeps the machine's clock.
    pub keeper: Keeper,
    /// journald's directories.
    pub directories: Vec<Directory>,
    /// Where the machine's ID is: `/etc/machine-id` on the machine.
    pub machine: PathBuf,
    /// Where the machine's accounts are, which number the steerer's
    /// ([`retention::Steerer`]): `/etc/passwd` on the machine.
    pub accounts: PathBuf,
}

/// The share of the filesystem journald lets its files take, as its
/// manual says its default (`SystemMaxUse=`, `RuntimeMaxUse=`), which
/// bounds what the retention holds: a tenth, at most 4 GiB.
const JOURNALD_SHARE: &str = "a tenth of its filesystem and at most 4 GiB, or 64 MiB in memory";

/// The wall clock and the monotonic one, read one right after the other,
/// in microseconds -- the wall clock's since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// The wall clock.
    pub realtime: u64,
    /// The monotonic clock, which no step moves.
    pub monotonic: u64,
}

impl Reading {
    /// Whether the wall clock was stepped between `earlier` and this
    /// reading: the two clocks drifted apart by more than a slew can move
    /// them -- the kernel's at most 500 parts per million, here allowed
    /// twice that, and a millisecond besides for the two reads.
    #[must_use]
    pub fn stepped_since(self, earlier: Self) -> bool {
        let offset = |reading: Self| i128::from(reading.realtime) - i128::from(reading.monotonic);
        let elapsed = i128::from(self.monotonic.saturating_sub(earlier.monotonic));
        (offset(self) - offset(earlier)).abs() > 1_000 + elapsed / 1_000
    }
}

/// The clocks the retention asks: the kernel's word on whether the wall
/// clock is synchronised, and the wall clock beside the monotonic one.
pub trait Clocks {
    /// Whether the kernel marks the clock unsynchronised, and its maximum
    /// error in microseconds.
    ///
    /// # Errors
    ///
    /// The kernel's, where it would not say.
    fn synchronisation(&mut self) -> Result<(bool, i64), Errno>;

    /// The two clocks, read now.
    ///
    /// # Errors
    ///
    /// The kernel's, where it would not say.
    fn reading(&mut self) -> Result<Reading, Errno>;
}

/// `atomos-time retain-journal DAYS steered|unsettable
/// [-]DIRECTORY...`: the journal kept for `retained`'s days by the clock as
/// the time service set it (decision 0295) -- in each of its directories,
/// this machine's journal there, the archived files whose newest entry was
/// written longer ago removed ([`retention`]), each said.
///
/// Judged only by a clock that is set where anything can set it: where the
/// steerer keeps it, the boot that writes the journal now
/// ([`retention::running`]) was recorded set -- the steerer grants no step
/// after that, so `now` lies on the line every later stamp lies on -- or
/// else the kernel, asked by `clock`, marks the clock synchronised
/// ([`atomos_syscall::time::synchronised`]). A clock not yet set holds every file: what its stamps would
/// remove is named, with the room it takes and journald's own bound on it,
/// and the run ends [`HELD`] -- detected and said, never decided here. So
/// is a file the records cannot date yet, and an active file of an earlier
/// boot past its days, which journald alone archives. How the running
/// boot's clock was set is said; a running boot that cannot be named, and
/// a directory the journal must be in and is not, are warned of.
///
/// The moment judged by is read from `clocks` only after the clock is
/// known set, and the wall clock read again beside the monotonic one before
/// every removal: where it was stepped in between, nothing more is removed
/// in this run, which said so -- the timer comes again, and judges by the
/// clock as it is then.
pub fn retain_journal(
    retained: &Retained,
    clocks: &mut dyn Clocks,
    journal: &mut dyn Journal,
) -> ExitCode {
    let Some((machine, steerer)) = whose_journal(retained, journal) else {
        return ExitCode::FAILURE;
    };
    // Every directory read before any is judged: the steerer's records in
    // one date the files of the other.
    let mut recorded = retention::Clocks::default();
    let journals = read_journals(
        &retained.directories,
        (&machine, steerer),
        &mut recorded,
        journal,
    );
    let running = retention::running(&journals);
    let running_set = running.is_some_and(|boot| recorded.set(&boot));
    if retained.keeper == Keeper::Steerer {
        said_of_the_running_boot(running, &recorded, journal);
    }
    let judged_now = match retained.keeper {
        Keeper::Nothing => true,
        Keeper::Steerer if running_set => true,
        Keeper::Steerer => match clocks.synchronisation() {
            Ok((unsynchronised, maximum_error)) => {
                atomos_syscall::time::synchronised(unsynchronised, maximum_error)
            }
            Err(error) => {
                journal.say(
                    Priority::Error,
                    &CLOCK_STATE_UNREADABLE,
                    format_args!(
                        "the kernel would not say how the clock stands: {}",
                        said(&error)
                    ),
                );
                return ExitCode::FAILURE;
            }
        },
    };
    let judged_at = match clocks.reading() {
        Ok(reading) => reading,
        Err(error) => {
            journal.say(
                Priority::Error,
                &CLOCK_STATE_UNREADABLE,
                format_args!("the kernel would not say the time: {}", said(&error)),
            );
            return ExitCode::FAILURE;
        }
    };
    let now = judged_at.realtime;
    if !judged_now {
        let keep = u64::from(retained.days).saturating_mul(retention::DAY);
        let held: Vec<retention::Waiting> = journals
            .iter()
            .flat_map(|(_, kept)| retention::past_by_their_stamps(kept, now, keep))
            .collect();
        if held.is_empty() {
            journal.say(
                Priority::Notice,
                &JOURNAL_RETENTION_DEFERRED,
                "the clock is not set yet: no file of the journal is judged by it",
            );
            return ExitCode::SUCCESS;
        }
        said_held(
            &held,
            "archived files",
            retained.days,
            "the clock is not set yet, so no file of the journal is judged by it",
            "let the machine reach a time server, or run on a hypervisor whose clock it reads \
             (atomos-time status says what it has heard)",
            journal,
        );
        return ExitCode::from(HELD);
    }
    let dating = match retained.keeper {
        Keeper::Steerer => retention::Dating::Recorded(&recorded),
        Keeper::Nothing => retention::Dating::Stamped,
    };
    removed_and_held(
        &journals,
        dating,
        Judged {
            at: judged_at,
            days: retained.days,
            running,
        },
        clocks,
        journal,
    )
}

/// What a round judges by: the clocks read `at`, the `days` kept, and the
/// boot `running` that writes the journal, where known.
#[derive(Debug, Clone, Copy)]
struct Judged {
    /// The clocks, read once the wall clock was known set.
    at: Reading,
    /// `retention.security_evidence`.
    days: u32,
    /// The boot that writes the journal.
    running: Option<[u8; 16]>,
}

/// Each of `journals` judged by `dating` as `judged` says: what has passed
/// its days removed and said, and what is kept although it has -- an
/// archive nothing dates yet, a file that could not be read, an active
/// file journald never archived -- said with what to do. Before each
/// removal the wall clock is read again from `clocks`: where it was
/// stepped since the judgement, nothing more is removed, and that is said.
/// Ends with a failure where a file could not be removed, or the kernel
/// would not say the time, else [`HELD`] where any is kept so.
fn removed_and_held(
    journals: &[(PathBuf, Vec<retention::Kept>)],
    dating: retention::Dating<'_>,
    judged: Judged,
    clocks: &mut dyn Clocks,
    journal: &mut dyn Journal,
) -> ExitCode {
    let keep = u64::from(judged.days).saturating_mul(retention::DAY);
    let mut failed = false;
    let mut stepped = false;
    let mut waiting = Vec::new();
    let mut unarchived = Vec::new();
    for (_, kept) in journals {
        let judgement = retention::judged(kept, dating, judged.at.realtime, keep, judged.running);
        for expired in &judgement.expired {
            if stepped {
                break;
            }
            match clocks.reading() {
                Ok(reading) if reading.stepped_since(judged.at) => {
                    stepped = true;
                    journal.say(
                        Priority::Notice,
                        &JOURNAL_RETENTION_DEFERRED,
                        format_args!(
                            "the clock was stepped by {} milliseconds since the journal was judged: \
                             nothing more is removed in this run, and the next judges it by \
                             the clock as it is then",
                            (i128::from(reading.realtime)
                                - i128::from(reading.monotonic)
                                - (i128::from(judged.at.realtime)
                                    - i128::from(judged.at.monotonic)))
                                / 1_000
                        ),
                    );
                }
                Ok(_) => failed |= !removed(expired, judged.days, journal),
                Err(error) => {
                    journal.say(
                        Priority::Error,
                        &CLOCK_STATE_UNREADABLE,
                        format_args!(
                            "the kernel would not say the time before a removal: {}",
                            said(&error)
                        ),
                    );
                    return ExitCode::FAILURE;
                }
            }
        }
        waiting.extend(judgement.waiting);
        unarchived.extend(judgement.unarchived);
    }
    let days = judged.days;
    if !waiting.is_empty() {
        said_held(
            &waiting,
            "archived files",
            days,
            "their boots' clocks were never recorded set and no record of the time service \
             follows them yet, a clock that was ahead stamped them, or they could not be read -- \
             a file not read is never dated by its name, a stamp of the clock journald had then",
            "they are dated once a later boot's clock is set, a damaged one by a record of the \
             time service after it; one that could not be opened stays until it can be, or until \
             journald's own share removes it; remove them by hand only knowing when they were \
             written",
            journal,
        );
    }
    if !unarchived.is_empty() {
        said_held(
            &unarchived,
            "active files",
            days,
            "journald has not archived them -- it begins a new file only when it writes to one, \
             and nothing has written to these since -- and only an archived file is removed here",
            "journalctl --rotate archives them, and the next run removes them",
            journal,
        );
    }
    if failed {
        ExitCode::FAILURE
    } else if waiting.is_empty() && unarchived.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(HELD)
    }
}

/// This machine's journal, `machine` its ID, in each of `directories`
/// that holds it, read, the steerer's records added to `clocks`; each file
/// that cannot be read, and a directory the journal must be in and is not,
/// said.
fn read_journals(
    directories: &[Directory],
    (machine, steerer): (&str, Option<retention::Steerer>),
    clocks: &mut retention::Clocks,
    journal: &mut dyn Journal,
) -> Vec<(PathBuf, Vec<retention::Kept>)> {
    let mut journals = Vec::new();
    for directory in directories {
        let path = directory.path.join(machine);
        if !path.is_dir() {
            if directory.required {
                journal.say(
                    Priority::Warning,
                    &JOURNAL_UNREAD,
                    format_args!(
                        "{} is not there, where this machine's journal is kept: nothing of it \
                         is judged",
                        path.display()
                    ),
                );
            }
            continue;
        }
        let (kept, unread) = retention::read(&path, steerer, clocks);
        for line in unread {
            journal.say(Priority::Warning, &JOURNAL_UNREAD, line);
        }
        journals.push((path, kept));
    }
    journals
}

/// Whose journal [`retain_journal`] judges: the machine's ID, which names
/// its directory, and the steerer whose records date it where the keeper is
/// the steerer -- or none, either said, where it cannot be read.
fn whose_journal(
    retained: &Retained,
    journal: &mut dyn Journal,
) -> Option<(String, Option<retention::Steerer>)> {
    let machine = match std::fs::read_to_string(&retained.machine) {
        Ok(machine) => machine.trim().to_owned(),
        Err(source) => {
            let error = Error::Unread {
                path: retained.machine.clone(),
                source,
            };
            journal.say(
                Priority::Error,
                &MACHINE_ID_UNREADABLE,
                format_args!(
                    "the machine's ID, which names its journal's directory: {}",
                    said(&error)
                ),
            );
            return None;
        }
    };
    let steerer = match retained.keeper {
        Keeper::Nothing => None,
        Keeper::Steerer => match steerer(&retained.accounts) {
            Ok(steerer) => Some(steerer),
            Err(error) => {
                journal.say(
                    Priority::Error,
                    &STEERER_ACCOUNT_UNREAD,
                    format_args!(
                        "the steerer, whose records date the journal: {}; nothing is judged",
                        said(&error)
                    ),
                );
                return None;
            }
        },
    };
    Some((machine, steerer))
}

/// The steerer as the machine's accounts at `accounts` number it: a
/// record is the steerer's by its number alone (decision 0295).
///
/// # Errors
///
/// [`Error::Unread`] where the accounts cannot be read,
/// [`Error::NoSteerer`] where they name no steerer, and
/// [`Error::RenumberedSteerer`] where they give it another number.
fn steerer(accounts: &Path) -> Result<retention::Steerer, Error> {
    let passwd = std::fs::read_to_string(accounts).map_err(|source| Error::Unread {
        path: accounts.to_owned(),
        source,
    })?;
    retention::Steerer::in_passwd(&passwd).map_err(|unnumbered| match unnumbered {
        retention::Unnumbered::Absent => Error::NoSteerer {
            path: accounts.to_owned(),
        },
        retention::Unnumbered::Renumbered(id) => Error::RenumberedSteerer {
            path: accounts.to_owned(),
            id,
        },
    })
}

/// How the clock of the boot that writes the journal, `running`, was set,
/// as `clocks` record it, said; or that it is not yet; or that no boot
/// could be named -- and then only a record that follows a file dates it.
fn said_of_the_running_boot(
    running: Option<[u8; 16]>,
    clocks: &retention::Clocks,
    journal: &mut dyn Journal,
) {
    let Some(boot) = running else {
        journal.say(
            Priority::Warning,
            &RUNNING_BOOT_UNDATED,
            "the boot that writes the journal could not be named -- no active system.journal \
             was read: a file of a boot never recorded set is dated only by a record that \
             follows it",
        );
        return;
    };
    let named = hex::encode(boot);
    match clocks.first(&boot) {
        Some(retention::Setting {
            realtime,
            stepped: Some(nanoseconds),
        }) => journal.say(
            Priority::Info,
            &RUNNING_BOOT_CLOCK_SET,
            format_args!(
                "the running boot {named}'s clock was set by the time service: stepped by \
                 {nanoseconds} nanoseconds, recorded at {} s since 1970",
                realtime / 1_000_000
            ),
        ),
        Some(retention::Setting { realtime, .. }) => journal.say(
            Priority::Info,
            &RUNNING_BOOT_CLOCK_SET,
            format_args!(
                "the running boot {named}'s clock was set by the time service: found right and \
                 said synchronised at {} s since 1970",
                realtime / 1_000_000
            ),
        ),
        None => journal.say(
            Priority::Notice,
            &RUNNING_BOOT_UNDATED,
            format_args!(
                "the running boot {named}'s clock is not recorded set by the time service yet: \
                 its files wait for its record"
            ),
        ),
    }
}

/// `expired` removed and said, kept for `days`; whether it is gone.
fn removed(expired: &retention::Expired, days: u32, journal: &mut dyn Journal) -> bool {
    let moment = expired.dated.moment() / 1_000_000;
    let how = match expired.dated {
        retention::Dated::Stamped(_) => "as stamped".to_owned(),
        retention::Dated::Moved { stamp, by } => format!(
            "stamped {} s since 1970, {} s later by the clock its boot's time service set",
            stamp / 1_000_000,
            by / 1_000_000
        ),
        retention::Dated::Followed { stamp, .. } => format!(
            "stamped {} s since 1970 by a clock the time service never set, and written before \
             the record of a later boot's that follows it",
            stamp / 1_000_000
        ),
        retention::Dated::Damaged { named, .. } => format!(
            "it is damaged, and named {} s since 1970 by the clock journald had then: dated by \
             the record of the time service that follows it in its sequence",
            named / 1_000_000
        ),
    };
    match retention::remove(&expired.path) {
        Ok(retention::Removal::Removed) => journal.say(
            Priority::Info,
            &JOURNAL_FILE_REMOVED,
            format_args!(
                "removed {}: its newest entry was written {moment} s since 1970 ({how}), more \
                 than the security evidence's {days} days ago",
                expired.path.display(),
            ),
        ),
        Ok(retention::Removal::Gone) => {}
        Err(error) => {
            journal.say(
                Priority::Error,
                &JOURNAL_FILE_NOT_REMOVED,
                format_args!(
                    "{} could not be removed: {}",
                    expired.path.display(),
                    said(&error)
                ),
            );
            return false;
        }
    }
    true
}

/// The files `held` -- `what` they are -- kept although their stamps say
/// `days` have passed, said with `why`, the room they take, journald's own
/// bound on it and what to do: a warning, never a removal.
fn said_held(
    held: &[retention::Waiting],
    what: &str,
    days: u32,
    why: &str,
    what_to_do: &str,
    journal: &mut dyn Journal,
) {
    let bytes: u64 = held.iter().map(|file| file.size).sum();
    let files: Vec<String> = held
        .iter()
        .map(|file| match file.unread {
            None => format!(
                "{} (stamped {} s since 1970)",
                file.path.display(),
                file.stamped / 1_000_000
            ),
            Some(why) => format!(
                "{} (named {} s since 1970; {})",
                file.path.display(),
                file.stamped / 1_000_000,
                match why {
                    retention::Unreadable::Opened => "it could not be opened",
                    retention::Unreadable::Damaged => "it is damaged",
                }
            ),
        })
        .collect();
    journal.say(
        Priority::Warning,
        &JOURNAL_FILES_HELD,
        format_args!(
            "{} {what} of the journal, {bytes} bytes, are past the security evidence's {days} days by \
             their stamps and kept: {why}. journald removes the oldest of its files \
             itself once all of them take its share, {JOURNALD_SHARE}, so they never fill it. \
             What to do: {what_to_do}. Kept: {}",
            held.len(),
            files.join(", ")
        ),
    );
}

/// `atomos-time steer`: every connection to `listener` -- the socket
/// systemd made at [`Context::socket`] -- answered in turn, from the
/// socket's owner alone: the synchronising process's account, which
/// systemd gave the socket to. Returns only where no connection can be
/// taken any more.
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, 05-servingusers5's to move (decision 0381)"
)]
pub fn steer<K: Kernel>(
    listener: &OwnedFd,
    owner: u32,
    steerer: &mut Steerer<K>,
    journal: &mut dyn Journal,
) -> ExitCode {
    // The state of the clock last said, across connections: the steerer
    // runs once a boot.
    let mut told = None;
    loop {
        let connection = match accept(listener) {
            Ok(connection) => connection,
            Err(error) => {
                journal.say(
                    Priority::Error,
                    &TIME_SERVICE_ENDED,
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
            journal.say(
                Priority::Warning,
                &STEERING_PEER_REFUSED,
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
    journal: &mut dyn Journal,
) {
    let mut message = [0_u8; steering::REQUEST_LENGTH + 1];
    loop {
        let (put, came) = match recv(&connection, &mut message, RecvFlags::TRUNC) {
            Ok((_, 0)) => return,
            Ok(received) => received,
            Err(error) => {
                journal.say(
                    Priority::Warning,
                    &STEERING_REQUEST_FAILED,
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
            Err(malformed) => journal.say(
                Priority::Warning,
                &STEERING_REQUEST_FAILED,
                format_args!(
                    "a request that is none, of {came} bytes: {}",
                    said(&malformed)
                ),
            ),
        }
        if let Err(error) = sent {
            journal.say(
                Priority::Warning,
                &STEERING_REQUEST_FAILED,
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
    journal: &mut dyn Journal,
) {
    match (request, reply, raised) {
        (_, Reply::Refused(refusal), _) => journal.say(
            Priority::Warning,
            refusal_of(request),
            format_args!("refused {request}: {}", said(&refusal)),
        ),
        (Request::Step(nanoseconds), Reply::Applied(_), _) => {
            Record::Stepped(nanoseconds).said(journal);
        }
        (Request::Raise { to }, Reply::Applied(_), Some(by)) => journal.say(
            Priority::Notice,
            &CLOCK_RAISED,
            format_args!(
                "the clock raised to the time saved at {to}, by {}.{:03} seconds",
                by / 1_000_000_000,
                by % 1_000_000_000 / 1_000_000
            ),
        ),
        (Request::Leap(leap), Reply::Applied(_), _) if *told != Some(leap) => {
            *told = Some(leap);
            Record::Now(leap).said(journal);
        }
        _ => {}
    }
}

/// The catalogue's message a refusal of `request` is said by, on either
/// side of the steerer's socket: a step's own, as a step refused is the
/// steerer holding the bound decision 0207 sets, or any other change's.
#[must_use]
pub fn refusal_of(request: Request) -> &'static Message {
    match request {
        Request::Step(_) => &CLOCK_STEP_REFUSED,
        _ => &CLOCK_CHANGE_REFUSED,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use atomos_journal::message::time::{
        CLOCK_STATUS_SET, JOURNAL_FILE_REMOVED, STEERING_REQUEST_FAILED,
    };
    use atomos_journal::{Priority, Recording};
    use proptest::prelude::*;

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

    /// Verifies: REQ-TIME-246. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_connection_that_cannot_be_read_or_answered_is_let_go() {
        let mut steerer = Steerer::new(Taking::default(), Bounds::of_the_image(0));
        // No socket at all: nothing read.
        let file = std::fs::File::open("/dev/null").expect("opened");
        let mut journal = Recording::default();
        answer(&file, &mut steerer, &mut None, &mut journal);
        assert_eq!(journal.said(), ["steering-request-failed"]);
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        // A request whose peer left before its reply: done, the reply not
        // sent.
        let (peer, connection) = UnixDatagram::pair().expect("a pair");
        peer.send(&Request::Frequency(1e-6).written())
            .expect("sent");
        drop(peer);
        let mut journal = Recording::default();
        answer(&connection, &mut steerer, &mut None, &mut journal);
        assert_eq!(journal.of(&STEERING_REQUEST_FAILED).len(), 1, "{journal:?}");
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

    /// Verifies: REQ-TIME-30. Technique: scenario. Oracle: specification.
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

    /// Verifies: REQ-TIME-191. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_state_of_the_clock_is_said_once_until_it_changes() {
        // The controller tells the kernel the clock's state with each of
        // its words, a second apart: said at the first, and again only
        // where it is another -- across connections, as the steerer runs
        // once a boot. A journal line a second, all day, said nothing.
        let mut steerer = Steerer::new(Taking::default(), Bounds::of_the_image(0));
        let mut told = None;
        let mut journal = Recording::default();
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
        let statuses: Vec<(Priority, &str)> = journal
            .of(&CLOCK_STATUS_SET)
            .iter()
            .map(|entry| (entry.priority, entry.fields[0].1.as_str()))
            .collect();
        assert_eq!(
            statuses,
            [
                (Priority::Info, "unsynchronised"),
                (Priority::Info, "synchronised"),
                (Priority::Info, "unsynchronised")
            ]
        );
        assert_eq!(journal.entries.len(), 3, "{journal:?}");
        assert_eq!(steerer.kernel().0.len(), 6, "every state told the kernel");
    }

    /// Verifies: REQ-TIME-93. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_dated_by_a_later_boot_s_record_is_said_so_when_it_goes() {
        // Decision 0295: a boot never recorded set is dated by the first
        // record that follows it in its sequence; its removal says both its
        // own stamp and that record's moment, the one it was judged by.
        let directory = tempfile::TempDir::new().expect("a directory");
        let path = directory.path().join("system@never-set.journal");
        std::fs::write(&path, b"").expect("written");
        let expired = crate::retention::Expired {
            path: path.clone(),
            dated: crate::retention::Dated::Followed {
                stamp: 1_000_000_000_000,
                record: 1_700_000_000_000_000,
            },
        };
        let mut journal = Recording::default();
        assert!(super::removed(&expired, 7, &mut journal));
        assert!(!path.exists());
        said_removed(&journal, &path, ["1700000000", "1000000"]);
    }

    /// Verifies: REQ-TIME-93. Technique: partition. Oracle: specification.
    #[test]
    fn a_damaged_file_dated_by_a_record_after_it_is_said_so_when_it_goes() {
        // The security review of 2026-12-23: a damaged file is dated only
        // by the time service's record after the next file of its kind;
        // its removal says the moment its name gives and that it was not
        // judged by that, but by the record.
        let directory = tempfile::TempDir::new().expect("a directory");
        let path = directory.path().join("system@damaged.journal");
        std::fs::write(&path, b"no journal at all").expect("written");
        let expired = crate::retention::Expired {
            path: path.clone(),
            dated: crate::retention::Dated::Damaged {
                named: 1_000_000_000_000,
                record: 1_700_000_000_000_000,
            },
        };
        let mut journal = Recording::default();
        assert!(super::removed(&expired, 7, &mut journal));
        assert!(!path.exists());
        said_removed(&journal, &path, ["1700000000", "1000000"]);
    }

    /// That `journal` said the one removal of `path`, its moments --
    /// the one it was judged by, then its own -- in seconds since 1970:
    /// the data the entry carries, which a stream keeps in its text alone.
    fn said_removed(journal: &Recording, path: &std::path::Path, moments: [&str; 2]) {
        let [entry] = journal.of(&JOURNAL_FILE_REMOVED)[..] else {
            panic!("one removal: {journal:?}");
        };
        assert_eq!(entry.priority, Priority::Info);
        assert!(
            entry.text.contains(&path.display().to_string()),
            "{entry:?}"
        );
        let at = moments.map(|moment| entry.text.find(&format!(" {moment} s since 1970")));
        assert!(
            matches!(at, [Some(judged), Some(own)] if judged < own),
            "{entry:?}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-95. Technique: property, boundary. Oracle: specification.
        ///
        /// Property (the security review of 2026-12-23): the wall clock
        /// stepped either way by more than a slew moves it -- a millisecond
        /// and a thousandth of the time between the readings -- is always
        /// seen, so no file is removed by a clock that moved since the
        /// judgement; slewed at up to the kernel's 500 parts per million, it
        /// never is. Its inputs are boundary values, generated.
        #[test]
        fn a_step_either_way_is_seen_and_a_slew_is_not(
            elapsed in 0u64..3_600_000_000,
            beyond in 1u64..1_000_000_000_000,
            back in any::<bool>(),
            ppm in 0u64..=500,
        ) {
            let earlier = super::Reading {
                realtime: 1_800_000_000_000_000,
                monotonic: 1_000_000_000,
            };
            let slewed = elapsed * ppm / 1_000_000;
            let later = |by: i128| super::Reading {
                realtime: u64::try_from(
                    i128::from(earlier.realtime) + i128::from(elapsed) + by,
                )
                .unwrap_or(0),
                monotonic: earlier.monotonic + elapsed,
            };
            for sign in [1_i128, -1] {
                prop_assert!(!later(sign * i128::from(slewed)).stepped_since(earlier));
            }
            let step = i128::from(1_000 + elapsed / 1_000 + beyond);
            let signed = if back { -step } else { step };
            prop_assert!(later(signed).stepped_since(earlier));
        }
    }
}
