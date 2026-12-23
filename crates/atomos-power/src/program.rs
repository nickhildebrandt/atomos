// SPDX-License-Identifier: Apache-2.0

//! The service (decision 0202): the machine's knobs found once, the
//! profile the person last chose taken up, its row written before anything
//! else is served where the service acts -- the boot's power settings
//! (M5.27's processor part) --
//! and then a loop that waits for the kernel's announcement of a power
//! supply's change, a call on its socket, the firmware's switch of its
//! platform profile, or, on battery alone, a minute.
//!
//! **No timer on mains.** A machine on mains whose settings all took is
//! woken by nothing but the kernel's announcements and marks and its
//! callers, and reads its supplies again only for an announcement of a
//! power supply's; on battery they are read again each [`Pace::look`] too,
//! since not every battery's firmware announces every percent. Each wakeup
//! decides the profile, and writes its row only where it differs from the
//! row in force, each value read back.
//!
//! **A machine's defaults stand until someone acts.** Where no profile was
//! kept and the machine has no battery -- a server, a desktop never
//! switched -- nothing is written: the kernel's and the firmware's
//! defaults stay (Q-631), and the state says so. A hold makes the service
//! write while it lasts, and the settings it found at its start are written
//! back once it ends; a choice is kept, for the next boot too.
//!
//! **The firmware's own switch is followed.** A maker's key that switches
//! the platform profile (`sysfs_notify`, waited for as `POLLPRI`) is the
//! person's choice of the profile it stands for, as power-profiles-daemon
//! takes it. A setting that did not read back as written is written again,
//! after a second, then twice as long each time, up to an hour.
//!
//! What it says goes to the journal, each line with its priority: what
//! the machine offers, once; each row written, at `info`, and each value
//! the hardware did not take, at `warning`; the low battery's hold placed,
//! at `notice`, and ended, at `info`.

use std::fmt::Display;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::notify::Supervisor;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::Waiting as Blocking;
use atomos_syscall::net::netlink::uevent::{self, Announcement, Heard};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::interface::State;
use crate::machine::{self, Machine};
use crate::policy::{Battery, Policy, Turn};
use crate::profile::Profile;
use crate::row::{self, Applied, Setting};
use crate::seat::{SEAT, Seat};
use crate::server::Server;
use crate::supply::{self, Supply};

/// The service's socket, `org.atomos.Power`, in its runtime directory.
pub const SOCKET: &str = "/run/atomos-power/org.atomos.Power";

/// Where the profile the person chose is kept across restarts, in the
/// service's state directory.
pub const REMEMBERED: &str = "/var/lib/atomos-power/profile";

/// How the service paces what it does again by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// How often the supplies are read again on battery.
    pub look: Duration,
    /// How long after a setting did not read back as written it is
    /// written again, the first time.
    pub retry: Duration,
    /// The longest the wait before writing again grows to, doubled each
    /// time.
    pub patience: Duration,
}

impl Pace {
    /// A machine's pace: a minute's look on battery, a write again after a
    /// second, then two, four, up to an hour.
    pub const MACHINE: Self = Self {
        look: Duration::from_mins(1),
        retry: Duration::from_secs(1),
        patience: Duration::from_hours(1),
    };
}

/// The places the service reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The kernel's sysfs.
    pub sysfs: PathBuf,
    /// The socket.
    pub socket: PathBuf,
    /// The seat whose user may change the profile.
    pub seat: PathBuf,
    /// The profile the person chose, kept.
    pub remembered: PathBuf,
}

impl Places {
    /// The places on a machine.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            sysfs: PathBuf::from("/sys"),
            socket: PathBuf::from(SOCKET),
            seat: PathBuf::from(SEAT),
            remembered: PathBuf::from(REMEMBERED),
        }
    }
}

/// Why the service cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel's announcements could not be listened to.
    #[error("the kernel's announcements of power supplies could not be listened to")]
    Listen(#[source] Errno),
    /// They could not be waited for.
    #[error("the kernel's announcements could not be waited for")]
    Wait(#[source] Errno),
    /// They ended.
    #[error("the kernel's announcements ended")]
    Ended,
}

/// How the service waits: for the kernel's announcements and for what its
/// socket's connections send, or for time to pass.
pub trait Waiting {
    /// Waits until the kernel announces something, one of `watched` is
    /// ready, or `longest` has passed where it says a time; says whether
    /// the kernel announced anything, every announcement read.
    ///
    /// # Errors
    ///
    /// [`Error`], where the announcements cannot be waited for.
    fn wait(
        &mut self,
        watched: &[(BorrowedFd<'_>, PollFlags)],
        longest: Option<Duration>,
    ) -> Result<bool, Error>;
}

/// Whether an announcement of the kernel's is of a power supply's: only
/// those make the supplies be read again.
#[must_use]
pub fn names_a_supply(announcement: &Announcement<'_>) -> bool {
    announcement.subsystem() == b"power_supply"
}

/// The kernel's announcements of its devices -- a power supply plugged,
/// unplugged, charged -- on a socket of their own. What they say is not
/// read: an announcement says only that the supplies are to be read
/// again, from sysfs, where the kernel says them whole. One buffer, of the
/// longest announcement, is kept for every read, as PID 1 keeps its own.
#[derive(Debug)]
pub struct Kernel {
    announcements: OwnedFd,
    buffer: Vec<u8>,
}

impl Kernel {
    /// Listening to the kernel's announcements: a netlink socket of
    /// `NETLINK_KOBJECT_UEVENT` in the kernel's group, which a process
    /// without privilege may join.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`], where the kernel refuses.
    pub fn open() -> Result<Self, Error> {
        uevent::listen(Blocking::Returns)
            .map(Self::over)
            .map_err(Error::Listen)
    }

    /// Announcements that come on `announcements`, which does not wait.
    #[must_use]
    pub fn over(announcements: OwnedFd) -> Self {
        Self {
            announcements,
            buffer: vec![0; uevent::LONGEST],
        }
    }

    /// Every announcement waiting, read and passed over; whether one was
    /// a supply's, or one was lost. The program installs no signal
    /// handler, so that no call is interrupted (`EINTR`).
    fn drained(&mut self) -> Result<bool, Error> {
        let mut any = false;
        while let Some(heard) =
            uevent::receive(&self.announcements, &mut self.buffer).map_err(Error::Wait)?
        {
            any |= of_a_supply(&heard)?;
        }
        Ok(any)
    }
}

/// Whether what one read of the kernel's announcements heard may have been
/// a supply's change: an announcement of one; and what was lost to a burst
/// that ran the socket's buffer over (`ENOBUFS`, as udev's coldplug makes
/// one) or could not be read, as one of them may have been.
///
/// # Errors
///
/// [`Error::Ended`] where the socket ended.
fn of_a_supply(heard: &Heard<'_>) -> Result<bool, Error> {
    match heard {
        Heard::Announced(announcement) => Ok(names_a_supply(announcement)),
        Heard::Refused(_) | Heard::Lost => Ok(true),
        Heard::Ended => Err(Error::Ended),
    }
}

impl Waiting for Kernel {
    fn wait(
        &mut self,
        watched: &[(BorrowedFd<'_>, PollFlags)],
        longest: Option<Duration>,
    ) -> Result<bool, Error> {
        let timeout = longest.map(|longest| Timespec {
            tv_sec: i64::try_from(longest.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(longest.subsec_nanos()),
        });
        let mut asked: Vec<PollFd<'_>> = Vec::with_capacity(watched.len() + 1);
        asked.push(PollFd::new(&self.announcements, PollFlags::IN));
        asked.extend(
            watched
                .iter()
                .map(|(descriptor, events)| PollFd::new(descriptor, *events)),
        );
        atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut asked, timeout.as_ref())
        })
        .map_err(Error::Wait)?;
        if asked[0].revents().is_empty() {
            Ok(false)
        } else {
            self.drained()
        }
    }
}

/// Says `text` to `journal` at `priority`: the one place the program writes
/// a line (§5d rule 27).
pub fn say(journal: &mut dyn Write, priority: Priority, text: impl Display) {
    // A journal that cannot be written to has nobody to tell.
    let _ = writeln!(journal, "{priority}atomos-power: {text}");
}

/// The profile kept at `file`; none where none is, or what is there names
/// none, said.
fn remembered(file: &Path, journal: &mut dyn Write) -> Option<Profile> {
    match std::fs::read_to_string(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => {
            say(
                journal,
                Priority::Warning,
                format!(
                    "the profile chosen last could not be read from {}, and balanced is taken: {}",
                    file.display(),
                    said(&error)
                ),
            );
            None
        }
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|error| {
                say(
                    journal,
                    Priority::Warning,
                    format!(
                        "{} names no profile, and balanced is taken: {}",
                        file.display(),
                        said(&error)
                    ),
                );
            })
            .ok(),
    }
}

/// `profile` kept at `file`: written beside it, made lasting, and renamed
/// over it, the rename made lasting too -- so that a power cut leaves the
/// one or the other, whole.
fn remember(file: &Path, profile: Profile) -> io::Result<()> {
    let beside = file.with_extension("new");
    let mut kept = File::create(&beside)?;
    kept.write_all(format!("{}\n", profile.word()).as_bytes())?;
    kept.sync_all()?;
    std::fs::rename(&beside, file)?;
    File::open(file.parent().unwrap_or(Path::new("/")))?.sync_all()
}

/// The supply `sysfs` says, every supply passed over said.
fn supplied(sysfs: &Path, journal: &mut dyn Write) -> Supply {
    let (sources, unread) = supply::listed(sysfs);
    for unread in unread {
        say(journal, Priority::Warning, said(&unread));
    }
    Supply::of(&sources)
}

/// What the row in force is, and what came of it.
struct Written {
    row: Vec<Setting>,
    applied: Vec<Applied>,
}

/// The firmware's platform profile, held open: the kernel marks it when
/// the firmware switches it (`POLLPRI`), and a read through it waits anew.
struct Platform {
    file: File,
    /// What it read last.
    seen: Option<String>,
}

impl Platform {
    /// The platform profile under `sysfs`, where the machine has one.
    fn opened(sysfs: &Path, machine: &Machine) -> Option<Self> {
        machine.platform.as_ref()?;
        let mut platform = Self {
            file: File::open(sysfs.join(machine::PLATFORM_PROFILE)).ok()?,
            seen: None,
        };
        platform.changed();
        Some(platform)
    }

    /// What it reads now, where that is not what it read last.
    fn changed(&mut self) -> Option<String> {
        let mut read = String::new();
        self.file.seek(SeekFrom::Start(0)).ok()?;
        self.file.read_to_string(&mut read).ok()?;
        let read = read.trim().to_owned();
        (self.seen.as_ref() != Some(&read)).then(|| {
            self.seen = Some(read.clone());
            read
        })
    }
}

/// The machine under `places.sysfs` found and said.
fn found(places: &Places, journal: &mut dyn Write) -> Machine {
    let machine = Machine::found(&places.sysfs);
    let offered = row::offered(&machine);
    say(
        journal,
        Priority::Info,
        format!(
            "{} frequency policies ({}), {} processors with a bias, a platform profile {}; it offers {}",
            machine.policies.len(),
            machine
                .policies
                .first()
                .map_or("no driver", |policy| policy.driver.word()),
            machine.biased.len(),
            machine.platform.as_ref().map_or_else(
                || "none".to_owned(),
                |choices| format!("of {}", choices.join(", "))
            ),
            if offered.is_empty() {
                "no profile".to_owned()
            } else {
                offered
                    .iter()
                    .map(|profile| profile.word())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
    );
    machine
}

/// The low battery's hold, placed or ended, said.
fn turned(turn: Turn, supply: Supply, journal: &mut dyn Write) {
    match turn {
        Turn::Placed => say(
            journal,
            Priority::Notice,
            format!("{supply}: power-saver is held until the machine is on mains"),
        ),
        Turn::Ended => say(
            journal,
            Priority::Info,
            "on mains again: the low battery's hold of power-saver ended",
        ),
        Turn::None => {}
    }
}

/// The service's state between its wakeups.
struct Service<'a> {
    places: &'a Places,
    pace: Pace,
    machine: Machine,
    policy: Policy,
    /// The settings the machine had at the start, where balanced writes.
    own: Vec<Setting>,
    /// The row in force; none while nothing was written since the start.
    written: Option<Written>,
    /// The profile kept.
    kept: Option<Profile>,
    /// Whether a person chose since it was kept.
    chose: bool,
    /// The firmware's platform profile, followed.
    platform: Option<Platform>,
    /// When the supplies are looked at again on battery.
    look: Instant,
    /// How long the last wait before writing again was, and when the row
    /// is written again: while a setting does not read back as written.
    retry: Option<(Duration, Instant)>,
}

impl<'a> Service<'a> {
    /// The service of the machine under `places`, its kept profile's row
    /// written where it acts.
    fn started(places: &'a Places, pace: Pace, journal: &mut dyn Write) -> Self {
        let machine = found(places, journal);
        let own = row::own(&places.sysfs, &machine);
        let platform = Platform::opened(&places.sysfs, &machine);
        let kept = remembered(&places.remembered, journal);
        let supply = supplied(&places.sysfs, journal);
        let policy = Policy::new(
            kept.unwrap_or(Profile::Balanced),
            row::offered(&machine),
            supply,
        );
        if policy.battery() == Battery::Held {
            turned(Turn::Placed, supply, journal);
        }
        let mut service = Self {
            places,
            pace,
            machine,
            policy,
            own,
            written: None,
            kept,
            chose: false,
            platform,
            look: Instant::now() + pace.look,
            retry: None,
        };
        service.enforce(journal);
        service
    }

    /// Whether the service writes the policy's rows: where a profile is
    /// kept, the machine has a battery, or a program holds one. Otherwise
    /// the machine keeps its kernel's and firmware's settings (Q-631:
    /// servers keep them).
    fn acting(&self) -> bool {
        self.kept.is_some()
            || self.policy.supply().battery.is_some()
            || !self.policy.holds().is_empty()
    }

    /// The state the interface says.
    fn state(&self) -> State {
        State::of(
            &self.policy,
            &self.machine.degraded(&self.places.sysfs),
            self.written
                .as_ref()
                .map_or(&[][..], |written| written.applied.as_slice()),
            !self.acting(),
        )
    }

    /// The supplies read again, where the kernel announced a change or
    /// the look on battery is due.
    fn looked(&mut self, announced: bool, journal: &mut dyn Write) {
        let now = Instant::now();
        let due = self.policy.supply().on_battery() && now >= self.look;
        if !(announced || due) {
            return;
        }
        self.look = now + self.pace.look;
        let turn = self.policy.supplied(supplied(&self.places.sysfs, journal));
        turned(turn, self.policy.supply(), journal);
    }

    /// The firmware's platform profile read again: where it was switched
    /// by other hands than the service's to a choice that stands for
    /// another profile, that profile chosen, every hold ended and told
    /// through `server`.
    fn followed(&mut self, server: &mut Server, journal: &mut dyn Write) {
        let Some(choice) = self.platform.as_mut().and_then(Platform::changed) else {
            return;
        };
        let Some(profile) = row::followed(&choice) else {
            say(
                journal,
                Priority::Info,
                format!(
                    "the firmware switched its platform profile to {choice}, which no power profile stands for"
                ),
            );
            return;
        };
        if profile == self.policy.active() {
            return;
        }
        match self.policy.choose(profile) {
            Ok(ended) => {
                server.ended(&ended);
                self.chose = true;
                say(
                    journal,
                    Priority::Info,
                    format!(
                        "the firmware switched its platform profile to {choice}: {profile} is chosen"
                    ),
                );
            }
            Err(refused) => say(
                journal,
                Priority::Info,
                format!(
                    "the firmware switched its platform profile to {choice}, and {}",
                    said(&refused)
                ),
            ),
        }
    }

    /// The profile chosen kept; the policy's row written where the service
    /// acts and the row differs from the one in force, the machine's own
    /// settings written back where it no longer acts, and either written
    /// again where a setting did not read back and the wait is over.
    fn enforce(&mut self, journal: &mut dyn Write) {
        let chosen = self.policy.chosen();
        if std::mem::take(&mut self.chose) && self.kept != Some(chosen) {
            self.kept = Some(chosen);
            if let Err(error) = remember(&self.places.remembered, chosen) {
                say(
                    journal,
                    Priority::Warning,
                    format!(
                        "the profile chosen, {chosen}, could not be kept at {}: {}",
                        self.places.remembered.display(),
                        said(&error)
                    ),
                );
            }
        }
        let supply = self.policy.supply();
        let active = self.policy.active();
        let (row, what) = if self.acting() {
            (
                row::row(&self.machine, active, supply.on_battery()),
                format!("{active} is in force, {supply}"),
            )
        } else if self.written.is_some() {
            (
                self.own.clone(),
                "nothing is kept or held: the machine's own settings are back".to_owned(),
            )
        } else {
            return;
        };
        let due = self.retry.is_some_and(|(_, at)| Instant::now() >= at);
        if due
            || self
                .written
                .as_ref()
                .is_none_or(|written| written.row != row)
        {
            self.write(row, &what, journal);
        }
    }

    /// `row` written and said -- written again, said only where other
    /// settings than the last time did not read back -- and the next write
    /// again set where one did not.
    fn write(&mut self, row: Vec<Setting>, what: &str, journal: &mut dyn Write) {
        let applied = row::apply(&self.places.sysfs, &row);
        // The service's own write is no switch of the firmware's.
        if let Some(platform) = &mut self.platform {
            platform.changed();
        }
        let unmet = |applied: &[Applied]| {
            applied
                .iter()
                .filter(|applied| !applied.met())
                .map(|applied| applied.setting.clone())
                .collect::<Vec<_>>()
        };
        let missed = unmet(&applied);
        let again = self.written.as_ref().filter(|written| written.row == row);
        if again.is_none_or(|written| unmet(&written.applied) != missed) {
            say(
                journal,
                Priority::Info,
                format!(
                    "{what}: {} of {} settings read back as written",
                    applied.len() - missed.len(),
                    applied.len()
                ),
            );
            for unmet in applied.iter().filter(|applied| !applied.met()) {
                say(journal, Priority::Warning, unmet);
            }
        }
        let waited = match (again, self.retry) {
            (Some(_), Some((waited, _))) => (waited * 2).min(self.pace.patience),
            _ => self.pace.retry,
        };
        self.retry = (!missed.is_empty()).then(|| (waited, Instant::now() + waited));
        self.written = Some(Written { row, applied });
    }

    /// How long the next wait may last: until the look on battery or the
    /// next write again, whichever comes first; on mains with every
    /// setting taken, nothing.
    fn longest(&self) -> Option<Duration> {
        let look = self.policy.supply().on_battery().then_some(self.look);
        let next = match (look, self.retry.map(|(_, at)| at)) {
            (Some(look), Some(retry)) => Some(look.min(retry)),
            (look, retry) => look.or(retry),
        };
        next.map(|next| next.saturating_duration_since(Instant::now()))
    }

    /// What the service waits on besides its socket: the platform profile,
    /// for the firmware's switch.
    fn watched(&self) -> Option<(BorrowedFd<'_>, PollFlags)> {
        self.platform
            .as_ref()
            .map(|platform| (platform.file.as_fd(), PollFlags::PRI))
    }
}

/// The service run until it cannot go on: the machine under
/// `places.sysfs` read, its kept profile's row written where it acts,
/// `supervisor` told it is ready once the socket listens, and every wakeup
/// `waiting` brings served. The exit status: 1 where the kernel's
/// announcements could not be listened to or fail, or the socket cannot be
/// bound -- the boot's row written all the same.
pub fn serve(
    places: &Places,
    supervisor: &mut dyn Supervisor,
    waiting: Result<impl Waiting, Error>,
    journal: &mut dyn Write,
    pace: Pace,
) -> u8 {
    // The boot's row first: a machine whose service cannot go on keeps it.
    let mut service = Service::started(places, pace, journal);
    let mut waiting = match waiting {
        Ok(waiting) => waiting,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return 1;
        }
    };
    let mut server = match Server::bind(&places.socket) {
        Ok(server) => server,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the socket {} could not be bound: {}",
                    places.socket.display(),
                    said(&error)
                ),
            );
            return 1;
        }
    };
    supervisor.tell("READY=1");
    let seat = Seat::at(&places.seat);
    let mut announced = false;
    loop {
        service.looked(announced, journal);
        service.followed(&mut server, journal);
        let state = service.state();
        // What changed since the last round without a cause of its own --
        // a lap, the heat -- is sent before a new subscriber is told it.
        server.publish(&state);
        service.chose |= server.serve(&mut service.policy, &state, &seat).chose;
        service.enforce(journal);
        server.publish(&service.state());
        for (priority, note) in server.notes() {
            say(journal, priority, note);
        }
        // A hold whose connection failed as its replies were sent ends,
        // and the next round decides again at once.
        let mut released = false;
        for id in server.flush() {
            released |= service.policy.release(id);
        }
        let longest = if released || server.ready() {
            Some(Duration::ZERO)
        } else {
            service.longest()
        };
        let mut watched = server.watched();
        watched.extend(service.watched());
        announced = match waiting.wait(&watched, longest) {
            Ok(announced) => announced,
            Err(error) => {
                say(journal, Priority::Error, said(&error));
                return 1;
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    use atomos_syscall::net::netlink::uevent::{self, Announcement, Heard, Refusal};

    use super::{Error, Kernel, of_a_supply};

    #[test]
    fn one_buffer_of_the_longest_announcement_is_kept_for_every_read() {
        let (sent, heard) = UnixDatagram::pair().expect("a pair of datagram sockets");
        heard.set_nonblocking(true).expect("reads that do not wait");
        let mut kernel = Kernel::over(OwnedFd::from(heard));
        let kept = (kernel.buffer.as_ptr(), uevent::LONGEST);
        let supply = b"change@/devices/LNXSYSTM:00/AC\0ACTION=change\0\
                       DEVPATH=/devices/LNXSYSTM:00/AC\0SUBSYSTEM=power_supply\0SEQNUM=4211\0";
        for _ in 0..2 {
            sent.send(supply).expect("an announcement sent");
            assert!(matches!(kernel.drained(), Ok(true)));
            assert_eq!((kernel.buffer.as_ptr(), kernel.buffer.len()), kept);
        }
    }

    #[test]
    fn a_lost_or_unread_announcement_makes_the_supplies_be_read_and_an_end_ends() {
        let net =
            b"add@/devices/virtual/net/veth0\0ACTION=add\0DEVPATH=/devices/virtual/net/veth0\0\
                    SUBSYSTEM=net\0SEQNUM=4212\0";
        let net = Announcement::read(net).expect("an announcement in the kernel's form");
        assert!(matches!(of_a_supply(&Heard::Announced(net)), Ok(false)));
        assert!(matches!(of_a_supply(&Heard::Lost), Ok(true)));
        assert!(matches!(
            of_a_supply(&Heard::Refused(Refusal::Header)),
            Ok(true)
        ));
        assert!(matches!(of_a_supply(&Heard::Ended), Err(Error::Ended)));
    }
}
