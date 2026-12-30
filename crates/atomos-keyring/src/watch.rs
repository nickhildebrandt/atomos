// SPDX-License-Identifier: Apache-2.0

//! The expiry watch (Q-162, Q-202): the internal CA's root, and the servers'
//! intermediate the keyring issued from it, looked at when the keyring starts
//! and every day after -- on a machine whose units are given them.
//!
//! The root lasts ten years and is renewed by hand: `atomos key rotate
//! ca-root` where the configuration is, an image built with the vault it
//! changed, and the new root given to every device that trusts the old one.
//! From [`WARNED`] days before it ends, the watch says so every day, as
//! critical, which the keyring's unit puts on the console as well as in the
//! journal.
//!
//! The intermediate lasts a year from the start it was issued at, and a
//! machine up for longer is not left serving one that has ended: [`RENEWED`]
//! days before it does, the watch issues another, gives it from then on, and
//! asks systemd over the system bus to restart the units given it, which
//! take it as they start. Nothing is renewed by hand. Not where the root ends
//! first, as another would end with it: the root's line is the one to heed
//! then. A unit systemd did not restart is asked for again at the next look.
//!
//! Nor is one served that has not begun: an intermediate begins an hour
//! before the clock it was issued by, and a clock set back past that since --
//! one that ran ahead before its keeper set it, as on the virtual clock of the
//! long run (measurement 0108) -- finds it not yet valid, as every client
//! does. The watch issues another at its next look: a minute later in the
//! long run, as shipped a day, as a clock step does not wake it.
//!
//! Nor is a router pair's member left on the certificate kept from before,
//! given at the keyring's start as another could not be issued (decision
//! 0128): the watch issues again at every look until one is, keeps it in
//! the device vault, and restarts the member's DHCP server to take it.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::{Connection, REPLY_TIMEOUT};
use atomos_journal::message::keyring::{
    KEYRING_INTERMEDIATE_NOT_ISSUED, KEYRING_ISSUED_AGAIN, KEYRING_PAIR_CERTIFICATE_FROM_BEFORE,
    KEYRING_ROOT_ENDED, KEYRING_ROOT_ENDING, KEYRING_UNIT_NOT_RESTARTED, KEYRING_UNIT_RESTARTED,
    KEYRING_WATCH_STOPPED,
};
use atomos_journal::{Priority, Said};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
    timerfd_settime,
};
use atomos_syscall_process::Errno;
use atomos_systemd_client::Error;
use atomos_systemd_client::manager::{self, Mode};
use atomos_vault::Vault;
use atomos_vault::authority::{SERVERS_CERTIFICATE, SERVERS_KEY, written};

use crate::credentials::Table;
use crate::device_vault::Kept;
use crate::issue::{self, Issued, Validity};
use crate::periods::Periods;

/// How many days before the root ends the watch begins to say so: two months,
/// time to make another and give it to every device before the old one ends.
/// The claim `trust:root_lasts` fails from the same day, which
/// `tests/watch.rs` holds it to.
pub const WARNED: i64 = 60;

/// How many days before the intermediate ends the watch issues another.
pub const RENEWED: i64 = 30;

/// How often the watch looks.
pub const EVERY: Duration = Duration::from_hours(24);

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

/// How long systemd is waited on to take a restart: it answers with the job
/// at once, before the unit has restarted. Every D-Bus library's patience
/// by default, [`REPLY_TIMEOUT`].
const PATIENCE: Duration = REPLY_TIMEOUT;

/// What the watch looks at, and the units it has yet to see restarted.
#[derive(Debug)]
pub struct Watch {
    table: Table,
    vault: Arc<Vault>,
    issued: Arc<RwLock<Issued>>,
    bus: Option<String>,
    /// The units given an intermediate that systemd did not restart: by
    /// each, when the one it still serves ends.
    unrestarted: BTreeMap<String, Option<i64>>,
    /// How long what it issues lasts, when it issues again, and how often
    /// it looks.
    periods: Periods,
    /// The device vault each pair member's certificate issued again is
    /// kept in (decision 0128); nothing where none is kept.
    kept: Option<Arc<Mutex<Kept>>>,
}

impl Watch {
    /// A watch over `issued` -- what the giver gives -- that issues again
    /// from the root in `vault` for the units `table` gives it to, and asks
    /// systemd on the bus at `bus` -- the system's, where it is none -- to
    /// restart them, keeping `periods` (Q-266): those the keyring's
    /// configuration says, which it issued `issued` for.
    #[must_use]
    pub fn new(
        table: Table,
        vault: Arc<Vault>,
        issued: Arc<RwLock<Issued>>,
        periods: Periods,
        bus: Option<String>,
    ) -> Self {
        Self {
            table,
            vault,
            issued,
            bus,
            unrestarted: BTreeMap::new(),
            periods,
            kept: None,
        }
    }

    /// This, keeping each pair member's certificate it issues again in
    /// `kept`, the device vault.
    #[must_use]
    pub fn kept_in(self, kept: Arc<Mutex<Kept>>) -> Self {
        Self {
            kept: Some(kept),
            ..self
        }
    }

    /// Looks once, at `now`: what there is to say, each line for the journal
    /// with its priority and its message -- nothing where all is well.
    pub fn look(&mut self, now: SystemTime) -> Vec<Said> {
        let (validity, kept_one, ending) = {
            let issued = self.issued.read().unwrap_or_else(PoisonError::into_inner);
            (
                issued.validity(),
                issued.holds_a_kept_one(),
                issued.ending_root().map(str::to_owned),
            )
        };
        let at = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .unwrap_or_default();
        let mut said: Vec<Said> = validity
            .and_then(|validity| {
                root(
                    validity.root_ends,
                    at,
                    ending.as_deref().unwrap_or(atomos_vault::authority::ENTRY),
                )
            })
            .map(|(message, line)| (Priority::Critical, message, line))
            .into_iter()
            .collect();
        let because = if kept_one {
            Some("was the one kept, given as another could not be issued".to_owned())
        } else {
            validity.and_then(|validity| due(validity, at, self.periods.renewed()))
        };
        if let Some(because) = because {
            said.extend(self.issued_again(now, &because, kept_one, validity));
        }
        for (unit, serving) in std::mem::take(&mut self.unrestarted) {
            match restart(self.bus.as_deref(), &unit) {
                Ok(()) => said.push((
                    Priority::Notice,
                    &KEYRING_UNIT_RESTARTED,
                    format!(
                        "asked systemd to restart {unit}, which takes the new intermediate as it \
                         starts"
                    ),
                )),
                Err(error) => {
                    said.push((
                        Priority::Critical,
                        &KEYRING_UNIT_NOT_RESTARTED,
                        format!(
                            "{unit} was not restarted to take the new intermediate ({}): it \
                             serves {} until it is, and is asked for again tomorrow",
                            atomos_error::said(&error),
                            serving.map_or_else(
                                || "the certificate kept from before".to_owned(),
                                |ends| format!("the one that ends on {}", written(ends))
                            )
                        ),
                    ));
                    self.unrestarted.insert(unit, serving);
                }
            }
        }
        said
    }

    /// Issues again, at `now`, as the one given `because`: given from then
    /// on, each pair member's kept in the device vault, and the units
    /// given any of it to be restarted -- or, where it does not issue, the
    /// one given kept, said as critical. What there is to say.
    fn issued_again(
        &mut self,
        now: SystemTime,
        because: &str,
        kept_one: bool,
        validity: Option<Validity>,
    ) -> Vec<Said> {
        let mut said = Vec::new();
        match issue::issued(&self.table, &self.vault, now, self.periods) {
            Ok(again) => {
                if let Some(kept) = &self.kept
                    && let Err(failure) = issue::keep_members(
                        &self.table,
                        &again,
                        &mut kept.lock().unwrap_or_else(PoisonError::into_inner),
                    )
                {
                    let (message, line) = issue::unkept(
                        "a router pair member's certificate was issued again",
                        &failure,
                    );
                    said.push((Priority::Warning, message, line));
                }
                *self.issued.write().unwrap_or_else(PoisonError::into_inner) = again;
                let what = if kept_one {
                    "a router pair member's certificate"
                } else {
                    "the internal CA's servers' intermediate"
                };
                said.push((
                    Priority::Notice,
                    &KEYRING_ISSUED_AGAIN,
                    format!("issued {what} again, as the one before {because}"),
                ));
                for unit in self.table.units_given(intermediate) {
                    self.unrestarted
                        .insert(unit.to_owned(), validity.map(|validity| validity.ends));
                }
            }
            Err(why) => said.push(if kept_one {
                (
                    Priority::Critical,
                    &KEYRING_PAIR_CERTIFICATE_FROM_BEFORE,
                    format!(
                        "a router pair member is still given the certificate kept from before, \
                         and another could not be issued again: {why}"
                    ),
                )
            } else {
                (
                    Priority::Critical,
                    &KEYRING_INTERMEDIATE_NOT_ISSUED,
                    format!(
                        "the internal CA's servers' intermediate {because}, and another could \
                         not be issued: {why}"
                    ),
                )
            }),
        }
        said
    }
}

/// Keeps watch: looks now and as often as its periods say after -- every
/// [`EVERY`], as shipped -- for as long as the keyring runs, and says what
/// it sees in the journal; and looks at once as the clock is set
/// ([`Wall`]), so that a step of the clock past a certificate's end is seen
/// as it is made, not a period later. Where the kernel refuses the timer,
/// which it does not refuse a timer of the keyring's own armed for a
/// moment of the clock, the watch says so in the journal
/// (`keyring-watch-stopped`) and stops.
pub fn keep(watch: Watch, wall: &Wall) {
    let Err(refused) = watching(watch, wall);
    atomos_journal::say(
        Priority::Critical,
        &KEYRING_WATCH_STOPPED,
        format!(
            "the watch of the certificates stopped: the wall clock's timer was refused: {}",
            atomos_error::said(&refused)
        ),
    );
}

/// [`keep`]'s looks, until the kernel refuses the timer.
///
/// # Errors
///
/// What the kernel answered where the timer could not be armed or read.
fn watching(mut watch: Watch, wall: &Wall) -> Result<Infallible, Errno> {
    loop {
        // Armed before the look reads the clock: a step of the clock after
        // that reading cancels the wait, and one before it is in the look.
        wall.armed(SystemTime::now() + watch.periods.every())?;
        for (priority, message, line) in watch.look(SystemTime::now()) {
            atomos_journal::say(priority, message, line);
        }
        wall.waited()?;
    }
}

/// The wall clock as the watch waits on it: a timer of `CLOCK_REALTIME`
/// armed for the moment of the next look, which the kernel ends as it runs
/// out, and cancels as the clock is set (`TFD_TIMER_CANCEL_ON_SET`, as
/// `atomos-time-record` waits for the clock): what the watch looks at, the
/// ends of certificates, comes with the clock, and a step of it is the
/// event that brings one nearer.
#[derive(Debug)]
pub struct Wall {
    /// The timer.
    timer: OwnedFd,
}

/// How a wait on the [`Wall`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Woken {
    /// The moment came.
    Due,
    /// The clock was set before it came.
    Set,
}

impl Wall {
    /// The timer made, as the keyring starts.
    ///
    /// # Errors
    ///
    /// What the kernel answered: no descriptor or memory free.
    pub fn new() -> Result<Self, Errno> {
        let timer = timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::empty())?;
        Ok(Self { timer })
    }

    /// The timer armed for `due` by the wall clock, and cancelled by the
    /// kernel as the clock is set from now on; a moment gone by is due at
    /// once.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn armed(&self, due: SystemTime) -> Result<(), Errno> {
        // A moment before the epoch is gone by: the epoch is as due.
        let since = due.duration_since(UNIX_EPOCH).unwrap_or_default();
        timerfd_settime(
            &self.timer,
            TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
            &Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                // A timer set to nought is disarmed: the epoch's first
                // nanosecond stands for it, as long gone by.
                it_value: Timespec::from(since.max(Duration::from_nanos(1))),
            },
        )
    }

    /// The wait for the timer [`Self::armed`]: how it ended.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn waited(&self) -> Result<Woken, Errno> {
        woken(retry_on_intr(|| {
            atomos_syscall::io::read(&self.timer, &mut [0; 8])
        }))
    }
}

/// How a wait on the [`Wall`] ended, by what the timer's read answered:
/// a count of expirations as the moment came, `ECANCELED` as the clock was
/// set (`timerfd_create(2)`), and anything else the kernel's refusal.
fn woken(read: Result<usize, Errno>) -> Result<Woken, Errno> {
    match read {
        Ok(_) => Ok(Woken::Due),
        Err(Errno::CANCELED) => Ok(Woken::Set),
        Err(why) => Err(why),
    }
}

/// What is said of the root in the vault entry `entry` -- the internal CA's,
/// or a router pair's authority -- that ends at `ends`, at `now`, as
/// critical, with the message it is an instance of: nothing until
/// [`WARNED`] days before.
fn root(
    ends: i64,
    now: i64,
    entry: &str,
) -> Option<(&'static atomos_journal::message::Message, String)> {
    let left = ends - now;
    if left > WARNED * DAY {
        return None;
    }
    let (what, renew) = if entry == atomos_vault::authority::ENTRY {
        (
            "the internal CA's root".to_owned(),
            "`atomos key rotate ca-root` makes another where the configuration is, an image \
             built with it serves it, and every device that trusts this one is to be given it"
                .to_owned(),
        )
    } else {
        (
            format!("the router pair's authority {entry}"),
            format!(
                "`atomos key rotate pair-authority --of {entry}` makes another where the \
                 configuration is, and both members are to be built with it"
            ),
        )
    };
    Some(if left <= 0 {
        let unheld = if entry == atomos_vault::authority::ENTRY {
            "no device trusts what is served with it"
        } else {
            "neither member takes the other's certificate"
        };
        (
            &KEYRING_ROOT_ENDED,
            format!("{what} ended on {}, and {unheld}: {renew}", written(ends)),
        )
    } else {
        let days = match (left + DAY - 1) / DAY {
            1 => "a day".to_owned(),
            days => format!("{days} days"),
        };
        (
            &KEYRING_ROOT_ENDING,
            format!(
                "{what} ends on {}, in {days}: {renew}, before then",
                written(ends)
            ),
        )
    })
}

/// Why another intermediate is to be issued at `now`, in words for the
/// journal; nothing where the one there serves on. Either of two: it begins
/// after `now` -- the clock was set back past it since it was issued, and no
/// client takes it -- whenever the root ends; or it ends within `renewed`
/// seconds -- [`RENEWED`] days, as shipped -- unless the root ends with it,
/// which another would too.
fn due(validity: Validity, now: i64, renewed: i64) -> Option<String> {
    if now < validity.begins {
        return Some(format!(
            "begins only on {}: this machine's clock was set back before it since it was issued",
            written(validity.begins)
        ));
    }
    (validity.ends - now <= renewed && validity.root_ends > validity.ends)
        .then(|| format!("ends on {}", written(validity.ends)))
}

/// Whether `entry` is the intermediate or a server's certificate issued
/// from it, which change when they are issued again; the root's certificate
/// does not.
fn intermediate(entry: &str) -> bool {
    entry == SERVERS_CERTIFICATE
        || entry == SERVERS_KEY
        || entry.starts_with(crate::credentials::ISSUED)
}

/// Asks systemd on the bus at `bus` -- the system's, where it is none -- to
/// restart `unit` if it runs: one that does not takes the new intermediate
/// when it next starts. systemd answers with the job it queued, which is
/// not waited for.
fn restart(bus: Option<&str>, unit: &str) -> Result<(), Error> {
    let mut connection = Connection::open(bus.unwrap_or(SYSTEM_BUS), PATIENCE)?;
    manager::try_restart_unit(unit, Mode::Replace)?.on(&mut connection, PATIENCE)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use atomos_journal::message::keyring::{KEYRING_ROOT_ENDED, KEYRING_ROOT_ENDING};

    use super::{
        Arc, DAY, Errno, Issued, OwnedFd, RwLock, Table, TimerfdClockId, TimerfdFlags, Validity,
        Vault, Wall, Watch, Woken, due, keep, root, timerfd_create, woken,
    };
    use crate::periods::Periods;

    /// Boundary values of the moment the watch waits for on the wall
    /// clock: the moment now and one long gone by -- the epoch, which the
    /// timer is never set to, since a timer set to nought is disarmed --
    /// each end the wait at once, as due, and the timer waits again after
    /// (oracle: `timerfd_settime(2)`, a moment of the clock already gone by
    /// runs out at once).
    #[test]
    fn a_moment_gone_by_wakes_the_watch_at_once() {
        let wall = Wall::new().expect("a timer");
        for due in [SystemTime::now(), UNIX_EPOCH, SystemTime::now()] {
            wall.armed(due).expect("armed");
            assert_eq!(wall.waited(), Ok(Woken::Due), "{due:?}");
        }
    }

    /// Error paths of the wall clock's timer: a descriptor that is no
    /// timer is refused as it is armed (oracle: `timerfd_settime(2)`,
    /// `EINVAL`), and the watch kept on it stops at once, before its first
    /// look, rather than look on with no wait between; a timer read that
    /// waits for nothing and was never armed answers what the kernel
    /// answered (oracle: `timerfd_create(2)`, `EAGAIN`), not a moment come,
    /// and the watch kept on such a timer stops after its first look.
    #[test]
    fn a_timer_the_kernel_refuses_stops_the_watch() {
        let not_a_timer = || Wall {
            timer: OwnedFd::from(std::fs::File::open("/dev/null").expect("opened")),
        };
        assert_eq!(not_a_timer().armed(SystemTime::now()), Err(Errno::INVAL));
        let vault = Arc::new(
            Vault::create(
                &atomos_secret::SecretBox::new(Box::from("a long passphrase")),
                atomos_cryptography::password::Cost::FLOOR,
            )
            .expect("a vault"),
        );
        let watch = || {
            Watch::new(
                Table::default(),
                Arc::clone(&vault),
                Arc::new(RwLock::new(Issued::default())),
                Periods::Shipped,
                Some(atomos_testkit::bus::CLOSED.to_owned()),
            )
        };
        keep(watch(), &not_a_timer());
        let waits_for_nothing = || Wall {
            timer: timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::NONBLOCK)
                .expect("a timer"),
        };
        assert_eq!(waits_for_nothing().waited(), Err(Errno::AGAIN));
        // Armed, looked, and the read refused: the watch stops after its
        // first look.
        keep(watch(), &waits_for_nothing());
    }

    /// Every answer of a timer's read, as the wait on the [`Wall`] takes it
    /// (oracle: `timerfd_create(2)`: a read gives the count of expirations,
    /// and fails `ECANCELED` once the clock is set under a timer armed with
    /// `TFD_TIMER_CANCEL_ON_SET`): the clock set is a wake-up of its own,
    /// which only a machine whose clock may be set gives.
    #[test]
    fn a_clock_set_under_the_timer_wakes_the_watch_as_set() {
        assert_eq!(woken(Ok(8)), Ok(Woken::Due));
        assert_eq!(woken(Err(Errno::CANCELED)), Ok(Woken::Set));
        assert_eq!(woken(Err(Errno::BADF)), Err(Errno::BADF));
    }

    #[test]
    fn the_root_is_said_to_end_from_sixty_days_before_and_every_day_after() {
        let ends = 2_118_132_000;
        let ca = atomos_vault::authority::ENTRY;
        assert_eq!(root(ends, ends - 61 * DAY, ca), None);
        let (message, said) = root(ends, ends - 60 * DAY, ca).expect("said");
        assert_eq!(message, &KEYRING_ROOT_ENDING);
        assert!(said.starts_with("the internal CA's root ends on"), "{said}");
        assert!(
            said.contains("Feb 13 10:00:00 2037 GMT, in 60 days"),
            "{said}"
        );
        assert!(said.contains("`atomos key rotate ca-root`"), "{said}");
        let (message, said) = root(ends, ends - DAY / 2, ca).expect("said");
        assert_eq!(message, &KEYRING_ROOT_ENDING);
        assert!(said.contains("in a day:"), "{said}");
        let (message, said) = root(ends, ends + DAY, ca).expect("said");
        assert_eq!(message, &KEYRING_ROOT_ENDED);
        assert!(said.contains("ended on"), "{said}");
    }

    #[test]
    fn a_router_pair_s_authority_is_said_to_end_by_its_own_entry() {
        // A pair member given nothing of the internal CA's: its pair's
        // authority is the root that ends, and the remedy rotates it.
        let ends = 2_118_132_000;
        let (message, said) = root(ends, ends - 60 * DAY, "pair_gw").expect("said");
        assert_eq!(message, &KEYRING_ROOT_ENDING);
        assert!(
            said.starts_with("the router pair's authority pair_gw ends on"),
            "{said}"
        );
        assert!(
            said.contains("`atomos key rotate pair-authority --of pair_gw`")
                && said.contains("both members are to be built with it")
                && !said.contains("internal CA")
                && !said.contains("ca_root"),
            "{said}"
        );
        let (message, said) = root(ends, ends + DAY, "pair_gw").expect("said");
        assert_eq!(message, &KEYRING_ROOT_ENDED);
        assert!(
            said.contains("ended on") && said.contains("neither member takes the other's"),
            "{said}"
        );
    }

    #[test]
    fn another_intermediate_is_issued_thirty_days_before_unless_the_root_ends_with_it() {
        let validity = Validity {
            begins: 635 * DAY,
            ends: 1_000 * DAY,
            root_ends: 4_000 * DAY,
        };
        let renewed = Periods::Shipped.renewed();
        assert_eq!(due(validity, 969 * DAY, renewed), None);
        assert_eq!(
            due(validity, 970 * DAY, renewed).as_deref(),
            Some("ends on Sep 27 00:00:00 1972 GMT")
        );
        assert!(
            due(validity, 1_001 * DAY, renewed).is_some(),
            "and after it ended"
        );
        let with_the_root = Validity {
            root_ends: 1_000 * DAY,
            ..validity
        };
        assert_eq!(due(with_the_root, 990 * DAY, renewed), None);
        // The long run's: five minutes before.
        let short = Periods::Short.renewed();
        assert_eq!(due(validity, 1_000 * DAY - 301, short), None);
        assert!(due(validity, 1_000 * DAY - 300, short).is_some());
    }

    #[test]
    fn another_intermediate_is_issued_where_the_clock_was_set_back_before_the_one_there_begins() {
        let validity = Validity {
            begins: 635 * DAY,
            ends: 1_000 * DAY,
            root_ends: 4_000 * DAY,
        };
        let renewed = Periods::Short.renewed();
        assert_eq!(
            due(validity, 635 * DAY - 1, renewed).as_deref(),
            Some(
                "begins only on Sep 28 00:00:00 1971 GMT: this machine's clock was set back \
                 before it since it was issued"
            )
        );
        assert_eq!(
            due(validity, 635 * DAY, renewed),
            None,
            "from when it begins"
        );
        // Even where the root ends with it: one issued by the clock as it is
        // now begins before it.
        let with_the_root = Validity {
            root_ends: 1_000 * DAY,
            ..validity
        };
        assert!(due(with_the_root, 1, renewed).is_some());
    }
}
