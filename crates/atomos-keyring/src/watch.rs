// SPDX-License-Identifier: Apache-2.0

//! The expiry watch (Q-162, Q-202, Q-485): the authorities the keyring
//! issues from -- the machine's issuing intermediate, a router pair's
//! authority -- and the certificates it issued from them, looked at when
//! the keyring starts and again as each thing comes due, on a machine whose
//! units are given them.
//!
//! What it looks at comes with the wall clock: the day an authority begins
//! to be said to end, and the moment a certificate is to be renewed. The
//! watch waits for the earliest of them on a timer of the kernel's, set to
//! that moment of `CLOCK_REALTIME` (`TFD_TIMER_ABSTIME`) -- never a look
//! for nothing in between -- and woken at once where the clock is set
//! (`TFD_TIMER_CANCEL_ON_SET`, `timerfd_create(2)`), as what is due is
//! judged by the clock as it is then: a step during a look too, told by a
//! second timer set so before the look reads the clock. Only what stands is looked at again
//! after its period -- every [`EVERY`], as shipped: an authority that ends,
//! said again each day, and what did not succeed, tried again.
//!
//! An authority is renewed where the project's vault is: the machine's
//! issuing intermediate lasts the policy's ninety days and a build issues
//! another in its last [`atomos_pki::authority::ISSUED_AGAIN_WITHIN`] days, which an update
//! delivers (roadmap M4.59); a pair's authority lasts ten years and is made
//! anew by `atomos vault rotate`. From [`WARNED`] days before the
//! intermediate ends -- a month after a build issued another, which no
//! update delivered -- and [`WARNED_PAIR`] days before a pair's authority
//! does, the watch says so every day, as critical, which the keyring's unit
//! puts on the console as well as in the journal: a machine that lags
//! behind its updates is said before it serves nothing a client takes
//! (Q-485: "the risk analysis when devices lag").
//!
//! A certificate issued lasts a year from the start it was issued at, never
//! past its authority, and a machine up for longer is not left serving one
//! that has ended: [`RENEWED`] days before it does, the watch issues
//! another, gives it from then on, and asks systemd over the system bus to
//! restart the units given it, which take it as they start. Nothing is
//! renewed by hand. Not where its authority ends first, as another would
//! end with it: the authority's line is the one to heed then. A unit systemd
//! did not restart is asked for again at the next look.
//!
//! Nor is one served that has not begun: a certificate begins an hour
//! before the clock it was issued by, and a clock set back past that since --
//! one that ran ahead before its keeper set it, as on the virtual clock of the
//! long run (measurement 0108) -- finds it not yet valid, as every client
//! does. The watch issues another as the clock is set back, which wakes it.
//!
//! Nor is a router pair's member left on the certificate kept from before,
//! given at the keyring's start as another could not be issued (decision
//! 0128): the watch issues again at every look until one is, keeps it in
//! the runtime vault, and restarts the member's DHCP server to take it.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::{Connection, Error, REPLY_TIMEOUT};
use atomos_dbus::message::Message;
use atomos_journal::Priority;
use atomos_pki::authority::written;
use atomos_syscall::event::{PollFd, PollFlags, poll_until};
use atomos_syscall::time::{Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};
use atomos_syscall_process::Errno;
use atomos_vault::Vault;

use crate::credentials::Table;
use crate::issue::{self, Issued, Validity};
use crate::periods::Periods;
use crate::runtime::Kept;

/// How many days before the machine's issuing intermediate ends the watch
/// begins to say so: [`atomos_pki::authority::LAGGING_WITHIN`], a month
/// after a build issued another -- a machine whose updates come never says
/// it, one that lags says it for a month.
pub const WARNED: i64 = atomos_pki::authority::LAGGING_WITHIN;

/// How many days before a router pair's authority ends the watch begins to
/// say so: two months, time to make it anew and build both members with it.
pub const WARNED_PAIR: i64 = 60;

/// How many days before a certificate it issued ends the watch issues
/// another.
pub const RENEWED: i64 = 30;

/// How often the watch looks again at what stands: an authority that ends, said
/// again; a certificate not issued, or a unit not restarted, tried again.
pub const EVERY: Duration = Duration::from_hours(24);

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

/// systemd's name on the bus, where its manager is, and the interface that
/// restarts a unit.
const SYSTEMD: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";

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
    /// The units given a certificate that systemd did not restart: by
    /// each, when the one it still serves ends.
    unrestarted: BTreeMap<String, Option<i64>>,
    /// How long what it issues lasts, when it issues again, and how often
    /// it looks.
    periods: Periods,
    /// The runtime vault each pair member's certificate issued again is
    /// kept in (decision 0128); nothing where none is kept.
    kept: Option<Arc<Mutex<Kept>>>,
}

impl Watch {
    /// A watch over `issued` -- what the giver gives -- that issues again
    /// from the authorities in `vault` for the units `table` gives it to, and asks
    /// systemd on the bus at `bus` -- the system's, where it is none -- to
    /// restart them.
    #[must_use]
    pub fn new(
        table: Table,
        vault: Arc<Vault>,
        issued: Arc<RwLock<Issued>>,
        bus: Option<String>,
    ) -> Self {
        Self {
            table,
            vault,
            issued,
            bus,
            unrestarted: BTreeMap::new(),
            periods: Periods::SHIPPED,
            kept: None,
        }
    }

    /// This, keeping each pair member's certificate it issues again in
    /// `kept`, the runtime vault.
    #[must_use]
    pub fn kept_in(self, kept: Arc<Mutex<Kept>>) -> Self {
        Self {
            kept: Some(kept),
            ..self
        }
    }

    /// This, keeping `periods` (Q-266) rather than those an image ships.
    #[must_use]
    pub fn keeping(self, periods: Periods) -> Self {
        Self { periods, ..self }
    }

    /// Looks once, at `now`: what there is to say, each line for the journal
    /// with its priority -- nothing where all is well.
    pub fn look(&mut self, now: SystemTime) -> Vec<(Priority, String)> {
        let (validity, kept_one, ending) = {
            let issued = self.issued.read().unwrap_or_else(PoisonError::into_inner);
            (
                issued.validity(),
                issued.holds_a_kept_one(),
                issued.ending_authority().map(str::to_owned),
            )
        };
        let at = seconds(now);
        let mut said: Vec<(Priority, String)> = validity
            .zip(ending.as_deref())
            .and_then(|(validity, ending)| authority(validity.authority_ends, at, ending))
            .map(|line| (Priority::Critical, line))
            .into_iter()
            .collect();
        let because = if kept_one {
            Some("was the one kept, given as another could not be issued".to_owned())
        } else {
            validity.and_then(|validity| due(validity, at, self.periods.renewed))
        };
        if let Some(because) = because {
            said.extend(self.issued_again(now, &because, kept_one, validity));
        }
        for (unit, serving) in std::mem::take(&mut self.unrestarted) {
            match restart(self.bus.as_deref(), &unit) {
                Ok(()) => said.push((
                    Priority::Notice,
                    format!(
                        "asked systemd to restart {unit}, which takes the new certificate as it \
                         starts"
                    ),
                )),
                Err(error) => {
                    said.push((
                        Priority::Critical,
                        format!(
                            "{unit} was not restarted to take the new certificate ({}): it \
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
    /// on, each pair member's kept in the runtime vault, and the units
    /// given any of it to be restarted -- or, where it does not issue, the
    /// one given kept, said as critical. What there is to say.
    fn issued_again(
        &mut self,
        now: SystemTime,
        because: &str,
        kept_one: bool,
        validity: Option<Validity>,
    ) -> Vec<(Priority, String)> {
        let mut said = Vec::new();
        match issue::issued_lasting(&self.table, &self.vault, now, self.periods.lasts) {
            Ok(again) => {
                if let Some(kept) = &self.kept
                    && let Err(failure) = issue::keep_members(
                        &self.table,
                        &again,
                        &mut kept.lock().unwrap_or_else(PoisonError::into_inner),
                    )
                {
                    said.push((
                        Priority::Warning,
                        format!(
                            "a router pair member's certificate was issued again and could not \
                             be kept, and an older one is given where a later one cannot be \
                             issued: {}",
                            atomos_error::said(&failure)
                        ),
                    ));
                }
                *self.issued.write().unwrap_or_else(PoisonError::into_inner) = again;
                let what = if kept_one {
                    "a router pair member's certificate"
                } else {
                    "the certificates of the machine's servers"
                };
                said.push((
                    Priority::Notice,
                    format!("issued {what} again, as the one before {because}"),
                ));
                for unit in self.table.units_given(issue::issues) {
                    self.unrestarted
                        .insert(unit.to_owned(), validity.map(|validity| validity.ends));
                }
            }
            Err(why) => said.push((
                Priority::Critical,
                if kept_one {
                    format!(
                        "a router pair member is still given the certificate kept from before, \
                         and another could not be issued again: {why}"
                    )
                } else {
                    format!(
                        "a certificate of the machine's servers {because}, and another could \
                         not be issued: {why}"
                    )
                },
            )),
        }
        said
    }

    /// When, in seconds of the wall clock, the watch is to look next after
    /// it looked at `now`, as what it watches stands then; none where
    /// nothing will come due but by the clock set.
    fn next(&self, now: SystemTime) -> Option<i64> {
        let (validity, kept_one, ending) = {
            let issued = self.issued.read().unwrap_or_else(PoisonError::into_inner);
            (
                issued.validity(),
                issued.holds_a_kept_one(),
                issued.ending_authority().map(str::to_owned),
            )
        };
        next_look(
            validity.zip(ending.as_deref().map(warned)),
            kept_one || !self.unrestarted.is_empty(),
            seconds(now),
            self.periods,
        )
    }
}

/// Keeps `watch` on a thread of its own, its two timers made first, at the
/// keyring's start before it serves: looks now, and again as each thing
/// comes due or the wall clock is set, for as long as the keyring runs,
/// and says what it sees in the journal. Only the moment is set on the
/// timers held; one that fails is said as an error and the two are made
/// anew, once -- the watch ends, said as critical, only where the kernel
/// makes none, or where those made anew fail before they kept a wait.
///
/// # Errors
///
/// What the kernel answered where it would not make a timer: a keyring
/// that could not keep watch does not start.
pub fn begun(watch: Watch) -> Result<(), Errno> {
    let timers = timers_made()?;
    std::thread::spawn(move || kept(watch, timers, &mut timers_made, &mut round));
    Ok(())
}

/// The watch's two timers, made as [`Timers`] says, at its start and as
/// [`kept`] makes them anew.
fn timers_made() -> Result<Timers, Errno> {
    let timer = || {
        atomos_syscall::time::timerfd_create(
            TimerfdClockId::Realtime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
    };
    timer().and_then(|due| timer().map(|stepped| Timers { due, stepped }))
}

/// The two timers of the watch, each on the wall clock and cancelled as it
/// is set (`TFD_TIMER_CANCEL_ON_SET`, `timerfd_create(2)`).
#[derive(Debug)]
struct Timers {
    /// Set to the moment the watch is to look next.
    due: OwnedFd,
    /// Set to the far future before the clock is read for a look, so that
    /// a step of the clock from then on -- during the look, before `due` is
    /// set -- is the kernel's word on it, and wakes the wait that follows.
    stepped: OwnedFd,
}

/// [`begun`]'s watch, on `timers`, each [`round`] by `round`, the timers
/// made anew by `made` where they fail: what the kernel answered that
/// ended the watch.
fn kept(
    mut watch: Watch,
    mut timers: Timers,
    made: &mut dyn FnMut() -> Result<Timers, Errno>,
    round: &mut dyn FnMut(&mut Watch, &Timers) -> Result<(), Errno>,
) -> Errno {
    // Whether the timers held were made anew since a wait was last kept.
    let mut anew = false;
    loop {
        let Err(errno) = round(&mut watch, &timers) else {
            anew = false;
            continue;
        };
        let said = atomos_error::said(&std::io::Error::from(errno));
        if anew {
            crate::say(
                Priority::Critical,
                ended(&format!("its timers, made anew, failed too ({said})")),
            );
            return errno;
        }
        crate::say(
            Priority::Error,
            format!("the watch's timers failed ({said}): they are made anew"),
        );
        match made() {
            Ok(new) => (timers, anew) = (new, true),
            Err(errno) => {
                let said = atomos_error::said(&std::io::Error::from(errno));
                crate::say(
                    Priority::Critical,
                    ended(&format!("no timer is made anew ({said})")),
                );
                return errno;
            }
        }
    }
}

/// One round of the watch on `timers`: the timer of steps armed, a look at
/// the wall clock's now, said in the journal, and a wait until what the
/// look found comes due next or the clock is set; what the kernel answered
/// where a timer failed.
fn round(watch: &mut Watch, timers: &Timers) -> Result<(), Errno> {
    let armed = set(&timers.stepped, None);
    let now = SystemTime::now();
    for (priority, line) in watch.look(now) {
        crate::say(priority, line);
    }
    armed.and_then(|()| waited(timers, watch.next(now).map(moment)))
}

/// What is said where the watch ends, `why`.
fn ended(why: &str) -> String {
    format!(
        "the watch over the certificates the keyring issued cannot wait for what comes due -- \
         {why} -- and looks again only when the keyring starts"
    )
}

/// When the watch is to look next, in seconds of the wall clock, after it
/// looked at `now`, kept to `periods`: of `validity` and the days before
/// its authority ends that the authority is said from ([`warned`]), the
/// earliest of the moment the authority begins to be said to end and the
/// moment the certificate is due to be renewed -- `periods.renewed`
/// before it ends, unless its authority ends with it; and `periods.every`
/// from `now` where the authority is said to end already, or where
/// something is `retried` or still due: a certificate not issued, a unit
/// not restarted. None where nothing will come due but by the clock set.
fn next_look(
    validity: Option<(Validity, i64)>,
    retried: bool,
    now: i64,
    periods: Periods,
) -> Option<i64> {
    let again = now.saturating_add(i64::try_from(periods.every.as_secs()).unwrap_or(i64::MAX));
    let due_now =
        validity.is_some_and(|(validity, _)| due(validity, now, periods.renewed).is_some());
    let mut next = (retried || due_now).then_some(again);
    if let Some((validity, days)) = validity {
        let warned = validity.authority_ends.saturating_sub(days * DAY);
        let said = if warned > now { warned } else { again };
        let renewed = validity.ends.saturating_sub(periods.renewed);
        let renewal = (validity.authority_ends > validity.ends && renewed > now).then_some(renewed);
        next = [next, Some(said), renewal].into_iter().flatten().min();
    }
    next
}

/// `at`, in whole seconds since the epoch; nought before it.
fn seconds(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or_default()
}

/// The moment `seconds` of the wall clock, as a timer is set to it.
const fn moment(seconds: i64) -> Timespec {
    Timespec {
        tv_sec: seconds,
        tv_nsec: 0,
    }
}

/// `timer` set to run out at `at` on the wall clock -- the far future,
/// systemd's `TIME_T_MAX`, where it is none -- and cancelled as the clock
/// is set.
///
/// # Errors
///
/// What the kernel answered where the timer could not be set.
fn set(timer: &OwnedFd, at: Option<Timespec>) -> Result<(), Errno> {
    let nought = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::time::timerfd_settime(
        timer,
        TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
        &Itimerspec {
            it_interval: nought,
            it_value: at.unwrap_or(moment(i64::MAX)),
        },
    )
}

/// `timers.due` set to run out at `at` ([`set`]), then both timers waited
/// on until either says something: the moment came, or the clock was set
/// -- since the look's reading of it, by `timers.stepped` -- the one wait
/// of the watch. Each is read, so that neither says it again.
///
/// # Errors
///
/// What the kernel answered where the timer could not be set, waited on or
/// read.
fn waited(timers: &Timers, at: Option<Timespec>) -> Result<(), Errno> {
    set(&timers.due, at)?;
    poll_until(
        &mut [
            PollFd::new(&timers.due, PollFlags::IN),
            PollFd::new(&timers.stepped, PollFlags::IN),
        ],
        None,
    )?;
    woken(atomos_syscall::io::read(&timers.due, &mut [0; 8]))?;
    woken(atomos_syscall::io::read(&timers.stepped, &mut [0; 8]))
}

/// What the read of a timer that woke the watch says: it ran out, or the
/// wall clock was set (`ECANCELED`), or another read took it (`EAGAIN`), or
/// a signal ended the read (`EINTR`) -- each a reason to look again, and to
/// set the timer again by the clock as it is -- or it failed otherwise.
///
/// # Errors
///
/// The read's error, but `ECANCELED`, `EAGAIN` and `EINTR`.
fn woken(read: Result<usize, Errno>) -> Result<(), Errno> {
    match read {
        Ok(_) | Err(Errno::CANCELED | Errno::AGAIN | Errno::INTR) => Ok(()),
        Err(errno) => Err(errno),
    }
}

/// How many days before the authority in the vault entry `entry` ends it
/// is said to: [`WARNED_PAIR`] for a router pair's authority, [`WARNED`]
/// for the machine's issuing intermediate.
fn warned(entry: &str) -> i64 {
    if entry.starts_with(atomos_pki::authority::PAIR_ENTRY) {
        WARNED_PAIR
    } else {
        WARNED
    }
}

/// What is said of the authority in the vault entry `entry` -- the
/// machine's issuing intermediate, or a router pair's authority -- that ends
/// at `ends`, at `now`, as critical: nothing until [`WARNED`] days before
/// the intermediate ends, or [`WARNED_PAIR`] days before a pair's authority
/// does.
fn authority(ends: i64, now: i64, entry: &str) -> Option<String> {
    let left = ends - now;
    let pair = entry.starts_with(atomos_pki::authority::PAIR_ENTRY);
    if left > warned(entry) * DAY {
        return None;
    }
    let (what, renew, unheld) = if pair {
        (
            format!("the router pair's authority {entry}"),
            format!(
                "`atomos vault rotate {entry}` makes another where the configuration is, and both \
                 members are to be built with it"
            ),
            "neither member takes the other's certificate",
        )
    } else {
        (
            format!("this machine's issuing intermediate {entry}"),
            "a build of the machine where the project's vault is issues another, and an update \
             delivers it -- where the project's CA root ends with it, after `atomos vault rotate \
             ca_root`"
                .to_owned(),
            "no device takes what is served with what it issued",
        )
    };
    Some(if left <= 0 {
        format!("{what} ended on {}, and {unheld}: {renew}", written(ends))
    } else {
        let days = match (left + DAY - 1) / DAY {
            1 => "a day".to_owned(),
            days => format!("{days} days"),
        };
        format!(
            "{what} ends on {}, in {days}: {renew}, before then",
            written(ends)
        )
    })
}

/// Why another certificate is to be issued at `now`, in words for the
/// journal; nothing where the one there serves on. Either of two: it begins
/// after `now` -- the clock was set back past it since it was issued, and no
/// client takes it -- whenever its authority ends; or it ends within
/// `renewed` seconds -- [`RENEWED`] days, as shipped -- unless its authority
/// ends with it, which another would too.
fn due(validity: Validity, now: i64, renewed: i64) -> Option<String> {
    if now < validity.begins {
        return Some(format!(
            "begins only on {}: this machine's clock was set back before it since it was issued",
            written(validity.begins)
        ));
    }
    (validity.ends - now <= renewed && validity.authority_ends > validity.ends)
        .then(|| format!("ends on {}", written(validity.ends)))
}

/// Asks systemd on the bus at `bus` -- the system's, where it is none -- to
/// restart `unit` if it runs: one that does not takes the new certificate
/// when it next starts. systemd answers with the job it queued, which is
/// not waited for.
fn restart(bus: Option<&str>, unit: &str) -> Result<(), Error> {
    let mut connection = Connection::open(bus.unwrap_or(SYSTEM_BUS), PATIENCE)?;
    let call = Message::method_call(SYSTEMD_PATH, "TryRestartUnit")?
        .with_interface(MANAGER)?
        .with_destination(SYSTEMD)?
        .with_body(vec![unit.into(), "replace".into()])?;
    connection.call(&call, PATIENCE)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant, SystemTime};

    use atomos_syscall::time::{TimerfdClockId, TimerfdFlags, Timespec};
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{
        DAY, Timers, Validity, WARNED, WARNED_PAIR, authority, due, moment, next_look, set, waited,
        woken,
    };
    use crate::periods::Periods;

    /// A certificate begun on day 635 that ends on day 1,000, under an
    /// authority that ends on day 4,000.
    const VALIDITY: Validity = Validity {
        begins: 635 * DAY,
        ends: 1_000 * DAY,
        authority_ends: 4_000 * DAY,
    };

    /// Equivalence partitioning of what the watch watches, oracle the
    /// module's rules: far from everything, it is set for the certificate's
    /// renewal, thirty days before it ends -- five minutes in the long run;
    /// for the day its authority begins to be said to end, where that comes
    /// first -- [`WARNED`] days before the machine's issuing intermediate
    /// ends, [`WARNED_PAIR`] before a pair's authority does; a period on
    /// where the authority is said to end already, or where something is
    /// tried again or still due; never for a renewal where the authority
    /// ends with the certificate; and for nothing where nothing will come
    /// due but by the clock set.
    #[test]
    fn the_watch_is_set_for_the_earliest_moment_anything_comes_due() {
        let shipped = Periods::SHIPPED;
        let issuing = Some((VALIDITY, WARNED));
        assert_eq!(
            next_look(issuing, false, 700 * DAY, shipped),
            Some(970 * DAY)
        );
        assert_eq!(
            next_look(issuing, false, 700 * DAY, Periods::SHORT),
            Some(1_000 * DAY - 300)
        );
        assert_eq!(
            next_look(issuing, true, 700 * DAY, shipped),
            Some(701 * DAY),
            "a unit not restarted is asked for again a day later"
        );
        assert_eq!(
            next_look(issuing, false, 980 * DAY, shipped),
            Some(981 * DAY),
            "a certificate due and not issued is issued again a day later"
        );
        let authority_first = Validity {
            authority_ends: 1_020 * DAY,
            ..VALIDITY
        };
        assert_eq!(
            next_look(
                Some((authority_first, WARNED_PAIR)),
                false,
                700 * DAY,
                shipped
            ),
            Some(960 * DAY),
            "a pair's authority is said sixty days before it ends"
        );
        assert_eq!(
            next_look(Some((authority_first, WARNED)), false, 700 * DAY, shipped),
            Some(970 * DAY),
            "the issuing intermediate is said thirty days before it ends, after the renewal"
        );
        assert_eq!(
            next_look(
                Some((authority_first, WARNED_PAIR)),
                false,
                965 * DAY,
                shipped
            ),
            Some(966 * DAY),
            "an authority that ends is said again each day"
        );
        let with_its_authority = Validity {
            authority_ends: 1_000 * DAY,
            ..VALIDITY
        };
        assert_eq!(
            next_look(
                Some((with_its_authority, WARNED_PAIR)),
                false,
                700 * DAY,
                shipped
            ),
            Some(940 * DAY)
        );
        assert_eq!(
            next_look(
                Some((with_its_authority, WARNED)),
                false,
                700 * DAY,
                shipped
            ),
            Some(970 * DAY)
        );
        assert_eq!(next_look(None, false, 700 * DAY, shipped), None);
        assert_eq!(next_look(None, true, 700 * DAY, shipped), Some(701 * DAY));
    }

    /// The watch's wait, its timer due at `at` and its timer of steps set
    /// to `stepped`, on a thread of its own: its answer, and how long it
    /// took, or a failed test where it did not end within
    /// [`Timeout::Answer`].
    fn waited_for(at: Timespec, stepped: Timespec) -> (Result<(), Errno>, Duration) {
        let timer = || {
            atomos_syscall::time::timerfd_create(
                TimerfdClockId::Realtime,
                TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
            )
            .expect("a timer")
        };
        let timers = Timers {
            due: timer(),
            stepped: timer(),
        };
        set(&timers.stepped, Some(stepped)).expect("set");
        let (ended, ends) = mpsc::channel();
        let began = Instant::now();
        std::thread::spawn(move || {
            let _ = ended.send(waited(&timers, Some(at)));
        });
        let answer = ends
            .recv_timeout(Timeout::Answer.duration())
            .expect("the wait ended within its bound");
        (answer, began.elapsed())
    }

    /// State transition, oracle `timerfd_create(2)`: the watch's wait, set
    /// to a moment of the wall clock 50 ms ahead, ends as the timer runs
    /// out -- not before it, and long before its bound -- and one set to a
    /// moment passed ends at once.
    #[test]
    fn the_watch_s_wait_ends_at_the_moment_it_is_set_to() {
        let ahead = Duration::from_millis(50);
        let began = Instant::now();
        let since = (SystemTime::now() + ahead)
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after the epoch");
        let (answer, _) = waited_for(
            Timespec {
                tv_sec: i64::try_from(since.as_secs()).expect("in range"),
                tv_nsec: i64::from(since.subsec_nanos()),
            },
            moment(i64::MAX),
        );
        let took = began.elapsed();
        assert_eq!(answer, Ok(()));
        // The wall clock slewed at the most the kernel slews it, 500 ppm,
        // moves the end by 25 us against the monotonic clock: 5 ms spare.
        assert!(took >= Duration::from_millis(45), "{took:?}");
        let (answer, took) = waited_for(moment(1), moment(i64::MAX));
        assert_eq!(answer, Ok(()));
        assert!(took < Timeout::Answer.duration(), "{took:?}");
    }

    /// State transition, oracle `timerfd_create(2)`: the timer of steps
    /// saying something -- as the kernel has it say `ECANCELED` once the
    /// clock is set, here by running out, as no test may set the clock --
    /// ends the wait at once, though nothing comes due for as long as the
    /// clock goes.
    #[test]
    fn the_timer_of_steps_ends_the_wait_though_nothing_comes_due() {
        let (answer, took) = waited_for(moment(i64::MAX), moment(1));
        assert_eq!(answer, Ok(()));
        assert!(took < Timeout::Answer.duration(), "{took:?}");
    }

    /// A watch over nothing: no unit given anything, nothing issued.
    fn idle() -> super::Watch {
        let vault = atomos_vault::Vault::create(
            &atomos_secret::SecretBox::new(Box::from("a long passphrase")),
            atomos_cryptography::password::Cost::FLOOR,
        )
        .expect("a vault");
        super::Watch::new(
            crate::credentials::Table::default(),
            std::sync::Arc::new(vault),
            std::sync::Arc::default(),
            None,
        )
    }

    /// Two descriptors that are no timers, which any setting of a timer
    /// refuses `EINVAL`.
    fn no_timers() -> Timers {
        let pipe = || std::os::fd::OwnedFd::from(std::io::pipe().expect("a pipe").0);
        Timers {
            due: pipe(),
            stepped: pipe(),
        }
    }

    /// The watch kept on `timers`, made anew by `made`, on a thread of its
    /// own: the answer that ended it, and how often it made its timers
    /// anew; or a failed test where it did not end within
    /// [`Timeout::Answer`].
    fn kept_on(
        timers: Timers,
        mut made: impl FnMut() -> Result<Timers, Errno> + Send + 'static,
    ) -> (Errno, usize) {
        let watch = idle();
        let (ended, ends) = mpsc::channel();
        std::thread::spawn(move || {
            let mut asked = 0;
            let answer = super::kept(
                watch,
                timers,
                &mut || {
                    asked += 1;
                    made()
                },
                &mut super::round,
            );
            let _ = ended.send((answer, asked));
        });
        ends.recv_timeout(Timeout::Answer.duration())
            .expect("the watch ended within its bound")
    }

    /// Fault injection, oracle `timerfd_settime(2)`: timers that fail --
    /// descriptors that are no timers (`EINVAL`) -- are made anew once,
    /// and the watch ends only where those made anew fail before they kept
    /// a wait; where the kernel makes none anew (`EMFILE`), it ends with
    /// that answer. Never a watch that goes on without waiting, nor one
    /// that makes its timers anew without end.
    #[test]
    fn failed_timers_are_made_anew_once_and_the_watch_ends_where_those_fail() {
        assert_eq!(kept_on(no_timers(), || Ok(no_timers())), (Errno::INVAL, 1));
        assert_eq!(
            kept_on(no_timers(), || Err(Errno::MFILE)),
            (Errno::MFILE, 1)
        );
        // The timer of steps armed, the one that comes due no timer: the
        // watch looks, asks when it is to look next, and fails where that
        // moment cannot be set.
        let made = super::timers_made().expect("the kernel makes both timers");
        let half = Timers {
            due: no_timers().due,
            stepped: made.stepped,
        };
        assert_eq!(kept_on(half, || Ok(no_timers())), (Errno::INVAL, 1));
    }

    /// State transition: a wait kept resets the one making anew, so timers
    /// that fail again after it are made anew again, and only those made
    /// anew that fail before they keep a wait end the watch. The rounds are
    /// handed in: real timers that keep a wait and then fail are no state
    /// the kernel can be brought to.
    #[test]
    fn timers_that_kept_a_wait_are_made_anew_again_where_they_fail_later() {
        let mut rounds = [
            Err(Errno::INVAL),
            Ok(()),
            Err(Errno::INVAL),
            Err(Errno::INVAL),
        ]
        .into_iter();
        let mut asked = 0;
        let answer = super::kept(
            idle(),
            no_timers(),
            &mut || {
                asked += 1;
                Ok(no_timers())
            },
            &mut |_, _| rounds.next().unwrap_or(Err(Errno::BADF)),
        );
        assert_eq!((answer, asked), (Errno::INVAL, 2));
    }

    /// A watch begun returns at once, its timers made, and keeps watch on
    /// a thread of its own -- an idle one, which only a step of the clock
    /// wakes, for the rest of the test's process.
    #[test]
    fn a_watch_begun_returns_once_its_timers_are_made() {
        assert_eq!(super::begun(idle()), Ok(()));
    }

    /// Equivalence partitioning of a timer's read, oracle
    /// `timerfd_create(2)`: run out, the wall clock set (`ECANCELED`) and
    /// another read first (`EAGAIN`) each have the watch look again and
    /// set its timer again by the clock as it is; any other failure is the
    /// wait's. A seam: the clock is set only with `CAP_SYS_TIME`, which no
    /// test holds, so the kernel's answer to it is handed in.
    #[test]
    fn a_clock_set_has_the_watch_look_again_as_a_timer_run_out_does() {
        assert_eq!(woken(Ok(8)), Ok(()));
        assert_eq!(woken(Err(Errno::CANCELED)), Ok(()));
        assert_eq!(woken(Err(Errno::AGAIN)), Ok(()));
        assert_eq!(woken(Err(Errno::BADF)), Err(Errno::BADF));
    }

    #[test]
    fn the_machine_s_intermediate_is_said_to_end_from_thirty_days_before_and_every_day_after() {
        // Technique: boundary values. Oracle: a build issues another sixty
        // days before (atomos_pki::authority::ISSUED_AGAIN_WITHIN); a month
        // on, the machine lags (LAGGING_WITHIN).
        let ends = 2_118_132_000;
        let issuing = "ca_issuing_gw";
        assert_eq!(authority(ends, ends - 60 * DAY, issuing), None);
        assert_eq!(authority(ends, ends - 30 * DAY - 1, issuing), None);
        let said = authority(ends, ends - 30 * DAY, issuing).expect("said");
        assert_eq!(
            said,
            "this machine's issuing intermediate ca_issuing_gw ends on Feb 13 10:00:00 2037 GMT, \
             in 30 days: a build of the machine where the project's vault is issues another, and \
             an update delivers it -- where the project's CA root ends with it, after `atomos \
             vault rotate ca_root`, before then"
        );
        let said = authority(ends, ends - DAY / 2, issuing).expect("said");
        assert!(said.contains("in a day:"), "{said}");
        let said = authority(ends, ends + DAY, issuing).expect("said");
        assert!(
            said.contains("ended on")
                && said.contains("no device takes what is served with what it issued"),
            "{said}"
        );
    }

    #[test]
    fn a_router_pair_s_authority_is_said_to_end_by_its_own_entry() {
        // A pair member given nothing of the project's CA: its pair's
        // authority is the one that ends, and the remedy rotates it.
        let ends = 2_118_132_000;
        assert_eq!(authority(ends, ends - 60 * DAY - 1, "pair_gw"), None);
        let said = authority(ends, ends - 60 * DAY, "pair_gw").expect("said");
        assert_eq!(
            said,
            "the router pair's authority pair_gw ends on Feb 13 10:00:00 2037 GMT, in 60 days: \
             `atomos vault rotate pair_gw` makes another where the configuration is, and both \
             members are to be built with it, before then"
        );
        let said = authority(ends, ends + DAY, "pair_gw").expect("said");
        assert!(
            said.contains("ended on") && said.contains("neither member takes the other's"),
            "{said}"
        );
    }

    #[test]
    fn another_certificate_is_issued_thirty_days_before_unless_its_authority_ends_with_it() {
        let validity = Validity {
            begins: 635 * DAY,
            ends: 1_000 * DAY,
            authority_ends: 4_000 * DAY,
        };
        let renewed = Periods::SHIPPED.renewed;
        assert_eq!(due(validity, 969 * DAY, renewed), None);
        assert_eq!(
            due(validity, 970 * DAY, renewed).as_deref(),
            Some("ends on Sep 27 00:00:00 1972 GMT")
        );
        assert!(
            due(validity, 1_001 * DAY, renewed).is_some(),
            "and after it ended"
        );
        let with_its_authority = Validity {
            authority_ends: 1_000 * DAY,
            ..validity
        };
        assert_eq!(due(with_its_authority, 990 * DAY, renewed), None);
        // The long run's: five minutes before.
        let short = Periods::SHORT.renewed;
        assert_eq!(due(validity, 1_000 * DAY - 301, short), None);
        assert!(due(validity, 1_000 * DAY - 300, short).is_some());
    }

    #[test]
    fn another_certificate_is_issued_where_the_clock_was_set_back_before_the_one_there_begins() {
        let validity = Validity {
            begins: 635 * DAY,
            ends: 1_000 * DAY,
            authority_ends: 4_000 * DAY,
        };
        let renewed = Periods::SHORT.renewed;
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
        // Even where its authority ends with it: one issued by the clock as
        // it is now begins before it.
        let with_its_authority = Validity {
            authority_ends: 1_000 * DAY,
            ..validity
        };
        assert!(due(with_its_authority, 1, renewed).is_some());
    }
}
