// SPDX-License-Identifier: Apache-2.0

//! The expiry watch (Q-162, Q-202, Q-485): the authorities the keyring
//! issues from -- the machine's issuing intermediate, a router pair's
//! authority -- and the certificates it issued from them, looked at when
//! the keyring starts and again as each thing comes due, on a machine whose
//! units are given them.
//!
//! What it looks at comes with the wall clock: the day an authority begins
//! to be said to end, and the moment a certificate is to be issued again.
//! The watch waits for the earliest of them on one timer of
//! atomos-event-loop's wall clock ([`Timer::at`] a [`Moment::Realtime`]),
//! in a loop of its own -- never a look for nothing in between -- which is
//! told at once where the clock is set, as what is due is judged by the
//! clock as it is then: a step during a look too, as the loop's descriptor
//! of the wall clock is armed before the first look reads the clock and
//! never disarmed after (`looking`). Only what stands is looked at again
//! after its period -- every [`EVERY`], as shipped: an authority that
//! ends, said again each day, and what did not succeed, tried again.
//!
//! An authority is renewed where the project's vault is: the machine's
//! issuing intermediate lasts the policy's ninety days and a build issues
//! another in its last [`atomos_pki::authority::ISSUED_AGAIN_WITHIN`] days,
//! which an update delivers (roadmap M4.59); a pair's authority lasts ten
//! years and is made anew by `atomos key rotate pair-authority`. From
//! [`WARNED`] days before the intermediate ends -- a month after a build
//! issued another, which no update delivered -- and [`WARNED_PAIR`] days
//! before a pair's authority does, the watch says so every day, as
//! critical, which the keyring's unit puts on the console as well as in the
//! journal: a machine that lags behind its updates is said before it serves
//! nothing a client takes (Q-485: "the risk analysis when devices lag").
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
//! the device vault, and restarts the member's DHCP server to take it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::{Connection, REPLY_TIMEOUT};
use atomos_event_loop::{Error as Refused, EventLoop, Moment, TimeoutAction, Timer, make_ping};
use atomos_journal::message::keyring::{
    KEYRING_ISSUED_AGAIN, KEYRING_ROOT_ENDED, KEYRING_ROOT_ENDING, KEYRING_UNIT_NOT_RESTARTED,
    KEYRING_UNIT_RESTARTED, KEYRING_WATCH_ENDED, KEYRING_WATCH_TIMERS_FAILED,
};
use atomos_journal::{Priority, Said};
use atomos_pki::authority::written;
use atomos_systemd_client::Error;
use atomos_systemd_client::manager::{self, Instance, Mode};
use atomos_vault::Vault;

use crate::credentials::Table;
use crate::device_vault::Kept;
use crate::issue::{self, Issued, Validity};
use crate::journal;
use crate::periods::Periods;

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

/// How often the watch looks again at what stands: an authority that ends,
/// said again; a certificate not issued, or a unit not restarted, tried
/// again.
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
    /// The units given a certificate that systemd did not restart: by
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
    /// from the authorities in `vault` for the units `table` gives it to, and asks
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
                issued.ending_authority().map(str::to_owned),
            )
        };
        let at = seconds(now);
        let mut said: Vec<Said> = validity
            .zip(ending.as_deref())
            .and_then(|(validity, ending)| authority(validity.authority_ends, at, ending))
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
                        "asked systemd to restart {unit}, which takes the new certificate as it \
                         starts"
                    ),
                )),
                Err(error) => {
                    said.push((
                        Priority::Critical,
                        &KEYRING_UNIT_NOT_RESTARTED,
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
                // Kept and given under one hold of what is issued, which
                // the device vault's placement takes first too: placed
                // before, it is kept here; not placed yet, the placement
                // keeps it (`decided::placed`).
                let mut issued = self.issued.write().unwrap_or_else(PoisonError::into_inner);
                if let Some(kept) = &self.kept {
                    let mut kept = kept.lock().unwrap_or_else(PoisonError::into_inner);
                    if !kept.is_unplaced()
                        && let Err(failure) = issue::keep_members(&self.table, &again, &mut kept)
                    {
                        said.push(issue::unkept(
                            "a router pair member's certificate was issued again",
                            &failure,
                        ));
                    }
                }
                *issued = again;
                drop(issued);
                let what = if kept_one {
                    "a router pair member's certificate"
                } else {
                    "the certificates of the machine's servers"
                };
                said.push((
                    Priority::Notice,
                    &KEYRING_ISSUED_AGAIN,
                    format!("issued {what} again, as the one before {because}"),
                ));
                for unit in self.table.units_given(issue::issues) {
                    self.unrestarted
                        .insert(unit.to_owned(), validity.map(|validity| validity.ends));
                }
            }
            Err(why) => said.push(if kept_one {
                journal::pair_certificate_from_before(format!(
                    "a router pair member is still given the certificate kept from before, and \
                     another could not be issued again: {why}"
                ))
            } else {
                journal::intermediate_not_issued(
                    Priority::Critical,
                    format!(
                        "a certificate of the machine's servers {because}, and another could \
                         not be issued: {why}"
                    ),
                )
            }),
        }
        said
    }

    /// When, in seconds of the wall clock, the watch is to look next after
    /// it looked at `now`, as what it watches stands then; none where
    /// nothing will come due but by the clock set. A device vault it keeps
    /// in that is not placed yet is still due: its placement may give a pair
    /// member the certificate kept from before (`decided::placed`), which
    /// the watch is to issue again, and no timer of the watch's wakes at it.
    #[must_use]
    pub fn next(&self, now: SystemTime) -> Option<i64> {
        let (validity, kept_one, warned) = {
            let issued = self.issued.read().unwrap_or_else(PoisonError::into_inner);
            (
                issued.validity(),
                issued.holds_a_kept_one(),
                issued.ending_authority().map(warned),
            )
        };
        let unplaced = self.kept.as_ref().is_some_and(|kept| {
            kept.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_unplaced()
        });
        next_look(
            validity,
            warned,
            kept_one || unplaced || !self.unrestarted.is_empty(),
            seconds(now),
            self.periods,
        )
    }
}

/// Keeps `watch` on a thread of its own, its loop made first on that
/// thread -- a loop is its thread's -- at the keyring's start before it
/// serves: looks now, and again as each thing comes due or the wall clock
/// is set, for as long as the keyring runs, and says what it sees in the
/// journal. Only the moment of the loop's one timer is set after; a loop
/// that fails is said as an error and made anew, once -- the watch ends,
/// said as critical, only where the kernel makes none, or where the one
/// made anew fails before it kept a wait.
///
/// # Errors
///
/// What the kernel answered where it would not make the loop or its timer:
/// a keyring that could not keep watch does not start.
pub fn begun(mut watch: Watch) -> Result<(), Refused> {
    let (made, told) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let watching = match looking(&mut watch, looked) {
            Ok(watching) => watching,
            Err(refused) => {
                let _ = made.send(Err(refused));
                return;
            }
        };
        let _ = made.send(Ok(()));
        let mut anew = |watch: &mut Watch| looking(watch, looked);
        let mut round =
            |watch: &mut Watch, watching: &mut EventLoop<Watch>| watching.dispatch(None, watch);
        kept(watch, watching, &mut anew, &mut round);
    });
    // A thread that ended without a word panicked, which ends the keyring
    // as it is built (`panic = "abort"`); a test's build reads it as the
    // event loop's word for a wait a panic abandoned.
    told.recv().unwrap_or(Err(Refused::Ended))
}

/// The watch's loop, with `data`, made as [`begun`] starts it and as
/// [`kept`] makes it anew: its one timer, of the wall clock, whose every
/// firing is a look by `look`. The timer is set first for the far future
/// while a ping, pinged already, ends one wait at once -- a wait in which
/// the loop arms its descriptor of the wall clock, to be cancelled as the
/// clock is set (`TFD_TIMER_CANCEL_ON_SET`; decision 0149 §4 as amended
/// 2026-12-31), as it does in every wait but one that only looks, as one
/// with a timer due at once does -- and then at the epoch, due at once:
/// the first look, which reads the clock only once that descriptor is
/// armed. It is never disarmed after, as the timer never leaves the loop
/// ([`looked`]): a step of the clock during any look, the first too, is
/// the kernel's word as the loop arms the descriptor again or reads it,
/// and every timer of the wall clock is then told (atomos-event-loop's
/// `src/wall.rs`), which has the watch look again.
///
/// # Errors
///
/// What the kernel answered where the loop, its timer or its ping could
/// not be made, or its first wait failed.
fn looking<D: 'static>(
    data: &mut D,
    look: fn(&mut D) -> TimeoutAction,
) -> Result<EventLoop<D>, Refused> {
    let mut watching = EventLoop::new()?;
    let handle = watching.handle();
    let far = Timer::at(Moment::Realtime(moment(i64::MAX)));
    let far = handle.insert_source(far, move |_, data| look(data))?;
    let (ping, pinged) = make_ping()?;
    handle.insert_source(pinged, |(), _| ())?;
    ping.ping();
    // The source leaves with its last ping, after its one wait.
    drop(ping);
    watching.dispatch(None, data)?;
    handle.remove(far)?;
    let now = Timer::at(Moment::Realtime(SystemTime::UNIX_EPOCH));
    handle.insert_source(now, move |_, data| look(data))?;
    Ok(watching)
}

/// One look of `watch`, at the wall clock's now, said in the journal,
/// whatever its timer was told -- its moment come, or the clock set --:
/// the moment it is to look next, or the far future where nothing will
/// come due but by the clock set. Never none, so that the timer stays in
/// the loop and the loop's descriptor of the wall clock armed.
fn looked(watch: &mut Watch) -> TimeoutAction {
    let now = SystemTime::now();
    for (priority, message, line) in watch.look(now) {
        atomos_journal::say(priority, message, line);
    }
    TimeoutAction::ToMoment(next_moment(watch.next(now)))
}

/// The moment of the wall clock a timer is set for to look at `next`, in
/// seconds of it: the far future for none.
fn next_moment(next: Option<i64>) -> Moment {
    Moment::Realtime(moment(next.unwrap_or(i64::MAX)))
}

/// [`begun`]'s watch, on `watching`, each round -- a dispatch, a look
/// where its timer fired -- by `round`, its loop made anew by `made` where
/// one fails: what the kernel answered that ended the watch.
fn kept<T>(
    mut watch: Watch,
    mut watching: T,
    made: &mut dyn FnMut(&mut Watch) -> Result<T, Refused>,
    round: &mut dyn FnMut(&mut Watch, &mut T) -> Result<(), Refused>,
) -> Refused {
    // Whether the loop held was made anew since a wait was last kept.
    let mut anew = false;
    loop {
        let Err(refused) = round(&mut watch, &mut watching) else {
            anew = false;
            continue;
        };
        let said = atomos_error::said(&refused);
        // Why the watch ends, and the error it ends with; none where its
        // loop is made anew. The end is said at one place.
        let ending = if anew {
            Some((
                format!("its timer's loop, made anew, failed too ({said})"),
                refused,
            ))
        } else {
            atomos_journal::say(
                Priority::Error,
                &KEYRING_WATCH_TIMERS_FAILED,
                format!("the watch's timer failed ({said}): its loop is made anew"),
            );
            match made(&mut watch) {
                Ok(new) => {
                    (watching, anew) = (new, true);
                    None
                }
                Err(unmade) => {
                    let said = atomos_error::said(&unmade);
                    Some((format!("no loop is made anew ({said})"), unmade))
                }
            }
        };
        if let Some((why, refused)) = ending {
            atomos_journal::say(Priority::Critical, &KEYRING_WATCH_ENDED, ended(&why));
            return refused;
        }
    }
}

/// What is said where the watch ends, `why`.
fn ended(why: &str) -> String {
    format!(
        "the watch over the certificates the keyring issued cannot wait for what comes due -- \
         {why} -- and looks again only when the keyring starts"
    )
}

/// When the watch is to look next, in seconds of the wall clock, after it
/// looked at `now`, kept to `periods`: the earliest of the moment the
/// authority that ends first begins to be said to end -- `warned` days
/// before it does ([`warned`]), none where no authority is said -- and the
/// moment the certificate is due to be issued again -- `periods.renewed()`
/// before it ends, unless its authority ends with it -- of `validity`; and
/// `periods.every()` from `now` where the authority is said to end already,
/// or where something is `retried` or still due: a certificate not issued,
/// a unit not restarted. None where nothing will come due but by the clock
/// set.
fn next_look(
    validity: Option<Validity>,
    warned: Option<i64>,
    retried: bool,
    now: i64,
    periods: Periods,
) -> Option<i64> {
    let again = now.saturating_add(i64::try_from(periods.every().as_secs()).unwrap_or(i64::MAX));
    let due_now = validity.is_some_and(|validity| due(validity, now, periods.renewed()).is_some());
    let mut next = (retried || due_now).then_some(again);
    if let Some(validity) = validity {
        let said = warned.map(|warned| {
            let from = validity.authority_ends.saturating_sub(warned * DAY);
            if from > now { from } else { again }
        });
        let renewed = validity.ends.saturating_sub(periods.renewed());
        let renewal = (validity.authority_ends > validity.ends && renewed > now).then_some(renewed);
        next = [next, said, renewal].into_iter().flatten().min();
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

/// The moment `seconds` of the wall clock, as a timer is armed for it: the
/// epoch for one before it; `i64::MAX`, systemd's `TIME_T_MAX`, the far
/// future.
fn moment(seconds: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).unwrap_or_default())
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
/// at `ends`, at `now`, as critical, with the message it is an instance of:
/// nothing until [`WARNED`] days before the intermediate ends, or
/// [`WARNED_PAIR`] days before a pair's authority does.
fn authority(
    ends: i64,
    now: i64,
    entry: &str,
) -> Option<(&'static atomos_catalogue::Entry, String)> {
    let left = ends - now;
    let pair = entry.starts_with(atomos_pki::authority::PAIR_ENTRY);
    if left > warned(entry) * DAY {
        return None;
    }
    let (what, renew, unheld) = if pair {
        (
            format!("the router pair's authority {entry}"),
            format!(
                "`atomos key rotate pair-authority --of {entry}` makes another where the \
                 configuration is, and both members are to be built with it"
            ),
            "neither member takes the other's certificate",
        )
    } else {
        (
            format!("the project's certificate authority for this machine ({entry})"),
            "a build of the machine where the project's vault is issues another, and an update \
             delivers it -- where the project's CA root ends with it, after `atomos key rotate \
             ca-root`"
                .to_owned(),
            "no device takes what is served with what it issued",
        )
    };
    Some(if left <= 0 {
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
    manager::try_restart_unit(Instance::System, unit, Mode::Replace)?
        .on(&mut connection, PATIENCE)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant, SystemTime};

    use atomos_event_loop::{Moment, TimeoutAction};
    use atomos_journal::message::keyring::{KEYRING_ROOT_ENDED, KEYRING_ROOT_ENDING};
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{
        DAY, Refused, Validity, WARNED_PAIR, authority, due, looked, looking, moment, next_look,
        next_moment,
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
    /// first; a period on where the authority is said to end already, or
    /// where something is tried again or still due; never for a renewal
    /// where the authority ends with the certificate; never for an
    /// authority no line is said of; and for nothing where nothing will come
    /// due but by the clock set.
    #[test]
    fn the_watch_is_set_for_the_earliest_moment_anything_comes_due() {
        let shipped = Periods::Shipped;
        let pair = Some(WARNED_PAIR);
        assert_eq!(
            next_look(Some(VALIDITY), pair, false, 700 * DAY, shipped),
            Some(970 * DAY)
        );
        assert_eq!(
            next_look(Some(VALIDITY), pair, false, 700 * DAY, Periods::Short),
            Some(1_000 * DAY - 300)
        );
        assert_eq!(
            next_look(Some(VALIDITY), pair, true, 700 * DAY, shipped),
            Some(701 * DAY),
            "a unit not restarted is asked for again a day later"
        );
        assert_eq!(
            next_look(Some(VALIDITY), pair, false, 980 * DAY, shipped),
            Some(981 * DAY),
            "a certificate due and not issued is issued again a day later"
        );
        let authority_first = Validity {
            authority_ends: 1_020 * DAY,
            ..VALIDITY
        };
        assert_eq!(
            next_look(Some(authority_first), pair, false, 700 * DAY, shipped),
            Some(960 * DAY)
        );
        assert_eq!(
            next_look(Some(authority_first), pair, false, 965 * DAY, shipped),
            Some(966 * DAY),
            "an authority that ends is said again each day"
        );
        assert_eq!(
            next_look(Some(authority_first), None, false, 700 * DAY, shipped),
            Some(970 * DAY),
            "an authority no line is said of sets no moment of its own"
        );
        let with_the_authority = Validity {
            authority_ends: 1_000 * DAY,
            ..VALIDITY
        };
        assert_eq!(
            next_look(Some(with_the_authority), pair, false, 700 * DAY, shipped),
            Some(940 * DAY)
        );
        assert_eq!(next_look(None, None, false, 700 * DAY, shipped), None);
        assert_eq!(
            next_look(None, None, true, 700 * DAY, shipped),
            Some(701 * DAY)
        );
    }

    /// A test's looks on the watch's loop: how many there were, and how far
    /// ahead of the clock each sets the timer for -- the far future for
    /// none.
    #[derive(Debug, Default)]
    struct Looks {
        count: usize,
        ahead: Option<Duration>,
    }

    impl Looks {
        /// One look: counted, and the timer set `ahead` of the clock.
        fn look(&mut self) -> TimeoutAction {
            self.count += 1;
            TimeoutAction::ToMoment(self.ahead.map_or_else(
                || next_moment(None),
                |ahead| Moment::Realtime(SystemTime::now() + ahead),
            ))
        }
    }

    /// State transition, oracle decision 0149 §4 as amended 2026-12-31 (a
    /// loop arms its descriptor of the wall clock, cancelled as the clock
    /// is set, in every wait but one that only looks): the loop is made
    /// with one wait and no look -- its timer then set for the far future,
    /// so that the wait arms that descriptor, which a step of the clock
    /// from then on cancels -- and its first look comes at the next
    /// dispatch, at once; set for the far future again, it looks no more,
    /// its timer kept in the loop, the descriptor armed. A step is the
    /// kernel's alone to make, as no test may set the clock: that the loop
    /// tells a step to every timer of the wall clock as it re-arms the
    /// descriptor or reads it is atomos-event-loop's, tested there
    /// (`src/wall.rs`, `src/timer.rs`).
    #[test]
    fn the_first_look_reads_the_clock_only_after_a_wait_that_armed_the_wall_clock() {
        let mut looks = Looks::default();
        let mut watching = looking(&mut looks, Looks::look).expect("the loop is made");
        assert_eq!(looks.count, 0, "the loop's first wait looks at nothing");
        watching
            .dispatch(Some(Duration::ZERO), &mut looks)
            .expect("dispatched");
        assert_eq!(looks.count, 1, "the first look comes at once");
        watching
            .dispatch(Some(Duration::ZERO), &mut looks)
            .expect("dispatched");
        assert_eq!(looks.count, 1, "set for the far future, it waits");
    }

    /// State transition, oracle the wall clock's timer (`TFD_TIMER_ABSTIME`):
    /// the watch's wait, set to a moment of the wall clock 50 ms ahead, ends
    /// as the timer runs out -- not before it, and long before its bound.
    #[test]
    fn the_watch_s_wait_ends_at_the_moment_it_is_set_to() {
        let ahead = Duration::from_millis(50);
        let mut looks = Looks {
            ahead: Some(ahead),
            ..Looks::default()
        };
        let mut watching = looking(&mut looks, Looks::look).expect("the loop is made");
        watching
            .dispatch(Some(Duration::ZERO), &mut looks)
            .expect("dispatched");
        let began = Instant::now();
        while looks.count < 2 && began.elapsed() < Timeout::Answer.duration() {
            watching
                .dispatch(Some(Timeout::Answer.duration()), &mut looks)
                .expect("dispatched");
        }
        let took = began.elapsed();
        assert_eq!(looks.count, 2, "the wait ended within its bound");
        // The wall clock slewed at the most the kernel slews it, 500 ppm,
        // moves the end by 25 us against the monotonic clock: 5 ms spare.
        assert!(took >= Duration::from_millis(45), "{took:?}");
    }

    /// Equivalence partitioning, oracle the module's rules: a look that
    /// finds nothing to come due but by the clock set keeps its timer, set
    /// for the far future -- never dropped, so that the loop keeps its
    /// descriptor of the wall clock armed and a step of the clock wakes
    /// the watch --, and one that finds a moment sets it for that moment.
    #[test]
    fn a_look_that_finds_nothing_due_keeps_its_timer_for_the_far_future() {
        let far = Moment::Realtime(moment(i64::MAX));
        assert_eq!(next_moment(None), far);
        assert_eq!(next_moment(Some(5)), Moment::Realtime(moment(5)));
        assert_eq!(looked(&mut idle()), TimeoutAction::ToMoment(far));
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
            Periods::Shipped,
            None,
        )
    }

    /// The kernel's refusal `errno` of a wait, as a round that fails is
    /// handed it.
    fn refused(errno: Errno) -> Refused {
        Refused::Kernel {
            call: "epoll_pwait2",
            errno,
        }
    }

    /// What the kernel answered in `refused`; none where it is no answer of
    /// the kernel's.
    fn errno(refused: &Refused) -> Option<Errno> {
        match refused {
            Refused::Kernel { errno, .. } => Some(*errno),
            _ => None,
        }
    }

    /// The watch kept by the rounds `rounds` -- a round past them fails
    /// `EBADF` -- its loop made anew by `made`: the answer that ended it,
    /// and how often it made its loop anew. The rounds are handed in: a
    /// loop that keeps a wait and then fails is no state the kernel can be
    /// brought to; the loop itself, its timer armed and read, is
    /// atomos-event-loop's and tested there.
    fn kept_by(
        rounds: impl IntoIterator<Item = Result<(), Errno>>,
        mut made: impl FnMut() -> Result<(), Refused>,
    ) -> (Option<Errno>, usize) {
        let mut rounds = rounds.into_iter();
        let mut asked = 0;
        let answer = super::kept(
            idle(),
            (),
            &mut |_| {
                asked += 1;
                made()
            },
            &mut |_, (): &mut ()| rounds.next().unwrap_or(Err(Errno::BADF)).map_err(refused),
        );
        (errno(&answer), asked)
    }

    /// Fault injection, oracle the module's rules: a loop that fails is
    /// made anew once, and the watch ends only where the one made anew
    /// fails before it kept a wait; where the kernel makes none anew
    /// (`EMFILE`), it ends with that answer. Never a watch that goes on
    /// without waiting, nor one that makes its loop anew without end.
    #[test]
    fn a_failed_loop_is_made_anew_once_and_the_watch_ends_where_that_fails() {
        let failing = std::iter::repeat(Err(Errno::INVAL));
        assert_eq!(
            kept_by(failing.clone().take(2), || Ok(())),
            (Some(Errno::INVAL), 1)
        );
        assert_eq!(
            kept_by(failing.take(1), || Err(refused(Errno::MFILE))),
            (Some(Errno::MFILE), 1)
        );
    }

    /// State transition: a wait kept resets the one making anew, so a loop
    /// that fails again after it is made anew again, and only one made
    /// anew that fails before it keeps a wait ends the watch.
    #[test]
    fn a_loop_that_kept_a_wait_is_made_anew_again_where_it_fails_later() {
        let rounds = [
            Err(Errno::INVAL),
            Ok(()),
            Err(Errno::INVAL),
            Err(Errno::INVAL),
        ];
        assert_eq!(kept_by(rounds, || Ok(())), (Some(Errno::INVAL), 2));
    }

    /// A watch begun returns at once, its loop made on its thread, and
    /// keeps watch there -- an idle one, which only a step of the clock
    /// wakes, for the rest of the test's process.
    #[test]
    fn a_watch_begun_returns_once_its_loop_is_made() {
        let begun = super::begun(idle());
        assert!(begun.is_ok(), "{begun:?}");
    }

    /// The far future a look that finds nothing due sets the timer for,
    /// and a moment before the epoch, as a timer is set for them.
    #[test]
    fn a_moment_before_the_epoch_is_the_epoch_and_the_far_future_is_time_t_max() {
        assert_eq!(moment(-1), SystemTime::UNIX_EPOCH);
        assert_eq!(
            moment(i64::MAX).duration_since(SystemTime::UNIX_EPOCH).ok(),
            Some(Duration::from_secs(i64::MAX.unsigned_abs()))
        );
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
        let (message, said) = authority(ends, ends - 30 * DAY, issuing).expect("said");
        assert_eq!(message, &KEYRING_ROOT_ENDING);
        assert_eq!(
            said,
            "the project's certificate authority for this machine (ca_issuing_gw) ends on Feb 13 \
             10:00:00 2037 GMT, in 30 days: a build of the machine where the project's vault is \
             issues another, and an update delivers it -- where the project's CA root ends with \
             it, after `atomos key rotate ca-root`, before then"
        );
        let (_, said) = authority(ends, ends - DAY / 2, issuing).expect("said");
        assert!(said.contains("in a day:"), "{said}");
        let (message, said) = authority(ends, ends + DAY, issuing).expect("said");
        assert_eq!(message, &KEYRING_ROOT_ENDED);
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
        let (message, said) = authority(ends, ends - 60 * DAY, "pair_gw").expect("said");
        assert_eq!(message, &KEYRING_ROOT_ENDING);
        assert_eq!(
            said,
            "the router pair's authority pair_gw ends on Feb 13 10:00:00 2037 GMT, in 60 days: \
             `atomos key rotate pair-authority --of pair_gw` makes another where the \
             configuration is, and both members are to be built with it, before then"
        );
        let (message, said) = authority(ends, ends + DAY, "pair_gw").expect("said");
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
            authority_ends: 4_000 * DAY,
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
            authority_ends: 1_000 * DAY,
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
            authority_ends: 4_000 * DAY,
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
            authority_ends: 1_000 * DAY,
            ..validity
        };
        assert!(due(with_the_root, 1, renewed).is_some());
    }
}
