// SPDX-License-Identifier: Apache-2.0

//! The expiry watch (Q-162, Q-202, Q-485): the authorities the keyring
//! issues from -- the machine's issuing intermediate, a router pair's
//! authority -- and the certificates it issued from them, looked at when
//! the keyring starts and again as each thing comes due, on a machine
//! whose units are given them.
//!
//! What it looks at comes with the wall clock: the day an authority begins
//! to be said to end, and the moment a certificate is to be renewed. The
//! watch waits for the earliest of them on the wall clock's timer
//! ([`WallTimer`]) -- never a look for nothing in between -- and is woken
//! at once where the clock is set, as what is due is judged by the clock as
//! it is then. Only what stands is looked at again after its period --
//! every [`EVERY`], as shipped: an authority said to end, said again each
//! day, and what did not succeed, tried again.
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
use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::{Connection, REPLY_TIMEOUT};
use atomos_event_loop::{Error as Refused, WallTimer, WallWake};
use atomos_journal::message::keyring::{
    KEYRING_INTERMEDIATE_NOT_ISSUED, KEYRING_ISSUED_AGAIN, KEYRING_PAIR_CERTIFICATE_FROM_BEFORE,
    KEYRING_ROOT_ENDED, KEYRING_ROOT_ENDING, KEYRING_UNIT_NOT_RESTARTED, KEYRING_UNIT_RESTARTED,
    KEYRING_WATCH_STOPPED,
};
use atomos_journal::{Priority, Said};
use atomos_pki::authority::written;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::io::retry_on_intr;
use atomos_systemd_client::Error;
use atomos_systemd_client::manager::{self, Mode};
use atomos_vault::Vault;

use crate::credentials::Table;
use crate::device_vault::Kept;
use crate::issue::{self, Issued, Validity};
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

/// How often the watch looks again at what stands: an authority said to
/// end, a certificate not issued, a unit not restarted.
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
                        "a certificate of the machine's servers {because}, and another could \
                         not be issued: {why}"
                    ),
                )
            }),
        }
        said
    }

    /// When the watch is to look next after it looked at `now`, as what it
    /// watches stands then ([`next_look`]); none where nothing will come
    /// due.
    fn next(&self, now: SystemTime) -> Option<SystemTime> {
        let (validity, kept_one, ending) = {
            let issued = self.issued.read().unwrap_or_else(PoisonError::into_inner);
            (
                issued.validity(),
                issued.holds_a_kept_one(),
                issued.ending_authority().map(str::to_owned),
            )
        };
        let every = i64::try_from(self.periods.every().as_secs()).unwrap_or(i64::MAX);
        next_look(
            validity.map(|validity| (validity, warned(ending.as_deref().unwrap_or_default()))),
            kept_one || !self.unrestarted.is_empty(),
            (seconds(now), every),
            self.periods.renewed(),
        )
        .map(|at| SystemTime::UNIX_EPOCH + Duration::from_secs(at.max(0).cast_unsigned()))
    }
}

/// Keeps watch: looks now and again as each thing comes due -- what stands
/// again after its period, every [`EVERY`] as shipped -- for as long as the
/// keyring runs, and says what it sees in the journal; and looks at once as
/// the clock is set, so that a step of the clock past a certificate's end
/// is seen as it is made. It waits on atomos-event-loop's [`WallTimer`], the one
/// timer of the wall clock, made on the watch's own thread, as the timer is
/// its thread's. Where the kernel refuses the timer, which it does not
/// refuse a timer of the keyring's own armed for a moment of the clock, the
/// watch says so in the journal (`keyring-watch-stopped`) and stops.
pub fn keep(watch: Watch) {
    kept_until(watch, waited);
}

/// [`keep`] with the wait `wait` between two looks: the tests' way to the
/// watch's stop.
fn kept_until(watch: Watch, wait: fn(&WallTimer) -> Result<WallWake, Refused>) {
    let Err(refused) = WallTimer::new().and_then(|wall| watching(watch, &wall, wait));
    atomos_journal::say(
        Priority::Critical,
        &KEYRING_WATCH_STOPPED,
        format!(
            "the watch of the certificates stopped: the wall clock's timer was refused: {}",
            atomos_error::said(&refused)
        ),
    );
}

/// [`keep`]'s looks, each followed by `wait` on `wall`, until the kernel
/// refuses the timer.
///
/// # Errors
///
/// What the kernel answered where the timer could not be armed or waited
/// on.
fn watching(
    mut watch: Watch,
    wall: &WallTimer,
    wait: fn(&WallTimer) -> Result<WallWake, Refused>,
) -> Result<Infallible, Refused> {
    loop {
        // Armed before the look reads the clock: a step of the clock after
        // that reading wakes the wait, and one before it is in the look.
        // Armed for what comes due as things stand before the look, which
        // is never later than as they stand after it: what the look
        // changes -- a certificate issued again, a unit restarted -- was
        // due now, and so looked at again after its period already.
        match watch.next(SystemTime::now()) {
            Some(next) => wall.arm(next)?,
            None => wall.disarm()?,
        }
        for (priority, message, line) in watch.look(SystemTime::now()) {
            atomos_journal::say(priority, message, line);
        }
        wait(wall)?;
    }
}

/// The wait for what wakes `wall`: its moment come, or the clock set
/// ([`WallWake`]). Its descriptor does not block, so the wait is `poll(2)`
/// until it is readable, and its read tells what woke it; a read that tells
/// nothing -- a moment spent as the clock was set -- waits again.
///
/// # Errors
///
/// What the kernel answered.
fn waited(wall: &WallTimer) -> Result<WallWake, Refused> {
    loop {
        retry_on_intr(|| {
            atomos_syscall::event::poll(&mut [PollFd::new(wall, PollFlags::IN)], None)
        })
        .map_err(|errno| Refused::Kernel {
            call: "poll",
            errno,
        })?;
        if let Some(woke) = wall.read()? {
            return Ok(woke);
        }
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
/// at `ends`, at `now`, as critical, with the message it is an instance of:
/// nothing until [`WARNED`] days before the intermediate ends, or
/// [`WARNED_PAIR`] days before a pair's authority does.
fn authority(
    ends: i64,
    now: i64,
    entry: &str,
) -> Option<(&'static atomos_journal::message::Message, String)> {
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

/// When the watch is to look next, in seconds since 1970, after it looked
/// at `now`, given `every` seconds between two looks at what stands: the
/// earliest of the moment the authority begins to be said to end -- its
/// `warned` days before it does -- and the moment the certificate is due
/// to be renewed -- `renewed` seconds before it ends, unless its authority
/// ends with it -- of `validity`; and `every` from `now` where the
/// authority is said to end already, or where something is `retried` or
/// still due: a certificate not issued, or not yet begun, a unit not
/// restarted. None where nothing will come due.
fn next_look(
    validity: Option<(Validity, i64)>,
    retried: bool,
    (now, every): (i64, i64),
    renewed: i64,
) -> Option<i64> {
    let again = now.saturating_add(every);
    let due_now = validity.is_some_and(|(validity, _)| due(validity, now, renewed).is_some());
    let mut next = (retried || due_now).then_some(again);
    if let Some((validity, warned)) = validity {
        let said = validity.authority_ends.saturating_sub(warned * DAY);
        let said = if said > now { said } else { again };
        let renewal = validity.ends.saturating_sub(renewed);
        let renewal = (validity.authority_ends > validity.ends && renewal > now).then_some(renewal);
        next = [next, Some(said), renewal].into_iter().flatten().min();
    }
    next
}

/// `at`, in whole seconds since 1970; nought before it.
fn seconds(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or_default()
}

/// Asks systemd on the bus at `bus` -- the system's, where it is none -- to
/// restart `unit` if it runs: one that does not takes the new certificate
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
        Arc, DAY, Issued, Refused, RwLock, Table, Validity, Vault, WallTimer, WallWake, Watch,
        authority, due, kept_until, next_look, waited,
    };
    use crate::periods::Periods;

    /// Boundary values of the moment the watch waits for on the wall
    /// clock: the moment now and one long gone by -- the epoch -- each end
    /// the wait at once, as due at that moment, and the timer waits again
    /// after (oracle: `timerfd_settime(2)`, a moment of the clock already
    /// gone by runs out at once).
    #[test]
    fn a_moment_gone_by_wakes_the_watch_at_once() {
        let wall = WallTimer::new().expect("a timer");
        for due in [SystemTime::now(), UNIX_EPOCH, SystemTime::now()] {
            wall.arm(due).expect("armed");
            assert_eq!(waited(&wall).expect("woken"), WallWake::Due(due), "{due:?}");
        }
    }

    /// Error path of the wait between two looks: a wait the kernel refuses
    /// stops the watch after its first look, rather than look on with no
    /// wait between; the timer itself, armed and read, is atomos-event-loop's
    /// and tested there (oracle: the keyring's own contract, said in
    /// `keyring-watch-stopped`).
    #[test]
    fn a_wait_the_kernel_refuses_stops_the_watch_after_its_look() {
        let vault = Arc::new(
            Vault::create(
                &atomos_secret::SecretBox::new(Box::from("a long passphrase")),
                atomos_cryptography::password::Cost::FLOOR,
            )
            .expect("a vault"),
        );
        let watch = Watch::new(
            Table::default(),
            Arc::clone(&vault),
            Arc::new(RwLock::new(Issued::default())),
            Periods::Shipped,
            Some(atomos_testkit::bus::CLOSED.to_owned()),
        );
        kept_until(watch, |wall| {
            assert!(
                wall.moment().is_none(),
                "a watch over nothing issued is armed for nothing"
            );
            Err(Refused::Kernel {
                call: "poll",
                errno: atomos_syscall_process::Errno::BADF,
            })
        });
    }

    /// Decision table of the moment the watch waits for: the earliest of
    /// the authority's first warning and the certificate's renewal, and a
    /// period on where something stands -- an authority said to end, a
    /// certificate due or not yet begun, a unit not restarted -- and no
    /// renewal where the authority ends with the certificate (oracle: the
    /// module's words; as shipped, thirty days and every day).
    #[test]
    fn the_watch_is_set_for_the_earliest_moment_anything_comes_due() {
        let every = DAY;
        let renewed = 30 * DAY;
        let validity = Validity {
            begins: 600 * DAY,
            ends: 965 * DAY,
            authority_ends: 1_000 * DAY,
        };
        let look = |validity, retried, now| {
            next_look(Some((validity, 30)), retried, (now, every), renewed)
        };
        // All well: the renewal, before the authority's first warning.
        assert_eq!(look(validity, false, 700 * DAY), Some(935 * DAY));
        // A unit not restarted: tried again a period on.
        assert_eq!(look(validity, true, 700 * DAY), Some(701 * DAY));
        // Due now, and not yet begun: looked at again a period on.
        assert_eq!(look(validity, false, 940 * DAY), Some(941 * DAY));
        assert_eq!(look(validity, false, 599 * DAY), Some(600 * DAY));
        // The authority said to end: said again every day.
        let ending = Validity {
            ends: 990 * DAY,
            ..validity
        };
        assert_eq!(look(ending, false, 975 * DAY), Some(976 * DAY));
        // Its warning before the renewal; a pair's sixty days before.
        assert_eq!(look(ending, false, 700 * DAY), Some(960 * DAY));
        assert_eq!(
            next_look(Some((ending, 60)), false, (700 * DAY, every), renewed),
            Some(940 * DAY)
        );
        // Ending with its authority: never renewed, only said to end.
        let with_it = Validity {
            ends: 1_000 * DAY,
            ..validity
        };
        assert_eq!(look(with_it, false, 700 * DAY), Some(970 * DAY));
        // Nothing issued: nothing comes due but what is retried.
        assert_eq!(next_look(None, false, (700 * DAY, every), renewed), None);
        assert_eq!(
            next_look(None, true, (700 * DAY, every), renewed),
            Some(701 * DAY)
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
