// SPDX-License-Identifier: Apache-2.0

//! The expiry watch (Q-162, Q-202): the internal CA's root, and the servers'
//! intermediate the keyring issued from it, looked at when the keyring starts
//! and every day after -- on a machine whose units are given them.
//!
//! The root lasts ten years and is renewed by hand: `atomos vault rotate
//! ca_root` where the configuration is, an image built with the vault it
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
//! one that ran ahead before chrony set it, as on the virtual clock of the
//! long run (measurement 0108) -- finds it not yet valid, as every client
//! does. The watch issues another at its next look: a minute later in the
//! long run, as shipped a day, as a clock step does not wake it.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use atomos_journal::Priority;
use atomos_vault::Vault;
use atomos_vault::authority::{SERVERS_CERTIFICATE, SERVERS_KEY, written};
use dbus::blocking::LocalConnection;

use crate::credentials::Table;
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

/// systemd's name on the bus, where its manager is, and the interface that
/// restarts a unit.
const SYSTEMD: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";

/// How long systemd is waited on to take a restart: it answers with the job
/// at once, before the unit has restarted.
const PATIENCE: Duration = Duration::from_secs(25);

/// What the watch looks at, and the units it has yet to see restarted.
#[derive(Debug)]
pub struct Watch {
    table: Table,
    vault: Arc<Vault>,
    issued: Arc<RwLock<Issued>>,
    bus: Option<String>,
    /// The units given an intermediate that systemd did not restart: by
    /// each, when the one it still serves ends.
    unrestarted: BTreeMap<String, i64>,
    /// How long what it issues lasts, when it issues again, and how often
    /// it looks.
    periods: Periods,
}

impl Watch {
    /// A watch over `issued` -- what the giver gives -- that issues again
    /// from the root in `vault` for the units `table` gives it to, and asks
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
        let Some(validity) = self
            .issued
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .validity()
        else {
            return Vec::new();
        };
        let at = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .unwrap_or_default();
        let mut said: Vec<(Priority, String)> = root(validity.root_ends, at)
            .map(|line| (Priority::Critical, line))
            .into_iter()
            .collect();
        if let Some(because) = due(validity, at, self.periods.renewed) {
            match issue::issued_lasting(&self.table, &self.vault, now, self.periods.lasts) {
                Ok(again) => {
                    *self.issued.write().unwrap_or_else(PoisonError::into_inner) = again;
                    said.push((
                        Priority::Notice,
                        format!(
                            "issued the internal CA's servers' intermediate again, as the one \
                             before {because}"
                        ),
                    ));
                    for unit in self.table.units_given(intermediate) {
                        self.unrestarted.insert(unit.to_owned(), validity.ends);
                    }
                }
                Err(why) => said.push((
                    Priority::Critical,
                    format!(
                        "the internal CA's servers' intermediate {because}, and another could \
                         not be issued: {why}"
                    ),
                )),
            }
        }
        for (unit, serving) in std::mem::take(&mut self.unrestarted) {
            match restart(self.bus.as_deref(), &unit) {
                Ok(()) => said.push((
                    Priority::Notice,
                    format!(
                        "asked systemd to restart {unit}, which takes the new intermediate as it \
                         starts"
                    ),
                )),
                Err(error) => {
                    said.push((
                        Priority::Critical,
                        format!(
                            "{unit} was not restarted to take the new intermediate ({}): it \
                             serves the one that ends on {} until it is, and is asked for again \
                             tomorrow",
                            atomos_journal::said(&error),
                            written(serving)
                        ),
                    ));
                    self.unrestarted.insert(unit, serving);
                }
            }
        }
        said
    }
}

/// Keeps watch: looks now and as often as its periods say after -- every
/// [`EVERY`], as shipped -- for as long as the keyring runs, and says what
/// it sees in the journal.
pub fn keep(mut watch: Watch) -> ! {
    loop {
        for (priority, line) in watch.look(SystemTime::now()) {
            crate::say(priority, line);
        }
        std::thread::sleep(watch.periods.every);
    }
}

/// What is said of a root that ends at `ends`, at `now`, as critical:
/// nothing until [`WARNED`] days before.
fn root(ends: i64, now: i64) -> Option<String> {
    let left = ends - now;
    if left > WARNED * DAY {
        return None;
    }
    let renew = "`atomos vault rotate ca_root` makes another where the configuration is, an image \
                 built with it serves it, and every device that trusts this one is to be given it";
    Some(if left <= 0 {
        format!(
            "the internal CA's root ended on {}, and no device trusts what is served with it: \
             {renew}",
            written(ends)
        )
    } else {
        let days = match (left + DAY - 1) / DAY {
            1 => "a day".to_owned(),
            days => format!("{days} days"),
        };
        format!(
            "the internal CA's root ends on {}, in {days}: {renew}, before then",
            written(ends)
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
/// when it next starts.
fn restart(bus: Option<&str>, unit: &str) -> Result<(), dbus::Error> {
    let connection = match bus {
        Some(address) => LocalConnection::new_address(address)?,
        None => LocalConnection::new_system()?,
    };
    let (_job,): (dbus::Path<'static>,) = connection
        .with_proxy(SYSTEMD, SYSTEMD_PATH, PATIENCE)
        .method_call(MANAGER, "TryRestartUnit", (unit, "replace"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DAY, Validity, due, root};
    use crate::periods::Periods;

    #[test]
    fn the_root_is_said_to_end_from_sixty_days_before_and_every_day_after() {
        let ends = 2_118_132_000;
        assert_eq!(root(ends, ends - 61 * DAY), None);
        let said = root(ends, ends - 60 * DAY).expect("said");
        assert!(said.starts_with("the internal CA's root ends on"), "{said}");
        assert!(
            said.contains("Feb 13 10:00:00 2037 GMT, in 60 days"),
            "{said}"
        );
        assert!(said.contains("`atomos vault rotate ca_root`"), "{said}");
        let said = root(ends, ends - DAY / 2).expect("said");
        assert!(said.contains("in a day:"), "{said}");
        let said = root(ends, ends + DAY).expect("said");
        assert!(said.contains("ended on"), "{said}");
    }

    #[test]
    fn another_intermediate_is_issued_thirty_days_before_unless_the_root_ends_with_it() {
        let validity = Validity {
            begins: 635 * DAY,
            ends: 1_000 * DAY,
            root_ends: 4_000 * DAY,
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
        let with_the_root = Validity {
            root_ends: 1_000 * DAY,
            ..validity
        };
        assert_eq!(due(with_the_root, 990 * DAY, renewed), None);
        // The long run's: five minutes before.
        let short = Periods::SHORT.renewed;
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
        // Even where the root ends with it: one issued by the clock as it is
        // now begins before it.
        let with_the_root = Validity {
            root_ends: 1_000 * DAY,
            ..validity
        };
        assert!(due(with_the_root, 1, renewed).is_some());
    }
}
