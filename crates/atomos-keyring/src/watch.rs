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

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use atomos_journal::Priority;
use atomos_vault::Vault;
use atomos_vault::authority::{SERVERS_CERTIFICATE, SERVERS_KEY, written};
use dbus::blocking::LocalConnection;

use crate::credentials::Table;
use crate::issue::{self, Ends, Issued};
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
        let Some(ends) = self
            .issued
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .ends()
        else {
            return Vec::new();
        };
        let at = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .unwrap_or_default();
        let mut said: Vec<(Priority, String)> = root(ends.root, at)
            .map(|line| (Priority::Critical, line))
            .into_iter()
            .collect();
        if due(ends, at, self.periods.renewed) {
            match issue::issued_lasting(&self.table, &self.vault, now, self.periods.lasts) {
                Ok(again) => {
                    *self.issued.write().unwrap_or_else(PoisonError::into_inner) = again;
                    said.push((
                        Priority::Notice,
                        format!(
                            "issued the internal CA's servers' intermediate again, as the one \
                             before ends on {}",
                            written(ends.intermediate)
                        ),
                    ));
                    for unit in self.table.units_given(intermediate) {
                        self.unrestarted.insert(unit.to_owned(), ends.intermediate);
                    }
                }
                Err(why) => said.push((
                    Priority::Critical,
                    format!(
                        "the internal CA's servers' intermediate ends on {}, and another could \
                         not be issued: {why}",
                        written(ends.intermediate)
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

/// Whether another intermediate is to be issued, at `now`: `renewed`
/// seconds before the one there is ends -- [`RENEWED`] days, as shipped --
/// unless the root ends with it, which another would too.
fn due(ends: Ends, now: i64, renewed: i64) -> bool {
    ends.intermediate - now <= renewed && ends.root > ends.intermediate
}

/// Whether `entry` is the intermediate, a server's certificate issued from
/// it or the PostgreSQL clients' authority,
/// which change when they are issued again; the root's certificate does not.
fn intermediate(entry: &str) -> bool {
    entry == SERVERS_CERTIFICATE
        || entry == SERVERS_KEY
        || entry == crate::credentials::POSTGRES_CLIENTS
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
    use super::{DAY, Ends, due, root};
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
        let ends = Ends {
            intermediate: 1_000 * DAY,
            root: 4_000 * DAY,
        };
        let renewed = Periods::SHIPPED.renewed;
        assert!(!due(ends, 969 * DAY, renewed));
        assert!(due(ends, 970 * DAY, renewed));
        assert!(due(ends, 1_001 * DAY, renewed), "and after it ended");
        let with_the_root = Ends {
            intermediate: 1_000 * DAY,
            root: 1_000 * DAY,
        };
        assert!(!due(with_the_root, 990 * DAY, renewed));
        // The long run's: five minutes before.
        let short = Periods::SHORT.renewed;
        assert!(!due(ends, 1_000 * DAY - 301, short));
        assert!(due(ends, 1_000 * DAY - 300, short));
    }
}
