// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The connections the compositor serves, bounded per holder and over all
//! (desktop-quality ST-7, rules R22.33).
//!
//! Each connection is one more socket the compositor holds, and with it
//! the descriptors its client may have it keep ([`quota::DESCRIPTORS`]):
//! a process that connected without end would fill the compositor's table
//! as surely as one that kept descriptors without end. So every connection
//! counts against its holder -- the process at its other end, as the kernel
//! said it when it connected (`SO_PEERCRED`), or on a sandbox's socket the
//! sandboxed app's instance, whose processes count together -- at most
//! [`quota::CONNECTIONS_PER_PROCESS`]; and against the total, at most
//! [`quota::CONNECTIONS`], of which the shell's roles alone may take the
//! last [`quota::ROLE_CONNECTIONS`]: the lock screen and the shell's parts
//! connect whatever the apps hold. A role's connection counts against no
//! process: what makes it a role's is the socket it came by, not who is at
//! its other end.
//!
//! The process is named by its number, read from the socket itself, which
//! costs no descriptor -- a pidfd (`SO_PEERPIDFD`) would take one at the very
//! moment the table may be full. A number taken over by another process,
//! while connections a process handed on outlive it, counts the newcomer
//! against them: a bound held more tightly, never less. Processes the kernel
//! could not name -- in a namespace the compositor's does not see -- count
//! together as one, for the same reason. A program that forks is as many
//! processes as it has children, each with a bound of its own: a few of
//! them take the apps' whole share, and the other apps are refused until
//! they end -- the roles' reserve stays theirs. Counting a connection
//! against the app whose unit its process runs in closes that (roadmap
//! M22.313).
//!
//! A connection past a bound is accepted and closed at once, never served.
//! A refusal of an app's is said at most once in [`REFUSALS_SAID_EVERY`],
//! with how many were refused unsaid since the last said, by the bound
//! that refused each ([`Unsaid`]), so that no process -- nor any number of
//! them, connecting in a loop -- fills the journal; those unsaid when the
//! refusals stop are said once the interval has passed
//! ([`Connections::overdue`]), so that the last of them -- an app refused
//! after a flood was said -- is never lost; the loop wakes for them by
//! [`Connections::overdue_at`], however long it rests. A role's refusal is always
//! said, for the lock screen or a part of the shell that cannot connect is
//! a fault to see at once, and roles connect only as often as their
//! processes start.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_wayland_protocols::role::ShellRole;

use crate::access::{Access, SandboxIdentity};
use crate::locking::locked;
use crate::quota;

/// At most how often an app's refusal is said.
pub const REFUSALS_SAID_EVERY: Duration = Duration::from_secs(10);

/// Who a connection counts against.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    /// The process at its other end, by its id; `None` where the kernel
    /// could not say it in the compositor's namespace -- every such
    /// connection one holder, counted together and charged together (its
    /// processor time's window, `super::Clients`), as the compositor cannot
    /// tell their processes apart.
    Process(Option<i32>),
    /// A sandboxed app's instance, as its sandbox named it.
    Sandbox(SandboxIdentity),
    /// A role of the shell.
    Role(ShellRole),
}

impl Holder {
    /// The holder of a connection of a client of `access`, whose process
    /// the kernel said is `pid`.
    #[must_use]
    pub fn of(access: &Access, pid: Option<i32>) -> Self {
        match access {
            Access::Public => Self::Process(pid),
            Access::Sandboxed(identity) => Self::Sandbox(identity.clone()),
            Access::Shell(role) => Self::Role(*role),
        }
    }

    /// Whether it is a role of the shell's.
    #[must_use]
    pub const fn is_role(&self) -> bool {
        matches!(self, Self::Role(_))
    }
}

impl fmt::Display for Holder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process(Some(pid)) => write!(formatter, "process {pid}"),
            Self::Process(None) => formatter.write_str("a process the kernel did not name"),
            Self::Sandbox(identity) => write!(
                formatter,
                "the sandboxed app {}'s instance {}",
                identity.app_id.as_deref().unwrap_or("of no name"),
                identity.instance_id.as_deref().unwrap_or("of no name")
            ),
            Self::Role(role) => write!(formatter, "the shell's {}", role.word()),
        }
    }
}

/// The bound that refused a connection, and whose connection it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bound {
    /// Its holder held [`quota::CONNECTIONS_PER_PROCESS`] already.
    Holder(Holder),
    /// The connections not the shell's were at [`quota::CONNECTIONS`] less
    /// [`quota::ROLE_CONNECTIONS`].
    Shared(Holder),
    /// Every connection was taken: [`quota::CONNECTIONS`].
    Full(Holder),
}

impl fmt::Display for Bound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Holder(holder) => write!(
                formatter,
                "a connection of {holder} was refused: it holds {} connections, the most one may",
                quota::CONNECTIONS_PER_PROCESS
            ),
            Self::Shared(holder) => write!(
                formatter,
                "a connection of {holder} was refused: the compositor serves {} connections \
                 besides the shell's, the most it serves",
                quota::CONNECTIONS - quota::ROLE_CONNECTIONS
            ),
            Self::Full(holder) => write!(
                formatter,
                "a connection of {holder} was refused: the compositor serves {} connections, \
                 the most it serves",
                quota::CONNECTIONS
            ),
        }
    }
}

/// A refused connection: the bound, and whether and how it is said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The bound that refused it.
    pub bound: Bound,
    /// Whether this refusal is said: a role's always, an app's where none
    /// was said within [`REFUSALS_SAID_EVERY`].
    pub said: bool,
    /// Of the apps' refusals, those not said since the last that was:
    /// said with this one.
    pub unsaid: Unsaid,
}

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.bound)?;
        if self.unsaid.total() == 0 {
            return Ok(());
        }
        write!(formatter, "; {}", self.unsaid)
    }
}

/// The apps' refusals not said, counted by the bound that refused each:
/// said with the next refusal said, or, where none comes, once
/// [`REFUSALS_SAID_EVERY`] has passed since the last ([`Connections::overdue`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Unsaid {
    /// Those whose process or sandboxed instance held
    /// [`quota::CONNECTIONS_PER_PROCESS`].
    pub holder: usize,
    /// Those refused as the apps' connections were at their share.
    pub shared: usize,
    /// Those refused as every connection was taken.
    pub full: usize,
}

impl Unsaid {
    /// How many, by every bound.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.holder + self.shared + self.full
    }

    /// One more, refused by `bound`.
    const fn count(&mut self, bound: &Bound) {
        match bound {
            Bound::Holder(_) => self.holder += 1,
            Bound::Shared(_) => self.shared += 1,
            Bound::Full(_) => self.full += 1,
        }
    }
}

impl fmt::Display for Unsaid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bounds: Vec<String> = [
            (self.holder, "past their process's or instance's bound"),
            (self.shared, "past the apps' share"),
            (self.full, "past the total"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, bound)| format!("{count} {bound}"))
        .collect();
        write!(
            formatter,
            "{} more were refused since the last refusal said ({}), as an app's is said once in \
             {} s at most",
            self.total(),
            bounds.join(", "),
            REFUSALS_SAID_EVERY.as_secs()
        )
    }
}

/// What is counted.
#[derive(Debug, Default)]
struct Ledger {
    /// Every connection served.
    total: usize,
    /// Of them, those not a role's.
    shared: usize,
    /// Each holder that holds any, and how many.
    by_holder: BTreeMap<Holder, usize>,
    /// When an app's refusal was last said.
    last_said: Option<Instant>,
    /// The apps' refusals not said since.
    unsaid: Unsaid,
}

impl Ledger {
    /// The bound that refuses a connection of `holder` now, where one does.
    fn bound(&self, holder: &Holder) -> Option<Bound> {
        let held = self.by_holder.get(holder).copied().unwrap_or(0);
        if self.total >= quota::CONNECTIONS {
            Some(Bound::Full(holder.clone()))
        } else if holder.is_role() {
            None
        } else if held >= quota::CONNECTIONS_PER_PROCESS {
            Some(Bound::Holder(holder.clone()))
        } else if self.shared >= quota::CONNECTIONS - quota::ROLE_CONNECTIONS {
            Some(Bound::Shared(holder.clone()))
        } else {
            None
        }
    }

    /// A refusal of `holder` by `bound` at `now`, said where it is to be.
    fn refused(&mut self, holder: &Holder, bound: Bound, now: Instant) -> Refused {
        if holder.is_role() {
            return Refused {
                bound,
                said: true,
                unsaid: Unsaid::default(),
            };
        }
        if self.due(now) {
            self.last_said = Some(now);
            Refused {
                bound,
                said: true,
                unsaid: std::mem::take(&mut self.unsaid),
            }
        } else {
            self.unsaid.count(&bound);
            Refused {
                bound,
                said: false,
                unsaid: Unsaid::default(),
            }
        }
    }

    /// Whether an app's refusal is to be said at `now`: none was within
    /// [`REFUSALS_SAID_EVERY`].
    fn due(&self, now: Instant) -> bool {
        self.last_said
            .is_none_or(|said| now.saturating_duration_since(said) >= REFUSALS_SAID_EVERY)
    }

    /// The refusals unsaid, taken to be said at `now`, where there are any
    /// and their interval has passed.
    fn overdue(&mut self, now: Instant) -> Option<Unsaid> {
        if self.unsaid.total() == 0 || !self.due(now) {
            return None;
        }
        self.last_said = Some(now);
        Some(std::mem::take(&mut self.unsaid))
    }

    /// When the refusals unsaid are to be said, where any wait: their
    /// interval after the last refusal said.
    fn overdue_at(&self) -> Option<Instant> {
        if self.unsaid.total() == 0 {
            return None;
        }
        self.last_said?.checked_add(REFUSALS_SAID_EVERY)
    }
}

/// The connections served, counted: shared by every [`Admission`], each of
/// which gives its place back as it goes.
#[derive(Debug, Clone, Default)]
pub struct Connections {
    ledger: Arc<Mutex<Ledger>>,
}

impl Connections {
    /// None served yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A connection of `holder` at `now`, served where every bound allows
    /// it.
    ///
    /// # Errors
    ///
    /// [`Refused`], naming the bound and whether to say it.
    pub fn admit(&self, holder: Holder, now: Instant) -> Result<Admission, Refused> {
        let mut ledger = locked(&self.ledger);
        if let Some(bound) = ledger.bound(&holder) {
            return Err(ledger.refused(&holder, bound, now));
        }
        ledger.total += 1;
        if !holder.is_role() {
            ledger.shared += 1;
        }
        *ledger.by_holder.entry(holder.clone()).or_default() += 1;
        drop(ledger);
        Ok(Admission {
            ledger: Arc::clone(&self.ledger),
            holder,
        })
    }

    /// The apps' refusals left unsaid, to be said at `now` once their
    /// interval has passed, though no refusal comes to carry them: so that
    /// the last refusals before a quiet spell -- an app refused after a
    /// flood was said -- are said all the same. `None` where none waits, or
    /// its interval has not passed.
    #[must_use]
    pub fn overdue(&self, now: Instant) -> Option<Unsaid> {
        locked(&self.ledger).overdue(now)
    }

    /// When [`Connections::overdue`] next has refusals to say: the time a
    /// loop that waits for nothing else wakes by, so that a loop at rest
    /// says them all the same. `None` where none waits.
    #[must_use]
    pub fn overdue_at(&self) -> Option<Instant> {
        locked(&self.ledger).overdue_at()
    }
}

/// A connection served, counted while it lives.
#[derive(Debug)]
pub struct Admission {
    ledger: Arc<Mutex<Ledger>>,
    holder: Holder,
}

impl Drop for Admission {
    fn drop(&mut self) {
        let mut ledger = locked(&self.ledger);
        ledger.total -= 1;
        if !self.holder.is_role() {
            ledger.shared -= 1;
        }
        // Its holder's count is there: this connection is in it.
        let left = ledger.by_holder.get_mut(&self.holder).map(|held| {
            *held -= 1;
            *held
        });
        if left == Some(0) {
            ledger.by_holder.remove(&self.holder);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_wayland_protocols::role::ShellRole;

    use super::{Bound, Connections, Holder, REFUSALS_SAID_EVERY, Refused, Unsaid};
    use crate::access::{Access, SandboxIdentity};
    use crate::locking::locked;
    use crate::quota;

    /// The sandboxed app `app`'s instance `instance`.
    fn instance(app: &str, instance: usize) -> Holder {
        Holder::Sandbox(SandboxIdentity {
            engine: Some("org.atomos.sandbox".to_owned()),
            app_id: Some(app.to_owned()),
            instance_id: Some(instance.to_string()),
        })
    }

    /// How many connections `holder` holds in `connections`.
    fn held(connections: &Connections, holder: &Holder) -> usize {
        locked(&connections.ledger)
            .by_holder
            .get(holder)
            .copied()
            .unwrap_or(0)
    }

    /// Verifies: R22.33. Technique: partition. Oracle: specification.
    #[test]
    fn a_connection_counts_against_its_process_its_sandbox_s_instance_or_its_role() {
        assert_eq!(
            Holder::of(&Access::Public, Some(7)),
            Holder::Process(Some(7))
        );
        assert_eq!(Holder::of(&Access::Public, None), Holder::Process(None));
        let identity = SandboxIdentity {
            engine: None,
            app_id: Some("org.example.App".to_owned()),
            instance_id: Some("1".to_owned()),
        };
        // A sandbox's connection counts against its instance, whatever its
        // process.
        assert_eq!(
            Holder::of(&Access::Sandboxed(identity.clone()), Some(7)),
            Holder::Sandbox(identity)
        );
        assert_eq!(
            Holder::of(&Access::Shell(ShellRole::Lock), Some(7)),
            Holder::Role(ShellRole::Lock)
        );
    }

    /// Verifies: R22.33. Technique: boundary. Oracle: specification.
    #[test]
    fn a_process_at_its_bound_is_refused_while_another_is_served() {
        let connections = Connections::new();
        let now = Instant::now();
        let first = Holder::Process(Some(100));
        let held_now: Vec<_> = (0..quota::CONNECTIONS_PER_PROCESS)
            .map(|_| {
                connections
                    .admit(first.clone(), now)
                    .expect("within its bound")
            })
            .collect();
        assert_eq!(held(&connections, &first), quota::CONNECTIONS_PER_PROCESS);
        assert_eq!(
            connections
                .admit(first.clone(), now)
                .expect_err("past its bound"),
            Refused {
                bound: Bound::Holder(first.clone()),
                said: true,
                unsaid: Unsaid::default(),
            }
        );
        let _second = connections
            .admit(Holder::Process(Some(200)), now)
            .expect("another process");
        assert_eq!(held(&connections, &Holder::Process(Some(200))), 1);
        // Once it holds none, it starts anew.
        drop(held_now);
        assert_eq!(held(&connections, &first), 0);
        let again: Vec<_> = (0..quota::CONNECTIONS_PER_PROCESS)
            .map(|_| connections.admit(first.clone(), now).expect("anew"))
            .collect();
        assert!(matches!(
            connections.admit(first.clone(), now),
            Err(Refused {
                bound: Bound::Holder(_),
                ..
            })
        ));
        drop(again);
    }

    /// Verifies: R22.33. Technique: boundary, state-transition. Oracle:
    /// specification.
    #[test]
    fn an_app_s_refusal_is_said_once_in_its_interval_with_those_unsaid_and_a_role_s_always() {
        let connections = Connections::new();
        let start = Instant::now();
        let holder = Holder::Process(Some(100));
        let _held: Vec<_> = (0..quota::CONNECTIONS_PER_PROCESS)
            .map(|_| connections.admit(holder.clone(), start).expect("within"))
            .collect();
        let refused = |at| connections.admit(holder.clone(), at).expect_err("past");
        assert!(refused(start).said);
        // Within the interval: unsaid, and counted.
        let just_before = start
            + REFUSALS_SAID_EVERY
                .checked_sub(std::time::Duration::from_millis(1))
                .expect("an interval longer than a millisecond");
        for at in [
            start,
            start,
            just_before,
            just_before,
            just_before,
            just_before,
        ] {
            let unsaid = refused(at);
            assert_eq!(
                (unsaid.said, unsaid.unsaid),
                (false, Unsaid::default()),
                "{at:?}"
            );
        }
        // At its end: said, with the six unsaid since.
        let said = refused(start + REFUSALS_SAID_EVERY);
        assert_eq!(
            (said.said, said.unsaid),
            (
                true,
                Unsaid {
                    holder: 6,
                    ..Unsaid::default()
                }
            )
        );
        assert_eq!(
            said.to_string(),
            "a connection of process 100 was refused: it holds 16 connections, the most one may; \
             6 more were refused since the last refusal said (6 past their process's or \
             instance's bound), as an app's is said once in 10 s at most"
        );
        // A role's is said in the interval too, and leaves the apps' count.
        let full = Connections::new();
        let _all: Vec<_> = (0..quota::CONNECTIONS)
            .map(|index| {
                full.admit(
                    Holder::Role(ShellRole::ALL[index % ShellRole::ALL.len()]),
                    start,
                )
                .expect("every role")
            })
            .collect();
        let app = full.admit(holder.clone(), start).expect_err("full");
        assert!(app.said);
        assert!(!full.admit(holder.clone(), start).expect_err("full").said);
        for _ in 0..2 {
            assert_eq!(
                full.admit(Holder::Role(ShellRole::Lock), start)
                    .expect_err("full"),
                Refused {
                    bound: Bound::Full(Holder::Role(ShellRole::Lock)),
                    said: true,
                    unsaid: Unsaid::default(),
                }
            );
        }
        let later = full
            .admit(holder.clone(), start + REFUSALS_SAID_EVERY)
            .expect_err("full");
        assert_eq!(
            (later.said, later.unsaid),
            (
                true,
                Unsaid {
                    full: 1,
                    ..Unsaid::default()
                }
            )
        );
    }

    /// Verifies: R22.33. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn refusals_left_unsaid_are_said_once_their_interval_passed_though_none_follows() {
        let connections = Connections::new();
        let start = Instant::now();
        // None refused: nothing waits, however late.
        assert_eq!(connections.overdue(start + REFUSALS_SAID_EVERY), None);
        // A flood of one process: its first refusal said, two more not.
        let flood = Holder::Process(Some(100));
        let flooding: Vec<_> = (0..quota::CONNECTIONS_PER_PROCESS)
            .map(|_| connections.admit(flood.clone(), start).expect("within"))
            .collect();
        assert!(
            connections
                .admit(flood.clone(), start)
                .expect_err("past")
                .said
        );
        for _ in 0..2 {
            assert!(
                !connections
                    .admit(flood.clone(), start)
                    .expect_err("past")
                    .said
            );
        }
        // The apps' share taken, three seconds on, by sandboxed instances;
        // an innocent app is refused, unsaid, and nothing is refused after.
        let shared = quota::CONNECTIONS - quota::ROLE_CONNECTIONS - quota::CONNECTIONS_PER_PROCESS;
        let later = start + REFUSALS_SAID_EVERY / 3;
        let filling: Vec<_> = (0..shared)
            .map(|index| {
                connections
                    .admit(
                        instance("org.example.App", index / quota::CONNECTIONS_PER_PROCESS),
                        later,
                    )
                    .expect("within the apps' share")
            })
            .collect();
        let innocent = connections
            .admit(Holder::Process(Some(200)), later)
            .expect_err("the apps' share is taken");
        assert!(!innocent.said);
        // Within the interval, nothing is said yet; the loop wakes for them
        // as it passes.
        assert_eq!(connections.overdue_at(), Some(start + REFUSALS_SAID_EVERY));
        let just_before = start
            + REFUSALS_SAID_EVERY
                .checked_sub(std::time::Duration::from_millis(1))
                .expect("an interval longer than a millisecond");
        assert_eq!(connections.overdue(just_before), None);
        // Once it has passed, the three unsaid are said by their bounds, at
        // once; then none waits.
        let due = start + REFUSALS_SAID_EVERY;
        let overdue = connections.overdue(due).expect("three unsaid");
        assert_eq!(
            overdue,
            Unsaid {
                holder: 2,
                shared: 1,
                full: 0,
            }
        );
        assert_eq!(
            overdue.to_string(),
            "3 more were refused since the last refusal said (2 past their process's or \
             instance's bound, 1 past the apps' share), as an app's is said once in 10 s at most"
        );
        assert_eq!(connections.overdue(due + REFUSALS_SAID_EVERY), None);
        assert_eq!(connections.overdue_at(), None);
        // Saying them began the interval anew: the next refusal within it
        // waits, and is said by the next turn after it.
        assert!(
            !connections
                .admit(flood.clone(), due)
                .expect_err("past")
                .said
        );
        assert_eq!(connections.overdue(due), None);
        assert_eq!(connections.overdue_at(), Some(due + REFUSALS_SAID_EVERY));
        assert_eq!(
            connections.overdue(due + REFUSALS_SAID_EVERY),
            Some(Unsaid {
                holder: 1,
                ..Unsaid::default()
            })
        );
        drop((flooding, filling));
    }

    /// Verifies: R22.33. Technique: boundary. Oracle: specification.
    #[test]
    fn the_shared_connections_stop_short_of_the_roles_reserve_and_a_role_is_served_there() {
        let connections = Connections::new();
        let now = Instant::now();
        let shared = quota::CONNECTIONS - quota::ROLE_CONNECTIONS;
        let held_now: Vec<_> = (0..shared)
            .map(|index| {
                connections
                    .admit(
                        instance("org.example.App", index / quota::CONNECTIONS_PER_PROCESS),
                        now,
                    )
                    .expect("within the shared connections")
            })
            .collect();
        let late = Holder::Process(Some(4242));
        assert_eq!(
            connections
                .admit(late.clone(), now)
                .expect_err("the shared are taken"),
            Refused {
                bound: Bound::Shared(late.clone()),
                said: true,
                unsaid: Unsaid::default(),
            }
        );
        // Every role connects into the reserve, up to the total.
        let roles: Vec<_> = (0..quota::ROLE_CONNECTIONS)
            .map(|index| {
                connections
                    .admit(
                        Holder::Role(ShellRole::ALL[index % ShellRole::ALL.len()]),
                        now,
                    )
                    .expect("a role in its reserve")
            })
            .collect();
        assert_eq!(locked(&connections.ledger).total, quota::CONNECTIONS);
        let lock = Holder::Role(ShellRole::Lock);
        assert!(matches!(
            connections.admit(lock, now),
            Err(Refused {
                bound: Bound::Full(Holder::Role(ShellRole::Lock)),
                said: true,
                ..
            })
        ));
        // A role gone gives its place to a role, never to an app.
        drop(roles);
        assert!(matches!(
            connections.admit(late, now),
            Err(Refused {
                bound: Bound::Shared(_),
                ..
            })
        ));
        let _role = connections
            .admit(Holder::Role(ShellRole::Panel), now)
            .expect("a role again");
        drop(held_now);
        assert_eq!(locked(&connections.ledger).total, 1);
        assert_eq!(locked(&connections.ledger).shared, 0);
    }

    /// Verifies: R22.33. Technique: partition. Oracle: specification.
    #[test]
    fn each_refusal_says_its_holder_and_its_bound() {
        assert_eq!(
            Bound::Holder(Holder::Process(Some(9))).to_string(),
            "a connection of process 9 was refused: it holds 16 connections, the most one may"
        );
        // Every role keeps four of the 256: its two sockets, each again
        // while it is started anew -- so a role added lowers the apps' share.
        assert_eq!(
            Bound::Shared(instance("org.example.App", 3)).to_string(),
            format!(
                "a connection of the sandboxed app org.example.App's instance 3 was refused: \
                 the compositor serves {} connections besides the shell's, the most it serves",
                256 - 4 * ShellRole::ALL.len()
            )
        );
        assert_eq!(
            Bound::Full(Holder::Role(ShellRole::Lock)).to_string(),
            "a connection of the shell's lock was refused: the compositor serves 256 \
             connections, the most it serves"
        );
        assert_eq!(
            Holder::Process(None).to_string(),
            "a process the kernel did not name"
        );
        assert_eq!(
            Holder::Sandbox(SandboxIdentity::default()).to_string(),
            "the sandboxed app of no name's instance of no name"
        );
    }

    mod properties {
        //! For any interleaving of connections and their ends, of
        //! processes, sandboxed instances and roles: no holder past its
        //! bound, no more than the total, the roles' reserve kept for them,
        //! and every refusal by the bound the model says.

        use std::collections::BTreeMap;
        use std::time::Instant;

        use atomos_wayland_protocols::role::ShellRole;
        use proptest::prelude::*;

        use super::{held, instance};
        use crate::clients::connections::{Admission, Bound, Connections, Holder};
        use crate::locking::locked;
        use crate::quota;

        /// A holder: one of a few processes, instances or roles, so that
        /// each reaches its bound.
        fn holder() -> impl Strategy<Value = Holder> {
            prop_oneof![
                (0i32..24).prop_map(|pid| Holder::Process(Some(pid))),
                Just(Holder::Process(None)),
                (0usize..8).prop_map(|index| instance("org.example.App", index)),
                (0usize..ShellRole::ALL.len())
                    .prop_map(|index| Holder::Role(ShellRole::ALL[index])),
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: R22.33. Technique: property, state-transition. Oracle: invariant.
            #[test]
            fn no_interleaving_takes_a_holder_or_the_total_past_its_bound(
                steps in prop::collection::vec((holder(), prop::bool::weighted(0.7), any::<prop::sample::Index>()), 0..2000),
            ) {
                let connections = Connections::new();
                let now = Instant::now();
                let mut served: Vec<Admission> = Vec::new();
                for (holder, connecting, which) in steps {
                    if connecting {
                        let of_holder = served.iter().filter(|admitted| admitted.holder == holder).count();
                        let roles = served.iter().filter(|admitted| admitted.holder.is_role()).count();
                        let shared = served.len() - roles;
                        match connections.admit(holder.clone(), now) {
                            Ok(admitted) => served.push(admitted),
                            Err(refused) => match refused.bound {
                                Bound::Full(_) => prop_assert_eq!(served.len(), quota::CONNECTIONS),
                                Bound::Holder(_) => {
                                    prop_assert!(!holder.is_role());
                                    prop_assert_eq!(of_holder, quota::CONNECTIONS_PER_PROCESS);
                                }
                                Bound::Shared(_) => {
                                    prop_assert!(!holder.is_role());
                                    prop_assert_eq!(shared, quota::CONNECTIONS - quota::ROLE_CONNECTIONS);
                                }
                            },
                        }
                    } else if !served.is_empty() {
                        served.swap_remove(which.index(served.len()));
                    }
                    let mut by_holder: BTreeMap<&Holder, usize> = BTreeMap::new();
                    for admitted in &served {
                        *by_holder.entry(&admitted.holder).or_default() += 1;
                    }
                    for (holder, count) in &by_holder {
                        if !holder.is_role() {
                            prop_assert!(*count <= quota::CONNECTIONS_PER_PROCESS);
                        }
                        prop_assert_eq!(held(&connections, holder), *count);
                    }
                    prop_assert_eq!(locked(&connections.ledger).total, served.len());
                    prop_assert!(served.len() <= quota::CONNECTIONS);
                }
                served.clear();
                prop_assert_eq!(locked(&connections.ledger).total, 0);
                prop_assert!(locked(&connections.ledger).by_holder.is_empty());
            }
        }
    }
}
