// SPDX-License-Identifier: Apache-2.0

//! The service: the plan read once, the kernel driven towards it pass by
//! pass, each pass started by the kernel's announcements or by a retry,
//! and systemd told -- ready once the kernel holds the plan whole, alive at
//! every half of its watchdog's time, and how the network stands
//! (research atomos-network-manager, sections 4.5 and 4.11).
//!
//! What it says goes to the journal, each line with its priority, and each
//! state once, when it starts: a write the kernel took, at `info`; one it
//! refused, and a look at the kernel that failed, at `err`; a conflict, at
//! `warning`; what waits for a link, and what is not there, at `notice`.
//!
//! **A card not there.** At boot a card udev has not probed or named yet
//! looks as one that is not there: while udev's queue of events
//! (`/run/udev/queue`) is not empty, and for [`CARD_GRACE`] after it
//! empties -- [`UDEV_BOUND`] at most --, a card not there is waited for,
//! and the service is not ready. After that it is the hardware's fault
//! (Q-517): said at `crit` where the card carries a network the machine
//! serves, at `notice` where not, and it keeps nothing else from being
//! ready (research section 4.13, O2): every other link is kept as declared.
//!
//! A pass that did not converge is made again after a second, then after
//! twice as long each time, a minute at most, or sooner where the kernel
//! announces a change; one that converged waits for the next announcement
//! alone, and the watchdog's time passing makes no pass: systemd is told
//! the service is alive, and nothing else is done.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_journal::notify::Supervisor;
use atomos_journal::{Priority, said};

use crate::intended::{Facts, Intended, intended};
use crate::kernel::Kernel;
use crate::netlink::{Error, GROUPS, Rtnetlink, Socket};
use crate::reconciler::{Missing, Pass, Reconciler};

/// Where the image writes the machine's network plan.
pub const PLAN: &str = "/etc/atomos/network-plan.json";

/// What systemd writes where the machine runs in a container (`systemd`'s
/// `detect_container`, `/run/systemd/container`).
pub const CONTAINER: &str = "/run/systemd/container";

/// What exists while udev has events to handle (`udev_queue_is_empty`).
pub const UDEV_QUEUE: &str = "/run/udev/queue";

/// How long after udev's queue empties a card not there is waited for: a
/// driver that loads its firmware after the probe registers its card a
/// moment after its event.
pub const CARD_GRACE: Duration = Duration::from_secs(10);

/// How long at most a card not there is waited for from the service's
/// start, udev's queue empty or not.
pub const UDEV_BOUND: Duration = Duration::from_mins(2);

/// How long after a pass that did not converge the next is made, at first.
const FIRST_RETRY: Duration = Duration::from_secs(1);

/// How long at most.
const LAST_RETRY: Duration = Duration::from_mins(1);

/// The kernel's announcements, waited for.
pub trait Announcements {
    /// Waits for one, `longest` at most where it says a time, and says
    /// whether one came.
    ///
    /// # Errors
    ///
    /// Where they cannot be waited for.
    fn wait(&mut self, longest: Option<Duration>) -> Result<bool, Error>;
}

impl Announcements for Socket {
    fn wait(&mut self, longest: Option<Duration>) -> Result<bool, Error> {
        Socket::wait(self, longest)
    }
}

/// Whether udev has named every card it will.
pub trait Coldplug {
    /// Whether a card not there now is one the hardware has not brought,
    /// rather than one udev has not named yet.
    fn over(&mut self) -> bool;
}

/// udev, as the machine has it: its queue, and the service's start.
#[derive(Debug)]
pub struct Udev {
    queue: PathBuf,
    started: Instant,
    emptied: Option<Instant>,
    grace: Duration,
    bound: Duration,
}

impl Udev {
    /// udev with its queue at `queue`, from now: coldplug is over `grace`
    /// after the queue is seen empty, or `bound` after now.
    #[must_use]
    pub fn new(queue: &Path, grace: Duration, bound: Duration) -> Self {
        Self {
            queue: queue.to_owned(),
            started: Instant::now(),
            emptied: None,
            grace,
            bound,
        }
    }
}

impl Coldplug for Udev {
    fn over(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.started) >= self.bound {
            return true;
        }
        if self.queue.exists() {
            self.emptied = None;
            return false;
        }
        let emptied = *self.emptied.get_or_insert(now);
        now.duration_since(emptied) >= self.grace
    }
}

/// Says `text` to `journal` at `priority`: the one place the program writes
/// a line (§5d rule 27).
pub fn say(journal: &mut dyn Write, priority: Priority, text: impl Display) {
    // A journal that cannot be written to has nobody to tell.
    let _ = writeln!(journal, "{priority}atomos-network-manager: {text}");
}

/// What the last passes said, so that each state is said once, when it
/// starts.
#[derive(Debug, Default)]
struct Said {
    refused: BTreeSet<String>,
    conflicts: BTreeSet<String>,
    waiting: BTreeSet<String>,
    absent: BTreeSet<String>,
    missing: BTreeSet<String>,
    status: String,
}

impl Said {
    /// What `pass` did and found, said where it is new.
    fn pass(&mut self, pass: &Pass, journal: &mut dyn Write) {
        for action in &pass.applied {
            say(journal, Priority::Info, action);
        }
        let refused = pass
            .failed
            .iter()
            .map(|(_, error)| said(error))
            .collect::<BTreeSet<_>>();
        for words in refused.difference(&self.refused) {
            say(journal, Priority::Error, words);
        }
        self.refused = refused;
        let conflicts = pass
            .conflicts
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        for words in conflicts.difference(&self.conflicts) {
            say(journal, Priority::Warning, words);
        }
        self.conflicts = conflicts;
        let waiting = pass.waiting.iter().cloned().collect::<BTreeSet<_>>();
        for words in waiting.difference(&self.waiting) {
            say(journal, Priority::Notice, format!("waiting for {words}"));
        }
        self.waiting = waiting;
        let absent = pass.absent.iter().cloned().collect::<BTreeSet<_>>();
        for words in absent.difference(&self.absent) {
            say(journal, Priority::Notice, format!("not there: {words}"));
        }
        self.absent = absent;
    }

    /// The cards not there, said where new: once coldplug is over, each at
    /// `crit` where it carries a network the machine serves (Q-517), at
    /// `notice` where not; before, as waited for.
    fn missing(&mut self, missing: &[Missing], over: bool, journal: &mut dyn Write) {
        let said = missing
            .iter()
            .map(|card| {
                if !over {
                    (
                        Priority::Info,
                        format!("waiting for udev to name the card {}", card.name),
                    )
                } else if card.served {
                    (
                        Priority::Critical,
                        format!(
                            "the card {} is not there, and a network the machine serves is \
                             on it: the hardware brought no card of that name",
                            card.name
                        ),
                    )
                } else {
                    (
                        Priority::Notice,
                        format!("not there: the card {}", card.name),
                    )
                }
            })
            .collect::<Vec<_>>();
        let words = said
            .iter()
            .map(|(_, words)| words.clone())
            .collect::<BTreeSet<_>>();
        for (priority, line) in &said {
            if !self.missing.contains(line) {
                say(journal, *priority, line);
            }
        }
        self.missing = words;
    }

    /// The status line of where the network stands: told where it changed.
    fn status(&mut self, converged: bool, awaited: bool) -> Option<String> {
        let not_there = self.absent.len() + self.missing.len();
        let status = if awaited {
            format!("waiting for udev to name {} cards", self.missing.len())
        } else if converged && not_there == 0 {
            "the kernel holds the network plan".to_owned()
        } else if converged {
            format!("the kernel holds the network plan but for {not_there} things not there")
        } else {
            format!(
                "{} writes refused, {} conflicts, {} waiting",
                self.refused.len(),
                self.conflicts.len(),
                self.waiting.len()
            )
        };
        (status != self.status).then(|| {
            self.status.clone_from(&status);
            status
        })
    }
}

/// What the service runs on: the kernel, its announcements, systemd, and
/// udev's coldplug.
pub struct Surroundings<'a> {
    /// The kernel.
    pub kernel: &'a mut dyn Kernel,
    /// Its announcements.
    pub announcements: &'a mut dyn Announcements,
    /// systemd.
    pub supervisor: &'a mut dyn Supervisor,
    /// udev's coldplug.
    pub coldplug: &'a mut dyn Coldplug,
}

impl std::fmt::Debug for Surroundings<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // What each is, the trait objects say nothing of.
        formatter
            .debug_struct("Surroundings")
            .finish_non_exhaustive()
    }
}

/// Passes towards `intended`, made on the kernel, each after the last once
/// the announcements say a change or the retry is due, and systemd told --
/// for ever, or for a test's `rounds` of the loop. 1 where the
/// announcements cannot be waited for.
pub fn run(
    intended: &Intended,
    around: &mut Surroundings<'_>,
    journal: &mut dyn Write,
    rounds: Option<u64>,
) -> u8 {
    let mut reconciler = Reconciler::new();
    let mut said = Said::default();
    let mut ready = false;
    let mut retry = FIRST_RETRY;
    let mut round = 0;
    // The kernel's answers that could not be read, since the start.
    let mut unreadable: u64 = 0;
    let mut look = true;
    let mut converged = false;
    let mut awaited = false;
    loop {
        if look {
            (converged, awaited) = match reconciler.pass(around.kernel, intended) {
                Ok(pass) => {
                    said.pass(&pass, journal);
                    let over = pass.missing.is_empty() || around.coldplug.over();
                    said.missing(&pass.missing, over, journal);
                    (pass.converged, !over)
                }
                Err(error) => {
                    // An answer that could not be read refuses the look
                    // whole (decision 0121), each one counted.
                    let count = if matches!(error, Error::Undecodable(_)) {
                        unreadable += 1;
                        format!(" (unreadable answers since the start: {unreadable})")
                    } else {
                        String::new()
                    };
                    say(
                        journal,
                        Priority::Error,
                        format!(
                            "the kernel could not be read{count}: {}",
                            atomos_journal::said(&error)
                        ),
                    );
                    (false, false)
                }
            };
            let mut state = Vec::new();
            if converged && !awaited && !ready {
                ready = true;
                state.push("READY=1".to_owned());
            }
            if let Some(status) = said.status(converged, awaited) {
                state.push(format!("STATUS={status}"));
            }
            if !state.is_empty() {
                around.supervisor.tell(&state.join("\n"));
            }
        }
        round += 1;
        if rounds.is_some_and(|rounds| round >= rounds) {
            return 0;
        }
        let beat = around.supervisor.watchdog().map(|watchdog| watchdog / 2);
        // Cards udev may still name are looked for every second.
        let due = if awaited {
            Some(FIRST_RETRY)
        } else {
            (!converged).then_some(retry)
        };
        let longest = match (due, beat) {
            (Some(due), Some(beat)) => Some(due.min(beat)),
            (due, beat) => due.or(beat),
        };
        let announced = match around.announcements.wait(longest) {
            Ok(announced) => announced,
            Err(error) => {
                say(
                    journal,
                    Priority::Error,
                    format!(
                        "the kernel's announcements cannot be waited for, and the network is no \
                         longer kept: {}",
                        atomos_journal::said(&error)
                    ),
                );
                return 1;
            }
        };
        if look {
            retry = if converged || awaited {
                FIRST_RETRY
            } else {
                (retry * 2).min(LAST_RETRY)
            };
        }
        // Converged and nothing announced: the watchdog's time alone passed.
        look = announced || !converged || awaited;
        if beat.is_some() {
            around.supervisor.tell("WATCHDOG=1");
        }
    }
}

/// Where the service finds what it reads of the machine.
#[derive(Debug, Clone, Copy)]
pub struct Places<'a> {
    /// The network plan.
    pub plan: &'a Path,
    /// What exists where the machine runs in a container.
    pub container: &'a Path,
    /// What exists while udev has events to handle.
    pub udev_queue: &'a Path,
}

impl Places<'static> {
    /// The machine's own: [`PLAN`], [`CONTAINER`] and [`UDEV_QUEUE`].
    #[must_use]
    pub fn machine() -> Self {
        Self {
            plan: Path::new(PLAN),
            container: Path::new(CONTAINER),
            udev_queue: Path::new(UDEV_QUEUE),
        }
    }
}

/// The service on the machine: the announcements heard from before the
/// plan at `places` is read and the first pass made, so that none is
/// missed, and [`run`] on the kernel, udev's coldplug waited for as
/// [`Coldplug`] says. 1 where the kernel cannot be reached or the plan
/// read.
pub fn serve(
    places: Places<'_>,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Write,
    rounds: Option<u64>,
) -> u8 {
    let plan = places.plan;
    let sockets = Socket::announcements(GROUPS)
        .and_then(|announcements| Ok((announcements, Rtnetlink::new()?)));
    let (mut announcements, mut kernel) = match sockets {
        Ok(sockets) => sockets,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!("the kernel cannot be reached: {}", said(&error)),
            );
            return 1;
        }
    };
    let written = match std::fs::read(plan) {
        Ok(written) => written,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the network plan {} cannot be read: {}",
                    plan.display(),
                    said(&error)
                ),
            );
            return 1;
        }
    };
    let plan = match atomos_network_plan::read(&written) {
        Ok(plan) => plan,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return 1;
        }
    };
    // The facts each engine learns come with the engines (roadmap M21.6
    // on); until then a learnt network holds no lease, and has no address.
    let facts = Facts {
        contained: places.container.exists(),
        ..Facts::default()
    };
    run(
        &intended(&plan, &facts),
        &mut Surroundings {
            kernel: &mut kernel,
            announcements: &mut announcements,
            supervisor,
            coldplug: &mut Udev::new(places.udev_queue, CARD_GRACE, UDEV_BOUND),
        },
        journal,
        rounds,
    )
}
