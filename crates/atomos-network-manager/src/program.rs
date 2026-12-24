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
//! **Cards by their events.** The service hears udev's events of network
//! cards from before its first look at the kernel's links
//! ([`Announcements`]): a card udev adds, renames or removes after that
//! look is announced, and the kernel's links are read again -- the event a
//! hint, the kernel's links the truth. Its unit is to start once systemd
//! has told udev of every device the kernel found (ordered after
//! `systemd-udev-trigger.service`, roadmap M21.3's units), which is when
//! coldplug is told. The trigger's end does not wait for udev to have
//! handled what it told it, so a card the plan names that the kernel has
//! no link of by that name is judged by the hardware's own enumeration
//! ([`crate::enumeration`], decision 0338): **coming** where the hardware
//! has it -- the kernel has it under another name, or its bus enumerated
//! it, or, for a card known by its address, a network controller whose
//! driver has made no link yet --, said at `notice` and made when its
//! event brings it; **absent** where the hardware enumerated no such card,
//! or where a driver that makes no network device holds its controller
//! (`vfio-pci`, a stub), the hardware's fault (Q-499, Q-517), said at
//! `crit` where the card
//! carries a network the machine serves, at `notice` where not. Neither
//! keeps anything else from being ready (research section 4.13, O2), and no
//! timer looks for either: each is judged again at every pass, said where
//! the judgement changed, and its coming said when it came. A message of
//! root's on udev's group the reader refuses is a reason to look all the
//! same, and each kind of refusal is warned of once.
//!
//! A pass that did not converge is made again after a second, then after
//! twice as long each time, a minute at most, or sooner where the kernel
//! announces a change; one that converged waits for the next announcement
//! alone, and the watchdog's time passing makes no pass: systemd is told
//! the service is alive, and nothing else is done.
//!
//! **The model's socket and its transactions** (research sections 4.7 to
//! 4.9, decision 0136). Each round of the loop first reads every call the
//! socket's connections sent ([`crate::server`]): what the model answers is
//! answered there, and what asks for a transaction is admitted or refused
//! at once ([`crate::transaction`]'s T0). Then the transactions advance --
//! on the kernel's announcement, a retry, a call, or a deadline of their
//! own -- and each generation they commit is published to its
//! subscribers, the calls it carried answered with it. Where a generation
//! changes the leases, the served leases or the enforcement, the model is
//! kept for a restart ([`Keeper`], systemd's file-descriptor store); a
//! restart takes it up, of this version only. The loop waits on the
//! kernel's announcements and the socket's connections together, never on
//! one connection: a subscriber that falls behind is cut off, never waited
//! for.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Display;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::notify::Supervisor;
use atomos_network_plan::Plan;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::udev::{self, Action, Heard, Refusal};
use atomos_varlink::message::Reply;
use serde_json::{Map, Value};

use crate::control::REFUSED;
use crate::enumeration::{Enumeration, Presence};
use crate::kernel::Kernel;
use crate::model::{CauseKind, Delta, Kind, Model, lineage_after};
use crate::netlink::{Error, GROUPS, Rtnetlink, Socket};
use crate::reconciler::{Missing, Pass};
use crate::scope::{ACCOUNTS, Scopes};
use crate::server::Server;
use crate::snapshot::{self, Kept, Store};
use crate::transaction::{Advanced, Layers, Stopped, Transactions};

/// Where the image writes the machine's network plan.
pub const PLAN: &str = atomos_network_plan::PLACE;

/// What systemd writes where the machine runs in a container (`systemd`'s
/// `detect_container`, `/run/systemd/container`).
pub const CONTAINER: &str = "/run/systemd/container";

/// The model's socket, `org.atomos.NetworkManager` (research section 4.7),
/// in the service's runtime directory.
pub const SOCKET: &str = "/run/atomos-network-manager/org.atomos.NetworkManager";

/// The machine's accounts.
pub const PASSWD: &str = "/etc/passwd";

/// Where the kernel says what the hardware enumerated.
pub const SYS: &str = "/sys";

/// The subsystem of a network card's events.
pub const NET: &str = "net";

/// How long after a pass that did not converge the next is made, at first.
const FIRST_RETRY: Duration = Duration::from_secs(1);

/// How long at most.
const LAST_RETRY: Duration = Duration::from_mins(1);

/// How the service waits: for the kernel's announcements -- its own, and
/// udev's of the cards --, for what its socket's connections send, and for
/// time to pass.
pub trait Waiting {
    /// Waits until the kernel announces something, or udev a card, one of
    /// `watched` is ready, or `longest` has passed where it says a time;
    /// says whether a reason to look at the kernel came, every announcement
    /// read.
    ///
    /// # Errors
    ///
    /// Where the announcements cannot be waited for.
    fn wait(&mut self, watched: &[PollFd<'_>], longest: Option<Duration>) -> Result<bool, Error>;

    /// What the waits since the last call found to warn of, in words: a
    /// message of root's on udev's group that could not be read, each
    /// refusal once.
    fn notes(&mut self) -> Vec<String>;

    /// The monotonic time now.
    fn now(&self) -> Instant;

    /// The seconds since 1970 now.
    fn wall(&self) -> u64;
}

/// The kernel's announcements the service waits for: route netlink's of
/// the links, addresses, routes and rules, and udev's events of the
/// network cards it has handled.
#[derive(Debug)]
pub struct Announcements {
    kernel: Socket,
    cards: OwnedFd,
    heard: CardEvents,
}

impl Announcements {
    /// Route netlink's announcements of `groups` and udev's events of the
    /// network cards, both heard from now on.
    ///
    /// # Errors
    ///
    /// Where either socket cannot be made.
    pub fn open(groups: u32) -> Result<Self, Error> {
        let kernel = Socket::announcements(groups)?;
        let cards = udev::open(NET).map_err(|error| Error::Cards(error.into()))?;
        Ok(Self {
            kernel,
            cards,
            heard: CardEvents::default(),
        })
    }
}

/// Whether what a read of udev's group `heard` is a reason to read the
/// kernel's links again: a network card added, renamed or removed; events
/// lost, one of which may have been such; or a message of root's that
/// could not be read, which may have been such too.
#[must_use]
pub fn is_card_change(heard: &Heard<'_>) -> bool {
    match heard {
        Heard::Event(event) => {
            event.subsystem() == NET.as_bytes()
                && matches!(event.action(), Action::Add | Action::Move | Action::Remove)
        }
        Heard::Lost | Heard::Refused(_) => true,
        Heard::Foreign(_) => false,
    }
}

/// udev's events of the cards as the service hears them: each refusal of a
/// message of root's -- udev's form departing from what the reader takes
/// -- noted once, to be warned of (the owner's rules: diagnostics
/// everywhere, a departure detected and said).
#[derive(Debug, Default)]
pub struct CardEvents {
    refused: HashSet<Refusal>,
    notes: Vec<String>,
}

impl CardEvents {
    /// Whether `heard` is a reason to read the kernel's links again
    /// ([`is_card_change`]); a refusal not noted before noted.
    pub fn heard(&mut self, heard: &Heard<'_>) -> bool {
        if let Heard::Refused(refusal) = heard
            && self.refused.insert(*refusal)
        {
            self.notes.push(format!(
                "a message of udev's of the cards cannot be read, so the links are read again: {}",
                said(refusal)
            ));
        }
        is_card_change(heard)
    }

    /// Whether the events `socket` has queued say a card changed: every one
    /// of them read.
    ///
    /// # Errors
    ///
    /// [`Error::Cards`], where the socket cannot be read.
    pub fn read(&mut self, socket: impl AsFd) -> Result<bool, Error> {
        let mut changed = false;
        udev::for_each_queued(socket, |heard| changed |= self.heard(heard))
            .map_err(|error| Error::Cards(error.into()))?;
        Ok(changed)
    }

    /// What was noted since the last call.
    pub fn notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }
}

impl Waiting for Announcements {
    fn wait(&mut self, watched: &[PollFd<'_>], longest: Option<Duration>) -> Result<bool, Error> {
        let mut beside = vec![PollFd::new(&self.cards, PollFlags::IN)];
        beside.extend_from_slice(watched);
        let announced = self.kernel.wait(&beside, longest)?;
        let changed = self.heard.read(&self.cards)?;
        Ok(announced || changed)
    }

    fn notes(&mut self) -> Vec<String> {
        self.heard.notes()
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wall(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }
}

/// Says `text` to `journal` at `priority`: the one place the program writes
/// a line (§5d rule 27).
#[track_caller]
pub fn say(journal: &mut dyn atomos_journal::Journal, priority: Priority, text: impl Display) {
    // A journal that cannot be written to has nobody to tell.
    journal.record(&atomos_journal::entry::Entry::new(
        priority,
        &format!("atomos-network-manager: {text}"),
    ));
}

/// What the last passes said, so that each state is said once, when it
/// starts.
#[derive(Debug, Default)]
struct Said {
    refused: BTreeSet<String>,
    conflicts: BTreeSet<String>,
    waiting: BTreeSet<String>,
    absent: BTreeSet<String>,
    /// Each card not there by its name, and whether it was judged absent.
    missing: BTreeMap<String, bool>,
    status: String,
}

impl Said {
    /// What `pass` did and found, said where it is new.
    fn pass(&mut self, pass: &Pass, journal: &mut dyn atomos_journal::Journal) {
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

    /// The cards not there, judged by `enumeration` and said where new or
    /// judged otherwise than before -- absent at `crit` where it carries a
    /// network the machine serves (Q-517), at `notice` where not; coming at
    /// `notice` --, and each said not there before that came, at `notice`.
    fn missing(
        &mut self,
        missing: &[Missing],
        enumeration: &Enumeration,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let mut judged = BTreeMap::new();
        for card in missing {
            let presence =
                crate::enumeration::judged(&card.card, card.renamed.as_deref(), enumeration);
            let absent = matches!(presence, Presence::Absent(_));
            judged.insert(card.name.to_string(), absent);
            if self.missing.get(&card.name.to_string()) == Some(&absent) {
                continue;
            }
            match presence {
                Presence::Absent(why) if card.served => say(
                    journal,
                    Priority::Critical,
                    format!(
                        "the card {} is not there, and a network the machine serves is on it: \
                         {why}",
                        card.name
                    ),
                ),
                Presence::Absent(why) => say(
                    journal,
                    Priority::Notice,
                    format!("not there: the card {}: {why}", card.name),
                ),
                Presence::Coming(why) => say(
                    journal,
                    Priority::Notice,
                    format!("the card {} is not there yet: {why}", card.name),
                ),
            }
        }
        for name in self.missing.keys() {
            if !judged.contains_key(name) {
                say(journal, Priority::Notice, format!("the card {name} came"));
            }
        }
        self.missing = judged;
    }

    /// The status line of where the network stands: told where it changed.
    fn status(&mut self, converged: bool) -> Option<String> {
        let not_there = self.absent.len() + self.missing.len();
        let status = if converged && not_there == 0 {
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

/// Where the service keeps its model across a restart of its own: systemd's
/// file-descriptor store, or, in a test, its own.
pub trait Keeper {
    /// `kept` kept, in place of what was kept before.
    ///
    /// # Errors
    ///
    /// Where it could not be kept: a restart then takes up the model kept
    /// before, or none.
    fn keep(&mut self, kept: &[u8]) -> Result<(), std::io::Error>;

    /// The model kept under `name` was taken up at the start.
    fn took(&mut self, name: &str);

    /// A lineage for a start that takes no model up: a new line of kept
    /// models begins.
    ///
    /// # Errors
    ///
    /// Where none can be drawn: the service does not start.
    fn lineage(&mut self) -> Result<String, std::io::Error>;
}

impl Keeper for Store {
    fn keep(&mut self, kept: &[u8]) -> Result<(), std::io::Error> {
        self.store(kept)
    }

    fn took(&mut self, name: &str) {
        Self::took(self, name);
    }

    fn lineage(&mut self) -> Result<String, std::io::Error> {
        snapshot::lineage()
    }
}

/// What the hardware enumerated, which a card not there is judged by
/// ([`crate::enumeration`]): the machine's bus, or, in a test, its own.
pub trait Hardware {
    /// The network controllers enumerated now.
    ///
    /// # Errors
    ///
    /// Where they cannot be read.
    fn enumerated(&mut self) -> Result<Enumeration, std::io::Error>;
}

/// The machine's hardware, as sysfs under its path says it.
#[derive(Debug, Clone, Copy)]
pub struct Bus<'a>(pub &'a Path);

impl Hardware for Bus<'_> {
    fn enumerated(&mut self) -> Result<Enumeration, std::io::Error> {
        Enumeration::read(self.0)
    }
}

/// What the service runs on: the kernel, the waiting for its announcements
/// and its socket, systemd, the socket, where the model is kept and the
/// hardware.
pub struct Surroundings<'a> {
    /// The kernel.
    pub kernel: &'a mut dyn Kernel,
    /// The waiting.
    pub waiting: &'a mut dyn Waiting,
    /// systemd.
    pub supervisor: &'a mut dyn Supervisor,
    /// The model's socket.
    pub server: &'a mut Server,
    /// Where the model is kept.
    pub keeper: &'a mut dyn Keeper,
    /// The hardware.
    pub hardware: &'a mut dyn Hardware,
}

impl std::fmt::Debug for Surroundings<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // What each is, the trait objects say nothing of.
        formatter
            .debug_struct("Surroundings")
            .finish_non_exhaustive()
    }
}

/// Whether `delta` changes what a restart keeps: the leases, the served
/// leases, the enforcement -- the rest the reconciler reads again.
fn kept_changes(delta: &Delta) -> bool {
    delta.changes.iter().any(|change| {
        matches!(
            change.key.0,
            Kind::Lease | Kind::ServedLease | Kind::Enforcement
        )
    })
}

/// The calls that asked for a transaction, admitted or refused at once.
fn admitted(transactions: &mut Transactions, around: &mut Surroundings<'_>, model: &Model) {
    for asked in around.server.serve(model, transactions.plan()) {
        let (caller, oneway) = (asked.caller, asked.oneway);
        if let Err(reason) = transactions.admit(asked)
            && !oneway
        {
            around
                .server
                .answer(caller, Reply::failed(REFUSED, reason_of(&said(&reason))));
        }
    }
}

/// The parameters of a refusal.
fn reason_of(reason: &str) -> Map<String, Value> {
    let mut parameters = Map::new();
    parameters.insert("reason".to_owned(), Value::String(reason.to_owned()));
    parameters
}

/// What the loop keeps between its rounds.
#[derive(Debug)]
struct Looping {
    said: Said,
    ready: bool,
    retry: Duration,
    /// The kernel's answers that could not be read, since the start.
    unreadable: u64,
    /// Why the next round looks at the kernel, where it does.
    look: Option<CauseKind>,
    retry_at: Option<Instant>,
    beat_at: Option<Instant>,
}

impl Looping {
    /// What one advance did, published and said, and systemd told; where
    /// the kernel stopped it, what it had done all the same, and the retry.
    fn advanced(
        &mut self,
        advanced: Result<Advanced, Stopped>,
        model: &mut Model,
        around: &mut Surroundings<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let now = around.waiting.now();
        let pass = match advanced {
            Ok(advanced) => Self::told(advanced, model, around, journal),
            Err(Stopped { error, advanced }) => {
                Self::told(*advanced, model, around, journal);
                // An answer that could not be read refuses the look whole
                // (decision 0121), each one counted.
                let count = if matches!(error, Error::Undecodable) {
                    self.unreadable += 1;
                    format!(" (unreadable answers since the start: {})", self.unreadable)
                } else {
                    String::new()
                };
                say(
                    journal,
                    Priority::Error,
                    format!(
                        "the kernel could not be read{count}: {}",
                        atomos_error::said(&error)
                    ),
                );
                self.retry = self
                    .retry_at
                    .map_or(FIRST_RETRY, |_| (self.retry * 2).min(LAST_RETRY));
                self.retry_at = Some(now + self.retry);
                return;
            }
        };
        if let Some(pass) = pass {
            self.passed(&pass, now, around, journal);
        }
    }

    /// What `advanced` committed kept, published and answered, and what it
    /// had to say said; its pass, where it made one.
    fn told(
        advanced: Advanced,
        model: &mut Model,
        around: &mut Surroundings<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Option<Pass> {
        for words in &advanced.said {
            say(journal, Priority::Warning, words);
        }
        // Kept before it is told: what a subscriber saw is what a restart
        // takes up, or the lineage it follows ends.
        if advanced.deltas.iter().any(kept_changes)
            && let Err(error) = around.keeper.keep(&Kept::of(model).json())
        {
            say(
                journal,
                Priority::Warning,
                format!(
                    "the model of generation {} could not be kept for a restart: {}",
                    model.generation,
                    atomos_error::said(&error)
                ),
            );
            Self::renewed(model, around.keeper, journal);
        }
        for delta in &advanced.deltas {
            around.server.publish(model, delta);
        }
        for (caller, generation) in advanced.answered {
            let mut parameters = Map::new();
            parameters.insert("generation".to_owned(), Value::from(generation));
            around.server.answer(caller, Reply::new(parameters));
        }
        advanced.pass
    }

    /// A new lineage for `model`, whose last change could not be kept: a
    /// restart would take up the model kept before, behind what subscribers
    /// are told, and they must read it as a break, never as the whole truth.
    fn renewed(
        model: &mut Model,
        keeper: &mut dyn Keeper,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        model.lineage = next_lineage(&model.lineage, keeper, journal);
    }

    /// What `pass` did and found said, when the next is due, and systemd
    /// told where the network stands.
    fn passed(
        &mut self,
        pass: &Pass,
        now: Instant,
        around: &mut Surroundings<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        self.said.pass(pass, journal);
        let enumeration = if pass.missing.is_empty() {
            Enumeration::default()
        } else {
            around.hardware.enumerated().unwrap_or_else(|error| {
                say(
                    journal,
                    Priority::Error,
                    format!(
                        "what the hardware enumerated cannot be read: {}; a card not there is \
                         judged absent",
                        atomos_error::said(&error)
                    ),
                );
                Enumeration::default()
            })
        };
        self.said.missing(&pass.missing, &enumeration, journal);
        let converged = pass.converged;
        self.retry = if converged {
            FIRST_RETRY
        } else if self.look == Some(CauseKind::Retry) {
            (self.retry * 2).min(LAST_RETRY)
        } else {
            self.retry
        };
        self.retry_at = (!converged).then_some(now + self.retry);
        let mut state = Vec::new();
        if converged && !self.ready {
            self.ready = true;
            state.push("READY=1".to_owned());
        }
        if let Some(status) = self.said.status(converged) {
            state.push(format!("STATUS={status}"));
        }
        if !state.is_empty() {
            around.supervisor.tell(&state.join("\n"));
        }
    }

    /// The wait until the next round: for the kernel's announcements, the
    /// socket's connections, a retry, the watchdog, or a transaction's
    /// deadline; then why the next round looks, and systemd told the
    /// service is alive where its watchdog's time has come.
    fn wait(
        &mut self,
        transactions: &Transactions,
        around: &mut Surroundings<'_>,
    ) -> Result<(), Error> {
        let now = around.waiting.now();
        let beat = around.supervisor.watchdog().map(|watchdog| watchdog / 2);
        if let Some(beat) = beat {
            self.beat_at.get_or_insert(now + beat);
        }
        // A call read whole and not yet made -- past a round's share, or
        // behind one just answered -- is made at once.
        let ready = around.server.ready().then_some(now);
        let longest = [
            self.retry_at,
            self.beat_at,
            transactions.due(now, around.waiting.wall()),
            ready,
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|at| at.saturating_duration_since(now));
        let watched = around.server.watched();
        let polled: Vec<PollFd<'_>> = watched
            .iter()
            .map(|(descriptor, events)| PollFd::new(descriptor, *events))
            .collect();
        let announced = around.waiting.wait(&polled, longest)?;
        let now = around.waiting.now();
        // Converged and nothing announced: the watchdog's time alone
        // passed, and no look is made for it.
        self.look = if announced {
            Some(CauseKind::Kernel)
        } else {
            self.retry_at
                .is_some_and(|at| at <= now)
                .then_some(CauseKind::Retry)
        };
        if let (Some(beat), Some(at)) = (beat, self.beat_at)
            && at <= now
        {
            around.supervisor.tell("WATCHDOG=1");
            self.beat_at = Some(now + beat);
        }
        Ok(())
    }
}

/// The service's loop: calls served, transactions made on the kernel as
/// the kernel's announcements, the calls, their deadlines and the retries
/// ask, the model published and kept, and systemd told -- for ever, or for
/// a test's `rounds` of the loop. 1 where the announcements cannot be
/// waited for.
pub fn run(
    transactions: &mut Transactions,
    model: &mut Model,
    around: &mut Surroundings<'_>,
    journal: &mut dyn atomos_journal::Journal,
    rounds: Option<u64>,
) -> u8 {
    let mut looping = Looping {
        said: Said::default(),
        ready: false,
        retry: FIRST_RETRY,
        unreadable: 0,
        look: Some(CauseKind::Start),
        retry_at: None,
        beat_at: None,
    };
    let mut round = 0;
    loop {
        admitted(transactions, around, model);
        let now = around.waiting.now();
        let due = transactions
            .due(now, around.waiting.wall())
            .is_some_and(|due| due <= now);
        if looping.look.is_some() || due || transactions.busy() {
            let advanced = transactions.advance(
                around.kernel,
                model,
                around.server.acknowledged(),
                (now, around.waiting.wall()),
                looping.look,
            );
            looping.advanced(advanced, model, around, journal);
        }
        around.server.flush();
        for (priority, words) in around.server.notes() {
            say(journal, priority, words);
        }
        round += 1;
        if rounds.is_some_and(|rounds| round >= rounds) {
            return 0;
        }
        if let Err(error) = looping.wait(transactions, around) {
            say(
                journal,
                Priority::Error,
                format!(
                    "the kernel's announcements cannot be waited for, and the network is no \
                     longer kept: {}",
                    atomos_error::said(&error)
                ),
            );
            return 1;
        }
        for words in around.waiting.notes() {
            say(journal, Priority::Warning, words);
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
    /// The model's socket.
    pub socket: &'a Path,
    /// The accounts, for the scope table.
    pub passwd: &'a Path,
    /// What the hardware enumerated, in sysfs.
    pub sys: &'a Path,
}

impl Places<'static> {
    /// The machine's own: [`PLAN`], [`CONTAINER`], [`SOCKET`], [`PASSWD`]
    /// and [`SYS`].
    #[must_use]
    pub fn machine() -> Self {
        Self {
            plan: Path::new(PLAN),
            container: Path::new(CONTAINER),
            socket: Path::new(SOCKET),
            passwd: Path::new(PASSWD),
            sys: Path::new(SYS),
        }
    }
}

/// The plan at `path`, read; said and none where it cannot be.
fn plan_at(path: &Path, journal: &mut dyn atomos_journal::Journal) -> Option<Plan> {
    let written = match std::fs::read(path) {
        Ok(written) => written,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the network plan {} cannot be read: {}",
                    path.display(),
                    said(&error)
                ),
            );
            return None;
        }
    };
    match atomos_network_plan::read(&written) {
        Ok(plan) => Some(plan),
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            None
        }
    }
}

/// The lineage that follows `lineage`: a new one drawn, or, where none can
/// be, the one numbered after it -- another all the same, which is what a
/// subscriber must see -- and that said.
fn next_lineage(
    lineage: &str,
    keeper: &mut dyn Keeper,
    journal: &mut dyn atomos_journal::Journal,
) -> String {
    keeper.lineage().unwrap_or_else(|error| {
        say(
            journal,
            Priority::Error,
            format!(
                "no new lineage can be drawn, so the one after {lineage} is taken: {}",
                atomos_error::said(&error)
            ),
        );
        lineage_after(lineage)
    })
}

/// The model to start from, and its layers: the one a restart kept, of
/// `inherited`, where it is this version's -- `keeper` told which it was --,
/// or an empty one of a new lineage; none where no lineage can be drawn.
fn started(
    inherited: Vec<(String, OwnedFd)>,
    keeper: &mut dyn Keeper,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<(Model, Layers)> {
    let taken = match snapshot::taken_up(inherited) {
        Ok(Some(taken)) => {
            say(
                journal,
                Priority::Info,
                format!(
                    "the model kept across the restart is taken up at generation {} of lineage {}",
                    taken.model.generation, taken.model.lineage
                ),
            );
            keeper.took(taken.name);
            let mut model = taken.model;
            if taken.beside_refused {
                // The one refused may have been newer: what subscribers saw
                // may be lost, and they must read this as a break.
                model.lineage = next_lineage(&model.lineage, keeper, journal);
                say(
                    journal,
                    Priority::Warning,
                    format!(
                        "another model kept across the restart was refused, so the one taken up \
                         goes on under the new lineage {}",
                        model.lineage
                    ),
                );
            }
            Some((model, taken.layers))
        }
        Ok(None) => None,
        Err(error) => {
            say(
                journal,
                Priority::Warning,
                format!(
                    "the model kept across the restart is not taken up: {}",
                    said(&error)
                ),
            );
            None
        }
    };
    if taken.is_some() {
        return taken;
    }
    match keeper.lineage() {
        Ok(lineage) => Some((
            Model {
                lineage,
                ..Model::default()
            },
            Layers::default(),
        )),
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!("no lineage can be drawn for the model: {}", said(&error)),
            );
            None
        }
    }
}

/// The service on the machine: the kernel's announcements and udev's
/// events of the cards heard from before the plan at `places` is read and
/// the first pass made, so that none is missed; the model's socket bound;
/// the model a restart kept, of `inherited` -- the descriptors systemd
/// handed in, by their names -- taken up where it is this version's, a new
/// lineage begun where none is; and [`run`] on the kernel. 1 where the
/// kernel or udev's group cannot be reached, the plan read, the socket
/// bound or a lineage drawn.
pub fn serve(
    places: Places<'_>,
    (supervisor, keeper): (&mut dyn Supervisor, &mut dyn Keeper),
    inherited: Vec<(String, OwnedFd)>,
    journal: &mut dyn atomos_journal::Journal,
    rounds: Option<u64>,
) -> u8 {
    let sockets = Announcements::open(GROUPS)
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
    let Some(plan) = plan_at(places.plan, journal) else {
        return 1;
    };
    // An image without the table's accounts grants them nothing.
    let passwd = std::fs::read_to_string(places.passwd).unwrap_or_default();
    let scopes = Scopes::of(&passwd, ACCOUNTS);
    for (uid, accounts) in scopes.shared() {
        say(
            journal,
            Priority::Error,
            format!(
                "the accounts {} share uid {uid}: none of them is granted its scope",
                accounts.join(", ")
            ),
        );
    }
    let mut server = match Server::bind(places.socket, scopes) {
        Ok(server) => server,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the model's socket {} cannot be bound: {}",
                    places.socket.display(),
                    said(&error)
                ),
            );
            return 1;
        }
    };
    let Some((mut model, layers)) = started(inherited, keeper, journal) else {
        return 1;
    };
    let mut transactions = Transactions::new(plan, places.container.exists(), layers);
    run(
        &mut transactions,
        &mut model,
        &mut Surroundings {
            kernel: &mut kernel,
            waiting: &mut announcements,
            supervisor,
            server: &mut server,
            keeper,
            hardware: &mut Bus(places.sys),
        },
        journal,
        rounds,
    )
}
