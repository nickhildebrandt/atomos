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
//! **A change by hand is said, never undone** (the owner's decisions
//! D-20261223-0423-2 and D-20261223-0659-5, [`crate::departure`]): what
//! another changed of what the kernel held as planned is said once at
//! `warning` as it begins and once at `notice` as it ends, and the plan is
//! written again only at the service's start -- by hand, after a crash, or
//! with a new version of the image --, each write said at `info` as every
//! write is. A departure keeps nothing from being ready, and makes no
//! retry.
//!
//! **Cards by their events.** The service hears udev's events of network
//! cards from before its first look at the kernel's links
//! ([`Announcements`]): a card udev adds, renames or removes after that
//! look is announced, and the kernel's links are read again -- the event a
//! hint, the kernel's links the truth. Its unit is to start once systemd
//! has told udev of every device the kernel found (ordered after
//! `systemd-udev-trigger.service`, roadmap M21.3's units), which is when
//! coldplug counts as over: a card the plan names that the first look does
//! not find is judged by the hardware's own enumeration
//! ([`crate::enumeration`], decision 0338), and no timer looks for it:
//! **coming** where the hardware has it -- the kernel has it under another
//! name, or its bus enumerated it, or, for a card known by its address, a
//! network controller whose driver has made no link yet --, said at
//! `notice`; **absent** where the hardware enumerated no such card, or
//! where a driver that makes no network device holds its controller
//! (`vfio-pci`, a stub), the hardware's fault (Q-499, Q-517), said at
//! `crit` where the card carries a network the machine serves, at `notice`
//! where not. Neither keeps anything else from being ready (research
//! section 4.13, O2): every other link is kept as declared. Each is judged
//! again at every pass, and said where the judgement changed; a card's
//! coming is said when its event brings it, and it is made as declared
//! then. A message of root's on udev's group the reader refuses is
//! a reason to look all the same, and each kind of refusal is warned of
//! once.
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
//! restart takes it up where it reads.
//!
//! **A person's profiles** (layer U, [`crate::profile::layer`]). On a
//! machine where persons sit, the profiles are read from their directory
//! at the start, a file that cannot be read said; a restart joins them
//! again where the model it took up says they were joined -- and rolls back
//! a checkpoint that was open --; and what a transaction asks of the
//! directory is written as it commits, before its calls are answered. The loop waits on the
//! kernel's announcements and the socket's connections together, never on
//! one connection: a subscriber that falls behind is cut off, never waited
//! for.
//!
//! **The links' engines** (roadmap M21.6, [`crate::hosting`]). Each round
//! also reads what the engines of the links that hear neighbours told,
//! and their facts enter the transactions as any fact does; once the
//! transactions advanced, the engines are steered by the kernel as the
//! round left it -- one started for each such link that is up, one ended
//! for each link gone, down or made again. The loop waits on their
//! connections beside the rest, and on the next restart's wait among its
//! deadlines.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Display;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::notify::Supervisor;
use atomos_json::{Map, Value};
use atomos_monotonic::{Monotonic, Now as _};
use atomos_netlink::route::Congestion;
use atomos_network_plan::{OrderedPlan, Plan};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::udev::{self, Action, Heard, Refusal};
use atomos_varlink::message::Reply;

use crate::control::REFUSED;
use crate::enumeration::{Enumeration, Presence};
use crate::hosting::{self, Engines, Machine};
use crate::intended::{WAY_OUT_CONGESTION, awaited};
use crate::kernel::Kernel;
use crate::model::{CauseKind, Delta, Kind, Model, lineage_after};
use crate::netlink::devices::DeviceFamilies;
use crate::netlink::netfilter::protection;
use crate::netlink::{DEVICES, Error, GROUPS, Rtnetlink, Socket};
use crate::profile;
use crate::profile::layer::{Layer, Retained, Stored};
use crate::profile::store::Profiles;
use crate::reconciler::{Finding, Missing, Pass};
use crate::scope::{ACCOUNTS, Scopes};
use crate::server::Server;
use crate::snapshot::{self, Kept, Store};
use crate::transaction::{Advanced, Layers, Stopped, Transactions};

/// Where the image writes the machine's network plan.
pub const PLAN: &str = atomos_network_plan::PLACE;

/// What systemd writes where the machine runs in a container (`systemd`'s
/// `detect_container`, `/run/systemd/container`).
pub const CONTAINER: &str = "/run/systemd/container";

/// The TCP congestion controls the kernel has, each by its name, separated
/// by spaces: those built in and those of the modules loaded.
pub const CONGESTION_CONTROLS: &str = "/proc/sys/net/ipv4/tcp_available_congestion_control";

/// The model's socket, `de.ts13.atomos.NetworkManager` (research section 4.7),
/// in the service's runtime directory.
pub const SOCKET: &str =
    atomos_namespace::varlink_socket!("atomos-network-manager", "NetworkManager");

/// The machine's accounts.
pub const PASSWD: &str = "/etc/passwd";

/// The subsystem of a network card's events.
pub const NET: &str = "net";

/// Where the kernel says what the hardware enumerated.
pub const SYS: &str = "/sys";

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

    /// The links the kernel announced administratively down since the
    /// last call, by index.
    fn downs(&mut self) -> BTreeSet<u32>;
    /// What the waits since the last call found to warn of, in words: a
    /// message of root's on udev's group that could not be read, each
    /// refusal once.
    fn notes(&mut self) -> Vec<String>;

    /// The monotonic time now: the service's clock,
    /// [`atomos_monotonic::Monotonic`], or a test's own.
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

    fn downs(&mut self) -> BTreeSet<u32> {
        Socket::downs(&mut self.kernel)
    }

    fn now(&self) -> Instant {
        Monotonic.now()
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
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
pub fn say(journal: &mut dyn atomos_journal::Journal, priority: Priority, text: impl Display) {
    // A journal that cannot be written to has nobody to tell.
    journal.record(&atomos_journal::entry::Entry::unidentified(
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
    missing: BTreeSet<String>,
    findings: BTreeSet<String>,
    /// What each card not there was last judged, as it was said.
    judged: BTreeSet<String>,
    departures: usize,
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
        let waiting = pass
            .waiting
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        for words in waiting.difference(&self.waiting) {
            say(journal, Priority::Notice, format!("waiting for {words}"));
        }
        self.waiting = waiting;
        let absent = pass.absent.iter().cloned().collect::<BTreeSet<_>>();
        for words in absent.difference(&self.absent) {
            say(journal, Priority::Notice, format!("not there: {words}"));
        }
        self.absent = absent;
        let findings = pass
            .findings
            .iter()
            .map(|finding| (finding.to_string(), finding))
            .collect::<BTreeMap<_, _>>();
        for (words, finding) in &findings {
            if !self.findings.contains(words) {
                // What a driver keeps of an offload or a radio's block
                // weakens what was asked of it; the regulatory domain is the
                // kernel's word.
                let priority = match finding {
                    Finding::Offload { .. } | Finding::Radios { .. } => Priority::Warning,
                    Finding::Country { .. } | Finding::Uncountried { .. } => Priority::Notice,
                };
                say(journal, priority, words);
            }
        }
        // One that ended is said to have ended, as a departure is: the
        // regulatory core that took a country after the pass that asked.
        for words in &self.findings {
            if !findings.contains_key(words) {
                say(
                    journal,
                    Priority::Notice,
                    format!("no longer found: {words}"),
                );
            }
        }
        self.findings = findings.into_keys().collect();
        for departure in &pass.begun {
            say(journal, Priority::Warning, departure);
        }
        for ended in &pass.ended {
            say(journal, Priority::Notice, ended);
        }
        self.departures = pass.departures.len();
    }

    /// The cards not there, said where new or judged otherwise than before
    /// -- by `enumeration`: absent at `crit` where it carries a network the
    /// machine serves (Q-517), at `notice` where not; coming at `notice` --
    /// and each said not there before that came, at `notice`.
    fn missing(
        &mut self,
        missing: &[Missing],
        enumeration: &Enumeration,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let said = missing
            .iter()
            .map(|card| {
                let (priority, words) = match crate::enumeration::judged(
                    &card.card,
                    card.renamed.as_deref(),
                    enumeration,
                ) {
                    Presence::Absent(why) if card.served => (
                        Priority::Critical,
                        format!(
                            "the card {} is not there, and a network the machine serves is \
                             on it: {why}",
                            card.name
                        ),
                    ),
                    Presence::Absent(why) => (
                        Priority::Notice,
                        format!("not there: the card {}: {why}", card.name),
                    ),
                    Presence::Coming(why) => (
                        Priority::Notice,
                        format!("the card {} is not there yet: {why}", card.name),
                    ),
                };
                (card.name.to_string(), priority, words)
            })
            .collect::<Vec<_>>();
        for (_, priority, words) in &said {
            if !self.judged.contains(words) {
                say(journal, *priority, words);
            }
        }
        let names = said
            .iter()
            .map(|(name, ..)| name.clone())
            .collect::<BTreeSet<_>>();
        for name in self.missing.difference(&names) {
            say(journal, Priority::Notice, format!("the card {name} came"));
        }
        self.missing = names;
        self.judged = said.into_iter().map(|(.., words)| words).collect();
    }

    /// The status line of where the network stands: told where it changed.
    fn status(&mut self, converged: bool) -> Option<String> {
        let not_there = self.absent.len() + self.missing.len();
        let mut but = Vec::new();
        if not_there > 0 {
            but.push(format!("{not_there} things not there"));
        }
        if self.departures > 0 {
            let noun = if self.departures == 1 {
                "departure"
            } else {
                "departures"
            };
            but.push(format!("{} {noun} by another's hand", self.departures));
        }
        let status = if converged && but.is_empty() {
            "the kernel holds the network plan".to_owned()
        } else if converged {
            format!(
                "the kernel holds the network plan but for {}",
                but.join(" and ")
            )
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
/// and its socket, systemd, the socket, where the model is kept, the
/// links' engines and the hardware.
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
    /// The persons' profiles' directory, on a machine where persons sit.
    pub profiles: Option<&'a Profiles>,
    /// The links' engines.
    pub engines: &'a mut Engines,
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

/// `writes` made to the profiles' directory `profiles`, each that fails
/// said: the profile then lives in memory alone, until the service stops.
fn stored(profiles: &Profiles, writes: &[Stored], journal: &mut dyn atomos_journal::Journal) {
    for write in writes {
        let (done, what) = match write {
            Stored::Keep(profile) => (profiles.save(profile), profile.key()),
            Stored::Forget(key) => (profiles.remove(key.owner, &key.name), key.clone()),
        };
        if let Err(error) = done {
            say(
                journal,
                Priority::Warning,
                format!(
                    "{what} is held, but cannot be kept in its directory past the service's \
                     end: {}",
                    said(&error)
                ),
            );
        }
    }
}

/// The calls that asked for a transaction, admitted or refused at once.
///
/// # Errors
///
/// Where the socket's accepting could not be looked at ([`Server::serve`]).
fn admitted(
    transactions: &mut Transactions,
    around: &mut Surroundings<'_>,
    model: &Model,
) -> Result<(), atomos_serving::Error> {
    for asked in around.server.serve(model, transactions.plan())? {
        let (caller, oneway) = (asked.caller, asked.oneway);
        if let Err(reason) = transactions.admit(asked)
            && !oneway
        {
            around
                .server
                .answer(caller, Reply::failed(REFUSED, reason_of(&said(&reason))));
        }
    }
    Ok(())
}

/// What the engines told, made to wait for its transaction, and what their
/// host had to say, said.
fn hosted(
    heard: hosting::Heard,
    transactions: &mut Transactions,
    journal: &mut dyn atomos_journal::Journal,
) {
    for (priority, words) in heard.said {
        say(journal, priority, words);
    }
    transactions.told(heard.facts);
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
    /// Whether the engines, steered after the advance, told facts the
    /// next advance applies -- an engine's neighbours gone with its link.
    steered: bool,
}

impl Looping {
    /// What one advance did, published and said, and systemd told; where
    /// the kernel stopped it, what it had done all the same, and the retry.
    /// `retained` is what a restart keeps of the profiles after it.
    fn advanced(
        &mut self,
        advanced: Result<Advanced, Stopped>,
        (model, retained): (&mut Model, &Retained),
        around: &mut Surroundings<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let now = around.waiting.now();
        let pass = match advanced {
            Ok(advanced) => Self::told(advanced, (model, retained), around, journal),
            Err(Stopped { error, advanced }) => {
                Self::told(*advanced, (model, retained), around, journal);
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
        (model, retained): (&mut Model, &Retained),
        around: &mut Surroundings<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Option<Pass> {
        for words in &advanced.said {
            say(journal, Priority::Warning, words);
        }
        for words in &advanced.told {
            say(journal, Priority::Notice, words);
        }
        // Written before a call is answered: what a person was told is
        // kept is what the directory holds.
        if let Some(profiles) = around.profiles {
            stored(profiles, &advanced.stored, journal);
        }
        // Kept before it is told: what a subscriber saw is what a restart
        // takes up, or the lineage it follows ends.
        if (advanced.retained || advanced.deltas.iter().any(kept_changes))
            && let Err(error) = around.keeper.keep(&Kept::of(model, retained).json())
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
                        said(&error)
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
    /// socket's connections, a retry, the watchdog, a transaction's
    /// deadline, or the end of the socket's rest after a failure to accept;
    /// then why the next round looks, and systemd told the service is alive
    /// where its watchdog's time has come.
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
        // behind one just answered --, an engine's reply read whole and not
        // yet taken, and the facts the engines' steering told, are taken
        // at once.
        let ready =
            (around.server.ready() || around.engines.ready() || std::mem::take(&mut self.steered))
                .then_some(now);
        // The rest's end makes no descriptor ready: it bounds the wait, on
        // the waiting's clock.
        let rested = around.server.resting().map(|left| now + left);
        let longest = [
            self.retry_at,
            self.beat_at,
            transactions.due(now, around.waiting.wall()),
            ready,
            around.engines.due(),
            rested,
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|at| at.saturating_duration_since(now));
        let watched = around.server.watched();
        let engines = around.engines.watched();
        let devices = around.kernel.watched();
        let polled: Vec<PollFd<'_>> = watched
            .iter()
            .map(|(descriptor, events)| PollFd::new(descriptor, *events))
            .chain(
                engines
                    .iter()
                    .map(|(descriptor, events)| PollFd::new(descriptor, *events)),
            )
            .chain(
                devices
                    .iter()
                    .map(|(descriptor, events)| PollFd::new(descriptor, *events)),
            )
            .collect();
        let announced = around.waiting.wait(&polled, longest)?;
        drop(polled);
        drop(devices);
        // What the devices' families told -- an offload, the regulatory
        // domain, a radio's switch changed -- is a look as the route
        // family's announcements are; taken in here, so that a pass that
        // fails before it reads them does not wake the next wait at once.
        let told = around.kernel.heard()? | announced;
        let now = around.waiting.now();
        // Converged and nothing announced: the watchdog's time alone
        // passed, and no look is made for it.
        self.look = if told {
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
/// a test's `rounds` of the loop. 1 where the announcements, or the
/// model's socket, cannot be waited for.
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
        steered: false,
    };
    let mut round = 0;
    loop {
        if let Err(error) = admitted(transactions, around, model) {
            return unwaited("the model's socket", &error, journal);
        }
        let now = around.waiting.now();
        hosted(around.engines.read(now), transactions, journal);
        let due = transactions
            .due(now, around.waiting.wall())
            .is_some_and(|due| due <= now);
        transactions.heard(around.waiting.downs());
        if looping.look.is_some() || due || transactions.busy() {
            let advanced = transactions.advance(
                around.kernel,
                model,
                around.server.acknowledged(),
                (now, around.waiting.wall()),
                looping.look,
            );
            let retained = transactions.retained();
            looping.advanced(advanced, (model, &retained), around, journal);
        }
        // The engines as the kernel's links stand after the pass.
        let steered = around
            .engines
            .steer(transactions.observed(), around.waiting.now());
        looping.steered = !steered.facts.is_empty();
        hosted(steered, transactions, journal);
        around.server.flush();
        for (priority, words) in around.server.notes() {
            say(journal, priority, words);
        }
        round += 1;
        if rounds.is_some_and(|rounds| round >= rounds) {
            return 0;
        }
        if let Err(error) = looping.wait(transactions, around) {
            return unwaited("the kernel's announcements", &error, journal);
        }
        for words in around.waiting.notes() {
            say(journal, Priority::Warning, words);
        }
    }
}

/// The loop's end, as `what` cannot be waited for, by `error`: said, and 1.
fn unwaited(
    what: &str,
    error: &dyn std::error::Error,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    say(
        journal,
        Priority::Error,
        format!(
            "{what} cannot be waited for, and the network is no longer kept: {}",
            said(error)
        ),
    );
    1
}

/// Where the service finds what it reads of the machine.
#[derive(Debug, Clone, Copy)]
pub struct Places<'a> {
    /// The network plan.
    pub plan: &'a Path,
    /// What exists where the machine runs in a container.
    pub container: &'a Path,
    /// The TCP congestion controls the kernel has.
    pub congestion_controls: &'a Path,
    /// The model's socket.
    pub socket: &'a Path,
    /// The accounts, for the scope table.
    pub passwd: &'a Path,
    /// The kernel's directory of network devices, which tells a wireless
    /// card from a wired one.
    pub devices: &'a Path,
    /// The persons' profiles' directory, on a machine where persons sit --
    /// one with a desktop session (Q-465) --; none on every other, where
    /// the plan is the whole of the network and layer U is empty.
    pub profiles: Option<&'a Path>,
    /// The engines' socket, where systemd starts an engine for each
    /// connection.
    pub engines: &'a Path,
    /// The kernel's radio switches.
    pub rfkill: &'a Path,
    /// The machine's root, under which the image's ruleset
    /// ([`atomos_ruleset::FILE`]) and the files it includes are read for
    /// `ExplainPacket`.
    pub root: &'a Path,
    /// What the hardware enumerated, in sysfs.
    pub sys: &'a Path,
}

impl Places<'static> {
    /// The machine's own: [`PLAN`], [`CONTAINER`], [`CONGESTION_CONTROLS`],
    /// [`SOCKET`], [`PASSWD`], [`DEVICES`], the engines' socket,
    /// [`crate::engine::interface::SOCKET`], the radio switches,
    /// [`crate::wifi::rfkill::DEVICE`], [`SYS`], and the root `/`; and no
    /// profiles' directory, as the plan does not say yet whether persons
    /// sit at the machine (roadmap M21.31: the plan's word for a desktop
    /// session comes with the desktop's interface).
    #[must_use]
    pub fn machine() -> Self {
        Self {
            plan: Path::new(PLAN),
            container: Path::new(CONTAINER),
            congestion_controls: Path::new(CONGESTION_CONTROLS),
            socket: Path::new(SOCKET),
            passwd: Path::new(PASSWD),
            devices: Path::new(DEVICES),
            profiles: None,
            engines: Path::new(crate::engine::interface::SOCKET),
            rfkill: Path::new(crate::wifi::rfkill::DEVICE),
            root: Path::new("/"),
            sys: Path::new(SYS),
        }
    }
}

/// The TCP congestion controls the kernel has, read at `path` once at the
/// start, before anything names one on a route: what the image loaded
/// before the service and what the kernel has built in. Where the plan has
/// a way out and the kernel has no [`WAY_OUT_CONGESTION`], or the file
/// cannot be read, said once as a warning: the ways out's default routes
/// then keep the kernel's default, as a route naming a congestion control
/// the kernel has not is refused whole. A file that cannot be read is said
/// on a machine without a way out too, as a notice: what the service could
/// not read is never left unsaid. None where the file cannot be read.
#[must_use]
pub fn congestion_controls(
    path: &Path,
    plan: &Plan,
    journal: &mut dyn atomos_journal::Journal,
) -> BTreeSet<Congestion> {
    let ways_out = plan
        .networks
        .iter()
        .any(|network| network.way_out.is_some());
    let listed = match std::fs::read_to_string(path) {
        Ok(listed) => listed,
        Err(error) => {
            let (priority, named) = if ways_out {
                (Priority::Warning, "no route names one")
            } else {
                (Priority::Notice, "no way out would name one")
            };
            say(
                journal,
                priority,
                format!(
                    "the kernel's TCP congestion controls {} cannot be read: {}; {named}",
                    path.display(),
                    said(&error)
                ),
            );
            return BTreeSet::new();
        }
    };
    let found: BTreeSet<Congestion> = listed
        .split_whitespace()
        .filter_map(Congestion::named)
        .collect();
    if ways_out && !found.contains(&WAY_OUT_CONGESTION) {
        say(
            journal,
            Priority::Warning,
            format!(
                "the kernel has no {WAY_OUT_CONGESTION} among its TCP congestion controls ({}): \
                 the ways out's default routes keep the kernel's default",
                listed.trim()
            ),
        );
    }
    found
}

/// The plan at `path`, read, its links in the order they are made in
/// ([`Plan::ordered`]), and the SHA-256 of its file in hexadecimal, which
/// the support snapshot names it by; said and none where it cannot be.
fn plan_at(
    path: &Path,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<(OrderedPlan, String)> {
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
    // Read, and its links put in the order they are made in.
    match atomos_network_plan::read(&written).and_then(Plan::ordered) {
        Ok(plan) => Some((
            plan,
            hex::encode(atomos_cryptography::digest::content(&written)),
        )),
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

/// The model to start from, its layers and what it retains of the
/// persons' profiles: the one a restart kept, of `inherited`, where it
/// reads -- `keeper` told which it was --, or an empty one of a new
/// lineage; none where no lineage can be drawn.
fn started(
    inherited: Vec<(String, OwnedFd)>,
    keeper: &mut dyn Keeper,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<(Model, Layers, Retained)> {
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
            Some((model, taken.layers, taken.profiles))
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
            Retained::default(),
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
/// handed in, by their names -- taken up where it reads, a new lineage
/// begun where none is; the firewall's policy table found loaded before
/// the first write ([`protection`], said at `crit` where it is not), the
/// proof the kernel's writer is made by; and [`run`] on the kernel. 1
/// where the kernel or udev's group cannot be reached, the plan read, the
/// socket bound, a lineage drawn, or the policy table is not loaded.
pub fn serve(
    places: Places<'_>,
    (supervisor, keeper): (&mut dyn Supervisor, &mut dyn Keeper),
    inherited: Vec<(String, OwnedFd)>,
    journal: &mut dyn atomos_journal::Journal,
    rounds: Option<u64>,
) -> u8 {
    let sockets = Announcements::open(GROUPS).and_then(|announcements| {
        Ok((
            announcements,
            Socket::requests()?,
            DeviceFamilies::new(places.rfkill)?,
        ))
    });
    let (mut announcements, requests, families) = match sockets {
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
    let Some((plan, digest)) = plan_at(places.plan, journal) else {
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
    let mut server = match bound(&places, scopes, digest) {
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
    // The lines' kernel sides a restart kept are taken up by the engines;
    // the rest is the model's.
    let (lines, inherited): (Vec<_>, Vec<_>) = inherited
        .into_iter()
        .partition(|(name, _)| hosting::kept::is_a_line_s(name));
    let Some((mut model, mut layers, retained)) = started(inherited, keeper, journal) else {
        return 1;
    };
    // What the kernel holds of a learnt network's last lease stays until
    // its engine tells the lease, wherever what was kept -- if anything was
    // -- holds none (roadmap M21.6): a restart during the wait keeps
    // waiting.
    layers.facts.awaited = awaited(&plan, &layers.facts);
    let store = places.profiles.map(Profiles::new);
    layers.profiles = profiles_at(store.as_ref(), &retained, &plan, journal);
    layers.facts.congestion_controls =
        congestion_controls(places.congestion_controls, &plan, journal);
    // Last before the first pass, which is the first write: the one
    // writer of links is made by the proof alone.
    let protected = match protection() {
        Ok(protected) => protected,
        Err(unprotected) => {
            say(journal, Priority::Critical, said(&unprotected));
            return 1;
        }
    };
    let mut kernel = Rtnetlink::new(requests, protected, places.devices, families);
    let mut engines = Engines::new(
        Box::new(Machine {
            socket: places.engines.to_owned(),
            notify: std::env::var("NOTIFY_SOCKET").ok(),
        }),
        plan.neighbours_heard().cloned(),
        plan.sessions.iter().cloned(),
    );
    let mut transactions = Transactions::new(plan, places.container.exists(), layers);
    // What a restart kept of the lines, taken up and said as the engines'
    // host says what it does.
    hosted(
        hosting::Heard {
            facts: Vec::new(),
            said: engines.take_up(lines),
        },
        &mut transactions,
        journal,
    );
    transactions.number_checkpoints_from(retained.checkpoints);
    run(
        &mut transactions,
        &mut model,
        &mut Surroundings {
            kernel: &mut kernel,
            waiting: &mut announcements,
            supervisor,
            server: &mut server,
            keeper,
            profiles: store.as_ref(),
            engines: &mut engines,
            hardware: &mut Bus(places.sys),
        },
        journal,
        rounds,
    )
}

/// The model's server as `places` have it: bound at their socket, under
/// `scopes`, naming the plan read by `digest`, its file's SHA-256, and
/// reading the image's ruleset under their root.
///
/// # Errors
///
/// Where the socket cannot be bound or made not to wait.
pub fn bound(
    places: &Places<'_>,
    scopes: Scopes,
    digest: String,
) -> Result<Server, std::io::Error> {
    Ok(Server::bind(places.socket, scopes)?
        .of_plan(digest)
        .rooted(places.root.to_owned()))
}

/// Layer U as the service starts with it: on a machine where persons sit
/// -- one with a profiles' directory, `store` --, the profiles it keeps,
/// each file it cannot read said, joined again as `retained` says, a
/// checkpoint that was open rolled back and said; empty elsewhere.
fn profiles_at(
    store: Option<&Profiles>,
    retained: &Retained,
    plan: &Plan,
    journal: &mut dyn atomos_journal::Journal,
) -> Layer {
    let Some(store) = store else {
        return Layer::default();
    };
    let kept = match store.list() {
        Ok(kept) => kept,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the persons' profiles cannot be read, and none is taken: {}",
                    said(&error)
                ),
            );
            Vec::new()
        }
    };
    let mut profiles = Vec::new();
    for file in kept {
        match file.profile {
            // T0 for what the directory kept: a plan changed since may
            // declare the profile's network or card.
            Ok(profile) => match profile::admit(&profile, plan) {
                Ok(()) => profiles.push(profile),
                Err(refusal) => say(
                    journal,
                    Priority::Warning,
                    format!("{} is not taken: {}", profile.key(), said(&refusal)),
                ),
            },
            Err(error) => say(
                journal,
                Priority::Warning,
                format!(
                    "the profile's file {} is not taken: {}",
                    file.file,
                    said(&error)
                ),
            ),
        }
    }
    let mut layer = Layer::new(true, profiles);
    if let Some(number) = layer.take_up(retained, plan) {
        say(
            journal,
            Priority::Notice,
            format!(
                "the checkpoint {number} was open as the service stopped, and is rolled back: \
                 the links are joined as before it, the profiles are as their directory keeps \
                 them"
            ),
        );
    }
    layer
}

#[cfg(test)]
mod tests {
    use super::Said;
    use crate::reconciler::{Finding, Pass};

    #[test]
    fn a_finding_is_said_as_it_begins_and_as_it_ends_once_each() {
        let found = Pass {
            findings: vec![Finding::Uncountried {
                holds: "00".to_owned(),
            }],
            ..Pass::default()
        };
        let mut said = Said::default();
        let mut journal = Vec::new();
        for pass in [&found, &found, &Pass::default(), &Pass::default()] {
            said.pass(pass, &mut journal);
        }
        let journal = String::from_utf8(journal).unwrap();
        let words = "the plan names no country: the kernel's regulatory domain, 00, is left as it is \
                     (00 is the world's, the most restrictive)";
        assert_eq!(
            journal
                .matches(&format!("<5>atomos-network-manager: {words}\n"))
                .count(),
            1,
            "{journal}"
        );
        assert_eq!(
            journal
                .matches(&format!(
                    "<5>atomos-network-manager: no longer found: {words}\n"
                ))
                .count(),
            1,
            "{journal}"
        );
    }
}
