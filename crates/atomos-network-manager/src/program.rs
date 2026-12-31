// SPDX-License-Identifier: Apache-2.0

//! The service: the plan read once, the kernel driven towards it pass by
//! pass, each pass started by the kernel's announcements or by a retry,
//! and systemd told -- ready once the kernel holds the plan whole, alive
//! while it works and at rest while nothing comes
//! ([`atomos_journal::notify::Watch`]), and how the network stands
//! (research atomos-network-manager, sections 4.5 and 4.11).
//!
//! What it says goes to the journal, each entry an instance of the
//! catalogue's message of its kind of decision
//! (`atomos_journal::message::network_manager`; research section 4.12),
//! with its priority, the fields that place it -- [`NETWORK`], [`LINK`],
//! [`GENERATION`], [`PHASE`], [`CAUSE`], [`UID`], [`ENGINE`], where it has
//! them, none a sentence or a secret --, and each state once, when it
//! starts: a write the kernel took, at `info`, one made again because
//! what it wrote was taken back once with its count, at `notice`; one it
//! refused, and a look at the kernel that failed, at `err`;
//! a conflict, at `warning`; what waits for a link, and what is not there,
//! at `notice`.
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
//! alone, and the watchdog's half passing makes no pass: systemd is told
//! the service rests, and nothing else is done until something comes.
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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_catalogue::Entry as Message;
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_ABSENT, NETWORK_MANAGER_BARRIER_UNACKNOWLEDGED, NETWORK_MANAGER_CARD_CAME,
    NETWORK_MANAGER_CARD_EVENT_UNREAD, NETWORK_MANAGER_CARD_MISSING,
    NETWORK_MANAGER_CHECKPOINT_ROLLED_BACK, NETWORK_MANAGER_CONFLICT, NETWORK_MANAGER_DEPARTED,
    NETWORK_MANAGER_DEPARTURE_ENDED, NETWORK_MANAGER_ENUMERATION_UNREAD, NETWORK_MANAGER_FINDING,
    NETWORK_MANAGER_FINDING_ENDED, NETWORK_MANAGER_KERNEL_UNREACHABLE,
    NETWORK_MANAGER_KERNEL_UNREAD, NETWORK_MANAGER_MODEL_NOT_KEPT, NETWORK_MANAGER_MODEL_TAKEN_UP,
    NETWORK_MANAGER_PROFILE_NOT_KEPT, NETWORK_MANAGER_PROFILES_CHANGED,
    NETWORK_MANAGER_PROFILES_UNREAD, NETWORK_MANAGER_SHARED_UID, NETWORK_MANAGER_SOCKET_UNBOUND,
    NETWORK_MANAGER_STOPPED, NETWORK_MANAGER_UNPROTECTED, NETWORK_MANAGER_WAITING,
    NETWORK_MANAGER_WRITE_REFUSED, NETWORK_MANAGER_WRITTEN, NETWORK_MANAGER_WRITTEN_AGAIN,
};
use atomos_journal::message::{NETWORK, PEER_ADDRESS};
use atomos_journal::notify::{Supervisor, Watch, last_words};
use atomos_json::{Map, Value};
use atomos_monotonic::{Monotonic, Now as _};
use atomos_network_plan::{InterfaceName, OrderedPlan, Plan};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::udev::{self, Heard, Refusal};
use atomos_syscall::net::netlink::uevent::Action;
use atomos_varlink::message::Reply;

use crate::control::REFUSED;
use crate::departure::Record;
use crate::enumeration::{Enumeration, Presence};
use crate::hosting::{self, Engines, Machine};
use crate::intended::awaited;
use crate::kernel::{Addressed, Kernel};
use crate::model::{CauseKind, Delta, Kind, Model, lineage_after};
use crate::netlink::devices::DeviceFamilies;
use crate::netlink::netfilter::protection;
use crate::netlink::{DEVICES, Error, GROUPS, Rtnetlink, Socket, Waited};
use crate::profile;
use crate::profile::layer::{Layer, Retained, Stored};
use crate::profile::store::Profiles;
use crate::reconciler::{Conflict, Finding, Missing, Pass};
use crate::resolver::{self, Resolver, Ways};
use crate::scope::{ACCOUNTS, Scopes};
use crate::server::Server;
use crate::snapshot::{self, Kept, Store};
use crate::transaction::{Advanced, By, Layers, Started, Stopped, Transactions};

/// Where the image writes the machine's network plan.
pub const PLAN: &str = atomos_network_plan::PLACE;

/// What systemd writes where the machine runs in a container (`systemd`'s
/// `detect_container`, `/run/systemd/container`).
pub const CONTAINER: &str = "/run/systemd/container";

/// The model's socket, `de.ts13.atomos.NetworkManager` (research section 4.7),
/// where its socket unit listens: the unit the networks module writes
/// beside the service (`atomos_modules::subsystem::unit`), in the unit's own
/// directory, never the service's runtime directory, which systemd takes
/// away at each stop of the service while the socket listens on.
pub const SOCKET: &str =
    atomos_namespace::varlink_socket!("atomos-network-manager", "NetworkManager");

/// The name systemd hands the model's socket under (`LISTEN_FDNAMES`):
/// its socket unit's, `atomos-network-manager.socket`, which systemd gives
/// a socket no `FileDescriptorName=` names, so that the service tells it
/// from the models its file-descriptor store hands it beside
/// ([`snapshot::NAMES`]). systemd binds [`SOCKET`] there, mode 0660 in the
/// service account's group, holds it while the service stops and starts,
/// and hands it to the service -- the service binds nothing itself.
pub const SOCKET_NAME: &str = "atomos-network-manager.socket";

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
    /// read, and whether anything was ready.
    ///
    /// # Errors
    ///
    /// Where the announcements cannot be waited for.
    fn wait(&mut self, watched: &[PollFd<'_>], longest: Option<Duration>) -> Result<Waited, Error>;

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
        Heard::Foreign(_) | Heard::Ended => false,
    }
}

/// udev's events of the cards as the service hears them: each refusal of a
/// message of root's -- udev's form departing from what the reader takes
/// -- noted once, to be warned of (the owner's rules: diagnostics
/// everywhere, a departure detected and said).
#[derive(Debug, Default)]
pub struct CardEvents {
    refused: BTreeSet<Refusal>,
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
    fn wait(&mut self, watched: &[PollFd<'_>], longest: Option<Duration>) -> Result<Waited, Error> {
        let mut beside = vec![PollFd::new(&self.cards, PollFlags::IN)];
        beside.extend_from_slice(watched);
        let waited = self.kernel.wait(&beside, longest)?;
        let changed = self.heard.read(&self.cards)?;
        Ok(Waited {
            announced: waited.announced || changed,
            ready: waited.ready,
        })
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

/// The link a decision is about: its name.
pub const LINK: FieldName = FieldName::new("ATOMOS_LINK");

/// The generation of the model the pass that made a decision was made at.
pub const GENERATION: FieldName = FieldName::new("ATOMOS_GENERATION");

/// The phase of a transaction a write is of ([`crate::kernel::Action::phase`]).
pub const PHASE: FieldName = FieldName::new("ATOMOS_PHASE");

/// What started the pass that made a decision ([`Started::word`]).
pub const CAUSE: FieldName = FieldName::new("ATOMOS_CAUSE");

/// The uid of the caller whose request or profile started the pass.
pub const UID: FieldName = FieldName::new("ATOMOS_UID");

/// The engine whose verdict started the pass, by the name of the link it
/// serves.
pub const ENGINE: FieldName = FieldName::new("ATOMOS_ENGINE");

/// The machine's own address a write adds or takes away, or a conflict
/// names ([`crate::kernel::Addressed::local`]).
pub const LOCAL_ADDRESS: FieldName = FieldName::new("ATOMOS_LOCAL_ADDRESS");

/// Where a route a write or a conflict names goes to
/// ([`crate::kernel::Addressed::destination`]); its router is the
/// journal's `ATOMOS_PEER_ADDRESS`.
pub const DESTINATION: FieldName = FieldName::new("ATOMOS_DESTINATION");

/// Every field of the program's own an entry of it carries: each a name of
/// the plan, a number, a word of a closed set or an address -- never a
/// sentence, never a secret, never a name of a network not the plan's
/// (research section 4.12, amended 2026-12-30). An address is said in a
/// field alone, never in the entry's text (the coordinator's ruling on
/// coretech-r148's finding 1, 2027-01-01).
pub const FIELDS: [FieldName; 10] = [
    NETWORK,
    LINK,
    GENERATION,
    PHASE,
    CAUSE,
    UID,
    ENGINE,
    LOCAL_ADDRESS,
    DESTINATION,
    PEER_ADDRESS,
];

/// The fields of [`FIELDS`] that say a person's datum, written
/// [`Personal`] (decision 0352; the coordinator's ruling of 2026-12-31
/// 18:08): a network's name, as the node and intrusion detection write
/// it; a link, which the plan may name by its network's name; an engine,
/// named by the link it serves; the uid of the caller, an account's; and
/// every address -- one learnt on another's network, and its router, tell
/// where the machine and its person are (the coordinator's ruling on
/// coretech-r148's finding 1, 2027-01-01), as intrusion detection writes a
/// peer. The others are a number or a word of a closed set.
const PERSONAL: [FieldName; 7] = [
    NETWORK,
    LINK,
    ENGINE,
    UID,
    LOCAL_ADDRESS,
    DESTINATION,
    PEER_ADDRESS,
];

/// The fields of the addresses `addressed` names, each where it names one.
fn address_fields(addressed: Addressed) -> Vec<(FieldName, String)> {
    let Addressed {
        local,
        destination,
        gateway,
    } = addressed;
    local
        .map(|local| (LOCAL_ADDRESS, local.to_string()))
        .into_iter()
        .chain(destination.map(|destination| (DESTINATION, destination.to_string())))
        .chain(gateway.map(|gateway| (PEER_ADDRESS, gateway.to_string())))
        .collect()
}

/// How many writes the journal's record of what was written holds at most
/// before it begins again: a write it no longer holds is said as a first.
const WRITES_KEPT: usize = 4096;

/// How long a write made again holds before how often it was made again
/// is said.
const HELD: Duration = Duration::from_mins(1);

/// Says `text`, an instance of the catalogue's `message`, to `journal` at
/// `priority`, with `fields` of [`FIELDS`] beside it: the one place the
/// program says an entry (§5d rule 27).
#[track_caller]
pub fn say(
    journal: &mut dyn atomos_journal::Journal,
    (priority, message): (Priority, &'static Message),
    text: impl Display,
    fields: &[(FieldName, String)],
) {
    let text = text.to_string();
    let fields: Vec<Field> = fields
        .iter()
        .map(|(name, value)| {
            if PERSONAL.contains(name) {
                Field::new(name.clone(), &Personal(value.as_str()))
            } else {
                Field::new(name.clone(), &Technical(value))
            }
        })
        .collect();
    // A journal that cannot be written to has nobody to tell.
    journal.record(&Entry::new(priority, message, &text).with(&fields));
}

/// The fields of a decision about `link` of `plan`: the network on it,
/// where the plan has one, and the link.
fn link_fields(plan: &Plan, link: &str) -> Vec<(FieldName, String)> {
    let network = plan
        .networks
        .iter()
        .find(|network| network.link.word() == link);
    network
        .map(|network| (NETWORK, network.name.to_string()))
        .into_iter()
        .chain([(LINK, link.to_owned())])
        .collect()
}

/// Where in the service's run a pass's decisions are made: the fields each
/// of them is said with. One entry says one decision; a transaction's are
/// grouped by `ATOMOS_GENERATION` (research section 4.12, amended
/// 2026-12-30).
#[derive(Debug, Clone, Copy)]
struct Placed<'a> {
    /// The plan, which names the network on a link.
    plan: &'a Plan,
    /// The model's generation.
    generation: u64,
    /// What started the pass, and who.
    cause: Option<&'a (Started, By)>,
}

impl Placed<'_> {
    /// The fields of a decision about `link`, where it is about one, and
    /// of a write of `phase`, where it is one.
    fn fields(&self, link: Option<&str>, phase: Option<&'static str>) -> Vec<(FieldName, String)> {
        let mut fields = link.map_or_else(Vec::new, |link| link_fields(self.plan, link));
        fields.push((GENERATION, self.generation.to_string()));
        fields.extend(phase.map(|phase| (PHASE, phase.to_owned())));
        if let Some((started, by)) = self.cause {
            fields.push((CAUSE, started.word().to_owned()));
            match by {
                By::Nobody => {}
                By::Uid(uid) => fields.push((UID, uid.to_string())),
                By::Engine(name) => fields.push((ENGINE, name.to_string())),
            }
        }
        fields
    }
}

/// A write made again and not yet said to hold.
#[derive(Debug)]
struct Again {
    /// The write in the journal's words, without its addresses.
    said: String,
    /// How often it was made again.
    count: u64,
    /// The fields of the last time it was made.
    fields: Vec<(FieldName, String)>,
    /// When it was last made.
    at: Instant,
}

/// What the last passes said, so that each state is said once, when it
/// starts.
#[derive(Debug, Default)]
struct Said {
    /// Each write made since the start, by its words, [`WRITES_KEPT`] at
    /// most.
    written: BTreeSet<String>,
    /// Each write made again and not yet said to hold, by its words.
    again: BTreeMap<String, Again>,
    /// Each write refused, by its words with its addresses and the
    /// kernel's reason as said.
    refused: BTreeSet<(String, String)>,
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
    /// What `pass` did and found, said where it is new, each entry with the
    /// fields `placed` gives it.
    fn pass(
        &mut self,
        pass: &Pass,
        (now, placed): (Instant, Placed<'_>),
        journal: &mut dyn atomos_journal::Journal,
    ) {
        self.written(pass, (now, placed), journal);
        // Kept by the write with its addresses and the kernel's reason, so
        // that two refusals apart in their addresses alone are each said.
        let refused = pass
            .failed
            .iter()
            .map(|(action, error)| ((action.to_string(), said(error)), action))
            .collect::<BTreeMap<_, _>>();
        for (key, action) in &refused {
            let words = &key.1;
            if !self.refused.contains(key) {
                let mut fields = placed.fields(action.subject(), Some(action.phase()));
                fields.extend(address_fields(action.addressed()));
                say(
                    journal,
                    (Priority::Error, &NETWORK_MANAGER_WRITE_REFUSED),
                    words,
                    &fields,
                );
            }
        }
        self.refused = refused.into_keys().collect();
        let conflicts = pass
            .conflicts
            .iter()
            .map(|conflict| {
                let link = match conflict {
                    Conflict::Kind { name, .. } => Some(name.as_str()),
                    Conflict::Route(_)
                    | Conflict::Rule(_)
                    | Conflict::Address(_)
                    | Conflict::Duplicate(_) => None,
                };
                (conflict.to_string(), (link, conflict))
            })
            .collect::<BTreeMap<_, _>>();
        for (words, (link, conflict)) in &conflicts {
            if !self.conflicts.contains(words) {
                let mut fields = placed.fields(*link, None);
                fields.extend(address_fields(conflict.addressed()));
                say(
                    journal,
                    (Priority::Warning, &NETWORK_MANAGER_CONFLICT),
                    format!("{conflict:#}"),
                    &fields,
                );
            }
        }
        self.conflicts = conflicts.into_keys().collect();
        let waiting = pass
            .waiting
            .iter()
            .map(|waiting| (waiting.to_string(), waiting))
            .collect::<BTreeMap<_, _>>();
        for (words, waiting) in &waiting {
            if !self.waiting.contains(words) {
                let mut fields = placed.fields(Some(waiting.on.word()), None);
                fields.extend(address_fields(waiting.planned.addressed()));
                say(
                    journal,
                    (Priority::Notice, &NETWORK_MANAGER_WAITING),
                    format!("waiting for {waiting:#}"),
                    &fields,
                );
            }
        }
        self.waiting = waiting.into_keys().collect();
        let absent = pass.absent.iter().cloned().collect::<BTreeSet<_>>();
        for words in absent.difference(&self.absent) {
            say(
                journal,
                (Priority::Notice, &NETWORK_MANAGER_ABSENT),
                format!("not there: {words}"),
                &placed.fields(None, None),
            );
        }
        self.absent = absent;
        self.found(pass, placed, journal);
    }

    /// The writes `pass` made, each said at `info` where it changes the
    /// machine's state. One made again because what it wrote was taken
    /// back -- in this pass, or before a pass the kernel's change or a
    /// retry started -- is counted, not said; how often it was, is said
    /// once, at the first pass after it held [`HELD`] (research section
    /// 4.12, amended 2026-12-30).
    fn written(
        &mut self,
        pass: &Pass,
        (now, placed): (Instant, Placed<'_>),
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let taken_back = matches!(placed.cause, Some((Started::Outside | Started::Retry, _)));
        let mut made = BTreeSet::new();
        for action in &pass.applied {
            // Kept by its words with its addresses, which tell one write
            // from another; said without them, each in a field.
            let words = action.to_string();
            let mut fields = placed.fields(action.subject(), Some(action.phase()));
            fields.extend(address_fields(action.addressed()));
            let repeated =
                !made.insert(words.clone()) || taken_back && self.written.contains(&words);
            if repeated {
                let again = self.again.entry(words).or_insert(Again {
                    said: format!("{action:#}"),
                    count: 0,
                    fields: Vec::new(),
                    at: now,
                });
                again.count += 1;
                again.fields = fields;
                again.at = now;
                continue;
            }
            if self.written.len() >= WRITES_KEPT {
                self.written.clear();
            }
            self.written.insert(words);
            say(
                journal,
                (Priority::Info, &NETWORK_MANAGER_WRITTEN),
                format!("{action:#}"),
                &fields,
            );
        }
        let (held, again): (BTreeMap<_, _>, BTreeMap<_, _>) = std::mem::take(&mut self.again)
            .into_iter()
            .partition(|(_, again)| now.saturating_duration_since(again.at) >= HELD);
        self.again = again;
        for Again {
            said,
            count,
            fields,
            ..
        } in held.into_values()
        {
            say(
                journal,
                (Priority::Notice, &NETWORK_MANAGER_WRITTEN_AGAIN),
                format!(
                    "{said}: made again {count} times, what it wrote taken back, and held since"
                ),
                &fields,
            );
        }
    }

    /// What `pass` found the kernel cannot hold, and what another changed,
    /// said as it begins and as it ends.
    fn found(
        &mut self,
        pass: &Pass,
        placed: Placed<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let findings = pass
            .findings
            .iter()
            .map(|finding| (finding.to_string(), finding))
            .collect::<BTreeMap<_, _>>();
        for (words, finding) in &findings {
            if !self.findings.contains(words) {
                // What a driver keeps of an offload or a radio's block, and
                // a congestion control the kernel cannot load, weaken what
                // was asked; the regulatory domain is the kernel's word. A
                // congestion control is said as its own message: a way out
                // that keeps the kernel's.
                let (priority, link) = match finding {
                    Finding::Offload { link, .. } => (Priority::Warning, Some(link.as_str())),
                    Finding::Radios { .. } | Finding::Congestion { .. } => {
                        (Priority::Warning, None)
                    }
                    Finding::Country { .. } | Finding::Uncountried { .. } => {
                        (Priority::Notice, None)
                    }
                };
                let message = if matches!(finding, Finding::Congestion { .. }) {
                    crate::journal::congestion()
                } else {
                    &NETWORK_MANAGER_FINDING
                };
                say(
                    journal,
                    (priority, message),
                    words,
                    &placed.fields(link, None),
                );
            }
        }
        // One that ended is said to have ended, as a departure is: the
        // regulatory core that took a country after the pass that asked.
        for words in &self.findings {
            if !findings.contains_key(words) {
                say(
                    journal,
                    (Priority::Notice, &NETWORK_MANAGER_FINDING_ENDED),
                    format!("no longer found: {words}"),
                    &placed.fields(None, None),
                );
            }
        }
        self.findings = findings.into_keys().collect();
        for departure in &pass.begun {
            let mut fields = placed.fields(departed_link(departure), None);
            fields.extend(address_fields(departure.root.0.addressed()));
            say(
                journal,
                (Priority::Warning, &NETWORK_MANAGER_DEPARTED),
                format!("{departure:#}"),
                &fields,
            );
        }
        for ended in &pass.ended {
            let mut fields = placed.fields(departed_link(&ended.departure), None);
            fields.extend(address_fields(ended.departure.root.0.addressed()));
            say(
                journal,
                (Priority::Notice, &NETWORK_MANAGER_DEPARTURE_ENDED),
                format!("{ended:#}"),
                &fields,
            );
        }
        self.departures = pass.departures.len();
    }

    /// The cards not there, said where new or judged otherwise than before
    /// -- by `enumeration`: absent at `crit` where it carries a network the
    /// machine serves (Q-517), at `notice` where not; coming at `notice` --
    /// and each said not there before that came, at `notice`; each with the
    /// fields `placed` gives its link.
    fn missing(
        &mut self,
        missing: &[Missing],
        (enumeration, placed): (&Enumeration, Placed<'_>),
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
        for (name, priority, words) in &said {
            if !self.judged.contains(words) {
                say(
                    journal,
                    (*priority, &NETWORK_MANAGER_CARD_MISSING),
                    words,
                    &placed.fields(Some(name), None),
                );
            }
        }
        let names = said
            .iter()
            .map(|(name, ..)| name.clone())
            .collect::<BTreeSet<_>>();
        for name in self.missing.difference(&names) {
            say(
                journal,
                (Priority::Notice, &NETWORK_MANAGER_CARD_CAME),
                format!("the card {name} came"),
                &placed.fields(Some(name), None),
            );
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

/// The link a departure is about, where it began at one: the link itself,
/// or the link what departed rests on.
fn departed_link(departure: &Record) -> Option<&str> {
    departure
        .root
        .0
        .link()
        .map(InterfaceName::word)
        .or_else(|| {
            departure
                .departed
                .iter()
                .find_map(|departed| departed.on.as_ref().map(InterfaceName::word))
        })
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
    /// The resolver, told when a way out comes up again.
    pub resolver: &'a mut dyn Resolver,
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
                (Priority::Warning, &NETWORK_MANAGER_PROFILE_NOT_KEPT),
                format!(
                    "{} is held, but cannot be kept in its directory past the service's end: {}",
                    what.said(),
                    said(&error)
                ),
                &[],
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

/// The engines of `plan`'s links and lines, connected at `socket`, and
/// what a restart kept of the lines, `lines`, taken up and said as the
/// engines' host says what it does: about the link a line is dialled over,
/// where it is a line of the plan's.
fn engines_of(
    socket: &Path,
    plan: &Plan,
    lines: Vec<(String, OwnedFd)>,
    journal: &mut dyn atomos_journal::Journal,
) -> Engines {
    let mut engines = Engines::new(
        Box::new(Machine {
            socket: socket.to_owned(),
            notify: std::env::var("NOTIFY_SOCKET").ok(),
        }),
        plan.neighbours_heard().cloned(),
        plan.sessions.iter().cloned(),
    );
    for ((priority, message, text), link) in engines.take_up(lines) {
        let fields = link.map_or_else(Vec::new, |link| link_fields(plan, link.word()));
        say(journal, (priority, message), text, &fields);
    }
    engines
}

/// What the engines told, made to wait for its transaction, and what their
/// host had to say, said.
fn hosted(
    heard: hosting::Heard,
    transactions: &mut Transactions,
    journal: &mut dyn atomos_journal::Journal,
) {
    for ((priority, message, text), link) in heard.said {
        say(
            journal,
            (priority, message),
            text,
            &link_fields(transactions.plan(), link.word()),
        );
    }
    transactions.told(heard.facts);
}

/// An entry another part of the service made, `said`, said: one of the
/// catalogue's messages, its text whole.
#[track_caller]
fn relay(
    journal: &mut dyn atomos_journal::Journal,
    (priority, message, text): atomos_journal::Said,
) {
    say(journal, (priority, message), text, &[]);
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
    /// systemd's watch of the loop.
    watch: Watch,
    /// Whether the engines, steered after the advance, told facts the
    /// next advance applies -- an engine's neighbours gone with its link.
    steered: bool,
    /// The ways out that are up, so that the resolver is told when one
    /// comes up again (roadmap M5.248).
    ways: Ways,
}

impl Looping {
    /// What one advance did, published and said, and systemd told; where
    /// the kernel stopped it, what it had done all the same, and the retry.
    /// `retained` is what a restart keeps of the profiles after it.
    fn advanced(
        &mut self,
        advanced: Result<Advanced, Stopped>,
        (model, retained, plan): (&mut Model, &Retained, &Plan),
        around: &mut Surroundings<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let now = around.waiting.now();
        let (cause, pass) = match advanced {
            Ok(advanced) => {
                let cause = advanced.cause.clone();
                (
                    cause,
                    Self::told(advanced, (model, retained), &mut self.ways, around, journal),
                )
            }
            Err(Stopped { error, advanced }) => {
                let cause = advanced.cause.clone();
                Self::told(
                    *advanced,
                    (model, retained),
                    &mut self.ways,
                    around,
                    journal,
                );
                // An answer that could not be read refuses the look whole
                // (decision 0121), each one counted.
                let count = if matches!(error, Error::Undecodable) {
                    self.unreadable += 1;
                    format!(" (unreadable answers since the start: {})", self.unreadable)
                } else {
                    String::new()
                };
                let placed = Placed {
                    plan,
                    generation: model.generation,
                    cause: cause.as_ref(),
                };
                say(
                    journal,
                    (Priority::Error, &NETWORK_MANAGER_KERNEL_UNREAD),
                    format!(
                        "the kernel could not be read{count}: {}",
                        atomos_error::said(&error)
                    ),
                    &placed.fields(None, None),
                );
                self.retry = self
                    .retry_at
                    .map_or(FIRST_RETRY, |_| (self.retry * 2).min(LAST_RETRY));
                self.retry_at = Some(now + self.retry);
                return;
            }
        };
        if let Some(pass) = pass {
            let placed = Placed {
                plan,
                generation: model.generation,
                cause: cause.as_ref(),
            };
            self.passed(&pass, (now, placed), around, journal);
        }
    }

    /// What `advanced` committed kept, published and answered, and what it
    /// had to say said; the resolver told where a way out came up with it,
    /// once what subscribers are told is published and the callers are
    /// answered; its pass, where it made one.
    fn told(
        advanced: Advanced,
        (model, retained): (&mut Model, &Retained),
        ways: &mut Ways,
        around: &mut Surroundings<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Option<Pass> {
        let generation = [(GENERATION, model.generation.to_string())];
        for words in &advanced.said {
            say(
                journal,
                (Priority::Warning, &NETWORK_MANAGER_BARRIER_UNACKNOWLEDGED),
                words,
                &generation,
            );
        }
        for words in &advanced.told {
            say(
                journal,
                (Priority::Notice, &NETWORK_MANAGER_PROFILES_CHANGED),
                words,
                &generation,
            );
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
                (Priority::Warning, &NETWORK_MANAGER_MODEL_NOT_KEPT),
                format!(
                    "the model of generation {} could not be kept for a restart: {}",
                    model.generation,
                    atomos_error::said(&error)
                ),
                &generation,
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
        // Told once the callers' answers are sent: a resolver that does not
        // answer keeps no caller waiting on it.
        around.server.flush();
        resolver::told(&ways.changed(&advanced.deltas), around.resolver, journal);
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
        (now, placed): (Instant, Placed<'_>),
        around: &mut Surroundings<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        self.said.pass(pass, (now, placed), journal);
        let enumeration = if pass.missing.is_empty() {
            Enumeration::default()
        } else {
            around.hardware.enumerated().unwrap_or_else(|error| {
                say(
                    journal,
                    (Priority::Error, &NETWORK_MANAGER_ENUMERATION_UNREAD),
                    format!(
                        "what the hardware enumerated cannot be read: {}; a card not there is \
                         judged absent",
                        said(&error)
                    ),
                    &placed.fields(None, None),
                );
                Enumeration::default()
            })
        };
        self.said
            .missing(&pass.missing, (&enumeration, placed), journal);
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
    /// socket's connections, a retry, a transaction's deadline, the end of
    /// the socket's rest after a failure to accept, or the watchdog's half
    /// ([`Watch`]); then, first, systemd's watch kept -- watched again
    /// where something is due, at rest where the half passed with nothing
    /// --, and why the next round looks.
    fn wait(
        &mut self,
        transactions: &Transactions,
        around: &mut Surroundings<'_>,
    ) -> Result<(), Error> {
        let now = around.waiting.now();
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
        let own = [
            self.retry_at,
            transactions.due(now, around.waiting.wall()),
            ready,
            around.engines.due(),
            rested,
        ]
        .into_iter()
        .flatten()
        .min();
        let bound = self.watch.until(around.supervisor, now, own);
        let longest = own
            .into_iter()
            .chain(bound)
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
        let waited = around.waiting.wait(&polled, longest)?;
        drop(polled);
        drop(devices);
        // Before anything is read or done: something ready, or a deadline
        // of the loop's own come, is due.
        let woken = around.waiting.now();
        let due = waited.ready || own.is_some_and(|own| own <= woken);
        self.watch.woken(around.supervisor, woken, due);
        // What the devices' families told -- an offload, the regulatory
        // domain, a radio's switch changed -- is a look as the route
        // family's announcements are; taken in here, so that a pass that
        // fails before it reads them does not wake the next wait at once.
        let told = around.kernel.heard()? | waited.announced;
        // Converged and nothing announced: the watchdog's time alone
        // passed, and no look is made for it.
        self.look = if told {
            Some(CauseKind::Kernel)
        } else {
            self.retry_at
                .is_some_and(|at| at <= woken)
                .then_some(CauseKind::Retry)
        };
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
        watch: Watch::of(around.supervisor, around.waiting.now()),
        steered: false,
        ways: Ways::of(model),
    };
    let mut round = 0;
    loop {
        if let Err(error) = admitted(transactions, around, model) {
            return unwaited("the model's socket", &error, around.supervisor, journal);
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
            looping.advanced(
                advanced,
                (model, &retained, transactions.plan()),
                around,
                journal,
            );
        }
        // The engines as the kernel's links stand after the pass.
        let steered = around
            .engines
            .steer(transactions.observed(), around.waiting.now());
        looping.steered = !steered.facts.is_empty();
        hosted(steered, transactions, journal);
        around.server.flush();
        for said in around.server.notes() {
            relay(journal, said);
        }
        round += 1;
        if rounds.is_some_and(|rounds| round >= rounds) {
            return 0;
        }
        if let Err(error) = looping.wait(transactions, around) {
            return unwaited(
                "the kernel's announcements",
                &error,
                around.supervisor,
                journal,
            );
        }
        for words in around.waiting.notes() {
            say(
                journal,
                (Priority::Warning, &NETWORK_MANAGER_CARD_EVENT_UNREAD),
                words,
                &[],
            );
        }
    }
}

/// The loop's end, as `what` cannot be waited for, by `error`: its last
/// words, said after `supervisor` is told it stops -- they go by its stream
/// and keep its unit, though it ends at once (decision 0256 §1) -- and 1.
fn unwaited(
    what: &str,
    error: &dyn std::error::Error,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    last_words(supervisor, || {
        say(
            journal,
            (Priority::Error, &NETWORK_MANAGER_STOPPED),
            format!(
                "{what} cannot be waited for, and the network is no longer kept: {}",
                said(error)
            ),
            &[],
        );
    });
    1
}

/// Where the service finds what it reads of the machine.
#[derive(Debug, Clone, Copy)]
pub struct Places<'a> {
    /// The network plan.
    pub plan: &'a Path,
    /// What exists where the machine runs in a container.
    pub container: &'a Path,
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
    /// The machine's own: [`PLAN`], [`CONTAINER`], [`PASSWD`], [`DEVICES`],
    /// the engines' socket,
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
                (Priority::Error, crate::journal::plan_unread()),
                format!(
                    "the network plan {} cannot be read: {}",
                    path.display(),
                    said(&error)
                ),
                &[],
            );
            return None;
        }
    };
    // Read, and its links put in the order they are made in.
    match atomos_network_plan::read(&written).and_then(Plan::ordered) {
        Ok(plan) => Some((
            plan,
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(&written)),
        )),
        Err(error) => {
            say(
                journal,
                (Priority::Error, crate::journal::plan_unread()),
                said(&error),
                &[],
            );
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
            (Priority::Error, crate::journal::lineage()),
            format!(
                "no new lineage can be drawn, so the one after {lineage} is taken: {}",
                atomos_error::said(&error)
            ),
            &[],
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
                (Priority::Info, &NETWORK_MANAGER_MODEL_TAKEN_UP),
                format!(
                    "the model kept across the restart is taken up at generation {} of lineage {}",
                    taken.model.generation, taken.model.lineage
                ),
                &[(GENERATION, taken.model.generation.to_string())],
            );
            keeper.took(taken.name);
            let mut model = taken.model;
            if taken.beside_refused {
                // The one refused may have been newer: what subscribers saw
                // may be lost, and they must read this as a break.
                model.lineage = next_lineage(&model.lineage, keeper, journal);
                say(
                    journal,
                    (Priority::Warning, crate::journal::model_refused()),
                    format!(
                        "another model kept across the restart was refused, so the one taken up \
                         goes on under the new lineage {}",
                        model.lineage
                    ),
                    &[],
                );
            }
            Some((model, taken.layers, taken.profiles))
        }
        Ok(None) => None,
        Err(error) => {
            say(
                journal,
                (Priority::Warning, crate::journal::model_refused()),
                format!(
                    "the model kept across the restart is not taken up: {}",
                    said(&error)
                ),
                &[],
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
                (Priority::Error, crate::journal::lineage()),
                format!("no lineage can be drawn for the model: {}", said(&error)),
                &[],
            );
            None
        }
    }
}

/// Why the service has no model's socket to serve.
#[derive(Debug, thiserror::Error)]
enum Unserved {
    /// systemd handed not exactly one socket of its name: none, where the
    /// service was started without its socket unit.
    #[error(
        "systemd handed it {0} sockets named {name}, and it serves the one its socket unit \
         listens on, binding none itself",
        name = SOCKET_NAME
    )]
    Handed(usize),
    /// The socket could not be made not to wait, or watched.
    #[error("the model's socket systemd handed it cannot be made not to wait or watched")]
    Blocking(#[source] std::io::Error),
}

/// The model's socket of `inherited` -- the descriptors systemd handed in
/// by their names, the one named [`SOCKET_NAME`] --, and the rest of
/// `inherited`, which the file-descriptor store kept.
fn handed(
    inherited: Vec<(String, OwnedFd)>,
) -> Result<(UnixListener, Vec<(String, OwnedFd)>), Unserved> {
    let (mut sockets, rest): (Vec<_>, Vec<_>) = inherited
        .into_iter()
        .partition(|(name, _)| name == SOCKET_NAME);
    match (sockets.pop(), sockets.len()) {
        (Some((_, socket)), 0) => Ok((UnixListener::from(socket), rest)),
        (None, _) => Err(Unserved::Handed(0)),
        (Some(_), others) => Err(Unserved::Handed(others + 1)),
    }
}

/// The accounts' scopes, by the accounts at `passwd`, each uid two of
/// them share said to `journal`: an image without the table's accounts
/// grants them nothing.
fn scopes_at(passwd: &Path, journal: &mut dyn atomos_journal::Journal) -> Scopes {
    let passwd = std::fs::read_to_string(passwd).unwrap_or_default();
    let scopes = Scopes::of(&passwd, ACCOUNTS);
    for (uid, accounts) in scopes.shared() {
        say(
            journal,
            (Priority::Error, &NETWORK_MANAGER_SHARED_UID),
            format!(
                "the accounts {} share uid {uid}: none of them is granted its scope",
                accounts.join(", ")
            ),
            &[],
        );
    }
    scopes
}

/// What the service says where the model's socket cannot be served --
/// systemd handed not the one it serves, or it cannot be made not to wait
/// or watched --, and its exit then: 1.
fn not_served(journal: &mut dyn atomos_journal::Journal, unserved: &Unserved) -> u8 {
    say(
        journal,
        (Priority::Error, &NETWORK_MANAGER_SOCKET_UNBOUND),
        said(unserved),
        &[],
    );
    1
}

/// The service on the machine, on `inherited` -- the descriptors systemd
/// handed in, by their names: first the accounts' scopes, and the model's
/// socket among them ([`SOCKET_NAME`]), which the service serves and never
/// binds itself; then the kernel's announcements and udev's events of the
/// cards heard from before the plan at `places` is read and the first pass
/// made, so that none is missed; the model's socket served ([`served`]);
/// the model a restart kept, of the rest, taken up where it reads, a new
/// lineage begun where none is; the firewall's policy table found loaded
/// before the first write ([`protection`], said at `crit` where it is
/// not), the proof the kernel's writer is made by; and [`run`] on the
/// kernel. 1 where systemd handed not the one model's socket, the kernel
/// or udev's group cannot be reached, the plan read, the socket made not
/// to wait or watched, a lineage drawn, or the policy table is not loaded.
pub fn serve(
    places: Places<'_>,
    (supervisor, keeper): (&mut dyn Supervisor, &mut dyn Keeper),
    inherited: Vec<(String, OwnedFd)>,
    journal: &mut dyn atomos_journal::Journal,
    rounds: Option<u64>,
) -> u8 {
    let scopes = scopes_at(places.passwd, journal);
    let (listener, inherited) = match handed(inherited) {
        Ok(handed) => handed,
        Err(unserved) => return not_served(journal, &unserved),
    };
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
                (Priority::Error, &NETWORK_MANAGER_KERNEL_UNREACHABLE),
                format!("the kernel cannot be reached: {}", said(&error)),
                &[],
            );
            return 1;
        }
    };
    let Some((plan, digest)) = plan_at(places.plan, journal) else {
        return 1;
    };
    let mut server = match served(listener, &places, scopes, digest) {
        Ok(server) => server,
        Err(error) => return not_served(journal, &Unserved::Blocking(error)),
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
    // Last before the first pass, which is the first write: the one
    // writer of links is made by the proof alone.
    let protected = match protection() {
        Ok(protected) => protected,
        Err(unprotected) => {
            say(
                journal,
                (Priority::Critical, &NETWORK_MANAGER_UNPROTECTED),
                said(&unprotected),
                &[],
            );
            return 1;
        }
    };
    let mut kernel = Rtnetlink::new(requests, protected, places.devices, families);
    let mut engines = engines_of(places.engines, &plan, lines, journal);
    let mut transactions = Transactions::new(plan, places.container.exists(), layers);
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
            resolver: &mut resolver::Unbound::machine(),
        },
        journal,
        rounds,
    )
}

/// The model's server as `places` have it: on `listener`, the model's
/// socket systemd handed the service ([`SOCKET_NAME`]), called "the
/// model's socket" and its path in what is said of it, under `scopes`,
/// naming the plan read by `digest`, its file's SHA-256, and reading the
/// image's ruleset under their root.
///
/// # Errors
///
/// Where the socket cannot be made not to wait, or watched.
pub fn served(
    listener: UnixListener,
    places: &Places<'_>,
    scopes: Scopes,
    digest: String,
) -> Result<Server, std::io::Error> {
    let path = listener
        .local_addr()
        .ok()
        .and_then(|address| address.as_pathname().map(|path| path.display().to_string()))
        .unwrap_or_else(|| "with no path".to_owned());
    let socket = format!("the model's socket {path}");
    Ok(Server::listening(listener, &socket, scopes)?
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
                (Priority::Error, &NETWORK_MANAGER_PROFILES_UNREAD),
                format!(
                    "the persons' profiles cannot be read, and none is taken: {}",
                    said(&error)
                ),
                &[],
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
                    (Priority::Warning, crate::journal::profile_refused()),
                    format!("{} is not taken: {}", profile.key().said(), said(&refusal)),
                    &[],
                ),
            },
            Err(error) => say(
                journal,
                (Priority::Warning, crate::journal::profile_refused()),
                format!(
                    "{} is not taken: {}",
                    profile::file_said(std::path::Path::new(&file.file)),
                    said(&error)
                ),
                &[],
            ),
        }
    }
    let mut layer = Layer::new(true, profiles);
    if let Some(number) = layer.take_up(retained, plan) {
        say(
            journal,
            (Priority::Notice, &NETWORK_MANAGER_CHECKPOINT_ROLLED_BACK),
            format!(
                "the checkpoint {number} was open as the service stopped, and is rolled back: \
                 the links are joined as before it, the profiles are as their directory keeps \
                 them"
            ),
            &[],
        );
    }
    layer
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_netlink::route::KernelAddress;
    use atomos_network_plan::Plan;

    use super::{HELD, Placed, Said, WRITES_KEPT};
    use crate::kernel::{Action, Subject};
    use crate::reconciler::{Conflict, Finding, Pass};
    use crate::transaction::{By, Started};
    use crate::wifi::rfkill;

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
        let plan = Plan::default();
        let cause = (Started::Outside, By::Nobody);
        let placed = Placed {
            plan: &plan,
            generation: 1,
            cause: Some(&cause),
        };
        for pass in [&found, &found, &Pass::default(), &Pass::default()] {
            said.pass(pass, (Instant::now(), placed), &mut journal);
        }
        let journal = String::from_utf8(journal).unwrap();
        let words = "the plan names no country: the kernel's regulatory domain, 00, is left as it is \
                     (00 is the world's, the most restrictive)";
        assert_eq!(
            journal
                .matches(&format!("<5>[network-manager-finding] {words}\n"))
                .count(),
            1,
            "{journal}"
        );
        assert_eq!(
            journal
                .matches(&format!(
                    "<5>[network-manager-finding-ended] no longer found: {words}\n"
                ))
                .count(),
            1,
            "{journal}"
        );
    }

    /// A pass that writes `times` the link eth0 up.
    fn eth0_up(times: usize) -> Pass {
        let action = Action::SetUp {
            link: Subject {
                index: 2,
                name: "eth0".to_owned(),
            },
            up: true,
        };
        Pass {
            applied: vec![action; times],
            converged: true,
            ..Pass::default()
        }
    }

    /// A write another takes back forty times is said as it is first made
    /// and, once it held, once with its count -- never forty times; a write
    /// a profile asks again changes the machine's state, and is said.
    ///
    /// Verifies: REQ-NET-851. Technique: scenario. Oracle: specification.
    #[test]
    fn a_write_made_again_and_again_is_said_once_with_its_count() {
        let plan = Plan::default();
        let started = (Started::Start, By::Nobody);
        let outside = (Started::Outside, By::Nobody);
        let profile = (Started::Profile, By::Uid(1000));
        let placed = |cause| Placed {
            plan: &plan,
            generation: 1,
            cause: Some(cause),
        };
        let mut said = Said::default();
        let mut journal = Vec::new();
        let start = Instant::now();
        // Made twice in its first pass: the kernel did not hold it.
        said.pass(&eth0_up(2), (start, placed(&started)), &mut journal);
        // Made again 39 times, a sixtieth of the hold apart.
        let mut last = start;
        for _ in 1..40 {
            last += HELD / 60;
            said.pass(&eth0_up(1), (last, placed(&outside)), &mut journal);
        }
        said.pass(
            &Pass::default(),
            (last + HELD / 2, placed(&outside)),
            &mut journal,
        );
        let counted = String::from_utf8(journal.clone()).unwrap();
        assert_eq!(
            counted, "<6>[network-manager-written] setting eth0 up\n",
            "nothing of a write made again is said before it held"
        );
        said.pass(
            &Pass::default(),
            (last + HELD, placed(&outside)),
            &mut journal,
        );
        said.pass(
            &Pass::default(),
            (last + HELD * 2, placed(&outside)),
            &mut journal,
        );
        said.pass(
            &eth0_up(1),
            (last + HELD * 3, placed(&profile)),
            &mut journal,
        );
        let journal = String::from_utf8(journal).unwrap();
        assert_eq!(
            journal,
            "<6>[network-manager-written] setting eth0 up\n\
             <5>[network-manager-written-again] setting eth0 up: made again 40 times, \
             what it wrote taken back, and held since\n\
             <6>[network-manager-written] setting eth0 up\n"
        );
    }

    /// What started a pass is one word of a closed list, and who, where it
    /// is known, stands in a field of its own: the uid for a request or a
    /// profile, the engine for its verdict -- never a sentence.
    ///
    /// Verifies: REQ-NET-851. Technique: partition. Oracle: specification.
    #[test]
    fn a_pass_s_cause_is_a_word_and_who_started_it_a_field_of_its_own() {
        let plan = Plan::default();
        let uplink = atomos_network_plan::InterfaceName::try_from("uplink".to_owned()).unwrap();
        let placed = Placed {
            plan: &plan,
            generation: 7,
            cause: None,
        };
        let fields = placed.fields(None, None);
        assert_eq!(fields.len(), 1, "the generation alone: {fields:?}");
        for (cause, said) in [
            (
                (Started::Start, By::Nobody),
                vec![("ATOMOS_CAUSE", "start")],
            ),
            (
                (Started::Outside, By::Nobody),
                vec![("ATOMOS_CAUSE", "outside")],
            ),
            (
                (Started::Retry, By::Nobody),
                vec![("ATOMOS_CAUSE", "retry")],
            ),
            (
                (Started::Expiry, By::Nobody),
                vec![("ATOMOS_CAUSE", "expiry")],
            ),
            (
                (Started::Request, By::Uid(1000)),
                vec![("ATOMOS_CAUSE", "request"), ("ATOMOS_UID", "1000")],
            ),
            (
                (Started::Profile, By::Uid(0)),
                vec![("ATOMOS_CAUSE", "profile"), ("ATOMOS_UID", "0")],
            ),
            (
                (Started::Verdict, By::Engine(uplink.clone())),
                vec![("ATOMOS_CAUSE", "verdict"), ("ATOMOS_ENGINE", "uplink")],
            ),
        ] {
            let placed = Placed {
                plan: &plan,
                generation: 7,
                cause: Some(&cause),
            };
            let fields = placed.fields(None, None);
            let fields: Vec<(&str, &str)> = fields
                .iter()
                .map(|(name, value)| (name.word(), value.as_str()))
                .collect();
            let mut expected = vec![("ATOMOS_GENERATION", "7")];
            expected.extend(said);
            assert_eq!(fields, expected, "{cause:?}");
        }
    }

    /// A pass that writes each of `links` up once.
    fn each_up(links: impl Iterator<Item = String>) -> Pass {
        Pass {
            applied: links
                .map(|name| Action::SetUp {
                    link: Subject { index: 2, name },
                    up: true,
                })
                .collect(),
            converged: true,
            ..Pass::default()
        }
    }

    /// What is held of what was written is bounded: at [`WRITES_KEPT`]
    /// writes it begins again, and a write it no longer holds is said as a
    /// first, though the kernel's change started its pass.
    ///
    /// Verifies: REQ-NET-851. Technique: boundary. Oracle: specification.
    #[test]
    fn what_was_written_is_held_so_far_and_then_begun_again() {
        let plan = Plan::default();
        let started = (Started::Start, By::Nobody);
        let outside = (Started::Outside, By::Nobody);
        let placed = |cause| Placed {
            plan: &plan,
            generation: 1,
            cause: Some(cause),
        };
        let mut said = Said::default();
        let mut journal = Vec::new();
        let now = Instant::now();
        let first = each_up((0..WRITES_KEPT - 1).map(|link| format!("a{link}")));
        said.pass(&first, (now, placed(&started)), &mut journal);
        let again = each_up(["a0".to_owned()].into_iter());
        let firsts = |journal: &[u8]| {
            String::from_utf8(journal.to_vec())
                .unwrap()
                .matches("<6>[network-manager-written] setting a0 up\n")
                .count()
        };
        // Held still: made again, it is counted.
        said.pass(&again, (now, placed(&outside)), &mut journal);
        assert_eq!(firsts(&journal), 1);
        // The last it holds, and one past it, which begins it again: a0 is
        // a first again.
        said.pass(&eth0_up(1), (now, placed(&outside)), &mut journal);
        said.pass(
            &each_up(["b".to_owned()].into_iter()),
            (now, placed(&outside)),
            &mut journal,
        );
        said.pass(&again, (now, placed(&outside)), &mut journal);
        assert_eq!(firsts(&journal), 2);
    }

    /// A conflict on no link, and a radio's finding, are said with no
    /// link, at `warning`.
    ///
    /// Verifies: REQ-NET-851. Technique: partition. Oracle: specification.
    #[test]
    fn a_conflict_and_a_finding_of_no_link_are_said_at_warning() {
        let plan = Plan::default();
        let cause = (Started::Start, By::Nobody);
        let placed = Placed {
            plan: &plan,
            generation: 1,
            cause: Some(&cause),
        };
        let pass = Pass {
            conflicts: vec![Conflict::Duplicate(KernelAddress {
                link: 2,
                local: "192.0.2.1/24".parse().unwrap(),
                protocol: 0,
                failed: true,
            })],
            findings: vec![Finding::Radios {
                kind: rfkill::Kind::All,
                blocked: true,
            }],
            ..Pass::default()
        };
        let mut said = Said::default();
        let mut journal = Vec::new();
        said.pass(&pass, (Instant::now(), placed), &mut journal);
        let journal = String::from_utf8(journal).unwrap();
        let lines: Vec<&str> = journal.lines().collect();
        assert_eq!(lines.len(), 2, "{journal}");
        assert!(
            lines[0].starts_with("<4>[network-manager-conflict] "),
            "{journal}"
        );
        assert!(
            lines[1].starts_with("<4>[network-manager-finding] "),
            "{journal}"
        );
    }
}
