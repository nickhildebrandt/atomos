// SPDX-License-Identifier: Apache-2.0

//! `atomos-lease-names <network>...`: the service that names the leases of
//! the networks it is given (decision 0076), for ever, as its unit runs it.
//!
//! Each round takes in what the [`Source`] changed, reads each network's
//! file of names, names the leases ([`policy::named`]), says each refusal
//! not said before, tells the resolver what changed ([`sink::tell`]) and
//! keeps what it told ([`told`]); then it waits until the source has more,
//! the first lease served ends, or systemd says a word:
//!
//! - `SIGHUP`, its reload (`Type=notify-reload`): the resolver read its
//!   configuration again and forgot what it was told. It says
//!   `RELOADING=1`, tells the resolver everything, and says `READY=1` --
//!   systemd runs the reload once the resolver's own is done, and waits for
//!   the names told before it counts the reload done;
//! - `SIGTERM`: it ends, 0.
//!
//! It is ready (`READY=1`) once the resolver was told every name the first
//! time. A resolver that does not take what it is told, and a source that
//! can no longer be followed, end it with 1 -- systemd starts it again
//! after a wait that grows: its unit is ordered after the resolver's, so a
//! resolver not answering is not waited out here.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_error::said;
use atomos_event_loop::{EventLoop, Generic, PostAction};
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::lease_names::{
    LEASE_NAME_REFUSED, LEASE_NAMES_ANSWERED, LEASE_NAMES_NETWORK_UNREAD, LEASE_NAMES_NOT_ASKED,
    LEASE_NAMES_NOT_FOLLOWED, LEASE_NAMES_NOT_KEPT, LEASE_NAMES_RESOLVER_NOT_TOLD,
    LEASE_NAMES_TOLD_FORGOTTEN,
};
use atomos_journal::message::{PEER_ADDRESS, PEER_HARDWARE_ADDRESS};
use atomos_journal::notify::{Supervisor, Watch};
use atomos_journal::{Journal, Priority};
use atomos_lease_names_definition::{self as names, Names};
use atomos_syscall_process::process::Signal;
use atomos_syscall_process::replacement::{self, Attributes, Existing};

use crate::policy::{self, Named, Refusal};
use crate::sink::{self, Resolver, Unbound};
use crate::source::kea::Kea;
use crate::source::{Served, Source};
use crate::told;

/// The field a refusal's name is in.
const NAME: FieldName = FieldName::new("ATOMOS_LEASE_NAME");

/// The field why is in.
const REASON: FieldName = FieldName::new("ATOMOS_REASON");

/// Where the program finds what it reads and keeps what it told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// The networks' files of names ([`names::DIRECTORY`]).
    pub names: PathBuf,
    /// Kea's state directory, where each network's Kea keeps its leases.
    pub kea: PathBuf,
    /// Its own state directory, which systemd makes and names
    /// (`STATE_DIRECTORY`).
    pub state: PathBuf,
    /// The resolver's control socket.
    pub socket: PathBuf,
}

impl Context {
    /// As the machine lays it out, its state directory where its unit names
    /// it: none where it names none.
    #[must_use]
    pub fn of_the_machine() -> Option<Self> {
        Some(Self {
            names: PathBuf::from(names::DIRECTORY),
            kea: PathBuf::from(atomos_ingress_definition::leases::STATE),
            state: PathBuf::from(std::env::var_os("STATE_DIRECTORY")?),
            socket: PathBuf::from(atomos_unbound_control::SOCKET),
        })
    }
}

/// What woke a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Woken {
    /// The source may have changes, or a lease served ended by its time.
    Leases,
    /// `SIGHUP`: the resolver forgot what it was told.
    Reload,
    /// `SIGTERM`: the end.
    Stop,
}

/// What a round waits on: the source's descriptor and systemd's signals,
/// or a test's script.
pub trait Wait {
    /// Back once `source` may have changes, `longest` has passed where
    /// there is one, or a signal came -- what woke it.
    ///
    /// # Errors
    ///
    /// Where the waiting itself failed.
    fn wait(
        &mut self,
        source: &dyn Source,
        longest: Option<Duration>,
    ) -> Result<Woken, std::io::Error>;
}

/// systemd's two words, `SIGHUP` and `SIGTERM`, taken by the loop's one
/// source of signals and waited for in its loop beside the source's
/// descriptor (decision 0149): blocked in the calling thread and so in
/// every thread it starts after -- the program makes this before it starts
/// any -- and read from the moment they come.
#[derive(Debug)]
pub struct Signals {
    waiting: EventLoop<Woken>,
}

impl Signals {
    /// `signals` -- systemd's two, or none for a test's rounds -- blocked,
    /// and a loop they are waited for in.
    ///
    /// # Errors
    ///
    /// What the loop answered: the kernel's refusal, or another thread
    /// already running where `signals` is not empty.
    pub fn blocked(signals: &[Signal]) -> Result<Self, std::io::Error> {
        let waiting = EventLoop::new().map_err(std::io::Error::other)?;
        let signals = atomos_event_loop::Signals::new(signals).map_err(std::io::Error::other)?;
        waiting
            .handle()
            .insert_source(signals, |signal, woken: &mut Woken| {
                // A stop before a reload, where both are pending.
                *woken = match (*woken, signal) {
                    (_, Signal::TERM) | (Woken::Stop, _) => Woken::Stop,
                    _ => Woken::Reload,
                };
            })
            .map_err(std::io::Error::other)?;
        Ok(Self { waiting })
    }
}

impl Wait for Signals {
    fn wait(
        &mut self,
        source: &dyn Source,
        longest: Option<Duration>,
    ) -> Result<Woken, std::io::Error> {
        // The source's descriptor watched for this wait alone, by a copy
        // the loop holds and drops after it.
        let watched = self
            .waiting
            .handle()
            .insert_source(
                Generic::<OwnedFd, std::io::Error>::new(source.descriptor().try_clone_to_owned()?),
                |_, _: &mut Woken| Ok(PostAction::Continue),
            )
            .map_err(std::io::Error::other)?;
        let mut woken = Woken::Leases;
        let dispatched = self.waiting.dispatch(longest, &mut woken);
        self.waiting
            .handle()
            .remove(watched)
            .map_err(std::io::Error::other)?;
        dispatched.map_err(std::io::Error::other)?;
        Ok(woken)
    }
}

/// What the program works with: where the leases come from, what tells
/// it, systemd, and what a round waits on.
pub type Parts<'a> = (
    &'a mut dyn Source,
    &'a mut dyn Resolver,
    &'a mut dyn Supervisor,
    &'a mut dyn Wait,
);

/// What the program told the resolver before, as `kept` holds it: nothing
/// where no file is kept, and nothing, said, where the file is unread.
fn told_before(kept: &Path, journal: &mut dyn Journal) -> Named {
    match std::fs::read_to_string(kept) {
        Ok(text) => told::read(&text).unwrap_or_else(|error| {
            journal.say(
                Priority::Warning,
                &LEASE_NAMES_TOLD_FORGOTTEN,
                format_args!(
                    "what it told before, {}, is taken for nothing: {}",
                    kept.display(),
                    said(&error)
                ),
            );
            Named::default()
        }),
        Err(_) => Named::default(),
    }
}

/// The leases of `networks` named, round after round, until `SIGTERM` (0),
/// or until the source or the resolver fails (1) -- or for `rounds`, a
/// test's.
pub fn run(
    context: &Context,
    networks: &[String],
    (source, resolver, supervisor, wait): Parts<'_>,
    journal: &mut dyn Journal,
    rounds: Option<u64>,
) -> u8 {
    let kept = context.state.join(told::FILE);
    let mut told = told_before(&kept, journal);
    // What the resolver may hold of the program's: what it was told, or
    // nothing, where it started anew. Told whole at the first round.
    let mut answered = sink::records(&told);
    let mut whole = true;
    let mut ready = false;
    let mut served = Served::default();
    let mut unread: BTreeMap<String, String> = BTreeMap::new();
    let mut round = 0_u64;
    // Alive at each half of its watchdog's time, told by the loop: each
    // wait ends by the next beat (D-20261224-1434-20).
    let mut watch = Watch::of(&*supervisor, std::time::Instant::now());
    loop {
        watch.alive(supervisor, std::time::Instant::now());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        match source.changes(now) {
            Ok(changes) => served.apply(changes),
            Err(error) => {
                not_followed(
                    journal,
                    format_args!("the leases can no longer be followed: {}", said(&error)),
                );
                return 1;
            }
        }
        let networks = read(context, networks, &mut unread, journal);
        let named = policy::named(&networks, served.leases.values(), &told.holders);
        for refusal in named.refusals.difference(&told.refusals) {
            refused(journal, refusal);
        }
        let wanted = sink::records(&named);
        if let Err(error) = sink::tell(resolver, &answered, &wanted, whole) {
            journal.say(
                Priority::Error,
                &LEASE_NAMES_RESOLVER_NOT_TOLD,
                said(&error),
            );
            return 1;
        }
        answered = wanted;
        whole = false;
        if named != told {
            if let Err(error) = kept_as(&kept, &told::written(&named)) {
                journal.say(
                    Priority::Warning,
                    &LEASE_NAMES_NOT_KEPT,
                    format_args!(
                        "what it told is not kept in {}, and is forgotten at its next start: {}",
                        kept.display(),
                        said(&error)
                    ),
                );
            }
            told = named;
        }
        if !ready {
            journal.say(
                Priority::Info,
                &LEASE_NAMES_ANSWERED,
                format_args!(
                    "the resolver answers the {} names of the leases",
                    told.holders.len()
                ),
            );
            ready = true;
        }
        supervisor.tell("READY=1");
        round += 1;
        if rounds.is_some_and(|rounds| round >= rounds) {
            return 0;
        }
        let due = source
            .due()
            .map(|due| Duration::from_secs(due.saturating_sub(now)));
        let at = std::time::Instant::now();
        let beat = watch
            .until(supervisor, at, None)
            .map(|until| until.saturating_duration_since(at));
        let longest = match (due, beat) {
            (Some(due), Some(beat)) => Some(due.min(beat)),
            (due, beat) => due.or(beat),
        };
        match wait.wait(&*source, longest) {
            Ok(Woken::Leases) => {}
            Ok(Woken::Reload) => {
                supervisor.tell(&reloading());
                whole = true;
            }
            Ok(Woken::Stop) => return 0,
            Err(error) => {
                not_followed(
                    journal,
                    format_args!("the leases cannot be waited for: {}", said(&error)),
                );
                return 1;
            }
        }
    }
}

/// Says to `journal` that the service was asked wrongly, `text` saying
/// how: an error, said from here alone (C-WARNINGS-2).
#[track_caller]
pub fn not_asked(journal: &mut dyn Journal, text: impl std::fmt::Display) {
    journal.say(Priority::Error, &LEASE_NAMES_NOT_ASKED, text);
}

/// Says to `journal` that the leases cannot be followed, `text` saying
/// why: an error, said from here alone (C-WARNINGS-2).
#[track_caller]
fn not_followed(journal: &mut dyn Journal, text: impl std::fmt::Display) {
    journal.say(Priority::Error, &LEASE_NAMES_NOT_FOLLOWED, text);
}

/// What systemd is told as a reload begins: `RELOADING=1`, and the
/// monotonic clock's time, by which it tells this reload from an earlier
/// one's (`sd_notify(3)`, `Type=notify-reload`).
fn reloading() -> String {
    let now = atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Monotonic).map_or(
        0,
        |now| {
            u64::try_from(now.tv_sec).unwrap_or(0) * 1_000_000
                + u64::try_from(now.tv_nsec).unwrap_or(0) / 1_000
        },
    );
    format!("RELOADING=1\nMONOTONIC_USEC={now}")
}

/// Each network of `networks`' file of names in `context`, read; one that
/// does not read is said once for as long as it does not, with why, in
/// `unread`, and names no lease.
fn read(
    context: &Context,
    networks: &[String],
    unread: &mut BTreeMap<String, String>,
    journal: &mut dyn Journal,
) -> Vec<Names> {
    let mut out = Vec::new();
    for network in networks {
        let file = names::file(&context.names, network);
        let read = std::fs::read_to_string(&file)
            .map_err(|error| said(&error))
            .and_then(|text| names::read(&text).map_err(|error| said(&error)));
        match read {
            Ok(names) => {
                unread.remove(network);
                out.push(names);
            }
            Err(why) => {
                if unread.get(network) != Some(&why) {
                    journal.say(
                        Priority::Error,
                        &LEASE_NAMES_NETWORK_UNREAD,
                        format_args!(
                            "the leases on {network} are named nothing: {} does not read: {why}",
                            file.display()
                        ),
                    );
                    unread.insert(network.clone(), why);
                }
            }
        }
    }
    out
}

/// `refusal` said, at warning, as the catalogue's message: the client's
/// name, hardware address and address in their fields alone, each a datum
/// of a person's -- the addresses as every program names a device on a
/// network the machine is on ([`PEER_HARDWARE_ADDRESS`], [`PEER_ADDRESS`])
/// --, the text
/// naming the refusal's kind and nothing of the client, as a record's text
/// never names what its fields carry of a person (coretech-r48 L-10).
fn refused(journal: &mut dyn Journal, refusal: &Refusal) {
    let name = refusal.name.to_string();
    let hardware = refusal.hardware.as_ref().map_or_else(
        || "-".to_owned(),
        atomos_ingress_definition::leases::written,
    );
    let address = refusal.address.to_string();
    let text = format!(
        "refused a lease the name its client asked for: {}",
        refusal.reason.said()
    );
    let fields = [
        Field::new(NAME, &Personal(name.as_str())),
        Field::new(PEER_HARDWARE_ADDRESS, &Personal(hardware.as_str())),
        Field::new(PEER_ADDRESS, &Personal(address.as_str())),
        Field::new(REASON, &Technical(refusal.reason.word())),
    ];
    journal.record(&Entry::new(Priority::Warning, &LEASE_NAME_REFUSED, &text).with(&fields));
}

/// `text` kept as `place`, the service's own: replaced the one way (§5d
/// rule 52), written beside it, synced and named over it, so that a reader
/// finds the whole of the old or of the new.
fn kept_as(place: &Path, text: &str) -> Result<(), std::io::Error> {
    replacement::replace(
        place,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
}

/// `atomos-lease-names <network>...` in `context`: [`run`] on the networks
/// `words` names, its leases from each network's Kea's files ([`Kea`]),
/// told to Unbound at its control socket, woken by systemd's signals and
/// telling it how it is -- for ever, or for a test's `rounds`. 2 where it
/// was asked wrongly, 1 where it cannot watch or wait.
pub fn serve(
    words: &[String],
    context: &Context,
    journal: &mut dyn Journal,
    rounds: Option<u64>,
) -> u8 {
    let mut networks: Vec<String> = Vec::new();
    for word in words {
        if !network(word) || networks.contains(word) {
            not_asked(
                journal,
                format_args!(
                    "{word:?} is no network to name the leases of, or one named twice: {USAGE}"
                ),
            );
            return 2;
        }
        networks.push(word.clone());
    }
    if networks.is_empty() {
        not_asked(journal, USAGE);
        return 2;
    }
    // A test's rounds run beside the harness's threads, and no signal of
    // systemd's comes to them: they wait for none.
    let signals: &[Signal] = if rounds.is_some() {
        &[]
    } else {
        &[Signal::HUP, Signal::TERM]
    };
    let waited = Signals::blocked(signals)
        .and_then(|signals| Kea::on(&context.kea, &networks).map(|source| (signals, source)));
    let (mut signals, mut source) = match waited {
        Ok(both) => both,
        Err(error) => {
            not_followed(
                journal,
                format_args!(
                    "Kea's leases in {} and systemd's signals cannot be waited for: {}",
                    context.kea.display(),
                    said(&error)
                ),
            );
            return 1;
        }
    };
    run(
        context,
        &networks,
        (
            &mut source,
            &mut Unbound {
                socket: context.socket.clone(),
            },
            &mut atomos_journal::notify::Systemd::of_the_process(),
            &mut signals,
        ),
        journal,
        rounds,
    )
}

/// How the program is started.
pub const USAGE: &str = "usage: atomos-lease-names <network>...";

/// Whether `network` is a network's name the program takes: what the
/// check step lets a network be called, an interface's name.
#[must_use]
pub fn network(network: &str) -> bool {
    !network.is_empty()
        && network.len() <= 15
        && network
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[cfg(test)]
mod tests;
