// SPDX-License-Identifier: Apache-2.0

//! One run of the program: `atomos-feeds fetch`, the fetcher, which its
//! unit starts at boot and its timer every quarter of an hour (decision
//! 0089); `atomos-feeds load`, the firewall's loader, and `atomos-feeds
//! settle`, what follows its transaction once `nft` committed it
//! ([`crate::loading`], [`crate::settling`], decision 0092); and
//! `atomos-feeds reload <zone>...`, the resolver's loader, which tells
//! Unbound to read each zone again ([`crate::reloading`]).
//!
//! A fetch asks every feed the settings name whether it changed -- each no
//! sooner than its [`Feed::interval`] after it last answered -- and reads,
//! checks and keeps it, each apart from the others: a feed that fails keeps
//! its last good version, and the rest go on. Where a zone changed, the
//! versions' zone ([`crate::zone::VERSIONS`]) is written again, then the
//! request [`CHANGED`] for the resolver's loader, which tells the resolver
//! to read the zones again; where a list changed, the request [`LISTED`]
//! for the firewall's. Until a feed's first version is kept, the resolver
//! has no file for its zone, says so once, and refuses nothing by it --
//! Unbound 1.26 starts on a zone file that is not there -- and the
//! firewall's set of it is empty.
//!
//! A request is a file in [`REQUESTS`], and a loader's path unit starts it
//! for as long as the file is there (`PathExists=`); the loader's first
//! step, `atomos-feeds take <request>`, removes it before anything is read.
//! So a request made while the loader runs is there once it ended, and
//! systemd, which checks a path unit's paths again as the unit it starts
//! ends, starts it again: none is lost. A path unit that started its unit
//! when a file was written (`PathChanged=`) watches nothing while that unit
//! runs, and a list the fetcher wrote while the firewall's loader read the
//! one before -- at boot, where Debian's firewall starts it -- stayed
//! unloaded until the next list (stage 3 at d03b39fa).
//!
//! Each version kept refuses the feed's canary beside what it lists
//! ([`Feed::canary`]). The project's own collection is read page by page
//! ([`crate::stix`]): its names, addresses and networks written as
//! atomos's own zone, its IPv4 addresses and networks as a list of networks
//! for the firewall, and every object of it not taken said with its reason
//! and its id. A feed of addresses is written as atomos's own zone,
//! and as a list of networks for the firewall; a provider's own zone is
//! kept as it was published and included by one of atomos's
//! ([`zone::including`]); a feed of networks as its list alone; DB-IP's
//! database of countries as its table of IPv4 ranges.
//!
//! What it says goes to the journal, a line with its priority on standard
//! error (§5d rule 27): each feed's count at `info`; each failure at
//! `warning` while the version kept is believed, and at `error` once it is
//! not -- past [`Feed::oldest`], when it is withdrawn and the zone refuses
//! its canary alone -- or where none is kept. A feed that could not be
//! fetched is the world's state, not the machine's fault: the run still
//! exits 0, as a unit that failed would hold the boot back from being
//! counted good and a new version of the machine would fall back for an
//! outage at abuse.ch. It exits 2 where it was asked for anything but a
//! fetch, a load, a settling or a reload of zones it can name, its settings
//! do not read, or the resolver or the firewall could not be told of a
//! changed zone or list.
//!
//! Each run resolves the names the machine never refuses, and keeps what
//! they resolve to ([`kept::RESOLVED`]) for the firewall's loader: an
//! address the machine needs is never dropped, whatever a feed lists.
//!
//! A publisher that could not be reached at all -- its name unresolved, its
//! server not connected to: the state of the way to it, as a boot whose
//! network comes up late has it -- is asked again soon: the run exits
//! [`RETRY`], and its unit starts it again after one, two, four and eight
//! minutes. Such a run asks only the feeds whose publishers it could not
//! reach, so that a publisher that answered is not asked again within
//! minutes. Each feed's count of runs in a row is kept
//! ([`kept::unreached`]); past [`RETRIES`], the run ends well, and the
//! feed is asked with the others every quarter of an hour, until its
//! publisher answers and the count is forgotten. A retry costs a publisher
//! nothing, since nothing reached it; and a unit waiting to start again is
//! activating, never failed -- up once executed, it holds no boot back and
//! fails no start.

use std::ffi::OsString;
use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cryptography::tls::revocation::Checked;
use atomos_dns::name::Name;
use atomos_journal::Priority;
use atomos_secret::SecretString;

use crate::collection;
use crate::countries::{self, Country};
use crate::feed::{self, Feed, Format};
use crate::fetch::{self, Answer};
use crate::kept::{self, Changes, Kept, Version};
use crate::networks::{self, Network};
use crate::settings::{self, CREDENTIAL, Needed, Settings};
use crate::stix;
use crate::zone::{self, Action, Trigger};
use crate::{addresses, rpz};

mod collected;

/// The exit status of a run that asks to be started again soon: a publisher
/// it could not reach (`EX_TEMPFAIL` of sysexits.h, "a temporary failure;
/// the user is invited to retry"). The unit starts it again on this status
/// alone, never on a failure of its own.
pub const RETRY: u8 = 75;

/// How many times in a row a feed whose publisher could not be reached is
/// asked again soon, before the quarter-hourly fetch alone asks it: after
/// one, two, four and eight minutes, a quarter of an hour in all -- the
/// cadence's own interval.
pub const RETRIES: u32 = 4;

/// The wait before the first retry, as systemd writes a time span.
pub const FIRST_RETRY: &str = "1min";

/// The wait before the last, [`FIRST_RETRY`] doubled at each retry.
pub const LAST_RETRY: &str = "8min";

/// A feed's addresses at a moment, with the key in each: [`Feed::urls`] on
/// a machine.
pub type Locating = Box<dyn Fn(Feed, &str, u64) -> Vec<String>>;

/// The addresses a name resolves to, none where it does not: the machine's
/// own resolver, on a machine.
pub type Resolving = Box<dyn Fn(&str) -> Vec<IpAddr>>;

/// The state directory systemd makes for the fetcher, where it keeps every
/// feed's last good version.
pub const DIRECTORY: &str = "/var/lib/atomos-feeds";

/// The runtime directory systemd makes for the fetcher, kept until the
/// machine stops, where it leaves a request for each loader: its own, and
/// its group's, whom each loader is in, to take a request away.
pub const REQUESTS: &str = "/run/atomos-feeds";

/// The request the fetcher leaves once a run changed a zone, which starts
/// the resolver's loader.
pub const CHANGED: &str = "changed";

/// The request the fetcher leaves once a run changed a list, which starts
/// the firewall's loader.
pub const LISTED: &str = "listed";

/// Where the firewall's loader writes the transaction that fills its sets,
/// in the runtime directory systemd makes for it, which `nft` then reads.
pub const TRANSACTION: &str = "/run/atomos-feeds-sets/sets.nft";

/// The firewall's loader's unit, whose runtime directory keeps what each
/// set holds as its record ([`METRICS`]) until the machine stops.
pub const SETS: &str = "atomos-feeds-sets";

/// Where the settling puts what each set holds ([`crate::loading::metrics`]),
/// as the record of the families the sets' provider answers
/// ([`atomos_metrics::record`]): once `nft` committed them.
pub const METRICS: &str = "/run/atomos-feeds-sets/metrics";

/// The interface the sets' families are under, and its socket's name in
/// `/run/systemd/report/` ([`atomos_metrics::socket`]): `atomos-feeds
/// metrics` answers there, which `atomos-node` reads and ships (roadmap
/// M7.2).
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("FeedsSets");

/// What becomes of the connections the kernel tracks to and from the
/// networks of the firewall's sets: on a machine, those forgotten
/// ([`crate::conntrack::forget`]); in a test, what the test stands in for.
pub type Forgetting = Box<dyn Fn(&[Network]) -> std::io::Result<usize>>;

/// What a run is given beside its arguments: on a machine, the places of the
/// settings, the state and the credentials, the HTTPS client, the moment,
/// each feed's address and the machine's resolver; in a test, what the test
/// stands in for.
pub struct Context {
    /// The settings the build wrote.
    pub settings: PathBuf,
    /// Where every feed's last good version is kept.
    pub directory: PathBuf,
    /// Where the fetcher leaves its requests to the loaders.
    pub requests: PathBuf,
    /// Where systemd put the unit's credentials, if it did.
    pub credentials: Option<PathBuf>,
    /// Where the firewall's loader writes its transaction.
    pub transaction: PathBuf,
    /// Where it says what each set holds, once committed.
    pub metrics: PathBuf,
    /// Where the image's floors are.
    pub floor: PathBuf,
    /// The resolver's control socket, which the resolver's loader tells it
    /// over.
    pub control: PathBuf,
    /// The connections tracked to and from networks, forgotten.
    pub forgetting: Forgetting,
    /// What the feeds are fetched with: a client of the fetcher's policy
    /// ([`atomos_http_agent::policy::FEEDS`]).
    pub client: atomos_https::Client,
    /// Now, in seconds since 1970.
    pub now: u64,
    /// A feed's address, with the key in it.
    pub url: Locating,
    /// The addresses a name the machine never refuses resolves to.
    pub resolving: Resolving,
    /// What a run for a program's data is given ([`crate::data::run`]).
    pub data: crate::data::run::Context,
}

impl std::fmt::Debug for Context {
    /// The places, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Context")
            .field("settings", &self.settings)
            .field("directory", &self.directory)
            .field("requests", &self.requests)
            .field("credentials", &self.credentials)
            .field("transaction", &self.transaction)
            .field("metrics", &self.metrics)
            .field("floor", &self.floor)
            .field("control", &self.control)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// The context on a machine: its settings and state, the credentials
    /// systemd names in `$CREDENTIALS_DIRECTORY`, the machine's client --
    /// each publisher's chain judged as `checked` says: the machine's
    /// revocation source, made once in the program's `main` -- and
    /// resolver, and now.
    #[must_use]
    pub fn of_the_machine(checked: Checked) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        Self {
            settings: PathBuf::from(settings::FILE),
            directory: PathBuf::from(DIRECTORY),
            requests: PathBuf::from(REQUESTS),
            credentials: atomos_secret::credential::directory(),
            transaction: PathBuf::from(TRANSACTION),
            metrics: PathBuf::from(METRICS),
            floor: PathBuf::from(crate::floor::DIRECTORY),
            control: PathBuf::from(atomos_unbound_control::SOCKET),
            forgetting: Box::new(crate::conntrack::forget),
            client: atomos_https::Client::new(atomos_http_agent::policy::FEEDS, checked.clone()),
            now,
            url: Box::new(Feed::urls),
            resolving: Box::new(resolved),
            data: crate::data::run::Context::of_the_machine(now, checked),
        }
    }
}

/// How long the machine's resolver may take to say where a name the
/// machine never refuses is, asked again where its failure is temporary:
/// four of the C library's waits of five seconds for a lost question
/// (resolv.conf(5)'s `timeout`). A run that waited longer would hold back
/// every feed behind one name.
const LOOKED_UP_WITHIN: Duration = Duration::from_secs(20);

/// The addresses `name` resolves to through the machine's resolver
/// ([`atomos_https::socket_addresses`]), none where it does not, or not
/// within [`LOOKED_UP_WITHIN`].
fn resolved(name: &str) -> Vec<IpAddr> {
    atomos_https::socket_addresses(name, 0, Some(LOOKED_UP_WITHIN)).map_or_else(
        |_| Vec::new(),
        |found| found.into_iter().map(|socket| socket.ip()).collect(),
    )
}

/// Why a feed's version was not kept.
#[derive(Debug, thiserror::Error)]
enum Failure {
    /// abuse.ch's key could not be read.
    #[error("abuse.ch's key, the credential {CREDENTIAL}, could not be read")]
    Key(#[source] atomos_secret::credential::Error),
    /// abuse.ch's key is none it issues.
    #[error("abuse.ch's key, the credential {CREDENTIAL}")]
    NoKey(#[from] feed::NoKey),
    /// The version could not be fetched.
    #[error(transparent)]
    Fetch(#[from] fetch::Error),
    /// A provider's zone that does not read.
    #[error("what was fetched is no response policy zone of blocked names")]
    Zone(#[from] rpz::Error),
    /// A list of addresses that does not read.
    #[error("what was fetched is no list of addresses")]
    Addresses(#[from] addresses::Error),
    /// A list of networks that does not read.
    #[error("what was fetched is no list of networks")]
    Networks(#[from] networks::Error),
    /// A database of countries that does not read.
    #[error("what was fetched is no database of countries")]
    Countries(#[from] countries::Error),
    /// A database of countries that lost one a service is narrowed to: a
    /// set of countries then holds nothing of it.
    #[error("what was fetched locates no range in {country}, which a service is narrowed to")]
    Lost {
        /// The country.
        country: Country,
    },
    /// Nothing at the feed's address.
    #[error("there is nothing at {address} (404)")]
    Absent {
        /// The address, as a line may say it.
        address: String,
    },
    /// A version that read, and is refused.
    #[error("what was fetched is refused")]
    Refused(#[from] kept::Refusal),
    /// The collection's credentials could not be read.
    #[error(
        "the collection's credentials, the credential {}, could not be read",
        collection::CREDENTIAL
    )]
    Credentials(#[source] atomos_secret::credential::Error),
    /// The collection's credentials are none HTTP Basic sends.
    #[error(
        "the collection's credentials, the credential {}",
        collection::CREDENTIAL
    )]
    NoCredentials(#[from] collection::NoCredentials),
    /// The collection fetched, and its URL not in the settings.
    #[error("the settings name the collection, and not its URL")]
    Unlocated,
    /// A page of the collection that is no envelope.
    #[error("page {pages} of the collection")]
    Page {
        /// How many pages were fetched, this one among them.
        pages: usize,
        /// Why.
        #[source]
        source: stix::Error,
    },
    /// A page that says more is to be had, and not how it is asked.
    #[error(
        "page {pages} of the collection says it has more, and names neither a `next` nor a \
         moment after its last object, other than the page before's, to ask it by"
    )]
    Unpaged {
        /// How many pages were fetched.
        pages: usize,
    },
    /// More pages than a collection is ever asked in.
    #[error(
        "the collection still says it has more after {} pages, the most it is asked in",
        collection::MOST_PAGES
    )]
    Endless,
    /// Pages that take longer together than one version may.
    #[error(
        "the collection's pages took longer than the {} seconds one version may",
        fetch::WHOLE.as_secs()
    )]
    Slow,
    /// Pages that weigh more together than a version may.
    #[error(
        "the collection's pages weigh more than the {} bytes a version may",
        feed::HEAVIEST
    )]
    Heavy,
    /// What is kept could not be read or written.
    #[error("the version kept")]
    Kept(#[source] std::io::Error),
}

/// What became of a feed whose publisher was asked.
enum Outcome {
    /// A new version, kept: how many entries, and what changed.
    Kept(usize, Changes),
    /// The version kept, said unchanged: how many entries.
    Unchanged(usize),
    /// The publisher asks to be left alone until this moment.
    Waiting(u64),
}

/// The program's run with `arguments`, its first the name it was started
/// under, in `context`, saying what it does to `journal`: its exit status.
pub fn run(
    arguments: impl IntoIterator<Item = OsString>,
    context: &Context,
    (input, output): (&mut dyn BufRead, &mut dyn Write),
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let rest: Vec<OsString> = arguments.into_iter().skip(1).collect();
    let run = command(&rest);
    let Some(run) = run else {
        say(
            journal,
            Priority::Error,
            format_args!(
                "asked {rest:?}: atomos-feeds is started as `fetch`, `load`, `settle`, `metrics`, \
                 `take {CHANGED}`, `take {LISTED}`, `reload` and the zones it names, or `data` and \
                 the program it fetches for, by its units"
            ),
        );
        return 2;
    };
    // A request is taken before anything is read, and needs no settings;
    // nor does telling the resolver the zones its unit names; what the sets
    // hold is read from where the settling put it.
    match run {
        Command::Take(request) => return taken(&context.requests.join(request), journal),
        Command::Reload(zones) => return crate::reloading::run(&zones, context, journal),
        Command::Metrics => return crate::loading::provided(context, (input, output), journal),
        Command::Data(words) => return crate::data::run::run(&words, &context.data, journal),
        Command::Fetch | Command::Load | Command::Settle => {}
    }
    let Some(settings) = settings_of(context, journal) else {
        return 2;
    };
    match run {
        Command::Load => return crate::loading::run(&settings, context, journal),
        Command::Settle => return crate::settling::run(&settings, context, journal),
        Command::Fetch
        | Command::Take(_)
        | Command::Reload(_)
        | Command::Metrics
        | Command::Data(_) => {}
    }
    let (needed, resolved) = needed(&settings, context, journal);
    let mut changes = Changes::default();
    if !settings.blocked.is_empty() {
        changes.list |= kept_resolved(&resolved, context, journal);
    }
    // A run while a publisher is retried asks it alone: one that answered
    // a minute ago is not asked again.
    let retried: Vec<Feed> = settings
        .feeds
        .iter()
        .copied()
        .filter(|feed| (1..=RETRIES).contains(&kept::unreached(&context.directory, *feed)))
        .collect();
    let asking = if retried.is_empty() {
        &settings.feeds
    } else {
        &retried
    };
    let mut again = false;
    for &feed in asking {
        let asked = asked(feed, &settings, &needed, context, journal);
        changes.zone |= asked.changes.zone;
        changes.list |= asked.changes.list;
        again |= asked.again;
    }
    if changes.list
        && let Err(error) = kept::replaced(
            &context.requests.join(LISTED),
            format!("{}\n", context.now).as_bytes(),
        )
    {
        say(
            journal,
            Priority::Error,
            format_args!(
                "a list changed, and the firewall could not be told to load it again: {}",
                atomos_error::said(&error)
            ),
        );
        return 2;
    }
    if changes.zone
        && let Err(error) = kept::replaced(
            &context.directory.join(kept::VERSIONS),
            versions(&settings, &context.directory).as_bytes(),
        )
        .and_then(|()| {
            kept::replaced(
                &context.requests.join(CHANGED),
                format!("{}\n", context.now).as_bytes(),
            )
        })
    {
        say(
            journal,
            Priority::Error,
            format_args!(
                "a zone changed, and the resolver could not be told to read it again: {error}"
            ),
        );
        return 2;
    }
    if again { RETRY } else { 0 }
}

/// The settings the build wrote, as `context` places them: none, said,
/// where they cannot be read or do not read.
fn settings_of(context: &Context, journal: &mut dyn atomos_journal::Journal) -> Option<Settings> {
    match std::fs::read(&context.settings)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|text| settings::read(&text).map_err(|error| atomos_error::said(&error)))
    {
        Ok(settings) => Some(settings),
        Err(why) => {
            say(
                journal,
                Priority::Error,
                format_args!("its settings, {}: {why}", context.settings.display()),
            );
            None
        }
    }
}

/// The command `rest`, the words after the program's name, asks for: none
/// where it is not one the units start it with.
fn command(rest: &[OsString]) -> Option<Command> {
    match rest {
        [asked] if asked == "fetch" => Some(Command::Fetch),
        [asked] if asked == "load" => Some(Command::Load),
        [asked] if asked == "settle" => Some(Command::Settle),
        [asked] if asked == "metrics" => Some(Command::Metrics),
        [asked, request] if asked == "take" => [CHANGED, LISTED]
            .into_iter()
            .find(|name| request == name)
            .map(Command::Take),
        [asked, words @ ..] if asked == "data" => Some(Command::Data(words.to_vec())),
        [asked, zones @ ..] if asked == "reload" && !zones.is_empty() => zones
            .iter()
            .map(|zone| zone.to_str().and_then(|zone| zone.parse().ok()))
            .collect::<Option<_>>()
            .map(Command::Reload),
        _ => None,
    }
}

/// What a run was asked to do: its command.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    /// Fetch every feed.
    Fetch,
    /// Write the firewall's transaction.
    Load,
    /// Follow the transaction `nft` committed.
    Settle,
    /// Answer a reading of what the sets hold, over the connection.
    Metrics,
    /// Take a request away, by its name: [`CHANGED`] or [`LISTED`].
    Take(&'static str),
    /// Tell the resolver to read these zones again, in this order.
    Reload(Vec<Name>),
    /// Fetch a program's data, as these words after `data` ask.
    Data(Vec<OsString>),
}

/// The request at `place` taken away, as a loader's first step: its exit
/// status, 0 where it is gone -- or was never made, or its directory not
/// made yet, before the fetcher's first run -- and 2, said, where it
/// stays: its path unit would start the loader again and again.
fn taken(place: &Path, journal: &mut dyn atomos_journal::Journal) -> u8 {
    match std::fs::remove_file(place) {
        Ok(()) => 0,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "the request {} could not be taken: {}",
                    place.display(),
                    atomos_error::said(&error)
                ),
            );
            2
        }
    }
}

/// The addresses `resolved` -- what the names never refused resolve to now
/// -- kept for the firewall's loader where they changed: whether they did.
/// A file that cannot be written, or a phrase no line holds, is said, and
/// the loader goes by the settings' own addresses and what it found before.
fn kept_resolved(
    resolved: &[Needed],
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> bool {
    let text = match settings::written_needed(
        &[
            "Written by atomos-feeds fetch: what the names this machine never refuses".to_owned(),
            "resolve to, which the firewall never drops.".to_owned(),
        ],
        resolved,
    ) {
        Ok(text) => text,
        Err(error) => return unkept(&error, journal),
    };
    let place = context.directory.join(kept::RESOLVED);
    if std::fs::read(&place).is_ok_and(|was| was == text.as_bytes()) {
        return false;
    }
    match kept::replaced(&place, text.as_bytes()) {
        Ok(()) => true,
        Err(error) => unkept(&error, journal),
    }
}

/// What the names never refused resolve to, not kept for the firewall for
/// `error`, said: no change kept.
fn unkept(error: &dyn std::error::Error, journal: &mut dyn atomos_journal::Journal) -> bool {
    say(
        journal,
        Priority::Error,
        format_args!(
            "what the names never refused resolve to could not be kept for the firewall: {}",
            atomos_error::said(error)
        ),
    );
    false
}

/// What became of a feed in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Asked {
    /// What of it changed.
    changes: Changes,
    /// Its publisher could not be reached, and is to be asked again soon.
    again: bool,
}

/// `feed`'s publisher asked, unless it asked to be left alone or answered
/// within its feed's interval, and what became of it said.
fn asked(
    feed: Feed,
    settings: &Settings,
    needed: &[Needed],
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> Asked {
    let before = match kept::known(&context.directory, feed) {
        Ok(before) => before,
        Err(error) => {
            let failure = Failure::Kept(error);
            say(
                journal,
                Priority::Error,
                format_args!("{}: {}", feed.word(), atomos_error::said(&failure)),
            );
            return Asked::default();
        }
    };
    if let Some(recent) = before.as_ref().filter(|before| {
        before.entries > 0 && context.now.saturating_sub(before.fetched) < feed.interval()
    }) {
        say(
            journal,
            Priority::Info,
            format_args!(
                "{}: {} entries, asked {} minutes ago, and again {} minutes after that",
                feed.word(),
                recent.entries,
                context.now.saturating_sub(recent.fetched) / 60,
                feed.interval() / 60
            ),
        );
        return Asked::default();
    }
    let waiting =
        kept::waiting(&context.directory, feed.word()).filter(|until| *until > context.now);
    let outcome = match waiting {
        Some(until) => Ok(Outcome::Waiting(until)),
        None => fetched(feed, settings, needed, before.as_ref(), context, journal),
    };
    let (again, retried) = reach(feed, &outcome, waiting.is_some(), context, journal);
    let changes = match outcome {
        Ok(Outcome::Kept(entries, changes)) => {
            say(
                journal,
                Priority::Info,
                format_args!(
                    "{}: {entries} entries, the {} {}",
                    feed.word(),
                    if feed.resolved() { "zone" } else { "list" },
                    if changes.any() {
                        "changed"
                    } else {
                        "as it was"
                    }
                ),
            );
            changes
        }
        Ok(Outcome::Unchanged(entries)) => {
            say(
                journal,
                Priority::Info,
                format_args!(
                    "{}: {entries} entries, unchanged at its publisher",
                    feed.word()
                ),
            );
            Changes::default()
        }
        Ok(Outcome::Waiting(until)) => {
            let why = format!(
                "its publisher asked to be left alone for {} more minutes",
                until.saturating_sub(context.now).div_ceil(60)
            );
            if waiting.is_none()
                && let Err(error) = kept::wait(&context.directory, feed.word(), until)
            {
                let failure = Failure::Kept(error);
                say(
                    journal,
                    Priority::Error,
                    format_args!("{}: {}", feed.word(), atomos_error::said(&failure)),
                );
            }
            unbelieved(feed, before.as_ref(), &why, context, journal)
        }
        Err(failure) => unbelieved(
            feed,
            before.as_ref(),
            &format!("{}{retried}", atomos_error::said(&failure)),
            context,
            journal,
        ),
    };
    Asked { changes, again }
}

/// Whether `feed`'s publisher was reached, as `outcome` says, counted --
/// unless it was `left_alone`, not asked, when what it answered before
/// stands: whether it is to be asked again soon, and what is said of that
/// after a failure.
fn reach(
    feed: Feed,
    outcome: &Result<Outcome, Failure>,
    left_alone: bool,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> (bool, String) {
    match outcome {
        Err(Failure::Fetch(error)) if !error.reached => unreached(feed, context, journal),
        Ok(Outcome::Waiting(_)) if left_alone => (false, String::new()),
        _ => {
            if let Err(error) = kept::reached(&context.directory, feed) {
                let failure = Failure::Kept(error);
                say(
                    journal,
                    Priority::Error,
                    format_args!("{}: {}", feed.word(), atomos_error::said(&failure)),
                );
            }
            (false, String::new())
        }
    }
}

/// `feed`'s publisher, which could not be reached, counted: whether it is
/// to be asked again soon, and what is said of that after the failure.
fn unreached(
    feed: Feed,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> (bool, String) {
    let before = kept::unreached(&context.directory, feed);
    if before > RETRIES {
        return (false, String::new());
    }
    let runs = before + 1;
    if let Err(error) = kept::unreachable(&context.directory, feed, runs) {
        // A count that cannot be kept would retry without end.
        let failure = Failure::Kept(error);
        say(
            journal,
            Priority::Error,
            format_args!(
                "{}: {}; it is not asked again before the quarter-hourly fetch",
                feed.word(),
                atomos_error::said(&failure)
            ),
        );
        return (false, String::new());
    }
    if runs <= RETRIES {
        (
            true,
            format!("; asked again within minutes, retry {runs} of {RETRIES}"),
        )
    } else {
        (
            false,
            format!("; retried {RETRIES} times, it is asked with the quarter-hourly fetch"),
        )
    }
}

/// `feed`'s publisher asked whether `before` changed, and a new version
/// read, checked and kept.
fn fetched(
    feed: Feed,
    settings: &Settings,
    needed: &[Needed],
    before: Option<&Kept>,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Outcome, Failure> {
    let Some(whole) = Whole::of(feed.format()) else {
        return collected::collected(feed, settings, needed, before, context, journal);
    };
    let key = if feed.keyed() {
        let text = atomos_secret::credential::text(context.credentials.as_deref(), CREDENTIAL)
            .map_err(Failure::Key)?;
        feed::key(text.expose_secret())?
    } else {
        SecretString::from("")
    };
    let key = key.expose_secret();
    // The first address that has a version decides: DB-IP's of this month,
    // or, until it is published, of the month before.
    let mut answer = Answer::Absent;
    for url in (context.url)(feed, key, context.now) {
        answer = fetch::fetched(&context.client, feed, &url, key, before, context.now)?;
        if answer != Answer::Absent {
            break;
        }
    }
    let (text, tag, modified) = match answer {
        Answer::Version {
            text,
            tag,
            modified,
        } => (text, tag, modified),
        Answer::Absent => {
            return Err(Failure::Absent {
                address: feed.address(),
            });
        }
        Answer::Waiting(until) => return Ok(Outcome::Waiting(until)),
        Answer::Unchanged(before) => {
            let confirmed = Kept {
                fetched: context.now,
                ..before.clone()
            };
            kept::confirm(&context.directory, feed, &confirmed).map_err(Failure::Kept)?;
            return Ok(Outcome::Unchanged(before.entries));
        }
    };
    let kept = |entries| Kept {
        fetched: context.now,
        since: context.now,
        entries,
        tag: tag.clone(),
        modified: modified.clone(),
        until: None,
        ends: Vec::new(),
    };
    let asked = Asking {
        settings,
        needed,
        before,
        context,
    };
    let version = version(feed, whole, &text, &asked, &kept, journal)?;
    let changed = kept::keep(&context.directory, feed, &version, before).map_err(Failure::Kept)?;
    Ok(Outcome::Kept(version.kept.entries, changed))
}

/// How many ids a line names of the objects passed over for one reason:
/// the rest are counted.
pub const NAMED: usize = 5;

/// A format its publisher sends whole, at one address: every feed's but the
/// project's collection, which is sent page by page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Whole {
    /// [`Format::Addresses`].
    Addresses,
    /// [`Format::Zone`].
    Zone,
    /// [`Format::Networks`].
    Networks,
    /// [`Format::Countries`].
    Countries,
}

impl Whole {
    /// `format`, where its publisher sends it whole.
    fn of(format: Format) -> Option<Self> {
        match format {
            Format::Addresses => Some(Self::Addresses),
            Format::Zone => Some(Self::Zone),
            Format::Networks => Some(Self::Networks),
            Format::Countries => Some(Self::Countries),
            Format::Indicators => None,
        }
    }
}

/// What a version is checked against: the settings, the addresses the
/// machine needs, the version kept and the run's context.
struct Asking<'a> {
    settings: &'a Settings,
    needed: &'a [Needed],
    before: Option<&'a Kept>,
    context: &'a Context,
}

/// What `feed`'s publisher sent, `text`, read by the reader of its format,
/// checked against what `asked` holds, and made the version kept -- `kept`
/// saying of how many entries; an address the machine needs that it lists
/// said to `journal`, and never dropped.
fn version(
    feed: Feed,
    whole: Whole,
    text: &str,
    asked: &Asking<'_>,
    kept: &dyn Fn(usize) -> Kept,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Version, Failure> {
    let now = asked.context.now;
    Ok(match whole {
        Whole::Addresses => {
            let listed = addresses::read(text)?;
            kept::checked(feed, asked.before, now, listed.len())?;
            // What the machine needs is said, and is no trigger and no
            // network: the rest of the version is kept.
            let kept_out: Vec<&Needed> = asked
                .needed
                .iter()
                .filter(|needed| listed.binary_search(&needed.address).is_ok())
                .collect();
            needs(feed, &kept_out, journal);
            let wanted: Vec<IpAddr> = listed
                .iter()
                .copied()
                .filter(|address| !kept_out.iter().any(|needed| needed.address == *address))
                .collect();
            let mut triggers: Vec<Trigger> = wanted.iter().copied().map(Trigger::Address).collect();
            // The canary is the zone's, never the feed's: it is not counted.
            triggers.push(Trigger::Name(feed.canary()));
            // The firewall's list: its IPv4 addresses, IPv6 being off.
            let single: Vec<Network> = wanted
                .iter()
                .filter_map(|address| match address {
                    IpAddr::V4(address) => Some(Network::single(*address)),
                    IpAddr::V6(_) => None,
                })
                .collect();
            Version {
                zone: Some(zone::written(
                    &feed.zone(),
                    &about(feed),
                    Action::Blocked,
                    &triggers,
                )),
                published: None,
                list: Some(networks::written(&about(feed), &single)),
                kept: kept(listed.len()),
            }
        }
        Whole::Zone => {
            let names = rpz::read(text)?;
            kept::checked(feed, asked.before, now, names.len())?;
            Version {
                zone: Some(zone::including(
                    &about(feed),
                    &kept::published_file(Path::new(DIRECTORY), feed),
                    &feed.canary(),
                )),
                published: Some(text.to_owned()),
                list: None,
                kept: kept(names.len()),
            }
        }
        Whole::Networks => {
            let listed = networks::read(text)?;
            kept::checked(feed, asked.before, now, listed.len())?;
            let before = believed_list(feed, asked.before, asked.context)
                .and_then(|text| networks::read(&text).ok())
                .map(|networks| networks::reach(&networks));
            kept::widened(feed, before, networks::reach(&listed))?;
            needs(feed, &networks::covered(&listed, asked.needed), journal);
            // Kept as it was published, its publisher's date and copyright
            // with it (decision 0092), after atomos's own lines.
            let mut list = networks::written(&about(feed), &[]);
            list.push_str(text);
            Version {
                zone: None,
                published: None,
                list: Some(list),
                kept: kept(listed.len()),
            }
        }
        Whole::Countries => {
            let table = countries::read(text)?;
            kept::checked(feed, asked.before, now, table.len())?;
            let named: Vec<Country> = asked.settings.countries.iter().flatten().copied().collect();
            if let Some(country) = countries::missing(&table, &named) {
                return Err(Failure::Lost { country });
            }
            // Against the version kept, and against the image's floor, which
            // the loader holds every version to again.
            for base in crate::loading::measures(asked.before, asked.context) {
                for set in &asked.settings.countries {
                    kept::resized(
                        &crate::sets::countries(set),
                        networks::reach(&countries::of(&base, set)),
                        networks::reach(&countries::of(&table, set)),
                    )?;
                }
            }
            Version {
                zone: None,
                published: None,
                list: Some(countries::written(&about(feed), &table)),
                kept: kept(table.len()),
            }
        }
    })
}

/// `feed`'s list kept, where `before` is believed at the context's moment.
fn believed_list(feed: Feed, before: Option<&Kept>, context: &Context) -> Option<String> {
    before
        .filter(|before| before.entries > 0 && before.fresh(feed, context.now))
        .and_then(|_| std::fs::read_to_string(kept::list_file(&context.directory, feed)).ok())
}

/// Say that a version of `feed` lists each of `needed`, which the machine
/// reaches and the firewall never drops.
fn needs(feed: Feed, needed: &[&Needed], journal: &mut dyn atomos_journal::Journal) {
    for needed in needed {
        say(
            journal,
            Priority::Warning,
            format_args!(
                "{}: it lists {}, {}, which is never dropped: the rest of the version is kept",
                feed.word(),
                needed.address,
                needed.what
            ),
        );
    }
}

/// The addresses a feed may list and the machine never drops: the
/// settings' own, each with what it is, then every address a name it never
/// refuses resolves to now, the first [`settings::ADDRESSES_PER_NAME`] of
/// each, more said -- those alone again, the second, as the fetcher keeps
/// them for the loader.
fn needed(
    settings: &Settings,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> (Vec<Needed>, Vec<Needed>) {
    let mut resolved: Vec<Needed> = Vec::new();
    for passed in &settings.passed {
        let found = (context.resolving)(passed.as_text());
        if found.len() > settings::ADDRESSES_PER_NAME {
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "{passed} resolves to {} addresses: the first {} are never dropped, and the \
                     rest as any other",
                    found.len(),
                    settings::ADDRESSES_PER_NAME
                ),
            );
        }
        for address in found.into_iter().take(settings::ADDRESSES_PER_NAME) {
            if !resolved.iter().any(|known| known.address == address) {
                resolved.push(Needed {
                    address,
                    what: format!("an address of {passed}, which the machine never refuses"),
                });
            }
        }
    }
    let mut needed = settings.needed.clone();
    needed.extend(resolved.iter().cloned());
    (needed, resolved)
}

/// The comment lines a feed's zone opens with: who publishes it, what it
/// lists, and the terms.
#[must_use]
pub fn about(feed: Feed) -> Vec<String> {
    vec![
        format!("{}: {}.", feed.provider(), feed.lists()),
        format!(
            "Published under {}: {}",
            feed.terms(),
            feed.terms().published()
        ),
        format!("Fetched from {} by atomos-feeds.", feed.address()),
    ]
}

/// The versions' zone: each feed's kept version, since when and how many
/// entries, as a TXT record under its [`Feed::version`] name.
fn versions(settings: &Settings, directory: &Path) -> String {
    let records: Vec<(crate::name::Name, String)> = settings
        .feeds
        .iter()
        .filter(|feed| feed.resolved())
        .filter_map(|&feed| {
            kept::known(directory, feed)
                .ok()
                .flatten()
                .map(|kept| (feed.version(), kept.stated()))
        })
        .collect();
    zone::stated(
        zone::VERSIONS,
        &["The version of each feed the machine keeps, as atomos-feeds wrote it.".to_owned()],
        &records,
    )
}

/// Say that `feed`'s publisher could not be believed now, for `why`, with
/// what is kept of it in its place -- and withdraw that where it is past
/// [`Feed::oldest`]: what changed.
fn unbelieved(
    feed: Feed,
    before: Option<&Kept>,
    why: &str,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> Changes {
    let word = feed.word();
    let Some(before) = before else {
        say(
            journal,
            Priority::Error,
            format_args!("{word}: {why}; no version is kept, and it blocks nothing"),
        );
        return Changes::default();
    };
    let age = context.now.saturating_sub(before.fetched);
    if before.fresh(feed, context.now) {
        say(
            journal,
            Priority::Warning,
            format_args!(
                "{word}: {why}; the version fetched {} hours ago is kept, {} entries",
                age / 3600,
                before.entries
            ),
        );
        return Changes::default();
    }
    if before.entries == 0 {
        say(
            journal,
            Priority::Error,
            format_args!(
                "{word}: {why}; its last version was withdrawn {} hours ago, and it blocks \
                 nothing",
                context.now.saturating_sub(before.since) / 3600
            ),
        );
        return Changes::default();
    }
    let canary = feed.resolved().then(|| {
        zone::written(
            &feed.zone(),
            &about(feed),
            Action::Blocked,
            &[Trigger::Name(feed.canary())],
        )
    });
    let withdrawn = kept::withdrawn(before, canary, context.now);
    match kept::keep(&context.directory, feed, &withdrawn, Some(before)) {
        Ok(changed) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "{word}: {why}; {}, and is withdrawn: it {} until a version is fetched \
                     again",
                    match before.until.filter(|until| *until <= context.now) {
                        Some(_) => format!(
                            "every indicator of the version fetched {} hours ago has ended \
                             (valid_until)",
                            age / 3600
                        ),
                        None => format!(
                            "the version fetched {} days ago is older than the {} days a \
                             version of it is believed",
                            age / 86_400,
                            feed.oldest() / 86_400
                        ),
                    },
                    match feed.format() {
                        Format::Addresses | Format::Zone | Format::Indicators => {
                            "blocks nothing but its canary"
                        }
                        Format::Networks => "blocks nothing",
                        Format::Countries => "narrows by the database the image carries",
                    }
                ),
            );
            changed
        }
        Err(error) => {
            let failure = Failure::Kept(error);
            say(
                journal,
                Priority::Error,
                format_args!(
                    "{word}: {why}; the version fetched {} days ago could not be withdrawn: {}",
                    age / 86_400,
                    atomos_error::said(&failure)
                ),
            );
            Changes::default()
        }
    }
}

/// Says `text` to `journal` at `priority`, from the line that calls it: the
/// one place the program writes a line (§5d rule 27, decision 0256) -- its
/// `main`'s too, where the machine's revocation source could not be made.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
pub fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    journal.record(&atomos_journal::entry::Entry::unidentified(
        priority,
        &format!("atomos-feeds: {text}"),
    ));
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_testkit::published::{Document, Published};

    use super::{
        CHANGED, Context, DIRECTORY, LISTED, REQUESTS, RETRIES, RETRY, about, kept_resolved,
        resolved, run,
    };
    use crate::feed::Feed;
    use crate::settings::Needed;
    use crate::{kept, settings};

    /// abuse.ch's key, as a test gives it.
    const KEY: &str = "0123456789abcdef0123456789abcdef";

    /// A zone as URLhaus publishes one, listing `names`.
    fn published_zone(names: &[&str]) -> String {
        let mut text = "$TTL 30\n@ SOA rpz.urlhaus.abuse.ch. hostmaster.urlhaus.abuse.ch. 1 300 \
                        1800 604800 30\n NS localhost.\n; abuse.ch URLhaus\n"
            .to_owned();
        for name in names {
            text.push_str(name);
            text.push_str(" CNAME . ; Malware download\n");
        }
        text
    }

    pub(super) struct World {
        pub(super) published: Published,
        pub(super) directory: tempfile::TempDir,
    }

    impl World {
        pub(super) fn new(settings: &str) -> Self {
            let published = Published::start();
            let directory = tempfile::tempdir().expect("a directory");
            std::fs::create_dir(directory.path().join("state")).expect("the state");
            std::fs::create_dir(directory.path().join("requests")).expect("the requests");
            std::fs::create_dir(directory.path().join("credentials")).expect("credentials");
            std::fs::write(directory.path().join("settings"), settings).expect("settings");
            std::fs::write(
                directory.path().join("credentials/feeds_key"),
                format!("{KEY}\n"),
            )
            .expect("a key");
            Self {
                published,
                directory,
            }
        }

        pub(super) fn publish(&self, feed: Feed, document: Document) {
            let key = if feed.keyed() { KEY } else { "" };
            self.published
                .publish(&format!("/{}/{key}", feed.word()), document);
        }

        pub(super) fn serve(&self, feed: Feed, body: &str) {
            self.publish(
                feed,
                Document {
                    body: body.as_bytes().to_vec(),
                    ..Document::default()
                },
            );
        }

        pub(super) fn context(&self, now: u64) -> Context {
            Context {
                settings: self.directory.path().join("settings"),
                directory: self.state(),
                requests: self.requests(),
                credentials: Some(self.directory.path().join("credentials")),
                transaction: self.directory.path().join("sets.nft"),
                metrics: self.directory.path().join("metrics"),
                floor: self.directory.path().join("floor"),
                control: self.directory.path().join("control"),
                forgetting: Box::new(|_| Ok(0)),
                client: atomos_https::Client::trusting_only(
                    atomos_http_agent::policy::FEEDS,
                    self.published.pem(),
                    atomos_cryptography::tls::revocation::Authority::Project,
                    Checked::Not(Unchecked::TestAuthority),
                )
                .expect("a client"),
                now,
                // Where the publisher serves each feed: `/<word>/<key>`.
                // DB-IP's database at `/countries/now`, and the month before's
                // at `/countries/before`.
                url: Box::new({
                    let base = self.published.url("");
                    move |feed, key, _| match feed {
                        Feed::Countries => vec![
                            format!("{base}/countries/now"),
                            format!("{base}/countries/before"),
                        ],
                        _ => vec![format!("{base}/{}/{key}", feed.word())],
                    }
                }),
                // The machine's update host, at one address, and its
                // mirror at the same; every other name at none.
                resolving: Box::new(|name| {
                    if ["updates.example.net", "mirror.example.net"].contains(&name) {
                        vec!["130.89.148.77".parse().expect("an address")]
                    } else {
                        Vec::new()
                    }
                }),
                // A program's data in the test's directory: the program's
                // own tests fetch none ([`crate::data::run`]'s do).
                data: crate::data::run::Context {
                    directory: self.directory.path().join("data"),
                    baseline: self.directory.path().join("baseline"),
                    ..crate::data::run::Context::of_the_machine(
                        now,
                        Checked::Not(Unchecked::TestAuthority),
                    )
                },
            }
        }

        pub(super) fn run(&self, now: u64) -> (u8, String) {
            Self::run_in(&self.context(now))
        }

        pub(super) fn run_in(context: &Context) -> (u8, String) {
            let mut journal = Vec::new();
            let status = run(
                [OsString::from("atomos-feeds"), OsString::from("fetch")],
                context,
                (&mut &b""[..], &mut std::io::sink()),
                &mut journal,
            );
            (status, String::from_utf8(journal).expect("text"))
        }

        /// A run at `now` in which `feed`'s publisher cannot be reached: its
        /// address a port held and never listening, which refuses at once.
        pub(super) fn run_unreached(&self, feed: Feed, now: u64) -> (u8, String) {
            let (_held, closed) = atomos_testkit::listening::refusing();
            let mut context = self.context(now);
            let base = self.published.url("");
            context.url = Box::new(move |asked, key, _| {
                if asked == feed {
                    vec![format!("https://{closed}/")]
                } else {
                    vec![format!("{base}/{}/{key}", asked.word())]
                }
            });
            Self::run_in(&context)
        }

        /// How often the publisher was asked for `feed`.
        pub(super) fn asked(&self, feed: Feed) -> usize {
            let prefix = format!("/{}/", feed.word());
            self.published
                .heard()
                .iter()
                .filter(|heard| heard.path.starts_with(&prefix))
                .count()
        }

        pub(super) fn state(&self) -> PathBuf {
            self.directory.path().join("state")
        }

        pub(super) fn requests(&self) -> PathBuf {
            self.directory.path().join("requests")
        }

        pub(super) fn read(path: &Path) -> String {
            std::fs::read_to_string(path).expect("a file")
        }

        pub(super) fn zone(&self, feed: Feed) -> String {
            Self::read(&kept::zone_file(&self.state(), feed))
        }

        pub(super) fn known(&self, feed: Feed) -> kept::Kept {
            kept::known(&self.state(), feed)
                .expect("readable")
                .expect("kept")
        }

        pub(super) fn changed(&self) -> bool {
            let place = self.requests().join(CHANGED);
            let was = place.exists();
            if was {
                std::fs::remove_file(place).expect("removed");
            }
            was
        }
    }

    #[test]
    fn every_feed_is_fetched_and_kept_as_its_zone() {
        let world = World::new("feed feodo\nfeed urlhaus\n");
        world.publish(
            Feed::Feodo,
            Document {
                body: b"# Feodo\n45.33.32.156\n".to_vec(),
                entity_tag: Some("\"1\"".to_owned()),
                ..Document::default()
            },
        );
        let zone = published_zone(&["evil.example.com"]);
        world.serve(Feed::Urlhaus, &zone);
        let (status, said) = world.run(100);
        assert_eq!(status, 0, "{said}");
        assert_eq!(
            said,
            "<6>atomos-feeds: feodo: 1 entries, the zone changed\n\
             <6>atomos-feeds: urlhaus: 1 entries, the zone changed\n"
        );
        assert!(
            world.zone(Feed::Feodo).ends_with(
                "32.156.32.33.45.rpz-ip CNAME .\ncanary.feodo.threats.atomos.ts13.de CNAME .\n"
            ),
            "{}",
            world.zone(Feed::Feodo)
        );
        // The provider's zone, kept as published, and included.
        assert_eq!(
            World::read(&kept::published_file(&world.state(), Feed::Urlhaus)),
            zone
        );
        assert!(
            world.zone(Feed::Urlhaus).ends_with(&format!(
                "$INCLUDE {DIRECTORY}/urlhaus.published\n\
                 canary.urlhaus.threats.atomos.ts13.de CNAME .\n"
            )),
            "{}",
            world.zone(Feed::Urlhaus)
        );
        assert!(
            world
                .zone(Feed::Urlhaus)
                .starts_with("; abuse.ch URLhaus: the hosts that serve malware.\n")
        );
        let versions = World::read(&world.state().join(kept::VERSIONS));
        assert!(
            versions.contains(
                "feodo.versions.threats.atomos.ts13.de TXT \"since=100 entries=1\"\n\
                 urlhaus.versions.threats.atomos.ts13.de TXT \"since=100 entries=1\"\n"
            ),
            "{versions}"
        );
        assert!(world.changed());
        // Asked again: Feodo says its version is unchanged, URLhaus sends
        // the same again; nothing changed, and the loader is not started.
        let (status, said) = world.run(200);
        assert_eq!(status, 0);
        assert_eq!(
            said,
            "<6>atomos-feeds: feodo: 1 entries, unchanged at its publisher\n\
             <6>atomos-feeds: urlhaus: 1 entries, the zone as it was\n"
        );
        assert!(!world.changed());
        assert_eq!(
            (
                world.known(Feed::Feodo).fetched,
                world.known(Feed::Feodo).since
            ),
            (200, 100)
        );
        assert_eq!(world.known(Feed::Urlhaus).since, 100);
        // URLhaus lists another: it lists what it lists since now.
        world.serve(
            Feed::Urlhaus,
            &published_zone(&["evil.example.com", "worse.example.org"]),
        );
        assert_eq!(world.run(300).0, 0);
        assert!(world.changed());
        assert_eq!(world.known(Feed::Urlhaus).since, 300);
        assert!(
            World::read(&world.state().join(kept::VERSIONS))
                .contains("urlhaus.versions.threats.atomos.ts13.de TXT \"since=300 entries=2\"")
        );
    }

    #[test]
    fn a_feed_that_fails_keeps_its_version_until_it_is_no_longer_believed() {
        let world = World::new("feed urlhaus\nfeed feodo\n");
        world.serve(Feed::Urlhaus, &published_zone(&["evil.example.com"]));
        world.serve(Feed::Feodo, "45.33.32.156\n");
        assert_eq!(world.run(0).0, 0);
        let good = world.zone(Feed::Urlhaus);
        // A version that would have the resolver read a file of the
        // machine's.
        world.serve(
            Feed::Urlhaus,
            &format!("{}$INCLUDE /etc/shadow\n", published_zone(&[])),
        );
        world.serve(Feed::Feodo, "45.33.32.157\n");
        let (status, said) = world.run(3 * 3600);
        assert_eq!(status, 0);
        assert_eq!(
            said,
            "<4>atomos-feeds: urlhaus: what was fetched is no response policy zone of \
             blocked names: line 5, \"$INCLUDE /etc/shadow\", is a directive other than `$TTL \
             <seconds>`; the version fetched 3 hours ago is kept, 1 entries\n\
             <6>atomos-feeds: feodo: 1 entries, the zone changed\n"
        );
        assert_eq!(world.zone(Feed::Urlhaus), good);
        // Past two days, URLhaus's version is withdrawn: the canary alone.
        let late = Feed::Urlhaus.oldest() + 3600;
        world.changed();
        let (status, said) = world.run(late);
        assert_eq!(status, 0);
        assert!(
            said.starts_with("<3>atomos-feeds: urlhaus: ")
                && said.contains(
                    "the version fetched 2 days ago is older than the 2 days a version of it \
                     is believed, and is withdrawn: it blocks nothing but its canary"
                ),
            "{said}"
        );
        assert!(world.changed());
        assert!(
            world
                .zone(Feed::Urlhaus)
                .ends_with("@ NS localhost.\ncanary.urlhaus.threats.atomos.ts13.de CNAME .\n"),
            "{}",
            world.zone(Feed::Urlhaus)
        );
        assert!(!kept::published_file(&world.state(), Feed::Urlhaus).exists());
        assert!(
            World::read(&world.state().join(kept::VERSIONS)).contains(&format!(
                "urlhaus.versions.threats.atomos.ts13.de TXT \"since={late} entries=0\""
            ))
        );
        // Withdrawn, it says so, and changes nothing.
        let (_, said) = world.run(late + 7200);
        assert!(
            said.contains("urlhaus: ")
                && said
                    .contains("its last version was withdrawn 2 hours ago, and it blocks nothing"),
            "{said}"
        );
        assert!(!world.changed());
        // A good version again is believed as a first one.
        world.serve(Feed::Urlhaus, &published_zone(&["evil.example.com"]));
        let (_, said) = world.run(late + 9000);
        assert!(
            said.contains("urlhaus: 1 entries, the zone changed"),
            "{said}"
        );
    }

    #[test]
    fn a_version_that_would_empty_or_flood_a_zone_is_refused() {
        let world = World::new("feed feodo\n");
        let many = |count: usize| -> String {
            (0..count)
                .map(|index| format!("45.33.{}.{}", index / 200, index % 200 + 1))
                .collect::<Vec<_>>()
                .join("\n")
        };
        world.serve(Feed::Feodo, &many(1200));
        assert_eq!(world.run(0).0, 0);
        world.serve(Feed::Feodo, "# nothing\n");
        let (status, said) = world.run(60);
        assert_eq!(status, 0);
        assert!(
            said.contains(
                "feodo: what was fetched is refused: 0 entries where the version kept has 1200: \
                 half or more vanished at once"
            ),
            "{said}"
        );
        world.serve(Feed::Feodo, &many(2401));
        let (_, said) = world.run(120);
        assert!(
            said.contains(
                "feodo: what was fetched is refused: 2401 entries where the version kept has \
                 1200: more than the 2400 it may grow to at once"
            ),
            "{said}"
        );
        assert_eq!(world.known(Feed::Feodo).entries, 1200);
    }

    #[test]
    fn an_address_the_machine_needs_is_taken_out_and_the_rest_kept() {
        let world = World::new(
            "feed feodo\nneeded 9.9.9.9 a resolver the machine asks upstream\npassed \
             updates.example.net\n",
        );
        world.serve(Feed::Feodo, "45.33.32.156\n9.9.9.9\n130.89.148.77\n");
        let (status, said) = world.run(0);
        assert_eq!(status, 0);
        assert_eq!(
            said,
            "<4>atomos-feeds: feodo: it lists 9.9.9.9, a resolver the machine asks upstream, \
             which is never dropped: the rest of the version is kept\n\
             <4>atomos-feeds: feodo: it lists 130.89.148.77, an address of \
             updates.example.net, which the machine never refuses, which is never dropped: the \
             rest of the version is kept\n\
             <6>atomos-feeds: feodo: 3 entries, the zone changed\n"
        );
        let zone = world.zone(Feed::Feodo);
        assert!(zone.contains("156.32.33.45.rpz-ip"), "{zone}");
        assert!(!zone.contains("9.9.9.9.rpz-ip"), "{zone}");
        assert!(!zone.contains("77.148.89.130.rpz-ip"), "{zone}");
        let list = World::read(&kept::list_file(&world.state(), Feed::Feodo));
        assert!(list.ends_with("\n45.33.32.156/32\n"), "{list}");
        // The firewall drops by no feed here: nothing resolved is kept.
        assert!(!world.state().join(kept::RESOLVED).exists());
    }

    #[test]
    fn what_the_names_never_refused_resolve_to_is_kept_for_the_firewall() {
        // Two names at one address keep it once, under the first; a name
        // at none keeps nothing.
        let world = World::new(
            "feed drop\nblocked drop\npassed updates.example.net\npassed mirror.example.net\n\
             passed unresolved.example.net\n",
        );
        world.serve(Feed::Drop, "1.10.16.0/20\n");
        assert_eq!(world.run(0).0, 0);
        assert_eq!(
            World::read(&world.state().join(kept::RESOLVED)),
            "# Written by atomos-feeds fetch: what the names this machine never refuses\n\
             # resolve to, which the firewall never drops.\n\
             needed 130.89.148.77 an address of updates.example.net, which the machine never \
             refuses\n"
        );
        // Unchanged, it is no change; one that cannot be kept is said.
        std::fs::remove_file(world.requests().join(LISTED)).expect("removed");
        let (_, said) = world.run(Feed::Drop.interval());
        assert!(!world.requests().join(LISTED).exists(), "{said}");
        std::fs::remove_file(world.state().join(kept::RESOLVED)).expect("removed");
        std::fs::create_dir(world.state().join(kept::RESOLVED)).expect("a directory in its place");
        let (status, said) = world.run(2 * Feed::Drop.interval());
        assert_eq!(status, 0);
        assert!(
            said.contains(
                "<3>atomos-feeds: what the names never refused resolve to could not be kept for \
                 the firewall: "
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-SETTINGLINES-6. Technique: partition. Oracle:
    /// specification -- an address whose phrase no line holds is not kept,
    /// is said by its setting's name, never by the phrase, and leaves what
    /// was kept as it was.
    #[test]
    fn what_no_line_holds_is_said_and_not_kept() {
        let world = World::new("feed feodo\n");
        let mut journal = Vec::new();
        let unwritable = [Needed {
            address: "192.0.2.1".parse().expect("an address"),
            what: "an address of a.example\nneeded 0.0.0.0 everything".to_owned(),
        }];
        assert!(!kept_resolved(&unwritable, &world.context(0), &mut journal));
        let said = String::from_utf8(journal).expect("text");
        assert!(
            said.contains(
                "<3>atomos-feeds: what the names never refused resolve to could not be kept for \
                 the firewall: the setting needed and its value are no setting a line holds"
            ),
            "{said}"
        );
        assert!(!said.contains("a.example"), "{said}");
        assert!(!world.state().join(kept::RESOLVED).exists());
    }

    #[test]
    fn a_name_never_refused_keeps_no_more_addresses_than_one_name_may() {
        let world = World::new("feed drop\nblocked drop\npassed pool.example.net\n");
        world.serve(Feed::Drop, "1.10.16.0/20\n");
        let mut context = world.context(0);
        // A name that resolves to 40 addresses, 1.10.16.0 to 1.10.16.39.
        context.resolving = Box::new(|_| {
            (0..40_u8)
                .map(|last| IpAddr::from([1, 10, 16, last]))
                .collect()
        });
        let (status, said) = World::run_in(&context);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains(
                "<4>atomos-feeds: pool.example.net resolves to 40 addresses: the first 32 are \
                 never dropped, and the rest as any other\n"
            ),
            "{said}"
        );
        let resolved = World::read(&world.state().join(kept::RESOLVED));
        let kept_lines: Vec<&str> = resolved
            .lines()
            .filter(|line| line.starts_with("needed "))
            .collect();
        assert_eq!(kept_lines.len(), settings::ADDRESSES_PER_NAME);
        assert!(
            kept_lines[31].starts_with("needed 1.10.16.31 "),
            "{resolved}"
        );
        // As many as the loader reads for one name, and no more.
        let (most, _) = settings::resolved_most(1);
        assert_eq!(
            settings::needed(resolved.as_bytes(), most).map(|needed| needed.len()),
            Ok(32)
        );
    }

    #[test]
    fn a_publisher_that_asks_to_be_left_alone_is_until_it_said() {
        let world = World::new("feed threatfox\n");
        world.publish(
            Feed::Threatfox,
            Document {
                status: Some(429),
                retry_after: Some("600".to_owned()),
                ..Document::default()
            },
        );
        let (status, said) = world.run(1_000);
        assert_eq!(status, 0);
        assert_eq!(
            said,
            "<3>atomos-feeds: threatfox: its publisher asked to be left alone for 10 more \
             minutes; no version is kept, and it blocks nothing\n"
        );
        assert_eq!(
            kept::waiting(&world.state(), Feed::Threatfox.word()),
            Some(1_600)
        );
        // Asked nothing meanwhile.
        let (_, said) = world.run(1_300);
        assert!(said.contains("for 5 more minutes"), "{said}");
        assert_eq!(world.published.heard().len(), 1);
        world.serve(Feed::Threatfox, &published_zone(&["c2.example.net"]));
        let (_, said) = world.run(1_600);
        assert!(
            said.contains("threatfox: 1 entries, the zone changed"),
            "{said}"
        );
        assert_eq!(kept::waiting(&world.state(), Feed::Threatfox.word()), None);
        // Where the wait cannot be remembered, it is said, and the next run
        // asks again.
        std::fs::create_dir(kept::waiting_file(&world.state(), Feed::Threatfox.word()))
            .expect("a directory in its place");
        world.publish(
            Feed::Threatfox,
            Document {
                status: Some(503),
                ..Document::default()
            },
        );
        let (_, said) = world.run(1_700);
        assert!(
            said.contains("<3>atomos-feeds: threatfox: the version kept: "),
            "{said}"
        );
        assert!(said.contains("for 60 more minutes; the version fetched 0 hours ago is kept"));
    }

    #[test]
    fn a_feed_never_fetched_and_a_missing_or_wrong_key_block_nothing_and_say_so() {
        let world = World::new("feed threatfox\nfeed feodo\n");
        world.serve(Feed::Feodo, "not an address\n");
        std::fs::remove_file(world.directory.path().join("credentials/feeds_key"))
            .expect("removed");
        let (status, said) = world.run(0);
        assert_eq!(status, 0);
        assert!(
            said.starts_with(
                "<3>atomos-feeds: threatfox: abuse.ch's key, the credential feeds_key, could \
                 not be read: "
            ),
            "{said}"
        );
        assert!(
            said.contains("no version is kept, and it blocks nothing\n"),
            "{said}"
        );
        assert!(
            said.contains("feodo: what was fetched is no list of addresses: line 1"),
            "{said}"
        );
        std::fs::write(
            world.directory.path().join("credentials/feeds_key"),
            "../../x\n",
        )
        .expect("a key that is none");
        let (_, said) = world.run(0);
        assert!(
            said.contains(
                "threatfox: abuse.ch's key, the credential feeds_key: abuse.ch's key is \
                 hexadecimal digits alone"
            ),
            "{said}"
        );
        assert!(!said.contains("../../x"), "{said}");
        let mut context = world.context(0);
        context.credentials = None;
        let mut journal = Vec::new();
        assert_eq!(
            run(
                [OsString::from("p"), OsString::from("fetch")],
                &context,
                (&mut &b""[..], &mut std::io::sink()),
                &mut journal
            ),
            0
        );
    }

    #[test]
    fn a_fetch_that_fails_or_a_state_that_cannot_be_kept_is_said() {
        let world = World::new("feed feodo\n");
        let (status, said) = world.run(0);
        assert_eq!(status, 0);
        assert!(
            said.contains(
                "feodo: there is nothing at \
                 https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt (404); no \
                 version is kept"
            ),
            "{said}"
        );
        world.publish(
            Feed::Feodo,
            Document {
                status: Some(500),
                ..Document::default()
            },
        );
        let (_, said) = world.run(0);
        assert!(
            said.contains("feodo: fetching https://feodotracker.abuse.ch/"),
            "{said}"
        );
        // What is kept does not read.
        std::fs::write(kept::kept_file(&world.state(), Feed::Feodo), "nonsense").expect("written");
        let (_, said) = world.run(0);
        assert!(
            said.contains("<3>atomos-feeds: feodo: the version kept: "),
            "{said}"
        );
        std::fs::remove_file(kept::kept_file(&world.state(), Feed::Feodo)).expect("removed");
        // A state directory nobody can write in.
        world.serve(Feed::Feodo, "45.33.32.156\n");
        std::fs::remove_dir(world.state()).expect("removed");
        std::fs::write(world.state(), "a file").expect("a file in its place");
        let (status, said) = world.run(0);
        assert_eq!(status, 0);
        assert!(said.contains("feodo: the version kept: "), "{said}");
    }

    #[test]
    fn a_publisher_that_cannot_be_reached_is_retried_four_times_and_alone() {
        let world = World::new("feed feodo\nfeed urlhaus\n");
        world.serve(Feed::Urlhaus, &published_zone(&["malware.example"]));
        // The first run reaches URLhaus and not Feodo Tracker: it asks to be
        // started again.
        let (status, said) = world.run_unreached(Feed::Feodo, 0);
        assert_eq!(status, RETRY, "{said}");
        assert!(
            said.contains("<3>atomos-feeds: feodo: fetching https://feodotracker.abuse.ch/")
                && said.contains("; asked again within minutes, retry 1 of 4; no version is kept"),
            "{said}"
        );
        assert_eq!(kept::unreached(&world.state(), Feed::Feodo), 1);
        assert_eq!(world.asked(Feed::Urlhaus), 1);
        // Each retry asks Feodo Tracker alone, until the fourth.
        for retry in 2..=RETRIES {
            let (status, said) = world.run_unreached(Feed::Feodo, u64::from(retry) * 60);
            assert_eq!(status, RETRY, "{said}");
            assert!(said.contains(&format!("retry {retry} of 4")), "{said}");
            assert!(!said.contains("urlhaus"), "{said}");
        }
        let (status, said) = world.run_unreached(Feed::Feodo, 900);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("; retried 4 times, it is asked with the quarter-hourly fetch"),
            "{said}"
        );
        assert_eq!(world.asked(Feed::Urlhaus), 1);
        // The quarter-hourly fetch asks every feed again, and retries none.
        let (status, said) = world.run_unreached(Feed::Feodo, 1_800);
        assert_eq!(status, 0, "{said}");
        assert!(!said.contains("retr"), "{said}");
        assert_eq!(world.asked(Feed::Urlhaus), 2);
        assert_eq!(kept::unreached(&world.state(), Feed::Feodo), RETRIES + 1);
        // Once it answers, the count is forgotten; a later outage is retried
        // again.
        world.serve(Feed::Feodo, "45.33.32.156\n");
        assert_eq!(world.run(2_700).0, 0);
        assert!(!kept::unreached_file(&world.state(), Feed::Feodo).exists());
        assert_eq!(world.run_unreached(Feed::Feodo, 3_600).0, RETRY);
        assert_eq!(world.run(3_660).0, 0);
        assert!(!kept::unreached_file(&world.state(), Feed::Feodo).exists());
        // A publisher that asked to be left alone is not asked while it
        // waits, and its count is left as it was.
        world.publish(
            Feed::Urlhaus,
            Document {
                status: Some(429),
                ..Document::default()
            },
        );
        assert_eq!(world.run(3_720).0, 0);
        std::fs::write(kept::unreached_file(&world.state(), Feed::Urlhaus), "2\n")
            .expect("written");
        let before = world.asked(Feed::Urlhaus);
        assert_eq!(world.run(3_780).0, 0);
        assert_eq!(world.asked(Feed::Urlhaus), before);
        assert_eq!(kept::unreached(&world.state(), Feed::Urlhaus), 2);
    }

    #[test]
    fn a_count_of_retries_that_cannot_be_kept_or_forgotten_is_said() {
        let world = World::new("feed feodo\n");
        std::fs::create_dir(kept::unreached_file(&world.state(), Feed::Feodo)).expect("in the way");
        // Never retried without a count, which would retry without end.
        let (status, said) = world.run_unreached(Feed::Feodo, 0);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("feodo: the version kept: ")
                && said.contains("it is not asked again before the quarter-hourly fetch"),
            "{said}"
        );
        world.serve(Feed::Feodo, "45.33.32.156\n");
        let (status, said) = world.run(60);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("<3>atomos-feeds: feodo: the version kept: "),
            "{said}"
        );
    }

    #[test]
    fn a_version_that_cannot_be_confirmed_or_withdrawn_is_said() {
        let world = World::new("feed feodo\n");
        world.publish(
            Feed::Feodo,
            Document {
                body: b"45.33.32.156\n".to_vec(),
                entity_tag: Some("\"1\"".to_owned()),
                ..Document::default()
            },
        );
        assert_eq!(world.run(0).0, 0);
        // What is known read, and nothing written where it goes: the state
        // directory closed to writing for one run.
        let state = world.state();
        let mode = |bits| {
            std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(bits))
                .expect("a mode");
        };
        mode(0o555);
        let (_, said) = world.run(60);
        mode(0o755);
        assert!(
            said.contains("<4>atomos-feeds: feodo: the version kept: "),
            "{said}"
        );
        // Past belief, with the zone's place taken.
        world.serve(Feed::Feodo, "nonsense\n");
        let zone_file = kept::zone_file(&state, Feed::Feodo);
        std::fs::remove_file(&zone_file).expect("removed");
        std::fs::create_dir(&zone_file).expect("a directory in its place");
        let (_, said) = world.run(Feed::Feodo.oldest() + 1);
        assert!(
            said.contains("could not be withdrawn: the version kept: "),
            "{said}"
        );
    }

    #[test]
    fn a_changed_zone_the_loader_cannot_be_told_of_is_an_error() {
        let world = World::new("feed feodo\n");
        world.serve(Feed::Feodo, "45.33.32.156\n");
        std::fs::create_dir(world.requests().join(CHANGED)).expect("a directory in its place");
        let (status, said) = world.run(0);
        assert_eq!(status, 2);
        assert!(
            said.contains("<3>atomos-feeds: a zone changed, and the resolver could not be told"),
            "{said}"
        );
    }

    #[test]
    fn anything_but_a_fetch_or_settings_that_do_not_read_are_refused() {
        let world = World::new("feed adblock\n");
        let mut journal = Vec::new();
        assert_eq!(
            run(
                [OsString::from("p")],
                &world.context(0),
                (&mut &b""[..], &mut std::io::sink()),
                &mut journal
            ),
            2
        );
        assert_eq!(
            String::from_utf8_lossy(&journal),
            "<3>atomos-feeds: asked []: atomos-feeds is started as `fetch`, `load`, `settle`, \
             `metrics`, `take changed`, `take listed`, `reload` and the zones it names, or `data` \
             and the program it fetches for, by its units\n"
        );
        // A program's data is fetched by the data's own run, which needs no
        // settings and names the programs it knows.
        let mut journal = Vec::new();
        assert_eq!(
            run(
                ["p", "data", "mail"].map(OsString::from),
                &world.context(0),
                (&mut &b""[..], &mut std::io::sink()),
                &mut journal
            ),
            2
        );
        assert!(
            String::from_utf8_lossy(&journal).contains("\"mail\" is no program atomos-feeds"),
            "{}",
            String::from_utf8_lossy(&journal)
        );
        // A request it does not know of is no request to take.
        let mut journal = Vec::new();
        let asked = ["p", "take", "resolved"].map(OsString::from);
        assert_eq!(
            run(
                asked,
                &world.context(0),
                (&mut &b""[..], &mut std::io::sink()),
                &mut journal
            ),
            2
        );
        assert!(
            String::from_utf8_lossy(&journal).contains("asked [\"take\", \"resolved\"]"),
            "{}",
            String::from_utf8_lossy(&journal)
        );
        let (status, said) = world.run(0);
        assert_eq!(status, 2);
        assert!(said.contains("its settings, "), "{said}");
        assert!(said.contains("adblock"), "{said}");
        std::fs::remove_file(world.directory.path().join("settings")).expect("removed");
        assert_eq!(world.run(0).0, 2);
    }

    /// `atomos-feeds take <request>` in `world`, at no moment in
    /// particular: its exit status, and what it said.
    fn taking(world: &World, request: &str) -> (u8, String) {
        let mut journal = Vec::new();
        let asked = ["atomos-feeds", "take", request].map(OsString::from);
        let status = run(
            asked,
            &world.context(0),
            (&mut &b""[..], &mut std::io::sink()),
            &mut journal,
        );
        (status, String::from_utf8(journal).expect("text"))
    }

    #[test]
    fn a_loader_takes_the_fetcher_s_request_before_it_reads_and_the_next_one_stays() {
        // A changed zone and a changed list leave a request each, which
        // each loader takes, settings or none: a loader's first step.
        let world = World::new("feed feodo\nblocked feodo\n");
        world.serve(Feed::Feodo, "50.16.16.211\n");
        assert_eq!(world.run(0).0, 0);
        std::fs::remove_file(world.directory.path().join("settings")).expect("removed");
        for request in [CHANGED, LISTED] {
            assert!(world.requests().join(request).is_file(), "{request}");
            assert_eq!(taking(&world, request), (0, String::new()));
            assert!(!world.requests().join(request).exists(), "{request}");
            // Taken where there is none -- a load the ruleset started -- it
            // is no failure.
            assert_eq!(taking(&world, request), (0, String::new()));
        }
        // Nor before the fetcher's first run made the directory.
        std::fs::remove_dir(world.requests()).expect("removed");
        assert_eq!(taking(&world, LISTED), (0, String::new()));
        // A request made after it was taken -- a list fetched while the
        // loader reads the one before -- stays for the next run.
        std::fs::create_dir(world.requests()).expect("made again");
        std::fs::write(
            world.directory.path().join("settings"),
            "feed feodo\nblocked feodo\n",
        )
        .expect("settings");
        assert_eq!(taking(&world, LISTED).0, 0);
        world.serve(Feed::Feodo, "50.16.16.211\n45.33.32.156\n");
        assert_eq!(world.run(Feed::Feodo.interval()).0, 0);
        assert!(world.requests().join(LISTED).is_file());
    }

    #[test]
    fn a_request_that_cannot_be_taken_is_an_error_its_loader_fails_on() {
        let world = World::new("feed feodo\nblocked feodo\n");
        // A directory in its place, which no unlink takes.
        std::fs::create_dir(world.requests().join(LISTED)).expect("in the way");
        let (status, said) = taking(&world, LISTED);
        assert_eq!(status, 2);
        assert!(
            said.starts_with(&format!(
                "<3>atomos-feeds: the request {} could not be taken: ",
                world.requests().join(LISTED).display()
            )),
            "{said}"
        );
    }

    /// DB-IP's database, packed as DB-IP packs it.
    fn packed(text: &str) -> Vec<u8> {
        use std::io::Write as _;
        let mut packing = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
        packing.write_all(text.as_bytes()).expect("packed");
        packing.finish().expect("packed")
    }

    #[test]
    fn the_firewall_s_feeds_are_kept_as_lists_and_asked_no_sooner_than_their_interval() {
        let world = World::new(
            "feed feodo\nfeed drop\nfeed countries\nblocked feodo\nblocked drop\ncountries DE\n",
        );
        world.serve(Feed::Feodo, "50.16.16.211\n2a01:4f8::1\n");
        world.serve(Feed::Drop, "; Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n");
        // This month's database is not published yet: the month before's.
        world.published.publish(
            "/countries/before",
            Document {
                body: packed("2.16.0.0,2.16.1.255,DE\n2.16.2.0,2.16.2.255,AT\n"),
                ..Document::default()
            },
        );
        let (status, said) = world.run(100);
        assert_eq!(status, 0, "{said}");
        assert_eq!(
            said,
            "<6>atomos-feeds: feodo: 2 entries, the zone changed\n\
             <6>atomos-feeds: drop: 1 entries, the list changed\n\
             <6>atomos-feeds: countries: 2 entries, the list changed\n"
        );
        let list = |feed| World::read(&kept::list_file(&world.state(), feed));
        assert!(
            list(Feed::Feodo).ends_with("\n50.16.16.211/32\n"),
            "{}",
            list(Feed::Feodo)
        );
        assert!(list(Feed::Drop).starts_with("; Spamhaus DROP: the netblocks"));
        // As Spamhaus published it, its date and copyright with it.
        assert!(
            list(Feed::Drop).ends_with("\n; Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n"),
            "{}",
            list(Feed::Drop)
        );
        assert!(
            list(Feed::Countries).contains(
                "# Published under CC BY 4.0, for any use, IP Geolocation by DB-IP \
                 (https://db-ip.com): https://creativecommons.org/licenses/by/4.0/\n"
            ),
            "{}",
            list(Feed::Countries)
        );
        assert!(
            list(Feed::Countries).ends_with("2.16.0.0,2.16.1.255,DE\n2.16.2.0,2.16.2.255,AT\n")
        );
        assert!(!kept::zone_file(&world.state(), Feed::Drop).exists());
        assert!(world.requests().join(LISTED).exists());
        // The versions' zone names the resolver's feeds alone.
        let versions = World::read(&world.state().join(kept::VERSIONS));
        assert!(!versions.contains("drop."), "{versions}");
        std::fs::remove_file(world.requests().join(LISTED)).expect("removed");
        assert!(world.changed());
        // Within their intervals, DROP and DB-IP are not asked again.
        let (status, said) = world.run(100 + 3599);
        assert_eq!(status, 0);
        assert_eq!(
            said,
            "<6>atomos-feeds: feodo: 2 entries, the zone as it was\n\
             <6>atomos-feeds: drop: 1 entries, asked 59 minutes ago, and again 1440 minutes \
             after that\n\
             <6>atomos-feeds: countries: 2 entries, asked 59 minutes ago, and again 1440 \
             minutes after that\n"
        );
        assert!(!world.requests().join(LISTED).exists());
        assert!(!world.changed());
        // A day on, DROP is asked again, and lists the same.
        let (_, said) = world.run(100 + 86_400);
        assert!(
            said.contains("drop: 1 entries, the list as it was\n"),
            "{said}"
        );
    }

    #[test]
    fn a_firewall_s_version_that_widens_shrinks_or_loses_a_country_is_refused() {
        let world = World::new(
            "feed drop\nfeed countries\nblocked drop\ncountries DE AT\nneeded 9.9.9.9 a \
             resolver the machine asks upstream\n",
        );
        world.serve(Feed::Drop, "9.9.0.0/16\n");
        world.published.publish(
            "/countries/now",
            Document {
                body: packed("2.16.0.0,2.16.1.255,DE\n"),
                ..Document::default()
            },
        );
        let (status, said) = world.run(100);
        assert_eq!(status, 0);
        // A needed address listed is said, and the version kept.
        assert!(
            said.contains(
                "<4>atomos-feeds: drop: it lists 9.9.9.9, a resolver the machine asks upstream, \
                 which is never dropped: the rest of the version is kept\n\
                 <6>atomos-feeds: drop: 1 entries, the list changed\n"
            ),
            "{said}"
        );
        assert!(
            said.contains(
                "<3>atomos-feeds: countries: what was fetched locates no range in AT, which a \
                 service is narrowed to; no version is kept"
            ),
            "{said}"
        );
        // Networks of the same count that hold far more addresses.
        world.serve(Feed::Drop, "9.0.0.0/8\n11.0.0.0/8\n12.0.0.0/8\n");
        let (_, said) = world.run(100 + Feed::Drop.interval());
        assert!(
            said.contains(
                "drop: what was fetched is refused: 50331648 addresses where the version kept, \
                 or the feed's usual reach, holds 16777216: more than the 33554432 it may widen \
                 to at once"
            ),
            "{said}"
        );
        // A month that takes more than a quarter of a set's addresses away,
        // against the version kept -- and, with none believed, the floor.
        let world = World::new("feed countries\ncountries DE\n");
        let month = |table: &str| {
            world.published.publish(
                "/countries/now",
                Document {
                    body: packed(table),
                    ..Document::default()
                },
            );
        };
        month("2.16.0.0,2.16.3.255,DE\n");
        assert_eq!(world.run(100).0, 0);
        month("2.16.0.0,2.16.2.255,DE\n2.16.3.0,2.16.3.255,FR\n");
        assert!(
            world
                .run(100 + 86_400)
                .1
                .contains("countries: 2 entries, the list changed")
        );
        month("2.16.0.0,2.16.1.255,DE\n2.16.2.0,2.16.3.255,FR\n");
        let (_, said) = world.run(100 + 2 * 86_400);
        assert!(
            said.contains(
                "countries: what was fetched is refused: the networks of countries.de would hold \
                 512 addresses where they hold 768: more than a quarter gone at once"
            ),
            "{said}"
        );
        let floor = world.directory.path().join("floor");
        std::fs::create_dir(&floor).expect("made");
        std::fs::write(
            kept::packed_file(&floor, Feed::Countries),
            packed("2.16.0.0,2.16.7.255,DE\n"),
        )
        .expect("laid");
        std::fs::write(
            kept::kept_file(&floor, Feed::Countries),
            "fetched 1\nsince 1\nentries 1\n",
        )
        .expect("laid");
        let late = 100 + 2 * 86_400 + Feed::Countries.oldest() + 86_400;
        let (_, said) = world.run(late);
        assert!(
            said.contains(
                "the networks of countries.de would hold 512 addresses where they hold 2048"
            ),
            "{said}"
        );
        // Of two that do not read, neither is a measure: no bound.
        std::fs::write(kept::packed_file(&floor, Feed::Countries), "not packed").expect("laid");
        assert!(
            world
                .run(late + 86_400)
                .1
                .contains("countries: 2 entries, the list changed")
        );
    }

    #[test]
    fn a_first_version_of_networks_is_held_to_the_feed_s_usual_reach_and_its_most() {
        let world = World::new("feed drop\nblocked drop\n");
        // No version kept: three /8s are more than twice DROP's usual reach.
        world.serve(Feed::Drop, "1.0.0.0/8\n2.0.0.0/8\n3.0.0.0/8\n");
        let (_, said) = world.run(100);
        assert!(
            said.contains(
                "drop: what was fetched is refused: 50331648 addresses where the version kept, \
                 or the feed's usual reach, holds 16777216: more than the 33554432 it may widen \
                 to at once"
            ),
            "{said}"
        );
        assert!(!kept::list_file(&world.state(), Feed::Drop).exists());
        // Six /8s are more than DROP ever holds.
        world.serve(
            Feed::Drop,
            "1.0.0.0/8\n2.0.0.0/8\n3.0.0.0/8\n4.0.0.0/8\n5.0.0.0/8\n6.0.0.0/8\n",
        );
        let (_, said) = world.run(200);
        assert!(
            said.contains(
                "drop: what was fetched is refused: 100663296 addresses, more than the 83886080 \
                 it ever holds"
            ),
            "{said}"
        );
        // Two are taken: twice the usual reach is a first version's bound.
        world.serve(Feed::Drop, "1.0.0.0/8\n2.0.0.0/8\n");
        let (_, said) = world.run(300);
        assert!(said.contains("drop: 2 entries, the list changed"), "{said}");
    }

    #[test]
    fn a_set_of_countries_is_held_to_the_floor_and_never_opened_to_the_internet() {
        let world = World::new("feed countries\ncountries DE\n");
        let month = |table: &str| {
            world.published.publish(
                "/countries/now",
                Document {
                    body: packed(table),
                    ..Document::default()
                },
            );
        };
        let floor = world.directory.path().join("floor");
        std::fs::create_dir(&floor).expect("made");
        std::fs::write(
            kept::packed_file(&floor, Feed::Countries),
            packed("2.16.0.0,2.16.7.255,DE\n"),
        )
        .expect("laid");
        std::fs::write(
            kept::kept_file(&floor, Feed::Countries),
            "fetched 1\nsince 1\nentries 1\n",
        )
        .expect("laid");
        // Each month within a quarter of the one before, and of the floor's
        // 2048 addresses...
        for (day, last) in [(0, 6), (1, 5)] {
            month(&format!("2.16.0.0,2.16.{last}.255,DE\n"));
            let (_, said) = world.run(100 + day * 86_400);
            assert!(
                said.contains("countries: 1 entries, the list changed"),
                "{said}"
            );
        }
        // ...until one is within a quarter of the version kept, and not of
        // the floor: what the loader would refuse is never kept.
        month("2.16.0.0,2.16.4.255,DE\n");
        let (_, said) = world.run(100 + 2 * 86_400);
        assert!(
            said.contains(
                "countries: what was fetched is refused: the networks of countries.de would hold \
                 1280 addresses where they hold 2048: more than a quarter gone at once"
            ),
            "{said}"
        );
        // A month that locates four /8s in Germany opens it to them.
        month("1.0.0.0,4.255.255.255,DE\n");
        let (_, said) = world.run(100 + 3 * 86_400);
        assert!(
            said.contains(
                "countries: what was fetched is refused: the networks of countries.de would hold \
                 67108864 addresses where they hold 1536: more than the 131072 they may open to \
                 at once"
            ),
            "{said}"
        );
        // And one that locates the internet there does not read.
        month("1.0.0.0,223.255.255.255,DE\n");
        let (_, said) = world.run(100 + 4 * 86_400);
        assert!(
            said.contains(
                "countries: what was fetched is no database of countries: line 1, \
                 \"1.0.0.0,223.255.255.255,DE\", is no range of a country: it makes a range of a \
                 country wider than four /8s, which none is"
            ),
            "{said}"
        );
    }

    #[test]
    fn a_firewall_s_version_that_does_not_read_is_refused() {
        let world = World::new("feed drop\nfeed countries\nblocked drop\ncountries DE AT\n");
        world.serve(Feed::Drop, "10.0.0.0/8\n");
        world.published.publish(
            "/countries/now",
            Document {
                body: packed("2.16.0.0,2.16.1.255\n"),
                ..Document::default()
            },
        );
        let (_, said) = world.run(200);
        assert!(
            said.contains("drop: what was fetched is no list of networks: line 1"),
            "{said}"
        );
        assert!(
            said.contains("countries: what was fetched is no database of countries: line 1"),
            "{said}"
        );
        // Both months absent.
        world.published.publish(
            "/countries/now",
            Document {
                status: Some(404),
                ..Document::default()
            },
        );
        let (_, said) = world.run(300);
        assert!(
            said.contains(
                "countries: there is nothing at \
                 https://download.db-ip.com/free/dbip-country-lite-<month>.csv.gz (404)"
            ),
            "{said}"
        );
    }

    #[test]
    fn a_firewall_s_version_past_belief_is_withdrawn_and_its_list_removed() {
        let world = World::new("feed drop\nfeed countries\nblocked drop\ncountries DE\n");
        world.serve(Feed::Drop, "1.10.16.0/20\n");
        world.published.publish(
            "/countries/now",
            Document {
                body: packed("2.16.0.0,2.16.1.255,DE\n"),
                ..Document::default()
            },
        );
        assert_eq!(world.run(0).0, 0);
        for path in ["/drop/", "/countries/now"] {
            world.published.publish(
                path,
                Document {
                    status: Some(500),
                    ..Document::default()
                },
            );
        }
        let (_, said) = world.run(Feed::Countries.oldest() + 1);
        assert!(
            said.contains("is withdrawn: it blocks nothing until a version is fetched again"),
            "{said}"
        );
        assert!(
            said.contains(
                "is withdrawn: it narrows by the database the image carries until a version is \
                 fetched again"
            ),
            "{said}"
        );
        assert!(!kept::list_file(&world.state(), Feed::Drop).exists());
        assert!(!kept::list_file(&world.state(), Feed::Countries).exists());
        assert!(world.requests().join(LISTED).exists());
        // A list changed that the firewall cannot be told of.
        std::fs::remove_file(world.requests().join(LISTED)).expect("removed");
        std::fs::create_dir(world.requests().join(LISTED)).expect("a directory in its place");
        world.serve(Feed::Drop, "1.10.16.0/20\n");
        let (status, said) = world.run(Feed::Countries.oldest() + 2);
        assert_eq!(status, 2);
        assert!(
            said.contains("<3>atomos-feeds: a list changed, and the firewall could not be told"),
            "{said}"
        );
    }

    #[test]
    fn a_zone_says_who_publishes_it_and_under_which_terms() {
        let lines = about(Feed::Feodo);
        assert_eq!(
            lines,
            [
                "abuse.ch Feodo Tracker: the addresses of botnets' command-and-control servers.",
                "Published under CC0 1.0, for any use: https://abuse.ch/terms-of-use/",
                "Fetched from https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt \
                 by atomos-feeds.",
            ]
        );
        let context = Context::of_the_machine(Checked::Not(Unchecked::TestAuthority));
        assert_eq!(context.directory, Path::new(DIRECTORY));
        assert_eq!(context.requests, Path::new(REQUESTS));
        assert!(format!("{context:?}").contains("/etc/atomos/feeds"));
        assert!(format!("{context:?}").contains("/run/atomos-feeds-sets/metrics"));
        assert!(format!("{context:?}").contains("/usr/share/atomos-feeds"));
        assert!(
            resolved("localhost")
                .iter()
                .any(|address: &IpAddr| address.is_loopback())
        );
        assert_eq!(resolved(""), Vec::<IpAddr>::new());
    }
}
