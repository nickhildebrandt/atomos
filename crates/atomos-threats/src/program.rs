// SPDX-License-Identifier: Apache-2.0

//! One run of the fetcher, `atomos-threats fetch`, which its unit starts at
//! boot and its timer every quarter of an hour (decision 0089): every feed
//! the settings name asked whether it changed, read, checked and kept, each
//! apart from the others -- a feed that fails keeps its last good version,
//! and the rest go on. Where a zone changed, the versions' zone
//! ([`crate::zone::VERSIONS`]) is written again, then the file
//! [`kept::CHANGED`], and its path unit starts the loader, which tells the
//! resolver to read the zones again. Until a feed's first version is kept,
//! the resolver has no file for its zone, says so once, and refuses nothing
//! by it -- Unbound 1.26 starts on a zone file that is not there.
//!
//! Each version kept refuses the feed's canary beside what it lists
//! ([`Feed::canary`]). A feed of addresses is written as atomos's own zone;
//! a provider's own zone is kept as it was published and included by one of
//! atomos's ([`zone::including`]).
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
//! fetch, its settings do not read, or the resolver could not be told of a
//! changed zone.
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
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs as _};
use std::path::{Path, PathBuf};

use atomos_journal::Priority;

use crate::feed::{self, Feed, Format};
use crate::fetch::{self, Answer};
use crate::kept::{self, Kept, Version};
use crate::settings::{self, CREDENTIAL, Settings};
use crate::zone::{self, Action, Trigger};
use crate::{addresses, rpz};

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

/// A feed's address, with the key in it: [`Feed::url`] on a machine.
pub type Locating = Box<dyn Fn(Feed, &str) -> String>;

/// The addresses a name resolves to, none where it does not: the machine's
/// own resolver, on a machine.
pub type Resolving = Box<dyn Fn(&str) -> Vec<IpAddr>>;

/// The state directory systemd makes for the fetcher, where it keeps every
/// feed's last good version.
pub const DIRECTORY: &str = "/var/lib/atomos-threats";

/// What a run is given beside its arguments: on a machine, the places of the
/// settings, the state and the credentials, the HTTPS client, the moment,
/// each feed's address and the machine's resolver; in a test, what the test
/// stands in for.
pub struct Context {
    /// The settings the build wrote.
    pub settings: PathBuf,
    /// Where every feed's last good version is kept.
    pub directory: PathBuf,
    /// Where systemd put the unit's credentials, if it did.
    pub credentials: Option<PathBuf>,
    /// What the feeds are fetched with.
    pub agent: ureq::Agent,
    /// Now, in seconds since 1970.
    pub now: u64,
    /// A feed's address, with the key in it.
    pub url: Locating,
    /// The addresses a name the machine never refuses resolves to.
    pub resolving: Resolving,
}

impl std::fmt::Debug for Context {
    /// The places, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Context")
            .field("settings", &self.settings)
            .field("directory", &self.directory)
            .field("credentials", &self.credentials)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// The context on a machine: its settings and state, the credentials
    /// systemd names in `$CREDENTIALS_DIRECTORY`, the machine's client and
    /// resolver, and now.
    #[must_use]
    pub fn of_the_machine() -> Self {
        Self {
            settings: PathBuf::from(settings::FILE),
            directory: PathBuf::from(DIRECTORY),
            credentials: std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from),
            agent: fetch::agent(),
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            url: Box::new(Feed::url),
            resolving: Box::new(resolved),
        }
    }
}

/// The addresses `name` resolves to through the machine's resolver, none
/// where it does not.
fn resolved(name: &str) -> Vec<IpAddr> {
    (name, 0).to_socket_addrs().map_or_else(
        |_| Vec::new(),
        |found| found.map(|socket| socket.ip()).collect(),
    )
}

/// Why a feed's version was not kept.
#[derive(Debug, thiserror::Error)]
enum Failure {
    /// abuse.ch's key could not be read.
    #[error("abuse.ch's key, the credential {CREDENTIAL}, could not be read")]
    Key(#[source] std::io::Error),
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
    /// A version that read, and is refused.
    #[error("what was fetched is refused")]
    Refused(#[from] kept::Refusal),
    /// What is kept could not be read or written.
    #[error("the version kept")]
    Kept(#[source] std::io::Error),
}

/// What became of a feed whose publisher was asked.
enum Outcome {
    /// A new version, kept: how many entries, and whether its zone changed.
    Kept(usize, bool),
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
    journal: &mut dyn Write,
) -> u8 {
    let rest: Vec<OsString> = arguments.into_iter().skip(1).collect();
    if rest != [OsString::from("fetch")] {
        say(
            journal,
            Priority::Error,
            format_args!("asked {rest:?}: atomos-threats is started as `fetch` by its units"),
        );
        return 2;
    }
    let settings = match std::fs::read_to_string(&context.settings)
        .map_err(|error| atomos_journal::said(&error))
        .and_then(|text| settings::read(&text).map_err(|error| atomos_journal::said(&error)))
    {
        Ok(settings) => settings,
        Err(why) => {
            say(
                journal,
                Priority::Error,
                format_args!("its settings, {}: {why}", context.settings.display()),
            );
            return 2;
        }
    };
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
    let (mut changed, mut again) = (false, false);
    for &feed in asking {
        let asked = asked(feed, &settings, context, journal);
        changed |= asked.changed;
        again |= asked.again;
    }
    if changed
        && let Err(error) = kept::replaced(
            &context.directory.join(kept::VERSIONS),
            versions(&settings, &context.directory).as_bytes(),
        )
        .and_then(|()| {
            kept::replaced(
                &context.directory.join(kept::CHANGED),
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

/// What became of a feed in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Asked {
    /// Its zone changed.
    changed: bool,
    /// Its publisher could not be reached, and is to be asked again soon.
    again: bool,
}

/// `feed`'s publisher asked, unless it asked to be left alone, and what
/// became of it said.
fn asked(feed: Feed, settings: &Settings, context: &Context, journal: &mut dyn Write) -> Asked {
    let before = match kept::known(&context.directory, feed) {
        Ok(before) => before,
        Err(error) => {
            let failure = Failure::Kept(error);
            say(
                journal,
                Priority::Error,
                format_args!("{}: {}", feed.word(), atomos_journal::said(&failure)),
            );
            return Asked::default();
        }
    };
    let waiting = kept::waiting(&context.directory, feed).filter(|until| *until > context.now);
    let outcome = match waiting {
        Some(until) => Ok(Outcome::Waiting(until)),
        None => fetched(feed, settings, before.as_ref(), context),
    };
    let (again, retried) = match &outcome {
        Err(Failure::Fetch(error)) if !error.reached => unreached(feed, context, journal),
        // Left alone, it was not asked: what it answered before stands.
        Ok(Outcome::Waiting(_)) if waiting.is_some() => (false, String::new()),
        _ => {
            if let Err(error) = kept::reached(&context.directory, feed) {
                let failure = Failure::Kept(error);
                say(
                    journal,
                    Priority::Error,
                    format_args!("{}: {}", feed.word(), atomos_journal::said(&failure)),
                );
            }
            (false, String::new())
        }
    };
    let changed = match outcome {
        Ok(Outcome::Kept(entries, changed)) => {
            say(
                journal,
                Priority::Info,
                format_args!(
                    "{}: {entries} entries, the zone {}",
                    feed.word(),
                    if changed { "changed" } else { "as it was" }
                ),
            );
            changed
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
            false
        }
        Ok(Outcome::Waiting(until)) => {
            let why = format!(
                "its publisher asked to be left alone for {} more minutes",
                until.saturating_sub(context.now).div_ceil(60)
            );
            if waiting.is_none()
                && let Err(error) = kept::wait(&context.directory, feed, until)
            {
                let failure = Failure::Kept(error);
                say(
                    journal,
                    Priority::Error,
                    format_args!("{}: {}", feed.word(), atomos_journal::said(&failure)),
                );
            }
            unbelieved(feed, before.as_ref(), &why, context, journal)
        }
        Err(failure) => unbelieved(
            feed,
            before.as_ref(),
            &format!("{}{retried}", atomos_journal::said(&failure)),
            context,
            journal,
        ),
    };
    Asked { changed, again }
}

/// `feed`'s publisher, which could not be reached, counted: whether it is
/// to be asked again soon, and what is said of that after the failure.
fn unreached(feed: Feed, context: &Context, journal: &mut dyn Write) -> (bool, String) {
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
                atomos_journal::said(&failure)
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
    before: Option<&Kept>,
    context: &Context,
) -> Result<Outcome, Failure> {
    let key = if feed.keyed() {
        let place = context
            .credentials
            .as_deref()
            .unwrap_or_else(|| Path::new("/nonexistent"))
            .join(CREDENTIAL);
        let text = std::fs::read_to_string(place).map_err(Failure::Key)?;
        feed::key(&text)?.as_text().to_owned()
    } else {
        String::new()
    };
    let url = (context.url)(feed, &key);
    let (text, tag, modified) =
        match fetch::fetched(&context.agent, feed, &url, &key, before, context.now)? {
            Answer::Version {
                text,
                tag,
                modified,
            } => (text, tag, modified),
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
    };
    let version = match feed.format() {
        Format::Addresses => {
            let listed = addresses::read(&text)?;
            kept::checked(feed, before, context.now, listed.len())?;
            kept::covering(&listed, &needed(settings, context))?;
            let mut triggers: Vec<Trigger> = listed.iter().copied().map(Trigger::Address).collect();
            // The canary is the zone's, never the feed's: it is not counted.
            triggers.push(Trigger::Name(feed.canary()));
            Version {
                zone: zone::written(&feed.zone(), &about(feed), Action::Blocked, &triggers),
                published: None,
                kept: kept(listed.len()),
            }
        }
        Format::Zone => {
            let names = rpz::read(&text)?;
            kept::checked(feed, before, context.now, names.len())?;
            Version {
                zone: zone::including(
                    &about(feed),
                    &kept::published_file(Path::new(DIRECTORY), feed),
                    &feed.canary(),
                ),
                published: Some(text),
                kept: kept(names.len()),
            }
        }
    };
    let changed = kept::keep(&context.directory, feed, &version, before).map_err(Failure::Kept)?;
    Ok(Outcome::Kept(version.kept.entries, changed))
}

/// The addresses a feed of addresses may never list, each with what it is
/// to the machine: its upstream resolvers, and every address a name it
/// never refuses resolves to now.
fn needed(settings: &Settings, context: &Context) -> Vec<(IpAddr, String)> {
    let mut needed: Vec<(IpAddr, String)> = settings
        .upstream
        .iter()
        .map(|address| (*address, "a resolver the machine asks upstream".to_owned()))
        .collect();
    for passed in &settings.passed {
        for address in (context.resolving)(passed.as_text()) {
            needed.push((
                address,
                format!("an address of {passed}, which the machine never refuses"),
            ));
        }
    }
    needed
}

/// The comment lines a feed's zone opens with: who publishes it, what it
/// lists, and the terms.
#[must_use]
pub fn about(feed: Feed) -> Vec<String> {
    vec![
        format!("{}: {}.", feed.provider(), feed.lists()),
        format!("Published under {}: {}", feed.terms(), feed::TERMS),
        format!("Fetched from {} by atomos-threats.", feed.address()),
    ]
}

/// The versions' zone: each feed's kept version, since when and how many
/// entries, as a TXT record under its [`Feed::version`] name.
fn versions(settings: &Settings, directory: &Path) -> String {
    let records: Vec<(crate::name::Name, String)> = settings
        .feeds
        .iter()
        .filter_map(|&feed| {
            kept::known(directory, feed)
                .ok()
                .flatten()
                .map(|kept| (feed.version(), kept.stated()))
        })
        .collect();
    zone::stated(
        zone::VERSIONS,
        &["The version of each feed the machine keeps, as atomos-threats wrote it.".to_owned()],
        &records,
    )
}

/// Say that `feed`'s publisher could not be believed now, for `why`, with
/// what is kept of it in its place -- and withdraw that where it is past
/// [`Feed::oldest`]: whether its zone changed.
fn unbelieved(
    feed: Feed,
    before: Option<&Kept>,
    why: &str,
    context: &Context,
    journal: &mut dyn Write,
) -> bool {
    let word = feed.word();
    let Some(before) = before else {
        say(
            journal,
            Priority::Error,
            format_args!("{word}: {why}; no version is kept, and it blocks nothing"),
        );
        return false;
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
        return false;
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
        return false;
    }
    let canary = zone::written(
        &feed.zone(),
        &about(feed),
        Action::Blocked,
        &[Trigger::Name(feed.canary())],
    );
    let withdrawn = kept::withdrawn(before, canary, context.now);
    match kept::keep(&context.directory, feed, &withdrawn, Some(before)) {
        Ok(changed) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "{word}: {why}; the version fetched {} days ago is older than the {} days \
                     a version of it is believed, and is withdrawn: it blocks nothing but its \
                     canary until a version is fetched again",
                    age / 86_400,
                    feed.oldest() / 86_400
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
                    atomos_journal::said(&failure)
                ),
            );
            false
        }
    }
}

/// Says `text` to `journal` at `priority`, as a line journald reads from
/// standard error: the one place the program writes a line (§5d rule 27).
fn say(journal: &mut dyn Write, priority: Priority, text: impl std::fmt::Display) {
    // The journal is standard error; a line it does not take is a line
    // nobody could be told of.
    let _ = writeln!(journal, "{priority}atomos-threats: {text}");
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};

    use atomos_testkit::published::{Document, Published};

    use super::{Context, DIRECTORY, RETRIES, RETRY, about, resolved, run};
    use crate::feed::Feed;
    use crate::kept;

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

    struct World {
        published: Published,
        directory: tempfile::TempDir,
    }

    impl World {
        fn new(settings: &str) -> Self {
            let published = Published::start();
            let directory = tempfile::tempdir().expect("a directory");
            std::fs::create_dir(directory.path().join("state")).expect("the state");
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

        fn publish(&self, feed: Feed, document: Document) {
            let key = if feed.keyed() { KEY } else { "" };
            self.published
                .publish(&format!("/{}/{key}", feed.word()), document);
        }

        fn serve(&self, feed: Feed, body: &str) {
            self.publish(
                feed,
                Document {
                    body: body.as_bytes().to_vec(),
                    ..Document::default()
                },
            );
        }

        fn context(&self, now: u64) -> Context {
            Context {
                settings: self.directory.path().join("settings"),
                directory: self.state(),
                credentials: Some(self.directory.path().join("credentials")),
                agent: atomos_https::agent_trusting_only(
                    crate::fetch::configuration(),
                    self.published.pem(),
                )
                .expect("an agent"),
                now,
                // Where the publisher serves each feed: `/<word>/<key>`.
                url: Box::new({
                    let base = self.published.url("");
                    move |feed, key| format!("{base}/{}/{key}", feed.word())
                }),
                // The machine's update host, at one address.
                resolving: Box::new(|name| {
                    if name == "updates.example.net" {
                        vec!["130.89.148.77".parse().expect("an address")]
                    } else {
                        Vec::new()
                    }
                }),
            }
        }

        fn run(&self, now: u64) -> (u8, String) {
            Self::run_in(&self.context(now))
        }

        fn run_in(context: &Context) -> (u8, String) {
            let mut journal = Vec::new();
            let status = run(
                [OsString::from("atomos-threats"), OsString::from("fetch")],
                context,
                &mut journal,
            );
            (status, String::from_utf8(journal).expect("text"))
        }

        /// A run at `now` in which `feed`'s publisher cannot be reached: its
        /// address a port held and never listening, which refuses at once.
        fn run_unreached(&self, feed: Feed, now: u64) -> (u8, String) {
            let (_held, closed) = atomos_testkit::listening::refusing();
            let mut context = self.context(now);
            let base = self.published.url("");
            context.url = Box::new(move |asked, key| {
                if asked == feed {
                    format!("https://{closed}/")
                } else {
                    format!("{base}/{}/{key}", asked.word())
                }
            });
            Self::run_in(&context)
        }

        /// How often the publisher was asked for `feed`.
        fn asked(&self, feed: Feed) -> usize {
            let prefix = format!("/{}/", feed.word());
            self.published
                .heard()
                .iter()
                .filter(|heard| heard.path.starts_with(&prefix))
                .count()
        }

        fn state(&self) -> PathBuf {
            self.directory.path().join("state")
        }

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).expect("a file")
        }

        fn zone(&self, feed: Feed) -> String {
            Self::read(&kept::zone_file(&self.state(), feed))
        }

        fn known(&self, feed: Feed) -> kept::Kept {
            kept::known(&self.state(), feed)
                .expect("readable")
                .expect("kept")
        }

        fn changed(&self) -> bool {
            let place = self.state().join(kept::CHANGED);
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
            "<6>atomos-threats: feodo: 1 entries, the zone changed\n\
             <6>atomos-threats: urlhaus: 1 entries, the zone changed\n"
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
            "<6>atomos-threats: feodo: 1 entries, unchanged at its publisher\n\
             <6>atomos-threats: urlhaus: 1 entries, the zone as it was\n"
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
            "<4>atomos-threats: urlhaus: what was fetched is no response policy zone of \
             blocked names: line 5, \"$INCLUDE /etc/shadow\", is a directive other than `$TTL \
             <seconds>`; the version fetched 3 hours ago is kept, 1 entries\n\
             <6>atomos-threats: feodo: 1 entries, the zone changed\n"
        );
        assert_eq!(world.zone(Feed::Urlhaus), good);
        // Past two days, URLhaus's version is withdrawn: the canary alone.
        let late = Feed::Urlhaus.oldest() + 3600;
        world.changed();
        let (status, said) = world.run(late);
        assert_eq!(status, 0);
        assert!(
            said.starts_with("<3>atomos-threats: urlhaus: ")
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
    fn a_version_that_lists_an_address_the_machine_needs_is_refused() {
        let world = World::new("feed feodo\nupstream 9.9.9.9\npassed updates.example.net\n");
        world.serve(Feed::Feodo, "45.33.32.156\n9.9.9.9\n");
        let (status, said) = world.run(0);
        assert_eq!(status, 0);
        assert!(
            said.contains(
                "feodo: what was fetched is refused: it lists 9.9.9.9, a resolver the machine \
                 asks upstream; no version is kept"
            ),
            "{said}"
        );
        world.serve(Feed::Feodo, "45.33.32.156\n130.89.148.77\n");
        let (_, said) = world.run(0);
        assert!(
            said.contains(
                "it lists 130.89.148.77, an address of updates.example.net, which the machine \
                 never refuses"
            ),
            "{said}"
        );
        world.serve(Feed::Feodo, "45.33.32.156\n");
        assert!(
            world
                .run(0)
                .1
                .contains("feodo: 1 entries, the zone changed")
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
            "<3>atomos-threats: threatfox: its publisher asked to be left alone for 10 more \
             minutes; no version is kept, and it blocks nothing\n"
        );
        assert_eq!(kept::waiting(&world.state(), Feed::Threatfox), Some(1_600));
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
        assert_eq!(kept::waiting(&world.state(), Feed::Threatfox), None);
        // Where the wait cannot be remembered, it is said, and the next run
        // asks again.
        std::fs::create_dir(kept::waiting_file(&world.state(), Feed::Threatfox))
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
            said.contains("<3>atomos-threats: threatfox: the version kept: "),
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
                "<3>atomos-threats: threatfox: abuse.ch's key, the credential feeds_key, could \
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
            said.contains("feodo: fetching https://feodotracker.abuse.ch/"),
            "{said}"
        );
        // What is kept does not read.
        std::fs::write(kept::kept_file(&world.state(), Feed::Feodo), "nonsense").expect("written");
        let (_, said) = world.run(0);
        assert!(
            said.contains("<3>atomos-threats: feodo: the version kept: "),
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
            said.contains("<3>atomos-threats: feodo: fetching https://feodotracker.abuse.ch/")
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
            said.contains("<3>atomos-threats: feodo: the version kept: "),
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
        // A directory where what is known goes, once it is read.
        let state = world.state();
        let kept_file = kept::kept_file(&state, Feed::Feodo);
        let text = World::read(&kept_file);
        std::fs::remove_file(&kept_file).expect("removed");
        std::fs::create_dir(format!("{}.new", kept_file.display())).expect("in the way");
        std::fs::write(&kept_file, &text).expect("kept again");
        let (_, said) = world.run(60);
        assert!(
            said.contains("<4>atomos-threats: feodo: the version kept: "),
            "{said}"
        );
        // Past belief, with the zone's place taken.
        world.serve(Feed::Feodo, "nonsense\n");
        std::fs::create_dir(format!(
            "{}.new",
            kept::zone_file(&state, Feed::Feodo).display()
        ))
        .expect("in the way");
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
        std::fs::create_dir(world.state().join(kept::CHANGED)).expect("a directory in its place");
        let (status, said) = world.run(0);
        assert_eq!(status, 2);
        assert!(
            said.contains("<3>atomos-threats: a zone changed, and the resolver could not be told"),
            "{said}"
        );
    }

    #[test]
    fn anything_but_a_fetch_or_settings_that_do_not_read_are_refused() {
        let world = World::new("feed adblock\n");
        let mut journal = Vec::new();
        assert_eq!(
            run([OsString::from("p")], &world.context(0), &mut journal),
            2
        );
        assert_eq!(
            String::from_utf8_lossy(&journal),
            "<3>atomos-threats: asked []: atomos-threats is started as `fetch` by its units\n"
        );
        let (status, said) = world.run(0);
        assert_eq!(status, 2);
        assert!(said.contains("its settings, "), "{said}");
        assert!(said.contains("adblock"), "{said}");
        std::fs::remove_file(world.directory.path().join("settings")).expect("removed");
        assert_eq!(world.run(0).0, 2);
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
                 by atomos-threats.",
            ]
        );
        let context = Context::of_the_machine();
        assert_eq!(context.directory, Path::new(DIRECTORY));
        assert!(format!("{context:?}").contains("/etc/atomos/threats"));
        assert!(
            resolved("localhost")
                .iter()
                .any(|address: &IpAddr| address.is_loopback())
        );
        assert_eq!(resolved(""), Vec::<IpAddr>::new());
    }
}
