// SPDX-License-Identifier: Apache-2.0

//! Determines the public address and keeps the record current.
//!
//! A service of its own on the target system, not a thread in
//! [`atomos-keyring`](../atomos_keyring/index.html). The keyring answers a local
//! socket and makes no outbound request; this one makes outbound requests and
//! answers nothing. Keeping them apart means the process that talks to the
//! outside has no reason to be reachable from anywhere (§5).
//!
//! It runs under systemd as a user of its own, with the rights it needs and no
//! others, and it reaches the vault for **one** secret: the credential for the
//! service whose record it updates, which the keyring gives its unit and nobody
//! else (Q-019, decision 0033).
//!
//! What it does, in a loop: learn the address -- from the public network's
//! interface, woken by the kernel's announcement of each change, or from
//! `address_from` every so often -- and where it differs from the one last
//! kept, keep it. A provider that says to stop is not asked again until the
//! service starts anew; one that says to wait is waited for; one that cannot
//! be reached is asked again a minute later. The last address kept is kept;
//! none is guessed (§13). What it says goes to the journal, each line with
//! its priority.
//!
//! It takes no word of its own ([`atomos_dyndns::command_line`]) and
//! answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::ops::ControlFlow;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::base64;
use atomos_cryptography::tls::revocation::Checked;
use atomos_dyndns::command_line::COMMAND_LINE;
use atomos_dyndns::dyndns2::{self, Outcome};
use atomos_dyndns::settings::{self, Keeping, Settings, Source};
use atomos_dyndns::{address, service, tsig, update};
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor, Systemd, Watch};
use atomos_revocation::machine::{Machine, Unopened};
use atomos_secret::{SecretString, credential};

/// How often the interface is asked again with nothing announced: what a
/// missed announcement can cost at most.
const RECHECK: Duration = Duration::from_secs(600);

/// How long after a provider that could not be reached it is asked again.
const RETRY: Duration = Duration::from_secs(60);

/// The least time between two updates: what a record lives (`update::TTL`).
/// An address that changes again within it -- a link that comes and goes --
/// is kept once it has passed, as the address it is then, rather than at
/// every change: a provider counts updates, and blocks a name that has too
/// many.
const SPACING: Duration = Duration::from_secs(update::TTL as u64);

/// Why the service stops, or the address could not be learned or kept.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// The settings could not be read.
    #[error("reading {}: {why}", settings::FILE)]
    Unread {
        /// What the system said.
        why: std::io::Error,
    },
    /// The settings do not read.
    #[error(transparent)]
    Settings(#[from] settings::Error),
    /// systemd handed the service no credentials.
    #[error(
        "systemd handed the service no credentials; its unit loads the secret from the keyring"
    )]
    Uncredentialed,
    /// The credential could not be read.
    #[error("reading the secret the keyring gave the unit")]
    Credential(#[source] credential::Error),
    /// The kernel's announcements could not be listened for.
    #[error("listening for the kernel's addresses: {why}")]
    Unwatched {
        /// What the system said.
        why: std::io::Error,
    },
    /// The kernel's announcements could not be waited for.
    #[error("waiting for the kernel's addresses: {why}")]
    Unwaited {
        /// What the system said.
        why: std::io::Error,
    },
    /// The kernel could not be asked for an interface's addresses.
    #[error("asking the kernel for {name}'s addresses: {why}")]
    Interface {
        /// The interface.
        name: String,
        /// What the system said.
        why: std::io::Error,
    },
    /// The address could not be had from where it is asked.
    #[error(transparent)]
    Asked(#[from] service::Error),
    /// A server that is none.
    #[error("{server:?} is no server")]
    Serverless {
        /// What the settings say.
        server: String,
    },
    /// A key in the vault that is not base64.
    #[error("the key in the vault is not base64, as tsig-keygen prints a key's secret")]
    NotBase64,
    /// A secret that could not be held as a key.
    #[error(transparent)]
    Unkeyed(#[from] tsig::Unkeyed),
    /// The dyndns2 provider could not be asked.
    #[error(transparent)]
    Dyndns2(#[from] dyndns2::Error),
    /// An update that failed, said with every cause under it.
    #[error("{}", atomos_error::said(why))]
    Unkept {
        /// What the update said.
        why: update::Error,
    },
    /// No randomness for a message's id.
    #[error("the machine's randomness could not be had")]
    Unrandom,
    /// No TLS client over the machine's trust store, which the zone's
    /// primary is checked against.
    #[error("making a TLS client over the machine's trust store")]
    Untrusting(#[source] atomos_cryptography::tls::Error),
    /// No revocation source of the machine's, which every TLS client of
    /// the program judges its server's chain by.
    #[error("making the machine's revocation source")]
    Unopened(#[source] Unopened),
}

/// Says `text` to the journal at `priority`, through the process's
/// journal (decision 0256), from the line that calls it: the one place the
/// program writes a line (§5d rule 27).
#[track_caller]
fn say(priority: Priority, text: impl std::fmt::Display) {
    say_to(&mut atomos_journal::Process, priority, text);
}

/// [`say`] to `journal`, from the line that calls it.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
fn say_to(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    journal.record(&atomos_journal::entry::Entry::unidentified(
        priority,
        &format!("atomos-dyndns: {text}"),
    ));
}

/// [`say`], the words written as `format!` takes them; `to journal;`
/// before them says them to that [`atomos_journal::Journal`] instead, from
/// the line that says them.
macro_rules! say {
    (to $journal:expr; $priority:expr, $($words:tt)+) => {
        say_to($journal, $priority, format_args!($($words)+))
    };
    ($priority:expr, $($words:tt)+) => {
        say($priority, format_args!($($words)+))
    };
}

/// What the loop looks at the record with: the source of the address, for
/// what it says it learned, and the name kept.
#[derive(Clone, Copy)]
struct Kept<'a> {
    /// Where the address is learned.
    source: &'a Source,
    /// The name whose record it is.
    domain: &'a str,
}

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return ExitCode::from(status);
    }
    match run() {
        Ok(never) => match never {},
        Err(error) => {
            say!(Priority::Error, "{}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<Infallible, Error> {
    let written = std::fs::read(settings::FILE).map_err(|why| Error::Unread { why })?;
    let settings = settings::read(&written)?;
    // The machine's revocation source, made once and renewed on a thread
    // of its own: the loop waits on the kernel's addresses, or sleeps until
    // it asks again, and on nothing else.
    let checked = Checked::By(Machine::open().map_err(Error::Unopened)?);
    let keeper = Keeper::new(
        &settings,
        &secret(credential::directory().as_deref())?,
        checked.clone(),
    )?;
    say!(Priority::Info, "{}", settings.said());
    serve(
        &settings,
        keeper,
        checked,
        &Instant::now,
        (&mut atomos_journal::Process, &mut Systemd::of_the_process()),
    )
}

/// The loop itself, timed by `clock`, read once a turn ([`Record::turn`]):
/// the machine's monotonic clock in the service; in a test, a clock of the
/// test's own, which stands still until the test moves it on -- a minute of
/// the service's is then as long as the test takes to say it is over, rather
/// than a minute of the machine's. Its HTTPS client judges each chain as
/// `checked` says.
/// `supervisor` is told the loop is alive at every beat of its watchdog,
/// which the machine's clock times, as systemd's does
/// (D-20261224-1434-20).
fn serve(
    settings: &Settings,
    mut keeper: Keeper,
    checked: Checked,
    clock: &dyn Fn() -> Instant,
    (journal, supervisor): (&mut dyn atomos_journal::Journal, &mut dyn Supervisor),
) -> Result<Infallible, Error> {
    let mut watched = Watch::of(&*supervisor, Instant::now());
    // What the loop waits on between looks, and for how long at most: an
    // interface's announcements, its next look ten minutes on; an asked
    // service's own period. One pairing, made in one place.
    let (watch, longest) = match &settings.source {
        Source::Interface(_) => (
            Some(address::Watch::new().map_err(|why| Error::Unwatched { why })?),
            RECHECK,
        ),
        Source::Asked { every, .. } => (None, *every),
    };
    let client = client(settings, checked);
    let mut record = Record::default();
    let kept = Kept {
        source: &settings.source,
        domain: &settings.domain,
    };
    loop {
        let patience = record.turn(
            learn(&settings.source, &client),
            kept,
            clock,
            longest,
            &mut |address| keeper.keep(&settings.domain, address, &client),
            journal,
        );
        match &watch {
            // The interface looked at again once the kernel says an
            // address changed, or the patience ran out -- never for a beat
            // of the watchdog, which a look would say its warnings again
            // for.
            Some(watch) => {
                let until = Instant::now() + patience.max(Duration::from_secs(1));
                let mut changed = false;
                while !changed && Instant::now() < until {
                    let now = Instant::now();
                    let left = until.saturating_duration_since(now);
                    let within = watched
                        .until(supervisor, now, None)
                        .map_or(left, |beat| beat.saturating_duration_since(now).min(left));
                    changed = watch.wait(within).map_err(|why| Error::Unwaited { why })?;
                    watched.alive(supervisor, Instant::now());
                }
            }
            None => {
                waited(patience, &mut watched, supervisor);
            }
        }
    }
}

/// `patience` waited out, `supervisor` told the loop is alive at every
/// beat within it: an address asked of a service outside is asked again
/// after its period, or the provider's retry, whichever is sooner, and no
/// sooner for a beat.
fn waited(patience: Duration, watched: &mut Watch, supervisor: &mut dyn Supervisor) {
    let mut left = patience;
    while !left.is_zero() {
        let now = Instant::now();
        let piece = watched
            .until(supervisor, now, None)
            .map_or(left, |beat| beat.saturating_duration_since(now).min(left));
        #[expect(
            clippy::disallowed_methods,
            reason = "an address asked of a service outside is asked again after its period, \
                      or the provider's retry, whichever is sooner: no event on this machine \
                      says the address seen from outside changed; cut into the watchdog's beats"
        )]
        std::thread::sleep(piece);
        left = left.saturating_sub(piece);
        watched.alive(supervisor, Instant::now());
    }
}

/// What the loop knows of the record between one look at the address and
/// the next.
#[derive(Default)]
struct Record {
    /// The address it was last made.
    address: Option<Ipv4Addr>,
    /// What was learned last, said once each time it changes.
    seen: Option<Seen>,
    /// Why the provider said to stop, where it did.
    stopped: Option<&'static str>,
    /// When the provider may be asked again, where it may not be now.
    not_before: Option<Instant>,
    /// When it was last asked.
    updated: Option<Instant>,
}

/// What the public network had when it was last asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// No address yet.
    Nothing,
    /// This one.
    Address(Ipv4Addr),
}

/// How the record is kept, once: what the provider answered.
type Keep<'a> = dyn FnMut(Ipv4Addr) -> Result<Outcome, Error> + 'a;

impl Record {
    /// One turn of the loop: a look at what was `learned`, at one reading of
    /// `clock` taken once it was learned, and how long the loop then waits,
    /// `longest` at most. The reading comes after the learning, so that an
    /// address is never judged at a time before it was there; the look and
    /// its wait are reckoned at that same instant. Reckoned at a second
    /// reading, a look a moment short of an update's time, whose wait was
    /// reckoned a moment past it, waited `longest` -- ten minutes on an
    /// interface -- for an update that fell due at once: a thread put aside
    /// between the two readings, as on a loaded machine, was enough (the
    /// namespace test's red of 2026-12-29).
    fn turn(
        &mut self,
        learned: Result<Option<Ipv4Addr>, Error>,
        kept: Kept<'_>,
        clock: &dyn Fn() -> Instant,
        longest: Duration,
        keep: &mut Keep<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Duration {
        let now = clock();
        self.looked(learned, kept, now, keep, journal);
        self.patience(now, longest)
    }

    /// How long the loop waits after a look at `now`: until the provider may
    /// be asked again, where that is still to come, and `longest` at most --
    /// the loop wakes for an update that falls due rather than for its next
    /// look. A time already past waits for nothing: the address came back to
    /// the record's before it, or could not be learned when it came, and the
    /// next look is the loop's own.
    fn patience(&self, now: Instant, longest: Duration) -> Duration {
        self.not_before
            .filter(|when| *when > now)
            .map_or(longest, |when| (when - now).min(longest))
    }

    /// One look at the address, `learned` at `now`: what changed said once,
    /// a private address or one that could not be learned said each time,
    /// and a public one that is not the record's handed to [`Self::learned`].
    fn looked(
        &mut self,
        learned: Result<Option<Ipv4Addr>, Error>,
        kept: Kept<'_>,
        now: Instant,
        keep: &mut Keep<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        if let Ok(address) = learned {
            let seen = address.map_or(Seen::Nothing, Seen::Address);
            if self.seen != Some(seen) {
                match seen {
                    Seen::Address(address) => {
                        say!(to journal; Priority::Info, "{}", kept.source.learned(address));
                    }
                    Seen::Nothing => {
                        say!(to journal; Priority::Info, "the public network has no address yet");
                    }
                }
                self.seen = Some(seen);
            }
        }
        match learned {
            Err(error) => say!(
                to journal;
                Priority::Error,
                "the address could not be learned: {}; the record stays {}",
                atomos_error::said(&error),
                said(self.address)
            ),
            Ok(None) => {}
            Ok(Some(address)) if address::private(address) => say!(
                to journal;
                Priority::Warning,
                "the public network's address {address} is a private one: this machine is behind \
                 somebody else's NAT, and nothing outside can reach it there. Say where to ask for \
                 the public address with address_from"
            ),
            Ok(Some(address)) if Some(address) == self.address => {}
            Ok(Some(address)) => self.learned(address, kept.domain, now, keep, journal),
        }
    }

    /// What becomes of `address`, learned at `now` and not the one the record
    /// is: kept now, kept once the spacing or the provider's wait is over,
    /// or not at all where the provider said to stop.
    fn learned(
        &mut self,
        address: Ipv4Addr,
        domain: &str,
        now: Instant,
        keep: &mut Keep<'_>,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        if let Some(why) = self.stopped {
            say!(
                to journal;
                Priority::Error,
                "the address is {address}, and the record is not kept any more: {why}"
            );
        } else if let Some(next) = self
            .updated
            .map(|at| at + SPACING)
            .filter(|next| now < *next && self.not_before.is_none())
        {
            say!(
                to journal;
                Priority::Info,
                "the address is {address}, kept {} seconds from now, a minute after the last \
                 update",
                next.saturating_duration_since(now).as_secs()
            );
            self.not_before = Some(next);
        } else if self.not_before.is_none_or(|when| now >= when) {
            self.not_before = None;
            self.updated = Some(now);
            match keep(address) {
                Ok(Outcome::Kept | Outcome::Unchanged) => {
                    say!(to journal; Priority::Info, "{}", atomos_dyndns::kept(domain, address));
                    self.address = Some(address);
                }
                Ok(Outcome::Stop(why)) => {
                    say!(to journal; Priority::Error, "stopped until it starts anew: {why}");
                    self.stopped = Some(why);
                }
                Ok(Outcome::Later(wait, why)) => {
                    say!(
                        to journal;
                        Priority::Warning,
                        "asked again in {} minutes: {why}",
                        wait.as_secs() / 60
                    );
                    self.not_before = Some(now + wait);
                }
                Err(error) => {
                    say!(
                        to journal;
                        Priority::Warning,
                        "{}; the record stays {}, asked again in a minute",
                        atomos_error::said(&error),
                        said(self.address)
                    );
                    self.not_before = Some(now + RETRY);
                }
            }
        }
    }
}

/// The address now, where there is one.
fn learn(source: &Source, client: &atomos_https::Client) -> Result<Option<Ipv4Addr>, Error> {
    match source {
        Source::Interface(name) => address::of_interface(name)
            .map(|found| {
                found
                    .iter()
                    .copied()
                    .find(|address| !address::private(*address))
                    .or_else(|| found.first().copied())
            })
            .map_err(|why| Error::Interface {
                name: name.clone(),
                why,
            }),
        Source::Asked { url, .. } => Ok(Some(service::asked(client, url)?)),
    }
}

fn said(kept: Option<Ipv4Addr>) -> String {
    kept.map_or_else(|| "as it was".to_owned(), |address| address.to_string())
}

/// The secret, as the keyring gave it the unit, read by the one reader of a
/// credential: the account's password, or the key.
fn secret(directory: Option<&std::path::Path>) -> Result<SecretString, Error> {
    credential::text(directory, atomos_dyndns::CREDENTIAL).map_err(|error| match error {
        credential::Error::Ungiven => Error::Uncredentialed,
        other => Error::Credential(other),
    })
}

/// The HTTPS client of the service's policy ([`atomos_http_agent::policy::DYNDNS`])
/// with the machine's own trust store, over OpenSSL (Q-237), and over HTTPS
/// alone -- a provider that redirects to plain HTTP would be handed the
/// account's password in the clear -- reaching the hosts `settings` name
/// and no other: the dyndns2 provider's server, and the service the
/// address is asked of; each chain judged as `checked` says.
fn client(settings: &Settings, checked: Checked) -> atomos_https::Client {
    let client = atomos_https::Client::new(atomos_http_agent::policy::DYNDNS, checked);
    let client = match &settings.keeping {
        Keeping::Dyndns2 { server, .. } => client.reaching(server),
        Keeping::Rfc2136 { .. } => client,
    };
    match &settings.source {
        Source::Asked { url, .. } => client.reaching(url),
        Source::Interface(_) => client,
    }
}

/// How the record is kept.
enum Keeper {
    Dyndns2 {
        server: String,
        account: (String, SecretString),
    },
    Rfc2136 {
        server: update::Server,
        client: atomos_cryptography::tls::Client,
        key: tsig::Key,
        zone: Option<String>,
    },
}

impl Keeper {
    /// The keeper `settings` name, its secret `secret`: an RFC 2136 one's
    /// TLS client over the machine's trust store judging the primary's
    /// chain as `checked` says.
    fn new(settings: &Settings, secret: &SecretString, checked: Checked) -> Result<Self, Error> {
        Ok(match &settings.keeping {
            Keeping::Dyndns2 { server, username } => Self::Dyndns2 {
                server: server.clone(),
                account: (username.clone(), secret.clone()),
            },
            Keeping::Rfc2136 { server, key_name } => Self::Rfc2136 {
                server: server.parse().map_err(|_| Error::Serverless {
                    server: server.clone(),
                })?,
                client: atomos_cryptography::tls::Client::machine(checked)
                    .map_err(Error::Untrusting)?,
                key: tsig::Key::new(
                    key_name,
                    &base64::decode_secret(secret.expose_secret().trim())
                        .map_err(|_| Error::NotBase64)?,
                )?,
                zone: None,
            },
        })
    }

    /// Make `address` the domain's: a dyndns2 provider asked by `https`.
    fn keep(
        &mut self,
        domain: &str,
        address: Ipv4Addr,
        https: &atomos_https::Client,
    ) -> Result<Outcome, Error> {
        match self {
            Self::Dyndns2 {
                server,
                account: (user, password),
            } => dyndns2::send(
                https,
                server,
                (user, password.expose_secret()),
                domain,
                address,
            )
            .map_err(Error::from),
            Self::Rfc2136 {
                server,
                client,
                key,
                zone,
            } => {
                // A zone kept from an earlier update that the server says
                // the domain is not in any more is learned once again, and
                // the update sent to it: only NOTZONE from a zone just
                // learned stops the keeping.
                let mut learned_now = zone.is_none();
                loop {
                    let current = if let Some(current) = zone {
                        current.clone()
                    } else {
                        let found =
                            match update::zone_of(server, client, key, domain, (id()?, now())) {
                                Ok(found) => found,
                                Err(why) => return judged(Err(why)),
                            };
                        say!(Priority::Info, "{domain} is in the zone {found}");
                        zone.insert(found).clone()
                    };
                    match update::send(
                        server,
                        client,
                        key,
                        (&current, domain),
                        address,
                        (id()?, now()),
                    ) {
                        Err(update::Error::NotZone) if !learned_now => {
                            say!(
                                Priority::Info,
                                "{domain} is not in the zone {current} any more; its zone is \
                                 asked for again"
                            );
                            *zone = None;
                            learned_now = true;
                        }
                        sent => return judged(sent),
                    }
                }
            }
        }
    }
}

/// What an update's or a zone's question's end means for the keeping: done;
/// stopped where only somebody changing the key, the zone or the server
/// mends it; asked again after [`dyndns2::LATER`] where the server said
/// what this client does not know; asked again a minute later otherwise.
fn judged(sent: Result<(), update::Error>) -> Result<Outcome, Error> {
    match sent {
        Ok(()) => Ok(Outcome::Kept),
        Err(
            update::Error::Refused(why) | update::Error::Unbelieved(tsig::Unbelieved::Refused(why)),
        ) => Ok(Outcome::Stop(why)),
        Err(update::Error::NotZone) => Ok(Outcome::Stop(update::NOT_ZONE)),
        Err(update::Error::Unknown(_)) => Ok(Outcome::Later(
            dyndns2::LATER,
            "the server answered with an error this client does not know",
        )),
        Err(why) => Err(Error::Unkept { why }),
    }
}

/// A message id nobody between can guess.
fn id() -> Result<u16, Error> {
    let mut bytes = [0u8; 2];
    atomos_cryptography::random::public(&mut bytes).map_err(|_| Error::Unrandom)?;
    Ok(u16::from_be_bytes(bytes))
}

/// Seconds since 1970, as TSIG counts them.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_dyndns::dyndns2::Outcome;
    use atomos_dyndns::settings::Source;
    use atomos_journal::notify::{ALIVE, Systemd, Told, Watch};
    use atomos_journal::{Priority, Recorded, Recording, Sending};
    use atomos_testkit::dyndns2::{Credentials, Provider};

    use super::{
        Error, Keeper, Kept, RECHECK, RETRY, Record, SPACING, client, secret, serve, waited,
    };

    /// Requirement: D-20261224-1434-20 item 1 -- the loop's wait between
    /// two questions to a service outside tells systemd the loop is alive
    /// at every beat of its watchdog, and is no shorter for it. Technique:
    /// a wait of 70 ms under a watchdog of 40 ms -- beats at 20, 40 and 60
    /// ms, and one more at its end where the last sleep overran -- and the
    /// breaker, the same wait unwatched. Oracle: the words told and the
    /// time the wait took.
    #[test]
    fn a_wait_for_the_next_question_tells_systemd_at_every_beat_and_is_waited_whole() {
        for (watchdog, beats) in [(Some(Duration::from_millis(40)), 3..=4), (None, 0..=0)] {
            let mut systemd = watchdog.map_or_else(Told::default, Told::watched);
            let started = Instant::now();
            let mut watched = Watch::of(&systemd, started);
            waited(Duration::from_millis(70), &mut watched, &mut systemd);
            assert!(started.elapsed() >= Duration::from_millis(70));
            let told = systemd.states();
            assert!(
                beats.contains(&told.len()) && told.iter().all(|told| told == ALIVE),
                "{watchdog:?}: {told:?}"
            );
        }
    }

    /// Nothing judged by revocation: every server of these tests is the
    /// test's own, or none is reached.
    fn unchecked() -> Checked {
        Checked::Not(Unchecked::TestAuthority)
    }

    /// The entries `heard` was told since the last call, taken.
    fn taken(heard: &mut Recording) -> Vec<Recorded> {
        std::mem::take(&mut heard.entries)
    }

    /// Whether `entry` was said at `priority` with a text that `holds`.
    fn says(entry: &Recorded, priority: Priority, holds: impl Fn(&str) -> bool) -> bool {
        entry.priority == priority && holds(&entry.text)
    }

    /// The secret is read as systemd hands it, one line's end taken off;
    /// no directory is said as the unit's fault, and one without the
    /// credential as the credential's (equivalence classes of
    /// `credential::text`; the oracle is the bytes written and the
    /// messages).
    #[test]
    fn the_secret_is_the_credential_the_keyring_gave_the_unit() {
        let directory = tempfile::tempdir().expect("a directory");
        assert!(matches!(secret(None), Err(Error::Uncredentialed)));
        let absent = secret(Some(directory.path())).expect_err("absent");
        assert!(matches!(absent, Error::Credential(_)));
        assert_eq!(
            atomos_error::said(&absent),
            format!(
                "reading the secret the keyring gave the unit: the credential `{}` was not \
                 handed over",
                atomos_dyndns::CREDENTIAL
            )
        );
        std::fs::write(
            directory.path().join(atomos_dyndns::CREDENTIAL),
            "hunter2\n",
        )
        .expect("written");
        let read = secret(Some(directory.path())).expect("read");
        assert_eq!(read.expose_secret(), "hunter2");
    }

    const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const NEXT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 8);

    fn source() -> Source {
        Source::Interface("wan".to_owned())
    }

    /// A provider that answers each address with what `answers` holds next,
    /// counting how often it was asked.
    fn provider(
        answers: Vec<Result<Outcome, Error>>,
    ) -> (
        impl FnMut(Ipv4Addr) -> Result<Outcome, Error>,
        std::rc::Rc<std::cell::Cell<usize>>,
    ) {
        let asked = std::rc::Rc::new(std::cell::Cell::new(0));
        let counting = std::rc::Rc::clone(&asked);
        let mut answers = answers.into_iter();
        let keep = move |_| {
            counting.set(counting.get() + 1);
            answers.next().expect("asked no more often than answered")
        };
        (keep, asked)
    }

    #[test]
    fn an_address_is_kept_once_and_said_once() {
        let source = source();
        let kept = Kept {
            source: &source,
            domain: "home.example.org",
        };
        let (mut keep, asked) = provider(vec![Ok(Outcome::Kept)]);
        let (mut record, mut heard, now) =
            (Record::default(), Recording::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            says(&said[0], Priority::Info, |text| text
                .starts_with("atomos-dyndns: the address is 203.0.113.7")),
            "{said:?}"
        );
        assert!(
            says(&said[1], Priority::Info, |text| text
                .contains("home.example.org")),
            "{said:?}"
        );
        assert_eq!((record.address, asked.get()), (Some(PUBLIC), 1));
        // The same again: nothing said, nobody asked.
        record.looked(Ok(Some(PUBLIC)), kept, now + SPACING, &mut keep, &mut heard);
        assert_eq!((taken(&mut heard), asked.get()), (Vec::new(), 1));
    }

    #[test]
    fn a_change_within_the_spacing_waits_for_it_and_is_kept_after() {
        let source = source();
        let kept = Kept {
            source: &source,
            domain: "home.example.org",
        };
        let (mut keep, asked) = provider(vec![Ok(Outcome::Kept), Ok(Outcome::Unchanged)]);
        let (mut record, mut heard, now) =
            (Record::default(), Recording::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        taken(&mut heard);
        let soon = now + Duration::from_secs(1);
        record.looked(Ok(Some(NEXT)), kept, soon, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert!(
            said.iter()
                .any(|entry| says(entry, Priority::Info, |text| text
                    .contains("seconds from now"))),
            "{said:?}"
        );
        assert_eq!((record.address, asked.get()), (Some(PUBLIC), 1));
        assert_eq!(record.not_before, Some(now + SPACING));
        // The loop wakes for it, as the update is due before its next look;
        // where the next look comes first, for that.
        assert_eq!(record.patience(soon, RECHECK) + (soon - now), SPACING);
        assert_eq!(record.patience(soon, SPACING / 2), SPACING / 2);
        // Before the spacing is over, asked again: nothing.
        record.looked(Ok(Some(NEXT)), kept, soon, &mut keep, &mut heard);
        assert_eq!(asked.get(), 1);
        record.looked(Ok(Some(NEXT)), kept, now + SPACING, &mut keep, &mut heard);
        assert_eq!(
            (record.address, asked.get(), record.not_before),
            (Some(NEXT), 2, None)
        );
        assert_eq!(record.patience(now + SPACING, RECHECK), RECHECK);
    }

    /// A turn reckons its wait from the instant it looked at, however far
    /// the clock has moved on when the wait begins -- the loop's thread put
    /// aside under load. The clock here moves a second on at each reading,
    /// and the turn looks a second short of the spacing's end: it waits that
    /// second, and the next turn keeps the address. Reckoned at a second
    /// reading, the wait would begin with the update due and be the whole of
    /// the longest (boundary value: the spacing's end one reading away; the
    /// oracle is the wait and the provider's count).
    #[test]
    fn a_turn_just_short_of_an_update_waits_for_it_however_the_clock_moves_on() {
        let source = source();
        let kept = Kept {
            source: &source,
            domain: "home.example.org",
        };
        let (mut keep, asked) = provider(vec![Ok(Outcome::Kept), Ok(Outcome::Kept)]);
        let (mut record, mut heard, now) =
            (Record::default(), Recording::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        record.looked(Ok(Some(NEXT)), kept, now, &mut keep, &mut heard);
        assert_eq!(record.not_before, Some(now + SPACING));
        let readings = std::cell::Cell::new(0_u32);
        let short = now
            + SPACING
                .checked_sub(Duration::from_secs(1))
                .expect("a spacing longer than a second");
        let moving = || {
            let read = readings.get();
            readings.set(read + 1);
            short + Duration::from_secs(read.into())
        };
        let wait = record.turn(
            Ok(Some(NEXT)),
            kept,
            &moving,
            RECHECK,
            &mut keep,
            &mut heard,
        );
        assert_eq!((wait, asked.get()), (Duration::from_secs(1), 1));
        let wait = record.turn(
            Ok(Some(NEXT)),
            kept,
            &moving,
            RECHECK,
            &mut keep,
            &mut heard,
        );
        assert_eq!(
            (wait, asked.get(), record.address),
            (RECHECK, 2, Some(NEXT))
        );
    }

    /// An address that changes within the spacing and comes back to the
    /// record's before it is over leaves nothing to wait for: once the time
    /// it would have been kept has passed, the loop waits for its next look,
    /// not for nothing -- a look at once, every time, would ask
    /// `address_from` without a pause (boundary value: the spacing's end
    /// itself; the oracle is the wait).
    #[test]
    fn an_address_back_to_the_record_s_within_the_spacing_leaves_no_wait_behind() {
        let source = source();
        let kept = Kept {
            source: &source,
            domain: "home.example.org",
        };
        let (mut keep, asked) = provider(vec![Ok(Outcome::Kept)]);
        let (mut record, mut heard, now) =
            (Record::default(), Recording::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        let soon = now + Duration::from_secs(1);
        record.looked(Ok(Some(NEXT)), kept, soon, &mut keep, &mut heard);
        record.looked(Ok(Some(PUBLIC)), kept, soon, &mut keep, &mut heard);
        assert_eq!(record.patience(soon, RECHECK) + (soon - now), SPACING);
        let over = now + SPACING;
        record.looked(Ok(Some(PUBLIC)), kept, over, &mut keep, &mut heard);
        assert_eq!((record.address, asked.get()), (Some(PUBLIC), 1));
        assert_eq!(record.patience(over, RECHECK), RECHECK);
        assert_eq!(record.patience(over + RECHECK, RECHECK), RECHECK);
    }

    /// The service's own pace, which the namespace test below does not wait
    /// out: an update no sooner than a minute after the last -- what a record
    /// lives -- an address looked at again every ten minutes with nothing
    /// announced, and a provider out of reach asked again after a minute.
    #[test]
    fn the_pace_is_a_minute_between_updates_and_ten_between_looks() {
        assert_eq!(SPACING, Duration::from_mins(1));
        assert_eq!(SPACING.as_secs(), u64::from(atomos_dyndns::update::TTL));
        assert_eq!(RECHECK, Duration::from_mins(10));
        assert_eq!(RETRY, Duration::from_mins(1));
    }

    #[test]
    fn a_provider_that_says_stop_is_asked_no_more_and_one_that_says_wait_is_waited_for() {
        let source = source();
        let kept = Kept {
            source: &source,
            domain: "home.example.org",
        };
        let (mut keep, asked) = provider(vec![
            Ok(Outcome::Later(
                Duration::from_mins(30),
                "the provider is busy",
            )),
            Ok(Outcome::Stop("the account is blocked")),
        ]);
        let (mut record, mut heard, now) =
            (Record::default(), Recording::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert!(
            said.iter()
                .any(|entry| says(entry, Priority::Warning, |text| text
                    == "atomos-dyndns: asked again in 30 minutes: the provider is busy")),
            "{said:?}"
        );
        assert_eq!(record.address, None);
        let later = now + Duration::from_mins(30);
        record.looked(Ok(Some(PUBLIC)), kept, later, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert!(
            said.iter()
                .any(|entry| says(entry, Priority::Error, |text| text
                    == "atomos-dyndns: stopped until it starts anew: the account is blocked")),
            "{said:?}"
        );
        record.looked(Ok(Some(NEXT)), kept, later + SPACING, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert!(
            said.iter().any(
                |entry| says(entry, Priority::Error, |text| text.starts_with(
                    "atomos-dyndns: the address is 203.0.113.8, and the record is not kept any more"
                ))
            ),
            "{said:?}"
        );
        assert_eq!((record.address, asked.get()), (None, 2));
    }

    #[test]
    fn a_provider_out_of_reach_is_asked_again_a_minute_later() {
        let source = source();
        let kept = Kept {
            source: &source,
            domain: "home.example.org",
        };
        let (mut keep, asked) = provider(vec![Err(Error::Unrandom), Ok(Outcome::Kept)]);
        let (mut record, mut heard, now) =
            (Record::default(), Recording::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert!(
            said.iter()
                .any(|entry| says(entry, Priority::Warning, |text| text
                    .ends_with("the record stays as it was, asked again in a minute"))),
            "{said:?}"
        );
        assert_eq!(record.not_before, Some(now + RETRY));
        record.looked(Ok(Some(PUBLIC)), kept, now + RETRY, &mut keep, &mut heard);
        assert_eq!((record.address, asked.get()), (Some(PUBLIC), 2));
    }

    #[test]
    fn no_address_a_private_one_and_one_not_learned_are_said_and_nothing_is_kept() {
        let source = source();
        let kept = Kept {
            source: &source,
            domain: "home.example.org",
        };
        let (mut keep, asked) = provider(Vec::new());
        let (mut record, mut heard, now) =
            (Record::default(), Recording::default(), Instant::now());
        record.looked(Ok(None), kept, now, &mut keep, &mut heard);
        record.looked(Ok(None), kept, now, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            says(&said[0], Priority::Info, |text| text
                == "atomos-dyndns: the public network has no address yet"),
            "{said:?}"
        );
        let private = Ipv4Addr::new(192, 168, 1, 2);
        record.looked(Ok(Some(private)), kept, now, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert!(
            says(&said[1], Priority::Warning, |text| text.contains("NAT")),
            "{said:?}"
        );
        record.looked(Err(Error::Unrandom), kept, now, &mut keep, &mut heard);
        let said = taken(&mut heard);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            says(&said[0], Priority::Error, |text| text
                == "atomos-dyndns: the address could not be learned: the machine's randomness \
                    could not be had; the record stays as it was"),
            "{said:?}"
        );
        assert_eq!((record.address, asked.get()), (None, 0));
    }

    /// The loop over `source`, in a thread of its own on the machine's clock:
    /// what it says, as it says it. The thread waits on after its first look
    /// -- ten minutes, or the source's own pause -- and ends with the test's
    /// process.
    fn looping(source: Source) -> std::sync::mpsc::Receiver<Recorded> {
        let (said, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let settings = atomos_dyndns::settings::Settings {
                domain: "home.example.org".to_owned(),
                keeping: atomos_dyndns::settings::Keeping::Dyndns2 {
                    server: "https://dyndns.example.org/nic/update".to_owned(),
                    username: "home".to_owned(),
                },
                source,
            };
            let keeper = Keeper::new(&settings, &"secret".into(), unchecked()).expect("a keeper");
            serve(
                &settings,
                keeper,
                unchecked(),
                &Instant::now,
                (&mut Sending(said), &mut Systemd::default()),
            )
        });
        lines
    }

    /// Requirement: D-20261224-1434-20 item 1 -- the loop on an interface
    /// tells systemd it is alive at every beat of its watchdog, and looks
    /// at the interface again only once the kernel says an address changed
    /// or its patience ran out: a beat is no look, which would say a
    /// private address's warning again at every beat. Technique: the
    /// loopback, whose address is a private one, under a watchdog of 40 ms.
    /// Oracle: the lines said, and the words told, within five beats.
    #[test]
    fn a_loop_on_an_interface_tells_systemd_at_every_beat_and_does_not_look_again_for_one() {
        let (said, lines) = std::sync::mpsc::channel();
        let told = Told::watched(Duration::from_millis(40));
        let mut systemd = told.clone();
        std::thread::spawn(move || {
            let settings = atomos_dyndns::settings::Settings {
                domain: "home.example.org".to_owned(),
                keeping: atomos_dyndns::settings::Keeping::Dyndns2 {
                    server: "https://dyndns.example.org/nic/update".to_owned(),
                    username: "home".to_owned(),
                },
                source: Source::Interface("lo".to_owned()),
            };
            let keeper = Keeper::new(&settings, &"secret".into(), unchecked()).expect("a keeper");
            serve(
                &settings,
                keeper,
                unchecked(),
                &Instant::now,
                (&mut Sending(said), &mut systemd),
            )
        });
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        // The first look: the address, and that it is a private one.
        let mut first = Vec::new();
        while !first
            .iter()
            .any(|line: &Recorded| line.text.contains("127.0.0.1 is a private one"))
        {
            first.push(lines.recv_timeout(patience).expect("the loop's first look"));
        }
        let beats = told
            .awaited_where("five beats", patience, |states| states.len() >= 5)
            .expect("five beats");
        assert!(beats.iter().all(|beat| beat == "WATCHDOG=1"), "{beats:?}");
        let again: Vec<Recorded> = lines.try_iter().collect();
        assert_eq!(again, Vec::new(), "looked again for a beat");
    }

    /// The loop's first look at an interface the network does not have:
    /// no address yet, said, and nothing asked of the provider -- the
    /// interface watched, as one that comes later is announced (equivalence
    /// class: the interface absent; the oracle is what the loop says).
    #[test]
    fn a_loop_on_an_interface_not_there_says_it_has_no_address_yet() {
        let lines = looping(Source::Interface("atomos-none0".to_owned()));
        let first = lines
            .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("the loop's first look");
        assert_eq!(
            first.text,
            "atomos-dyndns: the public network has no address yet"
        );
    }

    /// The loop's first look at an address it asks for, where nothing
    /// answers: said as not learned, the record as it was, and asked again
    /// after the source's pause rather than at once (equivalence class: the
    /// source unreachable; the oracle is what the loop says).
    #[test]
    fn a_loop_whose_address_cannot_be_asked_says_so_and_keeps_the_record() {
        let lines = looping(Source::Asked {
            url: "https://127.0.0.1:9/".to_owned(),
            every: RECHECK,
        });
        let first = lines
            .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("the loop's first look");
        assert!(
            first
                .text
                .starts_with("atomos-dyndns: the address could not be learned: ")
                && first.text.ends_with("; the record stays as it was"),
            "{first:?}"
        );
    }

    /// What a zone's primary answers a message with: the answer, signed or
    /// not.
    type Answering = fn(&[u8]) -> Vec<u8>;

    /// A zone's primary on the loopback by `localhost`, over TLS under a
    /// certificate of its own: each message it is asked, on a connection
    /// each, answered with what its answering makes of it -- and its
    /// certificate, the one root a client of it is to trust.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn primary(answers: Vec<Answering>) -> (u16, String, std::thread::JoinHandle<()>) {
        use std::io::Read as _;

        let server =
            atomos_cryptography::tls::Server::self_certified("localhost").expect("a certificate");
        let certificate = server.certificate().to_owned();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            listener.set_nonblocking(true).expect("not blocking");
            for answer in answers {
                // Within a bound: a keeper that asks less than it should
                // fails the test rather than hangs it. Accepted once a
                // connection waits on the listener: its readiness, an event
                // of the kernel's.
                assert!(
                    atomos_testkit::peers::readable(
                        &listener,
                        atomos_testkit::timeout::Timeout::Answer
                    ),
                    "the keeper asked no more"
                );
                let (stream, _) = listener
                    .accept()
                    .unwrap_or_else(|error| panic!("accepting: {}", atomos_error::said(&error)));
                stream.set_nonblocking(false).expect("blocking");
                let mut stream = server
                    .accept(atomos_cryptography::tls::Uninterrupted::new(
                        stream,
                        atomos_testkit::timeout::Timeout::Answer.duration(),
                    ))
                    .expect("the client's TLS");
                let asked = atomos_dns::tcp::read(&mut stream)
                    .expect("a message")
                    .expect("one before the end");
                atomos_dns::tcp::write(&mut stream, &answer(&asked)).expect("answered");
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest);
            }
        });
        (port, certificate, serving)
    }

    /// The key the keepers below sign with, and their primary answers with.
    const SECRET: [u8; 32] = [7u8; 32];

    /// `answer` to the signed message `asked`, signed as RFC 8945 section
    /// 5.3 has a server sign one: with the request's key, over its MAC, the
    /// answer and the signature's variables.
    fn signed(asked: &[u8], answer: &atomos_dns::message::Message) -> Vec<u8> {
        let request = atomos_dns::tsig::read(asked)
            .expect("a message")
            .expect("signed");
        let unsigned = answer.bytes().expect("an answer");
        let mut signature = atomos_dns::tsig::Signature {
            mac: Vec::new(),
            original_id: answer.id,
            ..request.signature.clone()
        };
        let tag: [u8; atomos_cryptography::mac::LENGTH] =
            atomos_cryptography::mac::Key::over(atomos_cryptography::digest::Sha2::Sha256, &SECRET)
                .expect("a key")
                .sign(
                    &atomos_dns::tsig::covered(
                        Some(&request.signature.mac),
                        &unsigned,
                        &request.key,
                        &signature,
                    )
                    .expect("covered"),
                )
                .expect("signed");
        signature.mac = tag.to_vec();
        atomos_dns::tsig::signed(&unsigned, &request.key, &signature).expect("a signed answer")
    }

    /// The message `asked` is, unsigned: its question and the update it
    /// carries.
    fn read(asked: &[u8]) -> atomos_dns::message::Message {
        let unsigned = atomos_dns::tsig::read(asked)
            .expect("a message")
            .expect("signed")
            .unsigned;
        atomos_dns::message::read(&unsigned).expect("a message")
    }

    /// The answer to `asked` with `rcode`, and nothing else in it.
    fn answered(asked: &[u8], rcode: u8) -> atomos_dns::message::Message {
        use atomos_dns::message::{Flag, Message};

        let asked = read(asked);
        Message {
            id: asked.id,
            flags: asked.flags.with(Flag::Response, true).with_rcode(rcode),
            questions: asked.questions,
            ..Message::default()
        }
    }

    /// The SOA of `example.com`, in the authority section of the answer to
    /// `asked`, the question for a name within the zone.
    fn soa(asked: &[u8]) -> atomos_dns::message::Message {
        use atomos_dns::message::{CLASS_IN, Data, Record, TYPE_SOA};

        assert_eq!(
            read(asked).questions.first().map(|question| question.kind),
            Some(TYPE_SOA),
            "the zone's question"
        );
        let zone: atomos_dns::name::Name = "example.com".parse().expect("a name");
        atomos_dns::message::Message {
            authorities: vec![Record {
                name: zone.clone(),
                class: CLASS_IN,
                ttl: 3600,
                data: Data::StartOfAuthority {
                    primary: zone.clone(),
                    mailbox: zone,
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 60,
                },
            }],
            ..answered(asked, 0)
        }
    }

    /// The zone's SOA, signed.
    fn signed_soa(asked: &[u8]) -> Vec<u8> {
        signed(asked, &soa(asked))
    }

    /// The zone's SOA, unsigned: anybody's.
    fn unsigned_soa(asked: &[u8]) -> Vec<u8> {
        soa(asked).bytes().expect("an answer")
    }

    /// The update asked, answered: done, signed.
    fn done(asked: &[u8]) -> Vec<u8> {
        assert_eq!(
            read(asked).flags.opcode(),
            atomos_dns::message::OPCODE_UPDATE,
            "an update"
        );
        signed(asked, &answered(asked, atomos_dns::message::RCODE_NOERROR))
    }

    /// The update asked, answered NOTZONE, signed.
    fn not_zone(asked: &[u8]) -> Vec<u8> {
        signed(asked, &answered(asked, atomos_dns::message::RCODE_NOTZONE))
    }

    /// The update asked, answered REFUSED, signed.
    fn refused(asked: &[u8]) -> Vec<u8> {
        signed(asked, &answered(asked, atomos_dns::message::RCODE_REFUSED))
    }

    /// The update asked, answered with RCODE 15, which IANA has assigned
    /// nothing: a code this client does not know, signed.
    fn unknown(asked: &[u8]) -> Vec<u8> {
        signed(asked, &answered(asked, 15))
    }

    /// The update asked, answered done but unsigned.
    fn unsigned_done(asked: &[u8]) -> Vec<u8> {
        answered(asked, atomos_dns::message::RCODE_NOERROR)
            .bytes()
            .expect("an answer")
    }

    /// A keeper for the primary on `port`, which `certificate` proves,
    /// keeping `zone` where it knows one already.
    fn keeper(port: u16, certificate: &str, zone: Option<&str>) -> Keeper {
        Keeper::Rfc2136 {
            server: atomos_dyndns::update::Server {
                host: "localhost".to_owned(),
                port,
            },
            client: atomos_cryptography::tls::Client::trusting_only(
                certificate.as_bytes(),
                atomos_cryptography::tls::revocation::Authority::Project,
                unchecked(),
            )
            .expect("a client"),
            key: atomos_dyndns::tsig::Key::new(
                "office-update.example.net",
                &atomos_secret::bytes(&SECRET),
            )
            .expect("a key"),
            zone: zone.map(str::to_owned),
        }
    }

    /// The zone `keeper` keeps.
    fn zone(keeper: &Keeper) -> Option<&str> {
        match keeper {
            Keeper::Rfc2136 { zone, .. } => zone.as_deref(),
            Keeper::Dyndns2 { .. } => None,
        }
    }

    /// `keeper` keeping the domain's address against a primary answering
    /// `answers` in turn: what came of it, and the zone it keeps after.
    fn kept(
        zone_before: Option<&str>,
        answers: Vec<Answering>,
    ) -> (Result<Outcome, Error>, Option<String>) {
        let (port, certificate, serving) = primary(answers);
        let mut keeper = keeper(port, &certificate, zone_before);
        let outcome = keeper.keep(
            "office.example.com",
            Ipv4Addr::new(203, 0, 113, 7),
            &atomos_https::Client::new(atomos_http_agent::policy::DYNDNS, unchecked()),
        );
        serving.join().expect("served");
        (outcome, zone(&keeper).map(str::to_owned))
    }

    /// An RFC 2136 keeper as the program makes it from its settings: the
    /// server as the block writes it, DNS over TLS's port where it names
    /// none, a TLS client over the machine's trust store, and no zone yet --
    /// found at the first update (equivalence class: settings that read).
    #[test]
    fn an_rfc2136_keeper_is_made_for_the_primary_by_its_name_at_dns_over_tls_s_port() {
        let settings = atomos_dyndns::settings::read(
            b"protocol rfc2136\nserver ns1.example.net\nkey_name office-update.example.net\n\
             domain office.example.com\ninterface uplink\n",
        )
        .expect("the settings");
        // The key's secret, base64, as tsig-keygen prints it: the bytes 0
        // to 31.
        let secret = super::base64::encode(&(0u8..32).collect::<Vec<u8>>()).into();
        match Keeper::new(&settings, &secret, unchecked()).expect("a keeper") {
            Keeper::Rfc2136 { server, zone, .. } => assert_eq!(
                (server.host.as_str(), server.port, zone),
                ("ns1.example.net", 853, None)
            ),
            Keeper::Dyndns2 { .. } => panic!("an rfc2136 keeper"),
        }
    }

    /// The service's client reaches the hosts its settings name and no
    /// other: the dyndns2 provider's server and the service its address is
    /// asked of; an RFC 2136 machine updates over DNS and an interface's
    /// address is asked of nobody, so they hand it none. Technique:
    /// partition (dyndns2 or RFC 2136, by the settings' address source).
    /// Oracle: the hosts handed, as the client says them.
    #[test]
    fn the_client_reaches_the_hosts_its_settings_name_and_no_other() {
        let reached = |keeping, source| {
            format!(
                "{:?}",
                client(
                    &atomos_dyndns::settings::Settings {
                        domain: "home.example.org".to_owned(),
                        keeping,
                        source,
                    },
                    unchecked(),
                )
            )
        };
        let dyndns2 = reached(
            atomos_dyndns::settings::Keeping::Dyndns2 {
                server: "https://dyndns.example.org/nic/update".to_owned(),
                username: "home".to_owned(),
            },
            Source::Asked {
                url: "https://address.example.net/ip?token=s3cr3t".to_owned(),
                every: RECHECK,
            },
        );
        assert!(
            dyndns2.contains(r#"reached: ["dyndns.example.org", "address.example.net"]"#),
            "{dyndns2}"
        );
        let rfc2136 = reached(
            atomos_dyndns::settings::Keeping::Rfc2136 {
                server: "ns1.example.net".to_owned(),
                key_name: "office-update.example.net".to_owned(),
            },
            source(),
        );
        assert!(rfc2136.contains("reached: []"), "{rfc2136}");
    }

    /// An RFC 2136 keeper is made of a server with a port, a key in base64
    /// and a key's name alone: a port that is no number is said as no
    /// server, a key tsig-keygen did not print as not base64, and the root
    /// as no key's name, each before anything is asked (equivalence classes
    /// of the settings and the secret that do not read; the oracle is the
    /// messages).
    #[test]
    fn an_rfc2136_keeper_is_refused_a_server_with_no_port_a_key_not_base64_and_no_key_name() {
        let settings = |server: &str, key_name: &str| atomos_dyndns::settings::Settings {
            domain: "office.example.com".to_owned(),
            keeping: atomos_dyndns::settings::Keeping::Rfc2136 {
                server: server.to_owned(),
                key_name: key_name.to_owned(),
            },
            source: source(),
        };
        let named = "office-update.example.net";
        let key = super::base64::encode(&(0u8..32).collect::<Vec<u8>>()).into();
        let Err(portless) = Keeper::new(&settings("ns1.example.net:dns", named), &key, unchecked())
        else {
            panic!("a server whose port is no number");
        };
        assert!(
            matches!(&portless, Error::Serverless { server } if server == "ns1.example.net:dns")
        );
        assert_eq!(portless.to_string(), "\"ns1.example.net:dns\" is no server");
        let Err(unread) = Keeper::new(
            &settings("ns1.example.net", named),
            &"not base64!".into(),
            unchecked(),
        ) else {
            panic!("a key that is not base64");
        };
        assert!(matches!(unread, Error::NotBase64));
        assert_eq!(
            unread.to_string(),
            "the key in the vault is not base64, as tsig-keygen prints a key's secret"
        );
        let Err(rootless) = Keeper::new(&settings("ns1.example.net", "."), &key, unchecked())
        else {
            panic!("a key named by the root");
        };
        assert!(matches!(
            rootless,
            Error::Unkeyed(atomos_dyndns::tsig::Unkeyed::Root)
        ));
        assert_eq!(rootless.to_string(), "the key's name is the root");
    }

    /// Verifies: REQ-CRYPTO-166. Technique: boundary. Oracle: specification.
    ///
    /// The program holds the key it reads from its credential to the MAC's
    /// floor by the bytes its base64 decodes to, before anything is keyed
    /// or asked: 32 taken, 31 refused, and 24 -- whose base64 is 32
    /// characters, the text's length alone reaching the floor -- refused.
    #[test]
    fn an_rfc2136_keeper_is_refused_a_key_under_32_bytes_decoded_whatever_its_text_s_length() {
        let settings = atomos_dyndns::settings::Settings {
            domain: "office.example.com".to_owned(),
            keeping: atomos_dyndns::settings::Keeping::Rfc2136 {
                server: "ns1.example.net".to_owned(),
                key_name: "office-update.example.net".to_owned(),
            },
            source: source(),
        };
        let key = |length: u8| -> atomos_secret::SecretString {
            format!(
                "{}\n",
                super::base64::encode(&(0..length).collect::<Vec<u8>>())
            )
            .into()
        };
        assert!(Keeper::new(&settings, &key(32), unchecked()).is_ok());
        assert_eq!(key(24).expose_secret().trim().len(), 32);
        for length in [31, 24] {
            let Err(short) = Keeper::new(&settings, &key(length), unchecked()) else {
                panic!("a key of {length} bytes taken");
            };
            assert!(
                matches!(
                    &short,
                    Error::Unkeyed(atomos_dyndns::tsig::Unkeyed::Short { length: found })
                        if *found == usize::from(length)
                ),
                "{}",
                atomos_error::said(&short)
            );
            let said = atomos_error::said(&short);
            assert!(
                said.starts_with(&format!("the TSIG secret is {length} bytes; at least 32")),
                "{said}"
            );
        }
    }

    /// The keeper over TLS (state transitions of the zone it keeps, RFC
    /// 2136 section 4 and RFC 8945; the oracle is the RFCs' rule that only
    /// a signed answer is believed and the primary's answers in turn): the
    /// zone learned once from a signed SOA and kept, so the next update asks
    /// no question first.
    #[test]
    fn an_rfc2136_keeper_learns_its_zone_from_a_signed_answer_and_keeps_it() {
        let (outcome, zone) = kept(None, vec![signed_soa, done]);
        assert!(matches!(outcome, Ok(Outcome::Kept)), "{outcome:?}");
        assert_eq!(zone.as_deref(), Some("example.com"));
        // Known now: the update alone, the primary asked once.
        let (outcome, zone) = kept(Some("example.com"), vec![done]);
        assert!(matches!(outcome, Ok(Outcome::Kept)), "{outcome:?}");
        assert_eq!(zone.as_deref(), Some("example.com"));
    }

    /// An unsigned SOA names no zone, and an update answered unsigned is not
    /// believed: each said as what the record was not kept by, the zone not
    /// taken (equivalence class: answers nobody signed).
    #[test]
    fn an_rfc2136_keeper_believes_no_unsigned_answer() {
        let (outcome, zone) = kept(None, vec![unsigned_soa]);
        let Err(error) = outcome else {
            panic!("a zone believed that nobody signed");
        };
        assert_eq!(atomos_error::said(&error), "the answer is not signed");
        assert_eq!(zone, None, "no zone taken from it");

        let (outcome, zone) = kept(Some("example.com"), vec![unsigned_done]);
        let Err(error) = outcome else {
            panic!("an update believed that nobody signed");
        };
        assert_eq!(atomos_error::said(&error), "the answer is not signed");
        assert_eq!(zone.as_deref(), Some("example.com"));
    }

    /// NOTZONE for a zone kept from before: the zone forgotten, learned once
    /// more and the update sent to it -- kept where the server takes it
    /// there, stopped where it says NOTZONE again (state transition: known
    /// zone, NOTZONE, relearned, NOERROR or NOTZONE).
    #[test]
    fn notzone_for_a_kept_zone_learns_the_zone_once_more_before_it_stops() {
        let (outcome, zone) = kept(Some("example.org"), vec![not_zone, signed_soa, done]);
        assert!(matches!(outcome, Ok(Outcome::Kept)), "{outcome:?}");
        assert_eq!(
            zone.as_deref(),
            Some("example.com"),
            "the zone learned anew"
        );

        let (outcome, zone) = kept(Some("example.org"), vec![not_zone, signed_soa, not_zone]);
        assert!(
            matches!(outcome, Ok(Outcome::Stop(why)) if why == atomos_dyndns::update::NOT_ZONE),
            "{outcome:?}"
        );
        assert_eq!(zone.as_deref(), Some("example.com"));
    }

    /// NOTZONE for a zone just learned stops at once: learning it again
    /// would ask the same server the same question (the primary answers two
    /// messages and no third).
    #[test]
    fn notzone_for_a_zone_just_learned_stops_the_keeping() {
        let (outcome, _) = kept(None, vec![signed_soa, not_zone]);
        assert!(
            matches!(outcome, Ok(Outcome::Stop(why)) if why == atomos_dyndns::update::NOT_ZONE),
            "{outcome:?}"
        );
    }

    /// A signed REFUSED stops the keeping, said with what mends it: only
    /// somebody changing the key's grant (equivalence class: refusals a
    /// person mends, RFC 2136 section 2.2).
    #[test]
    fn a_signed_refusal_stops_the_keeping() {
        let (outcome, zone) = kept(Some("example.com"), vec![refused]);
        assert!(
            matches!(outcome, Ok(Outcome::Stop(why)) if why.starts_with("REFUSED")),
            "{outcome:?}"
        );
        assert_eq!(zone.as_deref(), Some("example.com"));
    }

    /// An error code no update is answered with is no reason to stop: the
    /// update is asked again after dyndns2's wait for an answer it does not
    /// know (equivalence class: RCODEs outside RFC 2136 section 2.2).
    #[test]
    fn an_answer_this_client_does_not_know_is_asked_again_later() {
        let (outcome, _) = kept(Some("example.com"), vec![unknown]);
        assert!(
            matches!(
                outcome,
                Ok(Outcome::Later(wait, why))
                    if wait == atomos_dyndns::dyndns2::LATER && why.contains("does not know")
            ),
            "{outcome:?}"
        );
    }

    /// The variable that tells the test it runs inside its namespace, and
    /// where its directory is.
    const INSIDE: &str = "ATOMOS_DYNDNS_ORACLE_INSIDE";

    /// The file of the test's directory the provider's authority is written
    /// to: what the loop's `SSL_CERT_FILE` names.
    const AUTHORITY: &str = "authority.pem";

    /// The test's full name, for it to run itself again inside.
    const NAMESPACED: &str =
        "tests::namespace_changes_within_the_spacing_are_kept_once_when_it_is_over";

    /// What the test hears, in one order: what the loop says to its
    /// journal ([`Sending`]), what the provider is asked, and the loop's end.
    enum Heard {
        Said(Recorded),
        Asked(String),
        Ended(String),
    }

    impl From<Recorded> for Heard {
        fn from(entry: Recorded) -> Self {
            Self::Said(entry)
        }
    }

    impl std::fmt::Display for Heard {
        /// A line of the test's log: `program: `, the loop's text without
        /// its program's name; `provider: ` and what it was asked; or
        /// `program ended: ` and why.
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Said(entry) => {
                    let text = entry.text.strip_prefix("atomos-dyndns: ");
                    write!(formatter, "program: {}", text.unwrap_or(&entry.text))
                }
                Self::Asked(target) => write!(formatter, "provider: {target}"),
                Self::Ended(why) => write!(formatter, "program ended: {why}"),
            }
        }
    }

    /// What the provider and the loop said, in the order the test heard it,
    /// each line written out as it comes with the seconds since the start:
    /// a test that fails, or that its bound ends, shows how far it came.
    struct Events {
        lines: std::sync::mpsc::Receiver<Heard>,
        log: Vec<String>,
        start: Instant,
        /// When every wait of the test ends: one bound for all, below the
        /// outer one, so that a test that never hears something says what
        /// it heard.
        end: Instant,
    }

    impl Events {
        /// Until a line `wanted` is heard.
        #[expect(
            clippy::disallowed_macros,
            reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
        )]
        fn until(&mut self, wanted: impl Fn(&str) -> bool) {
            loop {
                let left = self.end.saturating_duration_since(Instant::now());
                let Ok(heard) = self.lines.recv_timeout(left) else {
                    panic!(
                        "never heard what was waited for; heard:\n{}",
                        self.log.join("\n")
                    );
                };
                let line = heard.to_string();
                let said = format!("{:7.3} {line}", self.start.elapsed().as_secs_f64());
                eprintln!("{said}");
                self.log.push(said);
                if wanted(&line) {
                    return;
                }
            }
        }

        /// Until the provider handed on `count` updates: it hands one on as
        /// it answers it, so heard before the loop said it, or after.
        fn asked(&mut self, count: usize) {
            while self.updates().len() < count {
                self.until(|line| line.starts_with("provider: /"));
            }
        }

        /// The updates the loop said it made, as heard so far: in its
        /// order, which the provider's lines may come after.
        fn kept(&self) -> Vec<&str> {
            self.log
                .iter()
                .filter_map(|line| line.split_once(" program: office.example.com is "))
                .map(|(_, address)| address)
                .collect()
        }

        /// The updates the provider was asked for, as heard so far.
        fn updates(&self) -> Vec<&str> {
            self.log
                .iter()
                .filter_map(|line| line.split_once(" provider: /").map(|(_, path)| path))
                .collect()
        }
    }

    fn ip(arguments: &[&str]) {
        let out = atomos_testkit::run::command("ip")
            .args(arguments)
            .output()
            .expect("ip runs");
        assert!(
            out.status.success(),
            "ip {arguments:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The loop itself, in a network of its own, against a dyndns2 provider
    /// on the loopback (`atomos_testkit::dyndns2`, a thread of the test's,
    /// over HTTPS under an authority the loop is told to trust): an address
    /// the kernel announces is kept no sooner than the spacing after the last
    /// update, as the address it is then -- once, however many changes and
    /// announcements come within it, a flood among them that neither stops
    /// the loop nor is kept -- and when the spacing is over the loop wakes
    /// for it by itself. The loop's clock is the test's, and stands still
    /// until the test moves it: nothing falls due while the addresses
    /// change. Before the last change the test sets it [`LEFT`] short of
    /// the spacing's end; once the loop has said it learned the last
    /// address, the test sets it running from there and announces nothing.
    /// A look the kernel's announcements still make -- a change can land
    /// after the loop read them and before it looked at the addresses, and
    /// wake it once more -- sees the spacing not yet over and keeps nothing,
    /// so the update comes no sooner than [`LEFT`] after the clock runs:
    /// from the loop's own wait ending, which the test asserts. Each step
    /// waits on what the loop or the provider says, never on a time.
    #[test]
    #[ignore = "an oracle: needs unshare and ip, and the mechanism stage runs it"]
    fn namespace_changes_within_the_spacing_are_kept_once_when_it_is_over() {
        use atomos_testkit::timeout::Timeout;

        if let Some(at) = std::env::var_os(INSIDE) {
            inside(std::path::Path::new(&at));
            return;
        }
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        // A process namespace of its own as well: the provider goes with the
        // test, however it ends.
        let out = atomos_testkit::run::command("timeout")
            .arg(Timeout::Start.duration().as_secs().to_string())
            .args([
                "unshare",
                "--user",
                "--map-root-user",
                "--mount",
                "--net",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "sh",
                "-c",
            ])
            .arg(format!(
                "set -e; ip link set lo up; ip link add uplink type dummy; \
                 ip link set uplink up; ip addr add 203.0.113.7/24 dev uplink; \
                 exec \"$0\" --exact {NAMESPACED} --ignored --nocapture --test-threads=1"
            ))
            .arg(std::env::current_exe().expect("the test's own binary"))
            .env(INSIDE, at)
            .env("SSL_CERT_FILE", at.join(AUTHORITY))
            .output()
            .expect("timeout and unshare are installed");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
        print!("{said}");
    }

    /// How far short of the spacing's end the test sets the loop's clock
    /// before the last change: the wait the loop is left with once the clock
    /// runs, which ends by itself.
    const LEFT: Duration = Duration::from_secs(2);

    /// The provider, under credentials for its address: its authority, the
    /// root the loop trusts, written in `at` where `SSL_CERT_FILE` names it
    /// before the loop makes its client, which reads it then. Listening once
    /// started: each update it is asked handed to `said` as
    /// `provider: <its target>`.
    fn trusted_provider(at: &std::path::Path, said: std::sync::mpsc::Sender<Heard>) -> Provider {
        let credentials = Credentials::made().unwrap_or_else(|error| {
            panic!("the provider's credentials: {}", atomos_error::said(&error))
        });
        std::fs::write(at.join(AUTHORITY), credentials.authority())
            .unwrap_or_else(|error| panic!("the authority: {}", atomos_error::said(&error)));
        Provider::start(&credentials, move |target| {
            said.send(Heard::Asked(target.to_string())).unwrap_or(());
        })
        .unwrap_or_else(|error| panic!("the provider: {}", atomos_error::said(&error)))
    }

    /// Three thousand private addresses added to `uplink` and taken away
    /// again, in one batch of `ip`'s written in `at`.
    fn flooded(at: &std::path::Path) {
        let added: Vec<String> = (1..=3000_u32)
            .map(|n| {
                format!(
                    "addr add 10.{}.{}.{}/32 dev uplink",
                    n >> 16,
                    (n >> 8) & 255,
                    n & 255
                )
            })
            .collect();
        let taken = added
            .iter()
            .map(|line| line.replacen("addr add", "addr del", 1));
        let flood: Vec<String> = added.iter().cloned().chain(taken).collect();
        std::fs::write(at.join("flood"), flood.join("\n") + "\n").expect("the flood written");
        ip(&["-batch", &at.join("flood").to_string_lossy()]);
    }

    /// The test inside its namespace, in `at`.
    fn inside(at: &std::path::Path) {
        use std::sync::{Arc, Mutex};

        use atomos_testkit::timeout::Timeout;

        let (said, lines) = std::sync::mpsc::channel();
        let start = Instant::now();
        let mut heard = Events {
            lines,
            log: Vec::new(),
            start,
            end: start + Timeout::Answer.duration(),
        };
        let provider = trusted_provider(at, said.clone());
        let server = provider.update_url();

        // The loop, on a clock of the test's: `base`, as far on from it as
        // the test set it, and, once the test sets it running, as far again
        // as has passed since.
        let base = Instant::now();
        let moved: Arc<Mutex<(Duration, Option<Instant>)>> = Arc::default();
        let clock = Arc::clone(&moved);
        let program = std::thread::spawn(move || {
            let settings = atomos_dyndns::settings::read(
                format!(
                    "protocol dyndns2\nserver {server}\nusername office\n\
                     domain office.example.com\ninterface uplink\n"
                )
                .as_bytes(),
            )
            .expect("the settings");
            let keeper = Keeper::new(&settings, &"secret".into(), unchecked()).expect("a keeper");
            let now = move || {
                let (set, running) = *clock.lock().expect("the test's clock");
                base + set + running.map_or(Duration::ZERO, |since| since.elapsed())
            };
            let ended = said.clone();
            match serve(
                &settings,
                keeper,
                unchecked(),
                &now,
                (&mut Sending(said), &mut Systemd::default()),
            ) {
                Ok(never) => match never {},
                // Said where the test listens, which would otherwise wait
                // for its bound and say only what it did not hear.
                Err(error) => ended
                    .send(Heard::Ended(atomos_error::said(&error)))
                    .unwrap_or(()),
            }
        });
        let set = |at: Duration, running: Option<Instant>| {
            *moved.lock().expect("the test's clock") = (at, running);
        };
        heard.until(|line| line == "program: office.example.com is 203.0.113.7");
        heard.asked(1);

        // Within the spacing: the new address before the old one goes, two
        // announcements, one change -- said once, and when it is kept.
        ip(&["addr", "add", "198.51.100.9/24", "dev", "uplink"]);
        ip(&["addr", "del", "203.0.113.7/24", "dev", "uplink"]);
        let waits = format!(
            "program: the address is 198.51.100.9, kept {} seconds from now",
            SPACING.as_secs()
        );
        heard.until(|line| line.starts_with(&waits));
        // Then a flood, three thousand private addresses coming and going,
        // more announcements than a netlink socket holds unread, none of
        // them the public address -- and then the address it ends up as,
        // with the clock short of the spacing's end.
        flooded(at);
        let short = SPACING
            .checked_sub(LEFT)
            .expect("a spacing longer than what is left of it");
        set(short, None);
        ip(&["addr", "add", "192.0.2.44/24", "dev", "uplink"]);
        ip(&["addr", "del", "198.51.100.9/24", "dev", "uplink"]);
        heard.until(|line| line.starts_with("program: the address is 192.0.2.44, "));
        assert_eq!(
            heard.kept(),
            ["203.0.113.7"],
            "kept before the spacing was over"
        );

        // The clock running, and nothing announced: the update comes when the
        // loop's own wait ends, the spacing over.
        let running = Instant::now();
        set(short, Some(running));
        heard.until(|line| line == "program: office.example.com is 192.0.2.44");
        assert!(
            running.elapsed() >= LEFT,
            "kept {:?} after the clock ran, before the spacing was over",
            running.elapsed()
        );
        heard.asked(2);
        // Twice: the address at the start, and the one the spacing ended
        // with -- not the one between, nor anything for the flood.
        assert_eq!(heard.kept(), ["203.0.113.7", "192.0.2.44"]);
        assert_eq!(
            heard.updates(),
            [
                "nic/update?hostname=office.example.com&myip=203.0.113.7",
                "nic/update?hostname=office.example.com&myip=192.0.2.44",
            ]
        );
        assert!(
            !program.is_finished(),
            "the loop ended: {:?}",
            program.join()
        );
        drop(provider);
    }
}
