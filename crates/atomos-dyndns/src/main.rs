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

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::base64;
use atomos_dyndns::dyndns2::{self, Outcome};
use atomos_dyndns::settings::{self, Keeping, Settings, Source};
use atomos_dyndns::{address, tsig, update};
use atomos_journal::Priority;
use atomos_secret::{SecretString, credential};

/// How often the interface is asked again with nothing announced: what a
/// missed announcement can cost at most.
const RECHECK: Duration = Duration::from_secs(600);

/// How long after a provider that could not be reached it is asked again.
const RETRY: Duration = Duration::from_secs(60);

/// How long a provider is waited for.
const PATIENCE: Duration = Duration::from_secs(30);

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
    Asked(#[from] address::Error),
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
    /// primary, or a provider of TLS 1.2 alone, is checked against.
    #[error("making a TLS client over the machine's trust store")]
    Untrusting(#[source] atomos_cryptography::tls::Error),
}

/// Says `text` to the journal at `priority`, through the process's
/// journal (decision 0256), from the line that calls it: the one place the
/// program writes a line (§5d rule 27).
#[track_caller]
fn say(priority: Priority, text: impl std::fmt::Display) {
    atomos_journal::say(priority, &format!("atomos-dyndns: {text}"));
}

/// [`say`], the words written as `format!` takes them; `to journal;`
/// before them says them to that [`atomos_journal::Journal`] instead, from
/// the line that says them.
macro_rules! say {
    (to $journal:expr; $priority:expr, $($words:tt)+) => {
        atomos_journal::Journal::record(
            $journal,
            &atomos_journal::entry::Entry::new(
                $priority,
                &format!("atomos-dyndns: {}", format_args!($($words)+)),
            ),
        )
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
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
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
    let written = std::fs::read_to_string(settings::FILE).map_err(|why| Error::Unread { why })?;
    let settings = settings::read(&written)?;
    let keeper = Keeper::new(&settings, &secret(credential::directory().as_deref())?)?;
    say!(Priority::Info, "{}", settings.said());
    serve(
        &settings,
        keeper,
        &Instant::now,
        &mut atomos_journal::Process,
    )
}

/// The loop itself, timed by `clock`: the machine's monotonic clock in the
/// service; in a test, a clock of the test's own, which stands still until
/// the test moves it on -- a minute of the service's is then as long as the
/// test takes to say it is over, rather than a minute of the machine's.
fn serve(
    settings: &Settings,
    mut keeper: Keeper,
    clock: &dyn Fn() -> Instant,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Infallible, Error> {
    let watch = match &settings.source {
        Source::Interface(_) => {
            Some(address::Watch::new().map_err(|why| Error::Unwatched { why })?)
        }
        Source::Asked { .. } => None,
    };
    let agent = agent();
    let mut record = Record::default();
    let kept = Kept {
        source: &settings.source,
        domain: &settings.domain,
    };
    loop {
        record.looked(
            learn(&settings.source, &agent),
            kept,
            clock(),
            &mut |address| keeper.keep(&settings.domain, address, &agent),
            journal,
        );
        match (&settings.source, &watch) {
            (Source::Interface(_), Some(watch)) => {
                watch
                    .wait(
                        record
                            .patience(clock(), RECHECK)
                            .max(Duration::from_secs(1)),
                    )
                    .map_err(|why| Error::Unwaited { why })?;
            }
            (Source::Asked { every, .. }, _) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "an address asked of a service outside is asked again after its \
                              period, or the provider's retry, whichever is sooner: no event \
                              on this machine says the address seen from outside changed"
                )]
                std::thread::sleep(record.patience(clock(), *every));
            }
            (Source::Interface(_), None) => unreachable!("an interface is watched"),
        }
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
fn learn(source: &Source, agent: &ureq::Agent) -> Result<Option<Ipv4Addr>, Error> {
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
        Source::Asked { url, .. } => Ok(Some(address::asked(agent, url)?)),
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

/// An HTTP client with the machine's own trust store, over OpenSSL (Q-237),
/// and over HTTPS alone: a provider that redirects to plain HTTP would be
/// handed the account's password in the clear.
fn agent() -> ureq::Agent {
    atomos_https::agent(configuration())
}

/// What every agent of the program is configured with: its patience, and
/// HTTPS alone.
fn configuration() -> atomos_https::Configuration {
    ureq::Agent::config_builder()
        .timeout_global(Some(PATIENCE))
        .https_only(true)
}

/// How the record is kept.
enum Keeper {
    Dyndns2 {
        server: String,
        account: (String, SecretString),
        /// The agent that speaks TLS 1.2 with the provider, and with no
        /// other host, where the project acknowledged that it speaks
        /// nothing newer; the program's own, TLS 1.3 alone, otherwise.
        speaking_tls_1_2: Option<ureq::Agent>,
    },
    Rfc2136 {
        server: update::Server,
        client: atomos_cryptography::tls::Client,
        key: tsig::Key,
        zone: Option<String>,
    },
}

impl Keeper {
    fn new(settings: &Settings, secret: &SecretString) -> Result<Self, Error> {
        Ok(match &settings.keeping {
            Keeping::Dyndns2 {
                server,
                username,
                tls_1_2,
            } => Self::Dyndns2 {
                server: server.clone(),
                account: (username.clone(), secret.clone()),
                speaking_tls_1_2: tls_1_2
                    .as_deref()
                    .map(|service| {
                        atomos_https::agent_speaking_tls_1_2_with(configuration(), service)
                    })
                    .transpose()
                    .map_err(Error::Untrusting)?,
            },
            Keeping::Rfc2136 { server, key_name } => Self::Rfc2136 {
                server: server.parse().map_err(|_| Error::Serverless {
                    server: server.clone(),
                })?,
                client: atomos_cryptography::tls::Client::machine().map_err(Error::Untrusting)?,
                key: tsig::Key::new(
                    key_name,
                    &base64::decode_secret(secret.expose_secret().trim())
                        .map_err(|_| Error::NotBase64)?,
                )?,
                zone: None,
            },
        })
    }

    /// Make `address` the domain's.
    fn keep(
        &mut self,
        domain: &str,
        address: Ipv4Addr,
        agent: &ureq::Agent,
    ) -> Result<Outcome, Error> {
        match self {
            Self::Dyndns2 {
                server,
                account: (user, password),
                speaking_tls_1_2,
            } => dyndns2::send(
                speaking_tls_1_2.as_ref().unwrap_or(agent),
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
                let zone = if let Some(zone) = zone {
                    zone.clone()
                } else {
                    let found = update::zone_of(server, client, domain, id()?)
                        .map_err(|why| Error::Unkept { why })?;
                    say!(Priority::Info, "{domain} is in the zone {found}");
                    zone.insert(found).clone()
                };
                match update::send(
                    server,
                    client,
                    key,
                    (&zone, domain),
                    address,
                    (id()?, now()),
                ) {
                    Ok(()) => Ok(Outcome::Kept),
                    Err(update::Error::Refused(why)) => Ok(Outcome::Stop(why)),
                    Err(update::Error::Unbelieved(tsig::Unbelieved::Refused(why))) => {
                        Ok(Outcome::Stop(why))
                    }
                    Err(why) => Err(Error::Unkept { why }),
                }
            }
        }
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

    use atomos_dyndns::dyndns2::Outcome;
    use atomos_dyndns::settings::Source;

    use super::{Error, Keeper, Kept, PATIENCE, RECHECK, RETRY, Record, SPACING, secret, serve};

    /// The lines said, each with its priority's digits in front.
    #[derive(Default)]
    struct Heard(Vec<String>);

    impl atomos_journal::Journal for Heard {
        fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
            self.0.push(format!("{}{}", entry.priority, entry.message));
        }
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

    impl Heard {
        /// The lines said since the last call, taken.
        fn taken(&mut self) -> Vec<String> {
            std::mem::take(&mut self.0)
        }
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
        let (mut record, mut heard, now) = (Record::default(), Heard::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        let said = heard.taken();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[0].starts_with("<6>atomos-dyndns: the address is 203.0.113.7"),
            "{said:?}"
        );
        assert!(
            said[1].starts_with("<6>") && said[1].contains("home.example.org"),
            "{said:?}"
        );
        assert_eq!((record.address, asked.get()), (Some(PUBLIC), 1));
        // The same again: nothing said, nobody asked.
        record.looked(Ok(Some(PUBLIC)), kept, now + SPACING, &mut keep, &mut heard);
        assert_eq!((heard.taken(), asked.get()), (Vec::<String>::new(), 1));
    }

    #[test]
    fn a_change_within_the_spacing_waits_for_it_and_is_kept_after() {
        let source = source();
        let kept = Kept {
            source: &source,
            domain: "home.example.org",
        };
        let (mut keep, asked) = provider(vec![Ok(Outcome::Kept), Ok(Outcome::Unchanged)]);
        let (mut record, mut heard, now) = (Record::default(), Heard::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        heard.taken();
        let soon = now + Duration::from_secs(1);
        record.looked(Ok(Some(NEXT)), kept, soon, &mut keep, &mut heard);
        let said = heard.taken();
        assert!(
            said.iter()
                .any(|line| line.starts_with("<6>") && line.contains("seconds from now")),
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
        let (mut record, mut heard, now) = (Record::default(), Heard::default(), Instant::now());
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
    /// announced, a provider out of reach asked again after a minute, and
    /// waited for half of one.
    #[test]
    fn the_pace_is_a_minute_between_updates_and_ten_between_looks() {
        assert_eq!(SPACING, Duration::from_mins(1));
        assert_eq!(SPACING.as_secs(), u64::from(atomos_dyndns::update::TTL));
        assert_eq!(RECHECK, Duration::from_mins(10));
        assert_eq!(
            (RETRY, PATIENCE),
            (Duration::from_mins(1), Duration::from_secs(30))
        );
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
        let (mut record, mut heard, now) = (Record::default(), Heard::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        let said = heard.taken();
        assert!(
            said.iter()
                .any(|line| line
                    == "<4>atomos-dyndns: asked again in 30 minutes: the provider is busy"),
            "{said:?}"
        );
        assert_eq!(record.address, None);
        let later = now + Duration::from_mins(30);
        record.looked(Ok(Some(PUBLIC)), kept, later, &mut keep, &mut heard);
        let said = heard.taken();
        assert!(
            said.iter().any(|line| line
                == "<3>atomos-dyndns: stopped until it starts anew: the account is blocked"),
            "{said:?}"
        );
        record.looked(Ok(Some(NEXT)), kept, later + SPACING, &mut keep, &mut heard);
        let said = heard.taken();
        assert!(
            said.iter().any(|line| line.starts_with(
                "<3>atomos-dyndns: the address is 203.0.113.8, and the \
                                                      record is not kept any more"
            )),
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
        let (mut record, mut heard, now) = (Record::default(), Heard::default(), Instant::now());
        record.looked(Ok(Some(PUBLIC)), kept, now, &mut keep, &mut heard);
        let said = heard.taken();
        assert!(
            said.iter().any(|line| line.starts_with("<4>")
                && line.ends_with("the record stays as it was, asked again in a minute")),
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
        let (mut record, mut heard, now) = (Record::default(), Heard::default(), Instant::now());
        record.looked(Ok(None), kept, now, &mut keep, &mut heard);
        record.looked(Ok(None), kept, now, &mut keep, &mut heard);
        assert_eq!(
            heard.taken(),
            ["<6>atomos-dyndns: the public network has no address yet"]
        );
        let private = Ipv4Addr::new(192, 168, 1, 2);
        record.looked(Ok(Some(private)), kept, now, &mut keep, &mut heard);
        let said = heard.taken();
        assert!(
            said[1].starts_with("<4>") && said[1].contains("NAT"),
            "{said:?}"
        );
        record.looked(Err(Error::Unrandom), kept, now, &mut keep, &mut heard);
        assert_eq!(
            heard.taken(),
            [
                "<3>atomos-dyndns: the address could not be learned: the machine's randomness could not be \
              had; the record stays as it was"
            ]
        );
        assert_eq!((record.address, asked.get()), (None, 0));
    }

    /// The loop over `source`, in a thread of its own on the machine's clock:
    /// what it says, as it says it. The thread waits on after its first look
    /// -- ten minutes, or the source's own pause -- and ends with the test's
    /// process.
    fn looping(source: Source) -> std::sync::mpsc::Receiver<String> {
        let (said, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let settings = atomos_dyndns::settings::Settings {
                domain: "home.example.org".to_owned(),
                keeping: atomos_dyndns::settings::Keeping::Dyndns2 {
                    server: "https://dyndns.example.org/nic/update".to_owned(),
                    username: "home".to_owned(),
                    tls_1_2: None,
                },
                source,
            };
            let keeper = Keeper::new(&settings, &"secret".into()).expect("a keeper");
            serve(&settings, keeper, &Instant::now, &mut Told(said))
        });
        lines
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
        assert_eq!(first, "program: the public network has no address yet");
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
            first.starts_with("program: the address could not be learned: ")
                && first.ends_with("; the record stays as it was"),
            "{first}"
        );
    }

    /// A zone's primary on the loopback by `localhost`, over TLS under a
    /// certificate of its own: each message it is asked, on a connection
    /// each, answered with what `answer` makes of it -- and its certificate,
    /// the one root a client of it is to trust.
    fn primary(
        answers: Vec<fn(&atomos_dns::message::Message) -> atomos_dns::message::Message>,
    ) -> (u16, String, std::thread::JoinHandle<()>) {
        use std::io::{Read as _, Write as _};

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
                let mut length = [0u8; 2];
                stream.read_exact(&mut length).expect("a length");
                let mut asked = vec![0u8; usize::from(u16::from_be_bytes(length))];
                stream.read_exact(&mut asked).expect("a message");
                let answered = answer(&atomos_dns::message::read(&asked).expect("a message"))
                    .bytes()
                    .expect("an answer");
                let length = u16::try_from(answered.len()).expect("short");
                stream
                    .write_all(&[&length.to_be_bytes()[..], &answered].concat())
                    .expect("answered");
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest);
            }
        });
        (port, certificate, serving)
    }

    /// An RFC 2136 keeper as the program makes it from its settings: the
    /// server as the block writes it, DNS over TLS's port where it names
    /// none, a TLS client over the machine's trust store, and no zone yet --
    /// found at the first update (equivalence class: settings that read).
    #[test]
    fn an_rfc2136_keeper_is_made_for_the_primary_by_its_name_at_dns_over_tls_s_port() {
        let settings = atomos_dyndns::settings::read(
            "protocol rfc2136\nserver ns1.example.net\nkey_name office-update.example.net\n\
             domain office.example.com\ninterface uplink\n",
        )
        .expect("the settings");
        // The key's secret, base64, as tsig-keygen prints it: the bytes 0
        // to 31.
        let secret = super::base64::encode(&(0u8..32).collect::<Vec<u8>>()).into();
        match Keeper::new(&settings, &secret).expect("a keeper") {
            Keeper::Rfc2136 { server, zone, .. } => assert_eq!(
                (server.host.as_str(), server.port, zone),
                ("ns1.example.net", 853, None)
            ),
            Keeper::Dyndns2 { .. } => panic!("an rfc2136 keeper"),
        }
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
        let Err(portless) = Keeper::new(&settings("ns1.example.net:dns", named), &key) else {
            panic!("a server whose port is no number");
        };
        assert!(
            matches!(&portless, Error::Serverless { server } if server == "ns1.example.net:dns")
        );
        assert_eq!(portless.to_string(), "\"ns1.example.net:dns\" is no server");
        let Err(unread) = Keeper::new(&settings("ns1.example.net", named), &"not base64!".into())
        else {
            panic!("a key that is not base64");
        };
        assert!(matches!(unread, Error::NotBase64));
        assert_eq!(
            unread.to_string(),
            "the key in the vault is not base64, as tsig-keygen prints a key's secret"
        );
        let Err(rootless) = Keeper::new(&settings("ns1.example.net", "."), &key) else {
            panic!("a key named by the root");
        };
        assert!(matches!(
            rootless,
            Error::Unkeyed(atomos_dyndns::tsig::Unkeyed::Root)
        ));
        assert_eq!(rootless.to_string(), "the key's name is the root");
    }

    /// The keeper over TLS: the zone found once, by the SOA the primary
    /// answers with, and kept for the updates after it; an update answered
    /// unsigned not believed, and said as the update the record was not
    /// kept by (equivalence classes: the zone unknown, then known; an answer
    /// nobody signed).
    #[test]
    fn an_rfc2136_keeper_finds_the_zone_once_and_believes_no_unsigned_answer() {
        use atomos_dns::message::{CLASS_IN, Data, Flag, Message, Record};

        fn soa(asked: &Message) -> Message {
            let zone: atomos_dns::name::Name = "example.com".parse().expect("a name");
            Message {
                id: asked.id,
                flags: asked.flags.with(Flag::Response, true),
                questions: asked.questions.clone(),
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
                ..Message::default()
            }
        }
        fn unsigned(asked: &Message) -> Message {
            Message {
                id: asked.id,
                flags: asked.flags.with(Flag::Response, true),
                questions: asked.questions.clone(),
                ..Message::default()
            }
        }
        let (port, certificate, serving) = primary(vec![soa, unsigned]);
        let mut keeper = Keeper::Rfc2136 {
            server: atomos_dyndns::update::Server {
                host: "localhost".to_owned(),
                port,
            },
            client: atomos_cryptography::tls::Client::trusting_only(certificate.as_bytes())
                .expect("a client"),
            key: atomos_dyndns::tsig::Key::new(
                "office-update.example.net",
                &atomos_secret::bytes(&[7u8; 32]),
            )
            .expect("a key"),
            zone: None,
        };
        let agent = super::agent();
        let kept = keeper.keep("office.example.com", Ipv4Addr::new(203, 0, 113, 7), &agent);
        serving.join().expect("served");
        let Err(error) = kept else {
            panic!("an update believed that nobody signed");
        };
        assert_eq!(atomos_error::said(&error), "the answer is not signed");
        assert!(
            matches!(&keeper, Keeper::Rfc2136 { zone: Some(zone), .. } if zone == "example.com"),
            "the zone kept for the next update"
        );
    }

    /// The variable that tells the test of a provider of TLS 1.2 alone that
    /// it runs again trusting that provider: the provider's port.
    const TRUSTING: &str = "ATOMOS_DYNDNS_TLS_1_2_PORT";

    /// That test's full name, for it to run itself again.
    const ACKNOWLEDGED: &str =
        "tests::a_provider_of_tls_1_2_alone_is_asked_only_where_acknowledged";

    /// Requirement: D-20261222-2056-2 (the owner's F8 (b) and F45 (b)) --
    /// a provider of dynamic DNS that speaks TLS 1.2 alone is updated over
    /// TLS 1.2 where the build named it, as it does where the project
    /// acknowledges it, and refused at its handshake where it did not; and
    /// every other service the program asks, `address_from` on the same
    /// machine among them, stays TLS 1.3's. Technique: a stand-in provider
    /// of TLS 1.2 alone, `openssl s_server -tls1_2 -WWW`, whose certificate
    /// for `localhost` and 127.0.0.1 is the one root the program trusts
    /// (`SSL_CERT_FILE`, in a run of the test's own binary): the keeper the
    /// program makes from its settings, with `tls_1_2` and without, and its
    /// question for the address. Oracle: the provider's file, `good`, which
    /// the update URL names (Dyn's return codes); RFC 8446 appendix D for
    /// the refusals, `protocol_version`.
    #[test]
    fn a_provider_of_tls_1_2_alone_is_asked_only_where_acknowledged() {
        use std::io::BufRead as _;

        use atomos_testkit::timeout::Timeout;

        if let Some(port) = std::env::var_os(TRUSTING) {
            trusting(&port.to_string_lossy());
            return;
        }
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let made = atomos_testkit::run::command("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:P-256", "-nodes", "-days", "2"])
            .args(["-subj", "/CN=localhost"])
            .args(["-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"])
            .args(["-keyout", "provider.key", "-out", "provider.crt"])
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        // What `-WWW` serves for the update the program asks: the file its
        // path and query name, in the directory it was started in.
        std::fs::create_dir(at.join("nic")).expect("a directory");
        std::fs::write(
            at.join("nic/update?hostname=office.example.com&myip=203.0.113.7"),
            "good 203.0.113.7\n",
        )
        .expect("the provider's answer");
        let mut provider = Stopped(
            atomos_testkit::run::command("openssl")
                .args(["s_server", "-accept", "127.0.0.1:0", "-tls1_2", "-WWW"])
                .args(["-cert", "provider.crt", "-key", "provider.key"])
                .current_dir(at)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("openssl s_server"),
        );
        let output = provider.0.stdout.take().expect("its output");
        let (said, heard) = std::sync::mpsc::channel();
        // Read on after its port, so that it never waits on a pipe nobody
        // empties.
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(output)
                .lines()
                .map_while(Result::ok)
            {
                if let Some(address) = line.strip_prefix("ACCEPT ") {
                    let _ = said.send(address.to_owned());
                }
            }
        });
        let port = heard
            .recv_timeout(Timeout::Start.duration())
            .expect("s_server says where it listens")
            .rsplit_once(':')
            .map(|(_, port)| port.to_owned())
            .expect("a port");
        // Within a bound of its own: a run that hangs fails the test.
        let out = atomos_testkit::run::command("timeout")
            .arg(Timeout::Start.duration().as_secs().to_string())
            .arg(std::env::current_exe().expect("its own binary"))
            .args(["--exact", ACKNOWLEDGED, "--nocapture", "--test-threads=1"])
            .env(TRUSTING, &port)
            .env("SSL_CERT_FILE", at.join("provider.crt"))
            .output()
            .expect("timeout runs the test's own binary");
        drop(provider);
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
    }

    /// A process of a test's, stopped and waited for when it goes, however
    /// the test ends.
    struct Stopped(std::process::Child);

    impl Drop for Stopped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The test of a provider of TLS 1.2 alone, trusting the provider at
    /// the loopback's `port`.
    fn trusting(port: &str) {
        let address = Ipv4Addr::new(203, 0, 113, 7);
        let keeper = |tls_1_2: &str| {
            let settings = atomos_dyndns::settings::read(&format!(
                "protocol dyndns2\nserver https://localhost:{port}/nic/update\nusername office\n\
                 {tls_1_2}domain office.example.com\ninterface uplink\n"
            ))
            .expect("the settings");
            Keeper::new(&settings, &"secret".into()).expect("a keeper")
        };
        let agent = super::agent();
        // Acknowledged: the update is made, over TLS 1.2.
        let mut acknowledged = keeper("tls_1_2 localhost\n");
        let kept = acknowledged.keep("office.example.com", address, &agent);
        assert_eq!(
            kept.map_err(|error| atomos_error::said(&error)),
            Ok(Outcome::Kept)
        );
        // Not: refused at its handshake, the update never sent.
        let why = keeper("")
            .keep("office.example.com", address, &agent)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(why.contains("protocol version"), "{why}");
        // Another service of the same machine -- the same server, asked by
        // its address -- is refused by the keeper's own agent of TLS 1.2,
        // which speaks with the acknowledged host alone, before a handshake.
        let elsewhere = format!("https://127.0.0.1:{port}/");
        let Keeper::Dyndns2 {
            speaking_tls_1_2: Some(speaking_tls_1_2),
            ..
        } = &acknowledged
        else {
            panic!("a dyndns2 keeper with its agent of TLS 1.2");
        };
        let why = atomos_dyndns::address::asked(speaking_tls_1_2, &elsewhere)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(
            why.contains("TLS with 127.0.0.1: this client speaks TLS 1.2 with localhost alone"),
            "{why}"
        );
        // And `address_from`, asked by the program's own agent, stays TLS
        // 1.3's.
        let why = atomos_dyndns::address::asked(&agent, &elsewhere)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(why.contains("protocol version"), "{why}");
    }

    /// The variable that tells the test it runs inside its namespace, and
    /// where its directory is.
    const INSIDE: &str = "ATOMOS_DYNDNS_ORACLE_INSIDE";

    /// The test's full name, for it to run itself again inside.
    const NAMESPACED: &str =
        "tests::namespace_changes_within_the_spacing_are_kept_once_when_it_is_over";

    /// What the loop says, handed to the test as it says it.
    struct Told(std::sync::mpsc::Sender<String>);

    impl atomos_journal::Journal for Told {
        fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
            let text = entry
                .message
                .strip_prefix("atomos-dyndns: ")
                .unwrap_or(entry.message);
            // The test gone, nobody listens: the loop goes on unheard.
            self.0.send(format!("program: {text}")).unwrap_or(());
        }
    }

    /// What the provider and the loop said, in the order the test heard it,
    /// each line written out as it comes with the seconds since the start:
    /// a test that fails, or that its bound ends, shows how far it came.
    struct Events {
        lines: std::sync::mpsc::Receiver<String>,
        log: Vec<String>,
        start: Instant,
        /// When every wait of the test ends: one bound for all, below the
        /// outer one, so that a test that never hears something says what
        /// it heard.
        end: Instant,
    }

    impl Events {
        /// Until a line `wanted` is heard.
        fn until(&mut self, wanted: impl Fn(&str) -> bool) {
            loop {
                let left = self.end.saturating_duration_since(Instant::now());
                let Ok(line) = self.lines.recv_timeout(left) else {
                    panic!(
                        "never heard what was waited for; heard:\n{}",
                        self.log.join("\n")
                    );
                };
                let said = format!("{:7.3} {line}", self.start.elapsed().as_secs_f64());
                eprintln!("{said}");
                self.log.push(said);
                if wanted(&line) {
                    return;
                }
            }
        }

        /// Until the provider wrote down `count` updates: it writes one once
        /// it has answered it, so heard before the loop said it, or after.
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
    /// on the loopback (`tests/fixtures/dyndns2/provider.py`, over HTTPS with
    /// a certificate the loop is told to trust): an address the kernel
    /// announces is kept no sooner than the spacing after the last update,
    /// as the address it is then -- once, however many changes and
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
    #[ignore = "an oracle: needs unshare, ip, python3 and openssl, and the mechanism stage runs it"]
    fn namespace_changes_within_the_spacing_are_kept_once_when_it_is_over() {
        use atomos_testkit::timeout::Timeout;

        if let Some(at) = std::env::var_os(INSIDE) {
            inside(std::path::Path::new(&at));
            return;
        }
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        // The provider's certificate, for its address, which the loop trusts.
        let made = atomos_testkit::run::command("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ])
            .args(["-nodes", "-days", "2", "-subj", "/CN=127.0.0.1"])
            .args(["-addext", "subjectAltName=IP:127.0.0.1"])
            .arg("-keyout")
            .arg(at.join("provider.key"))
            .arg("-out")
            .arg(at.join("provider.crt"))
            .output()
            .expect("openssl runs");
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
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
            .env("SSL_CERT_FILE", at.join("provider.crt"))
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

    /// The provider, started with the certificate in `at`: each line it
    /// writes on standard error handed to `said`.
    fn https_provider(
        at: &std::path::Path,
        said: std::sync::mpsc::Sender<String>,
    ) -> std::process::Child {
        use std::io::BufRead as _;

        let mut provider = atomos_testkit::run::command("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dyndns2/provider.py"
            ))
            .arg(at.join("provider.crt"))
            .arg(at.join("provider.key"))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("python3 runs");
        let asked = provider.stderr.take().expect("its standard error");
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(asked).lines().map_while(Result::ok) {
                if said.send(format!("provider: {line}")).is_err() {
                    break;
                }
            }
        });
        provider
    }

    /// How far short of the spacing's end the test sets the loop's clock
    /// before the last change: the wait the loop is left with once the clock
    /// runs, which ends by itself.
    const LEFT: Duration = Duration::from_secs(2);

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
        let mut provider = https_provider(at, said.clone());
        heard.until(|line| line == "provider: listening");

        // The loop, on a clock of the test's: `base`, as far on from it as
        // the test set it, and, once the test sets it running, as far again
        // as has passed since.
        let base = Instant::now();
        let moved: Arc<Mutex<(Duration, Option<Instant>)>> = Arc::default();
        let clock = Arc::clone(&moved);
        let program = std::thread::spawn(move || {
            let settings = atomos_dyndns::settings::read(
                "protocol dyndns2\nserver https://127.0.0.1:8053/nic/update\nusername office\n\
                 domain office.example.com\ninterface uplink\n",
            )
            .expect("the settings");
            let keeper = Keeper::new(&settings, &"secret".into()).expect("a keeper");
            let now = move || {
                let (set, running) = *clock.lock().expect("the test's clock");
                base + set + running.map_or(Duration::ZERO, |since| since.elapsed())
            };
            let ended = said.clone();
            match serve(&settings, keeper, &now, &mut Told(said)) {
                Ok(never) => match never {},
                // Said where the test listens, which would otherwise wait
                // for its bound and say only what it did not hear.
                Err(error) => ended
                    .send(format!("program ended: {}", atomos_error::said(&error)))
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
        provider.kill().expect("the provider stopped");
        provider.wait().expect("the provider waited for");
    }
}
