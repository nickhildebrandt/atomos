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
#![warn(missing_docs)]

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
}

/// Says `text` to the journal at `priority`, on standard error, which
/// journald reads: the one place the program writes a line (§5d rule 27).
fn say(priority: Priority, text: impl std::fmt::Display) {
    eprintln!("{priority}atomos-dyndns: {text}");
}

/// [`say`], the words written as `format!` takes them; `to journal;`
/// before them says them to that [`Journal`] instead.
macro_rules! say {
    (to $journal:expr; $priority:expr, $($words:tt)+) => {
        $journal.line($priority, format_args!($($words)+))
    };
    ($priority:expr, $($words:tt)+) => {
        say($priority, format_args!($($words)+))
    };
}

/// Where the loop's lines go: the journal, through [`say`], in the service;
/// what a test reads, in a test.
trait Journal {
    /// One line, at `priority`.
    fn line(&mut self, priority: Priority, text: std::fmt::Arguments<'_>);
}

/// The journal itself.
struct Journald;

impl Journal for Journald {
    fn line(&mut self, priority: Priority, text: std::fmt::Arguments<'_>) {
        say(priority, text);
    }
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
    if atomos_version::asked(&arguments) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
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
    let mut keeper = Keeper::new(&settings, &secret(credential::directory().as_deref())?)?;
    say!(Priority::Info, "{}", settings.said());
    let watch = match &settings.source {
        Source::Interface(_) => {
            Some(address::Watch::new().map_err(|why| Error::Unwatched { why })?)
        }
        Source::Asked { .. } => None,
    };
    let client = client();
    let mut record = Record::default();
    let kept = Kept {
        source: &settings.source,
        domain: &settings.domain,
    };
    loop {
        record.looked(
            learn(&settings.source, &client),
            kept,
            Instant::now(),
            &mut |address| keeper.keep(&settings.domain, address, &client),
            &mut Journald,
        );
        let until_retry = record
            .not_before
            .map(|when| when.saturating_duration_since(Instant::now()));
        match (&settings.source, &watch) {
            (Source::Interface(_), Some(watch)) => {
                let patience = until_retry.map_or(RECHECK, |wait| wait.min(RECHECK));
                watch
                    .wait(patience.max(Duration::from_secs(1)))
                    .map_err(|why| Error::Unwaited { why })?;
            }
            (Source::Asked { every, .. }, _) => {
                std::thread::sleep(until_retry.map_or(*every, |wait| wait.min(*every)));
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
    /// One look at the address, `learned` at `now`: what changed said once,
    /// a private address or one that could not be learned said each time,
    /// and a public one that is not the record's handed to [`Self::learned`].
    fn looked(
        &mut self,
        learned: Result<Option<Ipv4Addr>, Error>,
        kept: Kept<'_>,
        now: Instant,
        keep: &mut Keep<'_>,
        journal: &mut dyn Journal,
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
        journal: &mut dyn Journal,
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
        Source::Asked { url, .. } => Ok(Some(address::asked(client, url)?)),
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
fn client() -> atomos_https::Client {
    atomos_https::Client::new(atomos_https::Configuration {
        https_only: true,
        timeouts: atomos_https::Timeouts {
            whole: Some(PATIENCE),
            ..atomos_https::Timeouts::default()
        },
        ..atomos_https::Configuration::default()
    })
}

/// How the record is kept.
enum Keeper {
    Dyndns2 {
        server: String,
        account: (String, SecretString),
    },
    Rfc2136 {
        server: update::Server,
        key: tsig::Key,
        zone: Option<String>,
    },
}

impl Keeper {
    fn new(settings: &Settings, secret: &SecretString) -> Result<Self, Error> {
        Ok(match &settings.keeping {
            Keeping::Dyndns2 { server, username } => Self::Dyndns2 {
                server: server.clone(),
                account: (username.clone(), secret.clone()),
            },
            Keeping::Rfc2136 { server, key_name } => Self::Rfc2136 {
                server: server.parse().map_err(|_| Error::Serverless {
                    server: server.clone(),
                })?,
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
        client: &atomos_https::Client,
    ) -> Result<Outcome, Error> {
        match self {
            Self::Dyndns2 {
                server,
                account: (user, password),
            } => dyndns2::send(
                client,
                server,
                (user, password.expose_secret()),
                domain,
                address,
            )
            .map_err(Error::from),
            Self::Rfc2136 { server, key, zone } => {
                let zone = if let Some(zone) = zone {
                    zone.clone()
                } else {
                    let found = update::zone_of(server, domain, id()?)
                        .map_err(|why| Error::Unkept { why })?;
                    say!(Priority::Info, "{domain} is in the zone {found}");
                    zone.insert(found).clone()
                };
                match update::send(server, key, (&zone, domain), address, (id()?, now())) {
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
    use atomos_journal::Priority;

    use super::{Error, Journal, Kept, RETRY, Record, SPACING, client, secret};

    /// The lines said, each with its priority's digits in front.
    #[derive(Default)]
    struct Heard(Vec<String>);

    impl Journal for Heard {
        fn line(&mut self, priority: Priority, text: std::fmt::Arguments<'_>) {
            self.0.push(format!("{priority}{text}"));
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
            said[0].starts_with("<6>the address is 203.0.113.7"),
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
        // Before the spacing is over, asked again: nothing.
        record.looked(Ok(Some(NEXT)), kept, soon, &mut keep, &mut heard);
        assert_eq!(asked.get(), 1);
        record.looked(Ok(Some(NEXT)), kept, now + SPACING, &mut keep, &mut heard);
        assert_eq!(
            (record.address, asked.get(), record.not_before),
            (Some(NEXT), 2, None)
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
                .any(|line| line == "<4>asked again in 30 minutes: the provider is busy"),
            "{said:?}"
        );
        assert_eq!(record.address, None);
        let later = now + Duration::from_mins(30);
        record.looked(Ok(Some(PUBLIC)), kept, later, &mut keep, &mut heard);
        let said = heard.taken();
        assert!(
            said.iter()
                .any(|line| line == "<3>stopped until it starts anew: the account is blocked"),
            "{said:?}"
        );
        record.looked(Ok(Some(NEXT)), kept, later + SPACING, &mut keep, &mut heard);
        let said = heard.taken();
        assert!(
            said.iter().any(|line| line.starts_with(
                "<3>the address is 203.0.113.8, and the \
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
        assert_eq!(heard.taken(), ["<6>the public network has no address yet"]);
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
                "<3>the address could not be learned: the machine's randomness could not be \
              had; the record stays as it was"
            ]
        );
        assert_eq!((record.address, asked.get()), (None, 0));
    }

    #[test]
    fn the_provider_is_asked_over_https_alone() {
        // A plain address is refused before anything is sent: a redirect
        // to one would hand the provider's password over in the clear.
        let refused = client()
            .get("http://127.0.0.1:9/nic/update")
            .call()
            .expect_err("plain HTTP");
        assert!(
            matches!(refused, atomos_https::Error::HttpsRequired),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
