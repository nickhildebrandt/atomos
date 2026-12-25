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
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::base64;
use atomos_dyndns::dyndns2::{self, Outcome};
use atomos_dyndns::settings::{self, Keeping, Settings, Source};
use atomos_dyndns::{address, service, tsig, update};
use atomos_journal::Priority;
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
    #[error("reading {}: {why}", file.display())]
    Unread {
        /// Where they were looked for.
        file: PathBuf,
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
    let Err(error) = run(
        Path::new(settings::FILE),
        credential::directory().as_deref(),
        &client,
        &Instant::now,
        &mut waited,
        &mut atomos_journal::Process,
    );
    say!(Priority::Error, "{}", atomos_error::said(&error));
    ExitCode::FAILURE
}

/// The service, its settings read from `file` and its secret from the
/// `credentials` systemd handed it -- the secret first, which a start
/// outside its unit lacks -- and then its loop ([`serve`]), asking through
/// the client `client_of` makes for the settings: [`client`] in the
/// service.
fn run(
    file: &Path,
    credentials: Option<&Path>,
    client_of: &dyn Fn(&Settings) -> atomos_https::Client,
    clock: &dyn Fn() -> Instant,
    wait: &mut Wait<'_>,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Infallible, Error> {
    let secret = secret(credentials)?;
    let written = std::fs::read_to_string(file).map_err(|why| Error::Unread {
        file: file.to_owned(),
        why,
    })?;
    let settings = settings::read(&written)?;
    let keeper = Keeper::new(&settings, &secret)?;
    say!(to journal; Priority::Info, "{}", settings.said());
    serve(
        &settings,
        keeper,
        &client_of(&settings),
        clock,
        wait,
        journal,
    )
}

/// What wakes the loop for its next look before its patience is over.
enum Wake {
    /// The kernel's announcement of an address added or taken away.
    Announced(address::Watch),
    /// Nothing: no event on this machine says the address seen from
    /// outside changed.
    Elapsed,
}

impl Wake {
    /// What the loop over `source` is woken by: listened for before the
    /// first look, so that what changes between the two is announced rather
    /// than missed.
    fn of(source: &Source) -> Result<Self, Error> {
        Ok(match source {
            Source::Interface(_) => {
                Self::Announced(address::Watch::new().map_err(|why| Error::Unwatched { why })?)
            }
            Source::Asked { .. } => Self::Elapsed,
        })
    }
}

/// How the loop waits between two looks: for what wakes it, a patience at
/// most -- [`waited`] in the service; in a test, the test's own, which ends
/// the loop when the test has seen what it looks for. What the system said
/// where the wait failed.
type Wait<'a> = dyn FnMut(&Wake, Duration) -> Result<(), std::io::Error> + 'a;

/// The least a wait for the kernel's announcement waits: a loop woken by a
/// burst of announcements looks once for them rather than once each.
const BURST: Duration = Duration::from_secs(1);

/// How long a wait of `patience` left waits: [`BURST`] at least where the
/// kernel announces, the patience alone where nothing does.
fn patience_of(wake: &Wake, patience: Duration) -> Duration {
    match wake {
        Wake::Announced(_) => patience.max(BURST),
        Wake::Elapsed => patience,
    }
}

/// The wait itself: an announcement, or the patience over, as long as
/// [`patience_of`] says.
fn waited(wake: &Wake, patience: Duration) -> Result<(), std::io::Error> {
    let patience = patience_of(wake, patience);
    match wake {
        Wake::Announced(watch) => watch.wait(patience),
        Wake::Elapsed => {
            #[expect(
                clippy::disallowed_methods,
                reason = "an address asked of a service outside is asked again after its \
                        period, or the provider's retry, whichever is sooner: no event \
                        on this machine says the address seen from outside changed"
            )]
            std::thread::sleep(patience);
            Ok(())
        }
    }
}

/// The loop itself, timed by `clock` and waiting by `wait`: the machine's
/// monotonic clock and [`waited`] in the service; in a test, a clock of the
/// test's own, which stands still until the test moves it on -- a minute of
/// the service's is then as long as the test takes to say it is over,
/// rather than a minute of the machine's -- and a wait that ends the loop
/// once the test has heard what it waits for. `client` asks `address_from`
/// and a dyndns2 provider: [`client`]'s, reaching the hosts the settings
/// name, in the service.
fn serve(
    settings: &Settings,
    mut keeper: Keeper,
    client: &atomos_https::Client,
    clock: &dyn Fn() -> Instant,
    wait: &mut Wait<'_>,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Infallible, Error> {
    let wake = Wake::of(&settings.source)?;
    let longest = match &settings.source {
        Source::Interface(_) => RECHECK,
        Source::Asked { every, .. } => *every,
    };
    let mut record = Record::default();
    let kept = Kept {
        source: &settings.source,
        domain: &settings.domain,
    };
    loop {
        record.looked(
            learn(&settings.source, client),
            kept,
            clock(),
            &mut |address, journal| keeper.keep(&settings.domain, address, client, journal),
            journal,
        );
        wait(&wake, record.patience(clock(), longest)).map_err(|why| Error::Unwaited { why })?;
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

/// How the record is kept, once, saying what it learned on the way to
/// the journal it is handed: what the provider answered.
type Keep<'a> =
    dyn FnMut(Ipv4Addr, &mut dyn atomos_journal::Journal) -> Result<Outcome, Error> + 'a;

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
            match keep(address, &mut *journal) {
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
/// address is asked of.
fn client(settings: &Settings) -> atomos_https::Client {
    let client = atomos_https::Client::new(atomos_http_agent::policy::DYNDNS);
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
        /// The client that speaks TLS 1.2 with the provider, and with no
        /// other host, where the project acknowledged that it speaks
        /// nothing newer; the program's own, TLS 1.3 alone, otherwise.
        /// Boxed: the client is the largest of a keeper's parts.
        speaking_tls_1_2: Option<Box<atomos_https::Client>>,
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
                        atomos_https::Client::speaking_tls_1_2_with(
                            atomos_http_agent::policy::DYNDNS,
                            service,
                        )
                        .map(|client| Box::new(client.reaching(server)))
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

    /// Make `address` the domain's -- a dyndns2 provider asked by `https`
    /// -- saying to `journal` the zone it found on the way.
    fn keep(
        &mut self,
        domain: &str,
        address: Ipv4Addr,
        https: &atomos_https::Client,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Outcome, Error> {
        match self {
            Self::Dyndns2 {
                server,
                account: (user, password),
                speaking_tls_1_2,
            } => dyndns2::send(
                speaking_tls_1_2.as_deref().unwrap_or(https),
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
                        say!(to journal; Priority::Info, "{domain} is in the zone {found}");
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
                                to journal;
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

    use atomos_dyndns::dyndns2::Outcome;
    use atomos_dyndns::settings::Source;
    use atomos_journal::{Priority, Recorded, Recording, Sending};
    use atomos_testkit::dyndns2::{Credentials, Provider};
    use atomos_testkit::timeout::Timeout;

    use super::{
        BURST, Error, Keep, Keeper, Kept, RECHECK, RETRY, Record, SPACING, Wake, client, judged,
        patience_of, run, secret, serve, waited,
    };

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
    ) -> (Box<Keep<'static>>, std::rc::Rc<std::cell::Cell<usize>>) {
        let asked = std::rc::Rc::new(std::cell::Cell::new(0));
        let counting = std::rc::Rc::clone(&asked);
        let mut answers = answers.into_iter();
        let keep = move |_, _: &mut dyn atomos_journal::Journal| {
            counting.set(counting.get() + 1);
            answers.next().expect("asked no more often than answered")
        };
        (Box::new(keep), asked)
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

    /// A wait that ends the loop at its first, what woke it -- whether the
    /// kernel's announcements -- and its patience written down in `waits`.
    fn once(
        waits: &mut Vec<(bool, Duration)>,
    ) -> impl FnMut(&Wake, Duration) -> Result<(), std::io::Error> + '_ {
        move |wake, patience| {
            waits.push((matches!(wake, Wake::Announced(_)), patience));
            Err(std::io::Error::other("the test heard enough"))
        }
    }

    /// A directory holding the secret as systemd hands it the unit, and the
    /// settings file `written` beside it, at the path handed back.
    fn handed(written: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let at = tempfile::tempdir().expect("a directory");
        std::fs::write(at.path().join(atomos_dyndns::CREDENTIAL), "secret\n").expect("the secret");
        let file = at.path().join("dyndns");
        std::fs::write(&file, written).expect("the settings");
        (at, file)
    }

    /// The service as it starts, on the loopback's interface: the secret
    /// read where systemd hands it, the settings read from their file and
    /// said once, the interface's address learned from the kernel and said,
    /// and -- the loopback's a private one -- said as one nothing outside
    /// reaches and kept nowhere; then a wait for the kernel's next
    /// announcement, [`RECHECK`] at most (state transition: start, first
    /// look, first wait; the oracle is the lines §13 asks the journal for,
    /// and the pace RECHECK says).
    #[test]
    fn the_service_reads_its_settings_and_secret_looks_once_and_waits_for_the_kernel() {
        let written = "protocol dyndns2\nserver https://dyndns.example.org/nic/update\n\
                       username home\ndomain home.example.org\ninterface lo\n";
        let (at, file) = handed(written);
        let (mut waits, mut heard) = (Vec::new(), Recording::default());
        let Err(error) = run(
            &file,
            Some(at.path()),
            &super::client,
            &Instant::now,
            &mut once(&mut waits),
            &mut heard,
        );
        assert_eq!(
            atomos_error::said(&error),
            "waiting for the kernel's addresses: the test heard enough"
        );
        let said = taken(&mut heard);
        let settings = format!(
            "atomos-dyndns: {}",
            atomos_dyndns::settings::read(written)
                .expect("the settings")
                .said()
        );
        assert!(
            said.len() >= 2
                && says(&said[0], Priority::Info, |text| text == settings)
                && says(&said[1], Priority::Info, |text| text
                    == "atomos-dyndns: the address is 127.0.0.1, as lo says"),
            "{said:?}"
        );
        assert!(
            said.len() == 3
                && says(&said[2], Priority::Warning, |text| text.starts_with(
                    "atomos-dyndns: the public network's address 127.0.0.1 is a private one"
                )),
            "{said:?}"
        );
        assert_eq!(waits, [(true, RECHECK)]);
    }

    /// A service whose settings are not where it reads them says where it
    /// looked, and what the system said (equivalence class: the file
    /// absent; the oracle is the message).
    #[test]
    fn settings_not_written_are_said_with_where_they_were_looked_for() {
        let (at, file) = handed("");
        let absent = at.path().join("absent");
        let Err(error) = run(
            &absent,
            Some(at.path()),
            &super::client,
            &Instant::now,
            &mut once(&mut Vec::new()),
            &mut Recording::default(),
        );
        assert_eq!(
            atomos_error::said(&error),
            format!(
                "reading {}: No such file or directory (os error 2)",
                absent.display()
            )
        );
        assert!(file.exists(), "a file beside it, not read");
    }

    /// The service's own wait: for the kernel's announcement a burst's
    /// second at least, however little patience is left -- a loop woken by
    /// a burst looks once for it, never spins -- and for an address asked,
    /// the patience alone (boundary values: none left, less than the burst,
    /// more; the oracle is the definition of `patience_of`). Each wait of
    /// no patience left ends without error.
    #[test]
    fn a_wait_for_the_kernel_lasts_a_burst_at_least_and_one_for_an_address_its_patience() {
        let watch = Wake::of(&source()).expect("listening");
        assert!(matches!(watch, Wake::Announced(_)));
        for (left, announced, elapsed) in [
            (Duration::ZERO, BURST, Duration::ZERO),
            (BURST / 2, BURST, BURST / 2),
            (RETRY, RETRY, RETRY),
        ] {
            assert_eq!(patience_of(&watch, left), announced, "{left:?}");
            assert_eq!(patience_of(&Wake::Elapsed, left), elapsed, "{left:?}");
        }
        assert!(waited(&Wake::Elapsed, Duration::ZERO).is_ok());
        assert!(waited(&watch, Duration::ZERO).is_ok());
    }

    /// A server on the loopback that answers each request, one connection
    /// each, with `200 OK` and the next of `bodies`, over plain HTTP; and
    /// hands back each request's first line.
    fn answering(bodies: Vec<&'static str>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = atomos_testkit::port::Port::of_listener(&listener)
            .map(|port| port.address())
            .expect("its address");
        let serving = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for body in bodies {
                let (stream, _) = listener.accept().expect("a client");
                let mut stream = atomos_cryptography::tls::Uninterrupted::new(
                    stream,
                    Timeout::Answer.duration(),
                );
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).expect("the request");
                    head.push(byte[0]);
                }
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                )
                .expect("answered");
                let head = String::from_utf8(head).expect("text");
                asked.push(head.lines().next().unwrap_or_default().to_owned());
            }
            asked
        });
        (format!("http://{at}"), serving)
    }

    /// The loop over an address asked of a service: the public address it
    /// answers said as learned from there, and kept at the provider -- the
    /// update carrying the domain and the address -- then a wait of the
    /// source's own period, nothing on the machine waking it sooner (state
    /// transition: the first look to the first wait, with an address to
    /// keep; the oracle is dyndns2's update request and the lines said).
    /// Over plain HTTP, which the service's own client refuses (below): the
    /// servers here hold no certificate a client would trust.
    #[test]
    fn a_loop_on_an_address_asked_keeps_it_and_waits_its_period() {
        let (asked, addressed) = answering(vec!["203.0.113.7\n"]);
        let (provider, updated) = answering(vec!["good 203.0.113.7\n"]);
        let settings = atomos_dyndns::settings::Settings {
            domain: "home.example.org".to_owned(),
            keeping: atomos_dyndns::settings::Keeping::Dyndns2 {
                server: format!("{provider}/nic/update"),
                username: "home".to_owned(),
                tls_1_2: None,
            },
            source: Source::Asked {
                url: format!("{asked}/"),
                every: Duration::from_mins(5),
            },
        };
        let keeper = Keeper::new(&settings, &"secret".into()).expect("a keeper");
        #[expect(
            clippy::disallowed_methods,
            reason = "the test's servers on the loopback, asked over plain HTTP within the harness's bound (CONTRIBUTING.md §5d rule 38)"
        )]
        let policy = atomos_http_agent::policy::DYNDNS
            .plain("a test's server on the loopback")
            .within(Timeout::Answer.duration());
        let client = atomos_https::Client::new(policy)
            .reaching(&asked)
            .reaching(&provider);
        let (mut waits, mut heard) = (Vec::new(), Recording::default());
        let Err(error) = serve(
            &settings,
            keeper,
            &client,
            &Instant::now,
            &mut once(&mut waits),
            &mut heard,
        );
        assert!(
            matches!(error, Error::Unwaited { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let said = taken(&mut heard);
        let learned = format!("atomos-dyndns: the address is 203.0.113.7, as {asked}/ says");
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            says(&said[0], Priority::Info, |text| text == learned)
                && says(&said[1], Priority::Info, |text| text
                    == "atomos-dyndns: home.example.org is 203.0.113.7"),
            "{said:?}"
        );
        assert_eq!(waits, [(false, Duration::from_mins(5))]);
        assert_eq!(addressed.join().expect("asked"), ["GET / HTTP/1.1"]);
        assert_eq!(
            updated.join().expect("updated"),
            ["GET /nic/update?hostname=home.example.org&myip=203.0.113.7 HTTP/1.1"]
        );
    }

    /// The service's own client speaks HTTPS alone: a provider written with
    /// plain HTTP -- or one that redirects there -- is never handed the
    /// account's password in the clear, but refused before anything is
    /// sent (equivalence class: an `http` URL; the oracle is the client's
    /// refusal, which a connection tried first would have said otherwise).
    #[test]
    fn the_service_s_client_hands_no_password_over_plain_http() {
        let (_held, at) = atomos_testkit::listening::refusing();
        let server = format!("http://{at}/nic/update");
        let settings = atomos_dyndns::settings::Settings {
            domain: "home.example.org".to_owned(),
            keeping: atomos_dyndns::settings::Keeping::Dyndns2 {
                server: server.clone(),
                username: "home".to_owned(),
                tls_1_2: None,
            },
            source: source(),
        };
        let mut keeper = Keeper::new(&settings, &"secret".into()).expect("a keeper");
        let refused = keeper
            .keep(
                "home.example.org",
                PUBLIC,
                &super::client(&settings),
                &mut Recording::default(),
            )
            .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "asking {server}: the address is no HTTPS one, and the request is made over \
                 HTTPS alone"
            )),
            "{said}"
        );
    }

    /// The variable that tells the test below it runs in a process of its
    /// own, which may lower its own limits.
    const ALONE: &str = "ATOMOS_DYNDNS_DESCRIPTORLESS";

    /// An interface the kernel cannot be asked about -- here by a process
    /// allowed no descriptor more, so no socket to ask over -- is said by
    /// its name with what the system said, which the loop says as an
    /// address not learned (equivalence class: the kernel's refusal; the
    /// oracle is `EMFILE`, socket(2)). In a process of its own, the test
    /// run again alone: a limit lowered is the whole process's, and every
    /// test beside it would meet it too.
    #[test]
    fn an_interface_the_kernel_cannot_be_asked_about_is_said_by_its_name() {
        use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

        if std::env::var_os(ALONE).is_none() {
            let out = atomos_testkit::run::Run::new(
                std::env::current_exe().expect("the test's own binary"),
            )
            .args([
                "--exact",
                "tests::an_interface_the_kernel_cannot_be_asked_about_is_said_by_its_name",
                "--test-threads=1",
            ])
            .env(ALONE, "1")
            .output()
            .expect("the test run alone");
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && said.contains("1 passed"), "{out:?}");
            return;
        }
        let client = atomos_https::Client::new(atomos_http_agent::policy::DYNDNS);
        let limit = getrlimit(Resource::Nofile).expect("the limit");
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(0),
                ..limit
            },
        )
        .expect("no descriptor more");
        let learned = super::learn(&source(), &client);
        // Raised again before anything else: the coverage of the run is
        // written to a file as the process ends.
        setrlimit(Resource::Nofile, limit).expect("the limit again");
        let Err(error) = learned else {
            panic!("addresses asked of the kernel over no socket");
        };
        assert_eq!(
            atomos_error::said(&error),
            "asking the kernel for wan's addresses: Too many open files (os error 24)"
        );
    }

    /// What an update's answer makes of the record: done is kept; refused
    /// by the server, or the key refused, stops the keeping until the
    /// service starts anew; a server that failed in itself is asked again
    /// (equivalence classes of `update::send`'s answer; the oracle is RFC
    /// 2136 §2.2's and RFC 8945 §5.3's meaning of each).
    #[test]
    fn an_update_kept_is_kept_one_refused_stops_and_one_failed_is_asked_again() {
        use atomos_dyndns::tsig::Unbelieved;
        use atomos_dyndns::update::Error as Update;

        assert!(matches!(judged(Ok(())), Ok(Outcome::Kept)));
        assert!(matches!(
            judged(Err(Update::Refused("REFUSED"))),
            Ok(Outcome::Stop("REFUSED"))
        ));
        assert!(matches!(
            judged(Err(Update::Unbelieved(Unbelieved::Refused("BADKEY")))),
            Ok(Outcome::Stop("BADKEY"))
        ));
        let Err(failed) = judged(Err(Update::Failed)) else {
            panic!("a failed update kept or stopped");
        };
        assert_eq!(
            atomos_error::said(&failed),
            "the server failed to make the update (SERVFAIL)"
        );
    }

    /// What a zone's primary answers a message with: the answer, signed or
    /// not.
    type Answering = fn(&[u8]) -> Vec<u8>;

    /// A zone's primary on the loopback by `localhost`, over TLS under a
    /// certificate of its own: each message it is asked, on a connection
    /// each, answered with what its answering makes of it -- and its
    /// certificate, the one root a client of it is to trust.
    fn primary(answers: Vec<Answering>) -> (u16, String, std::thread::JoinHandle<()>) {
        use std::io::Read as _;

        let server =
            atomos_cryptography::tls::Server::self_certified("localhost").expect("a certificate");
        let certificate = server.certificate().to_owned();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = atomos_testkit::port::Port::of_listener(&listener)
            .expect("its port")
            .number();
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
        signature.mac = atomos_cryptography::mac::Key::new(&atomos_secret::bytes(&SECRET))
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

    /// The zone's question answered with nothing, signed: no SOA, so no
    /// zone.
    fn soaless(asked: &[u8]) -> Vec<u8> {
        signed(asked, &answered(asked, atomos_dns::message::RCODE_NOERROR))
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
            client: atomos_cryptography::tls::Client::trusting_only(certificate.as_bytes())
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
    /// `answers` in turn: what came of it, the zone it keeps after, and what
    /// it said on the way.
    fn kept(
        zone_before: Option<&str>,
        answers: Vec<Answering>,
    ) -> (Result<Outcome, Error>, Option<String>, Vec<Recorded>) {
        let (port, certificate, serving) = primary(answers);
        let mut keeper = keeper(port, &certificate, zone_before);
        let mut heard = Recording::default();
        let outcome = keeper.keep(
            "office.example.com",
            PUBLIC,
            &atomos_https::Client::new(atomos_http_agent::policy::DYNDNS),
            &mut heard,
        );
        serving.join().expect("served");
        (outcome, zone(&keeper).map(str::to_owned), taken(&mut heard))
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
                client(&atomos_dyndns::settings::Settings {
                    domain: "home.example.org".to_owned(),
                    keeping,
                    source,
                })
            )
        };
        let dyndns2 = reached(
            atomos_dyndns::settings::Keeping::Dyndns2 {
                server: "https://dyndns.example.org/nic/update".to_owned(),
                username: "home".to_owned(),
                tls_1_2: None,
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

    /// The keeper over TLS (state transitions of the zone it keeps, RFC
    /// 2136 section 4 and RFC 8945; the oracle is the RFCs' rule that only
    /// a signed answer is believed and the primary's answers in turn): the
    /// zone learned once from a signed SOA and kept, so the next update asks
    /// no question first.
    #[test]
    fn an_rfc2136_keeper_learns_its_zone_from_a_signed_answer_and_keeps_it() {
        let (outcome, zone, said) = kept(None, vec![signed_soa, done]);
        assert!(matches!(outcome, Ok(Outcome::Kept)), "{outcome:?}");
        assert_eq!(zone.as_deref(), Some("example.com"));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            says(&said[0], Priority::Info, |text| text
                == "atomos-dyndns: office.example.com is in the zone example.com"),
            "{said:?}"
        );
        // Known now: the update alone, the primary asked once, nothing said.
        let (outcome, zone, said) = kept(Some("example.com"), vec![done]);
        assert!(matches!(outcome, Ok(Outcome::Kept)), "{outcome:?}");
        assert_eq!(zone.as_deref(), Some("example.com"));
        assert_eq!(said, Vec::new());
    }

    /// An unsigned SOA names no zone, and an update answered unsigned is not
    /// believed: each said as what the record was not kept by, the zone not
    /// taken (equivalence class: answers nobody signed).
    #[test]
    fn an_rfc2136_keeper_believes_no_unsigned_answer() {
        let (outcome, zone, _) = kept(None, vec![unsigned_soa]);
        let Err(error) = outcome else {
            panic!("a zone believed that nobody signed");
        };
        assert_eq!(atomos_error::said(&error), "the answer is not signed");
        assert_eq!(zone, None, "no zone taken from it");

        let (outcome, zone, _) = kept(Some("example.com"), vec![unsigned_done]);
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
        let (outcome, zone, _) = kept(Some("example.org"), vec![not_zone, signed_soa, done]);
        assert!(matches!(outcome, Ok(Outcome::Kept)), "{outcome:?}");
        assert_eq!(
            zone.as_deref(),
            Some("example.com"),
            "the zone learned anew"
        );

        let (outcome, zone, _) = kept(Some("example.org"), vec![not_zone, signed_soa, not_zone]);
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
        let (outcome, _, _) = kept(None, vec![signed_soa, not_zone]);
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
        let (outcome, zone, _) = kept(Some("example.com"), vec![refused]);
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
        let (outcome, _, _) = kept(Some("example.com"), vec![unknown]);
        assert!(
            matches!(
                outcome,
                Ok(Outcome::Later(wait, why))
                    if wait == atomos_dyndns::dyndns2::LATER && why.contains("does not know")
            ),
            "{outcome:?}"
        );
    }

    /// A primary that names no zone for the domain: the update not sent,
    /// said as why, and the zone asked again at the next (equivalence class:
    /// an answer without an SOA; the oracle is the message).
    #[test]
    fn an_rfc2136_keeper_whose_primary_names_no_zone_sends_no_update() {
        let (outcome, zone, _) = kept(None, vec![soaless]);
        let Err(error) = outcome else {
            panic!("an update without a zone");
        };
        assert_eq!(
            atomos_error::said(&error),
            "the server names no zone that office.example.com is in"
        );
        assert_eq!(zone, None);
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
    /// of TLS 1.2 alone, `openssl s_server -tls1_2 -HTTP`, whose certificate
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
        // What `-HTTP` sends for the update the program asks: the file its
        // path and query name, in the directory it was started in, as the
        // whole answer -- HTTP/1.1, as the client reads none older.
        std::fs::create_dir(at.join("nic")).expect("a directory");
        std::fs::write(
            at.join("nic/update?hostname=office.example.com&myip=203.0.113.7"),
            "HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\ngood 203.0.113.7\n",
        )
        .expect("the provider's answer");
        let mut provider = Stopped(
            atomos_testkit::run::command("openssl")
                .args(["s_server", "-accept", "127.0.0.1:0", "-tls1_2", "-HTTP"])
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
        let port = atomos_testkit::waited::received(&heard, Timeout::Start)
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
            // The bound `timeout` is handed, past the testkit's strictest.
            .timeout(Timeout::Start)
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
            atomos_testkit::run::stopped(&mut self.0);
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
        let elsewhere = format!("https://127.0.0.1:{port}/");
        let https = atomos_https::Client::new(atomos_http_agent::policy::DYNDNS)
            .reaching(&format!("https://localhost:{port}/nic/update"))
            .reaching(&elsewhere);
        // Acknowledged: the update is made, over TLS 1.2.
        let mut acknowledged = keeper("tls_1_2 localhost\n");
        let kept = acknowledged.keep(
            "office.example.com",
            address,
            &https,
            &mut Recording::default(),
        );
        assert_eq!(
            kept.map_err(|error| atomos_error::said(&error)),
            Ok(Outcome::Kept)
        );
        // Not: refused at its handshake, the update never sent.
        let why = keeper("")
            .keep(
                "office.example.com",
                address,
                &https,
                &mut Recording::default(),
            )
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(why.contains("protocol version"), "{why}");
        // Another service of the same machine -- the same server, asked by
        // its address -- is refused by the keeper's own client of TLS 1.2,
        // which reaches the provider alone, before anything is sent; and a
        // client of TLS 1.2 handed that address too still speaks with the
        // acknowledged host alone, refused before a handshake.
        let Keeper::Dyndns2 {
            speaking_tls_1_2: Some(speaking_tls_1_2),
            ..
        } = &acknowledged
        else {
            panic!("a dyndns2 keeper with its client of TLS 1.2");
        };
        assert!(
            atomos_dyndns::service::asked(speaking_tls_1_2, &elsewhere).is_err(),
            "the keeper's client reaches the provider alone"
        );
        let handed = atomos_https::Client::speaking_tls_1_2_with(
            atomos_http_agent::policy::DYNDNS,
            "localhost",
        )
        .expect("a client of TLS 1.2")
        .reaching(&elsewhere);
        let why = atomos_dyndns::service::asked(&handed, &elsewhere)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(
            why.contains("TLS with 127.0.0.1: this client speaks TLS 1.2 with localhost alone"),
            "{why}"
        );
        // And `address_from`, asked by the program's own client, stays TLS
        // 1.3's.
        let why = atomos_dyndns::service::asked(&https, &elsewhere)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(why.contains("protocol version"), "{why}");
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
    }

    impl Events {
        /// Until a line `wanted` is heard, each line waited for within
        /// [`Timeout::Answer`](atomos_testkit::timeout::Timeout::Answer),
        /// below the outer bound, so that a test that never hears something
        /// says what it heard.
        #[expect(
            clippy::disallowed_macros,
            reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
        )]
        fn until(&mut self, wanted: impl Fn(&str) -> bool) {
            loop {
                let Ok(heard) = atomos_testkit::waited::received(
                    &self.lines,
                    atomos_testkit::timeout::Timeout::Answer,
                ) else {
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
            // The bound `timeout` is handed, past the testkit's strictest.
            .timeout(Timeout::Start)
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

    /// The loop, in a thread of its own, keeping its domain with the
    /// provider at `server`, on a clock of the test's: the instant it
    /// starts, as far on from it as the test set it in `moved`, and, once
    /// the test sets it running, as far again as has passed since; what it
    /// says handed to `said`.
    fn program(
        server: String,
        said: std::sync::mpsc::Sender<Heard>,
        moved: std::sync::Arc<std::sync::Mutex<(Duration, Option<Instant>)>>,
    ) -> std::thread::JoinHandle<()> {
        let base = Instant::now();
        std::thread::spawn(move || {
            let settings = atomos_dyndns::settings::read(&format!(
                "protocol dyndns2\nserver {server}\nusername office\n\
                 domain office.example.com\ninterface uplink\n"
            ))
            .expect("the settings");
            let keeper = Keeper::new(&settings, &"secret".into()).expect("a keeper");
            let now = move || {
                let (set, running) = *moved.lock().expect("the test's clock");
                base + set + running.map_or(Duration::ZERO, |since| since.elapsed())
            };
            let ended = said.clone();
            let Err(error) = serve(
                &settings,
                keeper,
                &super::client(&settings),
                &now,
                &mut waited,
                &mut Sending(said),
            );
            // Said where the test listens, which would otherwise wait for
            // its bound and say only what it did not hear.
            ended
                .send(Heard::Ended(atomos_error::said(&error)))
                .unwrap_or(());
        })
    }

    /// The test inside its namespace, in `at`.
    fn inside(at: &std::path::Path) {
        use std::sync::{Arc, Mutex};

        let (said, lines) = std::sync::mpsc::channel();
        let start = Instant::now();
        let mut heard = Events {
            lines,
            log: Vec::new(),
            start,
        };
        let provider = trusted_provider(at, said.clone());

        let moved: Arc<Mutex<(Duration, Option<Instant>)>> = Arc::default();
        let program = program(provider.update_url(), said, Arc::clone(&moved));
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
        drop(provider);
    }
}
