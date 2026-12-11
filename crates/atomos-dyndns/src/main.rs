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
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use atomos_dyndns::dyndns2::{self, Outcome};
use atomos_dyndns::settings::{self, Keeping, Settings, Source};
use atomos_dyndns::{address, tsig, update};
use atomos_journal::Priority;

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
    #[error("reading the credential {}: {why}", path.display())]
    Credential {
        /// Where it was.
        path: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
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
    /// A secret OpenSSL could not hold as a key.
    #[error(transparent)]
    Unkeyed(#[from] tsig::Unkeyed),
    /// The dyndns2 provider could not be asked.
    #[error(transparent)]
    Dyndns2(#[from] dyndns2::Error),
    /// An update that failed, said with every cause under it.
    #[error("{}", atomos_journal::said(why))]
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

/// [`say`], the words written as `format!` takes them.
macro_rules! say {
    ($priority:expr, $($words:tt)+) => {
        say($priority, format_args!($($words)+))
    };
}

fn main() -> ExitCode {
    match run() {
        Ok(never) => match never {},
        Err(error) => {
            say!(Priority::Error, "{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<Infallible, Error> {
    let written = std::fs::read_to_string(settings::FILE).map_err(|why| Error::Unread { why })?;
    let settings = settings::read(&written)?;
    let mut keeper = Keeper::new(&settings, &secret()?)?;
    say!(Priority::Info, "{}", settings.said());
    let watch = match &settings.source {
        Source::Interface(_) => {
            Some(address::Watch::new().map_err(|why| Error::Unwatched { why })?)
        }
        Source::Asked { .. } => None,
    };
    let agent = agent();
    let mut record = Record::default();
    loop {
        let learned = learn(&settings.source, &agent);
        if let Ok(now) = learned {
            let now = now.map_or(Seen::Nothing, Seen::Address);
            if record.seen != Some(now) {
                match now {
                    Seen::Address(address) => {
                        say!(Priority::Info, "{}", settings.source.learned(address));
                    }
                    Seen::Nothing => {
                        say!(Priority::Info, "the public network has no address yet");
                    }
                }
                record.seen = Some(now);
            }
        }
        match learned {
            Err(error) => say!(
                Priority::Error,
                "the address could not be learned: {error}; the record stays {}",
                said(record.address)
            ),
            Ok(None) => {}
            Ok(Some(address)) if address::private(address) => say!(
                Priority::Warning,
                "the public network's address {address} is a private one: this machine is behind \
                 somebody else's NAT, and nothing outside can reach it there. Say where to ask for \
                 the public address with address_from"
            ),
            Ok(Some(address)) if Some(address) == record.address => {}
            Ok(Some(address)) => record.learned(address, &mut keeper, &settings.domain, &agent),
        }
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

impl Record {
    /// What becomes of `address`, learned now and not the one the record
    /// is: kept now, kept once the spacing or the provider's wait is over,
    /// or not at all where the provider said to stop.
    fn learned(
        &mut self,
        address: Ipv4Addr,
        keeper: &mut Keeper,
        domain: &str,
        agent: &ureq::Agent,
    ) {
        let now = Instant::now();
        if let Some(why) = self.stopped {
            say!(
                Priority::Error,
                "the address is {address}, and the record is not kept any more: {why}"
            );
        } else if let Some(next) = self
            .updated
            .map(|at| at + SPACING)
            .filter(|next| now < *next && self.not_before.is_none())
        {
            say!(
                Priority::Info,
                "the address is {address}, kept {} seconds from now, a minute after the last \
                 update",
                next.saturating_duration_since(now).as_secs()
            );
            self.not_before = Some(next);
        } else if self.not_before.is_none_or(|when| now >= when) {
            self.not_before = None;
            self.updated = Some(now);
            match keeper.keep(domain, address, agent) {
                Ok(Outcome::Kept | Outcome::Unchanged) => {
                    say!(Priority::Info, "{}", atomos_dyndns::kept(domain, address));
                    self.address = Some(address);
                }
                Ok(Outcome::Stop(why)) => {
                    say!(Priority::Error, "stopped until it starts anew: {why}");
                    self.stopped = Some(why);
                }
                Ok(Outcome::Later(wait, why)) => {
                    say!(
                        Priority::Warning,
                        "asked again in {} minutes: {why}",
                        wait.as_secs() / 60
                    );
                    self.not_before = Some(now + wait);
                }
                Err(error) => {
                    say!(
                        Priority::Warning,
                        "{error}; the record stays {}, asked again in a minute",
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

/// The secret, as the keyring gave it the unit.
fn secret() -> Result<String, Error> {
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(Error::Uncredentialed)?;
    let path = std::path::Path::new(&directory).join(atomos_dyndns::CREDENTIAL);
    match std::fs::read_to_string(&path) {
        Ok(secret) => Ok(secret.trim_end_matches('\n').to_owned()),
        Err(why) => Err(Error::Credential { path, why }),
    }
}

/// An HTTP client with the machine's own trust store, over OpenSSL (Q-237),
/// and over HTTPS alone: a provider that redirects to plain HTTP would be
/// handed the account's password in the clear.
fn agent() -> ureq::Agent {
    atomos_https::agent(
        ureq::Agent::config_builder()
            .timeout_global(Some(PATIENCE))
            .https_only(true)
            .build(),
    )
}

/// How the record is kept.
enum Keeper {
    Dyndns2 {
        server: String,
        account: (String, String),
    },
    Rfc2136 {
        server: update::Server,
        key: tsig::Key,
        zone: Option<String>,
    },
}

impl Keeper {
    fn new(settings: &Settings, secret: &str) -> Result<Self, Error> {
        Ok(match &settings.keeping {
            Keeping::Dyndns2 { server, username } => Self::Dyndns2 {
                server: server.clone(),
                account: (username.clone(), secret.to_owned()),
            },
            Keeping::Rfc2136 { server, key_name } => Self::Rfc2136 {
                server: server.parse().map_err(|_| Error::Serverless {
                    server: server.clone(),
                })?,
                key: tsig::Key::new(
                    key_name,
                    &openssl::base64::decode_block(secret.trim()).map_err(|_| Error::NotBase64)?,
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
            Self::Dyndns2 { server, account } => {
                dyndns2::send(agent, server, (&account.0, &account.1), domain, address)
                    .map_err(Error::from)
            }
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
    openssl::rand::rand_bytes(&mut bytes).map_err(|_| Error::Unrandom)?;
    Ok(u16::from_be_bytes(bytes))
}

/// Seconds since 1970, as TSIG counts them.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}
