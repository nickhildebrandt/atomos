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

use atomos_dyndns::dyndns2::{self, Outcome};
use atomos_dyndns::settings::{self, Keeping, Settings, Source};
use atomos_dyndns::{address, tsig, update};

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

fn main() -> ExitCode {
    match run() {
        Ok(never) => match never {},
        Err(why) => {
            eprintln!("<3>atomos-dyndns: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<Infallible, String> {
    let written = std::fs::read_to_string(settings::FILE)
        .map_err(|error| format!("reading {}: {error}", settings::FILE))?;
    let settings = settings::read(&written)?;
    let mut keeper = Keeper::new(&settings, &secret()?)?;
    eprintln!("<6>atomos-dyndns: {}", settings.said());
    let watch = match &settings.source {
        Source::Interface(_) => Some(
            address::Watch::new()
                .map_err(|error| format!("listening for the kernel's addresses: {error}"))?,
        ),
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
                        eprintln!("<6>atomos-dyndns: {}", settings.source.learned(address));
                    }
                    Seen::Nothing => {
                        eprintln!("<6>atomos-dyndns: the public network has no address yet");
                    }
                }
                record.seen = Some(now);
            }
        }
        match learned {
            Err(why) => eprintln!(
                "<3>atomos-dyndns: the address could not be learned: {why}; the record stays {}",
                shown(record.address)
            ),
            Ok(None) => {}
            Ok(Some(address)) if address::private(address) => eprintln!(
                "<4>atomos-dyndns: the public network's address {address} is a private one: this \
                 machine is behind somebody else's NAT, and nothing outside can reach it there. \
                 Say where to ask for the public address with address_from"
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
                    .map_err(|error| format!("waiting for the kernel's addresses: {error}"))?;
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
            eprintln!(
                "<3>atomos-dyndns: the address is {address}, and the record is not kept any \
                 more: {why}"
            );
        } else if let Some(next) = self
            .updated
            .map(|at| at + SPACING)
            .filter(|next| now < *next && self.not_before.is_none())
        {
            eprintln!(
                "<6>atomos-dyndns: the address is {address}, kept {} seconds from now, a minute \
                 after the last update",
                next.saturating_duration_since(now).as_secs()
            );
            self.not_before = Some(next);
        } else if self.not_before.is_none_or(|when| now >= when) {
            self.not_before = None;
            self.updated = Some(now);
            match keeper.keep(domain, address, agent) {
                Ok(Outcome::Kept | Outcome::Unchanged) => {
                    eprintln!("<6>atomos-dyndns: {}", atomos_dyndns::kept(domain, address));
                    self.address = Some(address);
                }
                Ok(Outcome::Stop(why)) => {
                    eprintln!("<3>atomos-dyndns: stopped until it starts anew: {why}");
                    self.stopped = Some(why);
                }
                Ok(Outcome::Later(wait, why)) => {
                    eprintln!(
                        "<4>atomos-dyndns: asked again in {} minutes: {why}",
                        wait.as_secs() / 60
                    );
                    self.not_before = Some(now + wait);
                }
                Err(why) => {
                    eprintln!(
                        "<4>atomos-dyndns: {why}; the record stays {}, asked again in a minute",
                        shown(self.address)
                    );
                    self.not_before = Some(now + RETRY);
                }
            }
        }
    }
}

/// The address now, where there is one.
fn learn(source: &Source, agent: &ureq::Agent) -> Result<Option<Ipv4Addr>, String> {
    match source {
        Source::Interface(name) => address::of_interface(name)
            .map(|found| {
                found
                    .iter()
                    .copied()
                    .find(|address| !address::private(*address))
                    .or_else(|| found.first().copied())
            })
            .map_err(|error| format!("asking the kernel for {name}'s addresses: {error}")),
        Source::Asked { url, .. } => address::asked(agent, url).map(Some),
    }
}

fn shown(kept: Option<Ipv4Addr>) -> String {
    kept.map_or_else(|| "as it was".to_owned(), |address| address.to_string())
}

/// The secret, as the keyring gave it the unit.
fn secret() -> Result<String, String> {
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(
        "systemd handed the service no credentials; its unit loads the secret from the keyring",
    )?;
    let path = std::path::Path::new(&directory).join(atomos_dyndns::CREDENTIAL);
    std::fs::read_to_string(&path)
        .map(|secret| secret.trim_end_matches('\n').to_owned())
        .map_err(|error| format!("reading the credential {}: {error}", path.display()))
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
    fn new(settings: &Settings, secret: &str) -> Result<Self, String> {
        Ok(match &settings.keeping {
            Keeping::Dyndns2 { server, username } => Self::Dyndns2 {
                server: server.clone(),
                account: (username.clone(), secret.to_owned()),
            },
            Keeping::Rfc2136 { server, key_name } => Self::Rfc2136 {
                server: update::Server::parse(server)
                    .ok_or_else(|| format!("{server:?} is no server"))?,
                key: tsig::Key::new(
                    key_name,
                    &openssl::base64::decode_block(secret.trim()).map_err(|_| {
                        "the key in the vault is not base64, as tsig-keygen prints a key's secret"
                    })?,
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
    ) -> Result<Outcome, String> {
        match self {
            Self::Dyndns2 { server, account } => {
                dyndns2::send(agent, server, (&account.0, &account.1), domain, address)
            }
            Self::Rfc2136 { server, key, zone } => {
                let zone = if let Some(zone) = zone {
                    zone.clone()
                } else {
                    let found = update::zone_of(server, domain, id()?)
                        .map_err(|error| atomos_dyndns::said(&error))?;
                    eprintln!("<6>atomos-dyndns: {domain} is in the zone {found}");
                    zone.insert(found).clone()
                };
                match update::send(server, key, (&zone, domain), address, (id()?, now())) {
                    Ok(()) => Ok(Outcome::Kept),
                    Err(update::Error::Refused(why)) => Ok(Outcome::Stop(why)),
                    Err(update::Error::Unbelieved(tsig::Unbelieved::Refused(why))) => {
                        Ok(Outcome::Stop(why))
                    }
                    Err(error) => Err(atomos_dyndns::said(&error)),
                }
            }
        }
    }
}

/// A message id nobody between can guess.
fn id() -> Result<u16, String> {
    let mut bytes = [0u8; 2];
    openssl::rand::rand_bytes(&mut bytes)
        .map_err(|_| "the machine's randomness could not be had".to_owned())?;
    Ok(u16::from_be_bytes(bytes))
}

/// Seconds since 1970, as TSIG counts them.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}
