// SPDX-License-Identifier: Apache-2.0

//! `threats` -- the DNS threat protection of a machine that asks upstream
//! (decision 0089): the resolver refuses what maintained security lists
//! name, never what the machine needs itself, and lets through what the
//! operator allows, for whom it says.
//!
//! What the build writes for it:
//!
//! - **The fetcher's settings**, `/etc/atomos/threats`: the feeds, by word,
//!   in the order the resolver asks them; the resolvers the machine asks;
//!   and the names it never refuses, whose addresses a feed of addresses
//!   may not list ([`atomos_threats::settings`]).
//! - **An account of its own**, `atomos-threats`, which owns the zones it
//!   keeps in `/var/lib/atomos-threats`: they outlive each run (§12b).
//! - **Its units**, through the unit module and so under the baseline: the
//!   fetcher, with the internet and nothing it may write but its zones,
//!   started at boot and every quarter of an hour by its timer, and again
//!   after one, two, four and eight minutes where it could not reach a
//!   publisher ([`atomos_threats::program::RETRY`]); and the
//!   loader, a user of the moment in
//!   Unbound's group with nothing but local sockets, which tells the
//!   resolver to read the zones again, started by a path unit once the
//!   fetcher wrote [`atomos_threats::kept::CHANGED`]. The fetcher never
//!   holds the control socket, and the loader never the network.
//! - **The keyring's table** for it, where it fetches with abuse.ch's key:
//!   the unit's credential is the vault's entry `dns.feeds_key` names.
//! - **The resolver's zones and clauses** ([`unbound::protect`]): the
//!   names never refused first, then each allowance, then the versions'
//!   zone, then the feeds.
//! - **Debian's OpenSSL and certificates**, which the fetcher's HTTPS is.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, which the build puts into the image.

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::schema::vault::{CREDENTIAL_TABLES, GIVE};
use atomos_config::schema::{Config, at};
use atomos_config::threats::{ACCOUNT, FETCHER, LOADER, PROGRAM};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;
use atomos_threats::feed::Feed;
use atomos_threats::program::{DIRECTORY, FIRST_RETRY, LAST_RETRY, RETRIES, RETRY};
use atomos_threats::settings::{CREDENTIAL, FILE, Settings};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Backoff, Kind, Network, Restart, Service, User};
use crate::systemfile::{self, SystemFile};
use crate::unbound::{self, Allowed, Fed, Protected, Tagged};

/// The name the configuration and the build log use.
pub const ID: &str = "threats";

/// What the fetcher needs of Debian's: the OpenSSL it is linked against
/// (decision 0039), and the certificates its HTTPS is checked against.
pub(crate) const PACKAGES: &[&str] = &["libssl3t64", "ca-certificates"];

/// How often the feeds are fetched: every quarter of an hour, three times
/// the least abuse.ch asks for between two fetches of one export -- the
/// rate limit §12 asks of every client of a service, said here.
const EVERY: &str = "*:0/15";

/// How far each fetch is put off at random, so that a fleet started at
/// once does not ask at once.
const SPREAD: &str = "2min";

/// How the fetcher is started again where it could not reach a publisher:
/// on its status [`RETRY`] alone, after one, two, four and eight minutes,
/// [`RETRIES`] times -- the count is the program's.
const RETRYING: Backoff = Backoff {
    status: RETRY,
    first: FIRST_RETRY,
    steps: RETRIES - 1,
    last: LAST_RETRY,
};

/// Unbound's own client of its control socket.
const CONTROL: &str = "/usr/sbin/unbound-control";

/// The module.
#[derive(Debug)]
pub struct Threats;

/// The clients the allowances name, told apart by tags: each network an
/// allowance names, by its subnet, and each client of a group an allowance
/// names, by its address -- answered from its network's view, and with
/// every tag it carries, its network's among them where that is used.
fn tagged(config: &Config, used: &BTreeSet<String>) -> Vec<Tagged> {
    let mut out = Vec::new();
    for network in &config.networks {
        let tag = atomos_config::threats::network_tag(&network.name.value);
        if !used.contains(&tag) {
            continue;
        }
        if let Some(subnet) = atomos_config::schema::networks::subnet(&network.address.value) {
            out.push(Tagged {
                clients: subnet,
                view: None,
                tags: vec![tag],
            });
        }
    }
    let mut clients: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    for group in &config.firewall.client_groups {
        let tag = atomos_config::threats::group_tag(&group.name.value);
        if !used.contains(&tag) {
            continue;
        }
        for client in &group.clients {
            let (_, tags) = clients
                .entry(format!("{}/32", client.address.value))
                .or_insert_with(|| (group.network.value.clone(), BTreeSet::new()));
            tags.insert(tag.clone());
            let own = atomos_config::threats::network_tag(&group.network.value);
            if used.contains(&own) {
                tags.insert(own);
            }
        }
    }
    for (clients, (view, tags)) in clients {
        out.push(Tagged {
            clients,
            view: Some(view),
            tags: tags.into_iter().collect(),
        });
    }
    out
}

impl Module for Threats {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[
            systemfile::ID,
            systemd::ID,
            apt::ID,
            account::ID,
            unbound::ID,
        ]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let (Some(protection), Some(dns)) = (atomos_config::threats::of(config), &config.dns)
        else {
            return Ok(Vec::new());
        };
        let words: Vec<&str> = protection.feeds.iter().map(|feed| feed.word()).collect();
        let mut used = BTreeSet::new();
        let allowed: Vec<String> = protection
            .allowed
            .iter()
            .map(|allowed| {
                let tags = allowed.tags();
                used.extend(tags.iter().cloned());
                format!("{}\t{}\t{}", allowed.name, allowed.reason(), tags.join(" "))
            })
            .collect();
        let tagged: Vec<String> = tagged(config, &used)
            .into_iter()
            .map(|tagged| {
                format!(
                    "{}\t{}\t{}",
                    tagged.clients,
                    tagged.view.as_deref().unwrap_or("-"),
                    tagged.tags.join(" ")
                )
            })
            .collect();
        let passed: Vec<String> = protection
            .passed
            .iter()
            .map(|passed| format!("{}\t{}", passed.name, passed.why))
            .collect();
        let mut step = apt::installing(
            Step::new(
                ID,
                format!(
                    "Refuse what the DNS threat feeds list: {}",
                    words.join(", ")
                ),
                crate::limits::INSTALLS,
            ),
            PACKAGES.iter().copied(),
        )
        .declared("dns", at(dns))
        .with("feeds", words.join(" "))
        .with(
            "upstream",
            dns.value
                .upstream
                .iter()
                .map(|address| address.value.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        )
        .with("passed", passed.join("\n"))
        .with("allowed", allowed.join("\n"))
        .with("tagged", tagged.join("\n"));
        if let Some(key) = dns
            .value
            .feeds_key
            .as_ref()
            .filter(|_| protection.feeds.iter().any(|feed| feed.keyed()))
        {
            step = step.with("entry", key.value.entry());
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let feeds = feeds_of(step)?;
        let protected = protected_of(step, &feeds)?;
        let settings = settings_of(step, feeds.clone(), &protected)?;
        apt::install(build, &Request::declared(step)?)?;
        account::install(build.image, &Account::service(ACCOUNT))?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: FILE.to_owned(),
                contents: settings.to_string(),
                because: "the feeds atomos-threats fetches (decision 0089)".to_owned(),
            },
        )?;
        fetcher(build, step.inputs.get("entry"))?;
        loader(build, &feeds)?;
        unbound::protect(build, &protected)
    }
}

/// What the step says of `name`, which the planner always writes.
fn input<'a>(step: &'a Step, name: &str) -> Result<&'a str, Error> {
    step.inputs
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: format!("a step with no {name} in it, which the planner does not produce"),
        })
}

/// The feeds the step names.
fn feeds_of(step: &Step) -> Result<Vec<Feed>, Error> {
    input(step, "feeds")?
        .split(' ')
        .map(|word| {
            word.parse::<Feed>().map_err(|error| Error::Unsupported {
                module: ID,
                problem: atomos_journal::said(&error),
            })
        })
        .collect()
}

/// What the fetcher is told: `feeds`, the resolvers the step names, and the
/// names `protected` never refuses.
fn settings_of(step: &Step, feeds: Vec<Feed>, protected: &Protected) -> Result<Settings, Error> {
    let unsupported = |problem: String| Error::Unsupported {
        module: ID,
        problem,
    };
    Ok(Settings {
        feeds,
        upstream: input(step, "upstream")?
            .split(' ')
            .filter(|address| !address.is_empty())
            .map(|address| {
                address
                    .parse()
                    .map_err(|_| unsupported(format!("{address:?} is no resolver's address")))
            })
            .collect::<Result<_, _>>()?,
        passed: protected
            .passed
            .iter()
            .map(|(name, _)| {
                atomos_threats::name::read(name).map_err(|error| {
                    unsupported(format!(
                        "a name never refused: {}",
                        atomos_journal::said(&error)
                    ))
                })
            })
            .collect::<Result<_, _>>()?,
    })
}

/// What the resolver is held to, as the step says it.
fn protected_of(step: &Step, feeds: &[Feed]) -> Result<Protected, Error> {
    let lines = |text: &'_ str| -> Vec<Vec<String>> {
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| line.split('\t').map(str::to_owned).collect())
            .collect()
    };
    let field = |fields: &[String], index: usize| fields.get(index).cloned().unwrap_or_default();
    let words = |text: String| -> Vec<String> {
        text.split(' ')
            .filter(|word| !word.is_empty())
            .map(str::to_owned)
            .collect()
    };
    Ok(Protected {
        passed: lines(input(step, "passed")?)
            .into_iter()
            .map(|fields| (field(&fields, 0), field(&fields, 1)))
            .collect(),
        allowed: lines(input(step, "allowed")?)
            .into_iter()
            .map(|fields| Allowed {
                name: field(&fields, 0),
                because: field(&fields, 1),
                tags: words(field(&fields, 2)),
            })
            .collect(),
        feeds: feeds
            .iter()
            .map(|feed| Fed {
                word: feed.word().to_owned(),
                zone: feed.zone(),
                file: atomos_threats::kept::zone_file(std::path::Path::new(DIRECTORY), *feed)
                    .display()
                    .to_string(),
            })
            .collect(),
        tagged: lines(input(step, "tagged")?)
            .into_iter()
            .map(|fields| Tagged {
                clients: field(&fields, 0),
                view: Some(field(&fields, 1)).filter(|view| view != "-"),
                tags: words(field(&fields, 2)),
            })
            .collect(),
    })
}

/// The fetcher's unit and its timer, given abuse.ch's key from the vault's
/// `entry` where a feed needs it.
fn fetcher(build: &mut Build<'_>, entry: Option<&String>) -> Result<(), Error> {
    let mut fetcher = Service {
        // Up once it was executed, not once it ended: the boot does not
        // wait for the world, and a run that asks to be started again is
        // no failed start (decision 0089).
        kind: Kind::Exec,
        directories: systemd::Directories {
            state: vec![ACCOUNT.to_owned()],
            ..systemd::Directories::default()
        },
        limits: systemd::Limits {
            memory: Some("512M".to_owned()),
            tasks: Some(16),
            time: Some("10min".to_owned()),
            ..systemd::Limits::default()
        },
        // Once there is a way out, and the feeds' hosts can be asked of
        // the machine's own resolver.
        after: vec![
            "network-online.target".to_owned(),
            "nss-lookup.target".to_owned(),
            unbound::UNIT.to_owned(),
        ],
        wants: vec!["network-online.target".to_owned()],
        user: User::Fixed(ACCOUNT.to_owned()),
        // A publisher not reached -- a network that came up late -- is
        // asked again soon; a failure of its own is not retried.
        restart: Restart::Backing(RETRYING),
        ..Service::new(
            FETCHER,
            "Fetch the DNS threat feeds the resolver refuses names by",
        )
        .running(&[PROGRAM, "fetch"])
        .reaching(Network::Internet)
        .wanted_by("multi-user.target")
    };
    if let Some(entry) = entry {
        // Root's alone, as every part of the table is.
        build
            .image
            .write(
                &format!("{CREDENTIAL_TABLES}/threats"),
                format!(
                    "# Written by atomos: atomos-threats is given abuse.ch's key, the\n\
                     # vault's entry dns.feeds_key names (decision 0089).\n\
                     give\t{FETCHER}.service\t{CREDENTIAL}\t{entry}\n"
                )
                .as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
        fetcher.credentials = vec![(CREDENTIAL.to_owned(), GIVE.to_owned())];
        fetcher.after.push("atomos-keyring.service".to_owned());
    }
    systemd::install(build.image, &fetcher)?;
    systemd::timer(
        build.image,
        &systemd::Timer {
            service: FETCHER,
            description: "Fetch the DNS threat feeds every quarter of an hour",
            calendar: EVERY,
            spread: SPREAD,
        },
    )?;
    Ok(())
}

/// The loader, started by the file the fetcher writes where a zone changed:
/// each feed's zone read again, and the versions' last.
fn loader(build: &mut Build<'_>, feeds: &[Feed]) -> Result<(), Error> {
    let zones: Vec<String> = feeds
        .iter()
        .map(|feed| feed.zone())
        .chain([atomos_threats::zone::VERSIONS.to_owned()])
        .collect();
    let mut loads: Vec<Vec<String>> = zones
        .iter()
        .map(|zone| {
            vec![
                CONTROL.to_owned(),
                "auth_zone_reload".to_owned(),
                zone.clone(),
            ]
        })
        .collect();
    let last = loads.pop().unwrap_or_default();
    systemd::install(
        build.image,
        &Service {
            kind: Kind::Oneshot,
            start_before: loads,
            start: last,
            groups: vec!["unbound".to_owned()],
            // unbound-control lists the machine's addresses (getifaddrs) to
            // resolve Unbound's control-interface:, and stops where it cannot.
            netlink: true,
            after: vec![unbound::UNIT.to_owned()],
            ..Service::new(
                LOADER,
                "Tell the resolver to read the DNS threat feeds again",
            )
            .reaching(Network::Unix)
        },
    )?;
    systemd::watch(
        build.image,
        &systemd::Watch {
            service: LOADER,
            description: "Tell the resolver of each DNS threat feed the fetcher changed",
            file: &format!("{DIRECTORY}/{}", atomos_threats::kept::CHANGED),
        },
    )?;
    Ok(())
}
