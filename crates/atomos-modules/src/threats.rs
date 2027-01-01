// SPDX-License-Identifier: Apache-2.0

//! `threats` -- the DNS threat protection of a machine that asks upstream
//! (decision 0089): the resolver refuses what maintained security lists
//! name, never what the machine needs itself, and lets through what the
//! operator allows, for whom it says.
//!
//! What the build writes for it:
//!
//! - **The fetcher's settings**, `/etc/atomos/feeds`: the feeds, by word,
//!   in the order the resolver asks them; the resolvers the machine asks;
//!   and the names it never refuses, whose addresses a feed of addresses
//!   may not list ([`atomos_feeds::settings`]).
//! - **An account of its own**, `atomos-feeds`, which owns the zones it
//!   keeps in `/var/lib/atomos-feeds`: they outlive each run (§12b).
//! - **Its units**, through the unit module and so under the baseline: the
//!   fetcher, with the internet and nothing it may write but its zones and
//!   its requests, started as the machine's timers start -- once its clock
//!   is known, holding no target of the boot -- and every quarter of an hour
//!   by its timer, and again after one, two, four and eight minutes where it could
//!   not reach a publisher ([`atomos_feeds::program::RETRY`]); and the
//!   loader, a user of the moment in Unbound's group and the fetcher's
//!   with nothing but local sockets, which tells the resolver to read the
//!   zones again, started by a path unit while the fetcher's request
//!   [`atomos_feeds::program::CHANGED`] is there, which it takes first
//!   ([`systemd::Watch`]). The fetcher never holds the control socket, and
//!   the loader never the network.
//! - **The keyring's table** for it, where it fetches with abuse.ch's key
//!   or the project's collection's credentials: each a credential of the
//!   unit's, the vault entry the project's `threats` names as the feed's
//!   `key` (Q-496, decision 0100, roadmap M5.175).
//! - **The resolver's zones and clauses** ([`unbound::protect`]): the
//!   names never refused first, then each allowance, then the versions'
//!   zone, then the feeds.
//! - **The floor of DB-IP's database**, where a service is narrowed to
//!   countries (decision 0092): the month the lock list pins, as published
//!   and with what is known of it, and the transaction that fills each set
//!   of countries from it ([`atomos_feeds::floor::SETS`]), which the
//!   firewall's ruleset includes -- so that every load of the ruleset
//!   narrows by the floor before the loader runs.
//! - **Debian's OpenSSL and certificates**, which the fetcher's HTTPS is.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, which the build puts into the image.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_config::layers::Layer;
use atomos_config::schema::vault::GIVE;
use atomos_config::schema::{Config, at};
use atomos_config::threats::{ACCOUNT, FETCHER, LOADER, PROGRAM, Passed, Protection, SETS};
use atomos_feeds::feed::Feed;
use atomos_feeds::floor;
use atomos_feeds::program::{
    CHANGED, DIRECTORY, FIRST_RETRY, LAST_RETRY, LISTED, REQUESTS, RETRIES, RETRY, TRANSACTION,
};
use atomos_feeds::settings::{FILE, Needed, Settings};
use atomos_modulekit::build::Build;
use atomos_modulekit::download::Wanted;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Backoff, Capability, Kind, Network, ProgramManifest, Restart, User};
use atomos_vault::CREDENTIAL_TABLES;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Service};
use crate::systemfile::{self, SystemFile};
use crate::unbound::{self, Allowed, Fed, Protected, Resolvers, Tagged};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("threats");

/// What the fetcher needs of Debian's: the OpenSSL and the zlib it is
/// linked against (decision 0039) -- zlib unpacks DB-IP's database -- and
/// the certificates its HTTPS is checked against.
pub(crate) const PACKAGES: &[&str] = &["libssl3t64", "zlib1g", "ca-certificates"];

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

/// The firewall's own tool, which loads the sets' transaction -- and k3s's
/// unit its pods' set ([`crate::k3s`]).
pub(crate) const NFT: &str = "/usr/sbin/nft";

/// The firewall's unit, Debian's, which loads the ruleset -- and with it
/// the sets, empty again -- at its start and at its reload.
const NFTABLES: &str = atomos_config::schema::firewall::RULESET_UNIT;

/// The most the fetcher and the sets' loader may hold, in bytes, ended
/// above: the largest version of a list they take parsed, which what a
/// publisher of the internet serves can make them hold.
const LISTS_MOST: u64 = 512 << 20;

/// What the fetcher needs at most, in bytes: the largest version a feed of
/// the catalogue publishes held whole as it is parsed -- DB-IP's database,
/// 29.6 MB unpacked in December 2026 (`atomos_feeds::feed::UNPACKED`), and
/// what it was packed in beside it -- and the ranges read from it, what its
/// unit is throttled above with a quarter to spare (decision 0411 item 8),
/// below the end of [`LISTS_MOST`]. From what it does: the 3,579,904 bytes
/// it held at most in the acceptance runs (measurement 0570) are less than
/// DB-IP's database alone, so no run of that record held it;
/// the claim `memory:within-bounds` reads its peak against it on every run.
const FETCHER_HELD: u64 = 64 << 20;

/// What the sets' loader needs at most, in bytes: `nft`'s batch of a set
/// at its fullest, 2^18 prefixes (`atomos_feeds::loading::MOST`), at the
/// 121 MB a batch of 168,000 took -- some 190 MB --, and the kernel's
/// elements charged to it beside, what its unit is throttled above with a
/// quarter to spare (decision 0411 item 8), below the end of
/// [`LISTS_MOST`]. From what it does: the 2,502,656 bytes it held at most
/// in the gateway's runs (measurement 0240) are far less than a set at its
/// fullest takes, which no run of that record loaded.
const SETS_HELD: u64 = 256 << 20;

/// The module.
#[derive(Debug)]
pub struct Threats;

/// The clients the allowances name, told apart by tags: each network an
/// allowance names, by its subnet.
fn tagged(config: &Config, used: &BTreeSet<String>) -> Vec<Tagged> {
    config
        .networks
        .iter()
        .filter_map(|network| {
            let tag = atomos_config::threats::network_tag(&network.name.value);
            if !used.contains(&tag) {
                return None;
            }
            Some(Tagged {
                clients: network.address.value.fixed()?.subnet(),
                tags: vec![tag],
            })
        })
        .collect()
}

impl Module for Threats {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[
            systemfile::ID,
            systemd::ID,
            apt::ID,
            account::ID,
            unbound::ID,
        ]
    }

    /// `atomos-feeds`, everyone's to run.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::FEEDS,
            mode: 0o755,
        }]
    }

    /// For a machine that fetches feeds (decisions 0089 and 0092): the
    /// condition its units are written on.
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        atomos_config::threats::fetched(config).is_some()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Threats {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(fetched) = atomos_config::threats::fetched(config) else {
            return Ok(Vec::new());
        };
        let protection = atomos_config::threats::of(config);
        let dns = config.forwards_to();
        let words = |feeds: &[Feed]| -> String {
            feeds
                .iter()
                .map(|feed| feed.word())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let resolved = protection
            .as_ref()
            .map_or_else(Vec::new, |protection| protection.feeds.clone());
        let (step, used) = resolving(
            apt::installing(
                Step::new(ID, title(&fetched), crate::limits::INSTALLS),
                PACKAGES.iter().copied(),
            ),
            &fetched.passed,
            protection.as_ref(),
        );
        let tagged: Vec<String> = tagged(config, &used)
            .into_iter()
            .map(|tagged| format!("{}\t{}", tagged.clients, tagged.tags.join(" ")))
            .collect();
        let mut step = step
            .with("feeds", words(&fetched.feeds))
            .with("blocked", words(&fetched.blocked))
            .with(
                "countries",
                fetched
                    .countries
                    .iter()
                    .map(|countries| countries.join(" "))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .with(
                "needed",
                fetched
                    .needed
                    .iter()
                    .map(|needed| format!("{}\t{}", needed.address, needed.what))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .with("tagged", tagged.join("\n"));
        // The resolvers each zone's cover forwards to, as the resolver's own
        // step names them.
        if let Some(dns) = dns {
            step = Resolvers::of(&dns.value).told(step);
        }
        step = match (dns, protection.is_some()) {
            (Some(dns), true) => step.declared("dns", at(dns)),
            _ => match config.firewall.routes.first() {
                Some(route) if !fetched.blocked.is_empty() => {
                    step.declared("firewall.routes", at(&route.from))
                }
                // Else a service's countries are what it is fetched for.
                _ => step.declared(
                    "services.countries",
                    config
                        .services
                        .iter()
                        .find_map(|service| service.countries.first())
                        .map(at),
                ),
            },
        };
        // The month of DB-IP's the image carries as the countries' floor,
        // pinned in the lock list (decision 0092).
        if !fetched.countries.is_empty() {
            step = step.laying(FLOOR, packed_floor(), 0o644);
        }
        if let Some(key) = resolved
            .iter()
            .filter(|feed| feed.keyed())
            .find_map(|feed| atomos_config::threats::key_of(config, *feed))
        {
            step = step.with("entry", key.value.entry());
        }
        if let Some(collection) = &fetched.collection {
            step = step.with("collection", collection.url());
        }
        // A collection is never declared without its key.
        if let Some(key) = atomos_config::threats::key_of(config, Feed::Collection) {
            step = step.with("collection_entry", key.value.entry());
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let feeds = feeds_of(step, "feeds")?;
        let resolved = feeds_of(step, "resolved")?;
        let protected = protected_of(step, &resolved)?;
        let settings = settings_of(step, feeds, &protected)?;
        apt::install(build, &Request::declared(step)?)?;
        account::install(
            build.image,
            &Account::service(&atomos_config::accounts::FEEDS_FETCHER),
        )?;
        let written = settings.written().map_err(systemfile::unwritable(ID))?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: FILE.to_owned(),
                contents: written,
                because: "the feeds atomos-feeds fetches (decisions 0089 and 0092)".to_owned(),
            },
        )?;
        let given: Vec<(&str, &String)> = [
            (atomos_feeds::settings::CREDENTIAL, step.inputs.get("entry")),
            (
                atomos_feeds::collection::CREDENTIAL,
                step.inputs.get("collection_entry"),
            ),
        ]
        .into_iter()
        .filter_map(|(credential, entry)| entry.map(|entry| (credential, entry)))
        .collect();
        fetcher(build, &given, !resolved.is_empty())?;
        if !settings.blocked.is_empty() || !settings.countries.is_empty() {
            let carried = if settings.countries.is_empty() {
                None
            } else {
                Some(floored(build, step, &settings.countries)?)
            };
            sets(build)?;
            systemfile::install(
                build.image,
                &SystemFile {
                    path: floor::CREDITS.to_owned(),
                    contents: floor::credits(&settings.feeds, carried.as_deref()),
                    because: "whom the lists the firewall is filled from are owed to".to_owned(),
                },
            )?;
        }
        if resolved.is_empty() {
            return Ok(());
        }
        loader(build, &resolved)?;
        unbound::protect(build, &protected)
    }
}

/// `step` with what the resolver is held to (decision 0089), each layer of
/// the protection as its own input, in the protection's order within it --
/// `passed`, the names never refused, which the fetcher is told as well;
/// `allowed`, a line for each name let through, with its reason and the tags
/// of its clients; `resolved`, the feeds -- and the tags the allowances use.
/// In which order the resolver asks the layers is the protection's to say
/// ([`atomos_config::threats::Layer::ORDER`]), which [`unbound::protect`]
/// writes them in.
fn resolving(
    step: Step,
    passed: &[Passed],
    protection: Option<&Protection>,
) -> (Step, BTreeSet<String>) {
    let mut used = BTreeSet::new();
    let allowed: Vec<String> = protection
        .iter()
        .flat_map(|protection| protection.allowed.iter())
        .map(|allowed| {
            let tags = allowed.tags();
            used.extend(tags.iter().cloned());
            format!("{}\t{}\t{}", allowed.name, allowed.reason(), tags.join(" "))
        })
        .collect();
    let resolved: Vec<&str> = protection
        .iter()
        .flat_map(|protection| protection.feeds.iter())
        .map(|feed| feed.word())
        .collect();
    let passed: Vec<String> = passed
        .iter()
        .map(|passed| format!("{}\t{}", passed.name, passed.why))
        .collect();
    let step = step
        .with("resolved", resolved.join(" "))
        .with("passed", passed.join("\n"))
        .with("allowed", allowed.join("\n"));
    (step, used)
}

/// What the step is called: what the fetcher's lists are for.
fn title(fetched: &atomos_config::threats::Fetched) -> String {
    let mut parts = Vec::new();
    let resolved: Vec<&str> = fetched
        .feeds
        .iter()
        .filter(|feed| feed.resolved())
        .map(|feed| feed.word())
        .collect();
    if !resolved.is_empty() {
        parts.push(format!("refuse what {} list", resolved.join(", ")));
    }
    if !fetched.blocked.is_empty() {
        let blocked: Vec<&str> = fetched.blocked.iter().map(|feed| feed.word()).collect();
        parts.push(format!("drop what {} list", blocked.join(", ")));
    }
    for countries in &fetched.countries {
        parts.push(format!("narrow to {}", countries.join(", ")));
    }
    format!("Threat feeds: {}", parts.join("; "))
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

/// The feeds the step names in `name`.
fn feeds_of(step: &Step, name: &str) -> Result<Vec<Feed>, Error> {
    input(step, name)?
        .split(' ')
        .filter(|word| !word.is_empty())
        .map(|word| {
            word.parse::<Feed>().map_err(|error| Error::Unsupported {
                module: ID,
                problem: atomos_error::said(&error),
            })
        })
        .collect()
}

/// What the fetcher is told: `feeds`, those the firewall drops by and the
/// countries it narrows to, the addresses the machine reaches by their
/// address the step names, and the names `protected` never refuses.
fn settings_of(step: &Step, feeds: Vec<Feed>, protected: &Protected) -> Result<Settings, Error> {
    let unsupported = |problem: String| Error::Unsupported {
        module: ID,
        problem,
    };
    Ok(Settings {
        collection: step
            .inputs
            .get("collection")
            .map(|url| {
                atomos_feeds::collection::read(url).map_err(|error| {
                    unsupported(format!(
                        "{url:?} is no collection's URL: {}",
                        atomos_error::said(&error)
                    ))
                })
            })
            .transpose()?,
        feeds,
        blocked: feeds_of(step, "blocked")?,
        countries: input(step, "countries")?
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                line.split(' ')
                    .map(|code| {
                        code.parse()
                            .map_err(|error| unsupported(atomos_error::said(&error)))
                    })
                    .collect::<Result<_, _>>()
            })
            .collect::<Result<_, _>>()?,
        needed: input(step, "needed")?
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (address, what) = line
                    .split_once('\t')
                    .filter(|(_, what)| !what.is_empty())
                    .ok_or_else(|| {
                        unsupported(format!("{line:?} is no address, then what it is"))
                    })?;
                Ok(Needed {
                    address: address
                        .parse()
                        .map_err(|_| unsupported(format!("{address:?} is no address")))?,
                    what: what.to_owned(),
                })
            })
            .collect::<Result<_, _>>()?,
        passed: protected
            .passed
            .iter()
            .map(|(name, _)| {
                atomos_feeds::name::read(name).map_err(|error| {
                    unsupported(format!(
                        "a name never refused: {}",
                        atomos_error::said(&error)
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
                file: atomos_feeds::kept::zone_file(std::path::Path::new(DIRECTORY), *feed)
                    .display()
                    .to_string(),
            })
            .collect(),
        tagged: lines(input(step, "tagged")?)
            .into_iter()
            .map(|fields| Tagged {
                clients: field(&fields, 0),
                tags: words(field(&fields, 1)),
            })
            .collect(),
        resolvers: Resolvers::of_step(step).unwrap_or_default(),
    })
}

/// The fetcher's unit and its timer, given each credential of `given` from
/// its vault entry -- abuse.ch's key, the collection's credentials -- and
/// after the resolver where it serves one its zones (`resolving`). Started
/// with the timers as the machine starts ([`systemd::First::WithTheTimers`]):
/// once the clock its TLS judges certificates by is set, or the time
/// service's waiter gave up on it, and never a target of the boot held for
/// it.
fn fetcher(build: &mut Build<'_>, given: &[(&str, &String)], resolving: bool) -> Result<(), Error> {
    // Once the feeds' hosts can be asked of the machine's own resolver;
    // never after the network (`network-online.target`), which would pull
    // `NetworkManager-wait-online.service` into every boot it starts with,
    // and whose failure on a network that never answers is counted against
    // the version that runs: a publisher not reached is asked again by the
    // fetcher's own backoff.
    let mut after = vec!["nss-lookup.target".to_owned()];
    if resolving {
        after.push(unbound::UNIT.to_owned());
    }
    let mut credentials = Vec::new();
    if !given.is_empty() {
        let mut table = "# Written by atomos: atomos-feeds is given each key its feeds are\n\
                         # fetched with, the vault entry the project's threats names as the\n\
                         # feed's key (decision 0100).\n"
            .to_owned();
        for (credential, entry) in given {
            let _ = writeln!(table, "give\t{FETCHER}.service\t{credential}\t{entry}");
        }
        // Root's alone, as every part of the table is.
        build
            .image
            .write(
                &format!("{CREDENTIAL_TABLES}/threats"),
                table.as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
        credentials = given
            .iter()
            .map(|(credential, _)| ((*credential).to_owned(), GIVE.to_owned()))
            .collect();
    }
    let mut fetcher = Service::declared(ProgramManifest {
        // Up once it was executed, not once it ended: its start job does
        // not wait for the world, and a run that asks to be started again
        // is no failed start (decision 0089). It ends once it has fetched.
        kind: Kind::Batch,
        // Its zones and lists, kept; and its requests to the loaders, each
        // in its group to take one away, until the machine stops: a boot
        // loads what is kept by itself.
        directories: atomos_program_manifest::Directories {
            state: vec![ACCOUNT.to_owned()],
            runtime: vec![ACCOUNT.to_owned()],
            runtime_preserved: atomos_program_manifest::Preserved::Yes,
            group_access: atomos_program_manifest::GroupAccess::RuntimeRequests,
            ..atomos_program_manifest::Directories::default()
        },
        // Throttled above its need, and an end above it: what it parses is
        // what a publisher of the internet serves, before anything of it is
        // believed.
        limits: atomos_program_manifest::Limits {
            time: Some("10min".to_owned()),
            ..atomos_program_manifest::Limits::ended(
                FETCHER_HELD,
                LISTS_MOST,
                "the lists the threat feeds' publishers serve",
                16,
            )
        },
        user: User::Fixed(ACCOUNT.to_owned()),
        // A publisher not reached -- a network that came up late -- is
        // asked again soon; a failure of its own is not retried.
        restart: Restart::Backing(RETRYING),
        credentials,
        ..ProgramManifest::new(
            FETCHER,
            "Fetch the threat feeds the resolver and the firewall go by",
        )
        .program(&atomos_programs::FEEDS, &["fetch"])
        .reaching(Network::Internet)
    })
    .in_layer(Layer::Agent);
    fetcher.after = after;
    systemd::timer(
        build.image,
        ID,
        &systemd::Timer {
            service: &fetcher,
            description: "Fetch the threat feeds every quarter of an hour",
            calendar: EVERY,
            spread: SPREAD,
            first: systemd::First::WithTheTimers(
                "the feeds fetched since the last start are taken as soon as the clock is known",
            ),
        },
    )?;
    Ok(())
}

/// What a loader is given to take the fetcher's request away: the
/// fetcher's group, and its requests' directory -- where it is there, as
/// the fetcher makes it on its first run.
fn taking() -> (Vec<String>, Vec<String>) {
    (vec![ACCOUNT.to_owned()], vec![format!("-{REQUESTS}")])
}

/// The command that takes `request` away, each loader's first.
fn take(request: &str) -> Vec<String> {
    vec![PROGRAM.to_owned(), "take".to_owned(), request.to_owned()]
}

/// The loader, started while the request the fetcher leaves where a zone
/// changed is there: the request taken, then the resolver told to read
/// each feed's zone again, and the versions' last, over its control socket
/// by the program's own client (decision 0313) -- no program of Unbound's,
/// and no address family but the local one.
fn loader(build: &mut Build<'_>, feeds: &[Feed]) -> Result<(), Error> {
    let reload: Vec<String> = [PROGRAM.to_owned(), "reload".to_owned()]
        .into_iter()
        .chain(feeds.iter().map(|feed| feed.zone()))
        .chain([atomos_feeds::zone::VERSIONS.to_owned()])
        .collect();
    let (mut groups, writable) = taking();
    groups.insert(0, unbound::ACCOUNT.to_owned());
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Oneshot,
        start_before: vec![take(CHANGED)],
        start: reload,
        groups,
        writable,
        leaves_nothing: Some(format!(
            "it writes nothing in {REQUESTS} but takes the request the fetcher left there"
        )),
        ..ProgramManifest::new(
            LOADER,
            "Tell the resolver to read the DNS threat feeds again",
        )
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Network);
    service.after = vec![unbound::UNIT.to_owned()];
    systemd::install(build.image, ID, &service)?;
    systemd::watch(
        build.image,
        ID,
        &systemd::Watch {
            service: LOADER,
            description: "Tell the resolver of each DNS threat feed the fetcher changed",
            file: &format!("{REQUESTS}/{CHANGED}"),
            watched: systemd::Watched::Exists,
            conditions: &[],
            wanted_by: "paths.target",
        },
    )?;
    Ok(())
}

/// The unit that fills the firewall's sets (decision 0092): the loader, as
/// an account of its own, reads the lists the fetcher kept, checks them
/// again and writes them as one transaction -- which `nft` then loads, in
/// the same unit, with nothing but netlink and the one capability that
/// changes the firewall -- and, once `nft` committed it, forgets the
/// connections tracked to what the sets hold and puts what each set holds
/// where the monitoring reads it ([`atomos_feeds::settling`]): in its
/// runtime directory, kept past the run, which is why the account is a
/// named one and no user of the moment (§12b). Started by a path unit while
/// the fetcher's request [`LISTED`] is there, which it takes first
/// ([`systemd::Watch`]), each time Debian's unit loads the ruleset, which
/// empties the sets, and each time it reloads it, by [`reloaded`].
fn sets(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::FEEDS_SETS),
    )?;
    let (groups, writable) = taking();
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Oneshot,
        user: User::Fixed(SETS.to_owned()),
        start_before: vec![take(LISTED), vec![PROGRAM.to_owned(), "load".to_owned()]],
        groups,
        writable,
        start: vec![NFT.to_owned(), "-f".to_owned(), TRANSACTION.to_owned()],
        start_after: vec![vec![PROGRAM.to_owned(), "settle".to_owned()]],
        capabilities: vec![Capability::ManageNetwork],
        directories: atomos_program_manifest::Directories {
            runtime: vec![SETS.to_owned()],
            runtime_preserved: atomos_program_manifest::Preserved::Yes,
            ..atomos_program_manifest::Directories::default()
        },
        // Throttled above what a set at its fullest takes ([`SETS_HELD`]),
        // and an end above it: what it loads it parses again from the lists
        // the fetcher kept, trusting nothing of them.
        limits: atomos_program_manifest::Limits {
            time: Some("5min".to_owned()),
            ..atomos_program_manifest::Limits::ended(
                SETS_HELD,
                LISTS_MOST,
                "the lists the threat feeds' publishers serve, as the fetcher kept them",
                4,
            )
        },
        ..ProgramManifest::new(SETS, "Fill the firewall's sets from the lists kept")
            .reaching(Network::Kernel)
    })
    .in_layer(Layer::Network)
    .with(
        NFTABLES,
        "the firewall's ruleset declares the feeds' sets empty, to be filled as it loads",
    );
    service.after = vec![NFTABLES.to_owned()];
    systemd::install(build.image, ID, &service)?;
    systemd::watch(
        build.image,
        ID,
        &systemd::Watch {
            service: SETS,
            description: "Fill the firewall's sets again once the fetcher changed a list",
            file: &format!("{REQUESTS}/{LISTED}"),
            watched: systemd::Watched::Exists,
            conditions: &[],
            wanted_by: "paths.target",
        },
    )?;
    let restart = format!("{SETS}.service");
    systemd::change(
        build.image,
        &systemd::Changed {
            unit: NFTABLES,
            slice: None,
            name: RELOADED_NAME,
            because: &[
                "A reload loads the ruleset again, which empties the sets: they are",
                "filled again once it is done. Not waited for, as the sets' unit is",
                "ordered after this one, whose reload would wait for it in turn.",
            ],
            description: None,
            requires: &[],
            after: &[],
            start: &[],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            stop: &[],
            reloaded: &[&[SYSTEMCTL, "--no-block", "restart", &restart]],
            reload_cleared: false,
            logs: None,
        },
    )
}

/// The month of DB-IP's IP to Country Lite the image carries as the floor
/// of its sets of countries (decision 0092), pinned in the lock list.
const FLOOR: Wanted = Wanted {
    name: floor::NAME,
    template: floor::TEMPLATE,
    most: floor::MOST,
    sha256: None,
    git: None,
    version: None,
    purl: None,
    carried: None,
    module: None,
};

/// Where the month of DB-IP's is laid as published: the floor's packed
/// file, as the feeds' kept files are named ([`atomos_feeds::kept::packed_file`]).
fn packed_floor() -> String {
    atomos_feeds::kept::packed_file(std::path::Path::new(floor::DIRECTORY), Feed::Countries)
        .display()
        .to_string()
}

/// The month of DB-IP's `step` was pinned to, laid down as the image's
/// floor -- as published, what is known of it, and the transaction that
/// fills each set of `narrowings` from it, which the firewall's ruleset
/// includes ([`floor::SETS`]) -- once it unpacks to a table of countries
/// that locates each of them within what a set is loaded with: the address
/// it was pinned at.
fn floored(
    build: &mut Build<'_>,
    step: &Step,
    narrowings: &[Vec<atomos_feeds::countries::Country>],
) -> Result<String, Error> {
    let url = step
        .downloads
        .iter()
        .find(|download| download.wanted.name == floor::NAME)
        .and_then(|download| download.pin.as_ref())
        .map(|pin| pin.url.clone())
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: format!(
                "a step that narrows to countries with no month of DB-IP's pinned as {}, which \
                 the engine does not hand over",
                floor::NAME
            ),
        })?;
    let refused = |refusal| Error::download(ID, floor::NAME, refusal);
    // Laid as published by the one call that lays a download, a component
    // of the image's bill; what is made of it read from what was laid.
    let packed = build.lay(step, floor::NAME)?;
    let unusable = |error: floor::Unusable| {
        refused(atomos_modulekit::sandbox::Refusal(format!(
            "{url} is no floor of the countries: {}",
            atomos_error::said(&error)
        )))
    };
    let read = floor::read(&url, &packed).map_err(unusable)?;
    let sets = floor::sets(&read.table, narrowings).map_err(unusable)?;
    let directory = std::path::Path::new(floor::DIRECTORY);
    for (path, contents) in [
        (
            atomos_feeds::kept::kept_file(directory, Feed::Countries),
            read.kept.to_string().into_bytes(),
        ),
        (std::path::PathBuf::from(floor::SETS), sets.into_bytes()),
    ] {
        let path = path.display().to_string();
        build
            .image
            .write(&path, &contents, 0o644)
            .map_err(|source| Error::tree(ID, format!("laying {path} down"), source))?;
    }
    Ok(url)
}

/// The drop-in of Debian's firewall unit that has its reload -- `nft -f`
/// of the ruleset again, which empties every set -- fill the sets again:
/// systemd propagates a reload only to a unit that is active
/// (`ReloadPropagatedFrom=`), and a oneshot's is not once it ran, which the
/// path unit's start needs it not to be.
#[must_use]
pub fn reloaded() -> String {
    format!("/etc/systemd/system/{NFTABLES}.d/{RELOADED_NAME}.conf")
}

/// The drop-in [`reloaded`], by its name.
const RELOADED_NAME: &str = "20-atomos-feeds-sets";

/// systemd's client, which the drop-in [`reloaded`] restarts the sets' unit
/// with.
const SYSTEMCTL: &str = "/usr/bin/systemctl";

#[cfg(test)]
mod tests {
    use atomos_config::error::Location;
    use atomos_config::threats::{Allowed, Passed, Protection, Rule, network_tag};
    use atomos_feeds::feed::Feed;
    use atomos_feeds::name::{self, Name};
    use atomos_modulekit::step::Step;

    use crate::systemfile::SystemFile;
    use crate::unbound::{self, PASSED};

    /// The names a protection is drawn from: each of the first three below
    /// the one before it, the fourth apart.
    const NAMES: [&str; 4] = [
        "example.org",
        "shop.example.org",
        "cdn.shop.example.org",
        "example.net",
    ];

    /// The names asked: those, and one below all of the first three.
    const ASKED: [&str; 5] = [
        "example.org",
        "shop.example.org",
        "cdn.shop.example.org",
        "example.net",
        "www.cdn.shop.example.org",
    ];

    /// The networks an allowance may name.
    const NETWORKS: [&str; 2] = ["lan", "guests"];

    /// The feeds the resolver refuses by, in the catalogue's order.
    const FEEDS: [Feed; 3] = [Feed::Feodo, Feed::Urlhaus, Feed::Threatfox];

    /// A zone of the resolver's configuration, read back from it: its
    /// origin, the tags of the clients it is for, and what it holds -- the
    /// names of a zone the image carries, each with every name below it, or
    /// the feed whose zone it is.
    struct Zone {
        origin: String,
        tags: Vec<String>,
        names: Vec<Name>,
        feed: Option<Feed>,
    }

    /// The value of `key: "value"` in an `rpz:` clause.
    fn quoted<'a>(clause: &'a str, key: &str) -> Option<&'a str> {
        clause.lines().find_map(|line| {
            line.trim()
                .strip_prefix(key)?
                .strip_prefix(": \"")?
                .strip_suffix('"')
        })
    }

    /// The zones `written`, the resolver's configuration, names, in the
    /// order it names them -- the order Unbound asks them in -- each read
    /// from its file among `files` where the image carries it.
    fn read_back(written: &SystemFile, files: &[SystemFile]) -> Vec<Zone> {
        written
            .contents
            .split("\nrpz:\n")
            .skip(1)
            .filter_map(|clause| {
                let origin = quoted(clause, "name")?.trim_end_matches('.').to_owned();
                let file = quoted(clause, "zonefile").expect("a zone file");
                let tags = quoted(clause, "tags").map_or_else(Vec::new, |tags| {
                    tags.split(' ').map(str::to_owned).collect()
                });
                let names = files
                    .iter()
                    .filter(|carried| carried.path == file)
                    .flat_map(|carried| carried.contents.lines())
                    .filter_map(|record| record.strip_suffix(" CNAME rpz-passthru."))
                    .filter(|owner| !owner.starts_with("*."))
                    .map(|owner| name::read(owner).expect("a name"))
                    .collect();
                let feed = FEEDS.into_iter().find(|feed| feed.zone() == origin);
                Some(Zone {
                    origin,
                    tags,
                    names,
                    feed,
                })
            })
            .collect()
    }

    /// The zone Unbound answers `name` from for a client on `network` (its
    /// tag, where it has one), each feed listing what `listed` says: the
    /// first whose tags take the client and which holds the name -- RPZ's
    /// own rule (Unbound's `rpz:` clauses are asked in the order written).
    fn answering<'a>(
        zones: &'a [Zone],
        name: &Name,
        network: Option<&str>,
        listed: impl Fn(Feed) -> bool,
    ) -> Option<&'a str> {
        let tag = network.map(network_tag);
        zones
            .iter()
            .find(|zone| {
                let takes =
                    zone.tags.is_empty() || tag.as_ref().is_some_and(|tag| zone.tags.contains(tag));
                let holds = match zone.feed {
                    Some(feed) => listed(feed),
                    None => zone.names.iter().any(|held| name.is_within(held)),
                };
                takes && holds
            })
            .map(|zone| zone.origin.as_str())
    }

    /// The origin of the zone the resolver writes for `rule` of
    /// `protection`.
    fn origin_of(protection: &Protection, rule: Rule<'_>) -> String {
        match rule {
            Rule::Passed(_) => PASSED.to_owned(),
            Rule::Allowed(allowed) => {
                let index = protection
                    .allowed
                    .iter()
                    .position(|each| std::ptr::eq(each, allowed))
                    .expect("one of the protection's");
                format!("allow-{}.{}", index + 1, atomos_feeds::zone::ATOMOS)
            }
            Rule::Fed(feed) => feed.zone(),
        }
    }

    /// The protection of the names `passed` never refused, the allowances
    /// `allowed` -- a name and the networks it is for, none for every client
    /// -- and the feeds `fed` takes.
    fn protection(passed: &[usize], allowed: &[(usize, Vec<usize>)], fed: &[bool]) -> Protection {
        Protection {
            passed: passed
                .iter()
                .map(|index| Passed {
                    name: NAMES[*index].to_owned(),
                    why: "a name the machine needs".to_owned(),
                })
                .collect(),
            allowed: allowed
                .iter()
                .map(|(index, networks)| Allowed {
                    name: NAMES[*index].to_owned(),
                    because: "the vendor's  update server".to_owned(),
                    networks: networks
                        .iter()
                        .map(|network| NETWORKS[*network].to_owned())
                        .collect(),
                    machines: Vec::new(),
                    at: Location { line: 1, column: 1 },
                    because_at: Location { line: 2, column: 1 },
                    networks_at: (!networks.is_empty()).then_some(Location { line: 3, column: 1 }),
                    machines_at: None,
                })
                .collect(),
            feeds: FEEDS
                .into_iter()
                .zip(fed)
                .filter_map(|(feed, taken)| taken.then_some(feed))
                .collect(),
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0089. Technique: property. Oracle: specification.
        /// The resolver's configuration decides every name for every client
        /// as the protection's rules do (decision 0089). Technique: property,
        /// over every combination of names never refused, allowances for
        /// every client or for some networks, and feeds, each name asked by
        /// a client of each network and of none, with each set of feeds
        /// listing it. Oracle: RPZ's first-match rule applied to the
        /// configuration as written, read back from its text, which is to
        /// name the zone of the rule [`Protection::deciding`] says decides
        /// -- the one order both read.
        #[test]
        fn the_resolver_decides_every_name_for_every_client_as_the_protection_s_rules_do(
            passed in proptest::collection::vec(0..NAMES.len(), 0..3),
            allowed in proptest::collection::vec(
                (
                    0..NAMES.len(),
                    proptest::collection::vec(0..NETWORKS.len(), 0..3),
                ),
                0..4,
            ),
            fed in proptest::collection::vec(proptest::bool::ANY, FEEDS.len()),
        ) {
            let protection = protection(&passed, &allowed, &fed);
            let (step, _) = super::resolving(
                Step::new(super::ID, "the threats", crate::limits::INSTALLS),
                &protection.passed,
                Some(&protection),
            );
            // A protected machine asks a resolver, which every zone's cover
            // forwards to (rootleak): one, as the resolver's own step names it.
            let step = unbound::Resolvers {
                addresses: vec!["192.0.2.53".to_owned()],
                tls: None,
            }
            .told(step.with("tagged", ""));
            let resolved = super::feeds_of(&step, "resolved").expect("the feeds");
            proptest::prop_assert_eq!(&resolved, &protection.feeds);
            let protected = super::protected_of(&step, &resolved).expect("what the resolver holds");
            let (written, files) = unbound::clauses(&protected).expect("the clauses");
            let zones = read_back(&written, &files);
            for asked in ASKED {
                let asked = name::read(asked).expect("a name");
                for network in [None, Some(NETWORKS[0]), Some(NETWORKS[1])] {
                    for listing in 0..(1_u8 << FEEDS.len()) {
                        let listed = |feed: Feed| {
                            FEEDS
                                .iter()
                                .position(|each| *each == feed)
                                .is_some_and(|index| listing & (1 << index) != 0)
                        };
                        let expected = protection
                            .deciding(&asked, network, listed)
                            .map(|rule| origin_of(&protection, rule));
                        proptest::prop_assert_eq!(
                            answering(&zones, &asked, network, listed),
                            expected.as_deref(),
                            "{} asked by a client on {:?}, listed by {:#05b}",
                            asked,
                            network,
                            listing
                        );
                    }
                }
            }
        }
    }
}
