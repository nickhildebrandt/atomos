// SPDX-License-Identifier: Apache-2.0

//! One run of the firewall's loader, `atomos-feeds load` (decision 0092):
//! what the fetcher kept read again, checked again, and written as the one
//! transaction that fills every set of the firewall's the settings name
//! ([`crate::sets::transaction`]) -- which its unit then hands `nft` -- and
//! what each set holds, said for the monitoring once `nft` committed it
//! ([`crate::settling`]).
//!
//! The loader trusts nothing the fetcher kept: the fetcher reaches the
//! internet, and the loader holds the firewall. Each file is read within a
//! bound of its weight ([`kept::read_within`]); each list by the reader of
//! its kind, held to every bound of its feed's the loader can measure by
//! what it trusts -- the most entries and the most addresses a feed ever
//! lists ([`kept::checked`], [`kept::overreaching`]), a single address for
//! each entry of a feed of addresses, and each set of countries against the
//! image's floor ([`kept::resized`]) -- and written as the fewest prefixes
//! that hold it ([`crate::networks::cover`]), what an interval set takes.
//! The fetcher's bounds against the version before it are not measured
//! again: the version before is the fetcher's, and a measure the loader
//! kept of its own would move with every load the fetcher starts. What a
//! fetcher subverted could do is what a feed's version within its bounds
//! could: list other addresses, at most [`Feed::most_reach`] of them, or
//! name an address the machine needs, which only makes the firewall drop
//! less -- at most [`settings::ADDRESSES_PER_NAME`] for each name never
//! refused.
//!
//! Each set of a feed believed holds its canary beside what it lists
//! ([`sets::canary`]), which a claim asks for -- and never an address the
//! machine needs: those the settings name, and those the names it never
//! refuses resolved to when the fetcher last asked ([`kept::RESOLVED`]),
//! are taken out of every set ([`networks::excluding`]).
//!
//! A feed of which no version is believed -- none kept, one withdrawn or
//! past [`Feed::oldest`], or one whose list does not read -- leaves its set
//! empty: nothing is dropped by it, as the owner's line asks (never a block
//! that is wrong). A set of countries is never opened: where no version of
//! DB-IP's database is believed, or a set of the one believed shrank or
//! opened against the floor's, it is loaded from the image's floor
//! ([`crate::floor`]), the database the build fetched, and that is said.
//! The ruleset itself declares each set filled from the floor
//! ([`crate::floor::SETS`]), at every start and every reload; so where the
//! floor too cannot be loaded here -- an image that is broken, as the build
//! refused a floor that did not read or held a set past [`MOST`] prefixes
//! -- the set is left out of the transaction and keeps what it holds, the
//! floor the ruleset filled it with or the version loaded last, said at
//! `error`. A feed's list is bounded below [`MOST`] by its feed's own most.
//! The run ends well all the same: a unit that failed would hold the boot
//! back from being counted good.

use std::collections::BTreeMap;
use std::io::{BufRead, Read as _, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use atomos_journal::Priority;
use atomos_metrics::name::LabelName;
use atomos_metrics::{Family, LabelSet, Number, Subject, label_name, metric_name};

use crate::countries::{self, Country, Located};
use crate::feed::{Feed, Format, UNPACKED};
use crate::kept::{self, Kept};
use crate::networks::{self, Network};
use crate::program::{Context, INTERFACE, say};
use crate::sets::{self, Filled};
use crate::settings::{self, Settings};

/// The most prefixes one set is loaded with: 2^18, past the 187,000 the
/// fifteen countries of the largest networks make together in DB-IP's
/// database of December 2026 -- `nft` built a batch of 168,000 with 121 MB
/// -- and far below what the unit's memory holds.
pub const MOST: usize = 1 << 18;

/// What a set was loaded from, as the monitoring is told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A version fetched and believed.
    Believed,
    /// The image's floor: no version fresher is believed.
    Floor,
    /// Nothing: a feed's set empty.
    Open,
    /// Left out of the transaction: a set of countries no table can be
    /// loaded into, which keeps the floor the ruleset filled it with or the
    /// version loaded last -- never the whole internet.
    Unchanged,
}

impl Source {
    /// Every source, in the order the monitoring is told them.
    pub const ALL: [Self; 4] = [Self::Believed, Self::Floor, Self::Open, Self::Unchanged];

    /// The word the monitoring names it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Believed => "believed",
            Self::Floor => "floor",
            Self::Open => "open",
            Self::Unchanged => "unchanged",
        }
    }
}

/// One set as it is loaded: what fills it, what from, and when that
/// version was last confirmed or built, where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// The set and its networks.
    pub filled: Filled,
    /// What from.
    pub source: Source,
    /// When the version was last confirmed by its publisher, or made by
    /// the build, in seconds since 1970.
    pub version: Option<u64>,
}

/// The loader's run with `settings`, in `context`, saying what it does to
/// `journal`: its exit status -- 0, or 2 where its transaction could not be
/// written.
pub fn run(
    settings: &Settings,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let needed = needed(context, settings, journal);
    let mut loaded = blocked_sets(settings, context, &needed, journal);
    if !settings.countries.is_empty() {
        let tables = tables(context, journal);
        for countries in &settings.countries {
            loaded.push(narrowed(&tables, countries, journal));
        }
    }
    let filled: Vec<Filled> = loaded
        .iter()
        .filter(|set| set.source != Source::Unchanged)
        .map(|set| set.filled.clone())
        .collect();
    let said: Vec<String> = filled
        .iter()
        .map(|set| format!("{} {}", set.set, set.networks.len()))
        .collect();
    let transaction = sets::transaction(
        &[
            "Written by atomos-feeds load (decision 0092): every set, filled".to_owned(),
            "again in one transaction.".to_owned(),
        ],
        &filled,
    );
    let pending = crate::settling::pending(&context.metrics);
    if let Err((place, error)) = kept::replaced(&context.transaction, transaction.as_bytes())
        .map_err(|error| (&context.transaction, error))
        .and_then(|()| {
            kept::replaced(
                &pending,
                &atomos_metrics::record::written(&metrics(&loaded, context.now)),
            )
            .map_err(|error| (&pending, error))
        })
    {
        say(
            journal,
            Priority::Error,
            format_args!(
                "the firewall's sets could not be written to {}: {}",
                place.display(),
                atomos_error::said(&error)
            ),
        );
        return 2;
    }
    say(
        journal,
        Priority::Info,
        format_args!("the firewall's sets, in networks: {}", said.join(", ")),
    );
    0
}

/// The addresses the machine needs, IPv4 alone as the sets are: the
/// settings' own, and what the fetcher found the names never refused
/// resolve to, within what they may resolve to ([`settings::resolved_most`])
/// -- where that does not read, said, and left out.
fn needed(
    context: &Context,
    settings: &Settings,
    journal: &mut dyn atomos_journal::Journal,
) -> Vec<Ipv4Addr> {
    let mut needed: Vec<IpAddr> = settings
        .needed
        .iter()
        .map(|needed| needed.address)
        .collect();
    let (lines, bytes) = settings::resolved_most(settings.passed.len());
    match kept::read_within(&context.directory.join(kept::RESOLVED), bytes) {
        Ok(text) => match settings::needed(text.as_bytes(), lines) {
            Ok(resolved) => needed.extend(resolved.iter().map(|needed| needed.address)),
            Err(error) => say(
                journal,
                Priority::Error,
                format_args!(
                    "what the names never refused resolve to does not read, and only the \
                     settings' addresses are kept out of the sets: {}",
                    atomos_error::said(&error)
                ),
            ),
        },
        // Not resolved yet: the fetcher writes it at its first run.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => say(
            journal,
            Priority::Error,
            format_args!(
                "what the names never refused resolve to cannot be read, and only the \
                 settings' addresses are kept out of the sets: {}",
                atomos_error::said(&error)
            ),
        ),
    }
    needed
        .into_iter()
        .filter_map(|address| match address {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        })
        .collect()
}

/// The sets of every feed the firewall drops by, as they are loaded, with
/// `needed` kept out of them.
pub fn blocked_sets(
    settings: &Settings,
    context: &Context,
    needed: &[Ipv4Addr],
    journal: &mut dyn atomos_journal::Journal,
) -> Vec<Loaded> {
    settings
        .blocked
        .iter()
        .map(|&feed| blocked(feed, needed, context, journal))
        .collect()
}

/// The networks of every set of a feed's, as the loader loads them, for
/// what follows the transaction: what the settings and the fetcher keep,
/// read again, nothing said.
#[must_use]
pub fn blocked_networks(settings: &Settings, context: &Context) -> Vec<Network> {
    let mut quiet = std::io::sink();
    let needed = needed(context, settings, &mut quiet);
    let sets = blocked_sets(settings, context, &needed, &mut quiet);
    networks::cover(
        sets.iter()
            .flat_map(|set| set.filled.networks.iter())
            .map(|network| (network.first(), network.last())),
    )
}

/// What the firewall drops by `feed`: its kept list, read, held to its
/// bounds and covered, without `needed`, where it is believed; none
/// otherwise.
fn blocked(
    feed: Feed,
    needed: &[Ipv4Addr],
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> Loaded {
    let word = feed.word();
    let set = sets::blocked(feed);
    let open = |journal: &mut dyn atomos_journal::Journal, why: std::fmt::Arguments<'_>| {
        say(
            journal,
            Priority::Error,
            format_args!("{word}: {why}, and the firewall drops nothing by it"),
        );
        Loaded {
            filled: Filled {
                set: set.clone(),
                networks: Vec::new(),
            },
            source: Source::Open,
            version: None,
        }
    };
    let Some((known, text)) = believed(feed, context, journal) else {
        return open(journal, format_args!("no version of it is believed"));
    };
    let listed = match networks::read(&text) {
        Ok(listed) => listed,
        Err(error) => {
            return open(
                journal,
                format_args!("its list does not read: {}", atomos_error::said(&error)),
            );
        }
    };
    if feed.format() == Format::Addresses
        && let Some(network) = listed.iter().find(|network| network.length() != 32)
    {
        return open(
            journal,
            format_args!("its list holds {network}, and every entry of {feed} is one address"),
        );
    }
    // Every bound of the feed's that needs no version before it.
    if let Err(refusal) = kept::checked(feed, None, context.now, listed.len())
        .and_then(|()| kept::overreaching(feed, networks::reach(&listed)))
    {
        return open(journal, format_args!("its list is refused: {refusal}"));
    }
    for address in needed
        .iter()
        .filter(|address| listed.iter().any(|network| network.holds(**address)))
    {
        say(
            journal,
            Priority::Warning,
            format_args!(
                "{word}: its list holds {address}, an address this machine needs, which the \
                 firewall never drops"
            ),
        );
    }
    let canary = sets::canary(feed);
    let networks = networks::excluding(
        &networks::cover(
            listed
                .iter()
                .map(|network| (network.first(), network.last()))
                .chain([(canary, canary)]),
        ),
        needed,
    );
    // Each hole of a needed address splits a network into 32 at the most:
    // a machine that needs thousands could make more than a set holds.
    if networks.len() > MOST {
        return open(
            journal,
            format_args!(
                "the addresses this machine needs split its list into {} prefixes, more than \
                 the {MOST} a set is loaded with",
                networks.len()
            ),
        );
    }
    Loaded {
        filled: Filled { set, networks },
        source: Source::Believed,
        version: Some(known.fetched),
    }
}

/// A table of DB-IP's countries, what from, and when that version was
/// last confirmed or built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// Its ranges.
    pub located: Vec<Located>,
    /// What from: a version believed, or the floor.
    pub source: Source,
    /// When.
    pub version: u64,
}

/// The tables of DB-IP's countries a set may be loaded from: the version
/// kept, where it is believed and reads, and the image's floor, where it
/// reads -- the measure the version believed is held to, and what a set is
/// loaded from where that version is refused or none is believed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tables {
    /// The version believed.
    believed: Option<Table>,
    /// The image's floor.
    floor: Option<Table>,
}

/// DB-IP's tables of countries ([`Tables`]), each that does not read said:
/// where no version is believed, that the sets are loaded from the floor.
fn tables(context: &Context, journal: &mut dyn atomos_journal::Journal) -> Tables {
    let feed = Feed::Countries;
    let believed = believed(feed, context, journal).and_then(|(known, text)| {
        read_table(&text)
            .map(|located| Table {
                located,
                source: Source::Believed,
                version: known.fetched,
            })
            .map_err(|why| {
                say(
                    journal,
                    Priority::Error,
                    format_args!("countries: the version kept {}", atomos_error::said(&why)),
                );
            })
            .ok()
    });
    let floor = match floor(context) {
        Ok((known, located)) => {
            if believed.is_none() {
                let age = context.now.saturating_sub(known.fetched) / 86_400;
                let (priority, past) = if known.fresh(feed, context.now) {
                    (Priority::Notice, "")
                } else {
                    (
                        Priority::Warning,
                        ", older than a version is believed: it is kept until one is fetched",
                    )
                };
                say(
                    journal,
                    priority,
                    format_args!(
                        "countries: no version fetched is believed, and the sets of countries \
                         are loaded from the database the image carries, made {age} days \
                         ago{past}"
                    ),
                );
            }
            Some(Table {
                located,
                source: Source::Floor,
                version: known.fetched,
            })
        }
        Err(why) => {
            let held = if believed.is_some() {
                ", and the version believed is measured against nothing"
            } else {
                ""
            };
            say(
                journal,
                Priority::Error,
                format_args!(
                    "countries: the database the image carries {}{held}",
                    atomos_error::said(&why)
                ),
            );
            None
        }
    };
    Tables { believed, floor }
}

/// Why a table of DB-IP's countries -- the version kept, or the image's
/// floor -- cannot be loaded.
#[derive(Debug, thiserror::Error)]
pub enum Untabled {
    /// It is not there.
    #[error("is not there")]
    Missing,
    /// It is there, and cannot be read.
    #[error("cannot be read")]
    Unreadable(#[source] std::io::Error),
    /// It does not unpack.
    #[error("does not unpack")]
    Unpacked(#[source] crate::fetch::Unpacking),
    /// It is no table of countries.
    #[error("does not read")]
    Unread(#[source] countries::Error),
    /// It holds more ranges than DB-IP ever publishes.
    #[error("holds {held} ranges, more than the {most} it ever has")]
    TooLarge {
        /// The ranges it holds.
        held: usize,
        /// The most a version of it may hold.
        most: usize,
    },
}

/// `text` as a table of countries within its feed's bound, or why not.
pub(crate) fn read_table(text: &str) -> Result<Vec<Located>, Untabled> {
    let most = Feed::Countries.most();
    let table = countries::read(text).map_err(Untabled::Unread)?;
    if table.len() > most {
        return Err(Untabled::TooLarge {
            held: table.len(),
            most,
        });
    }
    Ok(table)
}

/// The image's floor of DB-IP's countries -- what is known of it, and its
/// table -- or why it cannot be had.
fn floor(context: &Context) -> Result<(Kept, Vec<Located>), Untabled> {
    let feed = Feed::Countries;
    let known = kept::known(&context.floor, feed)
        .map_err(Untabled::Unreadable)?
        .ok_or(Untabled::Missing)?;
    let packed =
        std::fs::read(kept::packed_file(&context.floor, feed)).map_err(Untabled::Unreadable)?;
    let text = crate::fetch::unpacked(&packed).map_err(Untabled::Unpacked)?;
    Ok((known, read_table(&text)?))
}

/// The tables a new version of DB-IP's countries is held to by the
/// fetcher ([`kept::resized`]): the version kept, `before`, where it is
/// believed and reads, and the image's floor, where it reads -- the one
/// the loader holds it to again.
#[must_use]
pub fn measures(before: Option<&Kept>, context: &Context) -> Vec<Vec<Located>> {
    let feed = Feed::Countries;
    let kept = before
        .filter(|before| before.entries > 0 && before.fresh(feed, context.now))
        .and_then(|_| kept::read_within(&kept::list_file(&context.directory, feed), UNPACKED).ok())
        .and_then(|text| read_table(&text).ok());
    kept.into_iter()
        .chain(floor(context).ok().map(|(_, located)| located))
        .collect()
}

/// What a service narrowed to `countries` is reached from: their networks
/// in the version believed, where they make no more prefixes than a set
/// holds and neither shrank nor opened against the floor's; else the
/// floor's, where they make no more; and failing that what the set holds
/// already, left out of the transaction ([`Source::Unchanged`]).
fn narrowed(
    tables: &Tables,
    countries: &[Country],
    journal: &mut dyn atomos_journal::Journal,
) -> Loaded {
    let set = sets::countries(countries);
    let loaded = |networks: Vec<Network>, table: &Table| Loaded {
        filled: Filled {
            set: set.clone(),
            networks,
        },
        source: table.source,
        version: Some(table.version),
    };
    let wide = |networks: &[Network]| {
        format!(
            "the database locates {} prefixes in them, more than the {MOST} a set is loaded with",
            networks.len()
        )
    };
    let floor = tables
        .floor
        .as_ref()
        .map(|floor| (floor, countries::of(&floor.located, countries)));
    if let Some(believed) = &tables.believed {
        let networks = countries::of(&believed.located, countries);
        let refused = if networks.len() > MOST {
            Some(wide(&networks))
        } else {
            floor.as_ref().and_then(|(_, floored)| {
                kept::resized(&set, networks::reach(floored), networks::reach(&networks))
                    .err()
                    .map(|refusal| {
                        format!(
                            "against the database the image carries, the version believed is \
                             refused: {refusal}"
                        )
                    })
            })
        };
        let Some(why) = refused else {
            return loaded(networks, believed);
        };
        say(journal, Priority::Error, format_args!("{set}: {why}"));
        if let Some((table, networks)) = floor.filter(|(_, networks)| networks.len() <= MOST) {
            say(
                journal,
                Priority::Error,
                format_args!("{set}: loaded from the database the image carries"),
            );
            return loaded(networks, table);
        }
    } else if let Some((table, networks)) = floor {
        if networks.len() <= MOST {
            return loaded(networks, table);
        }
        say(
            journal,
            Priority::Error,
            format_args!("{set}: {}", wide(&networks)),
        );
    }
    say(
        journal,
        Priority::Error,
        format_args!(
            "{set}: no database of countries can be loaded, and the set keeps what it holds: the \
             floor the ruleset filled it with, or the version loaded last"
        ),
    );
    Loaded {
        filled: Filled {
            set,
            networks: Vec::new(),
        },
        source: Source::Unchanged,
        version: None,
    }
}

/// `feed`'s kept list and what is known of it, where a version of it is
/// believed at the moment of `context`: kept, not withdrawn, and confirmed
/// within [`Feed::oldest`].
fn believed(
    feed: Feed,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<(Kept, String)> {
    let directory: &Path = &context.directory;
    let kept = match kept::known(directory, feed) {
        Ok(kept) => kept,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "{}: what is kept of it does not read: {}",
                    feed.word(),
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }?;
    if kept.entries == 0 || !kept.fresh(feed, context.now) {
        return None;
    }
    match kept::read_within(&kept::list_file(directory, feed), UNPACKED) {
        Ok(text) => Some((kept, text)),
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "{}: its list cannot be read: {}",
                    feed.word(),
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}

/// The field naming a set.
const SET: LabelName = label_name!("set");

/// What each set of `loaded` holds, at `now`, as the families the sets'
/// provider answers ([`crate::program::INTERFACE`], roadmap M7.2): its
/// prefixes, the addresses they hold, when its version was last confirmed
/// or built and when it was loaded -- times in seconds since 1970, never
/// ages, so that a record left unchanged says the truth -- and what it was
/// loaded from. A set left unchanged says that alone: what it holds was not
/// loaded by this run.
#[must_use]
pub fn metrics(loaded: &[Loaded], now: u64) -> Vec<Family> {
    let of = |set: &Loaded| Subject::from(LabelSet::new().with(SET, set.filled.set.as_str()));
    let each = |value: &dyn Fn(&Loaded) -> Option<u64>| -> BTreeMap<Subject, Number> {
        loaded
            .iter()
            .filter(|set| set.source != Source::Unchanged)
            .filter_map(|set| value(set).map(|value| (of(set), Number::whole(value.into()))))
            .collect()
    };
    let count = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
    vec![
        Family::gauge(
            metric_name!("FeedsSets", "Elements"),
            "The prefixes the set is loaded with",
            each(&|set| Some(count(set.filled.networks.len()))),
        ),
        Family::gauge(
            metric_name!("FeedsSets", "Addresses"),
            "The addresses the set holds",
            each(&|set| Some(networks::reach(&set.filled.networks))),
        ),
        Family::gauge(
            metric_name!("FeedsSets", "VersionTimestamp"),
            "When the version the set is loaded from was last confirmed by its publisher, or \
             made by the build, in seconds since 1970",
            each(&|set| set.version),
        ),
        Family::gauge(
            metric_name!("FeedsSets", "LoadedTimestamp"),
            "When the set was last loaded, in seconds since 1970",
            each(&|_| Some(now)),
        ),
        Family::text(
            metric_name!("FeedsSets", "Source"),
            "What the set is loaded from: a version believed, the image's floor, nothing, or \
             left unchanged",
            loaded
                .iter()
                .map(|set| (of(set), set.source.word().to_owned()))
                .collect(),
        ),
    ]
}

/// The most bytes of the record read: as the reader of any provider takes
/// ([`atomos_metrics::collecting::BYTES`]).
const RECORD: u64 = atomos_metrics::collecting::BYTES as u64;

/// `atomos-feeds metrics`: what the sets hold, as the settling put it
/// ([`crate::settling`]), answered over the connection systemd accepted at
/// the sets' socket and handed as `input` and `output`, by
/// `io.systemd.Metrics` ([`atomos_metrics::serving`]) -- nothing where the
/// sets were not loaded yet; a record that does not read said to
/// `journal`, and answered as an error. 0 -- also where the connection
/// carried what is no call or ended early, its reader's doing, said at
/// debug -- or 1 where its stream failed on the provider's own side
/// (CONTRIBUTING §6, [`atomos_journal::per_connection`]).
pub fn provided(
    context: &Context,
    (input, output): (&mut dyn BufRead, &mut dyn Write),
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let place = &context.metrics;
    let mut said = Vec::new();
    let mut families = || {
        let read = std::fs::File::open(place).and_then(|file| {
            let mut bytes = Vec::new();
            file.take(RECORD + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > RECORD {
                return Err(std::io::Error::other(format!(
                    "it is larger than {RECORD} bytes"
                )));
            }
            atomos_metrics::record::read(INTERFACE, &bytes)
                .map(|read| read.families)
                .map_err(std::io::Error::other)
        });
        match read {
            Ok(families) => Ok(families),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => {
                said.push(format!(
                    "what the sets hold, {}, does not read: {}",
                    place.display(),
                    atomos_error::said(&error)
                ));
                Err(error)
            }
        }
    };
    let served = atomos_metrics::serving::serve(input, output, "atomos-feeds", &mut families);
    // At debug: the reader asks every minute, and says once, at error, that
    // the replies are no reading; this line, beside it, says why.
    for line in said {
        say(journal, Priority::Debug, line);
    }
    match served {
        Ok(()) => 0,
        Err(error) => {
            let (priority, status) = atomos_journal::per_connection::ended(&error);
            say(
                journal,
                priority,
                format_args!(
                    "what the sets hold was not read to the end: {}",
                    atomos_error::said(&error)
                ),
            );
            status
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::rc::Rc;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;

    use super::{Loaded, MOST, Source, metrics};
    use crate::feed::Feed;
    use crate::kept::{self, Kept};
    use crate::networks::Network;
    use crate::program::{Context, run};
    use crate::sets::Filled;

    /// A state directory, the settings in it, the image's floor, where the
    /// transaction and the metrics go, and what the settling forgot.
    struct Loading {
        directory: tempfile::TempDir,
        forgotten: Rc<RefCell<Vec<Vec<Network>>>>,
        forgets: bool,
    }

    /// A record of the sets' families as lines of the test's -- the
    /// family's own name, its fields, its value -- one a metric, to look
    /// for; nothing where it does not read.
    fn in_lines(record: &[u8]) -> String {
        let Ok(read) = atomos_metrics::record::read(crate::program::INTERFACE, record) else {
            return String::new();
        };
        let mut text = String::new();
        for family in &read.families {
            let name = family
                .name()
                .as_str()
                .strip_prefix(crate::program::INTERFACE)
                .and_then(|rest| rest.strip_prefix('.'))
                .expect("under the sets' interface");
            let fields = |subject: &atomos_metrics::Subject| {
                subject
                    .labels
                    .iter()
                    .map(|(field, value)| format!("{}=\"{value}\"", field.as_str()))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            match family.points() {
                atomos_metrics::Points::Gauge(values) => {
                    for (subject, value) in values {
                        let value = value.integer().map_or_else(
                            || format!("{:?}", value.float().unwrap_or_default()),
                            |integer| integer.to_string(),
                        );
                        let _ = writeln!(text, "{name}{{{}}} {value}", fields(subject));
                    }
                }
                atomos_metrics::Points::Text(texts) => {
                    for (subject, value) in texts {
                        let _ = writeln!(text, "{name}{{{}}} {value}", fields(subject));
                    }
                }
                atomos_metrics::Points::Counter(_) | atomos_metrics::Points::Histogram(_) => {
                    panic!("only gauges and strings: {family:?}")
                }
            }
        }
        text
    }

    /// What a run did: its status, what it said, the transaction and the
    /// metrics pending, shown.
    struct Ran {
        status: u8,
        said: String,
        transaction: String,
        pending: String,
    }

    impl Loading {
        fn new(settings: &str) -> Self {
            let directory = tempfile::tempdir().expect("a directory");
            for made in ["state", "run", "floor"] {
                std::fs::create_dir(directory.path().join(made)).expect("made");
            }
            std::fs::write(directory.path().join("settings"), settings).expect("settings");
            Self {
                directory,
                forgotten: Rc::new(RefCell::new(Vec::new())),
                forgets: true,
            }
        }

        fn state(&self) -> PathBuf {
            self.directory.path().join("state")
        }

        fn floor(&self) -> PathBuf {
            self.directory.path().join("floor")
        }

        /// `list` kept as `feed`'s, fetched at `fetched` with `entries`.
        fn keep(&self, feed: Feed, list: &str, fetched: u64, entries: usize) {
            let known = Kept {
                fetched,
                since: fetched,
                entries,
                tag: None,
                modified: None,
                until: None,
                ends: Vec::new(),
            };
            std::fs::write(kept::kept_file(&self.state(), feed), known.to_string()).expect("kept");
            std::fs::write(kept::list_file(&self.state(), feed), list).expect("listed");
        }

        /// `table` as the image's floor, made at `made`.
        fn lay_floor(&self, table: &str, made: u64) {
            let mut packing =
                Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
            packing.write_all(table.as_bytes()).expect("packed");
            std::fs::write(
                kept::packed_file(&self.floor(), Feed::Countries),
                packing.finish().expect("packed"),
            )
            .expect("laid");
            let known = Kept {
                fetched: made,
                since: made,
                entries: 1,
                tag: None,
                modified: None,
                until: None,
                ends: Vec::new(),
            };
            std::fs::write(
                kept::kept_file(&self.floor(), Feed::Countries),
                known.to_string(),
            )
            .expect("laid");
        }

        fn context(&self, now: u64) -> Context {
            let forgotten = Rc::clone(&self.forgotten);
            let forgets = self.forgets;
            Context {
                settings: self.directory.path().join("settings"),
                directory: self.state(),
                requests: self.directory.path().join("requests"),
                credentials: None,
                transaction: self.directory.path().join("run/sets.nft"),
                metrics: self.directory.path().join("run/metrics"),
                floor: self.floor(),
                control: self.directory.path().join("control"),
                forgetting: Box::new(move |cover| {
                    forgotten.borrow_mut().push(cover.to_vec());
                    if forgets {
                        Ok(cover.len())
                    } else {
                        Err(std::io::Error::other("no tracker"))
                    }
                }),
                client: atomos_https::Client::new(atomos_http_agent::policy::FEEDS),
                now,
                url: Box::new(Feed::urls),
                resolving: Box::new(|_| Vec::new()),
                data: crate::data::run::Context::of_the_machine(now),
            }
        }

        fn ran(&self, asked: &str, now: u64) -> Ran {
            let mut journal = Vec::new();
            let status = run(
                [OsString::from("atomos-feeds"), OsString::from(asked)],
                &self.context(now),
                (&mut &b""[..], &mut std::io::sink()),
                &mut journal,
            );
            let read = |path: &str| {
                std::fs::read_to_string(self.directory.path().join(path)).unwrap_or_default()
            };
            Ran {
                status,
                said: String::from_utf8(journal).expect("text"),
                transaction: read("run/sets.nft"),
                pending: in_lines(
                    &std::fs::read(self.directory.path().join("run/metrics.pending"))
                        .unwrap_or_default(),
                ),
            }
        }

        fn run(&self, now: u64) -> Ran {
            self.ran("load", now)
        }
    }

    /// Verifies: REQ-FIREWALL-104, REQ-FIREWALL-109. Technique: partition. Oracle: specification.
    #[test]
    fn every_set_is_filled_from_what_is_kept_and_believed() {
        let loading = Loading::new(
            "feed feodo\nfeed drop\nfeed countries\nblocked feodo\nblocked drop\ncountries DE AT\n",
        );
        loading.keep(Feed::Feodo, "; Feodo\n50.16.16.211/32\n", 100, 1);
        loading.keep(
            Feed::Drop,
            "; DROP\n1.10.16.0/20\n1.10.16.0/24\n1.19.0.0/16\n",
            100,
            3,
        );
        loading.keep(
            Feed::Countries,
            "2.16.0.0,2.16.1.255,DE\n2.16.2.0,2.16.2.255,AT\n2.16.4.0,2.16.4.255,FR\n",
            100,
            3,
        );
        loading.lay_floor("2.16.0.0,2.16.1.255,DE\n2.16.2.0,2.16.3.255,AT\n", 50);
        let ran = loading.run(200);
        assert_eq!(ran.status, 0, "{}", ran.said);
        assert_eq!(
            ran.said,
            "<6>atomos-feeds: the firewall's sets, in networks: blocked.feodo 2, blocked.drop \
             3, countries.at.de 2\n"
        );
        assert_eq!(
            ran.transaction,
            "# Written by atomos-feeds load (decision 0092): every set, filled\n\
             # again in one transaction.\n\
             flush set inet atomos blocked.feodo\n\
             add element inet atomos blocked.feodo { 50.16.16.211/32, 192.0.2.1/32 }\n\
             flush set inet atomos blocked.drop\n\
             add element inet atomos blocked.drop { 1.10.16.0/20, 1.19.0.0/16, 192.0.2.4/32 }\n\
             flush set inet atomos countries.at.de\n\
             add element inet atomos countries.at.de { 2.16.0.0/23, 2.16.2.0/24 }\n"
        );
        assert!(
            ran.pending.contains("Elements{set=\"blocked.drop\"} 3\n"),
            "{}",
            ran.pending
        );
        assert!(
            ran.pending
                .contains("Source{set=\"countries.at.de\"} believed\n"),
            "{}",
            ran.pending
        );
    }

    /// Verifies: REQ-FIREWALL-105. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn an_address_the_machine_needs_is_taken_out_of_every_set() {
        // A resolver the settings name, and an address a name never
        // refused resolved to when the fetcher last asked.
        let loading = Loading::new(
            "feed drop\nblocked drop\nneeded 9.9.9.9 a resolver the machine asks upstream\n\
             needed 2001:db8::53 a resolver the machine asks upstream\npassed deb.debian.org\n",
        );
        std::fs::write(
            loading.state().join(kept::RESOLVED),
            "# Written by atomos-feeds fetch.\nneeded 1.10.16.5 an address of deb.debian.org\n",
        )
        .expect("resolved");
        loading.keep(Feed::Drop, "9.9.9.8/30\n1.10.16.4/30\n", 100, 2);
        let ran = loading.run(200);
        assert_eq!(ran.status, 0, "{}", ran.said);
        assert!(
            ran.said.starts_with(
                "<4>atomos-feeds: drop: its list holds 9.9.9.9, an address this machine needs, \
                 which the firewall never drops\n\
                 <4>atomos-feeds: drop: its list holds 1.10.16.5, an address"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction.contains(
                "add element inet atomos blocked.drop { 1.10.16.4/32, 1.10.16.6/31, 9.9.9.8/32, \
                 9.9.9.10/31, 192.0.2.4/32 }\n"
            ),
            "{}",
            ran.transaction
        );
        // What the fetcher kept that does not read is said, and the
        // settings' own are still taken out.
        std::fs::write(loading.state().join(kept::RESOLVED), "1.10.16.5\n").expect("garbled");
        let ran = loading.run(200);
        assert!(
            ran.said.contains(
                "what the names never refused resolve to does not read, and only the settings' \
                 addresses are kept out of the sets: line 1"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction.contains("1.10.16.4/30"),
            "{}",
            ran.transaction
        );
        std::fs::remove_file(loading.state().join(kept::RESOLVED)).expect("removed");
        std::fs::create_dir(loading.state().join(kept::RESOLVED)).expect("a directory");
        let ran = loading.run(200);
        assert!(
            ran.said
                .contains("what the names never refused resolve to cannot be read"),
            "{}",
            ran.said
        );
    }

    /// Verifies: REQ-FIREWALL-112, REQ-FIREWALL-117. Technique: partition, boundary.
    /// Oracle: specification (`notice` within 92 days, `warning` past them).
    #[test]
    fn a_feed_not_believed_drops_nothing_and_countries_fall_to_the_floor() {
        let loading = Loading::new(
            "feed feodo\nfeed drop\nfeed countries\nblocked feodo\nblocked drop\ncountries DE\n",
        );
        // Nothing kept of Feodo; DROP withdrawn; the countries past belief.
        loading.keep(Feed::Drop, "1.10.16.0/20\n", 100, 0);
        loading.keep(Feed::Countries, "2.16.0.0,2.16.1.255,DE\n", 0, 1);
        loading.lay_floor("2.17.0.0,2.17.0.255,DE\n2.18.0.0,2.18.0.255,FR\n", 500);
        let now = Feed::Countries.oldest() + 1;
        let ran = loading.run(now);
        assert_eq!(ran.status, 0, "{}", ran.said);
        assert!(
            ran.said.contains(
                "<3>atomos-feeds: feodo: no version of it is believed, and the firewall drops \
                 nothing by it\n"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.said.contains("<3>atomos-feeds: drop: no version"),
            "{}",
            ran.said
        );
        assert!(
            ran.said.contains(
                "<5>atomos-feeds: countries: no version fetched is believed, and the sets of \
                 countries are loaded from the database the image carries, made 91 days ago\n"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction.ends_with(
                "flush set inet atomos blocked.feodo\nflush set inet atomos blocked.drop\nflush \
                 set inet atomos countries.de\nadd element inet atomos countries.de { \
                 2.17.0.0/24 }\n"
            ),
            "{}",
            ran.transaction
        );
        assert!(
            ran.pending.contains("Source{set=\"countries.de\"} floor\n"),
            "{}",
            ran.pending
        );
        assert!(
            ran.pending.contains("Source{set=\"blocked.feodo\"} open\n"),
            "{}",
            ran.pending
        );
        // A floor older than a version is believed is still the floor, said
        // as a warning.
        let ran = loading.run(500 + Feed::Countries.oldest() + 86_400);
        assert!(
            ran.said.contains(
                "<4>atomos-feeds: countries: no version fetched is believed, and the sets of \
                 countries are loaded from the database the image carries, made 93 days ago, \
                 older than a version is believed: it is kept until one is fetched\n"
            ),
            "{}",
            ran.said
        );
    }

    /// Verifies: REQ-FIREWALL-117. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_floor_that_cannot_be_had_leaves_a_set_of_countries_as_it_is_and_says_so() {
        let loading = Loading::new("feed countries\ncountries DE\n");
        let opened = |ran: &Ran, why: &str| {
            assert!(
                ran.said.contains(&format!(
                    "<3>atomos-feeds: countries: the database the image carries {why}"
                )),
                "{}",
                ran.said
            );
            assert!(
                ran.said.contains(
                    "<3>atomos-feeds: countries.de: no database of countries can be loaded, and \
                     the set keeps what it holds: the floor the ruleset filled it with, or the \
                     version loaded last\n"
                ),
                "{}",
                ran.said
            );
            // Left out of the transaction, never opened: the ruleset filled
            // it from the floor, and a run before may have loaded it.
            assert!(
                !ran.transaction.contains("countries.de"),
                "{}",
                ran.transaction
            );
            assert!(
                !ran.transaction.contains("0.0.0.0/0"),
                "{}",
                ran.transaction
            );
        };
        opened(&loading.run(200), "is not there");
        std::fs::write(
            kept::kept_file(&loading.floor(), Feed::Countries),
            "nonsense",
        )
        .expect("written");
        opened(&loading.run(200), "cannot be read: ");
        loading.lay_floor("2.17.0.0,2.17.0.255,DE\n", 100);
        std::fs::write(
            kept::packed_file(&loading.floor(), Feed::Countries),
            "not packed",
        )
        .expect("written");
        opened(&loading.run(200), "does not unpack: ");
        std::fs::remove_file(kept::packed_file(&loading.floor(), Feed::Countries))
            .expect("removed");
        opened(&loading.run(200), "cannot be read: ");
        loading.lay_floor("nonsense\n", 100);
        opened(&loading.run(200), "does not read: line 1");
        // The monitoring is told it was left unchanged, and nothing of what
        // it holds, which this run did not load.
        let pending = loading.run(200).pending;
        assert!(
            pending.contains("Source{set=\"countries.de\"} unchanged\n"),
            "{pending}"
        );
        assert!(
            !pending.contains("Elements{set=\"countries.de\"}"),
            "{pending}"
        );
    }

    /// Verifies: REQ-FIREWALL-106, REQ-FIREWALL-112. Technique: partition, boundary.
    /// Oracle: specification (DROP's most of 10,000 entries).
    #[test]
    fn a_list_that_does_not_read_or_floods_is_not_loaded() {
        let loading = Loading::new(
            "feed feodo\nfeed drop\nfeed countries\nblocked feodo\nblocked drop\ncountries DE\n",
        );
        loading.keep(Feed::Feodo, "10.0.0.0/8\n", 100, 1);
        let flood = (0..=Feed::Drop.most())
            .map(|n| {
                format!(
                    "{}/32\n",
                    std::net::Ipv4Addr::from(0x0100_0000 + u32::try_from(n).expect("small"))
                )
            })
            .collect::<Vec<String>>()
            .concat();
        loading.keep(Feed::Drop, &flood, 100, 1);
        loading.keep(Feed::Countries, "nonsense\n", 100, 1);
        loading.lay_floor("2.17.0.0,2.17.0.255,DE\n", 100);
        let ran = loading.run(200);
        assert_eq!(ran.status, 0, "{}", ran.said);
        assert!(
            ran.said.contains(
                "feodo: its list does not read: line 1, \"10.0.0.0/8\", is no network of the \
                 internet's"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.said.contains(
                "drop: its list is refused: 10001 entries, more than the 10000 it ever lists, \
                 and the firewall drops nothing by it"
            ),
            "{}",
            ran.said
        );
        // A table kept that does not read is no table: the floor holds.
        assert!(
            ran.said
                .contains("<3>atomos-feeds: countries: the version kept does not read: line 1"),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction.contains("countries.de { 2.17.0.0/24 }"),
            "{}",
            ran.transaction
        );
        std::fs::write(
            kept::kept_file(&loading.state(), Feed::Countries),
            "nonsense",
        )
        .expect("written");
        let ran = loading.run(200);
        assert!(
            ran.said
                .contains("countries: what is kept of it does not read: "),
            "{}",
            ran.said
        );
    }

    /// Verifies: REQ-FIREWALL-106. Technique: boundary, partition, fault-injection.
    /// Oracle: specification (DROP's most of 83,886,080 addresses; one address an entry of
    /// Feodo Tracker's).
    #[test]
    fn a_list_past_its_feed_s_bounds_is_refused_by_the_loader_too() {
        let loading = Loading::new(
            "feed feodo\nfeed drop\nblocked feodo\nblocked drop\npassed deb.debian.org\n",
        );
        // Six /8s, which the fetcher never keeps, kept by a fetcher
        // subverted: more than DROP ever holds.
        loading.keep(
            Feed::Drop,
            "1.0.0.0/8\n2.0.0.0/8\n3.0.0.0/8\n4.0.0.0/8\n5.0.0.0/8\n6.0.0.0/8\n",
            100,
            6,
        );
        // A network where Feodo Tracker lists addresses alone.
        loading.keep(Feed::Feodo, "50.16.16.211/32\n50.16.16.0/31\n", 100, 2);
        let ran = loading.run(200);
        assert_eq!(ran.status, 0, "{}", ran.said);
        assert!(
            ran.said.contains(
                "<3>atomos-feeds: drop: its list is refused: 100663296 addresses, more than the \
                 83886080 it ever holds, and the firewall drops nothing by it\n"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.said.contains(
                "<3>atomos-feeds: feodo: its list holds 50.16.16.0/31, and every entry of abuse.ch \
                 Feodo Tracker is one address, and the firewall drops nothing by it\n"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction.ends_with(
                "flush set inet atomos blocked.feodo\nflush set inet atomos blocked.drop\n"
            ),
            "{}",
            ran.transaction
        );
        // Five /8s are the most: loaded, as the fetcher could have kept them
        // after widening day by day.
        loading.keep(
            Feed::Drop,
            "1.0.0.0/8\n2.0.0.0/8\n3.0.0.0/8\n4.0.0.0/8\n5.0.0.0/8\n",
            100,
            5,
        );
        let ran = loading.run(200);
        assert!(
            ran.transaction.contains(
                "add element inet atomos blocked.drop { 1.0.0.0/8, 2.0.0.0/7, 4.0.0.0/7, \
                 192.0.2.4/32 }\n"
            ),
            "{}",
            ran.transaction
        );
        // A list that cannot be read is said.
        std::fs::remove_file(kept::list_file(&loading.state(), Feed::Drop)).expect("removed");
        std::fs::create_dir(kept::list_file(&loading.state(), Feed::Drop)).expect("in the way");
        let ran = loading.run(200);
        assert!(
            ran.said
                .contains("<3>atomos-feeds: drop: its list cannot be read: "),
            "{}",
            ran.said
        );
    }

    /// Verifies: REQ-FIREWALL-105. Technique: boundary.
    /// Oracle: specification (at most 32 addresses for each name never refused).
    #[test]
    fn what_the_names_never_refused_resolve_to_is_bounded_by_how_many_they_are() {
        let loading = Loading::new("feed drop\nblocked drop\npassed deb.debian.org\n");
        loading.keep(Feed::Drop, "1.10.16.0/20\n", 100, 1);
        let resolved = |count: u32| {
            (0..count)
                .map(|n| {
                    format!(
                        "needed {} an address of deb.debian.org\n",
                        std::net::Ipv4Addr::from(0x010a_1000 + 2 * n)
                    )
                })
                .collect::<Vec<String>>()
                .concat()
        };
        // 32 for the one name: each a hole in the list.
        std::fs::write(loading.state().join(kept::RESOLVED), resolved(32)).expect("resolved");
        let ran = loading.run(200);
        assert!(
            !ran.transaction.contains("1.10.16.0/20") && !ran.transaction.contains("1.10.16.0/32"),
            "{}",
            ran.transaction
        );
        // A 33rd is more than one name may resolve to: the file is not
        // believed, and the list loaded whole.
        std::fs::write(loading.state().join(kept::RESOLVED), resolved(33)).expect("resolved");
        let ran = loading.run(200);
        assert!(
            ran.said.contains(
                "what the names never refused resolve to does not read, and only the settings' \
                 addresses are kept out of the sets: line 33 of the feeds' settings, \
                 \"needed 1.10.16.64 an address of deb.debian.org\", is more addresses than the \
                 names never refused may resolve to\n"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction.contains("{ 1.10.16.0/20, 192.0.2.4/32 }"),
            "{}",
            ran.transaction
        );
        // A file heavier than those lines could be is never read whole.
        std::fs::write(
            loading.state().join(kept::RESOLVED),
            format!("# {}\n", "x".repeat(34 * 512)),
        )
        .expect("resolved");
        let ran = loading.run(200);
        assert!(
            ran.said.contains(
                "what the names never refused resolve to cannot be read, and only the settings' \
                 addresses are kept out of the sets: it weighs more than 17408 bytes"
            ),
            "{}",
            ran.said
        );
    }

    /// Verifies: REQ-FIREWALL-108. Technique: boundary.
    /// Oracle: specification (a set of at most 2^18 prefixes).
    #[test]
    fn a_set_the_needed_addresses_split_past_the_most_prefixes_is_not_loaded() {
        // 8,193 names never refused, each of which may resolve to 32: the
        // fetcher kept 2^18 + 1 of them, every other address of 1.0.0.0/8.
        let names = (0..8_193)
            .map(|n| format!("passed n{n}.example.net\n"))
            .collect::<Vec<String>>()
            .concat();
        let loading = Loading::new(&format!("feed drop\nblocked drop\n{names}"));
        loading.keep(Feed::Drop, "1.0.0.0/8\n", 100, 1);
        let resolved = (0..=u32::try_from(MOST).expect("small"))
            .map(|n| {
                format!(
                    "needed {} a\n",
                    std::net::Ipv4Addr::from(0x0100_0001 + 2 * n)
                )
            })
            .collect::<Vec<String>>()
            .concat();
        std::fs::write(loading.state().join(kept::RESOLVED), resolved).expect("resolved");
        let ran = loading.run(200);
        // The 2^18 + 1 single addresses between the holes, the 22 prefixes
        // of the rest of the /8 after the last, and the canary.
        assert!(
            ran.said.contains(&format!(
                "<3>atomos-feeds: drop: the addresses this machine needs split its list into {} \
                 prefixes, more than the {MOST} a set is loaded with, and the firewall drops \
                 nothing by it\n",
                MOST + 1 + 22 + 1
            )),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction
                .ends_with("flush set inet atomos blocked.drop\n"),
            "{}",
            ran.transaction
        );
    }

    /// Verifies: REQ-FIREWALL-106, REQ-FIREWALL-118. Technique: partition, boundary.
    /// Oracle: specification (a quarter lost, twice held, twice a /16's at least).
    #[test]
    fn a_version_of_countries_that_moved_against_the_floor_is_not_loaded() {
        let loading = Loading::new("feed countries\ncountries DE\ncountries AT\n");
        loading.lay_floor("2.16.0.0,2.16.7.255,DE\n2.17.0.0,2.17.0.255,AT\n", 50);
        // Germany shrank by more than a quarter, and Austria opened to a /8,
        // in what a fetcher subverted kept.
        loading.keep(
            Feed::Countries,
            "2.16.0.0,2.16.4.255,DE\n3.0.0.0,3.255.255.255,AT\n",
            100,
            2,
        );
        let ran = loading.run(200);
        assert_eq!(ran.status, 0, "{}", ran.said);
        assert!(
            ran.said.contains(
                "<3>atomos-feeds: countries.de: against the database the image carries, the \
                 version believed is refused: the networks of countries.de would hold 1280 \
                 addresses where they hold 2048: more than a quarter gone at once\n\
                 <3>atomos-feeds: countries.de: loaded from the database the image carries\n"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.said.contains(
                "<3>atomos-feeds: countries.at: against the database the image carries, the \
                 version believed is refused: the networks of countries.at would hold 16777216 \
                 addresses where they hold 256: more than the 131072 they may open to at once\n"
            ),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction.contains(
                "add element inet atomos countries.de { 2.16.0.0/21 }\n\
                 flush set inet atomos countries.at\n\
                 add element inet atomos countries.at { 2.17.0.0/24 }\n"
            ),
            "{}",
            ran.transaction
        );
        assert!(
            ran.pending.contains("Source{set=\"countries.at\"} floor\n"),
            "{}",
            ran.pending
        );
        // Within its bounds against the floor, the version believed is.
        loading.keep(
            Feed::Countries,
            "2.16.0.0,2.16.5.255,DE\n2.17.0.0,2.17.1.255,AT\n",
            100,
            2,
        );
        let ran = loading.run(200);
        assert!(
            ran.transaction.contains(
                "countries.de { 2.16.0.0/22, 2.16.4.0/23 }\nflush set inet atomos \
                 countries.at\nadd element inet atomos countries.at { 2.17.0.0/23 }\n"
            ),
            "{}",
            ran.transaction
        );
        // With no floor to measure it against, it is loaded, and that said.
        std::fs::remove_file(kept::packed_file(&loading.floor(), Feed::Countries))
            .expect("removed");
        let ran = loading.run(200);
        assert!(
            ran.said.contains(
                "<3>atomos-feeds: countries: the database the image carries cannot be read: "
            ) && ran
                .said
                .contains(", and the version believed is measured against nothing\n"),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction.contains("countries.at { 2.17.0.0/23 }"),
            "{}",
            ran.transaction
        );
    }

    /// Verifies: REQ-FIREWALL-106. Technique: boundary. Oracle: specification.
    #[test]
    fn a_table_of_countries_past_its_bound_is_not_believed() {
        let loading = Loading::new("feed countries\ncountries DE\n");
        let table = (0..=Feed::Countries.most())
            .map(|n| {
                let first =
                    std::net::Ipv4Addr::from(0x0100_0000 + 2 * u32::try_from(n).expect("small"));
                format!("{first},{first},DE\n")
            })
            .collect::<Vec<String>>()
            .concat();
        loading.keep(Feed::Countries, &table, 100, 1);
        let ran = loading.run(200);
        assert!(
            ran.said.contains(
                "countries: the version kept holds 2000001 ranges, more than the 2000000 it ever \
                 has"
            ),
            "{}",
            ran.said
        );
    }

    /// A table of `count` single addresses of `country`, apart: as many
    /// prefixes as ranges.
    fn scattered(count: usize, country: &str) -> String {
        (0..count)
            .map(|n| {
                let first =
                    std::net::Ipv4Addr::from(0x0100_0000 + 2 * u32::try_from(n).expect("small"));
                format!("{first},{first},{country}\n")
            })
            .collect::<Vec<String>>()
            .concat()
    }

    /// Verifies: REQ-FIREWALL-108, REQ-FIREWALL-117. Technique: boundary, partition.
    /// Oracle: specification (a set of at most 2^18 prefixes).
    #[test]
    fn a_set_past_the_most_prefixes_is_never_loaded() {
        let loading = Loading::new("feed countries\ncountries DE\ncountries FR\n");
        // DE past the most in the version kept, and in the floor; FR within.
        let wide = format!("{}9.0.0.0,9.0.0.255,FR\n", scattered(MOST + 1, "DE"));
        loading.keep(Feed::Countries, &wide, 100, 1);
        loading.lay_floor(&wide, 50);
        let ran = loading.run(200);
        assert!(
            ran.said.contains(&format!(
                "countries.de: the database locates {} prefixes in them, more than the {MOST} a \
                 set is loaded with",
                MOST + 1
            )),
            "{}",
            ran.said
        );
        assert!(
            !ran.transaction.contains("countries.de"),
            "{}",
            ran.transaction
        );
        assert!(
            ran.transaction
                .contains("add element inet atomos countries.fr { 9.0.0.0/24 }\n"),
            "{}",
            ran.transaction
        );
        // Where the floor holds the set within the most, it is loaded from it.
        loading.lay_floor("2.17.0.0,2.17.0.255,DE\n9.0.0.0,9.0.0.255,FR\n", 50);
        let ran = loading.run(200);
        assert!(
            ran.said
                .contains("countries.de: loaded from the database the image carries"),
            "{}",
            ran.said
        );
        assert!(
            ran.transaction
                .contains("add element inet atomos countries.de { 2.17.0.0/24 }\n"),
            "{}",
            ran.transaction
        );
        // No version believed, and the floor past the most -- which the
        // build refuses: left as the ruleset filled it, said.
        let wide = format!("{}9.0.0.0,9.0.0.255,FR\n", scattered(MOST + 1, "DE"));
        loading.lay_floor(&wide, 50);
        let ran = loading.run(200 + Feed::Countries.oldest());
        assert!(
            ran.said.contains(&format!(
                "<3>atomos-feeds: countries.de: the database locates {} prefixes in them, more \
                 than the {MOST} a set is loaded with\n\
                 <3>atomos-feeds: countries.de: no database of countries can be loaded",
                MOST + 1
            )),
            "{}",
            ran.said
        );
        assert!(
            !ran.transaction.contains("countries.de"),
            "{}",
            ran.transaction
        );
    }

    /// Verifies: REQ-FIREWALL-120. Technique: partition. Oracle: specification.
    #[test]
    fn what_a_set_holds_is_said_as_the_monitoring_reads_it() {
        let loaded = [
            Loaded {
                filled: Filled {
                    set: "blocked.drop".to_owned(),
                    networks: crate::networks::cover([(
                        std::net::Ipv4Addr::new(1, 10, 16, 0),
                        std::net::Ipv4Addr::new(1, 10, 31, 255),
                    )]),
                },
                source: Source::Believed,
                version: Some(100),
            },
            Loaded {
                filled: Filled {
                    set: "blocked.feodo".to_owned(),
                    networks: Vec::new(),
                },
                source: Source::Open,
                version: None,
            },
            Loaded {
                filled: Filled {
                    set: "countries.de".to_owned(),
                    networks: Vec::new(),
                },
                source: Source::Unchanged,
                version: None,
            },
        ];
        let families = metrics(&loaded, 200);
        let record = atomos_metrics::record::written(&families);
        assert_eq!(
            in_lines(&record),
            "Elements{set=\"blocked.drop\"} 1\n\
             Elements{set=\"blocked.feodo\"} 0\n\
             Addresses{set=\"blocked.drop\"} 4096\n\
             Addresses{set=\"blocked.feodo\"} 0\n\
             VersionTimestamp{set=\"blocked.drop\"} 100\n\
             LoadedTimestamp{set=\"blocked.drop\"} 200\n\
             LoadedTimestamp{set=\"blocked.feodo\"} 200\n\
             Source{set=\"blocked.drop\"} believed\n\
             Source{set=\"blocked.feodo\"} open\n\
             Source{set=\"countries.de\"} unchanged\n"
        );
        // The one reader atomos-node reads every provider with reads it
        // back as written, and every family says what it is.
        assert_eq!(
            atomos_metrics::record::read(crate::program::INTERFACE, &record)
                .map(|read| read.families)
                .ok(),
            Some(families.clone())
        );
        for family in &families {
            assert_ne!(family.description(), "", "{family:?}");
        }
    }

    #[test]
    fn a_transaction_or_metrics_that_cannot_be_written_is_an_error() {
        let loading = Loading::new("feed drop\nblocked drop\n");
        std::fs::remove_dir(loading.directory.path().join("run")).expect("removed");
        let ran = loading.run(0);
        assert_eq!(ran.status, 2);
        assert!(
            ran.said
                .contains("<3>atomos-feeds: the firewall's sets could not be written to "),
            "{}",
            ran.said
        );
        std::fs::create_dir(loading.directory.path().join("run")).expect("made");
        // A directory under the name itself: the replacement's file is
        // written unnamed and cannot be moved over it.
        std::fs::create_dir(loading.directory.path().join("run/metrics.pending"))
            .expect("in the way");
        let ran = loading.run(0);
        assert_eq!(ran.status, 2);
        assert!(ran.said.contains("metrics.pending: "), "{}", ran.said);
    }

    /// Verifies: REQ-FIREWALL-103, REQ-FIREWALL-120. Technique: scenario, fault-injection.
    /// Oracle: specification.
    #[test]
    fn once_committed_the_connections_to_the_sets_are_forgotten_and_the_metrics_published() {
        let mut loading = Loading::new(
            "feed drop\nfeed countries\nblocked drop\ncountries DE\nneeded 1.10.16.5 a clock\n",
        );
        loading.keep(Feed::Drop, "1.10.16.4/30\n", 100, 1);
        loading.lay_floor("2.17.0.0,2.17.0.255,DE\n", 50);
        assert_eq!(loading.run(200).status, 0);
        let ran = loading.ran("settle", 210);
        assert_eq!(ran.status, 0, "{}", ran.said);
        assert_eq!(
            ran.said,
            "<6>atomos-feeds: 3 connections tracked to or from a network the sets hold \
             forgotten\n"
        );
        // The feeds' networks alone, the needed taken out, the canary in.
        let said: Vec<String> = loading.forgotten.borrow()[0]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(said, ["1.10.16.4/32", "1.10.16.6/31", "192.0.2.4/32"]);
        let published = in_lines(
            &std::fs::read(loading.directory.path().join("run/metrics")).expect("published"),
        );
        assert!(published.contains("set=\"countries.de\""), "{published}");
        // Answered over a connection as the sets' provider, by the one
        // reader atomos-node reads every provider with.
        let calls = reading();
        let (mut answers, mut journal) = (Vec::new(), Vec::new());
        let context = loading.context(230);
        assert_eq!(
            super::provided(&context, (&mut &calls[..], &mut answers), &mut journal),
            0
        );
        assert_eq!(in_lines(&answers), published);
        assert_eq!(journal, Vec::<u8>::new());
        assert!(
            !loading
                .directory
                .path()
                .join("run/metrics.pending")
                .exists()
        );
        // Nothing pending to publish: an error, the status 2.
        let ran = loading.ran("settle", 220);
        assert_eq!(ran.status, 2);
        assert!(
            ran.said
                .contains("what the sets hold could not be put in place for the monitoring at "),
            "{}",
            ran.said
        );
        // A tracker that cannot be told is said, and the run goes on.
        loading.forgets = false;
        assert_eq!(loading.run(230).status, 0);
        let ran = loading.ran("settle", 240);
        assert_eq!(ran.status, 0, "{}", ran.said);
        assert!(
            ran.said.contains(
                "<3>atomos-feeds: the connections tracked to or from a network the sets hold \
                 could not be forgotten, and those made before the lists named it go on: no \
                 tracker\n"
            ),
            "{}",
            ran.said
        );
    }

    /// Error guessing on the sets' record as their provider answers it:
    /// none kept yet, no families; one past a reading's bound, or one that
    /// is no record, said at debug and answered as `io.systemd.System`; a
    /// connection that carries what is no call, its reader's doing, said at
    /// debug, 0; a stream that fails on the provider's side said at error,
    /// 1 (CONTRIBUTING §6). `metrics` is the program's command for it, and
    /// needs no settings.
    #[test]
    fn a_sets_record_that_does_not_read_is_said_and_answered_as_an_error() {
        let loading = Loading::new("");
        let calls = reading();
        let asked = |input: &[u8]| {
            let (mut answers, mut journal) = (Vec::new(), Vec::new());
            let status = super::provided(
                &loading.context(1),
                (&mut &input[..], &mut answers),
                &mut journal,
            );
            (
                status,
                String::from_utf8(answers).expect("text"),
                String::from_utf8(journal).expect("text"),
            )
        };
        let (status, answers, journal) = asked(&calls);
        assert_eq!((status, journal.as_str()), (0, ""));
        assert!(
            answers.contains(atomos_metrics::wire::NO_SUCH_METRIC),
            "{answers}"
        );
        let record = loading.directory.path().join("run/metrics");
        for (kept, why) in [
            (
                vec![b' '; usize::try_from(super::RECORD).expect("a size") + 1],
                format!("it is larger than {} bytes", super::RECORD),
            ),
            (
                b"no record".to_vec(),
                "it ends before its last reply, or holds more past it".to_owned(),
            ),
        ] {
            std::fs::write(&record, kept).expect("written");
            let (status, answers, journal) = asked(&calls);
            assert_eq!(status, 0, "{journal}");
            assert!(
                answers.contains(atomos_metrics::serving::SYSTEM),
                "{answers}"
            );
            assert!(
                journal.starts_with(&format!(
                    "<7>atomos-feeds: what the sets hold, {}, does not read: {why}",
                    record.display()
                )),
                "{journal}"
            );
            assert_eq!(journal.lines().count(), 1, "{journal}");
        }
        let (status, _, journal) = asked(b"no call");
        assert_eq!(status, 0);
        assert!(
            journal.starts_with("<7>atomos-feeds: what the sets hold was not read to the end: "),
            "{journal}"
        );
        // The record taken away, so that nothing else is said.
        std::fs::remove_file(&record).expect("removed");
        // A descriptor the provider cannot write to, opened only to read:
        // its own fault, at error, 1.
        let mut unwritable = std::fs::File::open("/dev/null").expect("opened");
        let mut journal = Vec::new();
        let status = super::provided(
            &loading.context(1),
            (&mut &calls[..], &mut unwritable),
            &mut journal,
        );
        let journal = String::from_utf8(journal).expect("text");
        assert_eq!(status, 1, "{journal}");
        assert!(
            journal.starts_with("<3>atomos-feeds: what the sets hold was not read to the end: "),
            "{journal}"
        );
        // The program's command: no settings read, no call, nothing said.
        let ran = loading.ran("metrics", 2);
        assert_eq!((ran.status, ran.said.as_str()), (0, ""));
    }

    /// A reading's two calls, as `atomos-node` asks them.
    fn reading() -> Vec<u8> {
        let mut calls = Vec::new();
        for method in [atomos_metrics::wire::DESCRIBE, atomos_metrics::wire::LIST] {
            let mut call = atomos_varlink::message::Call::new(method, atomos_json::Map::new());
            call.more = true;
            calls.extend(call.json());
            calls.push(0);
        }
        calls
    }

    /// Requirement: CONTRIBUTING §6, a peer's fault never fails the
    /// instance of its connection. Technique: the provider over a real
    /// connection whose reader asked and hung up before the answer, and
    /// one whose reader hung up in the middle of a call, each as the kernel
    /// fails it. Oracle: the reader's doing said at debug with its reason,
    /// 0.
    #[test]
    fn a_reader_that_hung_up_ends_the_provider_well_said_at_debug() {
        // No record kept, so that nothing else is said.
        let loading = Loading::new("");
        let calls = reading();
        for (sent, why) in [
            (
                &calls[..],
                "the connection failed: Broken pipe (os error 32)",
            ),
            (
                &calls[..calls.len() / 2],
                "the connection failed: unexpected end of file",
            ),
        ] {
            let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
            std::io::Write::write_all(&mut theirs, sent).expect("sent");
            drop(theirs);
            let mut input = std::io::BufReader::new(ours.try_clone().expect("cloned"));
            let mut journal = Vec::new();
            let status =
                super::provided(&loading.context(1), (&mut input, &mut &ours), &mut journal);
            let journal = String::from_utf8(journal).expect("text");
            assert_eq!(
                (status, journal),
                (
                    0,
                    format!("<7>atomos-feeds: what the sets hold was not read to the end: {why}\n")
                )
            );
        }
    }
}
