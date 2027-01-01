// SPDX-License-Identifier: Apache-2.0

//! One machine of a project assembled while another machine's file is
//! refused (archreview-r82 R82-12, R89-5, the coordinator's ruling of
//! 2026-12-27): a command about one machine is judged by the facts that
//! machine is told of the others, never refused for another machine's
//! fault.
//!
//! What a machine is told of the others is said fact by fact, each by the
//! rule that tells it ([`Fact`]): the machines on a network it provides and
//! the provider of one it is on (`introduce`), its address derived
//! from its name among the hosts the others hold
//! (`network_plan`), the clocks every machine trusts, its
//! cluster's members, a link's far end, its site's backup hub and the
//! machines a hub pulls, and where the plane would stand better. A machine
//! is told such a fact of another where that one's file says what the fact
//! is made of -- the networks it is on, its role and address there, its
//! pools -- or, where its file is refused and that part of it does not
//! read either, where it may ([`Facing`]).
//!
//! [`assemble_one`] assembles the asked machine from the project and the
//! files that are not refused, each refused one's refusal kept to be said;
//! one the asked machine is told a fact of stops it, naming the fact
//! ([`Told`]). A fact told on through a third machine -- a neighbour's
//! address or openings, which follow from its own backups, links and
//! cluster -- is the asked machine's too.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Deserialize;

use super::assemble::{Apart, assemble_without, whole};
use super::{Attachment, Entry, ImageFile, Instances, Project, network_plan};
use crate::error::Error;
use crate::schema::storage::{Holds, Pool};
use crate::substitution::Scope;

/// A fact one machine of a project is told of another, by the rule that
/// tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    /// The machines on a network it provides -- each one's name, address
    /// and what it opens there (`introduce`, Q-492).
    OnItsNetwork {
        /// The network's name.
        network: String,
    },
    /// The provider of a network it is on: its resolver, its clock, its way
    /// out and whether it keeps its clients apart (`introduce`).
    ProvidedBy {
        /// The network's name.
        network: String,
    },
    /// Its address on a network, derived from its name among the hosts the
    /// others on it hold (`network_plan`).
    AddressFromItsName {
        /// The network's name.
        network: String,
    },
    /// The clocks the project's internal CA certifies, which every machine
    /// of it trusts (Q-263).
    Clocks,
    /// The members of its site's cluster, and each one's address (decision
    /// 0148).
    Cluster {
        /// The site's name.
        site: String,
    },
    /// The far end of a link of the project's (Q-274).
    Link {
        /// The link's name.
        link: String,
    },
    /// Its site's backup hub, which pulls it (Q-454).
    BackupHub,
    /// The machines of its site it pulls the backups of, as their hub
    /// (Q-454).
    BackupSources,
    /// Where the project's management plane, which it runs on the
    /// perimeter, would stand better (Q-511).
    Plane,
    /// An allowance of the project's that names the machine: what the
    /// project lets through, which a resolver of the machine's must hold
    /// (decision 0089), and which the project's check reads of its file.
    Allowance {
        /// The name the allowance lets through.
        name: String,
    },
}

impl fmt::Display for Fact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OnItsNetwork { network } => write!(
                f,
                "the machines on the network {network:?} it provides -- their names, addresses \
                 and openings there"
            ),
            Self::ProvidedBy { network } => write!(
                f,
                "the provider of the network {network:?} it is on -- its resolver, clock and \
                 way out"
            ),
            Self::AddressFromItsName { network } => write!(
                f,
                "its address on the network {network:?}, derived from its name among the hosts \
                 the machines there hold"
            ),
            Self::Clocks => f.write_str("the clocks the project's internal CA certifies"),
            Self::Cluster { site } => {
                write!(f, "the members of the cluster of the site {site:?}")
            }
            Self::Link { link } => write!(f, "the far end of the link {link:?}"),
            Self::BackupHub => f.write_str("its site's backup hub"),
            Self::BackupSources => f.write_str("the machines it pulls the backups of"),
            Self::Plane => f.write_str("where the management plane would stand better"),
            Self::Allowance { name } => write!(
                f,
                "the allowance of {name:?}, held on the resolver of a machine it names"
            ),
        }
    }
}

/// What a machine's file says that the project's other machines are told
/// of: the networks it is on, with its role and address on each, and its
/// pools. Read with the file; read on its own ([`facing`]) where the file
/// as a whole is refused, so that a refusal elsewhere in it does not hide
/// what it tells the others.
#[derive(Debug, Default, Deserialize)]
pub struct Facing {
    /// The project's networks the machine is on.
    #[serde(default)]
    pub networks: Vec<Attachment>,
    /// Its pools: which of them holds its site's backups.
    #[serde(default)]
    pub pools: Vec<Pool>,
    /// The names of the variables the file uses -- its own and its
    /// project's -- for the check that each of the project's is used.
    #[serde(skip)]
    pub used: BTreeSet<String>,
}

/// What a machine's file says that the others are told of, as
/// [`assemble_one`] reads it: from the file read, or from what of it is
/// read on its own.
#[derive(Debug, Clone, Copy)]
pub struct Seen<'f> {
    /// The project's networks it is on.
    pub networks: &'f [Attachment],
    /// Its pools.
    pub pools: &'f [Pool],
    /// The variables it uses.
    pub used: &'f BTreeSet<String>,
}

impl<'f> From<&'f ImageFile> for Seen<'f> {
    fn from(file: &'f ImageFile) -> Self {
        Self {
            networks: &file.networks,
            pools: &file.pools,
            used: &file.used,
        }
    }
}

impl<'f> From<&'f Facing> for Seen<'f> {
    fn from(facing: &'f Facing) -> Self {
        Self {
            networks: &facing.networks,
            pools: &facing.pools,
            used: &facing.used,
        }
    }
}

/// What a refused machine's file tells the others, read on its own: the
/// networks and the pools of the file at `path`, `source`, each `${name}`
/// the value `scope` gives -- whatever any other part of it says.
///
/// # Errors
///
/// What reading those parts refuses -- the text is no YAML, a value of
/// theirs does not read, a `${name}` anywhere in it is refused -- and a key
/// of the file's own the reader takes for `networks` or `pools`, misspelt:
/// what the file tells the others is then unknown, and read as nothing
/// would hide it.
pub fn facing(path: &str, source: &str, scope: &Scope<'_>) -> Result<Facing, Error> {
    let (mut facing, used): (Facing, _) = crate::substitution::read(path, source, scope)?;
    if let Some(misspelt) = misspelt_facing_key(source) {
        return Err(crate::substitution::unreadable(path, &misspelt));
    }
    crate::schema::storage::lay_out_holds(source, &mut facing.pools);
    facing.used = used;
    Ok(facing)
}

/// The reader's refusal of a key of the file's own that it takes for
/// `networks` or `pools` -- by the near match its message suggests
/// ([`crate::meant`]) -- where the file has one.
fn misspelt_facing_key(source: &str) -> Option<atomos_yaml::Error> {
    let document = atomos_yaml::document::Document::read(source).ok()?;
    let refusals = document.read_every::<ImageFile>().err()?;
    refusals.iter().find_map(|refusal| {
        let own = !refusal.field().contains('.');
        let meant = crate::meant(refusal);
        (own && meant.iter().any(|key| ["networks", "pools"].contains(key)))
            .then(|| refusal.clone())
    })
}

/// Each machine of a project by its entry, with what its file tells the
/// others where that is known: none where its file is refused and what it
/// tells the others does not read either.
pub type Views<'v, 'f> = [(&'v Entry, Option<Seen<'f>>)];

/// Whether the machine whose file says `seen` is, or may be, on `network`.
fn on(seen: Option<Seen<'_>>, network: &str) -> bool {
    seen.is_none_or(|seen| seen.networks.iter().any(|on| on.network.value == network))
}

/// Whether the machine whose file says `seen` provides, or may provide,
/// `network`.
fn provides(seen: Option<Seen<'_>>, network: &str) -> bool {
    seen.is_none_or(|seen| {
        seen.networks
            .iter()
            .any(|on| on.network.value == network && on.provides())
    })
}

/// Whether the machine whose file says `seen` provides, or may provide, a
/// network.
fn provides_any(seen: Option<Seen<'_>>) -> bool {
    seen.is_none_or(|seen| seen.networks.iter().any(Attachment::provides))
}

/// Whether the machine whose file says `seen` has, or may have, a pool.
fn has_pools(seen: Option<Seen<'_>>) -> bool {
    seen.is_none_or(|seen| !seen.pools.is_empty())
}

/// Whether the machine whose file says `seen` holds, or may hold, its
/// site's backups.
fn holds_backups(seen: Option<Seen<'_>>) -> bool {
    seen.is_none_or(|seen| seen.pools.iter().any(|pool| pool.holds(Holds::Backups)))
}

/// Whether `entry` is one machine: not a class.
fn single(entry: &Entry) -> bool {
    entry.instances.value != Instances::Many
}

/// Every fact the machine `views[asked]` is told of the machine
/// `views[of]` -- or, where either's file is not seen, may be told -- in
/// the order of the rules that tell them, each fact once.
///
/// # Errors
///
/// A machine's site the project does not have, or a machine at no site in
/// a project of several ([`Project::site_of`]).
pub fn told(
    project: &Project,
    project_path: &str,
    views: &Views<'_, '_>,
    (asked, of): (usize, usize),
) -> Result<Vec<Fact>, Error> {
    let (entry, seen) = views[asked];
    let (other, theirs) = views[of];
    let mut facts = Vec::new();
    // The two members of a pair are of one file: neither's is refused
    // where the other's is not.
    let pair = |entry: &Entry| entry.pair.as_ref().map(|member| member.pair.value.clone());
    if asked == of || (pair(entry).is_some() && pair(entry) == pair(other)) {
        return Ok(facts);
    }
    for network in &project.networks {
        let network = network.name.value.as_str();
        if provides(seen, network) && on(theirs, network) {
            facts.push(Fact::OnItsNetwork {
                network: network.to_owned(),
            });
        }
        if provides(theirs, network) && on(seen, network) {
            facts.push(Fact::ProvidedBy {
                network: network.to_owned(),
            });
        }
    }
    if project.domain.is_some() && single(other) && provides_any(theirs) {
        facts.push(Fact::Clocks);
    }
    for site in &project.sites {
        let Some(cluster) = &site.cluster else {
            continue;
        };
        let member = |entry: &Entry| {
            cluster
                .value
                .machines
                .iter()
                .any(|named| entry.name.value == named.value)
        };
        if member(entry) && member(other) {
            facts.push(Fact::Cluster {
                site: site.name.value.clone(),
            });
        }
    }
    for link in &project.links {
        let end = |entry: &Entry| {
            link.between
                .value
                .iter()
                .any(|named| entry.name.value == named.value)
        };
        if end(entry) && end(other) {
            facts.push(Fact::Link {
                link: link.name.value.clone(),
            });
        }
    }
    let site = |entry: &Entry| {
        project
            .site_of(project_path, entry)
            .map(|site| site.map(|site| site.name.value.as_str()))
    };
    // The backups are kept among the single machines of one site.
    let (here, there) = (site(entry)?, site(other)?);
    let kept = here == there && single(entry) && single(other);
    if kept && has_pools(seen) && holds_backups(theirs) {
        facts.push(Fact::BackupHub);
    }
    if kept && holds_backups(seen) && has_pools(theirs) {
        facts.push(Fact::BackupSources);
    }
    // An allowance that names the other machine holds on its resolver,
    // which only its file says.
    facts.extend(
        project
            .allowances
            .iter()
            .filter(|allowance| {
                allowance
                    .machines
                    .iter()
                    .any(|named| named.value == other.known_as())
            })
            .map(|allowance| Fact::Allowance {
                name: allowance.name.value.clone(),
            }),
    );
    // The plane on the perimeter is told the machine the placement model
    // would put it on instead, chosen among every other.
    if project
        .plane
        .as_ref()
        .is_some_and(|plane| entry.name.value == plane.value)
        && seen.is_none_or(|seen| !super::placement::perimeter(project, seen.networks).is_empty())
    {
        facts.push(Fact::Plane);
    }
    Ok(facts)
}

/// Where a machine is told a fact of a machine whose file is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Touched {
    /// The fact.
    pub fact: Fact,
    /// The refused machine, by its place among the views.
    pub of: usize,
    /// The machine the fact is told of, where it is another than `of`: one
    /// whose part of the fact follows from `of`.
    pub through: Option<usize>,
}

/// The first fact the machine `views[asked]` is told of a machine of
/// `refused` -- itself, or through a machine it is told of whose address or
/// openings follow from one -- where there is one.
///
/// # Errors
///
/// As [`told`].
pub fn touched(
    project: &Project,
    project_path: &str,
    views: &Views<'_, '_>,
    asked: usize,
    refused: &BTreeSet<usize>,
) -> Result<Option<Touched>, Error> {
    if let Some((network, of)) = address_moves(project, project_path, views, asked, (refused, None))
    {
        return Ok(Some(Touched {
            fact: Fact::AddressFromItsName { network },
            of,
            through: None,
        }));
    }
    for &of in refused {
        if let Some(fact) = told(project, project_path, views, (asked, of))?
            .into_iter()
            .next()
        {
            return Ok(Some(Touched {
                fact,
                of,
                through: None,
            }));
        }
    }
    for through in (0..views.len()).filter(|other| !refused.contains(other)) {
        for fact in told(project, project_path, views, (asked, through))? {
            // Every fact but the plane's and an allowance's is told with the
            // machine's address:
            // a neighbour's and a provider's on their network, with what a
            // neighbour opens there; a clock's, a cluster member's, a link's
            // far end's, a hub's and the machines it pulls on any.
            let within = match &fact {
                Fact::OnItsNetwork { network } | Fact::ProvidedBy { network } => {
                    Some(network.clone())
                }
                Fact::Plane | Fact::Allowance { .. } => continue,
                _ => None,
            };
            let neighbour = matches!(fact, Fact::OnItsNetwork { .. });
            if let Some((_, of)) = address_moves(
                project,
                project_path,
                views,
                through,
                (refused, within.as_deref()),
            ) {
                return Ok(Some(Touched {
                    fact,
                    of,
                    through: Some(through),
                }));
            }
            if !neighbour {
                continue;
            }
            for &of in refused {
                if told(project, project_path, views, (through, of))?
                    .iter()
                    .any(opens)
                {
                    return Ok(Some(Touched {
                        fact,
                        of,
                        through: Some(through),
                    }));
                }
            }
        }
    }
    Ok(None)
}

/// Whether a machine told `fact` opens a port for it, which its network's
/// provider is told of: a backup's, a link's or a cluster's.
fn opens(fact: &Fact) -> bool {
    matches!(
        fact,
        Fact::BackupHub | Fact::BackupSources | Fact::Link { .. } | Fact::Cluster { .. }
    )
}

/// Where the address the machine `views[at]` derives from its name -- on
/// the network `within`, or on any -- moves with the machines of `refused`,
/// the network and the first such machine on it: what it derives among
/// every machine seen, against what it derives with those of `refused`
/// left out, on each network either derives on -- where those of `refused`
/// leave it no host, it derives none among every machine, and so differs on
/// each -- and, where one of them is a single machine whose file is not
/// seen, which may hold any host of any network, wherever it derives one.
fn address_moves(
    project: &Project,
    project_path: &str,
    views: &Views<'_, '_>,
    at: usize,
    (refused, within): (&BTreeSet<usize>, Option<&str>),
) -> Option<(String, usize)> {
    let with = derived(project, project_path, views, at, &BTreeSet::new());
    let without = derived(project, project_path, views, at, refused);
    let mut networks = with
        .keys()
        .chain(without.keys())
        .filter(|network| within.is_none_or(|within| within == network.as_str()));
    if let Some(unseen) = refused
        .iter()
        .copied()
        .find(|&of| views[of].1.is_none() && single(views[of].0))
    {
        return networks.next().map(|network| (network.clone(), unseen));
    }
    networks
        .filter(|network| with.get(*network) != without.get(*network))
        .find_map(|moved| {
            refused
                .iter()
                .copied()
                .find(|&of| on(views[of].1, moved))
                .map(|of| (moved.clone(), of))
        })
}

/// What the machine `views[at]` derives from its name, by the network,
/// among every machine whose file is seen but those of `left_out`: nothing
/// where its own is not seen, or a network has no host left -- which the
/// rest of the assembly refuses.
fn derived(
    project: &Project,
    project_path: &str,
    views: &Views<'_, '_>,
    at: usize,
    left_out: &BTreeSet<usize>,
) -> BTreeMap<String, (crate::schema::networks::Addressing, super::AddressFromName)> {
    let mut machines: Vec<(&Entry, &[Attachment])> = Vec::new();
    let mut place = None;
    for (index, (entry, seen)) in views.iter().enumerate() {
        let Some(seen) = seen.filter(|_| !left_out.contains(&index)) else {
            continue;
        };
        if index == at {
            place = Some((machines.len(), seen.networks));
        }
        machines.push((*entry, seen.networks));
    }
    let Some((place, networks)) = place else {
        return BTreeMap::new();
    };
    network_plan::addresses_from_names(project, project_path, &machines)
        .map_or_else(|_| Vec::new(), |mut named| named.swap_remove(place))
        .into_iter()
        .map(|from| {
            (
                networks[from.attachment].network.value.clone(),
                (from.address.value, from.told),
            )
        })
        .collect()
}

/// A machine of a project assembled: its entry, its file's path as it is
/// said, its configuration and the names of the variables its file uses.
pub type Assembled<'p> = (&'p Entry, String, crate::schema::Config, BTreeSet<String>);

/// What [`assemble_one`] made of a project for one of its machines.
#[derive(Debug)]
pub struct One<'p> {
    /// The asked machine.
    pub asked: Assembled<'p>,
    /// The project's other machines whose files are not refused, assembled
    /// with it.
    pub beside: Vec<Assembled<'p>>,
    /// Each refusal of another machine's file, with the machines it is a
    /// refusal of, by their places among the project's: none of them told
    /// the asked machine anything.
    pub refused: Vec<(BTreeSet<usize>, Error)>,
}

/// Why [`assemble_one`] assembled nothing.
#[derive(Debug)]
pub enum Unassembled {
    /// The asked machine's own file is refused, or the project's: every
    /// refusal of the project's files (D-20261225-0413-6).
    Refused(Error),
    /// It is told a fact of a machine whose file is refused.
    Told(Box<Told>),
}

/// A machine stopped by a fact it is told of a machine whose file is
/// refused.
#[derive(Debug)]
pub struct Told {
    /// The asked machine's name.
    pub asked: String,
    /// The fact.
    pub fact: Fact,
    /// The machine whose file is refused.
    pub of: String,
    /// The machine the fact is told of, where its part of it follows from
    /// `of`.
    pub through: Option<String>,
    /// Every refusal of the project's files, `of`'s first.
    pub refusal: Error,
}

impl fmt::Display for Told {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            asked,
            fact,
            of,
            through,
            ..
        } = self;
        match through {
            None => write!(
                f,
                "{asked} is told {fact}, which {of}'s file says, and {of}'s file is refused"
            ),
            Some(through) => write!(
                f,
                "{asked} is told {fact}, which {through}'s follow from {of}'s file, and {of}'s \
                 file is refused"
            ),
        }
    }
}

/// The machine `asked` of `project` assembled beside every other whose file
/// is not refused, where it is told no fact of one whose file is
/// ([`touched`]): what a command about one machine assembles. `files` are
/// the project's machines, each its entry and its file's path as it is
/// said, in the project's order; `read` reads the file of the machine at a
/// place among them, and `facing` what it tells the others alone
/// ([`facing`]).
///
/// A file read is assembled with the rest; one an assembly refuses -- its
/// machine, or a check across machines that names it -- is left out with
/// its refusal and the rest assembled again, until the asked machine is
/// assembled or stopped.
///
/// # Errors
///
/// [`Unassembled::Refused`] where the asked machine's file or the
/// project's is refused; [`Unassembled::Told`] where it is told a fact of a
/// machine whose file is.
pub fn assemble_one<'p>(
    project: &'p Project,
    project_path: &str,
    files: &[(&'p Entry, String)],
    read: impl Fn(usize) -> Result<ImageFile, Error>,
    facing: impl Fn(usize) -> Option<Facing>,
    asked: usize,
) -> Result<One<'p>, Unassembled> {
    let mut refusals: Vec<(BTreeSet<usize>, Error)> = Vec::new();
    loop {
        let refused: BTreeSet<usize> = refusals.iter().flat_map(|(of, _)| of).copied().collect();
        let mut kept = Vec::new();
        for (index, (_, path)) in files.iter().enumerate() {
            if refused.contains(&index) {
                continue;
            }
            match read(index) {
                Ok(file) => kept.push((index, file)),
                // The two members of a pair are of one file, refused once.
                Err(error) => match refusals
                    .iter_mut()
                    .find(|(of, _)| of.iter().any(|&one| files[one].1 == *path))
                {
                    Some((of, _)) => {
                        of.insert(index);
                    }
                    None => refusals.push((BTreeSet::from([index]), error)),
                },
            }
        }
        let refused: BTreeSet<usize> = refusals.iter().flat_map(|(of, _)| of).copied().collect();
        if refused.contains(&asked) {
            // What the project's file and the files that read ask for that
            // nothing builds, said after the refusals: a part not built is
            // said after every other refusal of the files.
            let unbuilt = project
                .unbuilt
                .iter()
                .map(|key| key.refused(project_path))
                .chain(kept.iter().flat_map(|(index, file)| {
                    file.unbuilt.iter().map(|key| key.refused(&files[*index].1))
                }))
                .map(|refusal| (BTreeSet::new(), refusal));
            return Err(Unassembled::Refused(every(
                refusals.into_iter().chain(unbuilt).collect(),
            )));
        }
        let facings: BTreeMap<usize, Facing> = refused
            .iter()
            .filter_map(|&index| facing(index).map(|facing| (index, facing)))
            .collect();
        if !refused.is_empty() {
            let views = viewed(files, &kept, &facings);
            if let Some(found) = touched(project, project_path, &views, asked, &refused)
                .map_err(Unassembled::Refused)?
            {
                return Err(Unassembled::Told(Box::new(stopped(
                    files, asked, found, refusals,
                ))));
            }
        }
        let used: Vec<BTreeSet<String>> = kept.iter().map(|(_, file)| file.used.clone()).collect();
        // Assembled in the order it is read in.
        let place = kept
            .iter()
            .position(|(index, _)| *index == asked)
            .unwrap_or_default();
        let apart: Vec<Apart<'_, '_>> = refused
            .iter()
            .map(|&index| {
                let (entry, file) = &files[index];
                (*entry, file.as_str(), facings.get(&index).map(Seen::from))
            })
            .collect();
        let read: Vec<(&Entry, String, ImageFile)> = kept
            .into_iter()
            .map(|(index, file)| (files[index].0, files[index].1.clone(), file))
            .collect();
        match whole(assemble_without(project, project_path, read, &apart)) {
            Ok(assembled) => {
                let mut beside: Vec<Assembled<'p>> = assembled
                    .into_iter()
                    .zip(used)
                    .map(|((entry, path, config), used)| (entry, path, config, used))
                    .collect();
                let asked = beside.remove(place);
                return Ok(One {
                    asked,
                    beside,
                    refused: refusals,
                });
            }
            Err(error) => {
                // Every refusal of the assembly kept, each with the
                // machines it is said at; one said at the project's file,
                // at the asked machine's, or at none of those assembled is
                // no machine's to leave out, and every one is said.
                let before = refusals.len();
                refusals.extend(each(error).into_iter().map(|refusal| {
                    let of = of_the_files(&refusal, files);
                    (of, refusal)
                }));
                if refusals[before..]
                    .iter()
                    .any(|(of, _)| of.is_empty() || of.contains(&asked) || of.is_subset(&refused))
                {
                    return Err(Unassembled::Refused(every(refusals)));
                }
            }
        }
    }
}

/// Every machine of `files` as the others see it: its file where it is
/// kept, what it tells the others (`facings`) where it is refused.
fn viewed<'v, 'f>(
    files: &'v [(&'v Entry, String)],
    kept: &'f [(usize, ImageFile)],
    facings: &'f BTreeMap<usize, Facing>,
) -> Vec<(&'v Entry, Option<Seen<'f>>)> {
    files
        .iter()
        .enumerate()
        .map(|(index, (entry, _))| {
            let seen = kept
                .iter()
                .find(|(kept, _)| *kept == index)
                .map(|(_, file)| Seen::from(file))
                .or_else(|| facings.get(&index).map(Seen::from));
            (*entry, seen)
        })
        .collect()
}

/// The asked machine stopped by `found`, with every refusal, the one of the
/// machine it is told a fact of first.
fn stopped(
    files: &[(&Entry, String)],
    asked: usize,
    found: Touched,
    mut refusals: Vec<(BTreeSet<usize>, Error)>,
) -> Told {
    let name = |index: usize| files[index].0.name.value.to_string();
    let first = refusals
        .iter()
        .position(|(of, _)| of.contains(&found.of))
        .unwrap_or_default();
    let of = refusals.remove(first);
    Told {
        asked: name(asked),
        fact: found.fact,
        of: name(found.of),
        through: found.through.map(name),
        refusal: Error::several(of.1, refusals.into_iter().map(|(_, error)| error).collect()),
    }
}

/// Every refusal of `refusals`, as one.
fn every(refusals: Vec<(BTreeSet<usize>, Error)>) -> Error {
    Error::every(refusals.into_iter().map(|(_, error)| error).collect())
        .unwrap_or(Error::Refusals(Vec::new()))
}

/// Each refusal `error` is.
fn each(error: Error) -> Vec<Error> {
    match error {
        Error::Refusals(several) => several,
        one => vec![one],
    }
}

/// The machines of `files` whose file `refusal` is said at, at any of its
/// places: none where it is said at no machine's file -- the project's
/// alone.
fn of_the_files(refusal: &Error, files: &[(&Entry, String)]) -> BTreeSet<usize> {
    let said = refusal.diagnostics();
    let places: Vec<&str> = said
        .iter()
        .flat_map(|said| said.primary.iter().chain(&said.related))
        .map(|place| place.path.as_str())
        .collect();
    files
        .iter()
        .enumerate()
        .filter(|(_, (_, path))| places.contains(&path.as_str()))
        .map(|(index, _)| index)
        .collect()
}
