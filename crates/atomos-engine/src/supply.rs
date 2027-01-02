// SPDX-License-Identifier: Apache-2.0

//! What a build's packages are installed from: its supply chain.
//!
//! Debian's archive heard as an earlier build's record names it, as the
//! lock list names it, or as it is now ([`crate::lock::heard`]); the
//! indexes its verified release files name read, each held to its hash,
//! into a catalogue of every package ([`crate::index::read`]); and every
//! name asked for looked up in it before anything is installed, a typo
//! refused with every other one (Q-090). Everything after this --
//! choosing, fetching, laying, installing -- takes the catalogue and where
//! the files come from, and nothing else.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use atomos_cache::usage::Reference;
use atomos_config::warnings::Warning;
use atomos_modulekit::packages::Root;
use atomos_modulekit::registry::Registry;

use crate::build::Error;
use crate::index::{Catalogue, Unread};
use crate::lock::Locking;
use crate::mirror::race::{Chosen, Setting};
use crate::mirror::{Mirrors, PassedOver};
use crate::plan::Plan;
use crate::progress::{self, Progress};
use crate::recorded::{Origin, Recorded};
use crate::snapshot::Patience;
use crate::store::{Cache, Unstored};
use crate::upstream::{self, Asked, Fetch};

/// The most a file fetched from the archive may be: the main suite's package
/// index is ten megabytes compressed.
const FETCHED_AT_MOST: u64 = 64 << 20;

/// What packages are installed from.
#[derive(Debug)]
pub(crate) struct Supply {
    /// What was heard of the archive: its answer and the state it is in.
    pub(crate) upstream: Asked,
    /// Where its indexes and packages are taken from.
    pub(crate) origin: Origin,
    /// What the verified indexes say of each package: one catalogue for
    /// every machine of a run that heard the archive alike ([`Kept`]).
    pub(crate) catalogue: Arc<Catalogue>,
    /// That the lock list is behind the archive (Q-372), where it is.
    pub(crate) behind: Option<Warning>,
    /// That the indexes could not be read, for what installs nothing.
    pub(crate) unread: Option<Warning>,
    /// What the store could not keep of the answer and of the indexes.
    pub(crate) unkept: Vec<Unstored>,
    /// Each place whose answer for a release file was not taken, with why
    /// ([`upstream::Heard::passed_over`]).
    pub(crate) passed_over: Vec<PassedOver>,
}

/// Where each stage of [`supplied`] is among its caller's stages.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stages {
    /// The archive's release files asked.
    pub(crate) release: usize,
    /// Its indexes read.
    pub(crate) indexes: usize,
}

/// What the machines of one run find out of Debian's archive before their
/// steps, each once (single flight): where they reach it, what they heard
/// of it, and the catalogue its verified indexes make with the resolver's
/// candidates -- kept by the run ([`crate::actions::Run`]), so that every
/// machine built at once is built from one state of the archive and one
/// catalogue of it, and the archive is raced, asked and read once a run
/// rather than once a machine. What each machine judges of it -- the names
/// its plan installs, what its plan's resolution holds -- stays its own.
///
/// Nothing a machine of the run cannot have is kept for it: an asking is
/// shared only with a machine that asks it alike ([`Asking`]), and a race
/// only with one of the same setting. A failure is kept for nobody: the
/// next machine asks itself, and says its own.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    /// Each race, by the setting it was run on and whether its build
    /// installs, in the order first run, with what it chose -- none while it
    /// runs.
    raced: Slots<(Setting, bool), Chosen>,
    /// Each way the archive was asked, in the order first asked, with what
    /// it heard -- none while it is asked, or where its asking failed.
    heard: Slots<Asking, Arc<Heard>>,
}

/// What the machines of a run worked out once, by what they asked it as:
/// each answer in a slot of its own, which a machine holds while it works
/// the answer out -- the others that ask alike waiting for it, and those
/// that ask otherwise not.
type Slots<K, V> = Mutex<Vec<(K, Arc<Mutex<Option<V>>>)>>;

/// The slot of `key` among `slots`, made where none is yet: the list held
/// only to find it, never while its answer is worked out.
fn slot<K: PartialEq, V>(slots: &Slots<K, V>, key: K) -> Arc<Mutex<Option<V>>> {
    let mut slots = slots.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, slot)) = slots.iter().find(|(asked, _)| *asked == key) {
        return Arc::clone(slot);
    }
    let slot = Arc::default();
    slots.push((key, Arc::clone(&slot)));
    slot
}

/// The catalogue a machine installs from, what it says of indexes it could
/// not read, and what the store could not keep of them.
type Catalogued = (Arc<Catalogue>, Option<Warning>, Vec<Unstored>);

impl Kept {
    /// Where a build of the run reaches Debian's archives, its machine's
    /// `setting` raced by `race` where no machine of the run raced it yet,
    /// and the race the first machine ran for every other -- a machine of
    /// another setting racing its own meanwhile.
    pub(crate) fn reached(
        &self,
        (setting, installs): (Setting, bool),
        race: impl FnOnce(&Setting) -> Chosen,
    ) -> Chosen {
        let slot = slot(&self.raced, (setting.clone(), installs));
        let mut held = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(chosen) = &*held {
            return chosen.clone();
        }
        let chosen = race(&setting);
        *held = Some(chosen.clone());
        chosen
    }

    /// What the archive said when a machine of the run asked it as
    /// `asking` does, or what `ask` hears now where none did -- the other
    /// machines that ask alike waiting for it, never asking at once.
    ///
    /// # Errors
    ///
    /// As `ask`, which keeps nothing.
    fn heard(
        &self,
        asking: Asking,
        ask: impl FnOnce() -> Result<Heard, Error>,
    ) -> Result<Arc<Heard>, Error> {
        let slot = slot(&self.heard, asking);
        let mut held = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(heard) = &*held {
            return Ok(Arc::clone(heard));
        }
        let heard = Arc::new(ask()?);
        *held = Some(Arc::clone(&heard));
        Ok(heard)
    }
}

/// What an asking of the archive reads that one machine of a run may have
/// and another not: the lock list's release files and how the build takes
/// it, where it takes one, whether its plan installs, and the mirrors it
/// reaches. A build from a record asks the record's state, and is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asking {
    locked: Option<(Vec<upstream::ReleaseFile>, crate::lock::Mode)>,
    installs: bool,
    mirrors: Mirrors,
}

impl Asking {
    /// How a build of `taken` that `installs` or not asks the archive of
    /// `mirrors`: none for one from a record.
    pub(crate) fn of(
        (recorded, locking): (Option<&Recorded>, Option<&Locking>),
        installs: bool,
        mirrors: &Mirrors,
    ) -> Option<Self> {
        recorded.is_none().then(|| Self {
            locked: locking.map(|locking| (locking.lock.releases().to_vec(), locking.mode)),
            installs,
            mirrors: mirrors.clone(),
        })
    }
}

/// What one asking of Debian's archive heard: its answer, where its files
/// come from and the lock list behind it -- and, once read, what its
/// verified indexes say, the same for every machine that asked alike.
#[derive(Debug)]
pub(crate) struct Heard {
    /// What it found out.
    asked: Asked,
    /// An answer the store could not keep, if any.
    unkept: Option<Unstored>,
    /// The indexes its verified release files name.
    indexes: Vec<crate::index::Index>,
    /// Where its indexes and packages are taken from.
    origin: Origin,
    /// That the lock list is behind the archive, where it is.
    behind: Option<Warning>,
    /// Each place passed over for a release file and, as they are read, for
    /// an index.
    passed_over: Mutex<Vec<PassedOver>>,
    /// What of the cache the asking used: what every machine that takes it
    /// notes as its own, so that its record keeps it from a prune.
    used: BTreeSet<Reference>,
    /// What its indexes say, once a machine read them; none while they are
    /// read, or where they could not be.
    read: Mutex<Option<Arc<Read>>>,
}

impl Heard {
    /// What `heard` heard, from `origin`, `behind` said -- of the cache
    /// using what `used` holds.
    pub(crate) fn of(
        (heard, origin, behind): (upstream::Heard, Origin, Option<Warning>),
        used: BTreeSet<Reference>,
    ) -> Self {
        Self {
            asked: heard.asked,
            unkept: heard.unkept,
            indexes: heard.indexes,
            origin,
            behind,
            passed_over: Mutex::new(heard.passed_over),
            used,
            read: Mutex::default(),
        }
    }

    /// What its indexes say, read by `read` where no machine read them yet
    /// -- the other machines that take it waiting for it. Indexes that
    /// could not be read are kept for nobody: the next machine reads them
    /// again.
    fn read(&self, read: impl FnOnce(&Self) -> Read) -> Arc<Read> {
        let mut held = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(read) = &*held {
            return Arc::clone(read);
        }
        let read = Arc::new(read(self));
        if read.catalogue.is_ok() {
            *held = Some(Arc::clone(&read));
        }
        read
    }

    /// Each place passed over so far.
    fn passed_over(&self) -> Vec<PassedOver> {
        self.passed_over
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// What an asking's indexes say: the catalogue, or why they could not be
/// read -- what the store could not keep of them, and what of the cache
/// their reading used.
#[derive(Debug)]
pub(crate) struct Read {
    catalogue: Result<Arc<Catalogue>, String>,
    unkept: Vec<Unstored>,
    used: BTreeSet<Reference>,
    /// The index tables the reading derived and was served.
    tables: crate::manifest::Tables,
}

/// What `plan` installs is installed from: the archive heard as `taken` -- an
/// earlier build's record, the lock list -- says, or as it is now, from
/// `fetch`, and its indexes read; each a stage `progress` hears of, at
/// `at`. A machine of a run that builds several at once takes what the run
/// `kept` heard and read for a machine that asked alike ([`Kept`]).
///
/// # Errors
///
/// [`Error`]: an archive that cannot be had as the record or a lock list
/// held to names it, indexes that cannot be read where anything is
/// installed, and [`Error::Unknown`] for every name no index names.
pub(crate) fn supplied(
    taken: (Option<&Recorded>, Option<&Locking>),
    (registry, cache): (&Registry, &Cache),
    plan: &Plan,
    (fetch, mirrors): (Fetch<'_>, &Mirrors),
    (progress, at, kept): (&dyn Progress, Stages, Option<&Kept>),
) -> Result<Supply, Error> {
    let asking = Asking::of(taken, plan.installs(), mirrors);
    let heard = progress::stage(progress, at.release, || {
        hear(kept, asking, || {
            let scope = cache.scope();
            let noting = cache.noting_through(scope.usage());
            let heard = crate::lock::heard(
                taken,
                (registry, &noting),
                (plan.installs(), mirrors),
                fetch,
                SystemTime::now(),
                &Patience::default(),
            )?;
            Ok(Heard::of(heard, scope.ended()))
        })
    })?;
    progress::stage(progress, at.indexes, || {
        let mut own = false;
        let read = heard.read(|heard| {
            own = true;
            read(heard, cache, fetch)
        });
        cache.counted().tables_taken(read.tables, own);
        supply((&heard, &read), plan, cache)
    })
}

/// What `ask` hears of the archive, or -- for a machine of a run, `kept`,
/// that asks it as another machine of the run did -- what that machine
/// heard.
///
/// # Errors
///
/// As `ask`.
fn hear(
    kept: Option<&Kept>,
    asking: Option<Asking>,
    ask: impl FnOnce() -> Result<Heard, Error>,
) -> Result<Arc<Heard>, Error> {
    match (kept, asking) {
        (Some(kept), Some(asking)) => kept.heard(asking, ask),
        _ => ask().map(Arc::new),
    }
}

/// What the indexes `heard` names say, each taken from where it heard the
/// archive -- the build machine's mirrors, or the imports of
/// snapshot.debian.org a record's or a lock list's state is in -- held to
/// the hash its path names, and every place passed over for it said with
/// the release files'.
fn read(heard: &Heard, cache: &Cache, fetch: Fetch<'_>) -> Read {
    let scope = cache.scope();
    // Counted apart, for each machine that takes the reading to count.
    let noting = cache.noting_through(scope.usage()).counted_afresh();
    let taken = |path: &str| {
        heard.origin.fetch(path, fetch, None).map(|(bytes, over)| {
            heard
                .passed_over
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(over);
            bytes
        })
    };
    let (catalogue, unkept) = match crate::index::read(&heard.indexes, &noting, &taken) {
        Ok((catalogue, unkept)) => (Ok(Arc::new(catalogue)), unkept),
        Err(error) => (Err(error.to_string()), Vec::new()),
    };
    Read {
        catalogue,
        unkept,
        used: scope.ended(),
        tables: noting.counted().tables(),
    }
}

/// What a machine whose plan is `plan` installs from: what the archive
/// was `heard` to say and its indexes `read` to say -- and whether every
/// package a step of `plan` names is one of them -- what of its `cache`
/// both used noted as the machine's own, whichever machine asked.
///
/// # Errors
///
/// As [`supplied`].
fn supply((heard, read): (&Heard, &Read), plan: &Plan, cache: &Cache) -> Result<Supply, Error> {
    let used = heard.used.iter().chain(&read.used).cloned();
    cache.usage().note_all(used);
    let (catalogue, unread, unkept) = catalogue((read, &heard.indexes, &heard.asked), plan)?;
    Ok(Supply {
        upstream: heard.asked.clone(),
        origin: heard.origin.clone(),
        catalogue,
        behind: heard.behind.clone(),
        unread,
        unkept: heard.unkept.iter().cloned().chain(unkept).collect(),
        passed_over: heard.passed_over(),
    })
}

/// Where this build reaches Debian's archives ([`crate::mirror::race`]):
/// as the build machine's `setting` names them, from the mirror its last
/// race chose, or from the winner of a race run now -- each candidate asked
/// by a fetcher of `fetcher`'s scheduler of its own, stopped once the race
/// is decided: what the losers still fetch ends there. Nothing is raced
/// where nothing is installed, nor where no module asks the archive.
pub(crate) fn reached(
    setting: &Setting,
    (registry, cache): (&Registry, &Cache),
    fetcher: &atomos_oci::fetch::Fetcher,
    installs: bool,
) -> Chosen {
    let now = SystemTime::now();
    let Some((rest, accept)) = installs
        .then(|| upstream::raced(registry, cache, now))
        .flatten()
    else {
        return crate::mirror::race::unraced(setting);
    };
    let racing = std::sync::Arc::new(fetcher.sibling());
    let asking = std::sync::Arc::clone(&racing);
    let fetch: crate::mirror::race::Owned =
        std::sync::Arc::new(move |url: &str| fetched(&asking, url, upstream::LARGEST_RELEASE));
    let chosen = crate::mirror::race::chosen(setting, cache, (&rest, &accept), &fetch, now);
    racing.stop("the race for the archive's mirror was decided");
    chosen
}

/// The archive's other files -- its release files, its indexes -- fetched
/// by `fetcher` up to a generous size: what is fetched is held to its exact
/// size afterwards, a release file to what one is, an index to what its
/// release file says.
pub(crate) fn files_from(
    fetcher: &atomos_oci::fetch::Fetcher,
) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync + '_ {
    move |url: &str| fetched(fetcher, url, FETCHED_AT_MOST)
}

/// The file at `url`, fetched by `fetcher`, of at most `at_most` bytes: an
/// archive's file, from wherever this build reaches the archive -- and a
/// raced candidate's release file, of at most what one is.
fn fetched(
    fetcher: &atomos_oci::fetch::Fetcher,
    url: &str,
    at_most: u64,
) -> Result<Vec<u8>, upstream::Unfetched> {
    fetcher
        .bytes(url, at_most)
        .map_err(upstream::Unfetched::from)
}

/// A small file no hash names yet, whose consumer reads it whole -- a
/// download fetched to be pinned, a source's list of checksums -- fetched by
/// `fetcher`, of at most a size. What a pin names comes as every file of a
/// known hash does ([`crate::facility::fetched`]).
pub(crate) fn downloads_from(
    fetcher: &atomos_oci::fetch::Fetcher,
) -> impl Fn(&str, u64) -> Result<Vec<u8>, upstream::Unfetched> + Sync + '_ {
    move |url: &str, most: u64| fetcher.bytes(url, most).map_err(upstream::Unfetched::from)
}

/// The packages the steps of `plan` from `first` on install, each with the
/// position of the first step that needs it: what a build asks for before
/// its first step runs (the performance research of 2026-12-17, §6.1) --
/// of [`planned`], those of a step from `first` on that the record admits.
///
/// # Errors
///
/// As [`planned`].
pub(crate) fn ahead(
    plan: &Plan,
    (catalogue, universe): (&Catalogue, &crate::resolve::Universe<'_>),
    first: usize,
    admitted: Option<&crate::lock::Admitted>,
) -> Result<Vec<(crate::pool::Package, u32)>, Unread> {
    let mut wanted: std::collections::BTreeMap<String, (crate::pool::Package, u32)> =
        std::collections::BTreeMap::new();
    for (one, index) in planned(plan, (catalogue, universe))? {
        let Some(entry) = catalogue.entry(&one.name, &one.version, &one.architecture) else {
            continue;
        };
        let admitted = admitted.is_none_or(|admitted| admitted.sha256.contains(&entry.sha256));
        if index >= first && admitted {
            let need = u32::try_from(index).unwrap_or(u32::MAX);
            wanted.entry(entry.sha256.clone()).or_insert_with(|| {
                (
                    crate::pool::Package {
                        path: entry.path.clone(),
                        file: one.file.file.clone(),
                        sha256: entry.sha256.clone(),
                        size: entry.size,
                    },
                    need,
                )
            });
        }
    }
    Ok(wanted.into_values().collect())
}

/// Every package the steps of `plan` install, each with the position of the
/// first step that installs it.
///
/// The resolver chooses them as the steps will -- it needs nothing but the
/// indexes and what the steps before install, never dpkg ([`crate::resolve`])
/// -- step after step, each into what the ones before hold, the root laid
/// by the first that installs anything. A step that installs what its
/// declaration does not name -- a recipe's environment -- installs the rest
/// when it asks: what is said here is never more than the steps install.
/// What the resolver refuses is the step's to say when it runs, but for a
/// kept index whose relationships do not read, which no step mends.
///
/// # Errors
///
/// [`Unread`], for relationships of a package the resolver chooses that do
/// not read.
pub(crate) fn planned(
    plan: &Plan,
    (catalogue, universe): (&Catalogue, &crate::resolve::Universe<'_>),
) -> Result<Vec<(atomos_modulekit::packages::Chosen, usize)>, Unread> {
    let mut held = crate::resolve::Held::default();
    let mut rooted = false;
    let mut out = Vec::new();
    for (index, planned) in plan.steps.iter().enumerate() {
        if !planned.installs {
            continue;
        }
        let mut chosen = Vec::new();
        if !std::mem::replace(&mut rooted, true) {
            let root =
                crate::resolve::root(universe, atomos_modulekit::packages::Variant::Required);
            chosen.extend(said_by_its_step(root)?.iter().flat_map(Root::all).cloned());
        }
        let mut into = held.clone();
        for one in &chosen {
            into.add(&one.name, &one.version, provided(catalogue, one));
        }
        let installed = crate::resolve::install(universe, &into, &planned.step.installs);
        chosen.extend(said_by_its_step(installed)?.into_iter().flatten().flatten());
        for one in chosen {
            held.add(&one.name, &one.version, provided(catalogue, &one));
            out.push((one, index));
        }
    }
    Ok(out)
}

/// What the resolver answered, where it answered: nothing where it refused
/// what a step says when it runs -- a name, a relationship nothing
/// satisfies, pre-dependencies in a circle.
///
/// # Errors
///
/// [`Unread`], which no step mends: a kept index whose relationships do not
/// read.
fn said_by_its_step<T>(answered: Result<T, crate::resolve::Error>) -> Result<Option<T>, Unread> {
    match answered {
        Ok(answer) => Ok(Some(answer)),
        Err(crate::resolve::Error::Unread(unread)) => Err(unread),
        Err(_) => Ok(None),
    }
}

/// What `chosen` provides, as the indexes say.
fn provided<'c>(
    catalogue: &'c Catalogue,
    chosen: &atomos_modulekit::packages::Chosen,
) -> &'c [atomos_debian::provides::Provided] {
    catalogue
        .entry(&chosen.name, &chosen.version, &chosen.architecture)
        .map_or(&[], |entry| &entry.provides)
}

/// What the archive's indexes say of each package -- `indexes`, of the
/// archive as it was `asked`, as they were `read` -- and whether every
/// package a step of `plan` names is one of them.
fn catalogue(
    (read, indexes, asked): (&Read, &[crate::index::Index], &Asked),
    plan: &Plan,
) -> Result<Catalogued, Error> {
    let catalogue = match &read.catalogue {
        Ok(catalogue) => Arc::clone(catalogue),
        Err(why) => return unread(why.clone(), plan),
    };
    let unkept = read.unkept.clone();
    if catalogue.is_empty() {
        // Nothing to install from is the same end for what installs, by
        // whichever way it came about.
        if plan.installs() {
            let unasked = match asked {
                Asked::Unknown { why, .. } => Some(why.as_str()),
                _ => None,
            };
            return unread(nothing_named(indexes.is_empty(), unasked), plan);
        }
        return Ok((catalogue, None, unkept));
    }
    let unknown = catalogue.unknown(plan.steps.iter().map(|planned| &planned.step));
    if unknown.is_empty() {
        Ok((catalogue, None, unkept))
    } else {
        Err(Error::Unknown(unknown))
    }
}

/// Why indexes that were read named no package: there were none, because
/// the archive could not be asked or no module names one, or they named
/// none.
fn nothing_named(no_indexes: bool, unasked: Option<&str>) -> String {
    match (no_indexes, unasked) {
        (false, _) => "they name no package".to_owned(),
        (true, Some(why)) => {
            format!("the archive could not be asked, and no earlier build's answer is kept: {why}")
        }
        (true, None) => "no module names an archive to read them from".to_owned(),
    }
}

/// What indexes that could not be read come to: for what installs
/// packages, the end, since it could install none of them (§15.5); for a
/// plan that installs none, a record without checksums, said as a
/// warning.
fn unread(why: String, plan: &Plan) -> Result<Catalogued, Error> {
    if plan.installs() {
        return Err(Error::IndexesUnread(why));
    }
    Ok((
        Arc::default(),
        Some(Warning::new(
            &atomos_config::warnings::INDEXES_UNREAD,
            format!(
                "the archive's package indexes could not be read ({why}): the record names no \
                 package's checksum"
            ),
        )),
        Vec::new(),
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_cache::usage::Reference;
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::step::Step;

    use super::{ahead, catalogue, nothing_named, unread};
    use crate::index::{Catalogue, Index};
    use crate::keys::Key;
    use crate::plan::{Plan, Planned};
    use crate::store::Cache;
    use crate::upstream::{Asked, Unfetched};

    /// The module the steps here are of.
    const APT: atomos_modulekit::module::ModuleId = atomos_modulekit::module::ModuleId::new("apt");

    /// A plan of one step, installing `names` where there are any.
    fn plan(names: &[&str]) -> Plan {
        Plan {
            steps: vec![Planned {
                step: Step::new(APT, "packages", Limit::minutes(2)).installs(names.to_vec()),
                module: APT,
                key: Key::root(),
                own: Key::root(),
                installs: !names.is_empty(),
            }],
        }
    }

    #[test]
    fn indexes_not_read_end_a_build_that_installs_and_are_said_of_one_that_does_not() {
        let Err(error) = unread("the mirror timed out".to_owned(), &plan(&["dash"])) else {
            panic!("a build that installs went on without its indexes");
        };
        let said = error.to_string();
        assert!(
            said.contains("the mirror timed out") && said.contains("a step installs packages"),
            "{said}"
        );
        let (catalogue, warning, unkept) =
            unread("the mirror timed out".to_owned(), &plan(&[])).expect("a warning");
        assert!(catalogue.is_empty() && unkept.is_empty());
        let warning = warning.expect("said");
        assert_eq!(warning.id(), "indexes-unread");
        assert!(
            warning.text.contains("the mirror timed out"),
            "{}",
            warning.text
        );
        // And why there was nothing to read, each way it comes about.
        assert_eq!(nothing_named(false, None), "they name no package");
        assert!(nothing_named(true, Some("refused")).ends_with("is kept: refused"));
        assert!(nothing_named(true, None).starts_with("no module names an archive"));
    }

    #[test]
    fn indexes_that_cannot_be_had_and_an_archive_that_named_none_end_a_build_that_installs() {
        let installs = plan(&["dash"]);
        let unserved = |url: &str| -> Result<Vec<u8>, Unfetched> {
            Err(Unfetched::Unrecorded {
                path: url.to_owned(),
            })
        };
        let index = Index {
            archive: "http://archive".to_owned(),
            dists: "http://archive/dists/trixie".to_owned(),
            path: "main/binary-amd64/Packages".to_owned(),
            sha256: format!("{:064x}", 1),
            size: 1,
            xz_sha256: format!("{:064x}", 2),
            xz_size: 1,
        };
        let indexed = heard(vec![index]);
        let read = super::read(&indexed, &Cache::none(), &unserved);
        let Err(error) = catalogue((&read, &indexed.indexes, &indexed.asked), &installs) else {
            panic!("a build was supplied without its index");
        };
        let said = error.to_string();
        assert!(said.contains("a step installs packages"), "{said}");
        // No index at all, and nothing said of why: no index names a package.
        let none = heard(Vec::new());
        let read = super::read(&none, &Cache::none(), &unserved);
        let Err(error) = catalogue((&read, &[], &Asked::Nothing), &installs) else {
            panic!("a build was supplied from no index");
        };
        let said = error.to_string();
        assert!(said.contains("no module names an archive"), "{said}");
        // And a build that installs nothing needs no index at all.
        let (catalogue, warning, _) =
            catalogue((&read, &[], &Asked::Nothing), &plan(&[])).expect("nothing to install");
        assert!(catalogue.is_empty() && warning.is_none());
    }

    /// What an asking heard that named `indexes`, of the archive as Debian's
    /// network has it, the answer it remembered of the cache used.
    fn heard(indexes: Vec<Index>) -> super::Heard {
        super::Heard::of(
            (
                crate::upstream::Heard {
                    asked: Asked::Nothing,
                    unkept: None,
                    indexes,
                    passed_over: Vec::new(),
                },
                crate::recorded::Origin::Archive(crate::mirror::Mirrors::network()),
                None,
            ),
            [Reference::new("steps", "remembered")].into(),
        )
    }

    /// What indexes say that read as `catalogue`, a kept table of the
    /// cache used -- or that could not be read, where it is none.
    fn read_as(catalogue: Option<Catalogue>) -> super::Read {
        super::Read {
            catalogue: catalogue
                .map(std::sync::Arc::new)
                .ok_or_else(|| "the mirror timed out".to_owned()),
            unkept: Vec::new(),
            used: [Reference::new("steps", "table")].into(),
            tables: crate::manifest::Tables::default(),
        }
    }

    /// A line of a kept index: `name` at version 1, needing `depends`,
    /// essential where `essential` says `yes`, of `size` bytes.
    fn row(name: &str, depends: &str, essential: &str, size: u64) -> String {
        format!(
            "{name}\t1\tamd64\t{}\tpool/main/{name}_1_amd64.deb\t{size}\t0\t\t{depends}\t\t{essential}\t\t\t\t\n",
            crate::manifest::digest(name.as_bytes())
        )
    }

    #[test]
    fn a_build_asks_ahead_for_what_each_step_that_runs_installs_by_its_step() {
        let table = [
            row("base", "", "yes", 10),
            row("dash", "", "no", 20),
            row("curl", "libcurl", "no", 30),
            row("libcurl", "", "no", 40),
        ]
        .concat();
        let catalogue = Catalogue::of(
            &table,
            "http://archive",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table");
        let universe = crate::resolve::Universe::of(&catalogue);
        let step = |names: &[&str]| Planned {
            step: Step::new(APT, "packages", Limit::minutes(2)).installs(names.to_vec()),
            module: APT,
            key: Key::root(),
            own: Key::root(),
            installs: !names.is_empty(),
        };
        let plan = Plan {
            steps: vec![step(&[]), step(&["dash"]), step(&["curl"])],
        };
        let asked = |first: usize, admitted: Option<&crate::lock::Admitted>| {
            let mut asked: Vec<(String, u32)> =
                ahead(&plan, (&catalogue, &universe), first, admitted)
                    .expect("read")
                    .into_iter()
                    .map(|(package, need)| (package.file, need))
                    .collect();
            asked.sort();
            asked
        };
        let named = |pairs: &[(&str, u32)]| -> Vec<(String, u32)> {
            pairs
                .iter()
                .map(|(name, need)| (format!("{name}_1_amd64.deb"), *need))
                .collect()
        };
        // The root comes with the first step that installs anything, and
        // what a package needs with the step that installs it.
        assert_eq!(
            asked(0, None),
            named(&[("base", 1), ("curl", 2), ("dash", 1), ("libcurl", 2)])
        );
        // Steps the cache serves fetch nothing: only what the later ones
        // add to what the earlier ones hold.
        assert_eq!(asked(2, None), named(&[("curl", 2), ("libcurl", 2)]));
        assert_eq!(asked(3, None), named(&[]));
        // A build held to its lock list asks for nothing it does not pin.
        let pinned = crate::lock::Admitted {
            image: "gw01".to_owned(),
            sha256: [crate::manifest::digest(b"curl")].into_iter().collect(),
        };
        assert_eq!(asked(0, Some(&pinned)), named(&[("curl", 2)]));
        // A step whose packages do not resolve asks for none of them -- it
        // fails as it runs, and says why -- and the steps after it still ask.
        let unresolved = Plan {
            steps: vec![step(&["nowhere"]), step(&["dash"])],
        };
        let files = |catalogue: &Catalogue| -> Vec<String> {
            let mut files: Vec<String> = ahead(&unresolved, (catalogue, &universe), 0, None)
                .expect("read")
                .into_iter()
                .map(|(package, _)| package.file)
                .collect();
            files.sort();
            files
        };
        assert_eq!(files(&catalogue), ["base_1_amd64.deb", "dash_1_amd64.deb"]);
        // And what the resolver chose that the indexes do not name -- a
        // catalogue read apart from it -- is not asked for: there is no
        // place to ask it of.
        let fewer = Catalogue::of(
            &row("dash", "", "no", 20),
            "http://archive",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table");
        assert_eq!(files(&fewer), ["dash_1_amd64.deb"]);
    }

    /// Verifies: REQ-BUILD-787. Technique: a planted fault -- the kept row
    /// of a package a step installs whose `Depends` no index reads as;
    /// oracle: what no step mends is said before any runs, naming the table
    /// -- what a step does say, a name no index has, is left to it.
    #[test]
    fn a_package_planned_whose_kept_relationships_do_not_read_stops_the_plan() {
        let table = [
            row("base", "", "yes", 10),
            row("broken", "b (>= )", "no", 1),
        ]
        .concat();
        let catalogue = Catalogue::of(
            &table,
            "http://archive",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table");
        let universe = crate::resolve::Universe::of(&catalogue);
        let step = |names: &[&str]| Planned {
            step: Step::new(APT, "packages", Limit::minutes(2)).installs(names.to_vec()),
            module: APT,
            key: Key::root(),
            own: Key::root(),
            installs: true,
        };
        let refused = super::planned(
            &Plan {
                steps: vec![step(&["broken"])],
            },
            (&catalogue, &universe),
        );
        assert!(
            refused
                .as_ref()
                .is_err_and(|unread| unread.table == "http://archive"),
            "{refused:?}"
        );
        let unknown = super::planned(
            &Plan {
                steps: vec![step(&["nowhere"])],
            },
            (&catalogue, &universe),
        )
        .expect("a name no index has is its step's to say");
        assert_eq!(
            unknown
                .iter()
                .map(|(chosen, _)| chosen.name.as_str())
                .collect::<Vec<_>>(),
            ["base"]
        );
    }

    /// What the machines of one run each find out of the archive: asked by
    /// `ask` and read by `read`, each counted, through `kept` where they
    /// share it -- the supply of each, by the plan `plan`, and what each
    /// noted of a cache of its own.
    fn supplied_beside(
        kept: [&super::Kept; 2],
        asking: [Option<super::Asking>; 2],
        plan: &Plan,
        (ask, read): (
            &(dyn Fn() -> super::Heard + Sync),
            &(dyn Fn() -> Catalogue + Sync),
        ),
    ) -> Vec<(super::Supply, BTreeSet<Reference>)> {
        std::thread::scope(|threads| {
            let machines: Vec<_> = kept
                .into_iter()
                .zip(asking)
                .map(|(kept, asking)| {
                    threads.spawn(move || {
                        let heard = super::hear(Some(kept), asking, || Ok(ask())).expect("heard");
                        let read = heard.read(|_| read_as(Some(read())));
                        let cache = Cache::none();
                        let supply = super::supply((&heard, &read), plan, &cache);
                        (supply.expect("supplied"), cache.used())
                    })
                })
                .collect();
            machines
                .into_iter()
                .map(|machine| machine.join().expect("supplied"))
                .collect()
        })
    }

    /// Verifies: REQ-BUILD-788. Technique: a breaker -- the same two
    /// machines given a kept value each, as each built alone did; oracle:
    /// the count of askings and readings, and one catalogue by its place in
    /// memory.
    #[test]
    fn the_machines_of_a_run_hear_the_archive_and_read_its_catalogue_once() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let (asked, read) = (AtomicU64::new(0), AtomicU64::new(0));
        let ask = || {
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            asked.fetch_add(1, Ordering::Relaxed);
            heard(Vec::new())
        };
        let catalogue = || {
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            read.fetch_add(1, Ordering::Relaxed);
            Catalogue::of(
                &row("dash", "", "no", 20),
                "http://archive",
                Some(crate::index::Component::Main),
            )
            .expect("a kept table")
        };
        let mirrors = crate::mirror::Mirrors::network();
        let asking = || super::Asking::of((None, None), true, &mirrors);
        let installs = plan(&["dash"]);
        let run = super::Kept::default();
        let [(one, noted), (other, also)] = supplied_beside(
            [&run, &run],
            [asking(), asking()],
            &installs,
            (&ask, &catalogue),
        )
        .try_into()
        .expect("two machines");
        assert_eq!(
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            (asked.load(Ordering::Relaxed), read.load(Ordering::Relaxed)),
            (1, 1)
        );
        assert!(std::sync::Arc::ptr_eq(&one.catalogue, &other.catalogue));
        assert_eq!(one.upstream, other.upstream, "one state of the archive");
        // What the asking and the reading used of the cache, each machine's
        // own: its record keeps it from a prune, whichever machine asked.
        let used = BTreeSet::from([
            Reference::new("steps", "remembered"),
            Reference::new("steps", "table"),
        ]);
        assert_eq!((noted, also), (used.clone(), used));
        // The breaker: each machine with its own, as each built alone.
        let (alone, apart) = (super::Kept::default(), super::Kept::default());
        let [(one, _), (other, _)] = supplied_beside(
            [&alone, &apart],
            [asking(), asking()],
            &installs,
            (&ask, &catalogue),
        )
        .try_into()
        .expect("two machines");
        assert_eq!(
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            (asked.load(Ordering::Relaxed), read.load(Ordering::Relaxed)),
            (3, 3)
        );
        assert!(!std::sync::Arc::ptr_eq(&one.catalogue, &other.catalogue));
        // A machine that asks otherwise -- from a lock list, installing
        // nothing -- and one from a record ask for themselves.
        let otherwise = super::Kept::default();
        let lock = crate::lock::Locking {
            at: None,
            lock: crate::lock::Lock::default(),
            image: "gw01".to_owned(),
            mode: crate::lock::Mode::Kept,
        };
        let locked = super::Asking::of((None, Some(&lock)), true, &mirrors);
        assert_ne!(locked, asking());
        assert_ne!(super::Asking::of((None, None), false, &mirrors), asking());
        supplied_beside(
            [&otherwise, &otherwise],
            [locked, None],
            &plan(&[]),
            (&ask, &catalogue),
        );
        // The lock list's machine through the run, the record's alone.
        // Ordering: Relaxed -- a count, read once all that adds to it is done.
        assert_eq!(asked.load(Ordering::Relaxed), 5);
    }

    /// Verifies: REQ-BUILD-788. Technique: scenario -- an archive that
    /// moves at every asking, two machines in one run, and its breaker, the
    /// same two each in a run of its own. Oracle: the lock lists the two
    /// leave (`lock::held`) name one state of the archive within a run, and
    /// two apart -- what lock.rs's refusal of "another state" refuses.
    #[test]
    fn the_machines_of_a_run_carry_one_state_of_a_moving_archive_in_their_lock_lists() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let asked = AtomicU64::new(0);
        // The archive moves between any two askings: its release file is
        // signed anew, dated by the asking.
        let ask = || {
            let releases = vec![crate::upstream::ReleaseFile {
                path: "debian/dists/trixie/InRelease".to_owned(),
                // Ordering: Relaxed -- a number of its own; nothing is published by it.
                date: asked.fetch_add(1, Ordering::Relaxed) + 1,
                indexes: Vec::new(),
                snapshot: None,
            }];
            let answered = Asked::Answered {
                source: "Debian's archive".to_owned(),
                state: crate::upstream::state_of(&releases),
                releases,
            };
            super::Heard::of(
                (
                    crate::upstream::Heard {
                        asked: answered,
                        unkept: None,
                        indexes: Vec::new(),
                        passed_over: Vec::new(),
                    },
                    crate::recorded::Origin::Archive(crate::mirror::Mirrors::network()),
                    None,
                ),
                BTreeSet::new(),
            )
        };
        let catalogue = || {
            Catalogue::of(&row("dash", "", "no", 20), "http://archive", None).expect("a kept table")
        };
        let mirrors = crate::mirror::Mirrors::network();
        let asking = || super::Asking::of((None, None), true, &mirrors);
        // The archive's state the lock list a machine leaves names.
        let state = |(supply, _): &(super::Supply, BTreeSet<Reference>), image: &str| {
            let locking = crate::lock::Locking {
                at: None,
                lock: crate::lock::Lock::default(),
                image: image.to_owned(),
                mode: crate::lock::Mode::Kept,
            };
            let tree = atomos_modulekit::rootfs::Rootfs::new();
            let left = crate::lock::held(
                Some(&locking),
                (&tree, &[]),
                &supply.catalogue,
                (&supply.upstream, &std::collections::BTreeMap::new()),
            );
            left.expect("kept").expect("a lock list").state()
        };
        let installs = plan(&["dash"]);
        let run = super::Kept::default();
        let both = supplied_beside(
            [&run, &run],
            [asking(), asking()],
            &installs,
            (&ask, &catalogue),
        );
        assert!(state(&both[0], "gw01").is_some());
        assert_eq!(state(&both[0], "gw01"), state(&both[1], "files"));
        // The breaker: a run each, each hearing the archive as it is then.
        let (alone, apart) = (super::Kept::default(), super::Kept::default());
        let both = supplied_beside(
            [&alone, &apart],
            [asking(), asking()],
            &installs,
            (&ask, &catalogue),
        );
        assert_ne!(state(&both[0], "gw01"), state(&both[1], "files"));
    }

    /// Verifies: REQ-BUILD-788. Technique: state transition -- a failed
    /// asking, then one that answers; oracle: a failure is kept for nobody.
    #[test]
    fn an_asking_that_failed_is_asked_again_by_the_next_machine() {
        let run = super::Kept::default();
        let mirrors = crate::mirror::Mirrors::network();
        let asking = || super::Asking::of((None, None), true, &mirrors);
        let failed = super::hear(Some(&run), asking(), || {
            Err(crate::build::Error::IndexesUnread("refused".to_owned()))
        });
        assert!(matches!(failed, Err(crate::build::Error::IndexesUnread(_))));
        let answered = super::hear(Some(&run), asking(), || Ok(heard(Vec::new())));
        assert!(answered.is_ok());
        let again = super::hear(Some(&run), asking(), || panic!("asked again"));
        assert!(std::sync::Arc::ptr_eq(
            &answered.expect("heard"),
            &again.expect("kept")
        ));
    }

    /// Verifies: REQ-BUILD-788. Technique: state transition -- indexes that
    /// could not be read, then read; oracle: what could not be read is kept
    /// for nobody, what was read for every machine.
    #[test]
    fn indexes_that_could_not_be_read_are_read_again_by_the_next_machine() {
        let heard = heard(Vec::new());
        let failed = heard.read(|_| read_as(None));
        assert!(failed.catalogue.is_err());
        let catalogue = Catalogue::of(&row("dash", "", "no", 20), "http://archive", None);
        let read = heard.read(|_| read_as(Some(catalogue.expect("a kept table"))));
        assert!(read.catalogue.is_ok());
        let again = heard.read(|_| panic!("read again"));
        assert!(std::sync::Arc::ptr_eq(&read, &again));
    }

    /// Verifies: REQ-BUILD-788. Technique: partition -- one setting raced
    /// twice, another once; oracle: the machines of a run reach the
    /// archive where its first race chose.
    #[test]
    fn the_machines_of_a_run_race_the_archive_s_mirrors_once_a_setting() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let run = super::Kept::default();
        let raced = AtomicU64::new(0);
        let race = |setting: &super::Setting| {
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            raced.fetch_add(1, Ordering::Relaxed);
            crate::mirror::race::unraced(setting)
        };
        let setting = super::Setting::default();
        let first = run.reached((setting.clone(), true), race);
        let again = run.reached((setting.clone(), true), race);
        assert_eq!(first, again);
        // Ordering: Relaxed -- a count, read once all that adds to it is done.
        assert_eq!(raced.load(Ordering::Relaxed), 1);
        run.reached((setting, false), race);
        assert_eq!(
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            raced.load(Ordering::Relaxed),
            2,
            "a build that installs nothing"
        );
    }

    /// Verifies: REQ-BUILD-788. Technique: state transition -- one race
    /// held running until another setting's has run. Oracle: a race of one
    /// setting never waits for another's; the list of races is held only to
    /// find a race's slot.
    #[test]
    fn a_race_of_one_setting_does_not_wait_for_another_s() {
        let kept = super::Kept::default();
        let run = &kept;
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        let (racing, raced) = std::sync::mpsc::channel();
        let (ran, heard) = std::sync::mpsc::channel();
        let named = super::Setting {
            country: Some("se".to_owned()),
            ..super::Setting::default()
        };
        let waited = std::thread::scope(|threads| {
            let first = threads.spawn(move || {
                let mut waited = None;
                run.reached((super::Setting::default(), true), |setting| {
                    // Held running until the other setting's race ran.
                    racing.send(()).expect("the other race waits for this one");
                    waited = Some(heard.recv_timeout(patience));
                    crate::mirror::race::unraced(setting)
                });
                waited
            });
            raced.recv_timeout(patience).expect("the first race runs");
            run.reached((named, true), |setting| {
                ran.send(()).expect("the first race waits");
                crate::mirror::race::unraced(setting)
            });
            first.join().expect("raced")
        });
        assert_eq!(waited, Some(Ok(())), "the other setting raced meanwhile");
    }
}
