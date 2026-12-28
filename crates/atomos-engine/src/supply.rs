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

use std::time::SystemTime;

use atomos_config::warnings::Warning;
use atomos_modulekit::registry::Registry;

use crate::build::Error;
use crate::index::Catalogue;
use crate::lock::Locking;
use crate::mirror::Mirrors;
use crate::mirror::race::{Chosen, Setting};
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
    /// What the verified indexes say of each package.
    pub(crate) catalogue: Catalogue,
    /// That the lock list is behind the archive (Q-372), where it is.
    pub(crate) behind: Option<Warning>,
    /// That the indexes could not be read, for what installs nothing.
    pub(crate) unread: Option<Warning>,
    /// What the store could not keep of the answer and of the indexes.
    pub(crate) unkept: Vec<Unstored>,
    /// Each place whose answer for a release file was not taken, with why
    /// ([`upstream::Heard::passed_over`]).
    pub(crate) passed_over: Vec<crate::mirror::PassedOver>,
}

/// Where each stage of [`supplied`] is among its caller's stages.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stages {
    /// The archive's release files asked.
    pub(crate) release: usize,
    /// Its indexes read.
    pub(crate) indexes: usize,
}

/// What `plan` installs is installed from: the archive heard as `taken` -- an
/// earlier build's record, the lock list -- says, or as it is now, from
/// `fetch`, and its indexes read; each a stage `progress` hears of, at
/// `at`.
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
    (progress, at): (&dyn Progress, Stages),
) -> Result<Supply, Error> {
    let (heard, origin, behind) = progress::stage(progress, at.release, || {
        crate::lock::heard(
            taken,
            (registry, cache),
            (plan.installs(), mirrors),
            fetch,
            SystemTime::now(),
            &Patience::default(),
        )
    })?;
    // From where this takes what it installs: the build machine's mirrors,
    // or the imports of snapshot.debian.org a record's or a lock list's
    // state is in -- an index held to the hash its path names, and every
    // place passed over for it said with the release files'.
    let passed = std::sync::Mutex::new(heard.passed_over);
    let taken = |path: &str| {
        origin.fetch(path, fetch, None).map(|(bytes, over)| {
            passed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(over);
            bytes
        })
    };
    let mut unkept: Vec<Unstored> = heard.unkept.into_iter().collect();
    let (catalogue, unread, index_unkept) = progress::stage(progress, at.indexes, || {
        catalogue((&heard.indexes, &heard.asked), cache, &taken, plan)
    })?;
    unkept.extend(index_unkept);
    Ok(Supply {
        upstream: heard.asked,
        origin,
        catalogue,
        behind,
        unread,
        unkept,
        passed_over: passed
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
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
pub(crate) fn ahead(
    plan: &Plan,
    (catalogue, universe): (&Catalogue, &crate::resolve::Universe<'_>),
    first: usize,
    admitted: Option<&crate::lock::Admitted>,
) -> Vec<(crate::pool::Package, u32)> {
    let mut wanted: std::collections::BTreeMap<String, (crate::pool::Package, u32)> =
        std::collections::BTreeMap::new();
    for (one, index) in planned(plan, (catalogue, universe)) {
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
    wanted.into_values().collect()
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
pub(crate) fn planned(
    plan: &Plan,
    (catalogue, universe): (&Catalogue, &crate::resolve::Universe<'_>),
) -> Vec<(atomos_modulekit::packages::Chosen, usize)> {
    let mut held = crate::resolve::Held::default();
    let mut rooted = false;
    let mut out = Vec::new();
    for (index, planned) in plan.steps.iter().enumerate() {
        if !planned.installs {
            continue;
        }
        let mut chosen = Vec::new();
        if !std::mem::replace(&mut rooted, true)
            && let Ok(root) =
                crate::resolve::root(universe, atomos_modulekit::packages::Variant::Required)
        {
            chosen.extend(root.all().cloned());
        }
        let mut into = held.clone();
        for one in &chosen {
            into.add(&one.name, &one.version, provided(catalogue, one));
        }
        if let Ok(installed) = crate::resolve::install(universe, &into, &planned.step.installs) {
            chosen.extend(installed.into_iter().flatten());
        }
        for one in chosen {
            held.add(&one.name, &one.version, provided(catalogue, &one));
            out.push((one, index));
        }
    }
    out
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
/// archive as it was asked -- and whether every package a step of `plan`
/// names is one of them.
fn catalogue(
    (indexes, asked): (&[crate::index::Index], &Asked),
    cache: &Cache,
    fetch: Fetch<'_>,
    plan: &Plan,
) -> Result<(Catalogue, Option<Warning>, Vec<Unstored>), Error> {
    let (catalogue, unkept) = match crate::index::read(indexes, cache, fetch) {
        Ok(read) => read,
        Err(error) => return unread(error.to_string(), plan),
    };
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
fn unread(why: String, plan: &Plan) -> Result<(Catalogue, Option<Warning>, Vec<Unstored>), Error> {
    if plan.installs() {
        return Err(Error::IndexesUnread(why));
    }
    Ok((
        Catalogue::default(),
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

    /// Verifies: REQ-SIGN-31. Technique: decision-table. Oracle: specification.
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

    /// Verifies: REQ-SIGN-31. Technique: fault-injection, partition. Oracle: specification.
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
        let Err(error) = catalogue(
            (std::slice::from_ref(&index), &Asked::Nothing),
            &Cache::none(),
            &unserved,
            &installs,
        ) else {
            panic!("a build was supplied without its index");
        };
        let said = error.to_string();
        assert!(said.contains("a step installs packages"), "{said}");
        // No index at all, and nothing said of why: no index names a package.
        let Err(error) = catalogue((&[], &Asked::Nothing), &Cache::none(), &unserved, &installs)
        else {
            panic!("a build was supplied from no index");
        };
        let said = error.to_string();
        assert!(said.contains("no module names an archive"), "{said}");
        // And a build that installs nothing needs no index at all.
        let (catalogue, warning, _) = catalogue(
            (&[], &Asked::Nothing),
            &Cache::none(),
            &unserved,
            &plan(&[]),
        )
        .expect("nothing to install");
        assert!(catalogue.is_empty() && warning.is_none());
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
}
