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
use crate::mirror::choice::{Chosen, Owned, Setting};
use crate::plan::Plan;
use crate::progress::{self, At, Progress};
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
    /// Where the build machine reaches Debian's archives, and why: none for
    /// a build that asks no archive as it is now.
    pub(crate) chosen: Option<Chosen>,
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
}

/// What `plan` installs is installed from: the archive heard as `taken` -- an
/// earlier build's record, the lock list -- says, or as it is now, from
/// `fetch` where the build machine reaches it as `reaching` says -- raced
/// among the candidates, each asked by a sibling of `fetcher`
/// ([`raced_from`]), where it is to be, and only for a build that asks the
/// archive ([`crate::mirror::choice`]) -- and its indexes read; each a
/// stage `progress` hears of, at its place in `at`.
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
    (fetch, reaching, fetcher): (Fetch<'_>, &Setting, &atomos_oci::fetch::Fetcher),
    (progress, at): (&dyn Progress, &At),
) -> Result<Supply, Error> {
    let racing = raced_from(fetcher);
    let (heard, origin, behind, chosen) = progress::stage(progress, at.release, || {
        // Raced only where the archive is asked as it is now: a build from
        // a record takes snapshot.debian.org's imports alone.
        let asks = plan.installs() && taken.0.is_none();
        let setting = Setting {
            raced: reaching.raced.clone().filter(|_| asks),
            ..reaching.clone()
        };
        let now = SystemTime::now();
        let chosen = crate::mirror::choice::chosen(&setting, (registry, cache), &racing, now);
        if asks {
            tracing::info!("Debian's archive: {chosen}");
        }
        let hear = |mirrors: &crate::mirror::Mirrors| {
            crate::lock::heard(
                taken,
                (registry, cache),
                plan.installs(),
                (fetch, mirrors),
                now,
                &Patience::default(),
            )
        };
        let (heard, (origin, behind), chosen) = behind_the_winner(chosen, cache, |mirrors| {
            hear(mirrors).map(|(heard, origin, behind)| (heard, (origin, behind)))
        })?;
        Ok::<_, Error>((heard, origin, behind, asks.then_some(chosen)))
    })?;
    // From where this takes what it installs: the archive, or the imports
    // of snapshot.debian.org a record's or a lock list's state is in.
    let taken = |path: &str, check: upstream::Check<'_>| origin.checked(path, fetch, check);
    let mut unkept: Vec<Unstored> = heard.unkept.into_iter().collect();
    let (catalogue, unread, index_unkept) = progress::stage(progress, at.indexes, || {
        catalogue((&heard.indexes, &heard.asked), cache, &taken, plan)
    })?;
    unkept.extend(index_unkept);
    Ok(Supply {
        upstream: heard.asked,
        chosen,
        origin,
        catalogue,
        behind,
        unread,
        unkept,
    })
}

impl Supply {
    /// `cache`, for a build whose steps from the first that installs
    /// packages on are kept under what each and the steps before it install
    /// from these indexes, as `universe` resolves them, after the moment the
    /// programs stamp (decision 0208): the final plan's keys, the downloads
    /// pinned. A build that asks no archive keeps every step under its key.
    pub(crate) fn installing(
        &self,
        cache: &Cache,
        plan: &Plan,
        universe: &crate::resolve::Universe<'_>,
    ) -> Cache {
        match self.upstream {
            Asked::Nothing => cache.clone(),
            _ => cache.installing(self.upstream.state().map(|_| {
                crate::installed::Installed::of(
                    plan,
                    (&self.catalogue, universe),
                    self.upstream.epoch(),
                )
            })),
        }
    }
}

/// What the archive said, heard by `hear` where `chosen` reaches it -- and,
/// where that was a race's winner whose answer for a file of its own
/// archive was refused -- another suite's, older than this build machine
/// verified before, unsigned, expired ([`upstream::Heard::refused`]) --
/// heard again from Debian's network, which stands behind every raced
/// mirror, the winner given up in `cache` ([`Chosen::given_up`], decision
/// 0155). A refusal of another archive's file is not the winner's doing,
/// nor is a file nobody could fetch: the network stood behind it already
/// ([`crate::mirror::Mirrors::fetched`]), and a build machine that reaches
/// neither is not helped by asking again.
fn behind_the_winner<T>(
    chosen: Chosen,
    cache: &Cache,
    hear: impl Fn(&crate::mirror::Mirrors) -> Result<(upstream::Heard, T), Error>,
) -> Result<(upstream::Heard, T, Chosen), Error> {
    let (heard, rest) = hear(&chosen.mirrors)?;
    let Some(refused) = heard.refused.iter().find(|path| {
        chosen.is_raced() && crate::mirror::archive_of(path) == crate::mirror::choice::RACED
    }) else {
        return Ok((heard, rest, chosen));
    };
    tracing::debug!("the race's winner: its {refused} was refused");
    let given_up = chosen.given_up(cache);
    tracing::info!("Debian's archive: {given_up}");
    let (heard, rest) = hear(&given_up.mirrors)?;
    Ok((heard, rest, given_up))
}

/// The archive's other files -- its release files, its indexes -- fetched
/// by `fetcher` up to a generous size: what is fetched is held to its exact
/// size afterwards, a release file to what one is, an index to what its
/// release file says.
pub(crate) fn files_from(
    fetcher: &atomos_oci::fetch::Fetcher,
) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync + '_ {
    move |url: &str| {
        fetcher
            .bytes(url, FETCHED_AT_MOST)
            .map_err(upstream::Unfetched::from)
    }
}

/// What a race of the archive's mirrors asks each candidate by: a fetcher
/// of `fetcher`'s scheduler of the race's own, which the candidates' threads
/// share and outlive the race with -- the release file each is asked for,
/// up to what one is.
fn raced_from(fetcher: &atomos_oci::fetch::Fetcher) -> Owned {
    let sibling = fetcher.sibling();
    std::sync::Arc::new(move |url: &str| {
        sibling
            .bytes(url, upstream::LARGEST_RELEASE)
            .map_err(upstream::Unfetched::from)
    })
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
            && let Ok(root) = crate::resolve::root(universe)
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
fn provided<'c>(catalogue: &'c Catalogue, chosen: &atomos_modulekit::packages::Chosen) -> &'c str {
    catalogue
        .entry(&chosen.name, &chosen.version, &chosen.architecture)
        .map_or("", |entry| entry.provides.as_str())
}

/// What the archive's indexes say of each package -- `indexes`, of the
/// archive as it was asked -- and whether every package a step of `plan`
/// names is one of them.
fn catalogue(
    (indexes, asked): (&[crate::index::Index], &Asked),
    cache: &Cache,
    fetch: upstream::Checked<'_>,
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
/// plan that installs none,
/// a record without checksums and no rescue shell, said as a warning.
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
                 package's checksum, and no rescue shell was found in them"
            ),
        )),
        Vec::new(),
    ))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::step::Step;

    use super::{ahead, behind_the_winner, catalogue, nothing_named, unread};
    use crate::index::{Catalogue, Index};
    use crate::keys::Key;
    use crate::plan::{Plan, Planned};
    use crate::store::Cache;
    use crate::upstream::{Asked, Unfetched};

    /// A plan of one step, installing `names` where there are any.
    fn plan(names: &[&str]) -> Plan {
        Plan {
            steps: vec![Planned {
                step: Step::new("apt", "packages", Limit::minutes(2)).installs(names.to_vec()),
                module: "apt",
                key: Key::root(),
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
        let unserved = |url: &str, _: crate::upstream::Check<'_>| -> Result<Vec<u8>, Unfetched> {
            Err(Unfetched::Unrecorded {
                path: url.to_owned(),
            })
        };
        let index = Index {
            archive: "archive".to_owned(),
            dists: "archive/dists/trixie".to_owned(),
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
        let catalogue = Catalogue::of(&table, "archive", Some(crate::index::Component::Main))
            .expect("a kept table");
        let universe = crate::resolve::Universe::of(&catalogue);
        let step = |names: &[&str]| Planned {
            step: Step::new("apt", "packages", Limit::minutes(2)).installs(names.to_vec()),
            module: "apt",
            key: Key::root(),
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
            "archive",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table");
        assert_eq!(files(&fewer), ["dash_1_amd64.deb"]);
    }

    /// What the archive said, as the tests of the winner hear it: answered,
    /// or the last answer standing in, the answers for `refused` refused.
    fn heard(answered: bool, refused: &[&str]) -> crate::upstream::Heard {
        let asked = if answered {
            Asked::Answered {
                source: "Debian's archive".to_owned(),
                state: [1; 32],
                releases: Vec::new(),
            }
        } else {
            Asked::Remembered {
                source: "Debian's archive".to_owned(),
                state: [1; 32],
                releases: Vec::new(),
                since: std::time::SystemTime::UNIX_EPOCH,
                why: "older than the one this build machine verified before".to_owned(),
            }
        };
        crate::upstream::Heard {
            asked,
            unkept: None,
            indexes: Vec::new(),
            refused: refused.iter().map(|path| (*path).to_owned()).collect(),
        }
    }

    /// The release's own release file, as the winner serves it.
    const TRIXIE: &str = "debian/dists/trixie/InRelease";

    #[test]
    fn a_race_s_winner_that_gives_no_answer_to_take_is_given_up_for_debian_s_network() {
        use crate::mirror::Mirrors;
        use crate::mirror::choice::{Chosen, How, Kept};
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cache = Cache::at(directory.path()).expect("a cache");
        let mirror = "http://ftp.de.debian.org/debian";
        cache
            .remember_mirror(
                "debian",
                &Kept {
                    base: mirror.to_owned(),
                    raced: 1_791_450_000,
                    throughput: 0,
                },
            )
            .expect("kept");
        let won = || Chosen {
            mirrors: Mirrors::network().with("debian", mirror),
            how: How::Remembered {
                raced: std::time::SystemTime::UNIX_EPOCH,
            },
        };
        let asked = std::sync::Mutex::new(Vec::new());
        // The winner answers nothing to take; the network does.
        let hear = |mirrors: &Mirrors| {
            let base = mirrors.base("debian");
            asked.lock().expect("held by nobody").push(base.clone());
            let answered = base != mirror;
            Ok((heard(answered, if answered { &[] } else { &[TRIXIE] }), ()))
        };
        let (heard_now, (), chosen) = behind_the_winner(won(), &cache, hear).expect("heard");
        assert!(matches!(heard_now.asked, Asked::Answered { .. }));
        assert_eq!(chosen.mirrors, Mirrors::network());
        assert_eq!(
            chosen.how,
            How::GivenUp {
                mirror: mirror.to_owned()
            }
        );
        assert_eq!(
            *asked.lock().expect("held by nobody"),
            [mirror, "http://deb.debian.org/debian"]
        );
        assert_eq!(
            cache.mirror("debian").expect("kept").raced,
            0,
            "raced again next"
        );
        assert_eq!(
            chosen.to_string(),
            "http://deb.debian.org/debian: http://ftp.de.debian.org/debian gave no answer this \
             build machine can take, and is raced again at the next build"
        );

        // A winner that answers is kept; and so is a mirror the builder
        // named, or the network, which nothing stands behind.
        let answering = |_: &Mirrors| Ok((heard(true, &[]), ()));
        let (_, (), kept) = behind_the_winner(won(), &cache, answering).expect("heard");
        assert_eq!(kept, won());
        let silent = |_: &Mirrors| Ok((heard(false, &[TRIXIE]), ()));
        for alone in [
            Chosen {
                mirrors: Mirrors::network().only("debian", mirror),
                how: How::Named,
            },
            Chosen {
                mirrors: Mirrors::network(),
                how: How::Raced {
                    candidates: 2,
                    took: std::time::Duration::ZERO,
                },
            },
        ] {
            let (heard_now, (), chosen) =
                behind_the_winner(alone.clone(), &cache, silent).expect("heard");
            assert!(matches!(heard_now.asked, Asked::Remembered { .. }));
            assert_eq!(chosen, alone);
        }
        // A cache that keeps nothing gives the winner up all the same.
        let (_, (), chosen) = behind_the_winner(won(), &Cache::none(), silent).expect("heard");
        assert_eq!(chosen.mirrors, Mirrors::network());
    }

    #[test]
    fn a_winner_is_kept_where_another_archive_failed_or_nothing_could_be_fetched() {
        use crate::mirror::Mirrors;
        use crate::mirror::choice::{Chosen, How, Kept};
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cache = Cache::at(directory.path()).expect("a cache");
        let mirror = "http://ftp.de.debian.org/debian";
        let kept = Kept {
            base: mirror.to_owned(),
            raced: 1_791_450_000,
            throughput: 0,
        };
        cache.remember_mirror("debian", &kept).expect("kept");
        let won = Chosen {
            mirrors: Mirrors::network().with("debian", mirror),
            how: How::Remembered {
                raced: std::time::SystemTime::UNIX_EPOCH,
            },
        };
        // The security archive's file refused -- Debian's network serves it,
        // not the winner -- and a build machine that could fetch nothing at
        // all: neither is the winner's doing, and neither is asked again.
        for refused in [
            &["debian-security/dists/trixie-security/InRelease"][..],
            &[][..],
        ] {
            let asked = std::sync::Mutex::new(0);
            let hear = |_: &Mirrors| {
                *asked.lock().expect("held by nobody") += 1;
                Ok((heard(false, refused), ()))
            };
            let (heard_now, (), chosen) =
                behind_the_winner(won.clone(), &cache, hear).expect("heard");
            assert!(matches!(heard_now.asked, Asked::Remembered { .. }));
            assert_eq!(chosen, won, "{refused:?}");
            assert_eq!(*asked.lock().expect("held by nobody"), 1, "{refused:?}");
            assert_eq!(cache.mirror("debian"), Some(kept.clone()), "{refused:?}");
        }
    }
}
