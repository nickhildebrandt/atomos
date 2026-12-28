// SPDX-License-Identifier: Apache-2.0

//! `atomos cache`: where the build machine's cache stands, pruned now,
//! emptied, or a record kept elsewhere registered -- and what every command
//! that fills the cache does at its end, registering what it used as its
//! root and collecting what nothing reaches (the owner, 2026-12-15;
//! [the cache](../../../docs/build/cache.md#it-does-not-grow-without-bound)).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Error, bail};
use atomos_cache::collection::{Amount, Bound, Collected, Policy, RootStanding, Survey};
use atomos_cache::lease::Lease;
use atomos_cache::roots::{Anchor, Identity, Project, Registration, Root, Roots};
use atomos_cache::usage::Reference;
use atomos_engine::store::Cache;
use atomos_gettext::Message;
use atomos_output::{Output, Summary};
use atomos_quantity_notation::{Notation, Stored};

use crate::command_line::arguments::{Kept, a_cache_size};

/// The variable a build machine's operator caps the cache with, where the
/// flag does not (Q-213).
const VARIABLE: &str = "ATOMOS_CACHE_SIZE";

/// `atomos cache <verb>`.
///
/// # Errors
///
/// Where the cache is cannot be worked out or is not one a build may use,
/// the cap given is no size, or a file to keep is none this cache knows.
pub(crate) fn command(what: &Kept, output: &Output) -> Result<(), Error> {
    match what {
        Kept::Show { cache } => {
            let root = suited(cache.as_ref(), false)?;
            output.summary(&shown(
                &root,
                &atomos_cache::places::domain(&root).survey(&Policy::reached(None)),
            ));
        }
        Kept::Prune {
            cache,
            cache_size,
            rehearsal,
        } => {
            let root = suited(cache.as_ref(), rehearsal.dry_run)?;
            let policy = Policy::reached(operator_cap(*cache_size)?);
            let domain = atomos_cache::places::domain(&root);
            if rehearsal.dry_run {
                let rehearsed = domain.rehearsed(&policy);
                output.summary(&collected_in(
                    &root,
                    Some(&rehearsed),
                    "Cache would be pruned",
                ));
            } else {
                let collected = domain.collect(&policy);
                tidied(&root);
                output.summary(&collected_in(&root, collected.as_ref(), "Cache pruned"));
            }
        }
        Kept::Clean { cache } => {
            let root = suited(cache.as_ref(), false)?;
            let collected = atomos_cache::places::domain(&root).collect(&Policy::emptied());
            output.summary(&collected_in(&root, collected.as_ref(), "Cache cleaned"));
        }
        Kept::Keep { file, cache } => {
            let root = suited(cache.as_ref(), false)?;
            output.summary(&kept(&root, file)?);
        }
    }
    Ok(())
}

/// The cache `--cache` names, or the user's, where a build may use it: made
/// where it is not there -- refused instead in a `rehearsal`, which writes
/// nothing (CLI-060).
fn suited(cache: Option<&PathBuf>, rehearsal: bool) -> Result<PathBuf, Error> {
    let root = crate::program::cache_root(cache)?;
    if rehearsal {
        anyhow::ensure!(
            root.is_dir(),
            "{} is no cache: a rehearsal makes none, and a cache that is not there holds \
             nothing to prune",
            root.display()
        );
    } else {
        std::fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    }
    atomos_cache::suited(&root)?;
    Ok(root)
}

/// `file` registered as a root of the cache at `root`: a record moved,
/// copied or archived, by the root of a record of the same bytes; or a
/// scan's report, by the feeds it names.
fn kept(root: &Path, file: &Path) -> Result<Summary, Error> {
    let roots = Roots::of(root);
    let display = file.display().to_string();
    let reaches = if let Some(reaches) = roots.kept(file)? {
        reaches
    } else {
        let bytes = std::fs::read(file).with_context(|| format!("reading {display}"))?;
        let Ok(pinned) = atomos_scan::report::read(&bytes) else {
            bail!(
                "no root of the cache at {} is of a file of the bytes of {display}, and it is \
                 no scan's report: what it was built from is not known here, and a build from \
                 it fetches again what it needs",
                root.display()
            );
        };
        let references = atomos_scan::fetch::references(&pinned);
        let reaches = references.len();
        roots.register(
            &Root {
                anchor: Anchor::File(file.to_owned()),
                identity: Some(Identity::of_bytes(&bytes)),
                project: None,
                references,
            },
            Registration::Replacing,
        )?;
        reaches
    };
    let mut summary = Summary::new("Kept");
    summary.row(["Cache", &root.display().to_string()]);
    summary.row(["File", &display]);
    summary.row([
        "Reaches",
        &format!(
            "{}, kept for as long as the file holds what it holds",
            ENTRIES.english_counted(reaches as u64)
        ),
    ]);
    Ok(summary)
}

/// A collection of the cache at `root`, as its summary says it under
/// `title`.
fn collected_in(root: &Path, collected: Option<&Collected>, title: &str) -> Summary {
    let mut summary = Summary::new(title);
    summary.row(["Cache", &root.display().to_string()]);
    summary.row(["Pruned", &said(collected)]);
    summary
}

/// Where the cache at `root` stands, as `survey` says it.
fn shown(root: &Path, survey: &Survey) -> Summary {
    let mut summary = Summary::new("Cache");
    summary.row(["Cache", &root.display().to_string()]);
    let total = survey
        .places
        .iter()
        .map(|(_, standing)| standing.kept.bytes + standing.recent.bytes + standing.unreached.bytes)
        .sum::<u64>();
    summary.row(["Holds", &Stored(total).written(&Notation::ENGLISH)]);
    summary.row([
        "Running builds",
        &match survey.running {
            0 => "none".to_owned(),
            running => running.to_string(),
        },
    ]);
    summary.section("Places");
    for (place, standing) in &survey.places {
        summary.row([
            *place,
            &format!(
                "{} kept, {} used lately, {} the next collection takes",
                amount(standing.kept),
                amount(standing.recent),
                amount(standing.unreached)
            ),
        ]);
    }
    summary.section("Roots");
    if survey.roots.is_empty() && survey.unreadable == 0 {
        summary.row([
            "none",
            "nothing reached: every entry goes an hour after its last use",
        ]);
    }
    for root in &survey.roots {
        summary.row([&root.anchor.to_string(), &standing(root)]);
    }
    if survey.unreadable > 0 {
        summary.row([
            "unreadable",
            &format!(
                "{} atomos did not write, which reach nothing",
                ROOTS.english_counted(survey.unreadable as u64)
            ),
        ]);
    }
    summary
}

/// One root, as `atomos cache show` says it: whether it is still
/// anchored, what it reaches, what it alone reaches -- what would go with
/// it -- and whose it is.
fn standing(root: &RootStanding) -> String {
    let state = if root.live {
        "reaches"
    } else {
        "gone, and reaches"
    };
    let mut said = format!(
        "{state} {}, {} of them alone",
        ENTRIES.english_counted(root.references as u64),
        match root.exclusive.entries {
            0 => "none".to_owned(),
            count => format!(
                "{count}, {}",
                Stored(root.exclusive.bytes).written(&Notation::ENGLISH)
            ),
        }
    );
    if let Some(project) = &root.project {
        let _ = write!(said, "; the project {}", project.display());
    }
    said
}

/// How many entries and how many bytes.
fn amount(amount: Amount) -> String {
    match amount.entries {
        0 => "nothing".to_owned(),
        count => format!(
            "{}, {}",
            ENTRIES.english_counted(count),
            Stored(amount.bytes).written(&Notation::ENGLISH)
        ),
    }
}

/// What a collection did, in one line; `None` when another collection of
/// the cache was running, and was left to it.
pub(crate) fn said(collected: Option<&Collected>) -> String {
    let Some(collected) = collected else {
        return "left to another collection of it running at the same time".to_owned();
    };
    let mut said = vec![freed(collected)];
    if let (Some(cap), Some(own)) = (collected.project_cap, collected.project) {
        let (reach, capped) = compared(own.bytes, cap);
        said.push(format!(
            "the project's roots alone reach {reach}, {} its cap of {capped}",
            within(own.bytes, cap),
        ));
    }
    said.push(match collected.cap {
        None => format!(
            "{} kept",
            Stored(collected.kept.bytes).written(&Notation::ENGLISH)
        ),
        Some(cap) => {
            let (kept, capped) = compared(collected.kept.bytes, cap);
            format!(
                "{kept} kept, {} the build machine's cap of {capped}",
                within(collected.kept.bytes, cap),
            )
        }
    });
    if collected.roots > 0 {
        said.push(GONE.english_counted(collected.roots));
    }
    if collected.retained.entries > 0 {
        said.push(format!(
            "{} retained besides, outside every cap: the recipes' sources",
            Stored(collected.retained.bytes).written(&Notation::ENGLISH)
        ));
    }
    said.join("; ")
}

/// What a collection freed, and why: nothing reached it, or which cap.
fn freed(collected: &Collected) -> String {
    let why: Vec<String> = [
        (collected.unreached, "nothing uses"),
        (collected.over_project, "over the project's cap"),
        (collected.over_cap, "over the build machine's cap"),
    ]
    .into_iter()
    .filter(|(amount, _)| amount.entries > 0)
    .map(|(amount, why)| format!("{} {why}", ENTRIES.english_counted(amount.entries)))
    .collect();
    if why.is_empty() {
        return "nothing freed".to_owned();
    }
    let bytes = collected.unreached.bytes + collected.over_project.bytes + collected.over_cap.bytes;
    format!(
        "{} freed: {}",
        Stored(bytes).written(&Notation::ENGLISH),
        why.join(", ")
    )
}

/// `bytes` and the `cap` they are held against, each rounded, or each
/// with its exact count of bytes where the two round alike and the
/// comparison would read against itself (§5d rule 54: a figure a person
/// compares follows in bytes).
fn compared(bytes: u64, cap: u64) -> (String, String) {
    let rounded = (
        Stored(bytes).written(&Notation::ENGLISH),
        Stored(cap).written(&Notation::ENGLISH),
    );
    if bytes != cap && rounded.0 == rounded.1 {
        (
            Stored(bytes).exactly(&Notation::ENGLISH),
            Stored(cap).exactly(&Notation::ENGLISH),
        )
    } else {
        rounded
    }
}

/// Whether `bytes` are within `cap`, as a summary says it: over it only by
/// what running builds hold, which no collection takes.
fn within(bytes: u64, cap: u64) -> &'static str {
    if bytes <= cap {
        "under"
    } else {
        "over, by what running builds hold,"
    }
}

/// A count of the cache's entries.
const ENTRIES: Message = Message::counted("%s entry", "%s entries");

/// A count of roots atomos did not write.
const ROOTS: Message = Message::counted("%s root", "%s roots");

/// A count of the roots of records that are gone, taken away.
const GONE: Message = Message::counted(
    "the root of a record that is gone taken away",
    "the roots of %s records that are gone taken away",
);

/// How much the whole cache may keep, as the build machine's operator
/// says: `--cache-size`, or [`VARIABLE`] where it said nothing; no cap
/// where neither says (Q-213; the owner, 2026-12-15: without one,
/// reachability alone decides).
///
/// # Errors
///
/// A variable that is not a size, naming it.
pub(crate) fn operator_cap(said: Option<u64>) -> Result<Option<u64>, Error> {
    cap_from(said, std::env::var_os(VARIABLE))
}

/// [`operator_cap`], from what the flag and the variable say.
fn cap_from(said: Option<u64>, variable: Option<std::ffi::OsString>) -> Result<Option<u64>, Error> {
    match (said, variable) {
        (Some(bytes), _) => Ok(Some(bytes)),
        (None, Some(variable)) => {
            let text = variable.to_string_lossy();
            a_cache_size(&text)
                .map(Some)
                .map_err(|why| anyhow::anyhow!("{VARIABLE}={text}: {why}"))
        }
        (None, None) => Ok(None),
    }
}

/// What a command that filled the cache at `root` used of it, registered as
/// the root of `anchor` -- what its file holds read now -- `how` says how.
///
/// # Errors
///
/// Where the root cannot be written, naming the cache.
pub(crate) fn registered(
    root: &Path,
    anchor: &Anchor,
    used: &BTreeSet<Reference>,
    how: Registration,
) -> Result<(), Error> {
    registered_as(
        root,
        &Root {
            anchor: anchor.clone(),
            identity: None,
            project: None,
            references: used.clone(),
        },
        how,
    )
}

/// `root_of` registered as a root of the cache at `root`, `how` says how.
fn registered_as(root: &Path, root_of: &Root, how: Registration) -> Result<(), Error> {
    Roots::of(root).register(root_of, how).with_context(|| {
        format!(
            "keeping what {} uses in the cache at {}",
            root_of.anchor,
            root.display()
        )
    })
}

/// What a command's builds are bounded by: the build machine's cap on the
/// whole cache, and their project's on what the project's roots alone reach.
#[derive(Debug, Clone, Default)]
pub(crate) struct Caps {
    /// The build machine's operator's (Q-213).
    pub(crate) machine: Option<u64>,
    /// The project the builds are of, where they are one's.
    pub(crate) project: Option<Project>,
    /// The project's `cache.size`, where it says.
    pub(crate) project_size: Option<u64>,
}

impl Caps {
    /// What a command's builds of `places` are bounded by: the operator's
    /// cap, said by `--cache-size` as `said` or else by its variable, and
    /// that of the project they are machines of -- a command builds the
    /// machines of one project, or files of none -- where they are one's.
    ///
    /// # Errors
    ///
    /// Where the operator's cap is no size, or the project cannot be read.
    pub(crate) fn of(places: &[crate::reading::Place], said: Option<u64>) -> Result<Self, Error> {
        let read = places
            .first()
            .map(crate::reading::project_cache)
            .transpose()?
            .flatten();
        let (project, project_size) =
            read.map_or((None, None), |(project, size)| (Some(project), size));
        Ok(Self {
            machine: operator_cap(said)?,
            project,
            project_size,
        })
    }

    /// Whether either cap is set.
    fn any(&self) -> bool {
        self.machine.is_some() || self.project_size.is_some()
    }

    /// The policy a command collects by under them.
    fn policy(&self) -> Policy {
        Policy::reached(self.machine).bounding(self.project.as_ref().zip(self.project_size).map(
            |(project, bytes)| Bound {
                project: project.file.clone(),
                bytes,
            },
        ))
    }
}

/// A command's hold on the cache it builds in -- `atomos build`, `atomos
/// test`, `atomos lock update`, `atomos install` and `atomos publish`, of a
/// machine or of each machine of a project in turn -- from when its first
/// build opens the cache until the command ends (decision 0091 as amended
/// 2026-12-22, measurement 0204).
///
/// As its first build opens the cache, it takes the cache's lease for the
/// project, where the command builds a project's machines: from then on
/// every root of the project, wherever its checkout was and dead or not, is
/// wanted while the command runs ([`atomos_cache::lease`]) -- what an
/// earlier checkout reached is what each machine is about to ask for, and no
/// collection takes it from a machine not yet built, the command's own under
/// a cap nor another command's beside it. Where a cap is set, room is then
/// made once, that lease and the build's own held. And the cache is
/// collected once, when the command ends, its lease given up first: whether
/// its builds went through or not, as nothing of it is running any more --
/// never between two of its builds. A command refused before any build
/// opened the cache leaves it as it was, made or not.
pub(crate) struct Commanding {
    /// Where the cache is.
    root: PathBuf,
    /// What its builds are bounded by.
    caps: Caps,
    /// What the command holds of the cache, once its first build opened it.
    opened: std::sync::Mutex<Option<Opened>>,
}

/// What a command holds of the cache once its first build opened it.
struct Opened {
    /// The project's lease, where the command builds a project's machines.
    lease: Option<Lease>,
    /// What making room took, where a cap had it made.
    began: Option<Collected>,
}

impl Commanding {
    /// A command's hold on the cache `cache` names, or the user's, for builds
    /// bounded by `caps` -- nothing of it taken until a build opens it.
    ///
    /// # Errors
    ///
    /// Where the cache cannot be worked out.
    pub(crate) fn taken(cache: Option<&PathBuf>, caps: Caps) -> Result<Self, Error> {
        Ok(Self {
            root: crate::program::cache_root(cache)?,
            caps,
            opened: std::sync::Mutex::new(None),
        })
    }

    /// `builds`, a command's builds of `places`, under one hold on the cache
    /// `cache` names, or the user's -- bounded by the operator's cap `said`
    /// and by the project's -- and the cache collected once they are done,
    /// whatever became of them, said by `output` where the command says its
    /// builds: what `builds` answered, its error as it was.
    ///
    /// # Errors
    ///
    /// Where the cache or its caps cannot be worked out, and what `builds`
    /// said.
    pub(crate) fn holding<T>(
        cache: Option<&PathBuf>,
        (places, said): (&[crate::reading::Place], Option<u64>),
        output: Option<&Output>,
        builds: impl FnOnce(&Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let command = Self::taken(cache, Caps::of(places, said)?)?;
        let built = builds(&command);
        if let (Some(collection), Some(output)) = (command.ended(), output) {
            output.summary(&collection.summary());
        }
        built
    }

    /// Where the cache is.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// The cache opened by one of the command's builds: the first takes the
    /// project's lease, and where a cap is set makes room -- what nothing
    /// reaches, and past a cap what has gone longest unused, never what a
    /// build of the command holds, nor what any root of its project reaches.
    fn opening(&self) -> Result<(), Error> {
        let mut opened = self
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if opened.is_none() {
            let lease = self
                .caps
                .project
                .as_ref()
                .map(|project| Lease::taken(&self.root, None, Some(&project.name)))
                .transpose()
                .context("opening the cache")?;
            let began = self
                .caps
                .any()
                .then(|| atomos_cache::places::domain(&self.root).collect(&self.caps.policy()))
                .flatten();
            *opened = Some(Opened { lease, began });
        }
        Ok(())
    }

    /// The command ended, its lease given up, and the cache collected: what
    /// nothing reaches goes, and past each cap what has gone longest unused
    /// of what it bounds, and the kept runs of failed tests that expired --
    /// what making room took said with it. None where no build of it opened
    /// the cache. Nothing it does fails: a collection that finds another
    /// running leaves the cache to it.
    pub(crate) fn ended(self) -> Option<Collection> {
        let Self { root, caps, opened } = self;
        let Opened { lease, began } = opened
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)?;
        drop(lease);
        let ended = atomos_cache::places::domain(&root).collect(&caps.policy());
        tidied(&root);
        let collected = match (began, ended) {
            (Some(began), Some(ended)) => Some(began.then(ended)),
            (began, ended) => ended.or(began),
        };
        Some(Collection { root, collected })
    }
}

/// What a command's collection of the cache did.
#[derive(Debug)]
pub(crate) struct Collection {
    /// Where the cache is.
    pub(crate) root: PathBuf,
    /// What it took and kept; none where another collection ran then.
    pub(crate) collected: Option<Collected>,
}

impl Collection {
    /// As the command says it, once its builds are said.
    pub(crate) fn summary(&self) -> Summary {
        collected_in(&self.root, self.collected.as_ref(), "Cache pruned")
    }
}

/// The cache a build keeps its results in, as far as keeping it in bounds
/// goes.
pub(crate) struct Caching {
    /// The cache, opened for the build: its lease held while it lives.
    store: Cache,
    /// Where it is.
    root: PathBuf,
    /// The project the build is of, where it is one's.
    project: Option<Project>,
}

impl Caching {
    /// The cache `command` holds, fresh or not, for a build whose record is
    /// `record`: its lease taken, and with it what the root of that record
    /// reaches held for it while it runs -- and then, where a cap says how
    /// much room there is and the command made none yet, room made before
    /// the build writes anything ([`Commanding`]).
    ///
    /// # Errors
    ///
    /// Where the cache cannot be opened, or is not one a build may use.
    pub(crate) fn opened(command: &Commanding, fresh: bool, record: &Path) -> Result<Self, Error> {
        let store = Cache::anchored(&command.root, &Anchor::File(record.to_owned()))
            .context("opening the cache")?;
        command.opening()?;
        Ok(Self {
            store: if fresh { store.fresh() } else { store },
            root: command.root.clone(),
            project: command.caps.project.clone(),
        })
    }

    /// The cache, for the build to read and keep its results in.
    pub(crate) fn store(&self) -> &Cache {
        &self.store
    }

    /// What the build used of the cache registered as the root of the
    /// record it is about to put at `record`, whose bytes are `bytes` --
    /// before the record is in place, so that a build killed between the
    /// two leaves the record before it with its root.
    ///
    /// # Errors
    ///
    /// Where the root cannot be written, naming the cache.
    pub(crate) fn registered(&self, record: &Path, bytes: &[u8]) -> Result<(), Error> {
        registered_as(
            &self.root,
            &Root {
                anchor: Anchor::File(record.to_owned()),
                identity: Some(Identity::of_bytes(bytes)),
                project: self.project.clone(),
                references: self.store.used(),
            },
            Registration::Replacing,
        )
    }

    /// Every entry the build used; its lease let go with the cache.
    pub(crate) fn used(self) -> BTreeSet<Reference> {
        self.store.used()
    }
}

/// What lies beside the cache's places, kept in bounds as they are: the
/// kept runs of failed tests that expired, and the images the lock list
/// was raised from for a project that is gone.
fn tidied(root: &Path) {
    crate::testing::expired(root);
    crate::lock::abandoned(root);
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_cache::collection::{Amount, Collected, RootStanding, Standing, Survey};
    use atomos_cache::roots::{Anchor, Identity, Project, Registration, Root};
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        Caching, Caps, Commanding, cap_from, collected_in, compared, kept, registered,
        registered_as, said, shown,
    };

    #[test]
    fn the_build_machine_s_cap_is_the_flag_s_or_the_variable_s() {
        // Q-213: settable, the flag before the variable; and without either,
        // no cap at all -- reachability alone (the owner, 2026-12-15).
        let given = |value: &str| Some(std::ffi::OsString::from(value));
        assert_eq!(
            cap_from(Some(1 << 30), given("80GiB")).expect("said"),
            Some(1 << 30)
        );
        assert_eq!(
            cap_from(None, given("80GiB")).expect("said"),
            Some(80 << 30)
        );
        assert_eq!(cap_from(None, None).expect("unsaid"), None);
        let refused = cap_from(None, given("80GB")).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.starts_with("ATOMOS_CACHE_SIZE=80GB: "), "{said}");
    }

    #[test]
    fn a_collection_is_said_in_one_line_with_what_it_freed_and_by_which_cap() {
        let amount = |entries, bytes| Amount { entries, bytes };
        let collected = |unreached, over_project, over_cap| Collected {
            unreached,
            over_project,
            over_cap,
            kept: amount(3, 3 << 30),
            ..Collected::default()
        };
        assert_eq!(
            said(None),
            "left to another collection of it running at the same time"
        );
        let none = Amount::default();
        assert_eq!(
            said(Some(&collected(none, none, none))),
            "nothing freed; 3.2\u{a0}GB kept"
        );
        assert_eq!(
            said(Some(&Collected {
                cap: Some(4 << 30),
                roots: 1,
                ..collected(amount(2, 1 << 20), none, none)
            })),
            "1.0\u{a0}MB freed: 2 entries nothing uses; 3.2\u{a0}GB kept, under the build \
             machine's cap of 4.3\u{a0}GB; the root of a record that is gone taken away"
        );
        assert_eq!(
            said(Some(&Collected {
                cap: Some(2 << 30),
                roots: 2,
                ..collected(none, none, amount(1, 1 << 20))
            })),
            "1.0\u{a0}MB freed: 1 entry over the build machine's cap; 3.2\u{a0}GB kept, over, by \
             what running builds hold, the build machine's cap of 2.1\u{a0}GB; the roots of 2 \
             records that are gone taken away"
        );
        assert_eq!(
            said(Some(&Collected {
                project: Some(amount(2, 1 << 30)),
                project_cap: Some(1 << 30),
                ..collected(amount(1, 1 << 20), amount(1, 1 << 20), amount(1, 1 << 20))
            })),
            "3.1\u{a0}MB freed: 1 entry nothing uses, 1 entry over the project's cap, 1 entry \
             over the build machine's cap; the project's roots alone reach 1.1\u{a0}GB, under its \
             cap of 1.1\u{a0}GB; 3.2\u{a0}GB kept"
        );
        assert_eq!(
            said(Some(&Collected {
                retained: amount(2, 5 << 30),
                ..collected(none, none, none)
            })),
            "nothing freed; 3.2\u{a0}GB kept; 5.4\u{a0}GB retained besides, outside every cap: \
             the recipes' sources"
        );
    }

    #[test]
    fn an_amount_held_against_a_cap_it_rounds_alike_is_said_in_bytes() {
        // Requirement: §5d rule 54, a figure a person compares follows in
        // bytes. Technique: boundary values around a cap; oracle: the
        // exact counts.
        assert_eq!(
            compared(2_149_000_000, 2 << 30),
            (
                "2.1\u{a0}GB (2149000000 bytes)".to_owned(),
                "2.1\u{a0}GB (2147483648 bytes)".to_owned()
            )
        );
        assert_eq!(
            compared(2 << 30, 2 << 30),
            ("2.1\u{a0}GB".to_owned(), "2.1\u{a0}GB".to_owned())
        );
        assert_eq!(
            compared(3_200_000_000, 4 << 30),
            ("3.2\u{a0}GB".to_owned(), "4.3\u{a0}GB".to_owned())
        );
    }

    #[test]
    fn where_the_cache_stands_is_said_place_by_place_and_root_by_root() {
        let standing = Standing {
            kept: Amount {
                entries: 2,
                bytes: 2048,
            },
            recent: Amount {
                entries: 1,
                bytes: 10,
            },
            unreached: Amount::default(),
        };
        let survey = Survey {
            places: vec![("steps", standing), ("tests", Standing::default())],
            roots: vec![
                RootStanding {
                    anchor: Anchor::File("/srv/gw.manifest.json".into()),
                    live: true,
                    project: Some(PathBuf::from("/srv/atomos.project.yaml")),
                    references: 2,
                    exclusive: Amount {
                        entries: 1,
                        bytes: 1024,
                    },
                },
                RootStanding {
                    anchor: Anchor::Named("scan".to_owned()),
                    live: false,
                    project: None,
                    references: 0,
                    exclusive: Amount::default(),
                },
            ],
            unreadable: 1,
            running: 1,
        };
        // The summary's text as Debug writes it, each line below escaped
        // the same way: a no-break space as "\u{a0}".
        let text = format!("{:?}", shown(Path::new("/var/cache/atomos"), &survey));
        for line in [
            "2.1\u{a0}kB",
            "2 entries, 2.0\u{a0}kB kept, 1 entry, 10\u{a0}B used lately, nothing the next \
             collection takes",
            "/srv/gw.manifest.json",
            "reaches 2 entries, 1, 1.0\u{a0}kB of them alone; the project \
             /srv/atomos.project.yaml",
            "gone, and reaches 0 entries, none of them alone",
            "1 root atomos did not write",
        ] {
            let escaped = format!("{line:?}");
            let line = escaped.trim_matches('"');
            assert!(text.contains(line), "{line} in {text}");
        }
        let empty = Survey {
            places: Vec::new(),
            roots: Vec::new(),
            unreadable: 0,
            running: 0,
        };
        let text = format!("{:?}", shown(Path::new("/c"), &empty));
        assert!(text.contains("nothing reached"), "{text}");
        assert!(text.contains("none"), "{text}");
    }

    #[test]
    fn more_than_one_unreadable_root_is_counted() {
        let survey = Survey {
            places: Vec::new(),
            roots: Vec::new(),
            unreadable: 2,
            running: 0,
        };
        let text = format!("{:?}", shown(Path::new("/c"), &survey));
        assert!(text.contains("2 roots atomos did not write"), "{text}");
        assert!(!text.contains("nothing reached"), "{text}");
    }

    /// A directory of its own for a test, empty.
    fn a_cache(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-cli-{name}-"))
            .tempdir()
            .expect("a cache")
    }

    #[test]
    fn a_root_that_cannot_be_written_is_said_with_the_cache_it_is_of() {
        let cache = a_cache("unwritable-root");
        let root = cache.path();
        // The roots' directory is a file: nothing can be registered in it.
        std::fs::write(root.join("roots"), b"").expect("in the way");
        let record = root.join("gw.manifest.json");
        std::fs::write(&record, b"{}").expect("a record");
        let refused = registered(
            root,
            &Anchor::File(record),
            &std::collections::BTreeSet::new(),
            atomos_cache::roots::Registration::Replacing,
        )
        .expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.starts_with("keeping what "), "{said}");
        assert!(said.contains(&root.display().to_string()), "{said}");
    }

    /// An entry of the steps of the cache at `root` under `key`, last used
    /// at the epoch: one nothing reaches is taken by any collection.
    fn an_old_step(root: &Path, key: &str) -> PathBuf {
        atomos_cache::Store::open(root.join("steps"))
            .expect("a store")
            .put(key, b"a step's result")
            .expect("kept");
        let entry = root.join("steps").join(&key[..2]).join(&key[2..]);
        std::fs::File::options()
            .write(true)
            .open(&entry)
            .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
            .expect("aged");
        entry
    }

    #[test]
    fn a_build_registers_its_root_before_its_record_and_its_command_says_both_collections_as_one() {
        let cache = a_cache("caching");
        let root = cache.path();
        let record = root.join("gw.manifest.json");
        let project = Project {
            file: root.join("atomos.project.yaml"),
            name: "office".to_owned(),
        };
        // Something nobody uses, from long ago: the cap's room as the build
        // begins takes it, and the end's collection finds nothing more.
        let entry = an_old_step(root, "aabbcc");
        let command = Commanding::taken(
            Some(&root.to_owned()),
            Caps {
                machine: Some(1 << 30),
                project: Some(project.clone()),
                project_size: Some(1 << 30),
            },
        )
        .expect("taken");
        assert_eq!(command.root(), root);
        let caching = Caching::opened(&command, false, &record).expect("opened");
        assert!(!entry.exists(), "taken as the build began");
        assert!(caching.store().used().is_empty());
        caching
            .registered(&record, b"{}")
            .expect("registered ahead of the record");
        let roots = atomos_cache::roots::Roots::of(root).all();
        assert_eq!(roots.len(), 1, "the record's root");
        let registered = roots[0].root.as_ref().expect("reads");
        assert_eq!(registered.project.as_ref(), Some(&project));
        assert!(!registered.live(), "not yet: the record is not in place");
        std::fs::write(&record, b"{}").expect("the record placed");
        assert!(caching.used().is_empty());
        let collection = command.ended().expect("opened");
        let collected = collection
            .collected
            .as_ref()
            .expect("nobody else collecting");
        assert_eq!(collected.unreached.entries, 1);
        assert_eq!(collected.cap, Some(1 << 30));
        assert_eq!(collected.project_cap, Some(1 << 30));
        assert_eq!(
            collection.summary(),
            collected_in(root, Some(collected), "Cache pruned")
        );
        assert_eq!(atomos_cache::roots::Roots::of(root).all().len(), 1, "alive");
        // Without a cap no room is made as a build begins, and a fresh
        // build is a build too.
        let command = Commanding::taken(Some(&root.to_owned()), Caps::default()).expect("taken");
        let caching = Caching::opened(&command, true, &record).expect("opened");
        drop(caching.used());
        let collected = command
            .ended()
            .expect("opened")
            .collected
            .expect("collected");
        assert_eq!(collected.unreached.entries, 0);
    }

    #[test]
    fn a_command_s_builds_are_held_and_collected_once_done_their_error_as_it_was() {
        // Technique: error guessing over a command's outcomes -- a build that
        // fails once it opened the cache, a command that opens none, caps or
        // a cache that cannot be worked out. Oracle: decision 0091 as amended
        // 2026-12-22, point 1: collected when the command ends, whether its
        // builds went through or not, never hiding the command's own error.
        let cache = a_cache("holding");
        let root = cache.path().to_owned();
        let entry = an_old_step(&root, "445566");
        let file = [crate::reading::Place::File(root.join("gw.atomos.yaml"))];
        let output = atomos_output::Output::new(false);
        let failed: anyhow::Result<()> =
            Commanding::holding(Some(&root), (&file, None), Some(&output), |command| {
                drop(Caching::opened(
                    command,
                    false,
                    &root.join("gw.manifest.json"),
                )?);
                anyhow::bail!("the build's own error")
            });
        assert_eq!(
            failed.map_err(|error| error.to_string()),
            Err("the build's own error".to_owned())
        );
        assert!(!entry.exists(), "collected all the same");
        // A command no build of which opened the cache: what it answered,
        // and no cache made.
        let nowhere = root.join("not-yet");
        let answered = Commanding::holding(Some(&nowhere), (&file, None), None, |command| {
            Ok(command.root().to_owned())
        });
        assert_eq!(answered.expect("answered"), nowhere);
        assert!(!nowhere.exists(), "no cache made");
        // Caps that cannot be worked out, and a cache that cannot: refused
        // before any build.
        let gone = [crate::reading::Place::Machine {
            project: root.join("gone/atomos.project.yaml"),
            name: "gw".to_owned(),
            file: root.join("gone/gw.atomos.yaml"),
        }];
        let begun = std::cell::Cell::new(false);
        let build = |_: &Commanding| {
            begun.set(true);
            Ok(())
        };
        assert!(Commanding::holding(Some(&root), (&gone, None), None, build).is_err());
        let empty = PathBuf::new();
        assert!(Commanding::holding(Some(&empty), (&file, None), None, build).is_err());
        assert!(!begun.get(), "no build begun");
    }

    #[test]
    fn a_command_makes_room_once_and_collects_once_it_ends_never_between_two_builds() {
        // Technique: state transition over a command's builds, and a command
        // that ends before any build. Oracle: docs/build/cache.md, "Once a
        // command" -- room made once, where a cap is set, as the first
        // build opens the cache; the cache collected once the command ends,
        // whatever became of its builds (decision 0091 as amended).
        let cache = a_cache("command");
        let root = cache.path();
        let capped = || Caps {
            machine: Some(1 << 30),
            ..Caps::default()
        };
        let command = Commanding::taken(Some(&root.to_owned()), capped()).expect("taken");
        let entry = an_old_step(root, "ddeeff");
        let first = Caching::opened(&command, false, &root.join("a.json")).expect("opened");
        assert!(!entry.exists(), "taken as the first build began");
        drop(first.used());
        // Between two builds nothing is taken, under a cap or not.
        let entry = an_old_step(root, "ddeeff");
        let second = Caching::opened(&command, false, &root.join("b.json")).expect("opened");
        drop(second.used());
        assert!(entry.exists(), "kept between two builds of the command");
        // The command ended: collected once, what was not used within the
        // grace gone.
        let collected = command
            .ended()
            .expect("opened")
            .collected
            .expect("collected");
        assert_eq!(
            collected.unreached.entries, 2,
            "one as it began, one as it ended"
        );
        assert!(!entry.exists(), "taken once the command ended");
        // A command whose build failed once it opened the cache collects as
        // it ends all the same.
        let entry = an_old_step(root, "ddeeff");
        let failed = Commanding::taken(Some(&root.to_owned()), Caps::default()).expect("taken");
        drop(Caching::opened(&failed, false, &root.join("c.json")).expect("opened"));
        assert!(entry.exists(), "no room made without a cap");
        assert!(failed.ended().expect("opened").collected.is_some());
        assert!(!entry.exists(), "taken as the command ended");
        // And one refused before any build opened the cache leaves it as it
        // was, and makes none where there is none.
        let entry = an_old_step(root, "ddeeff");
        let refused = Commanding::taken(Some(&root.to_owned()), capped()).expect("taken");
        assert!(refused.ended().is_none(), "nothing to say");
        assert!(entry.exists(), "nothing collected");
        let nowhere = root.join("not-yet");
        let refused = Commanding::taken(Some(&nowhere), capped()).expect("taken");
        assert!(refused.ended().is_none());
        assert!(!nowhere.exists(), "no cache made");
    }

    #[test]
    fn a_command_of_a_project_holds_what_its_earlier_checkout_reached_until_it_ends() {
        // Technique: state transition -- a project built in one checkout,
        // that checkout gone, built again from another under a cap. Oracle:
        // the coordinator's decision of 2026-12-22 (decision 0091 as
        // amended): one lease covers every machine the command is about to
        // build, taken before any collection, and the warm build stays warm
        // with a cap set and a checkout older than an hour.
        let cache = a_cache("checkout");
        let root = cache.path();
        let earlier = root.join("earlier");
        std::fs::create_dir_all(&earlier).expect("a checkout");
        let record = earlier.join("files.manifest.json");
        std::fs::write(&record, b"{}").expect("a record");
        let wanted = an_old_step(root, "112233");
        let office = |file: PathBuf| Project {
            file,
            name: "office".to_owned(),
        };
        registered_as(
            root,
            &Root {
                anchor: Anchor::File(record),
                identity: Some(Identity::of_bytes(b"{}")),
                project: Some(office(earlier.join("atomos.project.yaml"))),
                references: [atomos_cache::usage::Reference::new("steps", "112233")]
                    .into_iter()
                    .collect(),
            },
            Registration::Replacing,
        )
        .expect("registered");
        std::fs::remove_dir_all(&earlier).expect("the checkout gone");
        // The office again, from a checkout elsewhere, under a cap.
        let command = Commanding::taken(
            Some(&root.to_owned()),
            Caps {
                machine: Some(1 << 30),
                project: Some(office(root.join("again/atomos.project.yaml"))),
                project_size: None,
            },
        )
        .expect("taken");
        let gateway =
            Caching::opened(&command, false, &root.join("again/gw.manifest.json")).expect("opened");
        assert!(
            wanted.exists(),
            "the file server's, the next machine's, kept"
        );
        drop(gateway.used());
        // Once the command ends, the earlier checkout's root is nobody's.
        let collected = command
            .ended()
            .expect("opened")
            .collected
            .expect("collected");
        assert_eq!(collected.roots, 1, "the earlier checkout's root");
        assert!(!wanted.exists());
    }

    #[test]
    fn a_record_moved_is_kept_by_the_root_of_its_bytes_and_a_report_by_its_feeds() {
        let cache = a_cache("keep");
        let root = cache.path();
        let record = root.join("gw.manifest.json");
        std::fs::write(&record, b"{\"a\": \"record\"}").expect("a record");
        let used = [atomos_cache::usage::Reference::new("steps", "aabb")]
            .into_iter()
            .collect();
        registered(
            root,
            &Anchor::File(record.clone()),
            &used,
            atomos_cache::roots::Registration::Replacing,
        )
        .expect("registered");
        let archived = root.join("archived.manifest.json");
        moved(
            Name::path(&record),
            Name::path(&archived),
            Existing::Refused,
        )
        .expect("moved");
        let text = format!("{:?}", kept(root, &archived).expect("kept"));
        assert!(text.contains("1 entry, kept for as long as"), "{text}");
        // A scan's report: its feeds, whether or not a root has its bytes.
        let report = root.join("scan.json");
        std::fs::write(
            &report,
            r#"{"result":{"images":[],"feeds":[{"feed":"kev","url":"https://example.invalid/kev.json","sha256":"abababababababababababababababababababababababababababababababab","size":1,"fetched":"2026-12-15T09:00:00Z"}]}}"#,
        )
        .expect("a report");
        let summary = format!("{:?}", kept(root, &report).expect("a report"));
        assert!(summary.contains("3 entries"), "{summary}");
        let reached = atomos_cache::roots::Roots::of(root)
            .all()
            .into_iter()
            .filter_map(|found| found.root.ok())
            .find(|found| found.anchor == Anchor::File(report.clone()))
            .expect("the report's root");
        assert!(
            reached
                .references
                .iter()
                .all(|reference| reference.place == "scan"),
            "{reached:?}"
        );
        // A file that is neither a record a root knows nor a report.
        let stranger = root.join("stranger.json");
        std::fs::write(&stranger, b"neither").expect("written");
        let refused = kept(root, &stranger).expect_err("unknown");
        assert!(
            atomos_error::said(refused.as_ref()).contains("is no scan's report"),
            "{refused:?}"
        );
    }
}
