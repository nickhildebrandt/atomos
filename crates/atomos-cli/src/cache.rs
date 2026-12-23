// SPDX-License-Identifier: Apache-2.0

//! `atomos cache`: where the build machine's cache stands, collected now,
//! emptied, or a record kept elsewhere registered -- and what every command
//! that fills the cache does at its end, registering what it used as its
//! root and collecting what nothing reaches (the owner, 2026-12-15;
//! [the cache](../../../docs/build/cache.md#it-does-not-grow-without-bound)).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use atomos_cache::collection::{Amount, Bound, Collected, Policy, RootStanding, Survey};
use atomos_cache::roots::{Anchor, Identity, Registration, Root, Roots};
use atomos_cache::usage::Reference;
use atomos_cli::arguments::{Kept, a_cache_size};
use atomos_engine::store::Cache;
use atomos_output::{Output, Summary, size};

/// The variable a build machine's operator caps the cache with, where the
/// flag does not (Q-213).
const VARIABLE: &str = "ATOMOS_CACHE_SIZE";

/// `atomos cache <verb>`.
///
/// # Errors
///
/// Where the cache is cannot be worked out or is not one a build may use,
/// the cap given is no size, or a file to keep is none this cache knows.
pub(crate) fn command(what: &Kept, output: &Output) -> Result<()> {
    match what {
        Kept::Show { cache } => {
            let root = suited(cache.as_ref())?;
            output.summary(&shown(
                &root,
                &atomos_engine::store::domain(&root).survey(&Policy::reached(None)),
            ));
        }
        Kept::Collect { cache, cache_size } => {
            let root = suited(cache.as_ref())?;
            let policy = Policy::reached(operator_cap(*cache_size)?);
            let collected = atomos_engine::store::domain(&root).collect(&policy);
            tidied(&root);
            output.summary(&collected_in(&root, collected.as_ref(), "Cache collected"));
        }
        Kept::Clean { cache } => {
            let root = suited(cache.as_ref())?;
            let collected = atomos_engine::store::domain(&root).collect(&Policy::emptied());
            output.summary(&collected_in(&root, collected.as_ref(), "Cache cleaned"));
        }
        Kept::Keep { file, cache } => {
            let root = suited(cache.as_ref())?;
            output.summary(&kept(&root, file)?);
        }
    }
    Ok(())
}

/// The cache `--cache` names, or the user's, where a build may use it.
fn suited(cache: Option<&PathBuf>) -> Result<PathBuf> {
    let root = crate::cache_root(cache)?;
    std::fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    atomos_cache::suited(&root)?;
    Ok(root)
}

/// `file` registered as a root of the cache at `root`: a record moved,
/// copied or archived, by the root of a record of the same bytes; or a
/// scan's report, by the feeds it names.
fn kept(root: &Path, file: &Path) -> Result<Summary> {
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
            entries(reaches as u64)
        ),
    ]);
    Ok(summary)
}

/// A collection of the cache at `root`, as its summary says it under
/// `title`.
fn collected_in(root: &Path, collected: Option<&Collected>, title: &str) -> Summary {
    let mut summary = Summary::new(title);
    summary.row(["Cache", &root.display().to_string()]);
    summary.row(["Collected", &said(collected)]);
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
    summary.row(["Holds", &size(total)]);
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
                match survey.unreadable {
                    1 => "1 root".to_owned(),
                    count => format!("{count} roots"),
                }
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
        entries(root.references as u64),
        match root.exclusive.entries {
            0 => "none".to_owned(),
            count => format!("{count}, {}", size(root.exclusive.bytes)),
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
        count => format!("{}, {}", entries(count), size(amount.bytes)),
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
        said.push(format!(
            "the project's roots alone reach {}, {} its cap of {}",
            size(own.bytes),
            within(own.bytes, cap),
            size(cap)
        ));
    }
    let kept = size(collected.kept.bytes);
    said.push(match collected.cap {
        None => format!("{kept} kept"),
        Some(cap) => format!(
            "{kept} kept, {} the build machine's cap of {}",
            within(collected.kept.bytes, cap),
            size(cap)
        ),
    });
    match collected.roots {
        0 => {}
        1 => said.push("the root of a record that is gone taken away".to_owned()),
        roots => said.push(format!(
            "the roots of {roots} records that are gone taken away"
        )),
    }
    if collected.retained.entries > 0 {
        said.push(format!(
            "{} retained besides, outside every cap: the recipes' sources",
            size(collected.retained.bytes)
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
    .map(|(amount, why)| format!("{} {why}", entries(amount.entries)))
    .collect();
    if why.is_empty() {
        return "nothing freed".to_owned();
    }
    let bytes = collected.unreached.bytes + collected.over_project.bytes + collected.over_cap.bytes;
    format!("{} freed: {}", size(bytes), why.join(", "))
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

/// `count` entries, said as a number of them.
fn entries(count: u64) -> String {
    match count {
        1 => "1 entry".to_owned(),
        count => format!("{count} entries"),
    }
}

/// How much the whole cache may keep, as the build machine's operator
/// says: `--cache-size`, or [`VARIABLE`] where it said nothing; no cap
/// where neither says (Q-213; the owner, 2026-12-15: without one,
/// reachability alone decides).
///
/// # Errors
///
/// A variable that is not a size, naming it.
pub(crate) fn operator_cap(said: Option<u64>) -> Result<Option<u64>> {
    cap_from(said, std::env::var_os(VARIABLE))
}

/// [`operator_cap`], from what the flag and the variable say.
fn cap_from(said: Option<u64>, variable: Option<std::ffi::OsString>) -> Result<Option<u64>> {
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
) -> Result<()> {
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
fn registered_as(root: &Path, root_of: &Root, how: Registration) -> Result<()> {
    Roots::of(root).register(root_of, how).with_context(|| {
        format!(
            "keeping what {} uses in the cache at {}",
            root_of.anchor,
            root.display()
        )
    })
}

/// What a build is bounded by: the build machine's cap on the whole cache,
/// and its project's on what the project's roots alone reach.
#[derive(Debug, Clone, Default)]
pub(crate) struct Caps {
    /// The build machine's operator's (Q-213).
    pub(crate) machine: Option<u64>,
    /// The project the build is of, by its file, where it is one's.
    pub(crate) project: Option<PathBuf>,
    /// The project's `cache.size`, where it says.
    pub(crate) project_size: Option<u64>,
}

impl Caps {
    /// The policy a build collects by under them.
    fn policy(&self) -> Policy {
        Policy::reached(self.machine).bounding(
            self.project
                .clone()
                .zip(self.project_size)
                .map(|(project, bytes)| Bound { project, bytes }),
        )
    }
}

/// The cache a build keeps its results in, as far as keeping it in bounds
/// goes.
pub(crate) struct Caching {
    /// The cache, opened for the build: its lease held while it lives.
    store: Cache,
    /// Where it is.
    root: PathBuf,
    /// What it is bounded by.
    caps: Caps,
    /// What was collected of it as the build began, where a cap had it
    /// collected then.
    began: Option<Collected>,
}

impl Caching {
    /// The cache at `root`, fresh or not, for a build whose record is
    /// `record`: its lease taken, and with it what the root of that record
    /// reaches held for it while it runs. Where a cap says how much room
    /// there is, room is made before anything is written: what nothing
    /// reaches, and past a cap what has gone longest unused -- never what
    /// this build is likely to want, which the root of its record reaches.
    ///
    /// # Errors
    ///
    /// Where the cache cannot be opened, or is not one a build may use.
    pub(crate) fn opened(root: &Path, fresh: bool, record: &Path, caps: Caps) -> Result<Self> {
        let store =
            Cache::anchored(root, &Anchor::File(record.to_owned())).context("opening the cache")?;
        let began = (caps.machine.is_some() || caps.project_size.is_some())
            .then(|| atomos_engine::store::domain(root).collect(&caps.policy()))
            .flatten();
        Ok(Self {
            store: if fresh { store.fresh() } else { store },
            root: root.to_owned(),
            caps,
            began,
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
    pub(crate) fn registered(&self, record: &Path, bytes: &[u8]) -> Result<()> {
        registered_as(
            &self.root,
            &Root {
                anchor: Anchor::File(record.to_owned()),
                identity: Some(Identity::of_bytes(bytes)),
                project: self.caps.project.clone(),
                references: self.store.used(),
            },
            Registration::Replacing,
        )
    }

    /// The cache collected once the build's record is in place: what
    /// nothing reaches goes, and past each cap what has gone longest unused
    /// of what it bounds -- what was collected as the build began said with
    /// it; the kept runs of failed tests that expired gone; and every entry
    /// the build used. The lease is let go with the cache, once it is
    /// collected.
    pub(crate) fn collected(self) -> (Option<Collected>, BTreeSet<Reference>) {
        let used = self.store.used();
        let ended = atomos_engine::store::domain(&self.root).collect(&self.caps.policy());
        tidied(&self.root);
        let collected = match (self.began, ended) {
            (Some(began), Some(ended)) => Some(began.then(ended)),
            (began, ended) => ended.or(began),
        };
        (collected, used)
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
    use atomos_cache::roots::Anchor;

    use super::{Caching, Caps, cap_from, kept, registered, said, shown};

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
            "nothing freed; 3.0 GiB kept"
        );
        assert_eq!(
            said(Some(&Collected {
                cap: Some(4 << 30),
                roots: 1,
                ..collected(amount(2, 1 << 20), none, none)
            })),
            "1.0 MiB freed: 2 entries nothing uses; 3.0 GiB kept, under the build machine's cap \
             of 4.0 GiB; the root of a record that is gone taken away"
        );
        assert_eq!(
            said(Some(&Collected {
                cap: Some(2 << 30),
                roots: 2,
                ..collected(none, none, amount(1, 1 << 20))
            })),
            "1.0 MiB freed: 1 entry over the build machine's cap; 3.0 GiB kept, over, by what \
             running builds hold, the build machine's cap of 2.0 GiB; the roots of 2 records \
             that are gone taken away"
        );
        assert_eq!(
            said(Some(&Collected {
                project: Some(amount(2, 1 << 30)),
                project_cap: Some(1 << 30),
                ..collected(amount(1, 1 << 20), amount(1, 1 << 20), amount(1, 1 << 20))
            })),
            "3.0 MiB freed: 1 entry nothing uses, 1 entry over the project's cap, 1 entry over \
             the build machine's cap; the project's roots alone reach 1.0 GiB, under its cap \
             of 1.0 GiB; 3.0 GiB kept"
        );
        assert_eq!(
            said(Some(&Collected {
                retained: amount(2, 5 << 30),
                ..collected(none, none, none)
            })),
            "nothing freed; 3.0 GiB kept; 5.0 GiB retained besides, outside every cap: the \
             recipes' sources"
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
        let text = format!("{:?}", shown(Path::new("/var/cache/atomos"), &survey));
        for line in [
            "2.0 KiB",
            "2 entries, 2.0 KiB kept, 1 entry, 10 B used lately, nothing the next collection takes",
            "/srv/gw.manifest.json",
            "reaches 2 entries, 1, 1.0 KiB of them alone; the project /srv/atomos.project.yaml",
            "gone, and reaches 0 entries, none of them alone",
            "1 root atomos did not write",
        ] {
            assert!(text.contains(line), "{line:?} in {text}");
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

    #[test]
    fn a_build_registers_its_root_before_its_record_and_says_both_collections_as_one() {
        let cache = a_cache("caching");
        let root = cache.path();
        let record = root.join("gw.manifest.json");
        let project = root.join("atomos.project.yaml");
        // Something nobody uses, from long ago: the cap's collection as the
        // build begins takes it, and the end's finds nothing more.
        let store = atomos_cache::Store::open(root.join("steps")).expect("a store");
        store.put("aabbcc", b"left behind").expect("kept");
        let entry = root.join("steps/aa/bbcc");
        std::fs::File::options()
            .write(true)
            .open(&entry)
            .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
            .expect("aged");
        let caps = Caps {
            machine: Some(1 << 30),
            project: Some(project.clone()),
            project_size: Some(1 << 30),
        };
        let caching = Caching::opened(root, false, &record, caps).expect("opened");
        assert!(!entry.exists(), "taken as the build began");
        assert!(caching.store().used().is_empty());
        caching
            .registered(&record, b"{}")
            .expect("registered ahead of the record");
        let roots = atomos_cache::roots::Roots::of(root).all();
        assert_eq!(roots.len(), 1, "the record's root");
        let registered = roots[0].root.as_ref().expect("reads");
        assert_eq!(registered.project.as_deref(), Some(project.as_path()));
        assert!(!registered.live(), "not yet: the record is not in place");
        std::fs::write(&record, b"{}").expect("the record placed");
        let (collected, used) = caching.collected();
        let collected = collected.expect("nobody else collecting");
        assert_eq!(collected.unreached.entries, 1);
        assert_eq!(collected.cap, Some(1 << 30));
        assert_eq!(collected.project_cap, Some(1 << 30));
        assert!(used.is_empty(), "{used:?}");
        assert_eq!(atomos_cache::roots::Roots::of(root).all().len(), 1, "alive");
        // Without a cap nothing is collected as a build begins, and a fresh
        // build is a build too.
        let caching = Caching::opened(root, true, &record, Caps::default()).expect("opened");
        let (collected, _) = caching.collected();
        assert_eq!(collected.expect("collected").unreached.entries, 0);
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
        let moved = root.join("archived.manifest.json");
        std::fs::rename(&record, &moved).expect("moved");
        let text = format!("{:?}", kept(root, &moved).expect("kept"));
        assert!(text.contains("1 entry, kept for as long as"), "{text}");
        // A scan's report: its feeds, whether or not a root has its bytes.
        let report = root.join("scan.json");
        std::fs::write(
            &report,
            r#"{"version":2,"result":{"images":[],"feeds":[{"feed":"kev","url":"https://example.invalid/kev.json","sha256":"abababababababababababababababababababababababababababababababab","size":1,"fetched":"2026-12-15T09:00:00Z"}]}}"#,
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
