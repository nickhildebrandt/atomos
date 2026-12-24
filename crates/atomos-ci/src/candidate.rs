// SPDX-License-Identifier: Apache-2.0

//! The candidate stage's job (roadmap M0.279): the tree run under the
//! candidate of Rust's next release, the release's own build that
//! dev-static.rust-lang.org publishes, signed, before its day -- so that a
//! release reaches the lines as a commit gated ahead, never as a red no
//! commit caused (CONTRIBUTING §2 and §10).
//!
//! The toolchain snapshot records the candidate, believed by its signature
//! ([`crate::snapshot::toolchain`]); this job takes that record and nothing
//! else:
//!
//! 1. **The snapshot's own account**: the stage leaves its word in the
//!    machine's toolchain snapshot, under the refresh's lock, so it takes
//!    that lock before anything else -- a lane, which reads the person's
//!    snapshot and cannot write it, is refused at once, not after the
//!    tier. The homes of releases no longer recorded are removed.
//! 2. **A toolchain home of its own**, `target/candidate/<version>/rustup`:
//!    rustup installs the candidate there from the candidates' server, with
//!    the components `rust-toolchain.toml` names (its one reader,
//!    `atomos_toolchain_file`), and the machine's toolchains are never
//!    touched: the one of the release the tree pins, where that is not the
//!    candidate, is lent to the home by a link under its name, so that the
//!    jobs held to the pin -- the `deps` stage's -- run under it as in
//!    every run.
//! 3. **Held to the record**: every artefact rustup installed has, in the
//!    manifest rustup kept beside it, the hash the record names, and the
//!    manifest's release is the record's. rustup checks each download
//!    against that manifest, so the toolchain is the bytes believed.
//! 4. **A tier run under it** by the run's driver -- the feature tier, or the
//!    one [`TIER`] names (`release`, the effect stage's acceptance tests
//!    among it): cargo, rustc and rustdoc the candidate's by their paths
//!    (`CARGO`, `RUSTC`, `RUSTDOC`), every other tool of it by rustup's
//!    (`RUSTUP_TOOLCHAIN`), into a target directory of its own, and the
//!    stages' own builds -- coverage's, the replay's -- below the home too
//!    ([`BUILD_BASE`]): every program built anew, the coverage stage running
//!    every crate's tests under it, and nothing of the pinned toolchain's
//!    builds touched. The run's
//!    times kept in a history of their own, so that neither the
//!    candidate's slower cold runs nor its own deadlines are judged by the
//!    pinned toolchain's. The tier's contract stage judges the pin against
//!    the machine's snapshot, copied into the home -- with the candidate as
//!    its stable release where the tree pins the candidate already, so that
//!    the pin commit is gated under it as the commits that mend the tree
//!    for it are.
//! 5. **Its word left beside the record**: where the tier passed, the
//!    candidate's digest is written to the snapshot's [`GATED`], and the
//!    refresh that sees the release counts the pass for the release only if
//!    the release's artefacts are these.
//!
//! No tier runs the stage: a gate VM runs it by name while a candidate is
//! recorded, and what it finds is mended in commits that pass under both
//! releases, before the pin commit moves.

use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::model::Tier;
use crate::process::{self, Exit, Program, Waited};
use crate::run::{Outcome, written};
use crate::snapshot::adopted::{REFRESH_WAIT, alone};
use crate::snapshot::toolchain::{CANDIDATES, GATED, Release};
use crate::snapshot::{Kind, Places, STABLE, STAMP};

/// Where the candidates' toolchain homes and builds are, from the
/// repository's root.
pub const HOME: &str = "target/candidate";

/// The variable that names the tier run under the candidate: `feature`,
/// where it is not set, or `release`.
pub const TIER: &str = "ATOMOS_CANDIDATE_TIER";

/// The variable that names the directory the stages' own builds go below
/// in place of the repository's root -- coverage's
/// `target/llvm-cov-continuous`, the replay's `fuzz/target`: the
/// candidate's home, in a run under the candidate.
pub const BUILD_BASE: &str = "ATOMOS_CI_BUILD_BASE";

/// The directory the stages' own builds go below in the repository at
/// `root`: the one `named` by [`BUILD_BASE`], or the root itself.
#[must_use]
pub fn builds(root: &Path, named: Option<&OsStr>) -> PathBuf {
    named
        .filter(|named| !named.is_empty())
        .map_or_else(|| root.to_owned(), PathBuf::from)
}

/// The tier run under the candidate, as [`TIER`] names it: the feature
/// tier where it names none.
///
/// # Errors
///
/// [`Error::Untiered`]: it names a tier that builds no tests, or none.
pub fn tier_of(named: Option<&str>) -> Result<Tier, Error> {
    match named.filter(|named| !named.is_empty()) {
        None => Ok(Tier::Feature),
        Some(named) => match named.parse::<Tier>() {
            Ok(tier @ (Tier::Feature | Tier::Release)) => Ok(tier),
            _ => Err(Error::Untiered(named.to_owned())),
        },
    }
}

/// The target the candidate is installed for (§3: the GNU target).
const TARGET: &str = atomos_toolchain_file::TARGET;

/// How long rustup may take to install the candidate: a few hundred
/// mebibytes fetched.
const INSTALLING: Duration = Duration::from_mins(30);

/// What the job is handed.
#[derive(Debug, Clone)]
pub struct Setting {
    /// The repository's root.
    pub root: PathBuf,
    /// The candidate the toolchain snapshot records, where it records one;
    /// why the snapshot is not current, where it is not.
    pub candidate: Result<Option<Release>, String>,
    /// What [`TIER`] names, where it is set.
    pub tier: Option<String>,
    /// The machine's rustup home, which holds its toolchain snapshot and
    /// the toolchain of the release the tree pins.
    pub rustup_home: Option<PathBuf>,
    /// The directory the machine's history is kept in.
    pub history: PathBuf,
    /// rustup.
    pub rustup: Program,
    /// The driver, which runs the tier.
    pub driver: Program,
    /// Set once the job is asked to end.
    pub stop: Arc<AtomicBool>,
}

impl Setting {
    /// The setting of the job of the run `within` in the repository at
    /// `root`: the candidate `snapshots` record where the toolchain's is
    /// current, the tier [`TIER`] names, the machine's snapshot, the run's
    /// history, rustup, and the run's driver for the tier; ended by `stop`.
    #[must_use]
    pub fn of_run(
        root: PathBuf,
        snapshots: &crate::snapshot::Snapshots,
        within: &crate::task::Within,
        stop: Arc<AtomicBool>,
    ) -> Self {
        Self {
            root,
            candidate: snapshots
                .toolchain
                .as_ref()
                .map(|_| snapshots.candidate.clone())
                .map_err(|stale| atomos_error::said(stale)),
            tier: std::env::var(TIER).ok(),
            rustup_home: Places::from_environment().rustup(),
            history: within.history.clone(),
            rustup: Program::new("rustup"),
            driver: Program::new(&within.driver),
            stop,
        }
    }
}

/// Why the job found the candidate's toolchain unfit to run, or could not
/// run it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file is no TOML: what the reader said.
    #[error("{} is no TOML: {said}", path.display())]
    NoToml {
        /// The file.
        path: PathBuf,
        /// What the reader said.
        said: String,
    },
    /// The pin is refused by its one reader.
    #[error("{} is refused", .path.display())]
    Unpinned {
        /// The pin.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_toolchain_file::Malformed,
    },
    /// The release the tree pins is not installed in the machine's rustup
    /// home, from which the candidate's home is lent it.
    #[error(
        "Rust {release}, which the tree pins, is not installed in {}: the jobs held to the pin run under it",
        .rustup.display()
    )]
    Unlent {
        /// The release the tree pins.
        release: String,
        /// The machine's rustup home.
        rustup: PathBuf,
    },
    /// The release the tree pins could not be lent to the candidate's home.
    #[error("{} could not be linked to {}", .link.display(), .toolchain.display())]
    Unlinked {
        /// The link in the candidate's home.
        link: PathBuf,
        /// The machine's toolchain.
        toolchain: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// rustup refused to install the candidate.
    #[error("rustup could not install Rust {version} from {CANDIDATES}: {said}")]
    Uninstalled {
        /// The release asked for.
        version: String,
        /// What rustup said.
        said: String,
    },
    /// A program could not be run.
    #[error(transparent)]
    Run(#[from] process::Error),
    /// rustup installed another release than the one recorded.
    #[error("rustup installed Rust {installed:?}, not the candidate recorded, {recorded}")]
    Released {
        /// The release rustup's manifest names.
        installed: String,
        /// The release recorded.
        recorded: String,
    },
    /// rustup's record of the toolchain names no artefact.
    #[error("rustup's record of {} names no artefact", .0.display())]
    Unrecorded(PathBuf),
    /// An artefact installed is not the one recorded.
    #[error("rustup installed other bytes than the candidate recorded: {}", .0.join("; "))]
    Differing(Vec<String>),
    /// The machine has no toolchain snapshot to judge the pin by.
    #[error("the machine's toolchain snapshot has no place")]
    Placeless,
    /// [`TIER`] names no tier run under the candidate.
    #[error("{TIER} is {0:?}: the candidate runs the feature tier or the release tier")]
    Untiered(String),
    /// The snapshot's lock was not taken: the account is not the one whose
    /// timer refreshes it, or a refresh held it too long.
    #[error(
        "the toolchain snapshot in {} is not taken: the candidate stage runs as the account whose timer refreshes it, never in a lane",
        .place.display()
    )]
    Unowned {
        /// The snapshot's place.
        place: PathBuf,
        /// Why.
        #[source]
        source: Box<crate::snapshot::Error>,
    },
    /// The home of a release no longer recorded could not be removed.
    #[error("{} could not be removed", .path.display())]
    Unswept {
        /// The home.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The snapshot could not be copied into the candidate's home.
    #[error("{} could not be copied into {}", from.display(), into.display())]
    Uncopied {
        /// The file or directory.
        from: PathBuf,
        /// Where it was to go.
        into: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The tier's driver could not be waited for.
    #[error("the tier was not waited for")]
    Unwaited(#[source] std::io::Error),
    /// The tier passed, and its word could not be left beside the record.
    #[error("{} could not be written", .path.display())]
    Ungated {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The job run as `setting` says, what it does written to `log`: how it
/// came out.
#[must_use]
pub fn run(setting: &Setting, log: File) -> Outcome {
    let mut said = Vec::new();
    let outcome = ran(setting, &log, &mut said)
        .unwrap_or_else(|error| Outcome::Failed(atomos_error::said(&error)));
    if let Some(why) = outcome.failure() {
        said.push(why);
    }
    written(log, &said);
    outcome
}

/// [`run`], what it says gathered in `said`.
///
/// # Errors
///
/// [`Error`]: the candidate could not be installed, is not the toolchain
/// recorded, or the tier could not be run under it.
fn ran(setting: &Setting, log: &File, said: &mut Vec<String>) -> Result<Outcome, Error> {
    let candidate = match &setting.candidate {
        Ok(Some(candidate)) => candidate,
        Ok(None) => {
            return Ok(Outcome::Skipped(vec![
                "no candidate of Rust's next release is recorded: the toolchain snapshot records \
                 one once dev-static.rust-lang.org publishes it"
                    .to_owned(),
            ]));
        }
        Err(why) => {
            return Ok(Outcome::Skipped(vec![format!(
                "no candidate is taken from a toolchain snapshot that is not current: {why}"
            )]));
        }
    };
    let tier = tier_of(setting.tier.as_deref())?;
    let machine = setting.rustup_home.as_deref().ok_or(Error::Placeless)?;
    let snapshot = &snapshot_in(machine);
    // The account's own snapshot, or none: refused now, not after the tier.
    drop(owned(snapshot)?);
    said.extend(swept(&setting.root.join(HOME), &candidate.version)?);
    let home = setting.root.join(HOME).join(&candidate.version);
    let rustup_home = home.join("rustup");
    let pin = pinned(&setting.root)?;
    let mut install = setting
        .rustup
        .clone()
        .until(Arc::clone(&setting.stop))
        .env("RUSTUP_HOME", &rustup_home)
        .env("RUSTUP_DIST_SERVER", CANDIDATES)
        .args([
            "toolchain",
            "install",
            &candidate.version,
            "--profile",
            "minimal",
            "--no-self-update",
        ]);
    for component in &pin.components {
        install = install.args(["--component", component]);
    }
    match install.output(INSTALLING) {
        Ok(installed) if installed.exit.success() => said.push(format!(
            "Rust {} installed in {}, with {}",
            candidate.said,
            rustup_home.display(),
            pin.components.join(", ")
        )),
        Ok(installed) => {
            return Err(Error::Uninstalled {
                version: candidate.version.clone(),
                said: String::from_utf8_lossy(&installed.errors).trim().to_owned(),
            });
        }
        // Asked to end while it ran: the job's end, not a finding.
        Err(process::Error::Stopped { .. } | process::Error::Interrupted { .. }) => {
            return Ok(Outcome::Cancelled);
        }
        Err(error) => return Err(error.into()),
    }
    let toolchain = rustup_home
        .join("toolchains")
        .join(format!("{}-{TARGET}", candidate.version));
    let count = held(&toolchain, candidate)?;
    said.push(format!(
        "each of its {count} artefacts is the one the toolchain snapshot believed ({})",
        candidate.digest
    ));
    let judged = (pin.release == candidate.version).then_some(candidate.version.as_str());
    copied(snapshot, &rustup_home, judged)?;
    // The jobs held to the pin (the deps stage's) run under the release it
    // names, as in every run: where that is not the candidate, the
    // machine's toolchain of it is lent to the candidate's home.
    if judged.is_none() {
        said.push(lent(machine, &rustup_home, &pin.release)?);
    }
    let outcome = under(setting, candidate, tier, &toolchain, &home, log)?;
    if outcome == Outcome::Passed {
        // Under the refresh's lock: a refresh that sees the release removes
        // the word, never while it is written.
        let _alone = owned(snapshot)?;
        let path = snapshot.join(GATED);
        std::fs::write(&path, format!("{}\n", candidate.digest))
            .map_err(|source| Error::Ungated { path, source })?;
        said.push(format!(
            "the tree passed under the candidate: {GATED} in the toolchain snapshot says so for \
             these bytes ({})",
            candidate.digest
        ));
    }
    Ok(outcome)
}

/// The text of the file at `path`.
///
/// # Errors
///
/// [`Error::Unread`]: it could not be read.
fn text_of(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Unread {
        path: path.to_owned(),
        source,
    })
}

/// The file at `path`, read as TOML.
///
/// # Errors
///
/// [`Error::Unread`] or [`Error::NoToml`].
fn table_of(path: &Path) -> Result<toml::Table, Error> {
    text_of(path)?
        .parse()
        .map_err(|unread: toml::de::Error| Error::NoToml {
            path: path.to_owned(),
            said: unread.message().trim().to_owned(),
        })
}

/// What `rust-toolchain.toml` in `root` pins, as its one reader reads it.
///
/// # Errors
///
/// [`Error::Unread`] or [`Error::Unpinned`]: the pin could not be read, or
/// is refused.
fn pinned(root: &Path) -> Result<atomos_toolchain_file::Pin, Error> {
    let path = root.join("rust-toolchain.toml");
    atomos_toolchain_file::pin(&text_of(&path)?).map_err(|source| Error::Unpinned { path, source })
}

/// The artefacts rustup installed into `toolchain`, as its own record of
/// them says (`lib/rustlib/multirust-config.toml`), each held to the hash
/// `candidate`'s record names, by the manifest rustup kept beside them and
/// checked each download against (`multirust-channel-manifest.toml`), whose
/// release is the record's: how many.
///
/// # Errors
///
/// [`Error`]: a record could not be read, or what differs.
fn held(toolchain: &Path, candidate: &Release) -> Result<usize, Error> {
    let rustlib = toolchain.join("lib/rustlib");
    let config = table_of(&rustlib.join("multirust-config.toml"))?;
    let manifest = table_of(&rustlib.join("multirust-channel-manifest.toml"))?;
    let release = manifest
        .get("pkg")
        .and_then(|pkg| pkg.get("rust"))
        .and_then(|rust| rust.get("version"))
        .and_then(toml::Value::as_str)
        .unwrap_or_default();
    if release != candidate.said {
        return Err(Error::Released {
            installed: release.to_owned(),
            recorded: candidate.said.clone(),
        });
    }
    let installed: Vec<(String, String)> = config
        .get("components")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .map(|component| {
            let word = |key: &str| {
                component
                    .get(key)
                    .and_then(toml::Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            (word("pkg"), word("target"))
        })
        .collect();
    let mut differing = Vec::new();
    for (package, target) in &installed {
        let hash = manifest
            .get("pkg")
            .and_then(|pkg| pkg.get(package))
            .and_then(|package| package.get("target"))
            .and_then(|targets| targets.get(target))
            .and_then(|target| target.get("xz_hash"))
            .and_then(toml::Value::as_str);
        let wanted = candidate.artefacts.get(&format!("{package} {target}"));
        if hash.is_none() || hash != wanted.map(String::as_str) {
            differing.push(format!(
                "{package} {target}: {} installed, {} recorded",
                hash.unwrap_or("none"),
                wanted.map_or("none", String::as_str)
            ));
        }
    }
    match (installed.len(), differing.is_empty()) {
        (0, _) => Err(Error::Unrecorded(toolchain.to_owned())),
        (count, true) => Ok(count),
        (_, false) => Err(Error::Differing(differing)),
    }
}

/// The machine's toolchain snapshot, at `snapshot`, copied into the
/// candidate's toolchain home, `rustup_home`, where the tier's driver finds
/// it: the stable releases and their stamp, by which the tier judges the pin
/// as any run on the machine does -- the one stable release `judged`
/// instead, the candidate's, out today, where the tree pins it already.
///
/// # Errors
///
/// [`Error::Uncopied`]: it could not be copied.
fn copied(snapshot: &Path, rustup_home: &Path, judged: Option<&str>) -> Result<(), Error> {
    let into = snapshot_in(rustup_home);
    let uncopied = |from: PathBuf| {
        let into = into.clone();
        move |source| Error::Uncopied { from, into, source }
    };
    std::fs::create_dir_all(&into).map_err(uncopied(snapshot.to_owned()))?;
    for name in [STABLE, STAMP] {
        std::fs::copy(snapshot.join(name), into.join(name))
            .map_err(uncopied(snapshot.join(name)))?;
    }
    // In the list's form ([`crate::snapshot::releases_of`]).
    if let Some(release) = judged {
        std::fs::write(
            into.join(STABLE),
            format!("{release} {}\n", crate::toolchain::today()),
        )
        .map_err(uncopied(snapshot.join(STABLE)))?;
    }
    Ok(())
}

/// The toolchain snapshot in the rustup home `rustup_home`, by the one rule
/// that finds its place ([`Places::of`]).
fn snapshot_in(rustup_home: &Path) -> PathBuf {
    Places {
        rustup_home: Some(rustup_home.to_owned()),
        ..Places::default()
    }
    .of(Kind::Toolchain)
    .unwrap_or_default()
}

/// The toolchain of `release`, the one the tree pins, in the machine's
/// rustup home `machine`, lent to the candidate's, `rustup_home`, by a link
/// under its name: the jobs held to the pin run under it there as in every
/// run (decision 0200's amendment of block toolchainpin), the tier's other
/// programs under the candidate. What is said of it.
///
/// # Errors
///
/// [`Error::Unlent`]: the machine has no toolchain of the release;
/// [`Error::Unlinked`]: it could not be linked.
fn lent(machine: &Path, rustup_home: &Path, release: &str) -> Result<String, Error> {
    let name = format!("{release}-{TARGET}");
    let toolchain = machine.join("toolchains").join(&name);
    if !toolchain.join("bin/cargo").is_file() {
        return Err(Error::Unlent {
            release: release.to_owned(),
            rustup: machine.to_owned(),
        });
    }
    let link = rustup_home.join("toolchains").join(&name);
    // Lent by an earlier run of the candidate already, or now.
    if !std::fs::read_link(&link).is_ok_and(|at| at == toolchain) {
        std::os::unix::fs::symlink(&toolchain, &link).map_err(|source| Error::Unlinked {
            link: link.clone(),
            toolchain: toolchain.clone(),
            source,
        })?;
    }
    Ok(format!(
        "Rust {release}, which the tree pins, is lent from {}",
        toolchain.display()
    ))
}

/// The machine's toolchain snapshot at `snapshot` held by this account,
/// under the refresh's lock: let go when dropped.
///
/// # Errors
///
/// [`Error::Unowned`]: the lock could not be taken -- the account cannot
/// write the place, or a refresh held it past its wait.
fn owned(snapshot: &Path) -> Result<atomos_syscall_process::locked::Locked, Error> {
    alone(snapshot, REFRESH_WAIT).map_err(|source| Error::Unowned {
        place: snapshot.to_owned(),
        source: Box::new(source),
    })
}

/// The homes in `homes` of every release but `kept` removed: a home holds
/// a rustup home and a tier's builds, tens of gibibytes, and only the
/// candidate recorded runs again. What is said of each. An entry the
/// directory lists but cannot describe stays for the next sweep, as the
/// snapshot's sweep of its stale indexes leaves one.
///
/// # Errors
///
/// [`Error::Unread`]: the directory could not be read; [`Error::Unswept`]:
/// a home could not be removed.
fn swept(homes: &Path, kept: &str) -> Result<Vec<String>, Error> {
    let unswept = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Unswept { path, source }
    };
    let entries = match std::fs::read_dir(homes) {
        Ok(entries) => entries,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(Error::Unread {
                path: homes.to_owned(),
                source,
            });
        }
    };
    let mut said = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name() != Some(OsStr::new(kept)) {
            std::fs::remove_dir_all(&path).map_err(unswept(&path))?;
            said.push(format!(
                "{} removed, the home of a candidate no longer recorded",
                path.display()
            ));
        }
    }
    Ok(said)
}

/// The tier `tier` run by the driver under `candidate`, installed as
/// `toolchain` in `home`, what it says written to `log`: how it came out.
///
/// # Errors
///
/// [`Error::Run`]: the driver could not be started; [`Error::Unwaited`]:
/// the kernel refused the wait for it.
fn under(
    setting: &Setting,
    candidate: &Release,
    tier: Tier,
    toolchain: &Path,
    home: &Path,
    log: &File,
) -> Result<Outcome, Error> {
    let mut started = setting
        .driver
        .clone()
        .args(["ci", "--tier", tier.word()])
        .current_dir(&setting.root)
        .env("RUSTUP_HOME", home.join("rustup"))
        .env("RUSTUP_TOOLCHAIN", &candidate.version)
        .env("CARGO", toolchain.join("bin/cargo"))
        .env("RUSTC", toolchain.join("bin/rustc"))
        .env("RUSTDOC", toolchain.join("bin/rustdoc"))
        .env("CARGO_TARGET_DIR", home.join("target"))
        .env(BUILD_BASE, home)
        .env(
            "ATOMOS_CI_HISTORY",
            setting
                .history
                .join(format!("candidate-{}", candidate.version)),
        )
        .start(log, None)?;
    let waited = started
        .wait(Duration::MAX, Some(&setting.stop))
        .map_err(Error::Unwaited)?;
    Ok(concluded(waited, tier, &candidate.said))
}

/// How the job came out, where `tier` under the release `said` ended as
/// `waited` says: its exit codes are the driver's (§10).
fn concluded(waited: Waited, tier: Tier, said: &str) -> Outcome {
    let under = format!("the {} tier under Rust {said}", tier.word());
    match waited {
        Waited::Exited(Exit::Code(0)) => Outcome::Passed,
        Waited::Exited(Exit::Code(2)) => Outcome::Skipped(vec![format!(
            "{under} passed, and skipped what it says above"
        )]),
        Waited::Exited(exit) => Outcome::Failed(format!(
            "{under} ended with status {}: its jobs' findings are above",
            exit.status()
        )),
        Waited::Overran | Waited::Interrupted(_) | Waited::Stopped => Outcome::Cancelled,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use super::{Setting, concluded, held, run, tier_of};
    use crate::model::Tier;
    use crate::process::{Exit, Program, Waited};
    use crate::run::Outcome;
    use crate::snapshot::toolchain::Release;
    use crate::snapshot::{STABLE, STAMP};

    /// rustup as the tests' own: every call noted with its home and its
    /// server, and the toolchain laid out from `ATOMOS_FIXTURE_TOOLCHAIN`
    /// -- rustup's own record of what it installed and the manifest it kept
    /// -- or refused, or held up, where the test asks.
    const RUSTUP: &str = r#"#!/bin/bash
printf 'rustup %s RUSTUP_HOME=%s RUSTUP_DIST_SERVER=%s\n' "$*" "$RUSTUP_HOME" "$RUSTUP_DIST_SERVER" >> "$ATOMOS_FIXTURE_CALLS"
[ -n "$ATOMOS_FIXTURE_HOLD" ] && exec sleep 600
[ -n "$ATOMOS_FIXTURE_REFUSE" ] && { echo "error: could not download the manifest" >&2; exit 1; }
into="$RUSTUP_HOME/toolchains/$3-x86_64-unknown-linux-gnu/lib/rustlib"
mkdir -p "$into" && cp "$ATOMOS_FIXTURE_TOOLCHAIN"/* "$into"/
"#;

    /// The driver as the tests' own: what it was asked and under which
    /// toolchain, the stable release its snapshot says and the toolchains
    /// its rustup home holds, said, and the end the test asks.
    const DRIVER: &str = r#"#!/bin/bash
echo "driver $* in $PWD: RUSTUP_HOME=$RUSTUP_HOME RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN CARGO=$CARGO RUSTC=$RUSTC RUSTDOC=$RUSTDOC CARGO_TARGET_DIR=$CARGO_TARGET_DIR ATOMOS_CI_BUILD_BASE=$ATOMOS_CI_BUILD_BASE ATOMOS_CI_HISTORY=$ATOMOS_CI_HISTORY"
cat "$RUSTUP_HOME/atomos-toolchain-snapshot/stable"
ls "$RUSTUP_HOME/toolchains"
exit "${ATOMOS_FIXTURE_EXIT:-0}"
"#;

    /// rustup's record of the artefacts it installed.
    const CONFIG: &str = "config_version = \"1\"\n\n[[components]]\npkg = \"rust-src\"\ntarget = \"*\"\nis_extension = true\n\n[[components]]\npkg = \"rustc\"\ntarget = \"x86_64-unknown-linux-gnu\"\nis_extension = false\n";

    /// The manifest rustup kept, of `said`, rustc's hash `rustc`.
    fn manifest(said: &str, rustc: &str) -> String {
        format!(
            "manifest-version = \"2\"\n[pkg.rust]\nversion = \"{said}\"\n\
             [pkg.rustc.target.x86_64-unknown-linux-gnu]\navailable = true\nxz_hash = \"{rustc}\"\n\
             [pkg.rust-src.target.\"*\"]\navailable = true\nxz_hash = \"{}\"\n",
            "a".repeat(64)
        )
    }

    /// The candidate the snapshot recorded.
    fn candidate() -> Release {
        Release {
            version: "1.101.0".to_owned(),
            said: "1.101.0 (4fe83d837 2026-12-22)".to_owned(),
            digest: "d".repeat(64),
            artefacts: BTreeMap::from([
                ("rustc x86_64-unknown-linux-gnu".to_owned(), "b".repeat(64)),
                ("rust-src *".to_owned(), "a".repeat(64)),
            ]),
        }
    }

    /// A checkout, the machine's rustup home with its snapshot and the
    /// pinned release's toolchain, and the programs, in a directory of the
    /// test's own.
    struct Fixture {
        directory: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let fixture = Self {
                directory: tempfile::tempdir().expect("a directory of the test's own"),
            };
            atomos_testkit::executable::write(fixture.path("rustup"), RUSTUP, 0o755);
            atomos_testkit::executable::write(fixture.path("driver"), DRIVER, 0o755);
            fixture.write(
                "root/rust-toolchain.toml",
                "[toolchain]\nchannel = \"1.100.1\"\ncomponents = [\"rustfmt\", \"rust-src\"]\n",
            );
            fixture.write(
                "machine/atomos-toolchain-snapshot/stable",
                "1.100.1 2026-12-08\n",
            );
            fixture.write(
                "machine/atomos-toolchain-snapshot/atomos-refreshed",
                "2026-12-23T12:00:00Z\n",
            );
            // The machine's toolchain of the release the tree pins.
            fixture.write(
                "machine/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin/cargo",
                "",
            );
            fixture.write("toolchain/multirust-config.toml", CONFIG);
            fixture.write(
                "toolchain/multirust-channel-manifest.toml",
                &manifest("1.101.0 (4fe83d837 2026-12-22)", &"b".repeat(64)),
            );
            fixture
        }

        fn path(&self, name: &str) -> PathBuf {
            self.directory.path().join(name)
        }

        fn write(&self, name: &str, text: &str) {
            let path = self.path(name);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }

        fn setting(&self, environment: &[(&str, &str)]) -> Setting {
            let programs = |name: &str| {
                environment.iter().fold(
                    Program::new(self.path(name))
                        .env("ATOMOS_FIXTURE_CALLS", self.path("calls"))
                        .env("ATOMOS_FIXTURE_TOOLCHAIN", self.path("toolchain")),
                    |program, (name, value)| program.env(name, value),
                )
            };
            Setting {
                root: self.path("root"),
                candidate: Ok(Some(candidate())),
                tier: None,
                rustup_home: Some(self.path("machine")),
                history: self.path("history"),
                rustup: programs("rustup"),
                driver: programs("driver"),
                stop: Arc::new(AtomicBool::new(false)),
            }
        }

        /// The job run as `setting` says: how it came out, and its log.
        fn ran(&self, setting: &Setting) -> (Outcome, String) {
            let log = self.path("job.log");
            let outcome = run(setting, std::fs::File::create(&log).expect("a log"));
            (outcome, std::fs::read_to_string(log).expect("the log"))
        }

        fn failed(&self, setting: &Setting) -> String {
            match self.ran(setting) {
                (Outcome::Failed(why), log) => {
                    assert!(log.ends_with(&format!("{why}\n")), "{log}");
                    why
                }
                (other, log) => panic!("{other:?}: {log}"),
            }
        }
    }

    /// Verifies: REQ-CI-15. Technique: scenario -- the candidate installed
    /// in a home of the job's own and the tier run under it, passing.
    /// Oracle: specification -- roadmap M0.279: rustup asked for the
    /// recorded release from the candidates' server with the pin's
    /// components; cargo, rustc and rustdoc the candidate's by their paths;
    /// the machine's snapshot judged by; a target directory, the stages'
    /// own builds and a history of its own; the pass left beside the record
    /// for these bytes; the homes of releases no longer recorded removed.
    #[test]
    fn the_tier_runs_under_the_candidate_in_a_toolchain_home_of_its_own() {
        let fixture = Fixture::new();
        fixture.write("root/target/candidate/1.100.0/rustup/settings.toml", "");
        let (outcome, log) = fixture.ran(&fixture.setting(&[]));
        assert_eq!(outcome, Outcome::Passed, "{log}");
        let home = fixture.path("root/target/candidate/1.101.0");
        let pinned = fixture.path("machine/toolchains/1.100.1-x86_64-unknown-linux-gnu");
        let bin = home.join("rustup/toolchains/1.101.0-x86_64-unknown-linux-gnu/bin");
        assert_eq!(
            std::fs::read_to_string(fixture.path("calls")).expect("rustup was asked"),
            format!(
                "rustup toolchain install 1.101.0 --profile minimal --no-self-update --component \
                 rustfmt --component rust-src RUSTUP_HOME={} RUSTUP_DIST_SERVER=https://dev-static.rust-lang.org\n",
                home.join("rustup").display()
            )
        );
        assert!(
            log.contains(&format!(
                "driver ci --tier feature in {}: RUSTUP_HOME={} RUSTUP_TOOLCHAIN=1.101.0 \
                 CARGO={} RUSTC={} RUSTDOC={} CARGO_TARGET_DIR={} ATOMOS_CI_BUILD_BASE={} \
                 ATOMOS_CI_HISTORY={}\n1.100.1 2026-12-08\n1.100.1-x86_64-unknown-linux-gnu\n\
                 1.101.0-x86_64-unknown-linux-gnu\n",
                fixture.path("root").display(),
                home.join("rustup").display(),
                bin.join("cargo").display(),
                bin.join("rustc").display(),
                bin.join("rustdoc").display(),
                home.join("target").display(),
                home.display(),
                fixture.path("history/candidate-1.101.0").display()
            )),
            "{log}"
        );
        assert!(
            log.ends_with(&format!(
                "{} removed, the home of a candidate no longer recorded\n\
                 Rust 1.101.0 (4fe83d837 2026-12-22) installed in {}, with rustfmt, rust-src\n\
                 each of its 2 artefacts is the one the toolchain snapshot believed ({digest})\n\
                 Rust 1.100.1, which the tree pins, is lent from {}\n\
                 the tree passed under the candidate: gated in the toolchain snapshot says so for \
                 these bytes ({digest})\n",
                fixture.path("root/target/candidate/1.100.0").display(),
                home.join("rustup").display(),
                pinned.display(),
                digest = "d".repeat(64)
            )),
            "{log}"
        );
        let gated = fixture.path("machine/atomos-toolchain-snapshot/gated");
        assert_eq!(
            std::fs::read_to_string(&gated).expect("the pass left"),
            format!("{}\n", "d".repeat(64))
        );
        for name in [STABLE, STAMP] {
            assert_eq!(
                std::fs::read(home.join("rustup/atomos-toolchain-snapshot").join(name))
                    .expect("copied"),
                std::fs::read(fixture.path("machine/atomos-toolchain-snapshot").join(name))
                    .expect("the machine's")
            );
        }
        // The pin commit, the tree pinning the candidate: judged by the
        // candidate as the stable release.
        fixture.write(
            "root/rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.101.0\"\ncomponents = [\"rustfmt\"]\n",
        );
        let (outcome, log) = fixture.ran(&fixture.setting(&[]));
        assert_eq!(outcome, Outcome::Passed, "{log}");
        assert!(log.contains("ATOMOS_CI_HISTORY="), "{log}");
        // Nothing lent: the jobs held to the pin run under the candidate.
        assert!(
            log.contains(&format!("\n1.101.0 {}\n", crate::toolchain::today())),
            "{log}"
        );
        assert!(!log.contains("which the tree pins, is lent"), "{log}");
        assert!(!fixture.path("root/target/candidate/1.100.0").exists());
        // Neither a tier that skipped nor one that failed leaves a pass.
        std::fs::remove_file(&gated).expect("removed");
        let (outcome, _) = fixture.ran(&fixture.setting(&[("ATOMOS_FIXTURE_EXIT", "2")]));
        assert_eq!(
            outcome,
            Outcome::Skipped(vec![
                "the feature tier under Rust 1.101.0 (4fe83d837 2026-12-22) passed, and skipped \
                 what it says above"
                    .to_owned()
            ])
        );
        assert_eq!(
            fixture.failed(&fixture.setting(&[("ATOMOS_FIXTURE_EXIT", "1")])),
            "the feature tier under Rust 1.101.0 (4fe83d837 2026-12-22) ended with status 1: its \
             jobs' findings are above"
        );
        assert!(!gated.exists());
        let unstarted = Setting {
            driver: Program::new(fixture.path("none")),
            ..fixture.setting(&[])
        };
        assert!(
            fixture
                .failed(&unstarted)
                .contains("ci --tier feature could not be started: "),
        );
    }

    /// Verifies: REQ-CI-15. Technique: state transition -- the release the
    /// tree pins lent, and lent already on a run again; error guessing --
    /// the machine without a toolchain of it, and a link that cannot be
    /// made where the candidate's home holds something under its name.
    /// Oracle: specification -- decision 0200's amendment of block
    /// toolchainpin: the jobs held to the pin run under the release it
    /// names, so a candidate's tier that could not reach it does not start.
    #[test]
    fn the_pinned_release_is_lent_to_the_candidate_s_home_or_the_tier_does_not_start() {
        let fixture = Fixture::new();
        let pinned = fixture.path("machine/toolchains/1.100.1-x86_64-unknown-linux-gnu");
        let link = fixture.path(
            "root/target/candidate/1.101.0/rustup/toolchains/1.100.1-x86_64-unknown-linux-gnu",
        );
        let gated = fixture.path("machine/atomos-toolchain-snapshot/gated");
        for _ in 0..2 {
            let (outcome, log) = fixture.ran(&fixture.setting(&[]));
            assert_eq!(outcome, Outcome::Passed, "{log}");
            assert!(
                log.contains(&format!(
                    "Rust 1.100.1, which the tree pins, is lent from {}\n",
                    pinned.display()
                )),
                "{log}"
            );
            assert_eq!(std::fs::read_link(&link).ok(), Some(pinned.clone()));
        }
        std::fs::remove_file(&link).expect("removed");
        std::fs::remove_file(&gated).expect("removed");
        std::fs::remove_file(pinned.join("bin/cargo")).expect("removed");
        assert_eq!(
            fixture.failed(&fixture.setting(&[])),
            format!(
                "Rust 1.100.1, which the tree pins, is not installed in {}: the jobs held to the \
                 pin run under it",
                fixture.path("machine").display()
            )
        );
        fixture.write(
            "machine/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin/cargo",
            "",
        );
        std::fs::create_dir_all(&link).expect("made");
        assert!(fixture.failed(&fixture.setting(&[])).starts_with(&format!(
            "{} could not be linked to {}: ",
            link.display(),
            pinned.display()
        )));
        assert!(!gated.exists());
    }

    /// Verifies: REQ-CI-15. Technique: error guessing -- no candidate, a
    /// pin its one reader refuses, rustup refusing, held up and absent, a
    /// toolchain of other bytes or of another release, no snapshot to judge
    /// by. Oracle: specification -- nothing runs under bytes the snapshot
    /// did not believe; a job asked to end is cancelled, not failed.
    #[test]
    fn nothing_runs_under_a_toolchain_other_than_the_one_recorded() {
        let fixture = Fixture::new();
        let none = Setting {
            candidate: Ok(None),
            ..fixture.setting(&[])
        };
        assert!(
            matches!(fixture.ran(&none).0, Outcome::Skipped(said) if said[0].starts_with("no candidate of Rust's next release is recorded"))
        );
        let refused = fixture.failed(&fixture.setting(&[("ATOMOS_FIXTURE_REFUSE", "1")]));
        assert_eq!(
            refused,
            "rustup could not install Rust 1.101.0 from https://dev-static.rust-lang.org: error: \
             could not download the manifest"
        );
        let held_up = fixture.setting(&[("ATOMOS_FIXTURE_HOLD", "1")]);
        held_up
            .stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(fixture.ran(&held_up).0, Outcome::Cancelled);
        let absent = Setting {
            rustup: Program::new(fixture.path("none")),
            ..fixture.setting(&[])
        };
        assert!(fixture.failed(&absent).contains("could not be started"));
        let other = |said: &str, rustc: &str| {
            fixture.write(
                "toolchain/multirust-channel-manifest.toml",
                &manifest(said, rustc),
            );
            fixture.failed(&fixture.setting(&[]))
        };
        assert_eq!(
            other("1.101.0 (4fe83d837 2026-12-22)", &"c".repeat(64)),
            format!(
                "rustup installed other bytes than the candidate recorded: rustc \
                 x86_64-unknown-linux-gnu: {} installed, {} recorded",
                "c".repeat(64),
                "b".repeat(64)
            )
        );
        assert_eq!(
            other("1.101.0 (0000000 2026-12-24)", &"b".repeat(64)),
            "rustup installed Rust \"1.101.0 (0000000 2026-12-24)\", not the candidate recorded, \
             1.101.0 (4fe83d837 2026-12-22)"
        );
        fixture.write(
            "toolchain/multirust-channel-manifest.toml",
            &manifest("1.101.0 (4fe83d837 2026-12-22)", &"b".repeat(64)),
        );
        let unjudged = Setting {
            rustup_home: None,
            ..fixture.setting(&[])
        };
        assert_eq!(
            fixture.failed(&unjudged),
            "the machine's toolchain snapshot has no place"
        );
        std::fs::create_dir_all(fixture.path("unstamped/atomos-toolchain-snapshot")).expect("made");
        let unstamped = Setting {
            rustup_home: Some(fixture.path("unstamped")),
            ..fixture.setting(&[])
        };
        assert!(
            fixture
                .failed(&unstamped)
                .contains("could not be copied into")
        );
        // A pass that cannot be left beside the record is no pass.
        std::fs::create_dir_all(fixture.path("machine/atomos-toolchain-snapshot/gated/kept"))
            .expect("made");
        assert!(fixture.failed(&fixture.setting(&[])).starts_with(&format!(
            "{} could not be written: ",
            fixture.path("machine/atomos-toolchain-snapshot/gated").display()
        )));
        std::fs::remove_dir_all(fixture.path("machine/atomos-toolchain-snapshot/gated"))
            .expect("removed");
        // A pin its one reader refuses.
        for pin in ["[toolchain\n", "[toolchain]\nchannel = \"stable\"\n"] {
            fixture.write("root/rust-toolchain.toml", pin);
            let why = fixture.failed(&fixture.setting(&[]));
            assert!(
                why.starts_with(&format!(
                    "{} is refused: ",
                    fixture.path("root/rust-toolchain.toml").display()
                )),
                "{why}"
            );
        }
        std::fs::remove_file(fixture.path("root/rust-toolchain.toml")).expect("removed");
        assert!(
            fixture
                .failed(&fixture.setting(&[]))
                .contains("could not be read")
        );
    }

    /// Technique: equivalence partitioning over rustup's record -- none,
    /// one that does not read, one that names no artefact, an artefact the
    /// candidate's record lacks. Oracle: specification -- held only where
    /// every artefact is the one recorded.
    #[test]
    fn a_toolchain_is_held_to_the_record_artefact_by_artefact() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let toolchain = directory.path();
        let rustlib = toolchain.join("lib/rustlib");
        std::fs::create_dir_all(&rustlib).expect("made");
        let write =
            |name: &str, text: &str| std::fs::write(rustlib.join(name), text).expect("written");
        let refused = || {
            held(toolchain, &candidate())
                .map_err(|error| atomos_error::said(&error))
                .expect_err("refused")
        };
        assert!(refused().contains("could not be read"));
        write("multirust-config.toml", "[[components\n");
        write(
            "multirust-channel-manifest.toml",
            &manifest("1.101.0 (4fe83d837 2026-12-22)", &"b".repeat(64)),
        );
        assert!(refused().starts_with(&format!(
            "{} is no TOML: ",
            rustlib.join("multirust-config.toml").display()
        )));
        write("multirust-config.toml", "config_version = \"1\"\n");
        assert_eq!(
            refused(),
            format!(
                "rustup's record of {} names no artefact",
                toolchain.display()
            )
        );
        write(
            "multirust-config.toml",
            "[[components]]\npkg = \"cargo\"\ntarget = \"x86_64-unknown-linux-gnu\"\n",
        );
        assert_eq!(
            refused(),
            "rustup installed other bytes than the candidate recorded: cargo \
             x86_64-unknown-linux-gnu: none installed, none recorded"
        );
        write("multirust-config.toml", CONFIG);
        assert_eq!(held(toolchain, &candidate()).ok(), Some(2));
        assert!(Path::new(&rustlib).is_dir());
    }

    #[test]
    fn the_tier_s_end_is_the_job_s() {
        let said = "1.101.0 (4fe83d837 2026-12-22)";
        assert_eq!(
            concluded(Waited::Exited(Exit::Code(0)), Tier::Feature, said),
            Outcome::Passed
        );
        assert_eq!(
            concluded(Waited::Exited(Exit::Signal(9)), Tier::Feature, said),
            Outcome::Failed(format!(
                "the feature tier under Rust {said} ended with status 137: its jobs' findings are above"
            ))
        );
        for asked in [Waited::Overran, Waited::Interrupted(15), Waited::Stopped] {
            assert_eq!(
                concluded(asked, Tier::Feature, said),
                Outcome::Cancelled,
                "{asked:?}"
            );
        }
    }

    /// Verifies: REQ-CI-15. Technique: equivalence partitioning over what
    /// the job is handed -- the release tier asked, a tier that is none, a
    /// snapshot that is not current. Oracle: specification -- the review of
    /// 2026-12-24: the effect stage's acceptance tests run under the
    /// candidate where the release tier is asked; a stale snapshot is named
    /// as the reason nothing runs.
    #[test]
    fn the_tier_asked_runs_and_a_stale_snapshot_is_named() {
        let fixture = Fixture::new();
        // The release tier, where asked: the effect stage's acceptance tests
        // run under the candidate too.
        let release = Setting {
            tier: Some("release".to_owned()),
            ..fixture.setting(&[("ATOMOS_FIXTURE_EXIT", "2")])
        };
        let (outcome, log) = fixture.ran(&release);
        assert!(log.contains("driver ci --tier release in "), "{log}");
        assert_eq!(
            outcome,
            Outcome::Skipped(vec![
                "the release tier under Rust 1.101.0 (4fe83d837 2026-12-22) passed, and skipped \
                 what it says above"
                    .to_owned()
            ])
        );
        let stale = Setting {
            candidate: Err("the toolchain snapshot is 30 hours old".to_owned()),
            ..fixture.setting(&[])
        };
        assert_eq!(
            fixture.ran(&stale).0,
            Outcome::Skipped(vec![
                "no candidate is taken from a toolchain snapshot that is not current: the \
                 toolchain snapshot is 30 hours old"
                    .to_owned()
            ])
        );
        let untiered = Setting {
            tier: Some("commit".to_owned()),
            ..fixture.setting(&[])
        };
        assert_eq!(
            fixture.failed(&untiered),
            "ATOMOS_CANDIDATE_TIER is \"commit\": the candidate runs the feature tier or the \
             release tier"
        );
    }

    /// Verifies: REQ-CI-15. Technique: equivalence partitioning over the
    /// snapshots a job of a run found -- the toolchain's current with a candidate,
    /// current with none, not current. Oracle: specification -- the job
    /// takes the candidate of a current snapshot alone, and the reason
    /// otherwise (the review of 2026-12-24, finding 7).
    #[test]
    fn a_run_hands_the_job_the_candidate_of_a_current_snapshot_or_why_not() {
        use crate::snapshot::{Current, Kind, NotCurrent, Snapshots};
        let found = |toolchain, candidate| Snapshots {
            advisories: Err(NotCurrent::Placeless(Kind::Advisories)),
            toolchain,
            candidate,
        };
        let current = || {
            Ok(Current {
                held: "1.100.1 2026-12-08\n".to_owned(),
                said: "the toolchain snapshot is 1 hour old".to_owned(),
            })
        };
        let within = crate::task::Within {
            tier: Tier::Feature,
            strict: false,
            run: PathBuf::from("/run/1-2"),
            history: PathBuf::from("/history"),
            driver: PathBuf::from("/driver"),
            base: None,
        };
        let setting = |snapshots: &Snapshots| {
            Setting::of_run(
                PathBuf::from("/repository"),
                snapshots,
                &within,
                Arc::new(AtomicBool::new(false)),
            )
        };
        // The run's history and the run's driver, which the tier runs again.
        let taken = setting(&found(current(), None));
        assert_eq!(taken.history, Path::new("/history"));
        assert_eq!(taken.driver.said(), "/driver");
        let of = |snapshots: &Snapshots| setting(snapshots).candidate;
        assert_eq!(
            of(&found(current(), Some(candidate()))),
            Ok(Some(candidate()))
        );
        assert_eq!(of(&found(current(), None)), Ok(None));
        let why =
            of(&found(Err(NotCurrent::Placeless(Kind::Toolchain)), None)).expect_err("not current");
        assert!(
            why.starts_with("the toolchain snapshot: neither its variable nor HOME is set"),
            "{why}"
        );
    }

    /// Technique: equivalence partitioning over [`super::TIER`] -- unset,
    /// empty, each tier, a word that is none. Oracle: specification -- the
    /// feature tier by default, the release tier where asked, and no tier
    /// that builds no tests.
    #[test]
    fn the_tier_under_the_candidate_is_the_feature_tier_or_the_one_asked() {
        assert_eq!(tier_of(None).ok(), Some(Tier::Feature));
        assert_eq!(tier_of(Some("")).ok(), Some(Tier::Feature));
        assert_eq!(tier_of(Some("feature")).ok(), Some(Tier::Feature));
        assert_eq!(tier_of(Some("release")).ok(), Some(Tier::Release));
        for none in ["commit", "nightly"] {
            assert!(
                matches!(tier_of(Some(none)), Err(super::Error::Untiered(named)) if named == none)
            );
        }
    }

    /// Verifies: REQ-CI-15. Technique: error guessing -- a snapshot this
    /// account can read and not write, as a lane reads the person's, and
    /// the home of a release no longer recorded that cannot be removed.
    /// Oracle: specification -- the stage is the snapshot's own account's,
    /// refused before rustup runs, not after the tier; a home that cannot
    /// go is said before anything is installed.
    #[test]
    fn a_lane_that_cannot_leave_the_stage_s_word_is_refused_before_anything_runs() {
        use std::os::unix::fs::PermissionsExt as _;
        let fixture = Fixture::new();
        let snapshot = fixture.path("machine/atomos-toolchain-snapshot");
        std::fs::set_permissions(&snapshot, std::fs::Permissions::from_mode(0o555))
            .expect("read-only");
        let refused = fixture.failed(&fixture.setting(&[]));
        std::fs::set_permissions(&snapshot, std::fs::Permissions::from_mode(0o755))
            .expect("writable again");
        assert!(
            refused.starts_with(&format!(
                "the toolchain snapshot in {} is not taken: the candidate stage runs as the \
                 account whose timer refreshes it, never in a lane: ",
                snapshot.display()
            )),
            "{refused}"
        );
        assert!(!fixture.path("calls").exists(), "rustup was never asked");
        // A home that cannot be removed: its directory read-only.
        let homes = fixture.path("root/target/candidate");
        fixture.write("root/target/candidate/1.100.0/rustup/settings.toml", "");
        std::fs::set_permissions(&homes, std::fs::Permissions::from_mode(0o555))
            .expect("read-only");
        let refused = fixture.failed(&fixture.setting(&[]));
        std::fs::set_permissions(&homes, std::fs::Permissions::from_mode(0o755))
            .expect("writable again");
        assert!(
            refused.starts_with(&format!(
                "{} could not be removed: ",
                homes.join("1.100.0").display()
            )),
            "{refused}"
        );
        // Homes that are no directory: none can be read, and it is said.
        std::fs::remove_dir_all(&homes).expect("removed");
        fixture.write("root/target/candidate", "a file");
        let refused = fixture.failed(&fixture.setting(&[]));
        assert!(
            refused.starts_with(&format!("{} could not be read: ", homes.display())),
            "{refused}"
        );
        assert!(!fixture.path("calls").exists(), "rustup was never asked");
    }
}
