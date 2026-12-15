// SPDX-License-Identifier: Apache-2.0

//! `atomos journal verify` (M4.46, decision 0093): a copy of a machine's
//! sealed journal verified off the machine, where the administrators' keys
//! are ([sealed journals](../../../manual/src/concepts/sealed-journals.md)).
//!
//! - **The key.** The escrow beside the journal is held to the SHA-256 the
//!   machine's console said as it wrote it, then opened with the
//!   administrator's key ([`atomos_vault::sealing::opened`]): an escrow an
//!   intruder wrote of a key pair of their own is refused before anything
//!   in it is read. The key stays the secret it is until journalctl is
//!   started with it ([`atomos_vault::sealing::Invocation`]); it is on no
//!   command line of atomos's own, only on journalctl's, which takes it no
//!   other way.
//! - **The verifier.** `journalctl --verify`, the one external program this
//!   command runs (CONTRIBUTING §15.14): never this computer's, but the one
//!   the machine holds -- a root of the packages the project's lock list
//!   pins for the machine, laid anew every time, each package held to the
//!   SHA-256 the lock list pins ([`atomos_engine::environment::laid`]), and
//!   run in the build sandbox with no network and a fixed environment.
//!   What it changes of the root is not kept ([`Hearing`]). atomos writes
//!   no cryptography of its own (§4), so the seal is checked by systemd's
//!   code, as on the machine. What the laying used of the cache is
//!   registered as a root anchored at the lock list, so that the cache
//!   keeps the packages for as long as the lock list is as it is.
//! - **The verdict.** Strict, per file ([`atomos_vault::sealing::judged`]):
//!   a file passes only where journald put it away, sealed without a gap
//!   from its first entry ([`atomos_vault::sealing::CONTINUOUS`]) and up
//!   to its last. The file journald still writes, under its stream's own
//!   name, is listed with the time it spans and not verified -- its last
//!   epoch is sealed only once it is put away, and a copy taken while it
//!   is written can hold a tag out of step with the entries beside it --
//!   and any other file not put away fails, since a file's state is outside
//!   its seal. It exits with 1 where a file fails or could not be verified,
//!   and where no file was verified at all; the summary tells a file that
//!   failed its seal from one that could not be verified.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Result};
use atomos_cache::roots::{Anchor, Registration, Root, Roots};
use atomos_cli::arguments::Journals;
use atomos_config::warnings::{self, Warning};
use atomos_engine::environment::{self, Laid, Layer, Stages, Wanted};
use atomos_engine::lock::Lock;
use atomos_engine::progress::Progress;
use atomos_engine::sandbox::Hearing;
use atomos_engine::store::Cache;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::Sandbox;
use atomos_output::{Ended, Outcome, Output, Summary};
use atomos_vault::sealing::{self, Verdict, VerificationKey};

use crate::reading::{self, Place};
use crate::vault::Asking;

/// The packages of journalctl's root besides Debian's essential and
/// required ones: systemd, whose `journalctl` it is, and libgcrypt, which
/// systemd loads only when a seal is checked, and so does not depend on.
pub(crate) const TOOLS: [&str; 2] = ["systemd", "libgcrypt20"];

/// What the root is for, as a refusal names it.
const PURPOSE: &str = "journalctl's root";

/// Where in the root each file is verified: a directory of its own, which
/// no package of the root ships.
const INSIDE: &str = "/run/atomos-verify";

/// What the files of a journal end in: a file journald wrote, and one it
/// found damaged and set aside as it started.
const JOURNAL_FILES: [&str; 2] = [".journal", ".journal~"];

/// `atomos journal <verb>`, as the command line asks it: what it exits
/// with.
///
/// # Errors
///
/// As [`verified`], a configuration that is not one machine of a project,
/// and a cache or sandbox that cannot be had.
pub(crate) fn command(what: &Journals, yes: bool, output: &Output) -> Result<ExitCode> {
    let Journals::Verify(arguments) = what;
    let machine = Machine::of(arguments.config.as_deref())?;
    let root = crate::cache_root(arguments.cache.as_ref())?;
    // Leased for the run, what the root anchored at the lock list reaches
    // held: a build collecting the cache meanwhile takes none of it.
    let cache =
        Cache::anchored(&root, &Anchor::File(machine.lock_list())).context("opening the cache")?;
    let sandbox = crate::build::sandbox_for(&root, false)?;
    let registry = atomos_modules::registry().context("building the module registry")?;
    verified(
        &Asked {
            machine: &machine,
            from: &arguments.from,
            recorded: &arguments.escrow_sha256,
        },
        &Means {
            lays: &PackageModule {
                registry: &registry,
                cache: &cache,
                sandbox: &sandbox,
            },
            cache: (&cache, &root),
            hearing: &sandbox,
        },
        &Asking::new(yes),
        output,
    )
}

/// The machine whose journal is verified: its project's file and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Machine {
    /// The project's file.
    pub(crate) project: PathBuf,
    /// The machine's name.
    pub(crate) name: String,
}

impl Machine {
    /// The machine `config` names.
    ///
    /// # Errors
    ///
    /// A configuration that is not one machine of a project.
    pub(crate) fn of(config: Option<&Path>) -> Result<Self> {
        let places = reading::places(config)?;
        let [place] = places.as_slice() else {
            anyhow::bail!(
                "a journal is one machine's, and this names {}: name the machine",
                places.len()
            );
        };
        let Place::Machine { project, name, .. } = place else {
            anyhow::bail!("a journal is a machine's of a project: name the machine's file");
        };
        Ok(Self {
            project: project.clone(),
            name: name.clone(),
        })
    }

    /// Where the project's lock list is.
    pub(crate) fn lock_list(&self) -> PathBuf {
        crate::lock::kept_beside(&self.project)
    }
}

/// What the command line asked.
pub(crate) struct Asked<'a> {
    /// The machine.
    pub(crate) machine: &'a Machine,
    /// The copy of its journal.
    pub(crate) from: &'a Path,
    /// The escrow's SHA-256, as the machine's console said it.
    pub(crate) recorded: &'a str,
}

/// What journalctl's root is laid with and run in.
pub(crate) struct Means<'a> {
    /// What lays the root: the package module ([`PackageModule`]).
    pub(crate) lays: &'a dyn Lays,
    /// The cache the packages are taken from and noted in, leased, and
    /// where it is: where what the laying used is registered as a root.
    pub(crate) cache: (&'a Cache, &'a Path),
    /// Where journalctl is heard: the build sandbox.
    pub(crate) hearing: &'a dyn Hearing,
}

/// What lays journalctl's root: the package module, and a test's
/// stand-in.
pub(crate) trait Lays {
    /// The root `wanted` names, each stage `progress` hears of at its
    /// stage.
    ///
    /// # Errors
    ///
    /// [`environment::Error`], as [`environment::laid`] says it.
    fn laid(
        &self,
        wanted: &Wanted<'_>,
        progress: (&dyn Progress, Stages),
    ) -> std::result::Result<Laid, environment::Error>;
}

/// The package module laying the root in the build sandbox, from Debian's
/// archive at the lock list's state or from the cache
/// ([`environment::laid`]).
pub(crate) struct PackageModule<'a> {
    /// The modules, whose package module names Debian's archive.
    pub(crate) registry: &'a Registry,
    /// The cache, leased.
    pub(crate) cache: &'a Cache,
    /// Where the root is laid.
    pub(crate) sandbox: &'a dyn Sandbox,
}

impl Lays for PackageModule<'_> {
    fn laid(
        &self,
        wanted: &Wanted<'_>,
        progress: (&dyn Progress, Stages),
    ) -> std::result::Result<Laid, environment::Error> {
        let layer: &Layer<'_> = &atomos_modules::apt::root_with;
        environment::laid(
            wanted,
            (self.registry, self.cache),
            (self.sandbox, layer),
            progress,
        )
    }
}

/// A copy of a machine's journal: its directory, the escrow in it, and
/// every file of the journal, in the order of their names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Copy {
    /// The escrow.
    pub(crate) escrow: PathBuf,
    /// The journal's files.
    pub(crate) files: Vec<PathBuf>,
}
impl Copy {
    /// The copy at `from`: the machine's journal directory, which holds the
    /// escrow, or the one directory under it that does -- a copy of
    /// `/var/log/journal` of one machine.
    ///
    /// # Errors
    ///
    /// No escrow there, escrows of several machines, no file of a journal,
    /// or a directory that cannot be read.
    pub(crate) fn found(from: &Path) -> Result<Self> {
        let directory = if from.join(sealing::ESCROW).is_file() {
            from.to_owned()
        } else {
            let mut beneath: Vec<PathBuf> = listed(from)?
                .into_iter()
                .filter(|path| path.join(sealing::ESCROW).is_file())
                .collect();
            match beneath.len() {
                1 => beneath.remove(0),
                0 => anyhow::bail!(
                    "{} holds no escrow, {}, nor does a directory in it: copy the machine's \
                     journal directory, /var/log/journal/<machine-id>/, whole",
                    from.display(),
                    sealing::ESCROW
                ),
                _ => anyhow::bail!(
                    "{} holds the journals of {} machines: name the directory of one",
                    from.display(),
                    beneath.len()
                ),
            }
        };
        let files: Vec<PathBuf> = listed(&directory)?
            .into_iter()
            .filter(|path| {
                path.is_file()
                    && path.file_name().is_some_and(|name| {
                        JOURNAL_FILES
                            .iter()
                            .any(|ending| name.to_string_lossy().ends_with(ending))
                    })
            })
            .collect();
        if files.is_empty() {
            anyhow::bail!(
                "{} holds the escrow and no file of a journal: copy the machine's journal \
                 directory whole",
                directory.display()
            );
        }
        Ok(Self {
            escrow: directory.join(sealing::ESCROW),
            files,
        })
    }
}

/// Every entry of `directory`, in the order of their names.
fn listed(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut entries = std::fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()
        })
        .with_context(|| format!("reading {}", directory.display()))?;
    entries.sort();
    Ok(entries)
}

/// What one file came to: its verdict, or why it could not be verified --
/// journalctl that could not be run, a file that could not be read.
type Judgement = std::result::Result<Verdict, String>;

/// `atomos journal verify`: the copy `asked` names verified by the
/// machine's journalctl, laid with `means`, each file's verdict said, and
/// what the command exits with -- 1 where a file failed or could not be
/// verified.
///
/// # Errors
///
/// No lock list, a copy that is none, an escrow that is not the one
/// recorded or does not open, a root that cannot be laid -- and no file
/// verified at all.
pub(crate) fn verified(
    asked: &Asked<'_>,
    means: &Means<'_>,
    asking: &Asking,
    output: &Output,
) -> Result<ExitCode> {
    let Machine { name, .. } = asked.machine;
    let path = asked.machine.lock_list();
    let lock = crate::lock::read_from(&path)?.with_context(|| {
        format!(
            "{name}'s journal is verified by the journalctl {name} holds, as the project's lock \
             list pins it, and there is no lock list at {}: `atomos lock update` writes one",
            path.display()
        )
    })?;
    let copy = Copy::found(asked.from)?;
    let route = output.route(format!("Verify the journal of {name}"));
    let key = route.step("Open the escrow", || {
        opened(&copy.escrow, asked.recorded, asking)
    })?;
    let first = route.add("Ask Debian's archive at the lock list's state");
    route.add("Read its indexes");
    route.add(format!("Lay journalctl's root: {}", TOOLS.join(", ")));
    let steps: Vec<usize> = copy
        .files
        .iter()
        .map(|file| route.add(format!("Verify {}", named(file))))
        .collect();
    route.plan();
    let mut laid = laid(&lock, name, means, &route, first)?;
    let mut said = warned_of(&laid);
    said.extend(kept(asked.machine, means.cache));
    let mut judgements = Vec::new();
    for (file, step) in copy.files.iter().zip(steps) {
        route.begin(step);
        let judgement = judged(means.hearing, &mut laid.root, &key, file)
            .map_err(|error| atomos_journal::said(error.as_ref()));
        match &judgement {
            Ok(Verdict::Sealed | Verdict::Empty) => route.end(step, Ended::Done),
            Ok(Verdict::Active(_)) => route.end(step, Ended::Skipped),
            Ok(Verdict::Unverified(_)) | Err(_) => route.fail(step),
        }
        told(output, file, &judgement);
        judgements.push((named(file), judgement));
    }
    for warning in said {
        output.warning(warning.id(), &warning.text);
    }
    output.summary(&summary(name, asked.recorded, &laid, &judgements));
    concluded(&judgements)
}

/// What laying the root has to say: what the store could not keep, and
/// what the archive or the lock list warns of -- an archive not asked, a
/// lock list behind it.
fn warned_of(laid: &Laid) -> Vec<Warning> {
    laid.unkept
        .iter()
        .map(|unkept| {
            Warning::new(
                &warnings::NOT_KEPT,
                format!("{:?} was made but not kept: {}", unkept.summary, unkept.why),
            )
        })
        .chain(laid.warnings.iter().cloned())
        .collect()
}

/// What laying the root used of the cache -- its packages, its index
/// tables, the archive's answer -- registered as the root of the
/// `machine`'s project's lock list, replacing the one the last
/// verification registered at the same lock list: kept for as long as the
/// lock list holds what it holds, for the next verification and for a
/// computer the cache is carried to. A warning where it cannot be.
fn kept(machine: &Machine, (cache, at): (&Cache, &Path)) -> Option<Warning> {
    let lock_list = machine.lock_list();
    Roots::of(at)
        .register(
            &Root {
                anchor: Anchor::File(lock_list.clone()),
                identity: None,
                project: Some(machine.project.clone()),
                references: cache.used(),
            },
            Registration::Replacing,
        )
        .err()
        .map(|error| {
            Warning::new(
                &warnings::NOT_KEPT,
                format!(
                    "the packages journalctl's root was laid of are not kept in the cache at {} \
                     as the root of {}: {}. A build may collect them, and the next \
                     verification fetches them again",
                    at.display(),
                    lock_list.display(),
                    atomos_journal::said(&error)
                ),
            )
        })
}

/// The verification key in the escrow at `escrow`, held to `recorded` and
/// opened with the administrator's key `asking` holds or asks for.
fn opened(escrow: &Path, recorded: &str, asking: &Asking) -> Result<VerificationKey> {
    let written = std::fs::read_to_string(escrow)
        .with_context(|| format!("reading the escrow {}", escrow.display()))?;
    let holder = crate::vault::administrator_key(asking)?;
    sealing::opened(&written, recorded, &holder)
        .with_context(|| format!("opening the escrow {}", escrow.display()))
}

/// journalctl's root for the machine `name`, as `lock` pins it, laid with
/// `means`, each stage a step on `route` from `first` on.
fn laid(
    lock: &Lock,
    name: &str,
    means: &Means<'_>,
    route: &atomos_output::Route,
    first: usize,
) -> Result<Laid> {
    let tools: Vec<String> = TOOLS.iter().map(|tool| (*tool).to_owned()).collect();
    let leg = crate::build::Leg::from(route, first);
    means
        .lays
        .laid(
            &Wanted {
                lock,
                machine: name,
                names: &tools,
                purpose: PURPOSE,
            },
            (
                &leg,
                Stages {
                    release: 0,
                    indexes: 1,
                    laying: 2,
                },
            ),
        )
        .inspect_err(|_| leg.failed())
        .context("verifying the journal")
}

/// The verdict on `file`, copied into `root` and verified with `key` by
/// the root's journalctl, which `hearing` runs; the file taken away again.
/// The key is exposed into journalctl's words as it is started, and wiped
/// with them.
fn judged(
    hearing: &dyn Hearing,
    root: &mut Rootfs,
    key: &VerificationKey,
    file: &Path,
) -> Result<Verdict> {
    let place = escaped(&file.display().to_string());
    let bytes = std::fs::read(file).with_context(|| format!("reading {place}"))?;
    let inside = format!("{INSIDE}/{}", named(file));
    root.write(&inside, &bytes, 0o644)
        .with_context(|| format!("putting {place} into journalctl's root"))?;
    drop(bytes);
    let environment: BTreeMap<String, String> = sealing::ENVIRONMENT
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let verdict = sealing::judged(key, Path::new(&inside), |invocation| {
        hearing
            .heard_whole(root, &invocation.exposed(), &environment)
            .map(|answer| sealing::Answer {
                said: String::from_utf8_lossy(&answer.said).into_owned(),
                succeeded: answer.status == Some(0),
            })
    });
    root.remove(&inside)
        .with_context(|| format!("taking {place} out of journalctl's root"))?;
    verdict.with_context(|| format!("verifying {place}"))
}

/// The name of `file`, as a step and a verdict say it.
fn named(file: &Path) -> String {
    escaped(&file.file_name().unwrap_or_default().to_string_lossy())
}

/// `text` -- a name from the copy, which whoever was root on the machine
/// chose -- as it may be shown on a terminal: every control character
/// written as its escape, so that no name moves the cursor, recolours what
/// is said or rewrites a verdict.
fn escaped(text: &str) -> String {
    text.chars()
        .flat_map(|character| {
            let escaped: Vec<char> = if character.is_control() {
                character.escape_default().collect()
            } else {
                vec![character]
            };
            escaped
        })
        .collect()
}

/// What is said of the file journald still writes: why it is not verified,
/// and how it is.
const STILL_WRITTEN: &str = "`journalctl --rotate` on the machine puts it away, and a copy taken \
                             after that verifies -- a copy of a file journald writes can hold a \
                             seal out of step with the entries beside it";

/// Say what `file` came to.
fn told(output: &Output, file: &Path, judgement: &Judgement) {
    let what = named(file);
    match judgement {
        Ok(Verdict::Sealed) => output.outcome(
            Outcome::Held,
            &what,
            "sealed without a gap from its first entry to its last",
        ),
        Ok(Verdict::Empty) => output.outcome(
            Outcome::Held,
            &what,
            "put away holding no entry: sealed, with nothing in it to prove",
        ),
        Ok(Verdict::Active(span)) => output.outcome(
            Outcome::Unchecked,
            &what,
            &format!("still being written, so not verified {span}: {STILL_WRITTEN}"),
        ),
        // Said of the copy the administrator named, not of where in the
        // root journalctl read it.
        Ok(Verdict::Unverified(why)) => output.outcome(
            Outcome::Failed,
            &what,
            &atomos_journal::said(why).replace(
                &format!("{INSIDE}/{what}"),
                &escaped(&file.display().to_string()),
            ),
        ),
        Err(why) => output.outcome(
            Outcome::Failed,
            &what,
            &format!("could not be verified: {why}"),
        ),
    }
}

/// What a verification ends with: the escrow, the journalctl it ran and
/// how its root was laid, how many files came out each way -- a seal that
/// failed told from a file that could not be verified -- and every file
/// still written, with the time it spans.
fn summary(name: &str, recorded: &str, laid: &Laid, judgements: &[(String, Judgement)]) -> Summary {
    let count = |kind: fn(&Judgement) -> bool| {
        judgements
            .iter()
            .filter(|(_, judgement)| kind(judgement))
            .count()
            .to_string()
    };
    let journalctl = laid
        .packages
        .iter()
        .find(|package| package.name == TOOLS[0])
        .map_or_else(String::new, |package| {
            format!("systemd {}", package.version)
        });
    let mut summary = Summary::new(format!("Journal of {name}"));
    summary
        .row(["Escrow", &format!("{recorded}, as the console said it")])
        .row([
            "journalctl".to_owned(),
            format!("{journalctl}, as the lock list pins it for {name}"),
        ])
        .row([
            "Its root".to_owned(),
            format!(
                "laid anew of {} packages, each held to its pinned SHA-256, in {:.1} s",
                laid.packages.len(),
                laid.took.as_secs_f64()
            ),
        ])
        .row([
            "Sealed".to_owned(),
            count(|judgement| *judgement == Ok(Verdict::Sealed)),
        ])
        .row([
            "Empty".to_owned(),
            count(|judgement| *judgement == Ok(Verdict::Empty)),
        ]);
    let active: Vec<String> = judgements
        .iter()
        .filter_map(|(file, judgement)| match judgement {
            Ok(Verdict::Active(span)) => Some(format!("{file}, not verified {span}")),
            _ => None,
        })
        .collect();
    if active.is_empty() {
        summary.row(["Still written", "none"]);
    }
    for (at, file) in active.iter().enumerate() {
        summary.row([if at == 0 { "Still written" } else { "" }, file.as_str()]);
    }
    summary
        .row([
            "Failed its seal".to_owned(),
            count(|judgement| matches!(judgement, Ok(Verdict::Unverified(_)))),
        ])
        .row([
            "Could not verify".to_owned(),
            judgements
                .iter()
                .filter(|(_, judgement)| judgement.is_err())
                .count()
                .to_string(),
        ]);
    summary
}

/// What the command exits with, its `judgements` given: 1 where a file
/// failed or could not be verified.
///
/// # Errors
///
/// No file verified: a verification of nothing is no pass.
fn concluded(judgements: &[(String, Judgement)]) -> Result<ExitCode> {
    if judgements.iter().any(|(_, judgement)| {
        !matches!(
            judgement,
            Ok(Verdict::Sealed | Verdict::Empty | Verdict::Active(_))
        )
    }) {
        return Ok(ExitCode::FAILURE);
    }
    if !judgements
        .iter()
        .any(|(_, judgement)| *judgement == Ok(Verdict::Sealed))
    {
        anyhow::bail!(
            "no file of the journal was verified: each is still being written or holds no \
             entry. `journalctl --rotate` on the machine puts them away; copy the journal again \
             after it"
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_cache::roots::{Anchor, Roots};
    use atomos_cli::arguments::{JournalVerifyArguments, Journals};
    use atomos_config::warnings::{self, Warning};
    use atomos_engine::environment::{self, Laid, Stages, Wanted};
    use atomos_engine::lock::{Lock, Pinned};
    use atomos_engine::progress::Progress;
    use atomos_engine::sandbox::{self, Answer, Hearing};
    use atomos_engine::store::{Cache, Unstored};
    use atomos_engine::upstream::ReleaseFile;
    use atomos_modulekit::facility::Package;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::Refusing;
    use atomos_output::Output;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::sealing::{self, Span, Unverified, Verdict, VerificationKey};

    use super::{
        Asked, Copy, INSIDE, Judgement, Lays, Machine, Means, PackageModule, TOOLS, command,
        concluded, judged, kept, summary, verified, warned_of,
    };
    use crate::vault::Asking;

    /// What each file of a test's journal holds, which the stand-in for
    /// journalctl reads to answer as journalctl would of such a file.
    const SEALED: &str = "sealed";
    const EMPTY: &str = "empty";
    const WRITTEN: &str = "still written";
    const CHANGED: &str = "changed";
    const UNREAD: &str = "no journal";
    const UNASKED: &str = "unasked";
    const VANISHING: &str = "vanishing";

    /// The key the test's escrows hold, as journalctl takes it.
    const KEY: &str = "097bd0-b19977-0de971-c24149/6b2189e5-f4240";

    /// journalctl, as a test hears it: its answers about each file by what
    /// the file holds, and every command it was asked.
    #[derive(Default)]
    struct Journalctl(std::sync::Mutex<Vec<Vec<String>>>);

    impl Hearing for Journalctl {
        fn heard_whole(
            &self,
            image: &mut Rootfs,
            command: &[String],
            environment: &BTreeMap<String, String>,
        ) -> Result<Answer, sandbox::Error> {
            self.0
                .lock()
                .expect("held by nobody else")
                .push(command.to_vec());
            assert_eq!(
                environment,
                &sealing::ENVIRONMENT
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect::<BTreeMap<_, _>>(),
                "the fixed environment, and nothing else"
            );
            assert_eq!(command[0], sealing::JOURNALCTL);
            let file = command
                .iter()
                .find_map(|word| word.strip_prefix("--file="))
                .expect("a file");
            assert!(file.starts_with(INSIDE), "{file}");
            let holds = String::from_utf8(image.read(file).expect("the file in the root").to_vec())
                .expect("text");
            let answer = |said: String, status| {
                Ok(Answer {
                    said: said.into_bytes(),
                    status: Some(status),
                })
            };
            // What leaves no way back to the file: /run made a file.
            if holds == VANISHING {
                image.remove("/run").expect("there to take away");
                image
                    .write("/run", b"", 0o644)
                    .expect("a file in its place");
            }
            if holds == UNASKED {
                return Err(sandbox::Error::Unavailable {
                    why: "no namespace".to_owned(),
                });
            }
            if command[1] == "--header" {
                return match holds.as_str() {
                    UNREAD => answer(format!("File {file} corrupted or uncleanly shut down"), 1),
                    // Whatever its name: the name decides whether its state
                    // excuses it.
                    WRITTEN | VANISHING => answer(
                        "Compatible flags: SEALED SEALED_CONTINUOUS\nState: ONLINE\nHead realtime \
                         timestamp: Tue 2026-12-15 18:41:47 UTC (1)\nTail realtime timestamp: \
                         Tue 2026-12-15 18:41:49 UTC (2)\n"
                            .to_owned(),
                        0,
                    ),
                    _ => answer(
                        format!(
                            "File path: {file}\nCompatible flags: SEALED SEALED_CONTINUOUS\n\
                             State: ARCHIVED\n"
                        ),
                        0,
                    ),
                };
            }
            match holds.as_str() {
                SEALED => answer(
                    format!(
                        "PASS: {file}\n=> Validated from x to y, final 0 entries not sealed.\n"
                    ),
                    0,
                ),
                EMPTY => answer(
                    format!("PASS: {file}\n=> No sealing yet, no entries in file.\n"),
                    0,
                ),
                _ => answer(
                    format!(
                        "{}\nFAIL: {file} (Bad message)\n",
                        atomos_testkit::sealed::TAG_FAILED
                    ),
                    1,
                ),
            }
        }
    }

    /// journalctl's root, as a test lays it: an empty root of systemd
    /// alone, without asking any archive, the stages heard; or refused.
    struct Laying {
        /// Refused, as a lock list that pins nothing refuses it.
        refused: bool,
    }

    impl Lays for Laying {
        fn laid(
            &self,
            wanted: &Wanted<'_>,
            (progress, at): (&dyn Progress, Stages),
        ) -> Result<Laid, environment::Error> {
            assert_eq!(
                (wanted.machine, wanted.names, wanted.purpose),
                ("files", &TOOLS.map(str::to_owned)[..], "journalctl's root")
            );
            if self.refused {
                progress.began(at.release);
                return Err(environment::Error::Unlocked {
                    machine: wanted.machine.to_owned(),
                    purpose: wanted.purpose.to_owned(),
                });
            }
            Ok(Laid {
                root: Rootfs::new(),
                packages: vec![package("systemd", "257.13-1~deb13u1")],
                took: std::time::Duration::from_millis(9_900),
                // Said after the files' verdicts, as laying the root warns.
                warnings: vec![Warning::new(
                    &warnings::LOCK_BEHIND_ARCHIVE,
                    "the lock list is behind the archive",
                )],
                unkept: Vec::new(),
            })
        }
    }

    /// A package of the root, at `version`.
    fn package(name: &str, version: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: String::new(),
        }
    }

    /// A directory of the test's own.
    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-cli-journal-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A project of two machines in `at`; the file of the one, `files`.
    fn project(at: &Path) -> PathBuf {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
             - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: \
             keeper\n    instances: one\n  - name: files\n    instances: one\n",
        )
        .expect("a project");
        for (machine, address) in [("keeper", "10.9.0.2"), ("files", "10.9.0.20")] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                format!("networks:\n  - network: lab\n    address: {address}\n"),
            )
            .expect("a machine");
        }
        at.join("files.atomos.yaml")
    }

    /// A package the lock list pins, at `version`.
    fn pin(name: &str, version: &str) -> Pinned {
        Pinned {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            // Its name's length, as long as a SHA-256 is: one of its own
            // for each package here.
            sha256: format!("{:0>64}", name.len()),
            size: 1,
            url: format!("http://archive/pool/{name}.deb"),
            images: BTreeSet::new(),
        }
    }

    /// The project's lock list at `at`, pinning journalctl's root for
    /// `files`.
    fn locked(at: &Path) {
        let mut lock = Lock::of(
            vec![ReleaseFile {
                url: "http://deb.debian.org/debian/dists/trixie/InRelease".to_owned(),
                date: 1,
                indexes: Vec::new(),
                snapshot: None,
            }],
            Vec::new(),
        );
        lock.pin(
            "files",
            vec![
                pin("systemd", "257.13-1~deb13u1"),
                pin("libgcrypt20", "1.11.0-7"),
            ],
        );
        crate::lock::write(
            &crate::lock::kept_beside(&at.join("atomos.project.yaml")),
            &lock,
        )
        .expect("written");
    }

    /// An escrow of `key` to `holder` in `journal`; its SHA-256.
    fn escrowed(journal: &Path, key: &VerificationKey, holder: &PrivateKey) -> String {
        let written =
            sealing::escrowed(&[holder.public().expect("public")], key).expect("escrowed");
        std::fs::create_dir_all(journal).expect("a directory");
        std::fs::write(journal.join(sealing::ESCROW), &written).expect("written");
        sealing::digest(&written)
    }

    /// The verification key the test's escrows hold.
    fn verification_key() -> VerificationKey {
        VerificationKey::read(KEY).expect("a key")
    }

    /// Files of a journal in `journal`, each holding what it says.
    fn journal_of(journal: &Path, files: &[(&str, &str)]) {
        for (name, holds) in files {
            std::fs::write(journal.join(name), holds).expect("a file");
        }
    }

    #[test]
    fn a_copy_is_the_journal_directory_or_the_one_machine_directory_in_it() {
        let at = directory();
        let journal = at.path().join("journal/0123abcd");
        std::fs::create_dir_all(&journal).expect("a directory");
        let refused = format!(
            "{:#}",
            Copy::found(&at.path().join("journal")).expect_err("none")
        );
        assert!(refused.contains("holds no escrow"), "{refused}");
        std::fs::write(journal.join(sealing::ESCROW), "escrow").expect("written");
        let refused = format!("{:#}", Copy::found(&journal).expect_err("no file"));
        assert!(
            refused.contains("holds the escrow and no file of a journal"),
            "{refused}"
        );
        journal_of(
            &journal,
            &[
                ("system@1.journal", ""),
                ("system.journal", ""),
                ("user-1000@2.journal~", ""),
                ("fss", ""),
                ("notes.txt", ""),
            ],
        );
        std::fs::create_dir(journal.join("old.journal")).expect("a directory of that name");
        let copy = Copy::found(&journal).expect("the directory itself");
        assert_eq!(
            copy,
            Copy {
                escrow: journal.join(sealing::ESCROW),
                files: ["system.journal", "system@1.journal", "user-1000@2.journal~"]
                    .into_iter()
                    .map(|name| journal.join(name))
                    .collect(),
            },
            "every file of the journal, in the order of their names, and nothing else"
        );
        assert_eq!(
            Copy::found(&at.path().join("journal")).expect("the one beneath"),
            copy
        );
        std::fs::create_dir_all(at.path().join("journal/4567efgh")).expect("a directory");
        std::fs::write(at.path().join("journal/4567efgh").join(sealing::ESCROW), "")
            .expect("written");
        let refused = format!(
            "{:#}",
            Copy::found(&at.path().join("journal")).expect_err("two")
        );
        assert!(refused.contains("the journals of 2 machines"), "{refused}");
        let refused = format!(
            "{:#}",
            Copy::found(&at.path().join("nowhere")).expect_err("none")
        );
        assert!(refused.contains("reading "), "{refused}");
    }

    /// A copy of the journal of `files`, a machine of a project in `at`
    /// with a lock list, escrowed to an administrator: the machine, where
    /// its cache is, the administrator's key, the copy and the escrow's
    /// SHA-256.
    fn a_copy(at: &Path) -> (Machine, PathBuf, PrivateKey, PathBuf, String) {
        let machine = Machine::of(Some(&project(at))).expect("a machine");
        locked(at);
        let holder = PrivateKey::generate().expect("a key");
        let journal = at.join("copy");
        let recorded = escrowed(&journal, &verification_key(), &holder);
        (machine, at.join("cache"), holder, journal, recorded)
    }

    #[test]
    fn each_file_is_verified_by_the_machines_journalctl_and_a_failure_fails_the_command() {
        let at = directory();
        let (machine, cached, holder, journal, recorded) = a_copy(at.path());
        let cache = Cache::anchored(&cached, &Anchor::File(machine.lock_list())).expect("a cache");
        journal_of(
            &journal,
            &[
                ("system@1.journal", SEALED),
                ("system@2.journal", EMPTY),
                ("system.journal", WRITTEN),
                ("user-1000@2.journal", CHANGED),
                ("user-1000@3.journal~", UNREAD),
                // Put away, its state set to say otherwise: failed.
                ("system@4.journal", WRITTEN),
            ],
        );
        let journalctl = Journalctl::default();
        let means = Means {
            lays: &Laying { refused: false },
            cache: (&cache, &cached),
            hearing: &journalctl,
        };
        let asking = Asking::holding(holder, None);
        let run = |recorded: &str| {
            verified(
                &Asked {
                    machine: &machine,
                    from: &journal,
                    recorded,
                },
                &means,
                &asking,
                &Output::new(false),
            )
        };
        assert_eq!(run(&recorded).expect("verified"), ExitCode::FAILURE);
        let asked = std::mem::take(&mut *journalctl.0.lock().expect("held by nobody else"));
        // The header of each, and a verification of the files put away and
        // read, in the order of their names.
        let kinds: Vec<(&str, &str)> = asked
            .iter()
            .map(|command| {
                let file = command.last().map_or("", String::as_str);
                (
                    command[1].as_str(),
                    &file[file.rfind('/').unwrap_or(0) + 1..],
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                ("--header", "system.journal"),
                ("--header", "system@1.journal"),
                ("--verify", "system@1.journal"),
                ("--header", "system@2.journal"),
                ("--verify", "system@2.journal"),
                ("--header", "system@4.journal"),
                ("--header", "user-1000@2.journal"),
                ("--verify", "user-1000@2.journal"),
                ("--header", "user-1000@3.journal~"),
            ]
        );
        // The key reaches journalctl's own words alone -- the one program
        // that takes it, and only as an argument (decision 0093); the
        // sandbox carries no word of a command on its own command line
        // (tests/sandbox.rs).
        assert_eq!(asked[2][2], format!("--verify-key={KEY}"));
        assert!(
            asked
                .iter()
                .filter(|command| command[1] == "--header")
                .all(|command| !command.concat().contains(KEY))
        );
        // What the laying used is kept as the root of the lock list, the
        // project's.
        let roots = Roots::of(&cached).all();
        let [root] = roots.as_slice() else {
            panic!("one root: {roots:?}");
        };
        let root = root.root.as_ref().expect("a root");
        assert_eq!(
            (&root.anchor, root.project.as_deref()),
            (
                &Anchor::File(machine.lock_list()),
                Some(machine.project.as_path())
            )
        );

        // Without the changed, the unread and the set-aside file: a pass.
        for name in [
            "user-1000@2.journal",
            "user-1000@3.journal~",
            "system@4.journal",
        ] {
            std::fs::remove_file(journal.join(name)).expect("removed");
        }
        assert_eq!(run(&recorded).expect("verified"), ExitCode::SUCCESS);

        // journalctl that cannot be run: that file could not be verified,
        // which fails the command, and the others are verified all the same.
        journal_of(&journal, &[("system@0.journal", UNASKED)]);
        assert_eq!(run(&recorded).expect("verified"), ExitCode::FAILURE);
        assert!(
            journalctl
                .0
                .lock()
                .expect("held by nobody else")
                .iter()
                .any(|command| command
                    .last()
                    .is_some_and(|file| file.ends_with("system@1.journal"))),
            "the files after it verified all the same"
        );
        std::fs::remove_file(journal.join("system@0.journal")).expect("removed");
    }

    #[test]
    fn a_verification_that_cannot_begin_or_verifies_nothing_fails() {
        let at = directory();
        let (machine, cached, holder, journal, recorded) = a_copy(at.path());
        let cache = Cache::at(&cached).expect("a cache");
        journal_of(
            &journal,
            &[
                ("system@1.journal", SEALED),
                ("system@2.journal", EMPTY),
                ("system.journal", WRITTEN),
            ],
        );
        let journalctl = Journalctl::default();
        let means = Means {
            lays: &Laying { refused: false },
            cache: (&cache, &cached),
            hearing: &journalctl,
        };
        let asking = Asking::holding(holder, None);
        let run = |recorded: &str| {
            verified(
                &Asked {
                    machine: &machine,
                    from: &journal,
                    recorded,
                },
                &means,
                &asking,
                &Output::new(false),
            )
        };
        assert_eq!(run(&recorded).expect("verified"), ExitCode::SUCCESS);

        // An escrow that cannot be read: said, nothing verified.
        let escrow = journal.join(sealing::ESCROW);
        std::fs::set_permissions(&escrow, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        let refused = format!("{:#}", run(&recorded).expect_err("unread"));
        assert!(refused.contains("reading the escrow"), "{refused}");
        std::fs::set_permissions(&escrow, std::fs::Permissions::from_mode(0o644))
            .expect("readable");

        // An escrow that is not the one the console said: refused before
        // anything is verified.
        let refused = format!("{:#}", run("SHA256:another").expect_err("replaced"));
        assert!(refused.contains("opening the escrow"), "{refused}");

        // Only the file still written and one with no entry: nothing
        // verified, which is no pass.
        std::fs::remove_file(journal.join("system@1.journal")).expect("removed");
        let refused = format!("{:#}", run(&recorded).expect_err("nothing verified"));
        assert!(
            refused.contains("no file of the journal was verified"),
            "{refused}"
        );

        // A root that cannot be laid: no file verified, and why.
        let refused = format!(
            "{:#}",
            verified(
                &Asked {
                    machine: &machine,
                    from: &journal,
                    recorded: &recorded,
                },
                &Means {
                    lays: &Laying { refused: true },
                    ..means
                },
                &asking,
                &Output::new(false),
            )
            .expect_err("unlaid")
        );
        assert!(refused.contains("pins no packages for files"), "{refused}");
    }

    #[test]
    fn a_journal_is_verified_of_one_machine_of_a_project_that_has_a_lock_list() {
        let at = directory();
        let config = project(at.path());
        let journal = at.path().join("copy");
        let run = |config: &Path, cache: &Path| {
            command(
                &Journals::Verify(JournalVerifyArguments {
                    config: Some(config.to_owned()),
                    from: journal.clone(),
                    escrow_sha256: "SHA256:x".to_owned(),
                    cache: Some(cache.to_owned()),
                }),
                true,
                &Output::new(false),
            )
        };
        let cached = at.path().join("cache");
        let refused = format!("{:#}", run(&config, &cached).expect_err("no lock list"));
        assert!(refused.contains("there is no lock list at "), "{refused}");
        let refused = format!(
            "{:#}",
            run(&at.path().join("atomos.project.yaml"), &cached).expect_err("two machines")
        );
        assert!(
            refused.contains("this names 2: name the machine"),
            "{refused}"
        );
        let image = at.path().join("gw.img");
        std::fs::write(&image, [0; 1024]).expect("an image");
        let refused = format!("{:#}", run(&image, &cached).expect_err("an image"));
        assert!(refused.contains("a machine's of a project"), "{refused}");

        // A lock list that pins nothing for the machine: the package module
        // refuses it before the archive is asked, saying to build it.
        crate::lock::write(
            &crate::lock::kept_beside(&at.path().join("atomos.project.yaml")),
            &Lock::default(),
        )
        .expect("written");
        let machine = Machine::of(Some(&config)).expect("a machine");
        let cache = Cache::at(&cached).expect("a cache");
        let registry = atomos_modules::registry().expect("the modules");
        let tools = TOOLS.map(str::to_owned);
        let lock = Lock::default();
        let Err(refused) = (PackageModule {
            registry: &registry,
            cache: &cache,
            sandbox: &Refusing,
        })
        .laid(
            &Wanted {
                lock: &lock,
                machine: &machine.name,
                names: &tools,
                purpose: "journalctl's root",
            },
            (
                &atomos_engine::progress::Silent,
                Stages {
                    release: 0,
                    indexes: 1,
                    laying: 2,
                },
            ),
        ) else {
            panic!("a root was laid at a lock list that pins nothing");
        };
        assert!(
            matches!(refused, environment::Error::Unlocked { .. }),
            "{refused:?}"
        );
    }

    #[test]
    fn a_name_from_the_copy_is_shown_with_its_control_characters_escaped() {
        assert_eq!(
            super::named(Path::new("/copy/system@\u{1b}[2J\r1.journal")),
            "system@\\u{1b}[2J\\r1.journal"
        );
        assert_eq!(
            super::named(Path::new("/copy/system.journal")),
            "system.journal"
        );
        assert_eq!(super::escaped("a\tb\u{7f}"), "a\\tb\\u{7f}");
    }

    #[test]
    fn a_command_exits_with_a_failure_where_a_file_failed_or_could_not_be_verified() {
        let file = |judgement: Judgement| ("a".to_owned(), judgement);
        let failed = file(Ok(Verdict::Unverified(Unverified::Discontinuous {
            file: "a".to_owned(),
        })));
        let sealed = file(Ok(Verdict::Sealed));
        let active = file(Ok(Verdict::Active(Span::default())));
        let empty = file(Ok(Verdict::Empty));
        let unverifiable = file(Err("no namespace".to_owned()));
        assert_eq!(
            concluded(&[sealed.clone(), active.clone(), empty.clone()]).expect("a pass"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            concluded(&[sealed.clone(), failed.clone()]).expect("a verdict"),
            ExitCode::FAILURE
        );
        assert_eq!(
            concluded(&[sealed, unverifiable]).expect("a verdict"),
            ExitCode::FAILURE
        );
        assert_eq!(concluded(&[failed]).expect("a verdict"), ExitCode::FAILURE);
        assert!(concluded(&[active, empty]).is_err());
        assert!(concluded(&[]).is_err());
    }

    #[test]
    fn a_file_that_cannot_be_put_into_the_root_or_taken_out_again_is_no_verdict() {
        let at = directory();
        let file = at.path().join("system@1.journal");
        let key = verification_key();
        // A root whose /run is a file: nothing goes beneath it.
        let mut root = Rootfs::new();
        root.write("/run", b"", 0o644).expect("a file");
        std::fs::write(&file, SEALED).expect("a file");
        let refused = format!(
            "{:#}",
            judged(&Journalctl::default(), &mut root, &key, &file).expect_err("not put in")
        );
        assert!(refused.contains("putting "), "{refused}");
        // journalctl that left no way to the file: no verdict either.
        std::fs::write(&file, VANISHING).expect("a file");
        let refused = format!(
            "{:#}",
            judged(&Journalctl::default(), &mut Rootfs::new(), &key, &file)
                .expect_err("not taken out")
        );
        assert!(refused.contains("taking "), "{refused}");
        // And one that is not there to read.
        let refused = format!(
            "{:#}",
            judged(
                &Journalctl::default(),
                &mut Rootfs::new(),
                &key,
                &at.path().join("gone")
            )
            .expect_err("unread")
        );
        assert!(refused.contains("reading "), "{refused}");
    }

    #[test]
    fn what_laying_the_root_warns_of_is_said_and_the_summary_tells_each_outcome_apart() {
        let laid = Laid {
            root: Rootfs::new(),
            packages: vec![package("systemd", "257"), package("dash", "0.5")],
            took: std::time::Duration::from_millis(9_940),
            warnings: vec![Warning::new(
                &warnings::INDEXES_UNREAD,
                "the mirror timed out",
            )],
            unkept: vec![Unstored {
                summary: "the archive's answer".to_owned(),
                why: "the disk is full".to_owned(),
            }],
        };
        let said: Vec<(&str, String)> = warned_of(&laid)
            .iter()
            .map(|warning| (warning.id(), warning.text.clone()))
            .collect();
        assert_eq!(
            said,
            [
                (
                    "not-kept",
                    "\"the archive's answer\" was made but not kept: the disk is full".to_owned()
                ),
                ("indexes-unread", "the mirror timed out".to_owned()),
            ]
        );
        let span = Span {
            from: Some("then".to_owned()),
            to: Some("now".to_owned()),
        };
        let judgements = [
            ("system@1.journal".to_owned(), Ok(Verdict::Sealed)),
            ("system@2.journal".to_owned(), Ok(Verdict::Empty)),
            (
                "system.journal".to_owned(),
                Ok(Verdict::Active(span.clone())),
            ),
            ("user-1000.journal".to_owned(), Ok(Verdict::Active(span))),
            (
                "system@3.journal".to_owned(),
                Ok(Verdict::Unverified(Unverified::Unanswered {
                    file: "system@3.journal".to_owned(),
                })),
            ),
            (
                "system@4.journal".to_owned(),
                Err("no namespace".to_owned()),
            ),
        ];
        let mut expected = atomos_output::Summary::new("Journal of files");
        expected
            .row(["Escrow", "SHA256:x, as the console said it"])
            .row([
                "journalctl",
                "systemd 257, as the lock list pins it for files",
            ])
            .row([
                "Its root",
                "laid anew of 2 packages, each held to its pinned SHA-256, in 9.9 s",
            ])
            .row(["Sealed", "1"])
            .row(["Empty", "1"])
            .row([
                "Still written",
                "system.journal, not verified from then to now",
            ])
            .row(["", "user-1000.journal, not verified from then to now"])
            .row(["Failed its seal", "1"])
            .row(["Could not verify", "1"]);
        assert_eq!(summary("files", "SHA256:x", &laid, &judgements), expected);
        // None still written, and a root of no systemd: said so.
        let mut expected = atomos_output::Summary::new("Journal of files");
        expected
            .row(["Escrow", "SHA256:x, as the console said it"])
            .row(["journalctl", ", as the lock list pins it for files"])
            .row([
                "Its root",
                "laid anew of 0 packages, each held to its pinned SHA-256, in 9.9 s",
            ])
            .row(["Sealed", "1"])
            .row(["Empty", "0"])
            .row(["Still written", "none"])
            .row(["Failed its seal", "0"])
            .row(["Could not verify", "0"]);
        assert_eq!(
            summary(
                "files",
                "SHA256:x",
                &Laid {
                    packages: Vec::new(),
                    ..laid
                },
                &judgements[..1]
            ),
            expected
        );
    }

    #[test]
    fn packages_that_cannot_be_kept_as_the_root_of_the_lock_list_are_said() {
        let at = directory();
        let machine = Machine::of(Some(&project(at.path()))).expect("a machine");
        let cached = at.path().join("cache");
        let cache = Cache::at(&cached).expect("a cache");
        // A cache whose roots are a file: nothing is registered there.
        std::fs::write(cached.join("roots"), "").expect("a file in their place");
        let warning = kept(&machine, (&cache, &cached)).expect("a warning");
        assert_eq!(warning.id(), "not-kept");
        assert!(
            warning
                .text
                .starts_with("the packages journalctl's root was laid of are not kept")
                && warning.text.contains("A build may collect them"),
            "{}",
            warning.text
        );
    }
}
