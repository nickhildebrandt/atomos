// SPDX-License-Identifier: Apache-2.0

//! `atomos lock update`, and the project's lock list as every build takes it
//! ([the packages](../../../docs/build/packages.md#2-which-packages-resolved-once-into-a-lock-list)).
//!
//! The lock list is `atomos.project.lock`, beside the project's file, in its
//! repository. A build of a machine of the project takes it by default --
//! the archive's state, the packages and the downloads it names -- adds what
//! the image installs or downloads beyond it and takes off what it no longer
//! does, writes it back, and says what changed. A build with `--locked`
//! takes it and nothing else, and refuses a package step that asks for
//! anything it does not pin, and a step whose download it does not pin.
//! `atomos lock update` raises it: it builds every machine of the project
//! against the archive and the publishers as they are now, the first one
//! setting the state every other is built on, writes the file again and
//! says what changed -- exiting with [`UNCHANGED`] where nothing did, so
//! that a daily job knows there is nothing to build.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Error};
use atomos_config::schema::Config;
use atomos_cryptography::digest::Framed;
use atomos_engine::build::Prepared;
use atomos_engine::lock::{Changes, Current, DownloadChanges, Kind, Lock, Locking, Mode, Rebuilt};
use atomos_modulekit::download::Pin;
use atomos_output::{Output, Route, Summary};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::build::{Afterwards, Made};
use crate::cache::Commanding;
use crate::command_line::arguments::Pins;
use crate::program::{Inputs, Wanted, Where};
use crate::reading::Place;

/// What `atomos lock update` exits with when the lock list is as it was:
/// distinct from a success, which says it changed and there is something to
/// build, and from a failure (1) and a usage error (2, clap's).
pub(crate) const UNCHANGED: u8 = 3;

/// How a build takes its lock list: the project's, or the one of its own a
/// build of no project's machine keeps ([`Taken::Own`]).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Taken<'a> {
    /// As it is kept beside the project's file: taken, what the build
    /// installs beyond it added, and written back. A build by default.
    Kept,
    /// As it is kept, and nothing beyond it: `--locked`.
    Held,
    /// As `atomos lock update` is raising it: taken and added to, and
    /// handed back rather than written.
    Raising(&'a Lock),
    /// The lock list of a build that is no machine of a project, kept at
    /// this path -- the prober's, beside its configuration in the cache --
    /// taken, added to and written back as a project's is by default: what
    /// it installs is resolved once, and every build after takes the same
    /// archive's state and packages, whatever Debian has published since.
    Own(&'a Path),
}

impl Taken<'_> {
    /// As `atomos build` takes it: held to it with `--locked`, else kept.
    pub(crate) fn of(locked: bool) -> Self {
        if locked { Self::Held } else { Self::Kept }
    }
}

/// The project's lock list, as one build takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Taking {
    /// Where the project keeps it, as a refusal by it names it.
    pub(crate) at: PathBuf,
    /// Where the build writes it back, for a build that keeps it: none for
    /// one held to it, and for one `atomos lock update` makes.
    pub(crate) written_to: Option<PathBuf>,
    /// The lock list, as the build starts.
    pub(crate) lock: Lock,
    /// How the build takes it.
    pub(crate) mode: Mode,
    /// Whose it is: what writes it anew, where it cannot be read.
    pub(crate) whose: Whose,
}

impl Taking {
    /// The lock list as the engine takes it, for the image `image` of the
    /// configuration and atomos `current`, where they are known.
    pub(crate) fn locking(&self, image: &str, current: Option<Current>) -> Locking {
        Locking {
            at: Some(self.at.clone()),
            lock: self.lock.clone(),
            image: image.to_owned(),
            mode: self.mode,
            current,
        }
    }
}

/// The lock list as the engine takes it for the image `image`, where the
/// build takes one, before the image's own inputs are known: its pins and
/// identities, which modules declare facts from as the plan is derived
/// (roadmap M3.137), and which the recipes are built by; [`locking`] gives
/// the one an image is built and dated by.
pub(crate) fn planning(taking: Option<&Taking>, image: &str) -> Option<Locking> {
    taking.map(|taking| taking.locking(image, None))
}

/// The lock list as the engine takes it for the image of `config`, where
/// the build takes one: with the image's own inputs as the build takes them,
/// `own` -- its configuration ([`configuration`]), the public halves of its
/// keys ([`keys`]) and the vault it carries ([`vault`]) -- and this atomos,
/// by the commit it was built from and that commit's time (decision 0068).
pub(crate) fn locking(
    taking: Option<&Taking>,
    config: &Config,
    own: &[(Kind, [u8; 32])],
) -> Option<Locking> {
    let current = Current::of(own, (atomos_version::COMMIT, atomos_version::COMMITTED));
    taking.map(|taking| taking.locking(&config.name.value.to_string(), Some(current)))
}

/// The SHA-256 of what the image of `config` is built from: the machine
/// as it is assembled, in its one written form
/// ([`Config::canonical_form`]) -- its own file, the project's blocks it is
/// on, each variable's value where it reads it and a peer's data that
/// reaches it, never a line it does not read nor where a value is written;
/// every file beside it its steps read ([`Prepared::read_beside`]); the
/// restore orders `atomos restore` wrote beside the machine's keys, which
/// it carries (Q-300); and what it declares of whom its machine trusts and
/// how it brakes, as the image states it (M9.76). No key material: the
/// keys and the vault are inputs of their own. What the lock list holds
/// the image's configuration by, so that one changed alone gives the image
/// a version of its own, and a change of another machine's alone none
/// (roadmap M9.78).
pub(crate) fn configuration(config: &Config, prepared: &Prepared) -> Result<[u8; 32], Error> {
    let form = config
        .canonical_form()
        .context("the configuration's canonical form")?;
    let mut digest = Framed::new("atomos configuration");
    digest.field(&form).field(&prepared.read_beside());
    let orders: Vec<String> = config
        .backup
        .iter()
        .flat_map(|backed| &backed.orders)
        .map(atomos_config::schema::backup::Order::line)
        .collect();
    digest.field(&(orders.len() as u64).to_le_bytes());
    for order in &orders {
        digest.field(order.as_bytes());
    }
    let declared = config
        .declaration()
        .map_or_default(|declared| declared.lines());
    digest.field(declared.as_bytes());
    Ok(digest.finish())
}

/// The SHA-256 of the public halves of the keys an image is signed with,
/// and of those of the key material it carries: the Secure Boot db
/// certificate, as DER, each PCR policy key's public half, as PEM, the
/// first phase's and then the `ready` phase's -- each as `signing`, the
/// signer beside the build, answers it -- and each pair's public half by
/// its name, as `public` names them -- never a secret, whose digest could
/// be guessed where it is short. What the lock list holds the image's keys
/// by.
///
/// # Errors
///
/// What the signer answered where it gave no public half.
pub(crate) fn keys<'a>(
    signing: &atomos_engine::signing::Signing,
    public: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<[u8; 32], Error> {
    let mut digest = Framed::new("atomos signing keys");
    digest.field(
        signing
            .db()
            .context("the Secure Boot db certificate")?
            .certificate(),
    );
    digest.field(
        signing
            .policy()
            .context("a PCR policy key's public half")?
            .pem(),
    );
    digest.field(
        signing
            .ready_policy()
            .context("a PCR policy key's public half")?
            .pem(),
    );
    for (name, half) in public {
        digest.field(name.as_bytes()).field(half.as_bytes());
    }
    Ok(digest.finish())
}

/// The SHA-256 of the vault an image carries, `written`, as the encrypted
/// file it is: sealed again only where a secret in it changed, so that a
/// secret rotated moves it -- and nothing secret is digested.
pub(crate) fn vault(written: &str) -> [u8; 32] {
    let mut digest = Framed::new("atomos vault");
    digest.field(written.as_bytes());
    digest.finish()
}

/// Where a project keeps its lock list: beside its file, by its name,
/// `atomos.project.lock`.
pub(crate) fn kept_beside(project: &Path) -> PathBuf {
    crate::program::beside(project, "lock")
}

/// Whose lock list is read: what writes it anew once the one there is
/// moved away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Whose {
    /// A project's: raised by `atomos lock update`, and written by a build
    /// that is not held to it.
    Project,
    /// The prober's own ([`Taken::Own`]): written by its next build, which
    /// the next test makes.
    Prober,
}

impl Whose {
    /// What writes it anew, as an error says it.
    const fn anew(self) -> &'static str {
        match self {
            Self::Project => {
                "`atomos lock update` writes it anew, and so does a build without --locked"
            }
            Self::Prober => "the next `atomos test` builds the prober from a new one",
        }
    }
}

/// The lock list at `path`, `whose` it is, read; none where there is no
/// file.
///
/// # Errors
///
/// A file that cannot be read, or is no lock list, naming it and what
/// writes it anew.
pub(crate) fn read_from(path: &Path, whose: Whose) -> Result<Option<Lock>, Error> {
    parsed(path, whose, text_at(path)?.as_deref())
}

/// The lock list at `path`, `whose` it is, read from its file's `text`;
/// none where there is no file.
///
/// # Errors
///
/// A text that is no lock list, naming it and what writes it anew.
fn parsed(path: &Path, whose: Whose, text: Option<&str>) -> Result<Option<Lock>, Error> {
    let Some(text) = text else {
        return Ok(None);
    };
    atomos_engine::lock::read(text).map(Some).with_context(|| {
        format!(
            "reading the lock list {}: it is not as this atomos writes one, and no other is read \
             (decision 0082) -- move it away, and {}",
            path.display(),
            whose.anew()
        )
    })
}

/// The text of the file at `path`; none where there is no file.
fn text_at(path: &Path) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("reading the lock list {}", path.display()))
        }
    }
}

/// The lock list a build of `place` takes, as `taken` says: the one of its
/// own [`Taken::Own`] names, else the project's. None for a build from a
/// record, which takes the record's inputs, and for a file that is no
/// machine of a project and keeps none of its own.
///
/// # Errors
///
/// A lock list that does not read; for a build held to it, none.
pub(crate) fn taken(
    place: &Place,
    taken: Taken<'_>,
    from_record: bool,
) -> Result<Option<Taking>, Error> {
    if from_record {
        return Ok(None);
    }
    let path = match (taken, place) {
        (Taken::Own(path), _) => path.to_owned(),
        (_, Place::Machine { project, .. }) => kept_beside(project.file()),
        (_, Place::File(_)) => return Ok(None),
    };
    Ok(Some(match taken {
        Taken::Raising(lock) => Taking {
            at: path,
            written_to: None,
            lock: lock.clone(),
            mode: Mode::Kept,
            whose: Whose::Project,
        },
        Taken::Held => Taking {
            lock: read_from(&path, Whose::Project)?.with_context(|| {
                format!(
                    "--locked builds from the project's lock list, and there is none at {}: \
                     `atomos lock update` writes one, and so does a build without --locked",
                    path.display()
                )
            })?,
            at: path,
            written_to: None,
            mode: Mode::Held,
            whose: Whose::Project,
        },
        Taken::Kept => kept_at(path, Whose::Project)?,
        Taken::Own(_) => kept_at(path, Whose::Prober)?,
    }))
}

/// The lock list kept at `path`, `whose` it is, as a build takes it by
/// default: taken -- none, where there is no file yet -- added to, and
/// written back there.
///
/// # Errors
///
/// A lock list that does not read.
fn kept_at(path: PathBuf, whose: Whose) -> Result<Taking, Error> {
    let read = text_at(&path)?;
    Ok(Taking {
        lock: parsed(&path, whose, read.as_deref())?.unwrap_or_default(),
        at: path.clone(),
        written_to: Some(path),
        mode: Mode::Kept,
        whose,
    })
}

/// Write `lock` at `path`, whole or not at all, by the one writer of every
/// file atomos replaces -- held to `read`, the file's text as the command
/// took it, none where there was none: another build, or `atomos lock
/// update`, that wrote it meanwhile is never written over, and this write
/// is refused, nothing written, saying so.
///
/// # Errors
///
/// Where it cannot be written, or was written meanwhile, naming it.
pub(crate) fn write(path: &Path, read: Option<&str>, lock: &Lock) -> Result<(), Error> {
    match replaced(path, read, lock) {
        Err(error @ atomos_yaml_edit::Error::Changed { .. }) => {
            Err(Error::new(error).context(format!(
                "the lock list {} was written by another command while this one ran -- a \
                 build of the project, or `atomos lock update` -- and what this one made of it \
                 was not written: run this again, which takes the list as it is now",
                path.display()
            )))
        }
        written => written.with_context(|| format!("writing the lock list {}", path.display())),
    }
}

/// `lock` written at `path`, held to `read`, the file's text as the command
/// took it: [`atomos_yaml_edit::Error::Changed`] where another wrote it
/// meanwhile, nothing written.
fn replaced(path: &Path, read: Option<&str>, lock: &Lock) -> Result<(), atomos_yaml_edit::Error> {
    crate::writing::replaced(&[atomos_yaml_edit::Replacement {
        path: path.to_owned(),
        before: read.map(str::to_owned),
        after: Some(lock.text()),
        mode: 0o644,
    }])
}

/// How many times a build that keeps the lock list takes it again after
/// another command wrote it meanwhile, each time putting in what it pinned:
/// each time is another command's write ending inside the moment between
/// this one's reading and writing, so that more than a few in a row is a
/// writer that does not stop, and the build is refused, saying so, rather
/// than waiting on it.
const MEETINGS: usize = 8;

/// What a build of the image `image` that keeps the lock list does with it
/// once the image is built: what the lock list the build left, `left`, says
/// of its image put into the list as it is kept now, and written back where
/// it is kept when that is another than it was -- held to the list as this
/// build read it now. Answers what changed.
///
/// Two builds of the project's machines at once, in one run or in two
/// processes (roadmap M15.50, M0.646), are one case: each puts its own
/// image in and takes no other's away, as had one run after the other. A
/// list written meanwhile is read again and this image put into it as the
/// other left it. Where the other pinned the same input as this build at
/// another value -- the archive's state, or one of this image's packages,
/// accounts' ids or downloads -- nothing is written and the build is
/// refused, naming both.
///
/// # Errors
///
/// Where it cannot be read or written, or another command pinned what this
/// build pinned at another value or moved the archive's state: the machines
/// of one command hear the archive once ([`atomos_engine::actions`]).
pub(crate) fn kept(taking: &Taking, image: &str, left: Option<&Lock>) -> Result<Changes, Error> {
    kept_by(taking, (image, left), &replaced)
}

/// What writes the lock list at a path, held to what was read there: the
/// editor's write ([`replaced`]), or a test's.
type Writer<'a> = &'a dyn Fn(&Path, Option<&str>, &Lock) -> Result<(), atomos_yaml_edit::Error>;

/// [`kept`], each write of the list made by `write`.
fn kept_by(
    taking: &Taking,
    (image, left): (&str, Option<&Lock>),
    write: Writer<'_>,
) -> Result<Changes, Error> {
    let (Some(path), Some(left)) = (&taking.written_to, left) else {
        return Ok(Changes::default());
    };
    for _ in 0..MEETINGS {
        let read = text_at(path)?;
        let now = parsed(path, taking.whose, read.as_deref())?.unwrap_or_default();
        // Each input's moment as the lock list the build took holds it: the
        // engine took them so ([`Lock::advanced`]), and the image's are taken
        // into the lock list as it is now, moments and all.
        let updated = met(&taking.lock, image, left, &now).map_err(|twice| match twice {
            Twice::State(why) => anyhow::anyhow!(
                "the lock list {} names another state of Debian's archive than {image} was \
                 built from, {why}: `atomos lock update`, or another command, building a \
                 machine of this project at the same time, that heard the archive after it had \
                 moved, moved it while this build ran -- so nothing of this build's was written \
                 to it, and its image is not put in place: build again, and every machine is \
                 built from the state it names",
                path.display()
            ),
            Twice::Pinned(why) => anyhow::anyhow!(
                "the lock list {} was written by another command while this build ran, which \
                 pinned {why} -- so nothing of this build's was written to it, and its image is \
                 not put in place: build again, which takes the list as it is now",
                path.display()
            ),
        })?;
        let changes = now.changes(&updated);
        if changes.is_empty() {
            return Ok(changes);
        }
        match write(path, read.as_deref(), &updated) {
            Err(atomos_yaml_edit::Error::Changed { .. }) => {}
            outcome => {
                let writing = format!("writing the lock list {}", path.display());
                return outcome.map(|()| changes).context(writing);
            }
        }
    }
    anyhow::bail!(
        "the lock list {} was written by other commands {MEETINGS} times while this build tried \
         to write it, and nothing of this build's was written to it: build again once they end",
        path.display()
    )
}

/// What a build met in the lock list that it pinned too, at another value:
/// what no serial order of the two holds, said with both values.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Twice {
    /// The archive's state: the list's, and the one the build was built
    /// from.
    State(String),
    /// One of the image's packages, its accounts' ids or one of its
    /// downloads.
    Pinned(String),
}

/// The lock list `now`, as it is kept when this build of the image `image`
/// writes it back -- the build took it as `before` -- with what this build
/// left in `left` put in ([`Lock::with_image_of`]): this image's packages,
/// downloads and accounts' ids as the build left them, everything else as
/// `now` has it. Where another command pinned an input of this build's at
/// another value since -- the archive's state, or one of this image's pins
/// that the other moved from `before` -- what was pinned twice, both values
/// said.
fn met(before: &Lock, image: &str, left: &Lock, now: &Lock) -> Result<Lock, Twice> {
    let packages = |lock: &Lock| -> BTreeMap<(String, String), String> {
        lock.pinned_for(image)
            .map(|package| {
                (
                    (package.name.clone(), package.architecture.clone()),
                    format!("{} ({})", package.version, package.sha256),
                )
            })
            .collect()
    };
    let (theirs, ours) = (packages(now), packages(left));
    if theirs != packages(before) && theirs != ours {
        let (name, architecture) = theirs
            .keys()
            .chain(ours.keys())
            .find(|key| theirs.get(*key) != ours.get(*key))
            .cloned()
            .unwrap_or_default();
        let at = |pins: &BTreeMap<(String, String), String>| {
            pins.get(&(name.clone(), architecture.clone()))
                .map_or_else(|| "none".to_owned(), Clone::clone)
        };
        return Err(Twice::Pinned(format!(
            "{name} ({architecture}) for {image} at {} where this build pinned {}",
            at(&theirs),
            at(&ours)
        )));
    }
    if now.ids_of(image) != before.ids_of(image) && now.ids_of(image) != left.ids_of(image) {
        return Err(Twice::Pinned(format!(
            "the ids of {image}'s accounts as {:?} where this build kept {:?}",
            now.ids_of(image),
            left.ids_of(image)
        )));
    }
    // One name is one file for the whole project: another's pin of it at
    // another file than this build's is the same input pinned twice.
    for (name, pin) in downloads_of(left, image) {
        let theirs = now.download(name).map(|download| &download.pin);
        let before = before.download(name).map(|download| &download.pin);
        if let Some(theirs) = theirs
            && Some(theirs) != before
            && theirs != pin
        {
            return Err(Twice::Pinned(format!(
                "the download {name} at {} ({}) where this build pinned {} ({})",
                theirs.url, theirs.sha256, pin.url, pin.sha256
            )));
        }
    }
    now.clone().with_image_of(image, left).ok_or_else(|| {
        Twice::State(format!(
            "{} where {image} was built from {}",
            state_said(now),
            state_said(left)
        ))
    })
}

/// The archive's state `lock` names, as a refusal says it: its digest's
/// first sixteen hexadecimal digits. A refusal names two states, so that
/// `lock` names one ([`Lock::with_image_of`]).
fn state_said(lock: &Lock) -> String {
    let digest = lock
        .state()
        .map_or_else(String::new, atomos_hexadecimal::encode);
    format!("the state {}", digest.get(..16).unwrap_or(&digest))
}

/// Each download `lock` pins for the image `image`, by name.
fn downloads_of<'a>(lock: &'a Lock, image: &'a str) -> impl Iterator<Item = (&'a String, &'a Pin)> {
    lock.downloads()
        .iter()
        .filter(move |download| download.images.contains(image))
        .map(|download| (&download.name, &download.pin))
}

/// The step of a build's route that writes the lock list back, for a build
/// that keeps one: with the lock list as the build takes it and where it
/// goes.
pub(crate) fn planned<'a>(
    route: &Route,
    taking: Option<&'a Taking>,
) -> Option<(&'a Taking, &'a Path, usize)> {
    let taking = taking?;
    let path = taking.written_to.as_deref()?;
    Some((
        taking,
        path,
        route.add_timed(
            format!("Update lock list {}", path.display()),
            atomos_output::timeline::Timed::phase("record"),
        ),
    ))
}

/// The step [`planned`] planned, run: the lock list the build of the image
/// `image` left, `left`, written back ([`kept`]) -- before the image is put in place, since an image there
/// whose lock list does not say what it installs is not reproducible from
/// the repository. Answers what changed, laid out, where anything did.
///
/// # Errors
///
/// Where it cannot be written.
pub(crate) fn updated(
    route: &Route,
    planned: Option<(&Taking, &Path, usize)>,
    (image, left): (&str, Option<&Lock>),
) -> Result<Option<Summary>, Error> {
    let Some((taking, path, step)) = planned else {
        return Ok(None);
    };
    let changes = route.run(step, || kept(taking, image, left))?;
    Ok((!changes.is_empty()).then(|| said(path, &changes)))
}

/// The rows of [`said`] for the inputs beside the packages: the images
/// whose configuration, keys or vault changed, the atomos that builds where
/// it is another, and the archive's suites that moved.
fn inputs_said(summary: &mut Summary, changes: &Changes) {
    let suites: Vec<&str> = changes
        .moved
        .iter()
        .map(|path| atomos_engine::mirror::suite_of(path).unwrap_or(path))
        .collect();
    for (kind, heading) in [
        (Kind::Configuration, "Configuration"),
        (Kind::Keys, "Keys"),
        (Kind::Vault, "Vault"),
    ] {
        let images: Vec<&str> = changes
            .own
            .iter()
            .filter(|(changed, _)| *changed == kind)
            .map(|(_, image)| image.as_str())
            .collect();
        summary.row([
            heading,
            &if images.is_empty() {
                "as before".to_owned()
            } else {
                format!("{} changed", images.join(", "))
            },
        ]);
    }
    summary.row([
        "atomos",
        &match &changes.atomos {
            None => "as before".to_owned(),
            Some(Rebuilt::By(commit)) => format!("{commit} now"),
            Some(Rebuilt::Unheld) => "none held now".to_owned(),
        },
    ]);
    summary.row([
        "Archive",
        &if suites.is_empty() {
            "as before".to_owned()
        } else {
            format!("{} moved", suites.join(", "))
        },
    ]);
}

/// What changed in the lock list at `path`, laid out: the images whose
/// configuration changed, the atomos that builds where it is another, the
/// archive's suites that moved, each package upgraded, added, removed or
/// now installed by other images, and -- where any changed -- each download
/// pinned at another file, added, removed or now downloaded by other images.
pub(crate) fn said(path: &Path, changes: &Changes) -> Summary {
    let mut summary = Summary::new(format!("Lock list {}", path.display()));
    if changes.is_empty() {
        summary.row([
            "Changed",
            "nothing: the configuration, keys and vault, atomos, the archive and the images are \
             as it names them",
        ]);
        return summary;
    }
    inputs_said(&mut summary, changes);
    summary.row([
        "Packages",
        &format!(
            "{} upgraded, {} added, {} removed, {} for other images",
            changes.upgraded.len(),
            changes.added.len(),
            changes.removed.len(),
            changes.moved_between_images.len()
        ),
    ]);
    summary.row([
        "Security",
        if changes.security {
            "a change comes from the security archive"
        } else {
            "no change comes from the security archive"
        },
    ]);
    let downloads = &changes.downloads;
    if !downloads.is_empty() {
        summary.row([
            "Downloads",
            &format!(
                "{} repinned, {} added, {} removed, {} for other images",
                downloads.repinned.len(),
                downloads.added.len(),
                downloads.removed.len(),
                downloads.moved_between_images.len()
            ),
        ]);
    }
    if !changes.upgraded.is_empty() {
        summary.section("Upgraded");
        let mut table = summary.table(["Package", "Version", "Update"]);
        for upgrade in &changes.upgraded {
            table.row([
                format!("{} ({})", upgrade.name, upgrade.architecture),
                format!("{} -> {}", upgrade.from, upgrade.to),
                if upgrade.from_security {
                    "security".to_owned()
                } else {
                    String::new()
                },
            ]);
        }
    }
    for (heading, packages) in [
        ("Added", &changes.added),
        ("Removed", &changes.removed),
        ("For other images", &changes.moved_between_images),
    ] {
        if packages.is_empty() {
            continue;
        }
        summary.section(heading);
        for package in packages {
            summary.row([
                format!(
                    "{} {} ({})",
                    package.name, package.version, package.architecture
                ),
                package
                    .images
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
            ]);
        }
    }
    downloads_said(&mut summary, downloads);
    summary
}

/// Each download `downloads` says changed, a section a kind of change,
/// added to `summary`.
fn downloads_said(summary: &mut Summary, downloads: &DownloadChanges) {
    if !downloads.repinned.is_empty() {
        summary.section("Downloads repinned");
        for repinned in &downloads.repinned {
            summary.row([
                repinned.name.clone(),
                format!("{} -> {}", file(&repinned.from), file(&repinned.to)),
            ]);
        }
    }
    for (heading, pinned) in [
        ("Downloads added", &downloads.added),
        ("Downloads removed", &downloads.removed),
        (
            "Downloads for other images",
            &downloads.moved_between_images,
        ),
    ] {
        if pinned.is_empty() {
            continue;
        }
        summary.section(heading);
        let mut table = summary.table(["Download", "File", "Images"]);
        for download in pinned {
            table.row([
                download.name.clone(),
                file(&download.pin),
                download
                    .images
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
            ]);
        }
    }
}

/// The file `pin` names, as a person tells one from another: its name at
/// its address, and the beginning of its SHA-256.
fn file(pin: &Pin) -> String {
    let name = pin.url.rsplit('/').next().unwrap_or(&pin.url);
    format!("{name} ({})", pin.sha256.get(..12).unwrap_or(&pin.sha256))
}

/// `atomos lock <verb>`: what it exits with.
///
/// # Errors
///
/// What stopped it.
pub(crate) fn command(what: &Pins, yes: bool, output: &Output) -> Result<ExitCode, Error> {
    // The command's own proofs, for every machine it builds.
    let proofs = atomos_modulekit::proofs::Kept::new();
    raise(what, yes, output, |place, asked, inputs, asking| {
        // A raise binds no machine to its sockets: what it installs is the
        // same either way.
        crate::build::build(
            crate::assignment::Assigned::unbound(place),
            asked,
            inputs,
            Wanted::WhatShips,
            (output, asking, &proofs),
            (Afterwards::Untold, None),
        )
    })
}

/// `atomos lock update`, each machine built by `build`, given where and from
/// what: what it exits with.
fn raise(
    what: &Pins,
    yes: bool,
    output: &Output,
    mut build: impl FnMut(
        &Place,
        (&Where<'_>, &Commanding),
        Inputs<'_>,
        &crate::vault::Asking,
    ) -> Result<Made, Error>,
) -> Result<ExitCode, Error> {
    let Pins::Update {
        config,
        programs,
        cache,
        cache_size,
        from_record,
        keys,
    } = what;
    let project = crate::reading::found(config.as_deref())?;
    let root = crate::program::cache_root(cache.as_ref())?;
    // A raise runs a command a variable names only for a value it fetches
    // with itself, and fetches with none a configuration gives (R139-7):
    // a command's value is taken from a record of the project's builds
    // (D-20261230-0800) -- the one `--from-record` names, or the newest the
    // cache keeps -- and refused where none holds it, before anything is
    // made. No record is looked for where no variable is a command's.
    let record = if crate::reading::commanded(&project)? {
        match from_record {
            Some(path) => Some((path.clone(), valued_from(path)?)),
            None => newest_record(&root, &project)?,
        }
    } else {
        None
    };
    let taken = record.as_ref().map(|(path, recorded)| {
        let said = format!(
            "a variable's command takes its value from the record {}, built {}",
            path.display(),
            recorded.built
        );
        output.note(&said);
        said
    });
    if let Some((_, recorded)) = record {
        crate::reading::taking_commands(&project, recorded.variables)?;
    }
    let unvalued = |error: Error| unvalued(error, (&project, &root), taken.as_deref());
    // A machine's file is read by the first that asks it: the places, or
    // the values of every file of the project.
    let refused = |error: Error| {
        if error.is::<crate::reading::Waits>() || unrecorded(&error) {
            unvalued(error)
        } else {
            error
        }
    };
    let places = crate::reading::places(Some(&project)).map_err(refused)?;
    let filled = crate::reading::filled_of(&places).map_err(refused)?;
    crate::reading::valued(filled).map_err(unvalued)?;
    let path = kept_beside(&project);
    let read = text_at(&path)?;
    let before = parsed(&path, Whose::Project, read.as_deref())?.unwrap_or_default();
    let asking = crate::vault::Asking::new(yes);
    if places.len() > 1 {
        crate::derived::for_the_project(&places, &asking, output)?;
    }
    let images = images_of(&root, &project, &places)?;
    // One hold on the cache for every machine raised, and one collection
    // once the raise ends, whether it went through or not ([`Commanding`]):
    // said nowhere, as its builds are not -- what the raise changed is what
    // it says.
    let held = (&places[..], *cache_size);
    let raised = Commanding::holding(Some(&root), held, None, |command| {
        raised(&places, |place, lock| {
            // The images into the cache, a directory each machine's file names:
            // nobody boots them, and the next raise builds over them.
            let named = images
                .join(place.file().file_name().unwrap_or_default())
                .join("image");
            let made = build(
                place,
                (
                    &Where {
                        output: Some(&named),
                        programs: crate::shipped::Directory::of(programs),
                        cache: Some(&root),
                        cache_size: *cache_size,
                        keys: keys.as_ref(),
                        ..Where::default()
                    },
                    command,
                ),
                Inputs {
                    fresh: false,
                    record: None,
                    lock: Taken::Raising(lock),
                    // A raise runs a command only for a value it fetches
                    // with itself, and fetches with none a configuration
                    // gives (R139-7): each command's value is the record's,
                    // and a build of a value not had is refused, naming the
                    // variable and `atomos build` ([`crate::build`]).
                    commands: crate::reading::NOT_RUNNING,
                },
                &asking,
            )?;
            made.lock.with_context(|| {
                format!("the build of {} left no lock list", place.file().display())
            })
        })
    })?;
    concluded(&path, (read.as_deref(), &before), raised, output)
}

/// The newest finished record of the project whose file is `project` among
/// the roots of the cache at `root` (D-20261230-0800), read for its values
/// ([`valued_from`]): a build's record its build registered, in place and
/// still holding what it held -- the one written last; none where the
/// cache keeps none.
///
/// # Errors
///
/// The newest that does not read as a record, said naming it: an older one
/// is never taken in its place.
fn newest_record(
    root: &Path,
    project: &Path,
) -> Result<Option<(PathBuf, atomos_engine::recorded::Valued)>, Error> {
    let ours = crate::reading::project_named(project);
    let newest = atomos_cache::roots::Roots::of(root)
        .all()
        .into_iter()
        .filter_map(|found| found.root.ok())
        .filter(|kept| kept.live() && kept.project.as_ref().is_some_and(|of| of.file == ours))
        .filter_map(|kept| match kept.anchor {
            atomos_cache::roots::Anchor::File(path) => Some(path),
            atomos_cache::roots::Anchor::Named(_) => None,
        })
        // A record whose moment cannot be read is the oldest.
        .max_by_key(|path| {
            std::fs::metadata(path)
                .and_then(|file| file.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
        });
    newest
        .map(|path| {
            let recorded = valued_from(&path)?;
            Ok((path, recorded))
        })
        .transpose()
}

/// The moment and the variables of the record at `path`, whichever atomos
/// wrote it: all a raise takes of it ([`atomos_engine::recorded::Valued`]).
///
/// # Errors
///
/// The record does not read, or is none, said naming it.
fn valued_from(path: &Path) -> Result<atomos_engine::recorded::Valued, Error> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the record {}", path.display()))?;
    atomos_engine::recorded::Valued::read(&text).with_context(|| {
        format!(
            "taking a command's value from the record {}",
            path.display()
        )
    })
}

/// What a raise says where the project of `project` cannot be read with a
/// value for each of its variables, `error`: a command's it took from no
/// record -- the cache at `root` keeps none of the project's builds -- or
/// one the record `taken` does not hold as declared now, as a variable
/// changed since that build is not taken from it (D-20261230-0800).
fn unvalued(error: Error, (project, root): (&Path, &Path), taken: Option<&str>) -> Error {
    let from = taken.map_or_else(
        || {
            format!(
                "the cache at {} keeps no finished record of its builds",
                root.display()
            )
        },
        str::to_owned,
    );
    error.context(format!(
        "{}: a raise runs no variable's command, and takes its value from a record of the \
         project's builds -- {from}, and none holds a value of it as it is declared now: \
         `atomos build` runs it, and leaves the record the next raise takes",
        project.display()
    ))
}

/// Whether `error` refuses a variable a record does not hold as it is
/// declared now: not named, named as filled from elsewhere, or named with
/// no value ([`atomos_engine::variables::Taking::Commands`]).
fn unrecorded(error: &Error) -> bool {
    use atomos_engine::variables::Error as Variable;
    error.chain().any(|cause| {
        cause
            .downcast_ref::<atomos_engine::variables::Unresolved>()
            .is_some_and(|unresolved| {
                matches!(
                    *unresolved.error,
                    Variable::Unrecorded { .. }
                        | Variable::Elsewhere { .. }
                        | Variable::Unvalued { .. }
                )
            })
    })
}

/// The lock list at `path`, `before` as it was -- its file's text `read` --
/// raised to `raised`: what changed said, and the file written where
/// anything did. Answers what `atomos lock update` exits with.
///
/// # Errors
///
/// Where it cannot be written, or was written meanwhile.
fn concluded(
    path: &Path,
    (read, before): (Option<&str>, &Lock),
    raised: Lock,
    output: &Output,
) -> Result<ExitCode, Error> {
    // Each input's moment as the lock list before holds it, a changed one's
    // after the newest it held: what moves each image's version.
    let raised = raised.advanced(before);
    let changes = before.changes(&raised);
    output.summary(&said(path, &changes));
    if changes.is_empty() {
        return Ok(ExitCode::from(UNCHANGED));
    }
    write(path, read, &raised)?;
    Ok(ExitCode::SUCCESS)
}

/// Where under a cache the images the lock lists were raised from are kept,
/// a directory a project.
const IMAGES: &str = "lock";

/// The file in a project's directory of [`IMAGES`] that names the project.
const PROJECT: &str = "project";

/// The directory under the cache at `root` the images a raise of the lock
/// list of the project whose file is `project` builds go in: named by the
/// SHA-256 of the project's path, so that two projects with a machine of
/// one name never build over each other's; the project's path written in
/// it, a directory made for each machine of `places`, and the images of a
/// machine no longer among them taken away.
///
/// # Errors
///
/// Where the directory cannot be made or written.
fn images_of(root: &Path, project: &Path, places: &[Place]) -> Result<PathBuf, Error> {
    use std::os::unix::ffi::OsStrExt as _;
    let project = crate::reading::project_named(project);
    let digest = atomos_cryptography::digest::content(project.as_os_str().as_bytes());
    let directory = root
        .join(IMAGES)
        .join(atomos_hexadecimal::encode(&digest[..16]));
    let machines: BTreeSet<&std::ffi::OsStr> = places
        .iter()
        .filter_map(|place| place.file().file_name())
        .collect();
    std::fs::create_dir_all(&directory)
        .and_then(|()| {
            // The one replacement (CONTRIBUTING.md §5d rule 52): a build cut
            // short leaves the project named whole, never a path cut short.
            replace(
                &directory.join(PROJECT),
                Attributes::masked(0o666),
                Existing::Replaced,
                |mut file| file.write_all(project.as_os_str().as_bytes()),
            )
        })
        .and_then(|()| {
            machines
                .iter()
                .try_for_each(|machine| std::fs::create_dir_all(directory.join(machine)))
        })
        .with_context(|| format!("creating {}", directory.display()))?;
    for machine in std::fs::read_dir(&directory)
        .into_iter()
        .flatten()
        .flatten()
    {
        if machine.file_type().is_ok_and(|kind| kind.is_dir())
            && !machines.contains(machine.file_name().as_os_str())
        {
            let _ = std::fs::remove_dir_all(machine.path());
        }
    }
    Ok(directory)
}

/// The images the lock lists of projects that are gone were raised from,
/// taken away from the cache at `root` -- and with them what only their
/// records' roots reached: once a command, after its last build, never by
/// a timer.
pub(crate) fn abandoned(root: &Path) {
    use std::os::unix::ffi::OsStrExt as _;
    for project in std::fs::read_dir(root.join(IMAGES))
        .into_iter()
        .flatten()
        .flatten()
    {
        if !project.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let named = std::fs::read(project.path().join(PROJECT)).ok();
        let gone =
            named.is_none_or(|named| !Path::new(std::ffi::OsStr::from_bytes(&named)).is_file());
        if gone {
            let _ = std::fs::remove_dir_all(project.path());
        }
    }
}

/// The lock list every machine of `places` leaves, each built by `build`
/// on the one the machine before it left -- the first on none, so that it
/// asks the archive as it is now and every other is built on that state.
fn raised(
    places: &[Place],
    mut build: impl FnMut(&Place, &Lock) -> Result<Lock, Error>,
) -> Result<Lock, Error> {
    let mut lock = Lock::default();
    for place in places {
        lock = build(place, &lock)?;
    }
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::process::ExitCode;

    use atomos_engine::lock::{
        Changes, Current, Download, DownloadChanges, Kind, Lock, Mode, Pinned, Rebuilt, Repinned,
        Upgrade,
    };
    use atomos_modulekit::download::Pin;
    use atomos_output::{Output, Summary};

    use super::{
        Pins, Taken, Taking, Twice, UNCHANGED, Whose, abandoned, concluded, images_of, kept,
        kept_at, kept_beside, kept_by, met, planned, planning, raise, raised, read_from, said,
        taken, updated, write,
    };
    use crate::reading::Place;

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-lock-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    #[test]
    fn a_project_s_images_are_its_own_and_go_with_it_or_with_their_machine() {
        let directory = directory();
        let (office, lab) = (
            directory.path().join("office"),
            directory.path().join("lab"),
        );
        for project in [&office, &lab] {
            std::fs::create_dir_all(project).expect("made");
            std::fs::write(project.join("atomos.project.yaml"), "name: x\n").expect("written");
        }
        let cache = directory.path().join("cache");
        let office_images = images_of(
            &cache,
            &office.join("atomos.project.yaml"),
            &[machine(&office)],
        )
        .expect("made");
        let lab_images =
            images_of(&cache, &lab.join("atomos.project.yaml"), &[machine(&lab)]).expect("made");
        assert_ne!(office_images, lab_images, "a gateway each, never one");
        // The project named whole by the one replacement, over a name an
        // earlier raise left cut short.
        std::fs::write(office_images.join(super::PROJECT), b"/cut").expect("cut short");
        images_of(
            &cache,
            &office.join("atomos.project.yaml"),
            &[machine(&office)],
        )
        .expect("made");
        assert_eq!(
            std::fs::read(office_images.join(super::PROJECT)).expect("named"),
            std::os::unix::ffi::OsStrExt::as_bytes(
                crate::reading::project_named(&office.join("atomos.project.yaml")).as_os_str()
            )
        );
        // A machine that left the project: its images go at the next raise.
        let left = office_images.join("ap.atomos.yaml");
        std::fs::create_dir_all(&left).expect("made");
        std::fs::create_dir_all(office_images.join("gw.atomos.yaml")).expect("made");
        let again = images_of(
            &cache,
            &office.join("atomos.project.yaml"),
            &[machine(&office)],
        )
        .expect("made");
        assert_eq!(again, office_images);
        assert!(!left.exists() && office_images.join("gw.atomos.yaml").exists());
        // A project that is gone: its images go at the end of a build.
        std::fs::remove_dir_all(&lab).expect("gone");
        let unnamed = cache.join("lock/gw.atomos.yaml");
        std::fs::create_dir_all(&unnamed).expect("an earlier layout's");
        std::fs::write(cache.join("lock/notes"), b"").expect("a file");
        abandoned(&cache);
        assert!(office_images.exists(), "its project is there");
        assert!(!lab_images.exists() && !unnamed.exists());
        assert!(cache.join("lock/notes").exists(), "no directory of images");
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-6. Technique: fault injection -- a
    /// crash before each step of the one replacement's commit, as a build
    /// stopped while it names its project. Oracle: the invariant -- the name
    /// reads as before or as the project's, whole, and the next build names
    /// it.
    #[test]
    fn a_crash_at_any_step_of_naming_the_project_leaves_the_old_name_or_the_whole_new() {
        use atomos_syscall_process::replacement::{Step, injected};

        let directory = directory();
        let office = directory.path().join("office");
        std::fs::create_dir_all(&office).expect("made");
        let project = office.join("atomos.project.yaml");
        std::fs::write(&project, "name: x\n").expect("written");
        let cache = directory.path().join("cache");
        let images = images_of(&cache, &project, &[machine(&office)]).expect("made");
        let named = std::fs::read(images.join(super::PROJECT)).expect("named");
        for step in Step::ALL {
            std::fs::write(images.join(super::PROJECT), b"/moved").expect("an earlier name");
            {
                let _crash = injected::crash_before(step);
                // Stopped, but where the commit stages under a name of its
                // own from the start, and so links none.
                assert!(
                    images_of(&cache, &project, &[machine(&office)]).is_err() || step == Step::Link
                );
            }
            let now = std::fs::read(images.join(super::PROJECT)).expect("whole");
            assert!(now == b"/moved" || now == named, "{step:?}: {now:?}");
            images_of(&cache, &project, &[machine(&office)]).expect("made again");
            assert_eq!(
                std::fs::read(images.join(super::PROJECT)).expect("named"),
                named,
                "{step:?}"
            );
        }
    }

    fn machine(at: &Path) -> Place {
        crate::reading::machine_at(
            &at.join("atomos.project.yaml"),
            "gw",
            &at.join("gw.atomos.yaml"),
        )
    }

    fn vim(version: &str, images: &[&str]) -> Pinned {
        Pinned {
            name: "vim".to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: "1".repeat(64),
            size: 7,
            path: format!("debian/pool/main/v/vim_{version}.deb"),
            images: images.iter().map(|image| (*image).to_owned()).collect(),
        }
    }

    fn pinned_vim() -> Lock {
        Lock::of(Vec::new(), vec![vim("2:9.1", &["gw"])])
    }

    #[test]
    fn a_build_takes_the_lock_list_beside_its_project_as_it_is_told() {
        let temporary = directory();
        let at = temporary.path();
        let path = kept_beside(&at.join("atomos.project.yaml"));
        assert_eq!(path, at.join("atomos.project.lock"));
        // None there: a build that keeps it starts one; one held to it is
        // refused, naming where it looked and what writes one.
        assert_eq!(
            taken(&machine(at), Taken::Kept, false).expect("taken"),
            Some(Taking {
                at: path.clone(),
                written_to: Some(path.clone()),
                lock: Lock::default(),
                mode: Mode::Kept,
                whose: Whose::Project,
            })
        );
        let refused = taken(&machine(at), Taken::Held, false)
            .expect_err("refused")
            .to_string();
        assert!(
            refused.starts_with("--locked builds from the project's lock list, and there is none")
                && refused.contains("`atomos lock update` writes one"),
            "{refused}"
        );
        // There: taken as it is.
        write(&path, None, &pinned_vim()).expect("written");
        let held = taken(&machine(at), Taken::Held, false)
            .expect("taken")
            .expect("a lock list");
        assert_eq!(
            (held.lock, held.mode, held.written_to, held.at),
            (pinned_vim(), Mode::Held, None, path.clone())
        );
        // The one being raised, and nothing of the file.
        let raising = Lock::default();
        let taking = taken(&machine(at), Taken::Raising(&raising), false)
            .expect("taken")
            .expect("a lock list");
        assert_eq!(taking.lock, raising);
        assert_eq!(taking.written_to, None);
        // The engine is told where it is, which a refusal by it names.
        assert_eq!(
            planning(Some(&taking), "gw").map(|one| (one.image, one.at, one.current)),
            Some(("gw".to_owned(), Some(path.clone()), None))
        );
        // An image's own lock list is told the configuration and atomos.
        let current = Current::of(&[(Kind::Configuration, [1; 32])], (None, None));
        let locking = taking.locking("gw", Some(current.clone()));
        assert_eq!(
            (locking.image.as_str(), locking.current),
            ("gw", Some(current))
        );
        // None for a build from a record, or of a file that is no machine's.
        assert_eq!(taken(&machine(at), Taken::Held, true).expect("taken"), None);
        assert_eq!(
            taken(
                &Place::File(at.join("prober.atomos.yaml")),
                Taken::Held,
                false
            )
            .expect("taken"),
            None
        );
    }

    #[test]
    fn a_build_of_no_project_s_machine_takes_its_own_lock_list_where_it_is_kept() {
        // Technique: state transition -- no file, then the file a build
        // wrote back. Oracle: the owner's rule of 2026-12-09, a build is
        // reproducible from a lock list: the prober's is kept beside its
        // configuration and taken by every build after the first, as a
        // project's is by default.
        let temporary = directory();
        let at = temporary.path();
        let prober = Place::File(at.join("prober.atomos.yaml"));
        let path = kept_beside(&at.join("prober.atomos.yaml"));
        assert_eq!(path, at.join("prober.atomos.lock"));
        let kept = || {
            taken(&prober, Taken::Own(&path), false)
                .expect("taken")
                .expect("a lock list")
        };
        assert_eq!(
            kept(),
            Taking {
                at: path.clone(),
                written_to: Some(path.clone()),
                lock: Lock::default(),
                mode: Mode::Kept,
                whose: Whose::Prober,
            }
        );
        write(&path, None, &pinned_vim()).expect("written back");
        let taking = kept();
        assert_eq!(
            (taking.lock, taking.mode, taking.written_to),
            (pinned_vim(), Mode::Kept, Some(path.clone()))
        );
        // A build from a record takes the record's inputs, and no lock list.
        assert_eq!(
            taken(&prober, Taken::Own(&path), true).expect("taken"),
            None
        );
        // One that does not read is refused, saying what writes it anew:
        // the next test, never a command about a project.
        std::fs::write(&path, "nothing a lock list says\n").expect("written");
        let said = format!(
            "{:#}",
            taken(&prober, Taken::Own(&path), false).expect_err("refused")
        );
        assert!(
            said.contains("the next `atomos test` builds the prober from a new one"),
            "{said}"
        );
    }

    #[test]
    fn a_lock_list_that_does_not_read_is_refused_naming_its_file() {
        let temporary = directory();
        let path = temporary.path().join("atomos.project.lock");
        assert_eq!(
            read_from(&path, Whose::Project).expect("nothing there"),
            None
        );
        std::fs::write(&path, "nothing a lock list says\n").expect("written");
        let said = format!(
            "{:#}",
            read_from(&path, Whose::Project).expect_err("refused")
        );
        assert!(
            said.starts_with(&format!(
                "reading the lock list {}: it is not as this atomos writes one",
                path.display()
            )),
            "{said}"
        );
        assert!(
            said.contains(
                "move it away, and `atomos lock update` writes it anew, and so does a build \
                 without --locked"
            ),
            "{said}"
        );
        assert!(said.contains(": line 1: "), "{said}");
        // The prober's own: written anew by its next build, never by a
        // command about a project.
        let said = format!(
            "{:#}",
            read_from(&path, Whose::Prober).expect_err("refused")
        );
        assert!(
            said.contains(
                "move it away, and the next `atomos test` builds the prober from a new one"
            ),
            "{said}"
        );
        // A directory where the file goes.
        let elsewhere = temporary.path().join("directory");
        std::fs::create_dir(&elsewhere).expect("a directory");
        assert!(read_from(&elsewhere, Whose::Project).is_err());
        assert!(
            write(
                &elsewhere.join("missing/atomos.project.lock"),
                None,
                &Lock::default()
            )
            .is_err()
        );
    }

    #[test]
    fn a_build_that_keeps_the_lock_list_writes_it_back_only_when_it_changed() {
        let temporary = directory();
        let path = temporary.path().join("atomos.project.lock");
        let taking = Taking {
            at: path.clone(),
            written_to: Some(path.clone()),
            lock: pinned_vim(),
            mode: Mode::Kept,
            whose: Whose::Project,
        };
        // As it was: nothing written.
        write(&path, None, &pinned_vim()).expect("as the build began");
        let began = std::fs::read(&path).expect("read");
        assert!(
            kept(&taking, "gw", Some(&pinned_vim()))
                .expect("kept")
                .is_empty()
        );
        assert_eq!(std::fs::read(&path).expect("read"), began);
        // A newer vim: written, and said.
        let mut left = pinned_vim();
        left.pin("gw", vec![vim("2:9.2", &[])]);
        let changes = kept(&taking, "gw", Some(&left)).expect("kept");
        assert_eq!(changes.upgraded.len(), 1);
        assert_eq!(
            read_from(&path, Whose::Project).expect("read"),
            Some(left.clone())
        );
        // Another build of the same machine from the same start that ends
        // after it -- what it left is another vim again -- is refused,
        // saying so, and what the first wrote is kept: never written over.
        let mut other = pinned_vim();
        other.pin("gw", vec![vim("2:9.3", &[])]);
        let said = format!(
            "{:#}",
            kept(&taking, "gw", Some(&other)).expect_err("refused")
        );
        assert!(
            said.contains("was written by another command while this build ran")
                && said.contains(&format!(
                    "which pinned vim (amd64) for gw at 2:9.2 ({}) where this build pinned 2:9.3 \
                     ({})",
                    "1".repeat(64),
                    "1".repeat(64)
                ))
                && said.contains("build again"),
            "{said}"
        );
        assert_eq!(
            read_from(&path, Whose::Project).expect("read"),
            Some(left.clone())
        );
        // Taken as it is now, it is written.
        let again = kept_at(path.clone(), Whose::Project).expect("taken again");
        kept(&again, "gw", Some(&other)).expect("written");
        let start = other.advanced(&left);
        assert_eq!(
            read_from(&path, Whose::Project).expect("read"),
            Some(start.clone())
        );
        // Nothing to write where nothing was left, or nowhere to write it.
        assert!(kept(&taking, "gw", None).expect("kept").is_empty());
        let held = Taking {
            written_to: None,
            ..taking
        };
        assert!(
            kept(&held, "gw", Some(&Lock::default()))
                .expect("kept")
                .is_empty()
        );
    }

    #[test]
    fn two_machines_built_at_once_keep_both_their_pins_in_the_lock_list() {
        let temporary = directory();
        let path = temporary.path().join("atomos.project.lock");
        write(&path, None, &pinned_vim()).expect("a list");
        // nas's build takes the list; gw's, beside it, writes a newer vim
        // for gw first.
        let nas_s = kept_at(path.clone(), Whose::Project).expect("taken");
        let gw_s = kept_at(path.clone(), Whose::Project).expect("taken");
        let mut gw_left = pinned_vim();
        gw_left.pin("gw", vec![vim("2:9.2", &[])]);
        kept(&gw_s, "gw", Some(&gw_left)).expect("written");
        // nas's ends after it: its pins are put in the list as gw's left
        // it, as had one run after the other -- and what it changed is
        // said as against the list it put them in.
        let by_gw = read_from(&path, Whose::Project)
            .expect("read")
            .expect("a list");
        let mut nas_left = pinned_vim();
        nas_left.pin("nas", vec![vim("2:9.1", &[])]);
        let changes = kept(&nas_s, "nas", Some(&nas_left)).expect("put in");
        let now = read_from(&path, Whose::Project)
            .expect("read")
            .expect("a list");
        assert_eq!(changes, by_gw.changes(&now));
        let added: Vec<_> = (changes.added.iter())
            .map(|package| (package.version.as_str(), package.images.contains("nas")))
            .collect();
        assert_eq!(added, [("2:9.1", true)], "nas's vim, and nothing of gw's");
        let pinned = |image: &str| {
            now.pinned_for(image)
                .map(|package| package.version.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            (pinned("gw"), pinned("nas")),
            (vec!["2:9.2".to_owned()], vec!["2:9.1".to_owned()])
        );
        // `atomos lock update` raising the archive's state meanwhile is
        // what the build was made from moved: refused, nothing written.
        let nas_s = kept_at(path.clone(), Whose::Project).expect("taken");
        let state = |date: u64| atomos_engine::upstream::ReleaseFile {
            path: "debian/dists/trixie/InRelease".to_owned(),
            date,
            indexes: vec![atomos_engine::upstream::Named {
                path: format!("main/binary-amd64/Packages.{date}"),
                sha256: Some("2".repeat(64)),
                size: Some(1),
            }],
            snapshot: None,
        };
        let raised = Lock::of(vec![state(2)], now.packages().to_vec());
        let read = std::fs::read_to_string(&path).expect("the list");
        write(&path, Some(&read), &raised).expect("raised");
        let mut nas_left = Lock::of(vec![state(1)], now.packages().to_vec());
        nas_left.pin("nas", vec![vim("2:9.2", &[])]);
        let said = format!(
            "{:#}",
            kept(&nas_s, "nas", Some(&nas_left)).expect_err("refused")
        );
        assert!(
            said.contains(
                "names another state of Debian's archive than nas was built from, the state "
            ) && said.contains(" where nas was built from the state "),
            "{said}"
        );
        assert_eq!(
            read_from(&path, Whose::Project).expect("read"),
            Some(raised.clone())
        );
        // A download both pin anew, at two files -- the month turned
        // between them: the one that ends second is refused, for one name
        // is one file for the whole project and no serial order pins two.
        let nas_s = kept_at(path.clone(), Whose::Project).expect("taken");
        let gw_s = kept_at(path.clone(), Whose::Project).expect("taken");
        // gw's left as the engine leaves it: each moment advanced from the
        // list its build took ([`Lock::advanced`]), which is written as is.
        let gw_left = raised
            .clone()
            .downloading(vec![dbip("dbip-city", "2026-11", "1", &["gw"])])
            .advanced(&raised);
        kept(&gw_s, "gw", Some(&gw_left)).expect("written");
        let nas_left =
            raised
                .clone()
                .downloading(vec![dbip("dbip-city", "2026-12", "2", &["nas"])]);
        let said = format!(
            "{:#}",
            kept(&nas_s, "nas", Some(&nas_left)).expect_err("refused")
        );
        assert!(
            said.contains(&format!(
                "which pinned the download dbip-city at \
                 https://download.db-ip.com/free/dbip-city-2026-11.csv.gz ({}) where this build \
                 pinned https://download.db-ip.com/free/dbip-city-2026-12.csv.gz ({})",
                "1".repeat(64),
                "2".repeat(64)
            )),
            "{said}"
        );
        assert_eq!(
            read_from(&path, Whose::Project).expect("read"),
            Some(gw_left)
        );
    }

    #[test]
    fn a_build_that_meets_another_of_its_machine_names_both_pins_and_writes_nothing() {
        let before = pinned_vim();
        // The other build of gw took vim away; this one pinned a newer.
        let mut now = pinned_vim();
        now.pin("gw", Vec::new());
        let mut left = pinned_vim();
        left.pin("gw", vec![vim("2:9.2", &[])]);
        assert_eq!(
            met(&before, "gw", &left, &now).expect_err("pinned twice"),
            Twice::Pinned(format!(
                "vim (amd64) for gw at none where this build pinned 2:9.2 ({})",
                "1".repeat(64)
            ))
        );
        // The ids its accounts were given, given otherwise by the other.
        let mut now = pinned_vim();
        now.keep_ids("gw", BTreeMap::from([("nick".to_owned(), 1000)]));
        let mut left = pinned_vim();
        left.keep_ids("gw", BTreeMap::from([("nick".to_owned(), 1001)]));
        assert_eq!(
            met(&before, "gw", &left, &now).expect_err("given twice"),
            Twice::Pinned(
                "the ids of gw's accounts as {\"nick\": 1000} where this build kept {\"nick\": 1001}"
                    .to_owned()
            )
        );
        // The same, as the other left them: nothing pinned twice.
        assert_eq!(met(&before, "gw", &now, &now).expect("met"), now);
        // A download this build pinned as the other left it: one file.
        let downloading =
            pinned_vim().downloading(vec![dbip("dbip-city", "2026-11", "1", &["gw"])]);
        let met = met(&before, "gw", &downloading, &downloading).expect("met");
        assert_eq!(
            met.download("dbip-city").map(|download| &download.pin),
            Some(&dbip("dbip-city", "2026-11", "1", &[]).pin)
        );
    }

    #[test]
    fn a_build_whose_list_is_written_meanwhile_time_after_time_gives_up_saying_so() {
        let temporary = directory();
        let path = temporary.path().join("atomos.project.lock");
        let taking = Taking {
            at: path.clone(),
            written_to: Some(path.clone()),
            lock: pinned_vim(),
            whose: Whose::Project,
            mode: Mode::Kept,
        };
        let mut left = pinned_vim();
        left.pin("gw", vec![vim("2:9.2", &[])]);
        // Each time taken again as it was: the other writer's change is no
        // pin of this build's inputs, and only its writes in a row refuse.
        std::fs::write(&path, pinned_vim().text()).expect("the list as another left it");
        let tried = std::cell::Cell::new(0);
        let said = format!(
            "{:#}",
            kept_by(&taking, ("gw", Some(&left)), &|path, _, _| {
                tried.set(tried.get() + 1);
                Err(atomos_yaml_edit::Error::Changed {
                    path: path.display().to_string(),
                })
            })
            .expect_err("given up")
        );
        assert_eq!(tried.get(), 8);
        assert!(
            said.contains("was written by other commands 8 times while this build tried"),
            "{said}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("the list"),
            pinned_vim().text(),
            "nothing of this build's written"
        );
    }

    /// Verifies: REQ-BUILD-744. Technique: state-transition. Oracle: specification.
    ///
    /// Two machines of a project built at once, each from the lock list as
    /// it was when both began, each writing it back as its build ends: the
    /// list holds what each installs and downloads, and neither takes the
    /// other's away.
    #[test]
    fn machines_built_at_once_each_put_their_own_image_into_the_lock_list() {
        let temporary = directory();
        let path = temporary.path().join("atomos.project.lock");
        let taking = Taking {
            at: path.clone(),
            written_to: Some(path.clone()),
            lock: Lock::default(),
            mode: Mode::Kept,
            whose: Whose::Project,
        };
        let built = |image: &str, version: &str| {
            let download = dbip("dbip-city-lite", "2026-12", "3", &[image]);
            let mut left = Lock::default().downloading(vec![download]);
            left.pin(image, vec![vim(version, &[])]);
            left
        };
        let (gw, files) = (built("gw", "2:9.1"), built("files", "2:9.2"));
        assert_eq!(kept(&taking, "gw", Some(&gw)).expect("kept").added.len(), 1);
        assert_eq!(
            kept(&taking, "files", Some(&files))
                .expect("kept")
                .added
                .len(),
            1
        );
        let both = read_from(&path, Whose::Project)
            .expect("read")
            .expect("written");
        let versions = |image| {
            (both.pinned_for(image))
                .map(|package| package.version.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(versions("gw"), ["2:9.1"]);
        assert_eq!(versions("files"), ["2:9.2"]);
        let downloaded = both.download("dbip-city-lite").expect("pinned");
        assert_eq!(downloaded.images, ["files", "gw"].map(str::to_owned).into());
    }

    /// Verifies: REQ-BUILD-744. Technique: state-transition. Oracle: specification.
    ///
    /// Machines built from the state the lock list names by the time each
    /// is written back: each its own image, the state once; one built from
    /// another -- another command built beside it heard the archive after it
    /// had moved -- refused, naming why, and the list as the others left it.
    #[test]
    fn an_image_built_from_another_state_than_the_lock_list_names_now_is_refused() {
        let temporary = directory();
        let path = temporary.path().join("atomos.project.lock");
        let taking = Taking {
            at: path.clone(),
            written_to: Some(path.clone()),
            lock: Lock::default(),
            mode: Mode::Kept,
            whose: Whose::Project,
        };
        let of_state = |image: &str, date: u64| {
            let release = atomos_engine::upstream::ReleaseFile {
                path: "debian/dists/trixie/InRelease".to_owned(),
                date,
                indexes: vec![atomos_engine::upstream::Named {
                    path: format!("main/binary-amd64/Packages.{date}"),
                    sha256: Some("2".repeat(64)),
                    size: Some(1),
                }],
                snapshot: None,
            };
            let mut left = Lock::of(vec![release], Vec::new());
            left.pin(image, vec![vim("2:9.1", &[])]);
            left
        };
        // Two of the same state: each its own, the state once.
        kept(&taking, "gw", Some(&of_state("gw", 1))).expect("kept");
        kept(&taking, "files", Some(&of_state("files", 1))).expect("kept");
        let both = read_from(&path, Whose::Project).expect("read");
        let both = both.expect("written");
        assert_eq!(both.state(), of_state("gw", 1).state());
        assert_eq!(both.pinned_for("files").count(), 1);
        assert_eq!(both.pinned_for("gw").count(), 1);
        let refused = kept(&taking, "laptop", Some(&of_state("laptop", 2)))
            .expect_err("refused")
            .to_string();
        assert!(
            refused.contains("names another state of Debian's archive than laptop was built from"),
            "{refused}"
        );
        assert!(
            refused
                .contains("another command, building a machine of this project at the same time"),
            "{refused}"
        );
        assert_eq!(read_from(&path, Whose::Project).expect("read"), Some(both));
    }

    /// DB-IP's file `name` of `month`, its SHA-256 a run of `digit`,
    /// pinned for `images`.
    fn dbip(name: &str, month: &str, digit: &str, images: &[&str]) -> Download {
        Download {
            name: name.to_owned(),
            pin: Pin {
                url: format!("https://download.db-ip.com/free/{name}-{month}.csv.gz"),
                sha256: digit.repeat(64),
                size: 7,
            },
            moment: 1_796_000_000,
            images: images.iter().map(|image| (*image).to_owned()).collect(),
        }
    }

    #[test]
    fn what_changed_of_the_downloads_is_said_after_the_packages_by_file() {
        let path = Path::new("atomos.project.lock");
        let changes = Changes {
            downloads: DownloadChanges {
                repinned: vec![Repinned {
                    name: "dbip-country-lite".to_owned(),
                    from: dbip("dbip-country-lite", "2026-11", "a", &[]).pin,
                    to: dbip("dbip-country-lite", "2026-12", "b", &[]).pin,
                }],
                added: vec![dbip("dbip-asn-lite", "2026-12", "c", &["gw"])],
                removed: vec![dbip("dbip-city-lite", "2026-11", "d", &["gw", "nas"])],
                moved_between_images: Vec::new(),
            },
            ..Changes::default()
        };
        let mut expected = Summary::new("Lock list atomos.project.lock");
        expected
            .row(["Configuration", "as before"])
            .row(["Keys", "as before"])
            .row(["Vault", "as before"])
            .row(["atomos", "as before"])
            .row(["Archive", "as before"])
            .row([
                "Packages",
                "0 upgraded, 0 added, 0 removed, 0 for other images",
            ])
            .row(["Security", "no change comes from the security archive"])
            .row([
                "Downloads",
                "1 repinned, 1 added, 1 removed, 0 for other images",
            ])
            .section("Downloads repinned")
            .row([
                "dbip-country-lite",
                "dbip-country-lite-2026-11.csv.gz (aaaaaaaaaaaa) -> \
                 dbip-country-lite-2026-12.csv.gz (bbbbbbbbbbbb)",
            ])
            .section("Downloads added");
        expected.table(["Download", "File", "Images"]).row([
            "dbip-asn-lite",
            "dbip-asn-lite-2026-12.csv.gz (cccccccccccc)",
            "gw",
        ]);
        expected.section("Downloads removed");
        expected.table(["Download", "File", "Images"]).row([
            "dbip-city-lite",
            "dbip-city-lite-2026-11.csv.gz (dddddddddddd)",
            "gw, nas",
        ]);
        assert_eq!(said(path, &changes), expected);
        let moved = Changes {
            downloads: DownloadChanges {
                moved_between_images: vec![dbip("dbip-asn-lite", "2026-12", "c", &["nas"])],
                ..DownloadChanges::default()
            },
            ..Changes::default()
        };
        let summary = said(path, &moved);
        let mut alone = Summary::new("Lock list atomos.project.lock");
        alone
            .row(["Configuration", "as before"])
            .row(["Keys", "as before"])
            .row(["Vault", "as before"])
            .row(["atomos", "as before"])
            .row(["Archive", "as before"])
            .row([
                "Packages",
                "0 upgraded, 0 added, 0 removed, 0 for other images",
            ])
            .row(["Security", "no change comes from the security archive"])
            .row([
                "Downloads",
                "0 repinned, 0 added, 0 removed, 1 for other images",
            ])
            .section("Downloads for other images");
        alone.table(["Download", "File", "Images"]).row([
            "dbip-asn-lite",
            "dbip-asn-lite-2026-12.csv.gz (cccccccccccc)",
            "nas",
        ]);
        assert_eq!(summary, alone);
    }

    #[test]
    fn what_changed_is_said_section_by_section() {
        let path = Path::new("atomos.project.lock");
        let mut nothing = Summary::new("Lock list atomos.project.lock");
        nothing.row([
            "Changed",
            "nothing: the configuration, keys and vault, atomos, the archive and the images are \
             as it names them",
        ]);
        assert_eq!(said(path, &Changes::default()), nothing);

        let changes = Changes {
            own: vec![
                (Kind::Configuration, "gw".to_owned()),
                (Kind::Configuration, "nas".to_owned()),
                (Kind::Vault, "gw".to_owned()),
            ],
            atomos: Some(Rebuilt::By("e".repeat(40))),
            moved: vec![
                "debian-security/dists/trixie-security/InRelease".to_owned(),
                "elsewhere".to_owned(),
            ],
            upgraded: vec![
                Upgrade {
                    name: "libssl3t64".to_owned(),
                    architecture: "amd64".to_owned(),
                    from: "3.5.1-1".to_owned(),
                    to: "3.5.1-1+deb13u1".to_owned(),
                    from_security: true,
                },
                Upgrade {
                    name: "tzdata".to_owned(),
                    architecture: "all".to_owned(),
                    from: "2025a".to_owned(),
                    to: "2025b".to_owned(),
                    from_security: false,
                },
            ],
            added: vec![vim("2:9.1", &["gw", "nas"])],
            removed: Vec::new(),
            moved_between_images: vec![vim("2:9.0", &["nas"])],
            security: true,
            downloads: DownloadChanges::default(),
        };
        let mut expected = Summary::new("Lock list atomos.project.lock");
        expected
            .row(["Configuration", "gw, nas changed"])
            .row(["Keys", "as before"])
            .row(["Vault", "gw changed"])
            .row(["atomos", &format!("{} now", "e".repeat(40))])
            .row(["Archive", "trixie-security, elsewhere moved"])
            .row([
                "Packages",
                "2 upgraded, 1 added, 0 removed, 1 for other images",
            ])
            .row(["Security", "a change comes from the security archive"])
            .section("Upgraded");
        expected
            .table(["Package", "Version", "Update"])
            .row([
                "libssl3t64 (amd64)",
                "3.5.1-1 -> 3.5.1-1+deb13u1",
                "security",
            ])
            .row(["tzdata (all)", "2025a -> 2025b", ""]);
        expected
            .section("Added")
            .row(["vim 2:9.1 (amd64)", "gw, nas"])
            .section("For other images")
            .row(["vim 2:9.0 (amd64)", "nas"]);
        assert_eq!(said(path, &changes), expected);
    }

    #[test]
    fn a_section_unchanged_is_said_as_before_and_an_atomos_no_longer_held_as_none() {
        let path = Path::new("atomos.project.lock");
        // A lock list that holds no atomos after one that did: said so,
        // never as an atomos of no commit.
        let unheld = said(
            path,
            &Changes {
                atomos: Some(Rebuilt::Unheld),
                ..Changes::default()
            },
        );
        assert!(
            format!("{unheld:?}").contains("none held now"),
            "{unheld:?}"
        );
        let quiet = Changes {
            removed: vec![vim("2:9.1", &["gw"])],
            ..Changes::default()
        };
        let mut expected = Summary::new("Lock list atomos.project.lock");
        expected
            .row(["Configuration", "as before"])
            .row(["Keys", "as before"])
            .row(["Vault", "as before"])
            .row(["atomos", "as before"])
            .row(["Archive", "as before"])
            .row([
                "Packages",
                "0 upgraded, 0 added, 1 removed, 0 for other images",
            ])
            .row(["Security", "no change comes from the security archive"])
            .section("Removed")
            .row(["vim 2:9.1 (amd64)", "gw"]);
        assert_eq!(said(path, &quiet), expected);
        let mut moved_alone = Summary::new("Lock list atomos.project.lock");
        moved_alone
            .row(["Configuration", "as before"])
            .row(["Keys", "as before"])
            .row(["Vault", "as before"])
            .row(["atomos", "as before"])
            .row(["Archive", "as before"])
            .row([
                "Packages",
                "0 upgraded, 0 added, 0 removed, 1 for other images",
            ])
            .row(["Security", "no change comes from the security archive"])
            .section("For other images")
            .row(["vim 2:9.1 (amd64)", "gw"]);
        assert_eq!(
            said(
                path,
                &Changes {
                    moved_between_images: vec![vim("2:9.1", &["gw"])],
                    ..Changes::default()
                }
            ),
            moved_alone
        );
    }

    #[test]
    fn every_machine_is_built_on_the_lock_list_the_one_before_it_left() {
        let temporary = directory();
        let places = [machine(temporary.path()), machine(temporary.path())];
        let mut seen = Vec::new();
        let left = raised(&places, |_, lock| {
            seen.push(lock.packages().len());
            let mut left = lock.clone();
            let image = format!("machine{}", seen.len());
            left.pin(&image, vec![vim("2:9.1", &[])]);
            Ok(left)
        })
        .expect("raised");
        assert_eq!(seen, [0, 1], "the first on none, the second on the first's");
        assert_eq!(
            left.packages()[0].images,
            BTreeSet::from(["machine1".to_owned(), "machine2".to_owned()])
        );
        let failed = raised(&places, |_, _| {
            anyhow::bail!("the archive could not be asked")
        });
        assert_eq!(
            failed.map_err(|error| error.to_string()),
            Err("the archive could not be asked".to_owned())
        );
    }

    #[test]
    fn a_lock_list_raised_is_written_and_one_that_did_not_change_exits_apart() {
        let temporary = directory();
        let path = temporary.path().join("atomos.project.lock");
        let output = Output::new(false);
        // Nothing changed: nothing written, and the exit says so.
        assert_eq!(
            concluded(&path, (None, &pinned_vim()), pinned_vim(), &output).expect("concluded"),
            ExitCode::from(UNCHANGED)
        );
        assert!(!path.exists());
        // Raised: written, and a success.
        let mut raised = pinned_vim();
        raised.pin("gw", vec![vim("2:9.2", &[])]);
        assert_eq!(
            concluded(&path, (None, &pinned_vim()), raised.clone(), &output).expect("concluded"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            read_from(&path, Whose::Project).expect("read"),
            Some(raised.clone())
        );
        // Nowhere to write it.
        let nowhere = temporary.path().join("missing/atomos.project.lock");
        assert!(concluded(&nowhere, (None, &pinned_vim()), raised.clone(), &output).is_err());
        // Raised from a list another raise wrote meanwhile: refused.
        assert!(concluded(&path, (None, &pinned_vim()), pinned_vim(), &output).is_ok());
        let mut higher = raised.clone();
        higher.pin("gw", vec![vim("2:9.3", &[])]);
        assert!(concluded(&path, (None, &pinned_vim()), higher, &output).is_err());
        assert_eq!(
            read_from(&path, Whose::Project).expect("read"),
            Some(raised)
        );
    }

    #[test]
    fn a_build_that_keeps_the_lock_list_writes_it_back_as_a_step_of_its_route() {
        let temporary = directory();
        let path = temporary.path().join("atomos.project.lock");
        let output = Output::new(false);
        let route = output.route("Build");
        let taking = Taking {
            at: path.clone(),
            written_to: Some(path.clone()),
            lock: pinned_vim(),
            mode: Mode::Kept,
            whose: Whose::Project,
        };
        write(&path, None, &pinned_vim()).expect("as the build began");
        let held = Taking {
            written_to: None,
            ..taking.clone()
        };
        // None for a build that writes none back.
        assert_eq!(planned(&route, None), None);
        assert_eq!(planned(&route, Some(&held)), None);
        let step = planned(&route, Some(&taking)).expect("a step");
        assert_eq!((step.0, step.1), (&taking, path.as_path()));
        route.plan();
        // A newer vim: written, and said.
        let mut left = pinned_vim();
        left.pin("gw", vec![vim("2:9.2", &[])]);
        let summary = updated(&route, Some(step), ("gw", Some(&left)))
            .expect("updated")
            .expect("said");
        assert_eq!(summary, said(&path, &pinned_vim().changes(&left)));
        assert_eq!(read_from(&path, Whose::Project).expect("read"), Some(left));
        assert_eq!(updated(&route, None, ("gw", None)).expect("nothing"), None);
        // Taken by `atomos build`: with --locked held, else kept.
        assert!(matches!(Taken::of(true), Taken::Held));
        assert!(matches!(Taken::of(false), Taken::Kept));
    }

    /// `atomos lock --update` of the project in `at`, its cache in `cache`
    /// under it, and nothing else asked.
    fn updating(at: &Path, cache: &str) -> Pins {
        Pins::Update {
            config: Some(at.to_path_buf()),
            programs: crate::command_line::arguments::Programs::default(),
            cache: Some(at.join(cache)),
            cache_size: None,
            from_record: None,
            keys: None,
        }
    }

    /// The office, one machine `gw`, at `at`.
    fn an_office(at: &Path) {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: gw\n    instances: one\n",
        )
        .expect("a project");
        std::fs::write(
            at.join("gw.atomos.yaml"),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
    }

    /// What a build that left `lock` made, and nothing else.
    fn made(lock: Option<Lock>) -> crate::build::Made {
        crate::build::Made {
            measured: crate::testing::measuring::Measured::default(),
            uki: std::path::PathBuf::new(),
            warnings: Vec::new(),
            files: crate::sarif::Files::default(),
            vault: None,
            class: None,
            lock,
            record: std::path::PathBuf::new(),
            cached: std::collections::BTreeSet::new(),
            sources: Vec::new(),
        }
    }

    #[test]
    fn the_keys_and_the_vault_are_locked_by_what_is_never_secret() {
        // Technique: the digest made again from the public halves alone,
        // as the signer beside a build answers them. Oracle: the
        // coordinator's ruling on the review of 2026-12-24, finding 1 -- the
        // keys digested by their public halves only, the vault as the
        // encrypted file; a rotated secret moves the vault's.
        use atomos_cryptography::digest::Framed;
        let signer = || {
            atomos_engine::signing::Signing::new(
                atomos_build_signer::Keys::of_a_test_run()
                    .expect("keys of the run's own")
                    .on_a_thread()
                    .expect("a thread of its own"),
            )
        };
        let signing = signer();
        let pairs = [("ssh-admin", "ssh-ed25519 AAAA admin")];
        let taken = super::keys(&signing, pairs).expect("digested");
        let mut public = Framed::new("atomos signing keys");
        public
            .field(signing.db().expect("its certificate").certificate())
            .field(signing.policy().expect("its public half").pem())
            .field(signing.ready_policy().expect("its public half").pem())
            .field(b"ssh-admin")
            .field(b"ssh-ed25519 AAAA admin");
        assert_eq!(taken, public.finish(), "the public halves and nothing else");
        // Another signer's keys are another digest.
        assert_ne!(super::keys(&signer(), pairs).expect("digested"), taken);
        let rotated = [("ssh-admin", "ssh-ed25519 BBBB admin")];
        assert_ne!(super::keys(&signing, rotated).expect("digested"), taken);
        assert_ne!(super::keys(&signing, []).expect("digested"), taken);
        // The vault by its encrypted text: sealed again, another.
        let sealed = super::vault("age-encryption.org/v1\n-> X25519 one\n");
        let mut text = Framed::new("atomos vault");
        text.field(b"age-encryption.org/v1\n-> X25519 one\n");
        assert_eq!(sealed, text.finish());
        assert_ne!(
            super::vault("age-encryption.org/v1\n-> X25519 two\n"),
            sealed
        );
    }

    /// Verifies: REQ-UPDATE-194. Technique: scenario -- a project of `gw`
    /// and `nas`, `nas` filling a variable by a command that says another
    /// value each time it runs: read again, then a line of `nas`'s file
    /// changed. Oracle: the coordinator's ruling on the review of
    /// 2026-12-27, finding 1 -- an image's configuration moves with what
    /// its machine reads, a command's value only where it reads it, and
    /// with no line of another machine's file.
    #[test]
    fn a_machine_s_configuration_moves_with_what_it_reads_and_with_no_other_machine_s_line() {
        let temporary = directory();
        let at = std::fs::canonicalize(temporary.path()).expect("there");
        let runs = at.join("runs");
        std::fs::create_dir(&runs).expect("a directory for the runs");
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: \
             2\nmachines:\n  - name: gw\n    instances: one\n  - name: nas\n    instances: \
             one\nretention:\n  security_evidence: 90d\norganisation: \
             Example Studio\ntitle: Two machines\nlanguage: en\n",
        )
        .expect("a project");
        let chosen = "target: installation\nlocale: C.UTF-8\nsleep: allowed\n";
        std::fs::write(at.join("gw.atomos.yaml"), format!("{chosen}keyboard: us\n")).expect("gw");
        let nas = |keyboard: &str| {
            std::fs::write(
                at.join("nas.atomos.yaml"),
                format!(
                    "variables:\n  - name: drawn\n    command: [/usr/bin/mktemp, -p, {}]\n\
                     description: \"made ${{drawn}}\"\n{chosen}keyboard: {keyboard}\n",
                    runs.display()
                ),
            )
            .expect("nas");
        };
        nas("us");
        let project = at.join("atomos.project.yaml");
        let registry = atomos_modules::registry().expect("the registry");
        let sources = crate::program::sources_beside(&project);
        let digest = |name: &str| {
            let config = crate::reading::resolution(&project)
                .and_then(|project| Ok(project.machine(name)?.machine.config))
                .expect("assembled");
            let proofs = atomos_modulekit::proofs::Kept::new();
            let prepared = atomos_engine::build::prepare(
                &atomos_modulekit::module::Asking::new(&config, &proofs),
                &registry,
                &sources,
                atomos_engine::material::Material::default(),
                None,
                atomos_oci::fetch::Fetcher::alone(
                    atomos_cryptography::tls::revocation::Checked::Not(
                        atomos_cryptography::tls::revocation::Unchecked::TestAuthority,
                    ),
                ),
            )
            .expect("prepared");
            super::configuration(&config, &prepared).expect("digested")
        };
        let gw = digest("gw");
        let drawn = digest("nas");
        // Read again: nas's command says another value, which nas reads.
        assert_eq!(digest("gw"), gw, "gw reads no value of nas's");
        assert_ne!(digest("nas"), drawn, "nas reads its own");
        // A line of nas's own: gw as it was.
        nas("de");
        assert_eq!(digest("gw"), gw, "a line gw does not read");
    }

    #[test]
    fn a_raise_builds_every_machine_and_writes_what_they_left() {
        let temporary = directory();
        let at = temporary.path();
        an_office(at);
        let update = updating(at, "cache");
        let output = Output::new(false);
        let seen = std::cell::RefCell::new(Vec::new());
        let leaving = |left: Option<Lock>| {
            let seen = &seen;
            move |place: &Place,
                  (asked, command): (&crate::program::Where<'_>, &crate::cache::Commanding),
                  inputs: crate::program::Inputs<'_>,
                  _: &crate::vault::Asking| {
                seen.borrow_mut().push((
                    place.file().to_path_buf(),
                    asked.output.cloned(),
                    matches!(inputs.lock, Taken::Raising(lock) if *lock == Lock::default()),
                    asked.keys.cloned(),
                ));
                // Each machine built under the raise's one lease, which names
                // the project (`project ` and "office" in hexadecimal), taken
                // as its build opens the cache.
                let opened = crate::cache::Caching::opened(
                    command,
                    false,
                    &command.root().join("gw.manifest.json"),
                )
                .expect("opened");
                let leases = std::fs::read_dir(command.root().join(atomos_cache::lease::DIRECTORY))
                    .expect("the cache's leases")
                    .map(|entry| std::fs::read_to_string(entry.expect("a lease").path()))
                    .collect::<std::io::Result<Vec<String>>>()
                    .expect("read");
                assert!(
                    leases.iter().any(|lease| lease == "project 6f6666696365\n"),
                    "{leases:?}"
                );
                drop(opened.used());
                Ok(made(left.clone()))
            }
        };
        // What the machine left: written, a success; again, nothing changed.
        let code = raise(&update, true, &output, leaving(Some(pinned_vim()))).expect("raised");
        assert_eq!(code, ExitCode::SUCCESS);
        let path = at.join("atomos.project.lock");
        assert_eq!(
            read_from(&path, Whose::Project).expect("read"),
            Some(pinned_vim())
        );
        let code = raise(&update, true, &output, leaving(Some(pinned_vim()))).expect("raised");
        assert_eq!(code, ExitCode::from(UNCHANGED));
        // The keys asked for, as `atomos build --keys` takes them: each
        // machine built with them, so that the lock list's keys are those a
        // build with the same `--keys` takes.
        let mut keyed = updating(at, "cache");
        let Pins::Update { keys, .. } = &mut keyed;
        *keys = Some(at.join("kept-keys"));
        let code = raise(&keyed, true, &output, leaving(Some(pinned_vim()))).expect("raised");
        assert_eq!(code, ExitCode::from(UNCHANGED));
        assert_eq!(
            seen.borrow().last().map(|built| built.3.clone()),
            Some(Some(at.join("kept-keys")))
        );
        // A cache its directory cannot be made in.
        std::fs::write(at.join("file"), "").expect("a file");
        let blocked = updating(at, "file");
        let refused = format!(
            "{:#}",
            raise(&blocked, true, &output, leaving(None)).expect_err("no directory")
        );
        assert!(refused.starts_with("creating "), "{refused}");
        // Under the project's own directory of the cache's images, the one
        // the project's path names.
        let project =
            images_of(&at.join("cache"), &at.join("atomos.project.yaml"), &[]).expect("made");
        assert!(
            project.starts_with(at.join("cache/lock")),
            "{}",
            project.display()
        );
        assert_eq!(
            seen.borrow()[0],
            (
                at.join("gw.atomos.yaml"),
                Some(project.join("gw.atomos.yaml/image")),
                true,
                None
            ),
            "built into the cache, on an empty lock list"
        );
    }

    #[test]
    fn a_raise_that_fails_collects_as_it_ends_and_says_its_own_error() {
        // Technique: error guessing -- a machine's build that fails once it
        // opened the cache. Oracle: decision 0091 as amended 2026-12-22,
        // point 1: the command collects when it ends, whether its builds went
        // through or not, and the collection never hides its own error.
        let temporary = directory();
        let at = temporary.path();
        an_office(at);
        let output = Output::new(false);
        let failing = |_: &Place,
                       (_, command): (&crate::program::Where<'_>, &crate::cache::Commanding),
                       _: crate::program::Inputs<'_>,
                       _: &crate::vault::Asking| {
            let opened = crate::cache::Caching::opened(
                command,
                false,
                &command.root().join("gw.manifest.json"),
            )
            .expect("opened");
            drop(opened.used());
            Ok(made(None))
        };
        // Something nobody uses, from long ago, in the cache.
        atomos_cache::Store::open(at.join("cache/steps"))
            .expect("a store")
            .put("aabbcc", b"a step's result")
            .expect("kept");
        let unused = at.join("cache/steps/aa/bbcc");
        std::fs::File::options()
            .write(true)
            .open(&unused)
            .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
            .expect("aged");
        let refused = raise(&updating(at, "cache"), true, &output, failing)
            .expect_err("none left")
            .to_string();
        assert!(
            refused.starts_with("the build of ")
                && refused.ends_with("gw.atomos.yaml left no lock list"),
            "{refused}"
        );
        assert!(!unused.exists(), "collected as the failed raise ended");
    }

    /// Verifies: REQ-CONFIG-724. Technique: partition over the roots of a
    /// cache -- none, one of the project held by a name, one of another
    /// project's record, the project's record. Oracle: D-20261230-0800 --
    /// a raise takes the project's newest finished record: a root held by
    /// a name is no record, and another project's is not its.
    #[test]
    fn the_project_s_record_is_found_among_the_roots_and_nothing_else_is() {
        use atomos_cache::roots::{Anchor, Identity, Project, Registration, Root, Roots};
        let temporary = directory();
        let at = temporary.path();
        let project = at.join("atomos.project.yaml");
        std::fs::write(&project, "name: office\n").expect("a project");
        let other = at.join("other.yaml");
        std::fs::write(&other, "name: other\n").expect("another project");
        let root = at.join("cache");
        let rooted = |anchor: Anchor, of: &Path| {
            let identity = match &anchor {
                Anchor::File(path) => Some(Identity::of(path).expect("read")),
                Anchor::Named(_) => None,
            };
            Roots::of(&root)
                .register(
                    &Root {
                        anchor,
                        identity,
                        project: Some(Project {
                            file: std::fs::canonicalize(of).expect("there"),
                            name: "office".to_owned(),
                        }),
                        references: BTreeSet::new(),
                    },
                    Registration::Replacing,
                )
                .expect("registered");
        };
        assert!(
            super::newest_record(&root, &project)
                .expect("none")
                .is_none()
        );
        rooted(Anchor::Named("scan".to_owned()), &project);
        let theirs = at.join("theirs.manifest.json");
        std::fs::write(&theirs, "{}").expect("written");
        rooted(Anchor::File(theirs), &other);
        assert!(
            super::newest_record(&root, &project)
                .expect("none")
                .is_none(),
            "a name and another project's record are none of the project's records"
        );
        let ours = at.join("gw.manifest.json");
        std::fs::write(&ours, "{}").expect("written");
        rooted(Anchor::File(ours.clone()), &project);
        let refused = super::newest_record(&root, &project).expect_err("no record of a build");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("gw.manifest.json"),
            "the record that does not read, named: {said}"
        );
    }
}
