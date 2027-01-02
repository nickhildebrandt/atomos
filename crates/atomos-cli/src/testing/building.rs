// SPDX-License-Identifier: Apache-2.0

//! The prober and what a run boots: the prober built into the cache, under a
//! lock two tests on one cache share; the image fitted for a test; the disk
//! a machine starts from -- around a UKI, or over a disk image -- and the
//! run's own directory.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_cache::lease::Lease;
use atomos_cache::roots::{Anchor, Registration};
use atomos_cache::usage::Reference;
use atomos_error::{Context as _, Error};
use atomos_modulekit::proofs::Kept;
use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, Name, moved, replace};
use atomos_test_image::fitting::StandIns;

use super::enrolling::Enrolled;
use super::fixtures::Daemon;
use super::{Asked, PROBER};
use crate::build::Afterwards;
use crate::program::{Wanted, Where};

/// The logical sector of every disk a test lays out itself -- around a UKI,
/// a pool's stand-in -- and that QEMU presents it in: 512 bytes, as QEMU
/// presents a disk unless it is told otherwise (decision 0133). A disk
/// image handed to a test is presented in the sectors its table is laid out
/// in ([`laid_in`]).
pub(super) const SECTOR: atomos_image::sector::Size = atomos_image::sector::Size::Bytes512;

/// The prober as a test starts it ([`prober`]): a machine of its own keys,
/// started as any machine of a project is.
pub(super) struct Prober {
    /// The system its build wrote beside its UKI, for slot A of the disk it
    /// is started from: laid out around its test image as a virtual
    /// machine's disk is (decision 0141).
    pub(super) system: atomos_image::disk::OwnedSystem,
    /// The UKI of the image made from it for a test, signed with the run's
    /// key its firmware trusts: what its disk is started with in place of
    /// the one it ships.
    pub(super) uki: Vec<u8>,
    /// The firmware it starts in: one that trusts its own db key, which
    /// signed its systemd-boot, and the run's key.
    pub(super) enrolled: Enrolled,
}

impl Prober {
    /// The disk it is started from, in `at`: its test image's UKI with its
    /// system in slot A, laid out around them as a virtual machine's disk of
    /// no pools is (decision 0141), started by its systemd-boot.
    ///
    /// # Errors
    ///
    /// What writing the disk said.
    pub(super) fn disk(&self, at: &Path) -> Result<PathBuf, Error> {
        around(
            at,
            "prober",
            &self.uki,
            (&[], self.system.in_its_slot()),
            &[],
        )
    }
}

/// The stand-ins for atomos Setup of a machine that needs none: the
/// prober's, whose vault no TPM opens and which takes no update.
const ALONE: StandIns<'static> = (None, None);

/// The prober, built from [`PROBER`] into `prober/` under the cache: quick
/// once its steps are kept, like any build. Its system, and the UKI of the
/// image made from it for a test, which it is started from: the daemon that
/// asks is laid over it as over any image tested.
pub(super) fn prober(
    root: &Path,
    asked: &Asked<'_>,
    testd: &[u8],
    output: &Output,
) -> Result<Prober, Error> {
    let at = root.join("prober");
    std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
    // Held until the prober's test image is made from its UKI.
    let _taken = taken(&at.join("prober.lock"), || {
        output.note("another test is building the prober on this cache; waiting for it");
    })?;
    let config = prober_configuration(&at);
    let lock = crate::lock::kept_beside(&config);
    let named = at.join("prober");
    let cache = own_cache(root, &at)?;
    let keys = own_keys(&config)?;
    let building = prober_where(&asked.building, &named, &cache, &keys);
    let made = prober_made(
        (root, &at),
        (&config, &lock, &building),
        (output, asked.asking, asked.proofs),
        crate::build::build,
    )?;
    shared_with(root, &made.record, &made.cached)?;
    let (shipped, system) = crate::slot::read(&made.uki)?;
    // The prober's own tests place no file.
    let fitted = fitted_for_a_test(root, (&made.uki, &shipped), Daemon::of(testd, &[]), ALONE)?;
    under_its_own(system, &fitted, &keys)
}

/// The prober's one build, by `build`, of its configuration `config` with
/// its own lock list `lock`, as `building` says: first the configuration
/// and the lock list as what this atomos builds the prober from asks
/// ([`BuiltFrom::lock_taken`]). It holds the test's cache
/// `root` too, under the record it writes beside `at`: its own cache links
/// this one's downloads, which only this cache's collection takes. And it is
/// a command of its own on its own cache, collected once it is done -- said
/// nowhere, as the build is not ([`crate::cache::Commanding`]).
///
/// # Errors
///
/// Where either cache cannot be opened, and what the build said, as
/// building the prober.
fn prober_made<B>(
    (root, at): (&Path, &Path),
    (config, lock, building): (&Path, &Path, &Where<'_>),
    (output, asking, proofs): (&Output, &crate::vault::Asking, &Kept),
    build: B,
) -> Result<crate::build::Made, Error>
where
    B: FnOnce(
        crate::assignment::Assigned<'_>,
        (&Where<'_>, &crate::cache::Commanding),
        crate::program::Inputs<'_>,
        Wanted,
        (&Output, &crate::vault::Asking, &Kept),
        (Afterwards, Option<&atomos_engine::actions::Seat<'_>>),
    ) -> Result<crate::build::Made, Error>,
{
    let registry = atomos_modules::registry().context("building the module registry")?;
    BuiltFrom::of(config, &registry).lock_taken(lock)?;
    let _held = Lease::taken(
        root,
        Some(&Anchor::File(at.join("prober.manifest.json"))),
        None,
    )
    .context("opening the cache")?;
    let place = crate::reading::Place::File(config.to_owned());
    let held = (std::slice::from_ref(&place), building.cache_size);
    crate::cache::Commanding::holding(building.cache, held, None, |command| {
        let inputs = prober_inputs(lock);
        let asked = (output, asking, proofs);
        // The prober is no machine of the project: no settings bind it.
        build(
            crate::assignment::Assigned::unbound(&place),
            (building, command),
            inputs,
            Wanted::WhatShips,
            asked,
            (Afterwards::Untold, None),
        )
    })
    .context("building the prober")
}

/// What the prober is built from besides its configuration: its own lock
/// list, `lock`, beside its configuration in the cache -- taken as a
/// project's is by default, so that the first build resolves what it
/// installs once and every build after takes the same archive's state and
/// packages (the owner's rule of 2026-12-09: a build is reproducible from a
/// lock list). A publication of Debian's leaves its steps in the cache and
/// a test's inputs what they were; nothing of it is fetched again but what
/// the lock list names.
fn prober_inputs(lock: &Path) -> crate::program::Inputs<'_> {
    crate::program::Inputs {
        fresh: false,
        record: None,
        lock: crate::lock::Taken::Own(lock),
        // atomos's own configuration, which names no command.
        commands: crate::reading::NOT_RUNNING,
    }
}

/// What the prober in a cache was built from, as its lock list depends on
/// it: its configuration, [`PROBER`], and what the modules of this atomos
/// ask of the archive ([`atomos_engine::upstream::asked_of`]) -- the
/// release files, their counted indexes and the keys its lock list's state
/// was resolved for. Kept as a digest beside the configuration,
/// `prober.inputs`: the key the prober's lock list is taken under.
struct BuiltFrom {
    /// The prober's configuration in the cache.
    config: PathBuf,
    /// Where the digest is kept, beside it.
    at: PathBuf,
    /// The digest of what this atomos builds the prober from, in hex.
    digest: String,
}

impl BuiltFrom {
    /// What this atomos builds the prober whose configuration is kept at
    /// `config` from, with the modules of `registry`.
    fn of(config: &Path, registry: &atomos_modulekit::registry::Registry) -> Self {
        let asked = atomos_engine::upstream::asked_of(registry);
        Self {
            config: config.to_owned(),
            at: config.with_file_name("prober.inputs"),
            digest: atomos_hexadecimal::encode(atomos_cryptography::digest::framed(
                "atomos prober built from",
                &[PROBER.as_bytes(), &asked],
            )),
        }
    }

    /// Whether the prober kept in the cache was built from the same: a
    /// configuration that is [`PROBER`] still, and the same digest.
    fn kept(&self) -> bool {
        std::fs::read_to_string(&self.config).is_ok_and(|config| config == PROBER)
            && std::fs::read_to_string(&self.at).is_ok_and(|kept| kept == self.digest)
    }

    /// The prober's lock list `lock` as its next build takes it: kept where
    /// the prober in the cache was built from the same, else taken away for
    /// [`another_prober`].
    ///
    /// # Errors
    ///
    /// Those of [`another_prober`].
    fn lock_taken(&self, lock: &Path) -> Result<(), Error> {
        if self.kept() {
            return Ok(());
        }
        another_prober(lock, self)
    }
}

/// Another prober than the one built here before -- another configuration,
/// or modules that ask another archive ([`BuiltFrom`]): its lock list,
/// `lock`, taken away, so that the next build resolves what this one
/// installs against the archive as it is then, then its configuration
/// written, and last what it is built from -- in that order, so that a run
/// stopped between any two finds the prober still another and takes the
/// lock list away again. The lock list is raised so, by an atomos that
/// brings another prober or modules that ask another archive, or by its
/// being removed -- never by the moment a test runs at, and never by a
/// refusal of the lock list it was built from.
///
/// # Errors
///
/// Where any cannot be taken away or written, naming it.
fn another_prober(lock: &Path, inputs: &BuiltFrom) -> Result<(), Error> {
    match std::fs::remove_file(lock) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).with_context(|| format!("taking away {}", lock.display()));
        }
        _ => {}
    }
    let written = |path: &Path, text: &str| {
        replace(
            path,
            Attributes::mode(0o644),
            Existing::Replaced,
            |mut new| new.write_all(text.as_bytes()),
        )
    };
    written(&inputs.config, PROBER).with_context(|| {
        format!(
            "writing the prober's configuration to {}",
            inputs.config.display()
        )
    })?;
    written(&inputs.at, &inputs.digest).with_context(|| {
        format!(
            "writing what the prober is built from to {}",
            inputs.at.display()
        )
    })
}

/// The prober whose system is `system`, started from its test image
/// `fitted` signed by a key of the run's own, on firmware that enrolls that
/// key's certificate beside the db certificate of its own `keys` -- as any
/// machine whose keys are named is tested (`super::enrolling`) -- that key
/// held by the signer of the run it starts
/// ([`super::enrolling::the_run_s_signer`]).
fn under_its_own(
    system: atomos_image::disk::OwnedSystem,
    fitted: &[u8],
    keys: &Path,
) -> Result<Prober, Error> {
    under_its_own_by(system, fitted, keys, super::enrolling::the_run_s_signer()?)
}

/// [`under_its_own`], the run's key held by `signing`.
fn under_its_own_by(
    system: atomos_image::disk::OwnedSystem,
    fitted: &[u8],
    keys: &Path,
    signing: atomos_engine::signing::Signing,
) -> Result<Prober, Error> {
    let enrolled = super::enrolling::enrolled(Some(keys), "the prober", signing)?;
    Ok(Prober {
        system,
        uki: enrolled.signed(fitted)?,
        enrolled,
    })
}

/// What the prober is built with: written to `named`, kept in its own
/// `cache` and signed with its own `keys` -- of what the test was given,
/// only where atomos's programs are, of which its configuration asks for
/// the init and the time service every image carries, and how much the
/// cache may keep. Never the project's keys, nor its settings, nor are its
/// findings the command's: the prober is no machine of the project
/// ([`own_keys`]).
fn prober_where<'a>(
    building: &Where<'a>,
    named: &'a PathBuf,
    cache: &'a PathBuf,
    keys: &'a PathBuf,
) -> Where<'a> {
    Where {
        output: Some(named),
        programs: building.programs,
        cache: Some(cache),
        cache_size: building.cache_size,
        keys: Some(keys),
        findings: None,
    }
}

/// The prober's own cache, in its directory `at` beside the test's cache
/// `root`: its steps are never the machine's -- a machine built from nothing
/// still finds the prober built, and tests that share the prober's directory
/// share its build. The downloads are the test's cache's, linked in by where
/// they really are: blobs and recipes' sources checked against their
/// digests and packages against the signed index, whoever fetched them.
/// Taken under the prober's lock.
fn own_cache(root: &Path, at: &Path) -> Result<PathBuf, Error> {
    let cache = at.join("cache");
    std::fs::create_dir_all(&cache).with_context(|| format!("creating {}", cache.display()))?;
    for shared in ["blobs", "sources", "packages"] {
        let theirs = root.join(shared);
        std::fs::create_dir_all(&theirs)
            .with_context(|| format!("creating {}", theirs.display()))?;
        let theirs = std::fs::canonicalize(&theirs)
            .with_context(|| format!("finding where {} is", theirs.display()))?;
        let ours = cache.join(shared);
        // Linked again where it leads anywhere else -- a cache that is gone,
        // or another one sharing the prober: under the lock, so one at a
        // time.
        match std::fs::read_link(&ours) {
            Ok(leads) if leads == theirs => {}
            Ok(_) => {
                std::fs::remove_file(&ours)
                    .with_context(|| format!("removing {}", ours.display()))?;
                std::os::unix::fs::symlink(&theirs, &ours).with_context(|| {
                    format!("linking {} to {}", ours.display(), theirs.display())
                })?;
            }
            Err(_) => std::os::unix::fs::symlink(&theirs, &ours)
                .with_context(|| format!("linking {} to {}", ours.display(), theirs.display()))?,
        }
    }
    Ok(cache)
}

/// The keys the prober `config` is built with, beside it in the cache
/// ([`keys_beside`]): every build signs with a db key and two PCR policy
/// keys (Q-405, decisions 0063 and 0065), and these are the prober's own,
/// made the first time and kept with its build -- never the project's. The prober is no machine of
/// the project: what the test boots of it is signed again with the run's
/// own key ([`super::enrolling`]), and a test instrument signed with the
/// project's db key would start on every machine that trusts it. Made
/// under the prober's lock, all four in a directory of their own beside
/// and that renamed into place: a test stopped while making them leaves no
/// half of a set where the build reads one.
///
/// # Errors
///
/// A directory of keys somebody else could write to, a set that is not
/// whole -- named, with the directory to remove, as nothing else holds
/// these keys -- or one that cannot be made.
fn own_keys(config: &Path) -> Result<PathBuf, Error> {
    let keys = keys_beside(config);
    if std::fs::symlink_metadata(&keys).is_err() {
        made_whole(&keys)?;
    }
    crate::material::given(&keys, &[])
        .with_context(|| format!("reading the prober's keys in {}", keys.display()))?;
    let missing: Vec<&str> = prober_keys()
        .into_iter()
        .filter(|file| std::fs::symlink_metadata(keys.join(file)).is_err())
        .collect();
    if !missing.is_empty() {
        return Err(Error::message(format!(
            "{} holds no {}: not the set of keys the prober is built with. They are its own \
             and trusted by nothing else: remove {} and the next test makes them again",
            keys.display(),
            missing.join(" and no "),
            keys.display()
        )));
    }
    Ok(keys)
}

/// The files of the prober's set of keys, in the order [`made_whole`]
/// makes them: the db key and its certificate
/// ([`crate::material::secure_boot_made`]), then every PCR policy key of
/// [`crate::material::PCR_POLICY_KEYS`], the list
/// [`crate::material::pcr_policy_keys_made`] walks.
fn prober_keys() -> Vec<&'static str> {
    [
        crate::material::SECURE_BOOT_KEY,
        crate::material::SECURE_BOOT_CERTIFICATE,
    ]
    .into_iter()
    .chain(crate::material::PCR_POLICY_KEYS)
    .collect()
}

/// The revision of the form the prober's keys are made in: raised where a
/// key of the set is made in another form under the same name, as a set
/// of another file is named apart already.
const PROBER_KEYS_FORM: u32 = 1;

/// The prober's configuration in its directory `at`, named for the set of
/// keys its build signs with and their form ([`crate::program::named_for`]):
/// the keys lie beside it ([`keys_beside`]), so a cache an older tree made of
/// another set -- three keys before the `ready` phase's PCR policy key came
/// -- lies under another name and is never met, and the build, which reads
/// the db key from beside the configuration it builds
/// ([`crate::reading::Place::shared_keys`]), reads the set [`own_keys`]
/// made.
fn prober_configuration(at: &Path) -> PathBuf {
    let mut named = crate::program::named_for(&at.join("prober"), &prober_keys(), PROBER_KEYS_FORM)
        .into_os_string();
    named.push(".atomos.yaml");
    PathBuf::from(named)
}

/// Where the prober `config`'s keys are kept: beside it, where every build
/// of a configuration keeps its material ([`crate::material::beside`]) --
/// the one place the build and [`own_keys`] both come to.
fn keys_beside(config: &Path) -> PathBuf {
    crate::material::beside(config)
}

/// The prober's keys made into a directory beside `keys` and renamed to
/// it once all four are written: a rename puts the whole set in place or
/// none of it. What a test stopped making before is taken away first --
/// under the prober's lock, nobody else is making it.
fn made_whole(keys: &Path) -> Result<(), Error> {
    let mut making = keys.as_os_str().to_owned();
    making.push(".partial");
    let making = PathBuf::from(making);
    if std::fs::symlink_metadata(&making).is_ok() {
        std::fs::remove_dir_all(&making)
            .with_context(|| format!("removing {}, keys half made", making.display()))?;
    }
    crate::material::secure_boot_made(&making, "test prober")
        .and_then(|_| crate::material::pcr_policy_keys_made(&making))
        .with_context(|| format!("making the prober's keys in {}", making.display()))?;
    // A directory moved, as rename(2) moves one: over an empty directory,
    // never over a set of keys.
    moved(Name::path(&making), Name::path(&keys), Existing::Replaced)
        .with_context(|| format!("putting the prober's keys in place at {}", keys.display()))
}

/// The lock at `path`, taken: two tests on one cache build the prober into the
/// same files, and each would put the other's half-written disk in place.
/// `waiting` is called once when another test has it, which this one waits
/// for -- as long as its build takes, and not silently.
fn taken(
    path: &Path,
    waiting: impl FnOnce(),
) -> Result<atomos_syscall_process::locked::Locked, Error> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    match atomos_syscall_process::locked::Locked::try_exclusive(file) {
        Ok(held) => Ok(held),
        Err(atomos_syscall_process::locked::Untaken::Held(file)) => {
            waiting();
            atomos_syscall_process::locked::Locked::exclusive(file)
                .with_context(|| format!("waiting for {}", path.display()))
        }
        Err(atomos_syscall_process::locked::Untaken::Failed(error)) => {
            Err(error).with_context(|| format!("locking {}", path.display()))
        }
    }
}

/// How long the files of a failed run are kept at most: two weeks, long
/// enough to come back to after a holiday; shorter where the same test
/// passes first ([`passed`]).
const KEPT_FOR: std::time::Duration = std::time::Duration::from_hours(14 * 24);

/// The file in a run's directory that says what it tests, locked for as
/// long as the run is under way.
const SUBJECT: &str = "subject";

/// The subjects of the runs this process holds: locked until it ends.
static HELD: std::sync::Mutex<Vec<atomos_syscall_process::locked::Locked>> =
    std::sync::Mutex::new(Vec::new());

/// A directory for this run's files -- the firmware's variables, the serial
/// logs, the wires -- that only this user can open: a wire is a socket, and
/// whoever can open it is on the network. It says the `subject` it tests,
/// held locked for as long as this process lives: kept when the run fails,
/// until the same subject next passes or two weeks have passed
/// ([`expired`]).
pub(super) fn workspace(root: &Path, subject: &Path) -> Result<PathBuf, Error> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::DirBuilderExt as _;
    // One a run, and a command that makes several -- a project's, a build
    // for each machine and a test for each -- a number after the first.
    static MADE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let runs = root.join("test");
    std::fs::create_dir_all(&runs).with_context(|| format!("creating {}", runs.display()))?;
    // Ordering: Relaxed -- a sequence that makes names unique; the read-modify-write alone
    // yields distinct values, and no other data is published through it.
    let run = match MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
        0 => runs.join(std::process::id().to_string()),
        later => runs.join(format!("{}-{later}", std::process::id())),
    };
    // A run of this number before, which ended without cleaning up: its files
    // are this user's, and no run is using them.
    if run.exists() {
        atomos_removal::taken_away(&run)
            .with_context(|| format!("removing {}, left by an earlier run", run.display()))?;
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&run)
        .with_context(|| format!("creating {}", run.display()))?;
    let subject = std::path::absolute(subject).unwrap_or_else(|_| subject.to_owned());
    let said = run.join(SUBJECT);
    let held = std::fs::File::create(&said)
        .and_then(atomos_syscall_process::locked::Locked::exclusive)
        .and_then(|held| {
            std::io::Write::write_all(&mut held.file(), subject.as_os_str().as_bytes())?;
            Ok(held)
        })
        .with_context(|| format!("writing {}", said.display()))?;
    HELD.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(held);
    Ok(run)
}

/// What names the directory the caller keeps the machines' consoles of
/// every run in (the manual's "How a machine is tested", "The machines'
/// consoles"): the test harness's, which takes them into its record
/// (atomos-testkit's `evidence`).
pub(super) const CONSOLES: &str = "ATOMOS_TEST_CONSOLES";

/// The machines' consoles of the run in `run` -- every `*.serial.log` in
/// it, its neighbours' in `beside/` with them, and beside each its journal
/// as it was written, `*.journal.export`, and its test daemon's
/// transcript, `*.transcript` -- copied into `<into>/<run>` at
/// their paths in the run, where the caller named a directory `into`;
/// passed or failed, before a pass takes the run away. A link is not
/// followed, and a directory that cannot be read is passed over.
///
/// # Errors
///
/// Where a console cannot be copied.
pub(super) fn consoles_kept(run: &Path, into: Option<&Path>) -> Result<(), Error> {
    match into {
        Some(into) => consoles_copied(run, &into.join(run.file_name().unwrap_or_default())),
        None => Ok(()),
    }
}

/// The run in `run` ended as `tested`: its machines' consoles kept where
/// the caller `named` a directory ([`CONSOLES`], empty naming none), and
/// its files taken away where it passed and they were kept.
///
/// # Errors
///
/// How it was tested, where it failed; else where a console cannot be
/// kept or the run's files cannot be taken away.
pub(super) fn finished(
    run: &Path,
    tested: Result<(), Error>,
    named: Option<std::ffi::OsString>,
) -> Result<(), Error> {
    let into = named.filter(|named| !named.is_empty()).map(PathBuf::from);
    let kept = consoles_kept(run, into.as_deref());
    tested.and(kept).and_then(|()| passed(run))
}

/// [`consoles_kept`], from the directory `from` into `to`.
fn consoles_copied(from: &Path, to: &Path) -> Result<(), Error> {
    for entry in std::fs::read_dir(from).into_iter().flatten().flatten() {
        let (path, name) = (entry.path(), entry.file_name());
        let kind = entry.file_type().ok();
        if kind.is_some_and(|kind| kind.is_dir()) {
            consoles_copied(&path, &to.join(&name))?;
        } else if kind.is_some_and(|kind| kind.is_file())
            && [
                b".serial.log".as_slice(),
                b".journal.export",
                b".transcript",
            ]
            .iter()
            .any(|kept| name.as_encoded_bytes().ends_with(kept))
        {
            let copy = to.join(&name);
            std::fs::create_dir_all(to)
                .and_then(|()| std::fs::copy(&path, &copy))
                .with_context(|| format!("keeping {} in {}", path.display(), copy.display()))?;
        }
    }
    Ok(())
}

/// The run in `run` passed: its files gone, and with them those every
/// earlier run of the same subject kept when it failed -- the failure they
/// were kept for is fixed -- and every kept run past its two weeks.
///
/// # Errors
///
/// Where the run's own files cannot be removed.
pub(super) fn passed(run: &Path) -> Result<(), Error> {
    let subject = std::fs::read(run.join(SUBJECT)).ok();
    atomos_removal::taken_away(run)
        .with_context(|| format!("removing {}, which the test is done with", run.display()))?;
    // The cache the run is in: `<cache>/test/<run>`.
    let root = run.ancestors().nth(2).unwrap_or(run);
    kept_runs(root, std::time::SystemTime::now(), subject.as_deref());
    Ok(())
}

/// The kept runs of the cache at `root` that are two weeks old taken away:
/// once a build or test command, after its last build, never by a timer.
pub(crate) fn expired(root: &Path) {
    kept_runs(root, std::time::SystemTime::now(), None);
}

/// Every run of the cache at `root` no process holds, taken away where it
/// is of `passed` or kept since two weeks before `now`. A run that says
/// nothing of what it tests was left by a run killed before it could, and
/// is as old as its directory.
fn kept_runs(root: &Path, now: std::time::SystemTime, passed: Option<&[u8]>) {
    let Ok(runs) = std::fs::read_dir(root.join("test")) else {
        return;
    };
    for run in runs.flatten() {
        let path = run.path();
        if !run.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        // What a removal before could not finish: no run any more.
        if atomos_removal::is_aside(&run.file_name()) {
            let _ = atomos_removal::absent(&path);
            continue;
        }
        let said = path.join(SUBJECT);
        let (subject, since) = match std::fs::File::open(&said) {
            Ok(file) => {
                // Asked shared while it is read, and let go by name after.
                let Ok(asked) = atomos_syscall_process::locked::Locked::try_shared(file) else {
                    continue;
                };
                let since = asked
                    .file()
                    .metadata()
                    .and_then(|metadata| metadata.modified());
                (std::fs::read(&said).ok(), since)
            }
            Err(_) => (
                None,
                run.metadata().and_then(|metadata| metadata.modified()),
            ),
        };
        let old =
            since.is_ok_and(|since| now.duration_since(since).is_ok_and(|age| age >= KEPT_FOR));
        let fixed = passed.is_some_and(|passed| subject.as_deref() == Some(passed));
        if old || fixed {
            let _ = atomos_removal::taken_away(&path);
        }
    }
}

/// A disk around a UKI, for a machine to start from: an ESP with the
/// build's systemd-boot at the fallback path and the UKI under
/// `EFI/atomos/`, named for its version, with its two entries in
/// `loader/entries/` (`atomos_image::entries`), the system in slot A, `data` -- a virtual
/// machine's pools, partitions of its own disk -- and beside it `listed`,
/// the partitions the machine may create its pools on, where it has any
/// (Q-370): laid out by the one layout the installer lays every disk out by
/// (decisions 0061 and 0141), in [`SECTOR`], as large as a disk of atomos's
/// is held to be (decision 0099), and named after the machine.
pub(super) fn around(
    run: &Path,
    machine: &str,
    uki: &[u8],
    (listed, system): (&[u8], atomos_image::disk::System<'_>),
    data: &[atomos_image::disk::Data],
) -> Result<PathBuf, Error> {
    use atomos_image::disk;
    let path = disk_of(run, machine);
    let mut file =
        std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
    let beside: Vec<atomos_fat::write::File<'_>> = (!listed.is_empty())
        .then_some(atomos_fat::write::File {
            path: disk::MEMBERS_FILE,
            contents: listed,
        })
        .into_iter()
        .collect();
    disk::write(
        &atomos_installer::layout::around_the_uki(
            machine,
            (uki, &beside),
            system,
            data.to_vec(),
            (SECTOR, atomos_config::requirements::BOOT_DISK),
        ),
        &mut file,
    )
    .with_context(|| format!("writing a disk around the UKI to {}", path.display()))?;
    Ok(path)
}

/// The logical sector the disk image at `image` is laid out in, which the
/// machine started from it is given its disk in: the installer lays a disk
/// out in the sectors of the disk it is written onto (decision 0133), and a
/// table of 4096-byte sectors on a disk QEMU presents in 512 is no table.
///
/// # Errors
///
/// An image that is no disk with a partition table this reads.
pub(super) fn laid_in(image: &Path) -> Result<atomos_image::sector::Size, Error> {
    atomos_image::read::sector(image)
        .with_context(|| format!("reading the sectors {} is laid out in", image.display()))
}

/// The disk the disk image at `image` is started from in a test, named
/// after its machine: a qcow2 over the image, which holds its ESP again with
/// `uki` in place of the UKI it starts and `members` in place of the list of
/// its pools' members ([`atomos_image::overlay`]). The machine has one disk,
/// as it has once installed: its firmware names the ESP of the disk its
/// slot is on, systemd-boot starts the version by its system entry there,
/// counting its tries in the entry's name, and `systemd-bless-boot` marks it good at `/efi` -- never a second
/// disk beside the image's, which holds no slot, and by whose ESP
/// `atomos-init` would refuse the image's slot as another machine's
/// (decision 0067). The image is QEMU's backing file, opened read-only:
/// never written to.
pub(super) fn over(
    run: &Path,
    machine: &str,
    image: &Path,
    (uki, members): (&[u8], &[u8]),
) -> Result<PathBuf, Error> {
    let path = disk_of(run, machine);
    let mut file =
        std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
    atomos_image::overlay::write(
        image,
        atomos_image::overlay::Started { uki, members },
        &mut file,
    )
    .with_context(|| {
        format!(
            "{machine}: writing the disk it starts from, over {}, to {}",
            image.display(),
            path.display()
        )
    })?;
    Ok(path)
}

/// Where the disk the machine `machine` starts from is, in the run's
/// directory `run`.
fn disk_of(run: &Path, machine: &str) -> PathBuf {
    run.join(format!("{machine}.disk.qcow2"))
}

/// Refused where the build's record beside `image` says the image keeps no
/// package of a library `testd` is linked against
/// ([`atomos_test_image::lacking`], REQ-TESTIMAGE-11): a test image made of
/// it would boot a daemon that does not start, and the run would wait for
/// its answers until its patience ran out. Refused as well where no record
/// is beside it, or one that does not read: what it keeps is not known, and
/// a check that passes where it cannot look is none.
pub(super) fn keeps_what_testd_links(image: &Path) -> Result<(), Error> {
    let at = image.with_extension("manifest.json");
    if !at.exists() {
        return Err(Error::message(format!(
            "no record beside {}, so what it keeps is not known: a test lays atomos-testd over \
             it only where {} says the image keeps every library it is linked against",
            image.display(),
            at.display()
        )));
    }
    let record =
        std::fs::read_to_string(&at).with_context(|| format!("reading {}", at.display()))?;
    let kept = atomos_engine::manifest::kept(&record)
        .with_context(|| format!("{} names no packages the image keeps", at.display()))?;
    let lacking: Vec<String> = atomos_test_image::lacking(&kept)
        .into_iter()
        .map(|(library, package)| format!("{library} of {package}"))
        .collect();
    if lacking.is_empty() {
        return Ok(());
    }
    Err(Error::message(format!(
        "{}: atomos-testd, which a test lays over it, is linked against {}, which the image \
         does not keep, as {} says: no test can be asked of it",
        image.display(),
        lacking.join(", "),
        at.display()
    )))
}

/// The image a test boots, made from the UKI that ships
/// ([`atomos_test_image::tested`]) and kept in the cache, sealed, under
/// the name [`atomos_test_image::kept_as`] gives it -- of the UKI and of
/// the whole test fitting it is made with: the daemon `testd`, the
/// certificates it is handed, the record of its copies' sources it lays,
/// and the stand-ins for atomos Setup, each part of them; a newer daemon,
/// stand-in or record is another test image -- never
/// beside the image or in the project (Q-184): made again only when it is
/// not there whole. Reached in the cache from the image file `image` it was
/// made from, for as long as that file is what it was: an image built again
/// leaves the test images of the one before unreached.
///
/// One the fitting says is the run's own is made for the run and never
/// kept: one whose tests place files (roadmap M3.151), as one carrying the
/// copy of a vault or a WLAN's passphrase is not -- a file a test places
/// may be a project's secret, and the cache is no place of the project's --
/// and one that measures services for a coverage run.
///
/// With `setup`, the program standing in for atomos Setup at the first
/// start and the way the machine's vault opens at boot, as every such
/// machine needs ([`TestFitting::setup`]); with `provisioning`, that
/// program and the day it counts the minimum to, as a machine that takes
/// updates needs ([`TestFitting::provisioning`]).
///
/// One handed the certificates a version is admitted by
/// ([`TestFitting::signers`]), the run's own key's among them, is made once
/// a run and kept for the run's other boots of the image, under a name
/// another run's key never gives.
///
/// [`TestFitting::setup`]: atomos_test_image::fitting::TestFitting::setup
/// [`TestFitting::provisioning`]: atomos_test_image::fitting::TestFitting::provisioning
/// [`TestFitting::signers`]: atomos_test_image::fitting::TestFitting::signers
pub(super) fn fitted_for_a_test(
    root: &Path,
    (image, shipped): (&Path, &[u8]),
    testd: Daemon<'_>,
    (setup, provisioning): StandIns<'_>,
) -> Result<Vec<u8>, Error> {
    keeps_what_testd_links(image)?;
    let fitting = atomos_test_image::fitting::TestFitting {
        setup,
        provisioning,
        ..testd.fitting()
    };
    let made = || {
        atomos_test_image::tested(shipped, &fitting)
            .context("making the image a test boots from the one that ships")
    };
    let Some(name) = atomos_test_image::kept_as(shipped, &fitting) else {
        return made();
    };
    let directory = root.join(atomos_cache::places::TESTS);
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    // Held while the test image is found or made, as a build holds what it
    // uses: a collection beside the test takes nothing it is about to use.
    let _held = Lease::taken(root, Some(&Anchor::File(image.to_owned())), None)
        .context("opening the cache")?;
    if let Some(kept) = kept_for_a_test(root, image, &name)? {
        return Ok(kept);
    }
    let path = directory.join(&name);
    let fitted = made()?;
    // Whole or not at all: a test image cut short by a full disk would be
    // taken for one the next time. A test of the same image on the same
    // cache writes the same bytes, and either's replacement leaves them
    // whole. One a crash left under a name of its own starts with a dot, as
    // a file being written does in every place of the cache, and goes once
    // it is a day old.
    let kept = |mut new: &std::fs::File| {
        new.write_all(&atomos_engine::store::sealed_test_image(&name, &fitted))
    };
    replace(&path, Attributes::mode(0o644), Existing::Replaced, kept)
        .with_context(|| format!("keeping the test image in {}", path.display()))?;
    Ok(fitted)
}

/// What the prober's build used of the downloads it shares with the cache
/// at `root` -- its blobs and Debian's packages, which its own cache links
/// -- reached from there by the root of its record, `record`: kept for as
/// long as the record is, as only this cache's collection takes them.
fn shared_with(root: &Path, record: &Path, cached: &BTreeSet<Reference>) -> Result<(), Error> {
    let shared: BTreeSet<Reference> = cached
        .iter()
        .filter(|reference| {
            [atomos_cache::places::BLOBS, atomos_cache::places::POOL]
                .contains(&reference.place.as_str())
        })
        .cloned()
        .collect();
    crate::cache::registered(
        root,
        &Anchor::File(record.to_owned()),
        &shared,
        Registration::Replacing,
    )
}

/// The test image `name` in the cache at `root`, where it is kept whole --
/// its bytes held to the hash noted with them -- used now, the last of them
/// to go under a cap; and reached from the image file `image` it is made
/// from either way, for as long as that file is what it was.
fn kept_for_a_test(root: &Path, image: &Path, name: &str) -> Result<Option<Vec<u8>>, Error> {
    crate::cache::registered(
        root,
        &Anchor::File(image.to_owned()),
        &[Reference::new(atomos_cache::places::TESTS, name)]
            .into_iter()
            .collect(),
        Registration::Extending,
    )?;
    let path = root.join(atomos_cache::places::TESTS).join(name);
    let Ok(mut kept) = std::fs::File::open(&path) else {
        return Ok(None);
    };
    atomos_cache::marked_used(&kept, &path)?;
    let mut bytes = Vec::new();
    if std::io::Read::read_to_end(&mut kept, &mut bytes).is_err() {
        return Ok(None);
    }
    Ok(atomos_engine::store::opened_test_image(name, &bytes).map(<[u8]>::to_vec))
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "a person's command: the db key or the PCR policy key opened by the key commands or a test of them, as by the signer beside the build, never by the build's own process (roadmap M15.155)"
)]
pub(super) mod tests {
    use std::path::Path;

    use atomos_modulekit::proofs::Kept;
    use atomos_testkit::timeout::Timeout;

    use super::{
        around, consoles_kept, kept_for_a_test, laid_in, over, shared_with, taken, workspace,
    };

    #[test]
    fn a_run_s_consoles_are_kept_where_its_caller_names_and_nowhere_else() {
        // Technique: partition of a run's files (a console, a neighbour's
        // in a directory, a file that is none, a link to a console) and of
        // callers (one that names a directory, one that does not, one whose
        // directory is in the way). Oracle: the copies at the run's paths,
        // byte for byte, and the variable's one name with the harness's.
        assert_eq!(super::CONSOLES, atomos_testkit::evidence::CONSOLES);
        let directory = tempfile::tempdir().expect("a directory");
        let run = directory.path().join("cache/test/a1b2");
        std::fs::create_dir_all(run.join("beside")).expect("made");
        std::fs::write(run.join("gw01.serial.log"), b"TESTD a\n\xff").expect("written");
        // Its journal as written, an entry with a binary field.
        let journal = b"MESSAGE=up\nNOTE\n\x02\0\0\0\0\0\0\0a\n\n\n";
        std::fs::write(run.join("gw01.journal.export"), journal).expect("written");
        // Its daemon's transcript, a record.
        std::fs::write(run.join("gw01.transcript"), "1 7 TESTD a\n").expect("written");
        std::fs::write(run.join("beside/prober.serial.log"), "prober\n").expect("written");
        std::fs::write(run.join("gw01.efi"), "an image").expect("written");
        std::os::unix::fs::symlink(run.join("gw01.serial.log"), run.join("link.serial.log"))
            .expect("linked");
        let into = directory.path().join("kept");
        consoles_kept(&run, None).expect("nothing to keep");
        assert!(!into.exists(), "nothing kept where no directory is named");
        consoles_kept(&run, Some(&into)).expect("kept");
        let kept = into.join("a1b2");
        assert_eq!(
            std::fs::read(kept.join("gw01.serial.log")).expect("copied"),
            b"TESTD a\n\xff"
        );
        assert_eq!(
            std::fs::read_to_string(kept.join("beside/prober.serial.log")).expect("copied"),
            "prober\n"
        );
        let mut names: Vec<_> = std::fs::read_dir(&kept)
            .expect("read")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        names.sort();
        assert_eq!(
            std::fs::read(kept.join("gw01.journal.export")).expect("copied"),
            journal
        );
        assert_eq!(
            std::fs::read_to_string(kept.join("gw01.transcript")).expect("copied"),
            "1 7 TESTD a\n"
        );
        assert_eq!(
            names,
            [
                "beside",
                "gw01.journal.export",
                "gw01.serial.log",
                "gw01.transcript"
            ]
        );
        consoles_kept(&directory.path().join("gone"), Some(&into)).expect("no run, no console");
        assert!(!into.join("gone").exists());
        let blocked = directory.path().join("blocked");
        std::fs::write(&blocked, "a file in the way").expect("written");
        let refused = atomos_error::said(
            consoles_kept(&run, Some(&blocked))
                .expect_err("no directory there")
                .as_ref(),
        );
        assert!(refused.contains("keeping"), "{refused}");
    }

    #[test]
    fn a_run_that_ended_keeps_its_consoles_and_is_taken_away_only_where_it_passed() {
        // Technique: decision table over how it was tested (passed,
        // failed) and what the caller named (a directory, an empty value,
        // nothing). Oracle: the consoles where named, the run gone only
        // after a pass, and a failure said as it was.
        let directory = tempfile::tempdir().expect("a directory");
        let into = directory.path().join("kept");
        let a_run = |name: &str| {
            let run = directory.path().join("cache/test").join(name);
            std::fs::create_dir_all(&run).expect("made");
            std::fs::write(run.join("image.serial.log"), name).expect("written");
            run
        };
        let failed = a_run("failed");
        let said = super::finished(
            &failed,
            Err(atomos_error::Error::message("2 of 9 claims do not hold")),
            Some(into.clone().into_os_string()),
        )
        .expect_err("failed as tested");
        assert_eq!(said.to_string(), "2 of 9 claims do not hold");
        assert!(failed.is_dir(), "a failed run is kept");
        assert_eq!(
            std::fs::read_to_string(into.join("failed/image.serial.log")).expect("kept"),
            "failed"
        );
        let passed = a_run("passed");
        super::finished(&passed, Ok(()), Some(into.clone().into_os_string())).expect("passed");
        assert!(!passed.exists(), "a passed run is taken away");
        assert_eq!(
            std::fs::read_to_string(into.join("passed/image.serial.log")).expect("kept"),
            "passed"
        );
        let unnamed = a_run("unnamed");
        super::finished(&unnamed, Ok(()), Some(std::ffi::OsString::new())).expect("passed");
        super::finished(&a_run("alone"), Ok(()), None).expect("passed");
        assert!(!into.join("unnamed").exists() && !into.join("alone").exists());
        let blocked = directory.path().join("blocked");
        std::fs::write(&blocked, "a file in the way").expect("written");
        let held = a_run("held");
        super::finished(&held, Ok(()), Some(blocked.into_os_string())).expect_err("not kept");
        assert!(
            held.is_dir(),
            "a run whose consoles could not be kept is kept"
        );
    }

    /// The system a build writes beside a UKI of version
    /// `20261214t0900z`, and its systemd-boot: what a disk holds in slot A.
    fn a_system<'a>(
        image: &'a [u8],
        written: &'a atomos_image::verity::Written,
    ) -> atomos_image::disk::System<'a> {
        atomos_image::disk::System {
            image,
            verity: &written.partition,
            held: written.verity,
            version: "20261214t0900z",
            loader: b"MZ, systemd-boot",
        }
    }

    #[test]
    fn a_disk_image_s_sectors_are_where_its_table_is_and_what_has_none_is_said() {
        // Decision 0133: the machine started from a disk image is given its
        // disk in the sectors the image is laid out in.
        let directory = tempfile::tempdir().expect("a directory");
        let uki = directory.path().join("gw.efi");
        std::fs::write(&uki, crate::testing::enrolling::tests::an_image()).expect("written");
        let refused = atomos_error::said(laid_in(&uki).expect_err("a UKI has no table").as_ref());
        assert!(
            refused.starts_with(&format!(
                "reading the sectors {} is laid out in",
                uki.display()
            )),
            "{refused}"
        );
    }

    #[test]
    fn a_disk_around_a_uki_is_named_for_its_machine_and_starts_it_from_slot_a() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-around-")
            .tempdir()
            .expect("a directory of the test's own");
        let uki = atomos_testkit::uki::of_version("20261214t0900z", "the machine's");
        let image = vec![7; 2 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
        let system = a_system(&image, &written);
        let path = around(temporary.path(), "gw", &uki, (b"", system), &[]).expect("written");
        assert_eq!(path, temporary.path().join("gw.disk.qcow2"));
        assert_eq!(
            atomos_image::read::sector(&path).expect("a table"),
            super::SECTOR
        );
        let read = atomos_image::read::image(&path).expect("a disk");
        assert_eq!(read.format, atomos_image::read::Format::Qcow2);
        assert!(read.uki == uki, "the UKI it was written around");
        assert!(read.members.is_none(), "no pools, so nothing listed");
        // By the build's systemd-boot, under the version's name: no machine
        // of a slot is started by a UKI at the fallback path.
        assert_eq!(
            read.started,
            Some(atomos_image::read::Started {
                name: "atomos_20261214t0900z.conf".to_owned(),
                loader: b"MZ, systemd-boot".to_vec(),
            })
        );
        let listed = b"data:1 00000000-0000-0000-0000-000000000000\n";
        let path = around(temporary.path(), "gw", &uki, (listed, system), &[]).expect("written");
        let read = atomos_image::read::image(&path).expect("a disk");
        assert_eq!(read.members.as_deref(), Some(listed.as_slice()));
        // A virtual machine's pools, partitions of its own disk as the
        // installer lays them (decision 0141): each after the slots, by its
        // name and GUID, of its size -- the disk the larger for them.
        let guid = atomos_image::gpt::Guid::from_bytes([9; 16]);
        let data = [atomos_image::disk::Data {
            name: "data:1".to_owned(),
            bytes: 24 << 30,
            guid,
        }];
        let path = around(temporary.path(), "gw", &uki, (listed, system), &data).expect("written");
        let read = atomos_image::read::image(&path).expect("a disk");
        assert!(
            read.partitions.contains(&guid.bytes()),
            "{:?}",
            read.partitions
        );
        assert_eq!(
            read.partitions.len(),
            6,
            "the ESP, two slots of two each, and the pool's"
        );
        assert!(
            around(
                &temporary.path().join("absent"),
                "gw",
                &uki,
                (b"", system),
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn a_test_lays_a_virtual_machine_s_disk_out_as_the_installer_does() {
        // Decision 0141: one layout. The disk a test lays around a virtual
        // machine's UKI is the disk the installer writes for the same
        // machine: its pools are the partitions the installer lays out --
        // the world's are the configuration's, sizes and order -- and with
        // the same members drawn, the two are one disk byte for byte: the
        // disk's and the ESP's identifiers, the partitions and the whole
        // size. Only the members' GUIDs differ from one write to the next
        // (Q-543).
        let temporary = tempfile::Builder::new()
            .prefix("atomos-one-layout-")
            .tempdir()
            .expect("a directory of the test's own");
        let config = atomos_config::recommended::alone(
            "runner.atomos.yaml",
            "runner",
            "target: vm\npools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
             datasets: [{ name: work, path: /srv/work }]\n  - name: \
             cache\n    capacity: 1GiB\n    disks: 1\n    datasets: [{ \
             name: cache, path: /var/cache/runner }]\n",
        )
        .expect("the machine reads");
        let world = atomos_config::expectations::wire::world_read(
            &atomos_config::expectations::wire::world(&config),
        )
        .expect("its world");
        assert_eq!(world.partitions, config.virtual_partitions());
        assert_eq!(world.partitions.len(), 2, "{:?}", world.partitions);
        let data = crate::testing::stand_in::partitions(&world.partitions).expect("drawn");
        let listed =
            atomos_installer::layout::listed(&data, atomos_image::disk::Transport::Internal);
        let uki = atomos_testkit::uki::of_version("20261214t0900z", "the machine's");
        let image = vec![7; 2 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
        let system = a_system(&image, &written);
        let tested = around(
            temporary.path(),
            "runner",
            &uki,
            (listed.as_bytes(), system),
            &data,
        )
        .expect("written");
        let beside = [atomos_fat::write::File {
            path: atomos_image::disk::MEMBERS_FILE,
            contents: listed.as_bytes(),
        }];
        let installed = temporary.path().join("installed.raw");
        atomos_image::disk::write(
            &atomos_installer::layout::around_the_uki(
                &config.name.value,
                (&uki, &beside),
                system,
                data,
                (super::SECTOR, atomos_config::requirements::BOOT_DISK),
            ),
            &mut std::fs::File::create(&installed).expect("created"),
        )
        .expect("written");
        assert!(
            atomos_testkit::sparse::same_bytes(&tested, &installed),
            "the test's disk is not the installer's"
        );
    }

    #[test]
    fn a_disk_image_starts_its_test_image_from_its_own_disk_as_a_machine_does() {
        // Stage 3 of 46a2735c: the prober was started from a second disk
        // with its UKI at the fallback path, and its claim `updates:blessed`
        // failed in every run -- no systemd-boot counted it, and `/efi`
        // held no version. A disk image's own disk is what it starts from:
        // the test image under the version's name its disk has,
        // its boot counter with it, started by its own systemd-boot at the
        // fallback path, every partition of its disk its own -- the ESP the
        // firmware names the one its slot is on (decision 0067). Of a disk
        // holding the version that runs and an update not yet started, the
        // one systemd-boot starts is the update (roadmap M9.84).
        let temporary = tempfile::Builder::new()
            .prefix("atomos-over-")
            .tempdir()
            .expect("a directory of the test's own");
        let image = vec![7; 2 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
        let (built, update, test) = (
            atomos_testkit::uki::of_version("20261214t0900z", "the build's"),
            atomos_testkit::uki::of_version("20261215t0900z", "the update's"),
            atomos_testkit::uki::of_version("20261215t0900z", "the test image"),
        );
        // An update put in place beside it, as the writer puts one: its UKI
        // and its system entry with all three tries to count.
        let version = atomos_image::entries::Version::new("20261215t0900z").expect("a version");
        let (uki_at, entry) = (
            atomos_image::disk::boot_image(version.as_str()),
            atomos_image::entries::installed(version, atomos_image::entries::Kind::System),
        );
        let updated = [
            atomos_fat::write::File {
                path: &uki_at,
                contents: &update,
            },
            atomos_fat::write::File {
                path: "loader/entries/atomos_20261215t0900z+3-0.conf",
                contents: entry.as_bytes(),
            },
        ];
        let disk = temporary.path().join("prober.qcow2");
        atomos_image::disk::write(
            &atomos_image::disk::Layout {
                sector: atomos_image::sector::Size::Bytes512,
                guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
                esp: atomos_image::gpt::Guid::from_bytes([2; 16]),
                uki: &built,
                beside: &updated,
                system: Some(a_system(&image, &written)),
                data: Vec::new(),
                whole: None,
            },
            &mut std::fs::File::create(&disk).expect("created"),
        )
        .expect("written");
        let start = over(temporary.path(), "prober", &disk, (&test, b"")).expect("written");
        assert_eq!(start, temporary.path().join("prober.disk.qcow2"));
        let own = atomos_image::read::image(&disk).expect("its disk");
        let read = crate::testing::tests::started_over(&start, &disk);
        assert_eq!(read.uki, test);
        assert_eq!(own.uki, update, "the update, which the firmware starts");
        let started = read.started.expect("started by systemd-boot");
        assert_eq!(Some(&started), own.started.as_ref());
        // The entry systemd-boot 257 starts: of the versions' system
        // entries with a try left, the newest's -- each says atomos's one
        // sort key and its version (`atomos_image::entries`) -- so the
        // update put beside the version the build wrote, its boot counter
        // with it.
        assert_eq!(started.name, "atomos_20261215t0900z+3-0.conf");
        assert_eq!(
            started.loader, b"MZ, systemd-boot",
            "the loader at the fallback path"
        );
        assert_eq!(read.partitions, own.partitions);
        assert_eq!(read.members, None);
        // A disk that is not there is said to be, with the machine.
        let said = format!(
            "{:#}",
            over(
                temporary.path(),
                "prober",
                &temporary.path().join("gone"),
                (b"MZ", b"")
            )
            .expect_err("gone")
        );
        assert!(
            said.starts_with("prober: writing the disk it starts from, over "),
            "{said}"
        );
        assert!(
            over(
                &temporary.path().join("absent"),
                "prober",
                &disk,
                (b"MZ", b"")
            )
            .is_err()
        );
    }

    #[test]
    fn a_run_s_directory_is_this_user_s_alone_and_a_left_one_is_made_anew() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-workspace-")
            .tempdir()
            .expect("a directory of the test's own");
        let image = temporary.path().join("gw.efi");
        let run = workspace(temporary.path(), &image).expect("a run's directory");
        let mode = |at: &std::path::Path| {
            std::fs::metadata(at).expect("there").permissions().mode() & 0o777
        };
        // What it is handed -- logins, keys, a provider's terms -- and what a
        // failed run keeps there are read by no one else.
        assert_eq!(mode(&run), 0o700);
        assert!(run.starts_with(temporary.path().join("test")));
        // A run of the same number an earlier process left: made anew.
        let runs = temporary.path().join("test");
        let pid = std::process::id();
        for number in 0..256 {
            let left = runs.join(format!("{pid}-{number}"));
            if !left.exists() {
                std::fs::create_dir_all(left.join("left")).expect("left behind");
            }
        }
        let later = workspace(temporary.path(), &image).expect("another run's directory");
        assert_ne!(later, run);
        assert_eq!(mode(&later), 0o700);
        assert!(!later.join("left").exists(), "made anew");
        assert_eq!(
            std::fs::read(run.join(super::SUBJECT)).expect("said"),
            image.as_os_str().as_encoded_bytes(),
            "what it tests"
        );
    }

    #[test]
    fn a_failed_run_is_kept_until_its_test_passes_or_two_weeks_pass() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-kept-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let runs = root.join("test");
        let (gw, ap) = (root.join("gw.efi"), root.join("ap.efi"));
        // Runs of another process that failed: their subjects not locked.
        let kept = |name: &str, subject: &Path, age: std::time::Duration| {
            let run = runs.join(name);
            std::fs::create_dir_all(&run).expect("made");
            let said = run.join(super::SUBJECT);
            std::fs::write(&said, subject.as_os_str().as_encoded_bytes()).expect("said");
            std::fs::File::options()
                .write(true)
                .open(&said)
                .and_then(|file| file.set_modified(std::time::SystemTime::now() - age))
                .expect("aged");
            run
        };
        let day = std::time::Duration::from_hours(24);
        let gw_failed = kept("4242", &gw, day);
        let ap_failed = kept("4243", &ap, day);
        let ap_long_ago = kept("4244", &ap, 15 * day);
        // Killed before it said what it tests: as old as its directory.
        let unsaid = runs.join("4245");
        std::fs::create_dir_all(&unsaid).expect("made");
        // A run under way, of this process: held, whatever it tests.
        let running = workspace(root, &gw).expect("a run");
        super::expired(root);
        assert!(!ap_long_ago.exists(), "two weeks past");
        assert!(gw_failed.exists() && ap_failed.exists() && unsaid.exists());
        // The same test passes: the run kept for its failure goes, the
        // other test's stays, and so does the one under way.
        let passing = workspace(root, &gw).expect("a run");
        super::passed(&passing).expect("passed");
        assert!(!passing.exists() && !gw_failed.exists());
        assert!(ap_failed.exists() && running.exists() && unsaid.exists());
        // Long after, nothing kept is left but what runs.
        super::kept_runs(root, std::time::SystemTime::now() + 15 * day, None);
        assert!(!ap_failed.exists() && !unsaid.exists());
        assert!(running.exists(), "held by the run under way");
        // A cache with no runs, and a file among them, are left as they are.
        super::expired(&root.join("nowhere"));
        std::fs::write(runs.join("notes"), b"").expect("written");
        super::expired(root);
        assert!(runs.join("notes").exists());
        // A run another took away already: nothing left to remove.
        super::passed(&runs.join("gone")).expect("nothing to remove");
    }

    #[test]
    fn a_run_whose_removal_stops_part_of_the_way_never_looks_new() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-taken-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let runs = root.join("test");
        let gw = root.join("gw.efi");
        let set = |path: &Path, mode| {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test sets the modes of its own temporary fixtures"
            )]
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("set");
        };
        let entries = || {
            let mut names: Vec<String> = std::fs::read_dir(&runs)
                .expect("listed")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        };
        // Two failed runs of the test, each with a directory nothing may be
        // removed from, made before what it tests and after it: whichever
        // of its files a removal meets first, the run is out of its name.
        for (name, subject_last) in [("4242", false), ("4243", true)] {
            let run = runs.join(name);
            let locked = run.join("locked");
            std::fs::create_dir_all(&run).expect("made");
            let said = || {
                std::fs::write(run.join(super::SUBJECT), gw.as_os_str().as_encoded_bytes())
                    .expect("said");
            };
            if !subject_last {
                said();
            }
            std::fs::create_dir(&locked).expect("made");
            std::fs::write(locked.join("held"), b"").expect("written");
            if subject_last {
                said();
            }
            set(&locked, 0o500);
        }
        // The test passes, and the runs it failed in go -- whole: renamed
        // out of their names, where they cannot be removed, never left
        // under them having lost what they test.
        let passing = workspace(root, &gw).expect("a run");
        super::passed(&passing).expect("passed");
        assert_eq!(entries(), ["4242.gone", "4243.gone"]);
        // Removed by the next sweep, once they can be.
        for name in ["4242.gone", "4243.gone"] {
            set(&runs.join(name).join("locked"), 0o700);
        }
        super::expired(root);
        assert_eq!(entries(), Vec::<String>::new());
        // A run of its own that cannot be removed is said, and gone from its
        // name all the same.
        let own = workspace(root, &gw).expect("a run");
        let locked = own.join("locked");
        std::fs::create_dir(&locked).expect("made");
        std::fs::write(locked.join("held"), b"").expect("written");
        set(&locked, 0o500);
        let refused = super::passed(&own).expect_err("held");
        let gone = atomos_removal::aside(&own);
        set(&gone.join("locked"), 0o700);
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains(&format!(
                "which the test is done with: taking away {}: ",
                gone.display()
            )),
            "{said}"
        );
        assert!(!own.exists() && gone.exists());
    }

    #[test]
    fn the_prober_s_cache_shares_the_test_s_downloads_by_where_they_really_are() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-cache-")
            .tempdir()
            .expect("a directory of the test's own");
        let (root, at) = (
            temporary.path().join("cache"),
            temporary.path().join("prober"),
        );
        let cache = super::own_cache(&root, &at).expect("made");
        assert_eq!(cache, at.join("cache"));
        let leads = |shared: &str| std::fs::read_link(cache.join(shared)).expect("a link");
        for shared in ["blobs", "sources", "packages"] {
            let theirs = std::fs::canonicalize(root.join(shared)).expect("made");
            assert_eq!(leads(shared), theirs, "{shared}");
        }
        // Kept where it leads there already; linked again where it leads
        // anywhere else -- a cache that is gone, or another one.
        assert_eq!(super::own_cache(&root, &at).expect("kept"), cache);
        let other = temporary.path().join("other");
        let cache = super::own_cache(&other, &at).expect("linked again");
        assert_eq!(
            leads("blobs"),
            std::fs::canonicalize(other.join("blobs")).expect("made")
        );
        assert_eq!(
            super::own_cache(&root, &at).expect("and back"),
            cache,
            "the same directory"
        );
        assert_eq!(
            leads("packages"),
            std::fs::canonicalize(root.join("packages")).expect("made")
        );
        // Nowhere to make it, or to share from, is said by where.
        let file = temporary.path().join("a file");
        std::fs::write(&file, b"").expect("written");
        let said = format!("{:#}", super::own_cache(&root, &file).expect_err("a file"));
        assert!(said.starts_with("creating "), "{said}");
        let said = format!("{:#}", super::own_cache(&file, &at).expect_err("a file"));
        assert!(
            said.starts_with(&format!("creating {}", file.join("blobs").display())),
            "{said}"
        );
        // A share that is a directory of the prober's own is never taken for
        // the test's: no link is made over it, and that is said by both ends.
        let apart = temporary.path().join("apart");
        std::fs::create_dir_all(apart.join("cache/blobs")).expect("made");
        let said = format!(
            "{:#}",
            super::own_cache(&root, &apart).expect_err("a directory")
        );
        assert!(
            said.starts_with(&format!(
                "linking {} to {}: ",
                apart.join("cache/blobs").display(),
                std::fs::canonicalize(root.join("blobs"))
                    .expect("made")
                    .display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_lock_where_no_directory_is_is_said_by_its_path() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-lock-")
            .tempdir()
            .expect("a directory of the test's own");
        let lock = temporary.path().join("absent/prober.lock");
        let said = format!("{:#}", taken(&lock, || {}).expect_err("no directory"));
        assert!(
            said.starts_with(&format!("opening {}: ", lock.display())),
            "{said}"
        );
    }

    #[test]
    fn the_prober_is_built_with_keys_of_its_own_beside_it_in_the_cache() {
        // Stage 3 of f5fd66de: every `atomos test` failed building the
        // prober, whose directory in the cache held no db key (Q-405). Its
        // own are made there once, never the project's, and the build
        // reads them as it reads any machine's: the db key and its
        // certificate, and the PCR policy key.
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-keys-")
            .tempdir()
            .expect("a directory of the test's own");
        let config = temporary.path().join("prober").join("prober.atomos.yaml");
        let keys = super::own_keys(&config).expect("made");
        assert_eq!(keys, super::keys_beside(&config));
        assert_eq!(
            keys.parent(),
            Some(temporary.path().join("prober").as_path())
        );
        let mode = |at: &std::path::Path| {
            std::fs::metadata(at).expect("there").permissions().mode() & 0o777
        };
        assert_eq!(mode(&keys), 0o700, "the builder's alone");
        let (key, certificate) =
            crate::material::secure_boot(&keys, String::new).expect("a db key");
        atomos_build_signer::secure_boot::DbKey::new(key.expose_secret(), &certificate)
            .expect("one a build signs with");
        // Named for what it is, the word atomos once.
        let named = atomos_cryptography::certificate::Certificate::read_pem(certificate.as_bytes())
            .expect("a certificate");
        assert_eq!(
            named.subject_common_name().as_deref(),
            Some("atomos test prober db")
        );
        crate::material::pcr_policy_keys(&keys).expect("two PCR policy keys");
        // Made once: a second test on the cache builds with the same keys,
        // and so finds the prober's build kept.
        let kept = std::fs::read(keys.join(crate::material::SECURE_BOOT_KEY)).expect("the key");
        let policy = crate::material::PCR_POLICY_KEYS
            .map(|file| std::fs::read(keys.join(file)).expect("the key"));
        assert_eq!(super::own_keys(&config).expect("kept"), keys);
        assert_eq!(
            std::fs::read(keys.join(crate::material::SECURE_BOOT_KEY)).expect("the key"),
            kept
        );
        assert_eq!(
            crate::material::PCR_POLICY_KEYS
                .map(|file| std::fs::read(keys.join(file)).expect("the key")),
            policy
        );
        // A directory nobody may make them in stops the test, saying where.
        let blocked = temporary.path().join("blocked");
        std::fs::write(&blocked, b"a file").expect("written");
        let refused = format!(
            "{:#}",
            super::own_keys(&blocked.join("prober.atomos.yaml")).expect_err("no directory")
        );
        assert!(
            refused.starts_with(&format!(
                "making the prober's keys in {}.partial",
                super::keys_beside(&blocked.join("prober.atomos.yaml")).display()
            )),
            "{refused}"
        );
        // Nor where anybody could have put a key: not one is written there.
        let open = temporary.path().join("open");
        let keys = super::keys_beside(&open.join("prober.atomos.yaml"));
        std::fs::create_dir_all(&keys).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the directory it just made to provoke a refusal"
        )]
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o777)).expect("open");
        let refused = format!(
            "{:#}",
            super::own_keys(&open.join("prober.atomos.yaml")).expect_err("open to all")
        );
        assert!(
            refused.starts_with(&format!(
                "reading the prober's keys in {0}: {0} can be written to by others",
                keys.display()
            )),
            "{refused}"
        );
        assert_eq!(
            std::fs::read_dir(&keys).expect("read").count(),
            0,
            "{refused}"
        );
    }

    /// The prober's system, as its build wrote it beside its UKI in `at`.
    fn a_prober_s_system(at: &Path) -> atomos_image::disk::OwnedSystem {
        let root = vec![7; atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&root, [1; 32]).expect("held");
        std::fs::write(at.join("prober.root.raw"), &root).expect("written");
        std::fs::write(at.join("prober.root-verity.raw"), &written.partition).expect("written");
        crate::slot::tests::booted_beside(at, "prober", (b"MZ uki", &written.verity));
        crate::slot::beside(&at.join("prober.efi"), &written.verity.cmdline()).expect("its system")
    }

    /// A prober built in `at`: [`a_prober_s_system`], started from a test image
    /// signed by the run's key, under keys of its own.
    pub(crate) fn a_prober(at: &Path) -> super::Prober {
        let keys = super::own_keys(&at.join("prober").join("prober.atomos.yaml")).expect("made");
        let image = crate::testing::enrolling::tests::an_image();
        super::under_its_own_by(
            a_prober_s_system(at),
            &image,
            &keys,
            crate::testing::enrolling::tests::a_run_s_signer(),
        )
        .expect("enrolled")
    }

    #[test]
    fn the_prober_starts_on_firmware_enrolling_its_own_certificate_and_the_run_s_key() {
        // Stage 3 of 46a2735c: the prober was started on firmware enrolling
        // no certificate of its own, so its systemd-boot -- signed with its
        // own db key -- could not have started it under Secure Boot. Its
        // firmware enrolls its own db certificate, as a machine's whose keys
        // are named does, and the run's key beside it, which signs its test
        // image.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-enrolled-")
            .tempdir()
            .expect("a directory of the test's own");
        let config = temporary.path().join("prober").join("prober.atomos.yaml");
        let keys = super::own_keys(&config).expect("made");
        let image = crate::testing::enrolling::tests::an_image();
        let system = || a_prober_s_system(temporary.path());
        let prober = super::under_its_own_by(
            system(),
            &image,
            &keys,
            crate::testing::enrolling::tests::a_run_s_signer(),
        )
        .expect("enrolled");
        assert_eq!(prober.system.loader, b"MZ, systemd-boot");
        assert!(prober.uki.len() > image.len(), "a signature hangs from it");
        let (_, certificate) = crate::material::secure_boot(&keys, String::new).expect("a db key");
        let own = atomos_cryptography::certificate::Certificate::read_pem(certificate.as_bytes())
            .and_then(|certificate| certificate.der())
            .expect("a certificate in DER");
        let store =
            atomos_qemu::variables::read(prober.enrolled.firmware().variables()).expect("a store");
        let db = &store
            .find("db", atomos_qemu::variables::IMAGE_SECURITY_DATABASE)
            .expect("db")
            .data;
        assert_eq!(&db[44..44 + own.len()], own.as_slice(), "its own first");
        // The disk it starts from: its test image on the ESP, started by
        // its systemd-boot, its system in slot A, and no pool listed.
        let disk = prober.disk(temporary.path()).expect("written");
        let read = atomos_image::read::image(&disk).expect("read back");
        assert_eq!(read.uki, prober.uki);
        assert!(read.started.is_some());
        assert_eq!(read.members, None);
        // What is no image is refused as the run's key refuses it.
        let said = format!(
            "{:#}",
            super::under_its_own_by(
                system(),
                b"MZ",
                &keys,
                crate::testing::enrolling::tests::a_run_s_signer()
            )
            .err()
            .expect("no image")
        );
        assert!(
            said.starts_with("giving the image the test made the run's own PCR policy"),
            "{said}"
        );
    }

    /// Verifies: REQ-BUILD-785. Technique: error guessing (the signer of a
    /// run on a thread of the run's process, as `atomos test` asked it
    /// before the coordinator's ruling 2 (a) on the enginesigning review).
    /// Oracle: specification. The prober is enrolled under the signer its
    /// run starts beside it, `atomos __sign --test-run`: from a unit test,
    /// whose program is no signer, the run's key is left unasked and the
    /// prober is not started -- one on a thread would have answered it.
    #[test]
    fn the_prober_is_enrolled_under_a_signer_beside_the_run() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-signer-")
            .tempdir()
            .expect("a directory of the test's own");
        let config = temporary.path().join("prober").join("prober.atomos.yaml");
        let keys = super::own_keys(&config).expect("made");
        let image = crate::testing::enrolling::tests::an_image();
        let refused = super::under_its_own(a_prober_s_system(temporary.path()), &image, &keys)
            .map(drop)
            .expect_err("no signer answers in a unit test");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("the signer could not be asked for"), "{said}");
    }

    #[test]
    fn a_cache_of_another_set_of_the_prober_s_keys_is_not_taken() {
        // QA on cut 6 (cd96701f4ba, build22, 2026-12-31): the prober's keys
        // a tree made before the `ready` phase's PCR policy key came -- three
        // -- kept the name the next tree read four under, and every test of
        // that cache stopped saying "holds no pcr-policy-ready.key". Technique:
        // state transition -- a cache of the older set under the older name,
        // and one of a set of three under the name such a set takes now, then
        // the prober's keys asked. Oracle: specification (a cache is named
        // for what it holds, `crate::program::named_for`): neither is taken
        // nor touched, and the prober's four are made apart.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-older-")
            .tempdir()
            .expect("a directory of the test's own");
        let config = super::prober_configuration(temporary.path());
        let three = [
            crate::material::SECURE_BOOT_KEY,
            crate::material::SECURE_BOOT_CERTIFICATE,
            crate::material::PCR_POLICY_KEY,
        ];
        let older = temporary.path().join("prober.atomos.keys");
        let mut three_s = crate::program::named_for(
            &temporary.path().join("prober"),
            &three,
            super::PROBER_KEYS_FORM,
        )
        .into_os_string();
        three_s.push(".atomos.keys");
        let of_three = std::path::PathBuf::from(three_s);
        for cache in [&older, &of_three] {
            std::fs::create_dir(cache).expect("made");
            for file in three {
                std::fs::write(cache.join(file), b"an older tree's").expect("written");
            }
        }
        let keys = super::own_keys(&config).expect("made apart");
        assert!(keys != older && keys != of_three, "{}", keys.display());
        crate::material::secure_boot(&keys, String::new).expect("the db key and its certificate");
        crate::material::pcr_policy_keys(&keys).expect("both PCR policy keys");
        for cache in [&older, &of_three] {
            let mut held: Vec<String> = std::fs::read_dir(cache)
                .expect("still there")
                .map(|entry| {
                    entry
                        .expect("read")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            held.sort();
            let mut was = three.map(str::to_owned).to_vec();
            was.sort();
            assert_eq!(held, was, "{}: untouched", cache.display());
        }
    }

    #[test]
    fn the_prober_is_built_with_the_keys_its_own_keys_made() {
        // The coordinator, 2026-12-31 19:2x: since b2a93c04071 the prober's
        // keys were made in a directory named for their set, and handed to
        // the build, which read the db key from beside the configuration --
        // the plain name, which nothing made any more: "no Secure Boot db
        // key in .../prober.atomos.keys". Requirement: the build and
        // `own_keys` come to one place. Technique: the place the build reads
        // against the one made, and the breaker, b2a93c04071's form -- the
        // plain configuration's name beside a set named apart. Oracle:
        // `Place::shared_keys`, what the build signs from.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-one-place-")
            .tempdir()
            .expect("a directory of the test's own");
        let config = super::prober_configuration(temporary.path());
        let made = super::own_keys(&config).expect("made");
        let place = crate::reading::Place::File(config.clone());
        assert_eq!(place.shared_keys(), made);
        assert_eq!(place.keys(), made);
        let plain = crate::reading::Place::File(temporary.path().join("prober.atomos.yaml"));
        let apart = crate::program::named_for(
            &crate::material::beside(&temporary.path().join("prober.atomos.yaml")),
            &super::prober_keys(),
            super::PROBER_KEYS_FORM,
        );
        assert_ne!(plain.shared_keys(), apart, "b2a93c04071's form parts them");
    }

    #[test]
    fn the_prober_s_keys_are_a_whole_set_or_a_refusal_naming_what_to_remove() {
        // Review of f5fd66de, m2: a test stopped between two keys left half
        // a set, and every later build of the prober failed with advice
        // about `atomos init` and the project's keys, which are not these.
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-half-")
            .tempdir()
            .expect("a directory of the test's own");
        let config = temporary.path().join("prober.atomos.yaml");
        let keys = super::keys_beside(&config);
        let partial = std::path::PathBuf::from(format!("{}.partial", keys.display()));
        // A set a stopped test was making beside them is not used: taken
        // away, and the set made whole and put in place.
        std::fs::create_dir(&partial).expect("made");
        std::fs::write(
            partial.join(crate::material::SECURE_BOOT_CERTIFICATE),
            b"half",
        )
        .expect("written");
        assert_eq!(super::own_keys(&config).expect("made"), keys);
        assert!(!partial.exists(), "nothing left beside them");
        crate::material::secure_boot(&keys, String::new).expect("the db key and its certificate");
        crate::material::pcr_policy_keys(&keys).expect("the PCR policy keys");
        // Each one missing from a set in place: named, with the directory to
        // remove, and nothing made in its place.
        for file in [
            crate::material::SECURE_BOOT_KEY,
            crate::material::SECURE_BOOT_CERTIFICATE,
            crate::material::PCR_POLICY_KEY,
            crate::material::PCR_POLICY_READY_KEY,
        ] {
            let kept = std::fs::read(keys.join(file)).expect("there");
            std::fs::remove_file(keys.join(file)).expect("removed");
            let refused = format!("{:#}", super::own_keys(&config).expect_err("half"));
            assert_eq!(
                refused,
                format!(
                    "{0} holds no {file}: not the set of keys the prober is built with. They are \
                     its own and trusted by nothing else: remove {0} and the next test makes \
                     them again",
                    keys.display()
                )
            );
            assert!(!keys.join(file).exists(), "{file}: nothing made");
            std::fs::write(keys.join(file), kept).expect("put back");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test gives the key it just wrote back its private mode"
            )]
            std::fs::set_permissions(keys.join(file), std::fs::Permissions::from_mode(0o600))
                .expect("the builder's alone");
        }
        // Two missing are named together.
        for file in [
            crate::material::SECURE_BOOT_KEY,
            crate::material::PCR_POLICY_KEY,
        ] {
            std::fs::remove_file(keys.join(file)).expect("removed");
        }
        let refused = format!("{:#}", super::own_keys(&config).expect_err("half"));
        assert!(
            refused.starts_with(&format!(
                "{} holds no secure-boot-db.key and no pcr-policy.key: ",
                keys.display()
            )),
            "{refused}"
        );
        // A set that cannot be put in place says where.
        std::fs::remove_dir_all(&keys).expect("removed");
        let parent = temporary.path().join("stuck");
        std::fs::create_dir(&parent).expect("made");
        let stuck = parent.join("prober.atomos.keys");
        std::fs::create_dir(&stuck).expect("made");
        std::fs::write(stuck.join("other"), b"x").expect("written");
        let refused = format!(
            "{:#}",
            super::made_whole(&stuck).expect_err("a directory with something in it is there")
        );
        assert!(
            refused.starts_with(&format!(
                "putting the prober's keys in place at {}",
                stuck.display()
            )),
            "{refused}"
        );
        // And a half-made set that cannot be taken away.
        let partial = parent.join("prober.atomos.keys.partial");
        std::fs::create_dir_all(partial.join("inner")).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the directory it just made to provoke a refusal"
        )]
        std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o500))
            .expect("not to be emptied");
        let refused = format!("{:#}", super::made_whole(&stuck).expect_err("stuck"));
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own directory again for cleanup"
        )]
        std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o700))
            .expect("as it was");
        assert!(
            refused.starts_with(&format!("removing {}, keys half made", partial.display())),
            "{refused}"
        );
    }

    #[test]
    fn the_prober_is_built_with_nothing_of_the_project_s_but_what_every_image_carries() {
        // Review of f5fd66de, m5: the prober built with the project's
        // `--keys` would pass every other test here, and only stage 3
        // would see its UKI signed with the project's db key.
        use std::path::PathBuf;

        use crate::program::Where;

        let (project, named, cache, keys, programs, other) = (
            PathBuf::from("/project/keys"),
            PathBuf::from("/cache/prober/prober"),
            PathBuf::from("/cache/prober/cache"),
            PathBuf::from("/cache/prober/prober.atomos.keys"),
            PathBuf::from("/release"),
            PathBuf::from("/project/elsewhere"),
        );
        let building = Where {
            output: Some(&other),
            programs: crate::shipped::Directory::named(&programs),
            cache: Some(&other),
            cache_size: Some(7),
            keys: Some(&project),
            findings: None,
        };
        let prober = super::prober_where(&building, &named, &cache, &keys);
        assert_eq!(
            prober.keys,
            Some(&keys),
            "its own keys, never the project's"
        );
        assert_eq!(prober.cache, Some(&cache));
        assert_eq!(prober.output, Some(&named));
        // atomos's programs where the test takes them from: the prober's
        // configuration asks for the init and the time service alone.
        assert_eq!(
            (prober.programs, prober.cache_size),
            (crate::shipped::Directory::named(&programs), Some(7))
        );
    }

    #[test]
    fn the_prober_s_build_holds_the_test_s_cache_and_collects_its_own_whatever_became_of_it() {
        // Technique: state transition over the prober's one build -- one
        // that fails once it opened its cache, one that goes through, one
        // whose test's cache cannot be opened. Oracle: decision 0091 as
        // amended 2026-12-22 (a command collects when it ends, whether its
        // builds went through or not) and the prober's own lock list (the
        // owner's rule of 2026-12-09).
        let temporary = tempfile::tempdir().expect("a directory");
        let root = temporary.path();
        let at = root.join("prober");
        let cache = at.join("cache");
        std::fs::create_dir_all(&cache).expect("its own cache");
        let config = at.join("prober.atomos.yaml");
        let lock = crate::lock::kept_beside(&config);
        let building = crate::program::Where {
            cache: Some(&cache),
            ..crate::program::Where::default()
        };
        atomos_cache::Store::open(cache.join("steps"))
            .expect("a store")
            .put("aabbcc", b"a step's result")
            .expect("kept");
        let unused = cache.join("steps/aa/bbcc");
        std::fs::File::options()
            .write(true)
            .open(&unused)
            .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
            .expect("aged");
        let output = atomos_output::Output::new(false);
        let asking =
            crate::vault::Asking::new(true, &crate::command_line::arguments::Unlocking::default());
        let (named, listed) = (config.as_path(), lock.as_path());
        let made = |failing: bool| {
            move |machine: crate::assignment::Assigned<'_>,
                  (_, command): (&crate::program::Where<'_>, &crate::cache::Commanding),
                  inputs: crate::program::Inputs<'_>,
                  wanted: crate::program::Wanted,
                  _: (&atomos_output::Output, &crate::vault::Asking, &Kept),
                  (afterwards, seat): (
                crate::build::Afterwards,
                Option<&atomos_engine::actions::Seat<'_>>,
            )| {
                assert_eq!(machine.place().file(), named);
                assert_eq!(machine.settings(), None, "no settings bind the prober");
                assert!(matches!(inputs.lock, crate::lock::Taken::Own(path) if path == listed));
                assert!(matches!(wanted, crate::program::Wanted::WhatShips));
                assert!(matches!(afterwards, crate::build::Afterwards::Untold));
                assert!(seat.is_none(), "built alone");
                // The test's cache held under the prober's record meanwhile.
                assert_eq!(
                    std::fs::read_dir(root.join(atomos_cache::lease::DIRECTORY))
                        .expect("its leases")
                        .count(),
                    1
                );
                let record = command.root().join("prober.manifest.json");
                drop(crate::cache::Caching::opened(command, false, &record).expect("opened"));
                if failing {
                    return Err(atomos_error::Error::message("the build's own error"));
                }
                Ok(crate::build::Made {
                    measured: crate::testing::measuring::Measured::default(),
                    uki: std::path::PathBuf::from("prober.efi"),
                    warnings: Vec::new(),
                    files: crate::sarif::Files::default(),
                    vault: None,
                    class: None,
                    lock: None,
                    record,
                    cached: std::collections::BTreeSet::new(),
                    sources: Vec::new(),
                })
            }
        };
        let refused = super::prober_made(
            (root, &at),
            (&config, &lock, &building),
            (&output, &asking, &Kept::new()),
            made(true),
        )
        .map(drop)
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "building the prober: the build's own error"
        );
        assert!(!unused.exists(), "its own cache collected all the same");
        let built = super::prober_made(
            (root, &at),
            (&config, &lock, &building),
            (&output, &asking, &Kept::new()),
            made(false),
        )
        .expect("built");
        assert_eq!(built.uki, std::path::PathBuf::from("prober.efi"));
        // A test's cache whose leases cannot be kept: refused before the
        // prober is built.
        let file = root.join("a file");
        std::fs::write(&file, "").expect("written");
        let refused = super::prober_made(
            (&file, &at),
            (&config, &lock, &building),
            (&output, &asking, &Kept::new()),
            made(false),
        )
        .map(drop)
        .expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.starts_with("opening the cache"), "{said}");
    }

    #[test]
    fn the_prober_s_build_reads_its_configuration_and_what_it_is_built_from_written() {
        // Technique: state transition -- a cache that holds another
        // prober's configuration and lock list, built from. Oracle: the
        // prober's lock list is taken under what this atomos builds it from
        // (`BuiltFrom`), and the build reads a configuration that is
        // `PROBER`, the digest beside it, and no lock list of another.
        let temporary = tempfile::tempdir().expect("a directory");
        let root = temporary.path();
        let at = root.join("prober");
        let cache = at.join("cache");
        std::fs::create_dir_all(&cache).expect("its own cache");
        let config = at.join("prober.atomos.yaml");
        let lock = crate::lock::kept_beside(&config);
        std::fs::write(&config, "the prober before\n").expect("written");
        std::fs::write(&lock, "the lock list of the prober before\n").expect("written");
        let digest =
            super::BuiltFrom::of(&config, &atomos_modules::registry().expect("modules")).digest;
        let building = crate::program::Where {
            cache: Some(&cache),
            ..crate::program::Where::default()
        };
        let read = |machine: crate::assignment::Assigned<'_>,
                    _: (&crate::program::Where<'_>, &crate::cache::Commanding),
                    _: crate::program::Inputs<'_>,
                    _: crate::program::Wanted,
                    _: (&atomos_output::Output, &crate::vault::Asking, &Kept),
                    _: (
            crate::build::Afterwards,
            Option<&atomos_engine::actions::Seat<'_>>,
        )| {
            let config = machine.place().file();
            Err(atomos_error::Error::message(format!(
                "{:?} {:?} {}",
                std::fs::read_to_string(config).ok(),
                std::fs::read_to_string(config.with_file_name("prober.inputs")).ok(),
                crate::lock::kept_beside(config).exists()
            )))
        };
        let said = super::prober_made(
            (root, &at),
            (&config, &lock, &building),
            (
                &atomos_output::Output::new(false),
                &crate::vault::Asking::new(
                    true,
                    &crate::command_line::arguments::Unlocking::default(),
                ),
                &Kept::new(),
            ),
            read,
        )
        .map(drop)
        .expect_err("what the build read");
        assert_eq!(
            atomos_error::said(said.as_ref()),
            format!(
                "building the prober: {:?} {:?} false",
                Some(super::PROBER),
                Some(digest)
            )
        );
    }

    /// A module of the prober's that asks the archive for the release
    /// file `release`: what a module of another atomos changes.
    struct Asking(&'static str);

    impl atomos_modulekit::module::Module for Asking {
        fn id(&self) -> atomos_modulekit::module::ModuleId {
            atomos_modulekit::module::ModuleId::new("apt")
        }
        fn upstream(&self) -> Option<atomos_modulekit::upstream::Upstream> {
            Some(atomos_modulekit::upstream::Upstream {
                source: "Debian".to_owned(),
                asking: Ok(atomos_modulekit::upstream::Archive {
                    keyring: b"the keys".to_vec(),
                    releases: vec![atomos_modulekit::upstream::Release {
                        path: self.0.to_owned(),
                        indexes: vec!["main/binary-amd64/Packages".to_owned()],
                    }],
                }),
            })
        }
    }

    /// Modules whose one outside asks for `release`.
    fn asking(release: &'static str) -> atomos_modulekit::registry::Registry {
        atomos_modulekit::registry::Registry::new(vec![Box::new(Asking(release))], |_| {
            atomos_modulekit::registry::Derived::new([1; 32], true)
        })
        .expect("a registry")
    }

    const TRIXIE: &str = "debian/dists/trixie/InRelease";
    const SECURITY: &str = "debian-security/dists/trixie-security/InRelease";

    #[test]
    fn the_prober_is_built_from_its_own_lock_list_and_another_prober_starts_it_anew() {
        // Technique: state transition -- the same prober built again, then
        // another one. Oracle: the owner's rule of 2026-12-09 (a build is
        // reproducible from a lock list): the prober's lock list, beside
        // its configuration, is taken by every build of the same prober,
        // and raised only by another prober (the manual's "How a machine is tested", "The prober").
        let temporary = tempfile::tempdir().expect("a directory");
        let config = temporary.path().join("prober.atomos.yaml");
        let lock = crate::lock::kept_beside(&config);
        let inputs = super::prober_inputs(&lock);
        assert!(!inputs.fresh && inputs.record.is_none());
        assert!(
            matches!(inputs.lock, crate::lock::Taken::Own(path) if path == lock.as_path()),
            "its own lock list at {}",
            lock.display()
        );
        let built_from = super::BuiltFrom::of(&config, &asking(TRIXIE));
        // Another prober: its configuration written, what it is built from
        // last, and no lock list yet.
        built_from.lock_taken(&lock).expect("nothing to take away");
        assert_eq!(
            std::fs::read_to_string(&config).expect("written"),
            super::PROBER
        );
        assert_eq!(
            std::fs::read_to_string(temporary.path().join("prober.inputs")).expect("written"),
            built_from.digest
        );
        // The same prober: its lock list taken as its first build left it.
        std::fs::write(&lock, "the lock list of this prober\n").expect("written");
        built_from.lock_taken(&lock).expect("kept");
        assert_eq!(
            std::fs::read_to_string(&lock).expect("kept"),
            "the lock list of this prober\n"
        );
        // Another configuration in the cache: taken away.
        std::fs::write(&config, "the prober before\n").expect("written");
        built_from.lock_taken(&lock).expect("taken away");
        assert!(!lock.exists(), "the next build resolves it anew");
        // One that cannot be taken away is said, naming it, and the
        // configuration is left the other one: the next run takes it away
        // again.
        std::fs::write(&config, "the prober before\n").expect("written");
        std::fs::create_dir(&lock).expect("a directory in its place");
        let refused = built_from.lock_taken(&lock).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!("taking away {}", lock.display())
        );
        assert_eq!(
            std::fs::read_to_string(&config).expect("there"),
            "the prober before\n"
        );
        // A configuration, and a digest, that cannot be written are said,
        // naming each.
        std::fs::remove_dir(&lock).expect("taken away");
        let elsewhere = temporary.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("made");
        let (config, digest) = (
            elsewhere.join("prober.atomos.yaml"),
            elsewhere.join("prober.inputs"),
        );
        let built_from = super::BuiltFrom::of(&config, &asking(TRIXIE));
        std::fs::create_dir(&config).expect("in the way");
        let refused = built_from.lock_taken(&lock).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!("writing the prober's configuration to {}", config.display())
        );
        std::fs::remove_dir(&config).expect("taken away");
        std::fs::create_dir(&digest).expect("in the way");
        let refused = built_from.lock_taken(&lock).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "writing what the prober is built from to {}",
                digest.display()
            )
        );
    }

    #[test]
    fn modules_that_ask_another_archive_build_the_prober_from_a_lock_list_resolved_anew() {
        // Technique: state transition -- the prober built by one atomos,
        // then by one whose modules ask another release file, then by the
        // first again. Oracle: what the engine holds a lock list to
        // (`atomos_engine::upstream::recall`): a lock list resolved for
        // other modules is refused "the modules are not those it was built
        // with" (QA on I ed98d8fae4, build17, 2026-12-27: a slot's prober
        // cache kept across pins), so the prober's is keyed by what it is
        // built from and resolved anew under another key -- never refused,
        // never taken as it is.
        let temporary = tempfile::tempdir().expect("a directory");
        let config = temporary.path().join("prober.atomos.yaml");
        let lock = crate::lock::kept_beside(&config);
        let one = super::BuiltFrom::of(&config, &asking(TRIXIE));
        one.lock_taken(&lock).expect("the first prober");
        std::fs::write(&lock, "resolved for the first modules\n").expect("written");
        one.lock_taken(&lock).expect("asked again");
        assert_eq!(
            std::fs::read_to_string(&lock).expect("kept"),
            "resolved for the first modules\n"
        );
        // A module of the next atomos asks for another release file: the
        // same configuration, another prober.
        let other = super::BuiltFrom::of(&config, &asking(SECURITY));
        assert_eq!(
            std::fs::read_to_string(&config).expect("the same"),
            super::PROBER
        );
        other.lock_taken(&lock).expect("asked by the next atomos");
        assert!(!lock.exists(), "resolved anew for the modules that ask");
        assert_eq!(
            std::fs::read_to_string(temporary.path().join("prober.inputs")).expect("written"),
            other.digest
        );
        std::fs::write(&lock, "resolved for the other modules\n").expect("written");
        other.lock_taken(&lock).expect("asked again");
        assert_eq!(
            std::fs::read_to_string(&lock).expect("kept"),
            "resolved for the other modules\n"
        );
        // The first atomos again, as a slot that runs an older pin after a
        // newer: resolved anew once more.
        one.lock_taken(&lock).expect("asked by the first again");
        assert!(!lock.exists(), "resolved anew for the first modules");
    }

    #[test]
    fn a_second_test_waits_for_the_prober_the_first_is_building_and_says_so() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-lock-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let lock = at.join("prober.lock");
        let first = taken(&lock, || panic!("nobody had it")).expect("taken");
        // What the second says, in order: that it waits, once it found the
        // lock held, and that it took it. The first lets go once the second
        // said it waits -- an event, not a pause: a pause of 300 ms ran out
        // before the second had asked, under four test threads a processor,
        // and the second then took it without waiting (the flakes stage's
        // first trial, 2026-12-21).
        let (told, heard) = std::sync::mpsc::channel();
        let second = std::thread::spawn({
            let lock = lock.clone();
            move || {
                let waiting = told.clone();
                let held = taken(&lock, move || waiting.send("waits").expect("heard"))
                    .expect("taken after the first");
                told.send("took").expect("heard");
                drop(held);
            }
        });
        assert_eq!(
            heard.recv_timeout(Timeout::Answer.duration()),
            Ok("waits"),
            "the second said it waits while the first held it"
        );
        // And it does wait: the kernel lists it blocked on the lock, and it
        // has not taken it. A waiter's line names its process and the
        // lock's inode; the device beside it is the file system's own, which
        // is not the file's on Btrfs, so the process and the inode say it.
        // Looked for a poll apart, leaving the processor to the waiter.
        let inode =
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).expect("the lock"));
        let (blocked, process) = (format!(":{inode} "), format!(" {} ", std::process::id()));
        let until = std::time::Instant::now() + Timeout::Answer.duration();
        while !std::fs::read_to_string("/proc/locks")
            .expect("the kernel's locks")
            .lines()
            .any(|line| {
                line.contains("-> FLOCK") && line.contains(&blocked) && line.contains(&process)
            })
        {
            assert!(
                std::time::Instant::now() < until,
                "the second never blocked on the lock"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "a wait where the kernel says nothing: the second taker listed \
                          blocked on the lock in /proc/locks, a listing the kernel announces by \
                          no event, so the list is read again"
            )]
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            heard.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty),
            "the second took it while the first held it"
        );
        drop(first);
        assert_eq!(
            heard.recv_timeout(Timeout::Answer.duration()),
            Ok("took"),
            "the second took it once the first let go"
        );
        second.join().expect("joined");
    }

    #[test]
    fn a_test_image_is_reached_from_its_image_and_used_again_where_it_is_kept() {
        let directory = tempfile::tempdir().expect("a cache");
        let root = directory.path();
        std::fs::create_dir_all(root.join("tests")).expect("a cache");
        let image = root.join("gw.efi");
        std::fs::write(&image, b"an image").expect("an image");
        recorded_keeping(&image, &KEEPING, &[]);
        let roots = || {
            atomos_cache::roots::Roots::of(root)
                .all()
                .into_iter()
                .map(|found| found.root.expect("a root atomos wrote"))
                .collect::<Vec<_>>()
        };
        // Not kept yet: nothing to boot, and yet reached, so that the one
        // the test is about to make is kept.
        assert_eq!(
            kept_for_a_test(root, &image, "a-b.efi").expect("asked"),
            None
        );
        let reached = roots();
        assert_eq!(reached.len(), 1);
        assert_eq!(
            reached[0]
                .references
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["tests a-b.efi"]
        );
        // Kept: handed back, and used now.
        let kept = root.join("tests/a-b.efi");
        std::fs::write(
            &kept,
            atomos_engine::store::sealed_test_image("a-b.efi", b"fitted"),
        )
        .expect("kept");
        let long_ago = std::time::SystemTime::UNIX_EPOCH;
        std::fs::File::options()
            .write(true)
            .open(&kept)
            .and_then(|file| file.set_modified(long_ago))
            .expect("aged");
        assert_eq!(
            kept_for_a_test(root, &image, "a-b.efi")
                .expect("asked")
                .as_deref(),
            Some(&b"fitted"[..])
        );
        let used = std::fs::metadata(&kept)
            .and_then(|metadata| metadata.modified())
            .expect("a time");
        assert!(used > long_ago, "{used:?}");
        // Kept but not whole -- its bytes not the ones noted with them, or
        // kept under another name -- is a test image made again, never one
        // booted (Q-080).
        let mut damaged = atomos_engine::store::sealed_test_image("a-b.efi", b"fitted");
        *damaged.last_mut().expect("bytes") ^= 1;
        std::fs::write(&kept, &damaged).expect("damaged");
        assert_eq!(
            kept_for_a_test(root, &image, "a-b.efi").expect("asked"),
            None
        );
        std::fs::write(
            &kept,
            atomos_engine::store::sealed_test_image("a-x.efi", b"fitted"),
        )
        .expect("moved");
        assert_eq!(
            kept_for_a_test(root, &image, "a-b.efi").expect("asked"),
            None
        );
        // Another test image of the same image is reached beside it.
        assert_eq!(
            kept_for_a_test(root, &image, "a-c.efi").expect("asked"),
            None
        );
        assert_eq!(roots()[0].references.len(), 2);
        // Kept as something whose bytes cannot be read -- a directory opens
        // but reads as EISDIR -- is a test image made again, too.
        std::fs::create_dir(root.join("tests/a-e.efi")).expect("a directory");
        assert_eq!(
            kept_for_a_test(root, &image, "a-e.efi").expect("asked"),
            None
        );
        // An image that is no file reaches nothing, and says so.
        let said = kept_for_a_test(root, &root.join("gone.efi"), "a-d.efi").expect_err("no image");
        assert!(
            atomos_error::said(said.as_ref()).contains("keeping what"),
            "{said:?}"
        );
    }

    /// The record a build writes beside `image`, begun as `atomos build`
    /// begins every record, whose image keeps the packages `kept` -- and
    /// besides them those the removal of its tooling took out, `removed`,
    /// which its packages still name.
    pub(in crate::testing) fn recorded_keeping(image: &Path, kept: &[&str], removed: &[&str]) {
        let package = |name: &&str| atomos_engine::manifest::Package {
            name: (*name).to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: None,
            path: None,
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        };
        let record = atomos_engine::manifest::Manifest {
            packages: kept.iter().chain(removed).map(package).collect(),
            tooling: atomos_engine::manifest::Tooling {
                removed: removed.iter().map(|name| (*name).to_owned()).collect(),
                kept: Vec::new(),
            },
            ..crate::slot::tests::a_record_of("gw")
        };
        std::fs::write(image.with_extension("manifest.json"), record.json()).expect("a record");
    }

    /// What every image laid from Debian's packages keeps of what `testd`
    /// is linked against, Linux-PAM's among them since it asks PAM
    /// (`pam-asks`, decision 0039 as amended 2027-01-01).
    pub(in crate::testing) const KEEPING: [&str; 5] =
        ["libc6", "libgcc-s1", "libpam0g", "libssl3t64", "libzstd1"];

    /// Verifies: REQ-TESTIMAGE-11. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_that_keeps_no_package_of_what_testd_links_is_not_fitted() {
        // No record beside the image, one that keeps every package, one
        // whose tooling's removal took out one of them, one that names no
        // packages, and one that does not read.
        let directory = tempfile::tempdir().expect("a cache");
        let image = directory.path().join("gw.efi");
        let record = directory.path().join("gw.manifest.json");
        let unknown = super::keeps_what_testd_links(&image).expect_err("no record");
        assert!(
            atomos_error::said(unknown.as_ref()).starts_with(&format!(
                "no record beside {}, so what it keeps is not known",
                image.display()
            )),
            "{unknown:?}"
        );
        recorded_keeping(&image, &KEEPING, &["dpkg"]);
        super::keeps_what_testd_links(&image).expect("every package kept");
        recorded_keeping(&image, &KEEPING[..4], &["libzstd1"]);
        let lacking = super::keeps_what_testd_links(&image).expect_err("libzstd1 taken out");
        assert_eq!(
            atomos_error::said(lacking.as_ref()),
            format!(
                "{}: atomos-testd, which a test lays over it, is linked against libzstd.so.1 of \
                 libzstd1, which the image does not keep, as {} says: no test can be asked of it",
                image.display(),
                record.display()
            )
        );
        // An image without Linux-PAM -- a base line's -- while `testd`
        // links it.
        recorded_keeping(
            &image,
            &["libc6", "libgcc-s1", "libssl3t64", "libzstd1"],
            &[],
        );
        let unpammed = super::keeps_what_testd_links(&image).expect_err("no libpam0g");
        assert!(
            atomos_error::said(unpammed.as_ref()).contains(
                "is linked against libpam.so.0 of libpam0g, which the image does not keep"
            ),
            "{}",
            atomos_error::said(unpammed.as_ref())
        );
        std::fs::write(&record, "{}").expect("a record");
        let unnamed = super::keeps_what_testd_links(&image).expect_err("no packages");
        assert!(
            atomos_error::said(unnamed.as_ref()).ends_with("names no packages the image keeps"),
            "{unnamed:?}"
        );
        std::fs::remove_file(&record).expect("removed");
        std::fs::create_dir(&record).expect("a directory in its place");
        let unread = super::keeps_what_testd_links(&image).expect_err("unread");
        assert!(
            atomos_error::said(unread.as_ref())
                .starts_with(&format!("reading {}", record.display())),
            "{unread:?}"
        );
    }

    #[test]
    fn a_test_image_kept_already_is_booted_as_it_is_kept() {
        let directory = tempfile::tempdir().expect("a cache");
        let root = directory.path();
        let image = root.join("gw.efi");
        std::fs::write(&image, b"an image").expect("an image");
        recorded_keeping(&image, &KEEPING, &[]);
        let (shipped, testd) = (&b"the UKI that ships"[..], &b"the daemon"[..]);
        // Named as the test fitting names a test image, sealed as the
        // engine seals one.
        let alone = atomos_test_image::fitting::TestFitting::alone(testd);
        let named = |shipped: &[u8], fitting| {
            atomos_test_image::kept_as(shipped, &fitting).expect("a fitting that is kept")
        };
        let name = named(shipped, alone.clone());
        std::fs::create_dir_all(root.join("tests")).expect("a place");
        std::fs::write(
            root.join("tests").join(&name),
            atomos_engine::store::sealed_test_image(&name, b"made before"),
        )
        .expect("kept");
        assert_eq!(
            super::fitted_for_a_test(
                root,
                (&image, shipped),
                super::Daemon::of(testd, &[]),
                (None, None)
            )
            .expect("kept"),
            b"made before"
        );
        // One that stands in for atomos Setup is another image, kept under
        // a name of its own, and a newer stand-in under another again
        // (decision 0258 as amended 2026-12-23).
        let setup = &b"the stand-in"[..];
        let standing_in = |program, way| atomos_test_image::fitting::TestFitting {
            setup: Some((program, way)),
            ..alone.clone()
        };
        let stood_in = named(
            shipped,
            standing_in(setup, atomos_config::schema::vault::Unlock::Tpm),
        );
        assert_ne!(stood_in, name);
        assert_ne!(
            named(
                shipped,
                standing_in(
                    &b"a newer stand-in"[..],
                    atomos_config::schema::vault::Unlock::Tpm
                )
            ),
            stood_in
        );
        // And a vault that opens another way is another image again.
        assert_ne!(
            named(
                shipped,
                standing_in(setup, atomos_config::schema::vault::Unlock::Passphrase)
            ),
            stood_in
        );
        std::fs::write(
            root.join("tests").join(&stood_in),
            atomos_engine::store::sealed_test_image(&stood_in, b"made with Setup's stand-in"),
        )
        .expect("kept");
        assert_eq!(
            super::fitted_for_a_test(
                root,
                (&image, shipped),
                super::Daemon::of(testd, &[]),
                (
                    Some((setup, atomos_config::schema::vault::Unlock::Tpm)),
                    None
                )
            )
            .expect("kept"),
            b"made with Setup's stand-in"
        );
        // One made anew from what is no image that ships: refused, and
        // nothing kept under its name.
        let refused = super::fitted_for_a_test(
            root,
            (&image, b"#!/bin/sh"),
            super::Daemon::of(testd, &[]),
            (
                Some((setup, atomos_config::schema::vault::Unlock::Passphrase)),
                None,
            ),
        )
        .expect_err("no UKI");
        assert!(
            atomos_error::said(refused.as_ref())
                .starts_with("making the image a test boots from the one that ships"),
            "{refused:?}"
        );
        let kept: Vec<_> = std::fs::read_dir(root.join("tests"))
            .expect("read")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(kept.len(), 2, "{kept:?}");
        // Another daemon, or the image of another UKI, is another name.
        assert_ne!(
            named(
                shipped,
                atomos_test_image::fitting::TestFitting::alone(b"a newer daemon")
            ),
            name
        );
        assert_ne!(named(&b"another UKI"[..], alone), name);
    }

    #[test]
    fn a_test_image_holding_its_copies_to_a_record_is_another() {
        // An image that holds its copies to a record of their sources is
        // another, and another record another again (roadmap M3.227).
        let shipped = &b"the UKI that ships"[..];
        let alone = atomos_test_image::fitting::TestFitting::alone(&b"the daemon"[..]);
        let named = |fitting| {
            atomos_test_image::kept_as(shipped, &fitting).expect("a fitting that is kept")
        };
        let copying = |record| atomos_test_image::fitting::TestFitting {
            sources: Some(record),
            ..alone.clone()
        };
        let copied = named(copying(""));
        assert_ne!(copied, named(alone.clone()));
        assert_ne!(named(copying("directory\t/srv\t\t-\t-\n")), copied);
    }

    /// A UKI as a build lays one out, of a stub at its least: each section
    /// the fitting of a test image carries over, and an initrd last.
    fn a_uki_to_fit() -> Vec<u8> {
        use atomos_image::uki::{Payload, Section, open};
        let payloads: Vec<Payload<'_>> = [
            (Section::OsRelease, &b"ID=atomos\n"[..]),
            (Section::Cmdline, b"quiet"),
            (Section::Uname, b"6.12.0"),
            (Section::Claims, b"the claims\n"),
            (Section::Networks, b"the networks\n"),
            (Section::World, b"the world\n"),
            (Section::Breakers, b"the breakers\n"),
            (Section::Linux, b"a kernel"),
        ]
        .into_iter()
        .map(|(section, data)| Payload { section, data })
        .collect();
        let (mut uki, opened) = open(
            &atomos_testkit::uki::stub(),
            &payloads,
            Section::Initrd,
            &[],
        )
        .expect("opened");
        uki.extend_from_slice(b"an initrd");
        opened.close(uki).expect("closed")
    }

    #[test]
    fn a_test_image_not_kept_is_made_kept_sealed_and_then_served_as_kept() {
        // Technique: state transition (absent -> made and kept -> served),
        // and error guessing (an image that is no UKI); oracle: Q-184 (a
        // test image is kept in the cache, never beside the image) and
        // Q-080 (kept whole -- sealed -- or made again).
        let directory = tempfile::tempdir().expect("a cache");
        let root = directory.path();
        let image = root.join("gw.efi");
        std::fs::write(&image, b"an image").expect("an image");
        recorded_keeping(&image, &KEEPING, &[]);
        let shipped = a_uki_to_fit();
        let testd = super::Daemon::of(b"the daemon", &[]);
        let made =
            super::fitted_for_a_test(root, (&image, &shipped), testd, (None, None)).expect("made");
        assert_eq!(
            made,
            atomos_test_image::tested(&shipped, &testd.fitting()).expect("fitted")
        );
        let name = atomos_test_image::kept_as(&shipped, &testd.fitting()).expect("kept");
        let kept = std::fs::read(root.join("tests").join(&name)).expect("kept in the cache");
        assert_eq!(kept, atomos_engine::store::sealed_test_image(&name, &made));
        let left: Vec<_> = std::fs::read_dir(root.join("tests"))
            .expect("the place")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(
            left,
            [std::ffi::OsString::from(&name)],
            "no partial file left"
        );
        assert_eq!(
            super::fitted_for_a_test(root, (&image, &shipped), testd, (None, None))
                .expect("served"),
            made
        );
        // Handed the certificates a version is admitted by, the run's own
        // key's among them (roadmap M8.51): they are in the image made, and
        // it is kept under a name of its own -- another run's key, another
        // name -- then served as kept for the run's next boot of it.
        let signers = "-----BEGIN CERTIFICATE-----\nthe run's\n-----END CERTIFICATE-----\n";
        let admitting = testd.admitting(signers);
        let vouched = super::fitted_for_a_test(root, (&image, &shipped), admitting, (None, None))
            .expect("made");
        assert_eq!(
            vouched,
            atomos_test_image::tested(&shipped, &admitting.fitting()).expect("fitted")
        );
        assert!(
            vouched
                .windows(signers.len())
                .any(|window| window == signers.as_bytes())
        );
        let named = atomos_test_image::kept_as(&shipped, &admitting.fitting()).expect("kept");
        assert_ne!(named, name);
        assert_ne!(
            Some(named.clone()),
            atomos_test_image::kept_as(&shipped, &testd.admitting("another run's").fitting())
        );
        assert_eq!(
            std::fs::read(root.join("tests").join(&named)).expect("kept in the cache"),
            atomos_engine::store::sealed_test_image(&named, &vouched)
        );
        assert_eq!(
            super::fitted_for_a_test(root, (&image, &shipped), admitting, (None, None))
                .expect("served"),
            vouched
        );
        // An image that is no UKI is refused, and nothing is kept for it.
        let refused = super::fitted_for_a_test(root, (&image, b"#!/bin/sh"), testd, (None, None))
            .expect_err("no UKI");
        assert!(
            atomos_error::said(refused.as_ref())
                .starts_with("making the image a test boots from the one that ships"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        assert!(
            !root
                .join("tests")
                .join(atomos_test_image::kept_as(b"#!/bin/sh", &testd.fitting()).expect("kept"))
                .exists()
        );
    }

    #[test]
    fn an_image_whose_tests_place_files_is_never_kept_in_the_cache() {
        // Roadmap M3.151, QA's security review -- requirement: a file a test
        // places may be a project's secret, and the cache is no place of the
        // project's: an image carrying one is the run's own, made for it and
        // never kept, as one carrying the copy of a vault is not. Technique:
        // equivalence partitions of the daemon handed -- with files to
        // place, and without -- on a cache that holds nothing yet. Oracles:
        // the cache's directory of test images, which the test image with
        // files never makes, and the making, which both ask for.
        let directory = tempfile::tempdir().expect("a cache");
        let root = directory.path();
        let image = root.join("gw.efi");
        std::fs::write(&image, b"an image").expect("an image");
        recorded_keeping(&image, &KEEPING, &[]);
        let laid = [super::super::fixtures::Laid {
            claim: "tests:imported".to_owned(),
            to: "/srv/import/token".to_owned(),
            mode: 0o600,
            owner: "root".to_owned(),
            from: "token".to_owned(),
            content: b"a secret".to_vec(),
        }];
        let (shipped, testd) = (&b"no UKI"[..], &b"the daemon"[..]);
        let making = "making the image a test boots from the one that ships";
        // With the stand-in for atomos Setup or without (decision 0258): a
        // test image of files a test places is the run's own either way.
        for setup in [
            None,
            Some((
                &b"the stand-in"[..],
                atomos_config::schema::vault::Unlock::Tpm,
            )),
        ] {
            let placing = super::fitted_for_a_test(
                root,
                (&image, shipped),
                super::Daemon::of(testd, &laid),
                (setup, None),
            )
            .expect_err("no UKI to make it of");
            assert!(
                atomos_error::said(placing.as_ref()).starts_with(making),
                "{setup:?}: {placing:?}"
            );
            assert!(
                !root.join("tests").exists(),
                "{setup:?}: nothing of it in the cache"
            );
        }
        // Without files to place, the cache is where it is looked for.
        let plain = super::fitted_for_a_test(
            root,
            (&image, shipped),
            super::Daemon::of(testd, &[]),
            (None, None),
        )
        .expect_err("no UKI to make it of");
        assert!(
            atomos_error::said(plain.as_ref()).starts_with(making),
            "{plain:?}"
        );
        assert!(root.join("tests").is_dir());
    }

    #[test]
    fn the_prober_s_record_reaches_the_downloads_it_shares_and_nothing_else() {
        let directory = tempfile::tempdir().expect("a cache");
        let root = directory.path();
        let record = root.join("prober.manifest.json");
        std::fs::write(&record, b"{}").expect("a record");
        let cached = [
            atomos_cache::usage::Reference::new("blobs", "aa"),
            atomos_cache::usage::Reference::new("packages/pool", "bb.deb"),
            atomos_cache::usage::Reference::new("steps", "cc"),
        ]
        .into_iter()
        .collect();
        shared_with(root, &record, &cached).expect("registered");
        let found = atomos_cache::roots::Roots::of(root).all();
        assert_eq!(found.len(), 1);
        let reached = &found[0]
            .root
            .as_ref()
            .expect("a root atomos wrote")
            .references;
        assert_eq!(
            reached.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["blobs aa", "packages/pool bb.deb"]
        );
    }
}
