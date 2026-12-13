// SPDX-License-Identifier: Apache-2.0

//! A whole build, from the base image to the file a machine starts from, that
//! reaches no network ([`common::offline`]): its base image had by its digest
//! from a cache, its packages from the test archive on the loopback, verified
//! against the archive's own key, and installed by dpkg in the build sandbox
//! as a build installs them -- with the subordinate ids mapped, as in
//! production. What it says of itself afterwards is what this asks: the
//! warnings, the lock list it leaves, what it upgraded of the base image, what
//! the cache could not keep, and each step it said.
//!
//! This test binary is both halves of the sandbox, as `tests/sandbox.rs` is:
//! run with the sentinel it is the inside, and without it the test.

mod common;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use atomos_config::schema::Artefact;
use atomos_engine::build::{self, Built, Delivery};
use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::progress::{Ended, Progress};
use atomos_engine::sandbox::Sandbox;
use atomos_engine::store::Cache;
use atomos_engine::upstream::Asked;
use atomos_engine::variables::Filled;
use atomos_engine::{deliver, material, outputs};
use atomos_image::sparse::Sink;
use atomos_modulekit::module::Module;
use atomos_modulekit::sources::Sources;

use common::modules::Writes;
use common::offline::{
    BUSYBOX, GREETING, GREETING_IN_THE_BASE, INSTALLING, Installs, ONLY_IN_THE_BASE, RESCUE,
    Served, keep_the_base_image,
};

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// The machine most builds here are of: it asks for an installer medium
/// besides its UKI, which nothing builds yet and every build says.
const MACHINE: &str = "name: gw\noutputs:\n  - uki\n  - live_installer\n";

/// A machine whose vault opens at boot, for its provider's password, and
/// keeps its runtime half on its pool.
const VAULTED: &str = "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    \
                       address: pppoe\n    internet: exposed\n    pppoe:\n      \
                       username: atomos\n      password: vault:isp\nstorage:\n  pools:\n    \
                       - name: data\n      disks: 1\n      mirrored: false\n      \
                       subvolumes:\n        - name: home\n          path: /srv/home\n\
                       vault:\n  unlock: passphrase\n";

/// A test, given the directory it may work in.
type Test = fn(&Path);

/// Every test, by what it shows.
const TESTS: &[(&str, Test)] = &[
    (
        "a build installs from the archive in the sandbox and says what it did",
        installs_and_says,
    ),
    (
        "a second build takes every step from the cache and fetches no package again",
        from_the_cache,
    ),
    (
        "a build held to the lock list it wrote installs what it pins and writes none back",
        held_to_its_lock_list,
    ),
    (
        "a build held to a lock list that pins nothing it installs is refused",
        held_to_too_little,
    ),
    (
        "an archive without a rescue shell is said, and the image carries none",
        without_a_rescue_shell,
    ),
    (
        "a build whose archive cannot be reached builds from what an earlier one heard, and says \
         so",
        archive_unreachable,
    ),
    (
        "a package the archive does not have is refused before anything is installed",
        unknown_package,
    ),
    (
        "what the cache could not keep is said, and the build goes on",
        cache_unkept,
    ),
    (
        "a build whose archive has never answered is refused before a step runs, saying why",
        archive_never_answered,
    ),
    (
        "a machine that installs nothing asks no archive and carries no rescue shell",
        installs_nothing,
    ),
    (
        "a vault that opens at boot goes into the image, and one not handed over is refused",
        a_vault_carried,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        return common::sandbox_inside(&arguments);
    }

    // `skipped: ` is the shape the pipeline reports as a named skip: a test
    // binary with no harness has no other way to say it did not run.
    if !Path::new(BUSYBOX).exists() {
        println!("skipped: {BUSYBOX} is not installed, and the base image is made around it");
        return ExitCode::SUCCESS;
    }
    // What a build says of what it did is logged, some of it from threads of
    // its own, so whatever listens has to listen everywhere.
    common::heard::listen();

    let mut failed = 0;
    let mut passed = 0;
    for (name, test) in TESTS {
        let temporary = common::directory(name);
        let outcome = std::panic::catch_unwind(|| test(temporary.path()));
        if outcome.is_ok() {
            println!("ok: {name}");
            passed += 1;
        } else {
            println!("FAILED: {name}");
            failed += 1;
        }
    }

    // The line the pipeline counts, in the shape the harness would have
    // printed it.
    let verdict = if failed == 0 { "ok" } else { "FAILED" };
    println!("test result: {verdict}. {passed} passed; {failed} failed;");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Whoever watches a build, keeping each stage's beginning and end.
#[derive(Default)]
struct Watching(Mutex<Vec<(usize, Option<Ended>)>>);

impl Progress for Watching {
    fn began(&self, stage: usize) {
        self.0
            .lock()
            .expect("held by nobody else")
            .push((stage, None));
    }
    fn ended(&self, stage: usize, how: Ended) {
        self.0
            .lock()
            .expect("held by nobody else")
            .push((stage, Some(how)));
    }
}

/// Where a build writes its files: a directory, one file a format.
struct Files(PathBuf);

impl outputs::Outputs for Files {
    fn open(&mut self, artefact: Artefact) -> std::io::Result<Box<dyn Sink + Send>> {
        Ok(Box::new(std::fs::File::create(
            self.0.join(format!("gw.{}", artefact.word())),
        )?))
    }
}

/// What one build of a test is made of besides its directory: the machine,
/// the archive's root, what its package step reads and installs -- or that
/// it has none -- the lock list it takes, and how, and the vault it is
/// handed.
struct Building {
    machine: &'static str,
    root: String,
    components: &'static [&'static str],
    names: Option<&'static [&'static str]>,
    lock: Lock,
    mode: Mode,
    vault: Option<&'static str>,
}

impl Building {
    /// A build of [`MACHINE`] from the archive at `root`, both its
    /// components, installing the greeting, keeping the lock list `lock`.
    fn of(root: String, lock: Lock) -> Self {
        Self {
            machine: MACHINE,
            root,
            components: &["main", "rescue"],
            names: Some(&[GREETING.name]),
            lock,
            mode: Mode::Kept,
            vault: None,
        }
    }
}

/// The variable every build here is rendered with, for its record.
fn site() -> Filled {
    Filled {
        name: "site".to_owned(),
        from: "a literal".to_owned(),
        value: "office".to_owned(),
    }
}

/// What a build said as it went, and what it came to.
struct Outcome {
    built: Result<Built, build::Error>,
    stages: Vec<String>,
    watched: Vec<(usize, Option<Ended>)>,
}

/// One whole build in `work`, on `cache` and with the sandbox's packages
/// kept there, as `asked` says.
fn a_whole_build(work: &Path, cache: &Cache, asked: Building) -> Outcome {
    let config = common::config(asked.machine);
    let mut modules: Vec<Box<dyn Module>> = Vec::new();
    if let Some(names) = asked.names {
        modules.push(Box::new(Installs {
            root: asked.root,
            components: asked.components,
            names,
        }));
    }
    modules.push(Box::new(Writes {
        id: "marks",
        after: if asked.names.is_some() {
            &["installs"]
        } else {
            &[]
        },
        installs: false,
    }));
    let registry = common::registry(modules);
    let sources = Sources::new(work);
    let sandbox = Sandbox::with_helper(
        work.join("sandbox"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
    .with_packages(work.join("packages"));
    let material = material::Material::produced(
        &material::Material::wanted(&config),
        &material::Given::new(),
    )
    .expect("nothing to make");
    let prepared = build::prepare(&config, &registry, &sources, material)
        .expect("a plan")
        .locked(Some(Locking {
            lock: asked.lock,
            image: "gw".to_owned(),
            mode: asked.mode,
        }));
    let stages = prepared.stages(&config).names().to_vec();
    let watching = Watching::default();
    let written = work.join("written");
    std::fs::create_dir_all(&written).expect("a directory for the files");
    let program = common::init();
    let built = build::build(
        (&config, &registry, &sources),
        &sandbox,
        cache,
        prepared,
        Delivery {
            init: &program,
            pools: config.is_persistent().then_some(program.as_slice()),
            vault: asked.vault.map(|vault| deliver::Vaulted {
                keyring: &program,
                dyndns: None,
                vault,
            }),
            variables: &[site()],
            progress: &watching,
            signer: None,
            ends: None,
        },
        &mut Files(written),
    );
    Outcome {
        built,
        stages,
        watched: watching.0.into_inner().expect("held by nobody else"),
    }
}

/// A cache in `work`, with the base image kept in it, and a lock list that
/// names that base image alone.
fn cache_with_the_base(work: &Path) -> (Cache, Lock) {
    let cache = Cache::at(work.join("cache")).expect("a usable cache");
    let digest = keep_the_base_image(&cache);
    (cache, Lock::of(Some(digest), Vec::new(), Vec::new()))
}

/// The build, or the test fails saying why it was not.
fn finished(outcome: &Outcome) -> &Built {
    outcome
        .built
        .as_ref()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(error)))
}

/// The ids of what a build said, but the end of its Debian's support, which
/// depends on the day the test runs.
fn said_ids(built: &Built) -> Vec<&'static str> {
    built
        .warnings
        .iter()
        .map(|said| said.warning.id())
        .filter(|id| *id != "debian-support-ending")
        .collect()
}

/// The names and versions of what the image holds, as its record names them.
fn holds(built: &Built) -> Vec<(String, String, bool)> {
    built
        .manifest
        .packages
        .iter()
        .map(|package| {
            (
                package.name.clone(),
                package.version.clone(),
                package.sha256.is_some(),
            )
        })
        .collect()
}

/// Whoever watched `outcome` heard every stage of it begin, in order, and
/// end.
fn every_stage_began_and_ended(outcome: &Outcome) {
    let began: Vec<usize> = outcome
        .watched
        .iter()
        .filter(|(_, ended)| ended.is_none())
        .map(|(stage, _)| *stage)
        .collect();
    assert_eq!(began, (0..outcome.stages.len()).collect::<Vec<_>>());
    for stage in 0..outcome.stages.len() {
        assert!(
            outcome.watched.contains(&(stage, Some(Ended::Ran)))
                || outcome
                    .watched
                    .contains(&(stage, Some(Ended::FromTheCache))),
            "{} began and never ended: {:?}",
            outcome.stages[stage],
            outcome.watched
        );
    }
}

/// What a build of [`Building::of`] told the log, `logged`, of `built`: what
/// the package step may take besides its limit for what it fetches -- the
/// greeting once, upgrade and install alike -- how the steps went, what was
/// upgraded, what was packed and what was written.
fn the_log_said(logged: &[String], built: &Built) {
    let line = |start: &str| logged.iter().any(|line| line.starts_with(start));
    assert!(
        line(&format!(
            "step 1: 1 package(s), {} bytes fetched",
            GREETING.size()
        )),
        "{logged:#?}"
    );
    assert!(
        line("the steps: 2 ran, 0 from the cache, in "),
        "{logged:#?}"
    );
    assert!(
        line("1 of the base image's 2 packages upgraded"),
        "{logged:#?}"
    );
    assert!(
        line(&format!(
            "packed: {} paths into a root filesystem of {} bytes and an image of {} bytes",
            built.entries, built.root, built.bytes
        )),
        "{logged:#?}"
    );
    assert!(
        line(&format!("wrote uki of {} bytes in ", built.bytes)),
        "{logged:#?}"
    );
}

/// What a build of [`Building::of`] left in the image, as its record says:
/// the greeting upgraded by dpkg in the sandbox -- its maintainer script ran
/// there, or the step would have failed -- the base image's own package,
/// which no index names, without a checksum, and the rescue shell, out of
/// its package, in the initramfs.
fn upgraded_the_greeting(built: &Built) {
    let mut held = holds(built);
    held.sort();
    assert_eq!(
        held,
        [
            (ONLY_IN_THE_BASE.to_owned(), "3.6.7".to_owned(), false),
            (GREETING.name.to_owned(), GREETING.version.to_owned(), true),
        ]
    );
    let upgraded: Vec<(&str, &str, &str)> = built
        .manifest
        .upgraded
        .iter()
        .map(|one| (one.name.as_str(), one.from.as_str(), one.to.as_str()))
        .collect();
    assert_eq!(
        upgraded,
        [(GREETING.name, GREETING_IN_THE_BASE, GREETING.version)]
    );
    // The rescue shell, out of its package, in the initramfs.
    let initramfs: Vec<(&str, &str)> = built
        .manifest
        .initramfs
        .iter()
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect();
    assert_eq!(initramfs, [(RESCUE.name, RESCUE.version)]);
}

// --- the tests ---------------------------------------------------------

fn installs_and_says(work: &Path) {
    let served = Served::start();
    let (cache, lock) = cache_with_the_base(work);
    let digest = lock.base().expect("named").to_owned();
    let before = common::heard::heard().len();
    let outcome = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let built = finished(&outcome);
    let logged: Vec<String> = common::heard::heard()
        .split_off(before)
        .into_iter()
        .map(|(_, line)| line)
        .collect();

    // The base image by the digest the lock list names, of the one Debian.
    assert_eq!(built.base, digest);
    assert_eq!(built.release, "trixie");
    assert_eq!(built.manifest.base.digest, digest);

    // Every step ran, and said so in its order.
    assert_eq!(built.report.ran, [INSTALLING, "write marks"]);
    assert!(built.report.reused.is_empty(), "{:?}", built.report);
    assert_eq!(built.report.from_cache, [false, false]);
    assert!(
        built.report.unstored.is_empty(),
        "a cache that keeps everything: {:?}",
        built.report.unstored
    );
    // And whoever watched heard every stage begin and end, in order, the
    // sandbox asked for first.
    assert_eq!(outcome.stages[0], "Check build sandbox");
    every_stage_began_and_ended(&outcome);

    // The archive as it is now, verified, and what it said kept in the record.
    let Asked::Answered {
        source, releases, ..
    } = &built.upstream
    else {
        panic!("the archive answered: {:?}", built.upstream);
    };
    assert_eq!(source, "the test archive");
    assert_eq!(releases.len(), 1);
    assert_eq!(
        releases[0].url,
        format!("{}/dists/trixie/InRelease", served.root())
    );

    // What the image holds, and what of it was upgraded.
    upgraded_the_greeting(built);

    // What it says: the installer medium it does not build, and the package
    // recorded without its checksum -- in the record too, as said.
    assert_eq!(
        said_ids(built),
        ["unbuilt-live-installer", "packages-without-checksum"]
    );
    let unnamed = &built.warnings[1].warning.text;
    assert!(
        unnamed.starts_with("1 installed package(s)") && unnamed.ends_with(ONLY_IN_THE_BASE),
        "{unnamed}"
    );
    let recorded: Vec<&str> = built.manifest.warnings.iter().map(|one| one.id).collect();
    assert_eq!(
        recorded
            .into_iter()
            .filter(|id| *id != "debian-support-ending")
            .collect::<Vec<_>>(),
        said_ids(built)
    );

    // The lock list it leaves: the base image, the archive's state, and every
    // package it installs, each for this machine.
    let lock = built.lock.as_ref().expect("a build that keeps it");
    assert_eq!(lock.base(), Some(digest.as_str()));
    assert_eq!(lock.state(), built.upstream.state());
    let pinned: Vec<(&str, &str, &str)> = lock
        .pinned_for("gw")
        .map(|package| {
            (
                package.name.as_str(),
                package.version.as_str(),
                package.url.as_str(),
            )
        })
        .collect();
    let at = |package: &common::offline::Package| format!("{}/{}", served.root(), package.file);
    assert_eq!(
        pinned,
        [
            (RESCUE.name, RESCUE.version, at(&RESCUE).as_str()),
            (GREETING.name, GREETING.version, at(&GREETING).as_str()),
        ]
    );

    // The file a machine starts from, written where it was asked to be, and
    // the system for its slot, recorded beside it (decision 0061).
    let formats: Vec<&str> = built.outputs.iter().map(|output| output.format).collect();
    assert_eq!(formats, ["uki", "root", "root-verity"]);
    assert_eq!(built.outputs[1].bytes, built.system.image.len() as u64);
    let uki = std::fs::read(work.join("written/gw.uki")).expect("written");
    assert_eq!(&uki[..2], b"MZ");
    assert_eq!(uki.len() as u64, built.bytes);
    assert_eq!(built.outputs[0].bytes, built.bytes);

    // Each file fetched once, every package by the address the index names.
    assert_eq!(served.fetched(GREETING.file), 1);
    assert_eq!(served.fetched(RESCUE.file), 1);
    assert_eq!(served.fetched("dists/trixie/InRelease"), 1);

    // The variable it was rendered with, in its record.
    let variables: Vec<(&str, &str, &str)> = built
        .manifest
        .variables
        .iter()
        .map(|one| (one.name.as_str(), one.from.as_str(), one.value.as_str()))
        .collect();
    assert_eq!(variables, [("site", "a literal", "office")]);

    // And what the log was told.
    the_log_said(&logged, built);
}

fn from_the_cache(work: &Path) {
    let served = Served::start();
    let (cache, lock) = cache_with_the_base(work);
    let first = a_whole_build(work, &cache, Building::of(served.root(), lock.clone()));
    let first = finished(&first);
    let second = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let built = finished(&second);

    assert!(built.report.ran.is_empty(), "{:?}", built.report);
    assert_eq!(built.report.reused, [INSTALLING, "write marks"]);
    assert!(
        built.manifest.steps.iter().all(|step| step.from_cache),
        "{:?}",
        built.manifest.steps
    );
    // Said as taken from the cache, each step.
    let steps = second
        .stages
        .iter()
        .position(|name| name.contains(INSTALLING))
        .expect("the step's stage");
    assert!(
        second.watched.contains(&(steps, Some(Ended::FromTheCache))),
        "{:?}",
        second.watched
    );
    // What it upgraded is known all the same, and the image is the same one.
    assert_eq!(built.manifest.upgraded, first.manifest.upgraded);
    assert_eq!(holds(built), holds(first));
    assert_eq!(built.lock, first.lock);
    assert_eq!(said_ids(built), said_ids(first));
    // The archive asked again, as every build asks it; nothing fetched again
    // that the cache keeps.
    assert_eq!(served.fetched("dists/trixie/InRelease"), 2);
    assert_eq!(served.fetched(GREETING.file), 1);
    assert_eq!(served.fetched(RESCUE.file), 1);
}

fn held_to_its_lock_list(work: &Path) {
    let served = Served::start();
    let (cache, lock) = cache_with_the_base(work);
    let kept = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let written = finished(&kept).lock.clone().expect("a lock list");

    // On a cache of its own, so that its steps run again, held to the list.
    let elsewhere = work.join("elsewhere");
    let (cache, _) = cache_with_the_base(&elsewhere);
    let held = a_whole_build(
        &elsewhere,
        &cache,
        Building {
            mode: Mode::Held,
            ..Building::of(served.root(), written)
        },
    );
    let built = finished(&held);
    assert_eq!(built.report.ran, [INSTALLING, "write marks"]);
    assert_eq!(built.lock, None, "held to it, a build writes none back");
    assert_eq!(holds(built), holds(finished(&kept)));
}

fn held_to_too_little(work: &Path) {
    let served = Served::start();
    let (cache, lock) = cache_with_the_base(work);
    let kept = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let written = finished(&kept).lock.clone().expect("a lock list");
    // The archive's state as it was, and no package pinned.
    let bare = Lock::of(
        written.base().map(str::to_owned),
        written.releases().to_vec(),
        Vec::new(),
    );

    let elsewhere = work.join("elsewhere");
    let (cache, _) = cache_with_the_base(&elsewhere);
    let refused = a_whole_build(
        &elsewhere,
        &cache,
        Building {
            mode: Mode::Held,
            ..Building::of(served.root(), bare)
        },
    );
    let Err(error) = refused.built else {
        panic!("a build held to a list that pins nothing it installs went on");
    };
    let said = atomos_journal::said(&error);
    assert!(
        said.contains(&format!(
            "not as locked: the programs want {}/{}",
            served.root(),
            GREETING.file
        )),
        "{said}"
    );
    assert!(
        said.contains("which the lock list does not pin for gw"),
        "{said}"
    );
}

fn without_a_rescue_shell(work: &Path) {
    let served = Served::start();
    let (cache, lock) = cache_with_the_base(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            components: &["main"],
            ..Building::of(served.root(), lock)
        },
    );
    let built = finished(&outcome);
    assert_eq!(
        said_ids(built),
        [
            "unbuilt-live-installer",
            "no-rescue-shell",
            "packages-without-checksum"
        ]
    );
    let none = &built.warnings[1].warning.text;
    assert!(
        none.contains("`atomos.rescue` on this image's command line would find nothing"),
        "{none}"
    );
    assert_eq!(built.manifest.initramfs, Vec::new());
    let pinned: Vec<&str> = built
        .lock
        .as_ref()
        .expect("a lock list")
        .pinned_for("gw")
        .map(|package| package.name.as_str())
        .collect();
    assert_eq!(pinned, [GREETING.name]);
    assert_eq!(served.fetched(RESCUE.file), 0);
}

fn archive_unreachable(work: &Path) {
    let (cache, lock) = cache_with_the_base(work);
    let served = Served::start();
    let root = served.root();
    let first = a_whole_build(work, &cache, Building::of(root.clone(), lock.clone()));
    let first = finished(&first);
    // Nothing answers there any more.
    drop(served);

    let outcome = a_whole_build(work, &cache, Building::of(root, lock));
    let built = finished(&outcome);
    let Asked::Remembered { state, .. } = &built.upstream else {
        panic!("the archive's last answer: {:?}", built.upstream);
    };
    assert_eq!(Some(*state), first.upstream.state());
    assert_eq!(
        said_ids(built),
        [
            "unbuilt-live-installer",
            "archive-not-asked",
            "packages-without-checksum"
        ]
    );
    let text = &built.warnings[1].warning.text;
    assert!(
        text.starts_with("the test archive could not be asked")
            && text.contains("security updates published since then are not in this image"),
        "{text}"
    );
    // Every step from the cache, as of that answer, and the same image.
    assert_eq!(built.report.reused, [INSTALLING, "write marks"]);
    assert_eq!(holds(built), holds(first));
    assert_eq!(built.manifest.initramfs, first.manifest.initramfs);
}

fn unknown_package(work: &Path) {
    let served = Served::start();
    let (cache, lock) = cache_with_the_base(work);
    let refused = a_whole_build(
        work,
        &cache,
        Building {
            names: Some(&["greetings"]),
            ..Building::of(served.root(), lock)
        },
    );
    let Err(error) = refused.built else {
        panic!("a package nobody has was installed");
    };
    assert!(matches!(error, build::Error::Unknown(_)), "{error:?}");
    let said = error.to_string();
    assert!(
        said.contains(&format!(
            "`greetings`, which the step `{INSTALLING}` asks for (`greeting` is a package)"
        )),
        "{said}"
    );
    assert_eq!(served.fetched(GREETING.file), 0, "nothing was installed");
}

fn cache_unkept(work: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let served = Served::start();
    let (cache, lock) = cache_with_the_base(work);
    // A cache that reads and keeps nothing more: every directory of it.
    let directories: Vec<PathBuf> = walk(&work.join("cache"));
    for directory in &directories {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o555))
            .expect("made read-only");
    }
    let outcome = a_whole_build(work, &cache, Building::of(served.root(), lock));
    for directory in &directories {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755))
            .expect("made writable again, for the directory to go");
    }
    let built = finished(&outcome);
    let unstored: Vec<&str> = built
        .report
        .unstored
        .iter()
        .map(|unstored| unstored.summary.as_str())
        .collect();
    assert!(
        unstored.contains(&"the base image, folded into a tree")
            && unstored.contains(&"the packed image"),
        "{unstored:?}"
    );
    assert_eq!(built.report.ran, [INSTALLING, "write marks"]);
}

/// Every directory under `root`, itself included, deepest last.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = vec![root.to_owned()];
    let mut at = 0;
    while let Some(directory) = found.get(at).cloned() {
        at += 1;
        for entry in std::fs::read_dir(&directory).expect("a directory") {
            let entry = entry.expect("an entry");
            if entry.file_type().expect("a kind").is_dir() {
                found.push(entry.path());
            }
        }
    }
    found
}

fn archive_never_answered(work: &Path) {
    let (cache, lock) = cache_with_the_base(work);
    // An archive that was there, and is not: nothing answers at its address,
    // and this cache never heard it.
    let root = Served::start().root();
    let refused = a_whole_build(work, &cache, Building::of(root.clone(), lock));
    let Err(error) = refused.built else {
        panic!("a build installed from an archive nobody heard");
    };
    assert!(matches!(error, build::Error::IndexesUnread(_)), "{error:?}");
    let said = error.to_string();
    assert!(
        said.contains(&format!(
            "the archive could not be asked, and no earlier build's answer is kept: \
             {root}/dists/trixie/InRelease"
        )) && said.contains("Build again once the archive can be reached"),
        "{said}"
    );
    // Before any step ran: the steps' stages never began.
    let first = refused
        .stages
        .iter()
        .position(|name| name.contains(INSTALLING))
        .expect("the step's stage");
    assert!(
        refused.watched.iter().all(|(stage, _)| *stage < first),
        "{:?}",
        refused.watched
    );
}

fn installs_nothing(work: &Path) {
    let (cache, lock) = cache_with_the_base(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            names: None,
            ..Building::of(String::new(), lock)
        },
    );
    let built = finished(&outcome);
    // No sandbox asked for, no archive asked, no index read.
    assert!(
        !outcome
            .stages
            .iter()
            .any(|name| name == "Check build sandbox"),
        "{:?}",
        outcome.stages
    );
    assert_eq!(built.upstream, Asked::Nothing);
    assert_eq!(built.report.ran, ["write marks"]);
    // So the initramfs has no rescue shell, which is said -- and the
    // packages are recorded without checksums, which is not: there were no
    // indexes to have them from.
    assert_eq!(
        said_ids(built),
        ["unbuilt-live-installer", "no-rescue-shell"]
    );
    assert_eq!(built.manifest.initramfs, Vec::new());
    assert_eq!(
        holds(built),
        [
            (ONLY_IN_THE_BASE.to_owned(), "3.6.7".to_owned(), false),
            (
                GREETING.name.to_owned(),
                GREETING_IN_THE_BASE.to_owned(),
                false
            ),
        ]
    );
    assert_eq!(built.manifest.upgraded, Vec::new());
    // The lock list it leaves names the base image, and nothing it installs.
    let lock = built.lock.as_ref().expect("a build that keeps it");
    assert_eq!(lock.base(), Some(built.base.as_str()));
    assert_eq!(lock.pinned_for("gw").count(), 0);
}

fn a_vault_carried(work: &Path) {
    let (cache, lock) = cache_with_the_base(work);
    let quiet = |vault| Building {
        machine: VAULTED,
        names: None,
        vault,
        ..Building::of(String::new(), lock.clone())
    };
    let outcome = a_whole_build(work, &cache, quiet(Some("the sealed vault")));
    finished(&outcome);
    let vaulted = outcome
        .stages
        .iter()
        .position(|name| name.to_lowercase().contains("vault"))
        .unwrap_or_else(|| panic!("a stage for the vault: {:?}", outcome.stages));
    assert!(
        outcome.watched.contains(&(vaulted, Some(Ended::Ran))),
        "{:?}",
        outcome.watched
    );

    // Handed none, a build of a vault that opens at boot is refused naming
    // both, once its steps have run.
    let refused = a_whole_build(work, &cache, quiet(None));
    let Err(error) = refused.built else {
        panic!("a vault that opens at boot was left out");
    };
    assert!(matches!(error, build::Error::Vaulting(true)), "{error:?}");
    assert_eq!(
        error.to_string(),
        "the configuration's vault opens at boot, and the build was handed no vault or keyring \
         for it"
    );
    // And handed one, a build of a machine whose vault does not open at boot
    // is refused too.
    let refused = a_whole_build(
        work,
        &cache,
        Building {
            machine: MACHINE,
            ..quiet(Some("the sealed vault"))
        },
    );
    let Err(error) = refused.built else {
        panic!("a vault nothing opens was put in");
    };
    assert!(matches!(error, build::Error::Vaulting(false)), "{error:?}");
}
