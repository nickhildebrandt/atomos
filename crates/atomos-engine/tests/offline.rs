// SPDX-License-Identifier: Apache-2.0

//! A whole build, from nothing to the file a machine starts from, that
//! reaches no network ([`common::offline`]): its root and its packages from
//! the test archive on the loopback, verified against the archive's own key,
//! chosen and laid by the extractor and installed by dpkg in the build
//! sandbox as a build installs them -- with the subordinate ids mapped, as in
//! production. What it says of itself afterwards is what this asks: the
//! warnings, the lock list it leaves, what the cache could not keep, and each
//! step it said; and that the root it lays is the one dpkg makes given one
//! package at a time (the differential test, decision 0055).
//!
//! This test binary is both halves of the sandbox, as `tests/sandbox.rs` is:
//! run with the sentinel it is the inside, and without it the test.

mod common;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use atomos_cache::collection::{Collected, GRACE, Policy};
use atomos_cache::roots::{Anchor, Registration, Root, Roots};
use atomos_config::schema::Artefact;
use atomos_engine::build::{self, Built, Delivery};
use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::progress::{Ended, Progress};
use atomos_engine::sandbox::{Hearing as _, Sandbox};
use atomos_engine::store::Cache;
use atomos_engine::upstream::Asked;
use atomos_engine::variables::Filled;
use atomos_engine::{deliver, material, outputs};
use atomos_image::sparse::Sink;
use atomos_modulekit::module::Module;
use atomos_modulekit::rootfs::{Content, Entry};
use atomos_modulekit::sources::Sources;
use atomos_vault::sealing;

use common::modules::Writes;
use common::offline::{GREETING, INSTALLING, Installs, LAYING, RESCUE, ROOT, Seen, Served};

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// The machine most builds here are of: it asks for an installer medium
/// besides its UKI, which nothing builds yet and every build says.
const MACHINE: &str = "outputs:\n  - uki\n  - live_installer\n";

/// The project [`VAULTED`] is a machine of: the network it dials.
const DIALLED: &str = "networks:\n  - name: wan\n    internet: exposed\n";

/// A machine whose vault opens at boot, for its provider's password, and
/// keeps its runtime half on its pool.
const VAULTED: &str = "networks:\n  - network: wan\n    pppoe:\n      \
                       username: atomos\n      password: vault:isp\npools:\n  \
                       - name: data\n    disks: 1\n    mirrored: false\n    \
                       datasets:\n      - name: home\n        path: /srv/home\n\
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
        "the root laid and installed a batch at a time is the root dpkg makes a package at a \
         time",
        the_same_root_the_slow_way,
    ),
    (
        "a vault that opens at boot goes into the image, and one not handed over is refused",
        a_vault_carried,
    ),
    (
        "a machine has its system in its slot, and its UKI names it by its root hash",
        where_the_system_is,
    ),
    (
        "a package that left the image goes from the cache with the steps that installed it, \
         what the image still uses stays, and under a cap the cache ends below it",
        kept_in_bounds,
    ),
    (
        "two builds at once on one cache, each collecting it at its end, take nothing the \
         other holds",
        two_at_once,
    ),
    (
        "a tools root at the machine's pins verifies a sealed file, fails a changed one, another \
         key's and one that lies of its state, and is laid again without the archive",
        a_tools_root_verifies,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        return common::sandbox_inside(&arguments);
    }

    // What a build says of what it did is logged, some of it from threads of
    // its own, so whatever listens has to listen everywhere.
    atomos_testkit::heard::listen();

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
    project: &'static str,
    machine: &'static str,
    root: String,
    components: &'static [&'static str],
    names: Option<&'static [&'static str]>,
    lock: Lock,
    mode: Mode,
    vault: Option<&'static str>,
    reference: bool,
    seen: Seen,
    version: Option<&'static str>,
    /// The directory in the test's, and the record in it, the build writes
    /// its files to: `gw`.
    named: &'static str,
}

impl Building {
    /// A build of [`MACHINE`] from the archive at `root`, both its
    /// components, installing the greeting, keeping the lock list `lock`.
    fn of(root: String, lock: Lock) -> Self {
        Self {
            project: "",
            machine: MACHINE,
            root,
            components: &["main", "rescue"],
            names: Some(&[GREETING.name]),
            lock,
            mode: Mode::Kept,
            vault: None,
            reference: false,
            seen: Seen::default(),
            version: None,
            named: "gw",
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
    let config = common::on(asked.project, asked.machine);
    let mut modules: Vec<Box<dyn Module>> = Vec::new();
    if let Some(names) = asked.names {
        modules.push(Box::new(Installs {
            root: asked.root,
            components: asked.components,
            names,
            reference: asked.reference,
            seen: asked.seen,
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
    let written = work.join(format!("written-{}", asked.named));
    std::fs::create_dir_all(&written).expect("a directory for the files");
    let program = common::init();
    // The machine's key of its members' GUIDs, as a build has it from the
    // vault or the material (Q-370).
    let members = atomos_engine::outputs::MembersKey::new(zeroize::Zeroizing::new([7; 32]));
    let built = build::build(
        (&config, &registry, &sources),
        &sandbox,
        cache,
        prepared,
        Delivery {
            init: &program,
            pools: config.is_persistent().then_some(program.as_slice()),
            update: config.published.is_some().then_some(program.as_slice()),
            threats: atomos_config::threats::of(&config)
                .is_some()
                .then_some(program.as_slice()),
            prover: None,
            node: (!atomos_config::ingress::attachments(&config).is_empty())
                .then_some(program.as_slice()),
            vault: asked.vault.map(|vault| deliver::Vaulted {
                keyring: &program,
                dyndns: None,
                vault,
            }),
            members: Some(&members),
            variables: &[site()],
            commit: Some("0123456789abcdef0123456789abcdef01234567"),
            version: asked.version,
            progress: &watching,
            signer: common::db_signer(),
            policy: common::policy_key(),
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

/// A cache in `work`, empty, and a lock list that names nothing yet.
fn empty_cache(work: &Path) -> (Cache, Lock) {
    let cache = Cache::at(work.join("cache")).expect("a usable cache");
    (cache, Lock::default())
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
/// each package step may take besides its limit for what it fetches -- the
/// root's packages on the first, the greeting on the second -- how the steps
/// went, what was packed and what was written.
fn the_log_said(logged: &[String], built: &Built) {
    let line = |start: &str| logged.iter().any(|line| line.starts_with(start));
    assert!(
        line(&format!("step 1: {} package(s), ", ROOT.len())),
        "{logged:#?}"
    );
    assert!(
        line(&format!(
            "step 2: 1 package(s), {} bytes fetched",
            GREETING.size()
        )),
        "{logged:#?}"
    );
    assert!(
        line("the steps: 3 ran, 0 from the cache, in "),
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
/// the root's packages and the greeting, installed by dpkg in the sandbox --
/// the greeting's maintainer script ran there, or the step would have failed
/// -- each with the checksum the index names; and the rescue shell, out of
/// its package, in the initramfs.
fn installed_the_root_and_the_greeting(built: &Built) {
    let mut held = holds(built);
    held.sort();
    let mut wanted: Vec<(String, String, bool)> = ROOT
        .iter()
        .chain(std::iter::once(&(GREETING.name, GREETING.version)))
        .map(|(name, version)| ((*name).to_owned(), (*version).to_owned(), true))
        .collect();
    wanted.sort();
    assert_eq!(held, wanted);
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
    let (cache, lock) = empty_cache(work);
    let before = atomos_testkit::heard::heard().len();
    let outcome = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let built = finished(&outcome);
    let logged: Vec<String> = atomos_testkit::heard::heard()
        .split_off(before)
        .into_iter()
        .map(|(_, line)| line)
        .collect();

    // Of the one Debian, as the root's own release says.
    assert_eq!(built.release, "trixie");
    assert_eq!(built.manifest.release, "trixie");

    // Every step ran, and said so in its order.
    assert_eq!(built.report.ran, [LAYING, INSTALLING, "write marks"]);
    assert!(built.report.reused.is_empty(), "{:?}", built.report);
    assert_eq!(built.report.from_cache, [false, false, false]);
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

    // What the image holds: every package with its checksum.
    installed_the_root_and_the_greeting(built);
    // The essential files laid for dpkg are dpkg's now: busybox's shell
    // where base-files' link puts it, and nothing at a path no package
    // names.
    assert!(
        holds(built).iter().all(|(_, _, checksum)| *checksum),
        "every package named by an index"
    );

    // What it says: the installer medium it does not build -- in the record
    // too, as said.
    assert_eq!(said_ids(built), ["unbuilt-live-installer"]);
    let recorded: Vec<&str> = built.manifest.warnings.iter().map(|one| one.id).collect();
    assert_eq!(
        recorded
            .into_iter()
            .filter(|id| *id != "debian-support-ending")
            .collect::<Vec<_>>(),
        said_ids(built)
    );

    // The lock list it leaves: the archive's state, and every package it
    // installs -- the root's among them -- each for this machine.
    let lock = built.lock.as_ref().expect("a build that keeps it");
    assert_eq!(lock.state(), built.upstream.state());
    let pinned: Vec<(&str, &str)> = lock
        .pinned_for("gw")
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect();
    let mut wanted: Vec<(&str, &str)> = ROOT
        .iter()
        .copied()
        .chain([
            (RESCUE.name, RESCUE.version),
            (GREETING.name, GREETING.version),
        ])
        .collect();
    wanted.sort_unstable();
    assert_eq!(pinned, wanted);
    let at = |package: &common::offline::Package| format!("{}/{}", served.root(), package.file);
    assert!(
        lock.pinned_for("gw")
            .any(|package| package.url == at(&GREETING)),
        "by the address the index names"
    );

    // The file a machine starts from, written where it was asked to be, and
    // the system for its slot and the boot loader that starts it, recorded
    // beside it (decision 0061).
    let formats: Vec<&str> = built.outputs.iter().map(|output| output.format).collect();
    assert_eq!(formats, ["uki", "root", "root-verity", "loader"]);
    assert_eq!(built.outputs[1].bytes, built.system.image.len() as u64);
    let uki = std::fs::read(work.join("written-gw/gw.uki")).expect("written");
    assert_eq!(&uki[..2], b"MZ");
    assert_eq!(uki.len() as u64, built.bytes);
    assert_eq!(built.outputs[0].bytes, built.bytes);
    each_by_its_sha256(built, &uki);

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

/// Each file `built` wrote, `uki` its UKI, recorded by the SHA-256 of its
/// bytes, never an empty one: the record is what holds a written file to
/// the build (Q-085).
fn each_by_its_sha256(built: &Built, uki: &[u8]) {
    let sha256 = |bytes: &[u8]| hex::encode(atomos_cryptography::digest::sha256(bytes));
    let held = [
        uki,
        built.system.image.as_slice(),
        built.system.verity.partition.as_slice(),
        built.system.loader.as_slice(),
    ];
    for (output, bytes) in built.outputs.iter().zip(held) {
        assert_eq!(output.sha256.len(), 64, "{}: a SHA-256", output.format);
        assert_eq!(output.sha256, sha256(bytes), "{}", output.format);
        assert_eq!(output.bytes, bytes.len() as u64, "{}", output.format);
    }
    assert_eq!(built.manifest.outputs, built.outputs, "the record's own");
}

fn from_the_cache(work: &Path) {
    let served = Served::start();
    let (cache, lock) = empty_cache(work);
    let first = a_whole_build(work, &cache, Building::of(served.root(), lock.clone()));
    let first = finished(&first);
    let second = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let built = finished(&second);

    assert!(built.report.ran.is_empty(), "{:?}", built.report);
    assert_eq!(built.report.reused, [LAYING, INSTALLING, "write marks"]);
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
    // The image is the same one.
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
    let (cache, lock) = empty_cache(work);
    let kept = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let written = finished(&kept).lock.clone().expect("a lock list");

    // On a cache of its own, so that its steps run again, held to the list.
    let elsewhere = work.join("elsewhere");
    let (cache, _) = empty_cache(&elsewhere);
    let held = a_whole_build(
        &elsewhere,
        &cache,
        Building {
            mode: Mode::Held,
            ..Building::of(served.root(), written)
        },
    );
    let built = finished(&held);
    assert_eq!(built.report.ran, [LAYING, INSTALLING, "write marks"]);
    assert_eq!(built.lock, None, "held to it, a build writes none back");
    assert_eq!(holds(built), holds(finished(&kept)));
}

fn held_to_too_little(work: &Path) {
    let served = Served::start();
    let (cache, lock) = empty_cache(work);
    let kept = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let written = finished(&kept).lock.clone().expect("a lock list");
    // The archive's state as it was, and no package pinned.
    let bare = Lock::of(written.releases().to_vec(), Vec::new());

    let elsewhere = work.join("elsewhere");
    let (cache, _) = empty_cache(&elsewhere);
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
            "not as locked: the programs want {}/pool/main/",
            served.root()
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
    let (cache, lock) = empty_cache(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            components: &["main"],
            // A version asked for, rather than the build's minute.
            version: Some("20261214T0900Z"),
            ..Building::of(served.root(), lock)
        },
    );
    let built = finished(&outcome);
    assert_eq!(
        (
            built.manifest.version.as_str(),
            built.system.version.as_str()
        ),
        ("20261214T0900Z", "20261214T0900Z")
    );
    assert_eq!(
        said_ids(built),
        ["unbuilt-live-installer", "no-rescue-shell"]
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
    let mut wanted: Vec<&str> = ROOT
        .iter()
        .map(|(name, _)| *name)
        .chain([GREETING.name])
        .collect();
    wanted.sort_unstable();
    assert_eq!(pinned, wanted);
    assert_eq!(served.fetched(RESCUE.file), 0);
}

fn archive_unreachable(work: &Path) {
    let (cache, lock) = empty_cache(work);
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
        ["unbuilt-live-installer", "archive-not-asked"]
    );
    let text = &built.warnings[1].warning.text;
    assert!(
        text.starts_with("the test archive could not be asked")
            && text.contains("security updates published since then are not in this image"),
        "{text}"
    );
    // Every step from the cache, as of that answer, and the same image.
    assert_eq!(built.report.reused, [LAYING, INSTALLING, "write marks"]);
    assert_eq!(holds(built), holds(first));
    assert_eq!(built.manifest.initramfs, first.manifest.initramfs);
}

fn unknown_package(work: &Path) {
    let served = Served::start();
    let (cache, lock) = empty_cache(work);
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
    assert!(
        matches!(error, build::Error::Unknown(_)),
        "{}",
        atomos_journal::said(&error)
    );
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
    let (cache, lock) = empty_cache(work);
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
    assert!(unstored.contains(&"the packed image"), "{unstored:?}");
    assert_eq!(built.report.ran, [LAYING, INSTALLING, "write marks"]);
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
    let (cache, lock) = empty_cache(work);
    // An archive that was there, and is not: nothing answers at its address,
    // and this cache never heard it.
    let root = Served::start().root();
    let refused = a_whole_build(work, &cache, Building::of(root.clone(), lock));
    let Err(error) = refused.built else {
        panic!("a build installed from an archive nobody heard");
    };
    assert!(
        matches!(error, build::Error::IndexesUnread(_)),
        "{}",
        atomos_journal::said(&error)
    );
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

fn the_same_root_the_slow_way(work: &Path) {
    let served = Served::start();
    let tree = |at: &str, reference: bool| {
        let work = work.join(at);
        let (cache, lock) = empty_cache(&work);
        let seen = Seen::default();
        let built = a_whole_build(
            &work,
            &cache,
            Building {
                reference,
                seen: seen.clone(),
                ..Building::of(served.root(), lock)
            },
        );
        finished(&built);
        let tree = seen.lock().expect("held by nobody else").take();
        tree.expect("the installing step ran")
    };
    let (ours, slow) = (tree("ours", false), tree("slow", true));
    // The same tree: every path, its kind, owner, mode, extended attributes
    // and contents, the dpkg database among them -- said path by path where
    // it is not. Two things are dpkg's record of how it got there rather
    // than of what it made, and are left out of the comparison: its backup
    // of the database as it was before its last run (`status-old` for
    // Debian's dpkg, `status.udeb.bak` for busybox's), which a reference that
    // runs dpkg once a package has by construction; and the order of the
    // database's paragraphs, which Debian's dpkg writes by name and busybox's
    // -- the stand-in here -- in the order it last touched them.
    let normal = |tree: &std::collections::BTreeMap<String, Entry>| -> Vec<(String, String)> {
        tree.iter()
            .filter(|(path, _)| {
                let backup = std::path::Path::new(path)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("bak"));
                !(path.ends_with("-old") || backup)
            })
            .map(|(path, entry)| {
                let said = match (&entry.content, path.as_str()) {
                    (Content::File(bytes), "var/lib/dpkg/status") => {
                        let text = String::from_utf8_lossy(bytes);
                        let mut paragraphs: Vec<&str> = text.split("\n\n").collect();
                        paragraphs.sort_unstable();
                        format!("{paragraphs:?} {:o} {:?}", entry.mode, entry.owner)
                    }
                    _ => format!("{entry:?}"),
                };
                (path.clone(), said)
            })
            .collect()
    };
    let (ours, slow) = (normal(&ours), normal(&slow));
    let differ: Vec<String> = ours
        .iter()
        .filter(|one| !slow.contains(one))
        .chain(slow.iter().filter(|one| !ours.contains(one)))
        .map(|(path, said)| format!("{path}: {said}"))
        .collect();
    assert!(
        differ.is_empty(),
        "the root laid a batch at a time is not the one dpkg makes a package at a time: {differ:#?}"
    );
    assert!(
        ours.iter()
            .any(|(path, _)| path == "var/lib/greeting/state"),
        "the trees compared are the installed ones"
    );
}

/// The command line of the UKI a build of `work` wrote.
fn command_line(work: &Path) -> String {
    let uki = std::fs::read(work.join("written-gw").join("gw.uki")).expect("the UKI it wrote");
    let line = atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline)
        .expect("a command line");
    String::from_utf8_lossy(line).into_owned()
}

fn where_the_system_is(work: &Path) {
    // Decisions 0061 and 0063: every machine reads its system from its slot,
    // so its UKI names it by its root hash and is smaller than the system.
    let served = Served::start();
    let (cache, lock) = empty_cache(work);
    let on_a_disk = work.join("on-a-disk");
    let built = a_whole_build(&on_a_disk, &cache, Building::of(served.root(), lock));
    let built = finished(&built);
    let line = command_line(&on_a_disk);
    assert!(line.contains("roothash="), "{line}");
    // And never by the version it is (Q-325): the UKI's bytes are the same
    // whichever version a build of the same inputs is named, and the
    // version is proven by the manifest an administrator signs, beside it
    // on the ESP (decision 0078).
    assert!(!line.contains(&built.system.version), "{line}");
    assert!(
        built.bytes < built.root,
        "{} beside {}",
        built.bytes,
        built.root
    );
}

fn a_vault_carried(work: &Path) {
    let served = Served::start();
    let (cache, lock) = empty_cache(work);
    let quiet = |vault| Building {
        project: DIALLED,
        machine: VAULTED,
        vault,
        ..Building::of(served.root(), lock.clone())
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
    assert!(
        matches!(error, build::Error::Vaulting(true)),
        "{}",
        atomos_journal::said(&error)
    );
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
            project: "",
            machine: MACHINE,
            ..quiet(Some("the sealed vault"))
        },
    );
    let Err(error) = refused.built else {
        panic!("a vault nothing opens was put in");
    };
    assert!(
        matches!(error, build::Error::Vaulting(false)),
        "{}",
        atomos_journal::said(&error)
    );
}

/// One build of a test of the cache in `work`, `asked` says how, as `atomos
/// build` makes one: on a cache of its own lease, its root registered at the
/// record it writes, the cache collected after it.
fn built_and_collected(work: &Path, asked: Building) -> (Outcome, Option<Collected>) {
    built_and_collected_by(work, asked, &Policy::reached(None))
}

/// [`built_and_collected`], the cache collected by `policy`.
fn built_and_collected_by(
    work: &Path,
    asked: Building,
    policy: &Policy,
) -> (Outcome, Option<Collected>) {
    let record = work.join(format!("{}.manifest.json", asked.named));
    let anchor = Anchor::File(record.clone());
    let cache = Cache::anchored(work, &anchor).expect("a usable cache");
    let outcome = a_whole_build(work, &cache, asked);
    std::fs::write(&record, finished(&outcome).manifest.json()).expect("the record");
    Roots::of(work)
        .register(
            &Root {
                anchor,
                identity: None,
                project: None,
                references: cache.used(),
            },
            Registration::Replacing,
        )
        .expect("its root");
    let collected = atomos_engine::store::domain(work).collect(policy);
    drop(cache);
    (outcome, collected)
}

/// Every entry of the cache in `work`, marked as last used two hours ago:
/// the time between two builds, past the grace.
fn two_hours_pass(work: &Path) {
    let then = std::time::SystemTime::now() - GRACE - GRACE;
    for place in atomos_engine::store::PLACES {
        let directory = work.join(place.name);
        if !directory.is_dir() {
            continue;
        }
        for folder in walk(&directory) {
            for entry in std::fs::read_dir(&folder).expect("a directory") {
                let path = entry.expect("an entry").path();
                if path.is_file() {
                    std::fs::File::options()
                        .write(true)
                        .open(&path)
                        .and_then(|file| file.set_modified(then))
                        .expect("aged");
                }
            }
        }
    }
}

/// The packages in the pool of the cache in `work`, by their file names.
fn pooled(work: &Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(work.join(atomos_engine::store::POOL))
        .expect("a pool")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|ending| ending.eq_ignore_ascii_case("deb"))
                && !name.starts_with('.')
        })
        .collect()
}

fn kept_in_bounds(work: &Path) {
    let served = Served::start();
    let lock = Lock::default();
    // The package the image installs instead.
    let instead: &'static [&'static str] = &[RESCUE.name];
    // The image with the greeting, and the time to the next build.
    let (with, collected) = built_and_collected(work, Building::of(served.root(), lock.clone()));
    assert_eq!(
        collected.map(|collected| collected.unreached.entries),
        Some(0),
        "nothing to take after the first build"
    );
    let before = pooled(work);
    let greeting = finished(&with)
        .manifest
        .packages
        .iter()
        .find(|package| package.name == GREETING.name)
        .and_then(|package| package.sha256.as_ref())
        .map(|sha256| format!("{sha256}.deb"))
        .expect("the greeting installed, by its SHA-256");
    assert!(before.contains(&greeting), "{before:?}");
    two_hours_pass(work);

    // The greeting left the image for another package: it goes, with the
    // step that installed it, and the root's packages stay.
    let (_, collected) = built_and_collected(
        work,
        Building {
            names: Some(instead),
            ..Building::of(served.root(), lock.clone())
        },
    );
    let collected = collected.expect("collected");
    assert!(collected.unreached.entries >= 2, "{collected:?}");
    let after = pooled(work);
    assert_eq!(
        before.difference(&after).collect::<Vec<_>>(),
        [&greeting],
        "the package that left, and nothing else"
    );
    // What the image still uses stays: built again, every step from the
    // cache and nothing fetched.
    let (again, _) = built_and_collected(
        work,
        Building {
            names: Some(instead),
            ..Building::of(served.root(), lock.clone())
        },
    );
    let again = finished(&again);
    assert!(again.report.ran.is_empty(), "{:?}", again.report);
    // And the greeting back is fetched again, and its step run again.
    let fetched = served.fetched(GREETING.file);
    let (back, _) = built_and_collected(work, Building::of(served.root(), lock));
    let back = finished(&back);
    assert!(
        back.report.ran.contains(&INSTALLING.to_owned()),
        "{:?}",
        back.report
    );
    assert_eq!(served.fetched(GREETING.file), fetched + 1);

    // Under a cap, the cache ends below it: half of what it holds -- once
    // its entries were last used before the minute no collection takes
    // from.
    two_hours_pass(work);
    let survey = atomos_engine::store::domain(work).survey(&Policy::reached(None));
    let total: u64 = survey
        .places
        .iter()
        .map(|(_, standing)| standing.kept.bytes + standing.recent.bytes + standing.unreached.bytes)
        .sum();
    let capped = atomos_engine::store::domain(work)
        .collect(&Policy::reached(Some(total / 2)))
        .expect("collected");
    assert!(capped.kept.bytes <= total / 2, "{capped:?}");
    assert!(capped.over_cap.entries > 0, "{capped:?}");
}

fn two_at_once(work: &Path) {
    let served = Served::start();
    // Without the grace: what each build holds is held by its lease alone.
    let strict = Policy {
        grace: std::time::Duration::ZERO,
        ..Policy::reached(None)
    };
    let greeting: &'static [&'static str] = &[GREETING.name];
    let rescue: &'static [&'static str] = &[RESCUE.name];
    let of = |named, names| Building {
        named,
        names: Some(names),
        ..Building::of(served.root(), Lock::default())
    };
    std::thread::scope(|scope| {
        let both = [
            scope.spawn(|| built_and_collected_by(work, of("gw", greeting), &strict)),
            scope.spawn(|| built_and_collected_by(work, of("ap", rescue), &strict)),
        ];
        for one in both {
            let (outcome, collected) = one.join().expect("built");
            let _ = finished(&outcome);
            // Each collected, or left it to the other collecting at the
            // same time.
            let _ = collected;
        }
    });
    // Neither took what the other held: built again, each from the cache
    // whole, and nothing fetched again.
    let fetched = served.fetched(GREETING.file);
    for (named, names) in [("gw", greeting), ("ap", rescue)] {
        let (outcome, collected) = built_and_collected_by(work, of(named, names), &strict);
        let built = finished(&outcome);
        assert!(built.report.ran.is_empty(), "{named}: {:?}", built.report);
        assert_eq!(
            collected.map(|collected| collected.unreached.entries),
            Some(0),
            "{named}: nothing left over"
        );
    }
    assert_eq!(served.fetched(GREETING.file), fetched);
}

/// The packages a tools root is given, as `atomos journal verify` asks for
/// them.
const TOOLS: [&str; 2] = ["systemd", "libgcrypt20"];

/// A file of the test's sealed journal (`tests/fixtures/journal/`).
fn sealed_journal(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/journal")
            .join(name),
    )
    .expect("a file of the test's sealed journal")
}

/// Where a journal file's header says its state, and the state a file
/// journald still writes says (systemd's `STATE_ONLINE`).
const STATE_AT: usize = 16;
const ONLINE: u8 = 1;

/// The verdict on `bytes`, copied into `root` as `name` and verified with
/// `key` by the root's own journalctl in `sandbox`, as `atomos journal
/// verify` asks it; the file taken away again.
fn judged_in(
    (sandbox, root): (&Sandbox, &mut atomos_modulekit::rootfs::Rootfs),
    key: &sealing::VerificationKey,
    (name, bytes): (&str, &[u8]),
) -> sealing::Verdict {
    let path = format!("/run/atomos-verify/{name}");
    root.write(&path, bytes, 0o644)
        .expect("the file in the root");
    let environment = sealing::ENVIRONMENT
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let verdict = sealing::judged(key, Path::new(&path), |invocation| {
        sandbox
            .heard_whole(root, &invocation.exposed(), &environment)
            .map(|answer| sealing::Answer {
                said: String::from_utf8_lossy(&answer.said).into_owned(),
                succeeded: answer.status == Some(0),
            })
    })
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    root.remove(&path).expect("taken away");
    verdict
}

/// The sealed journal's files verified by the journalctl of `root`, a
/// tools root laid, in `sandbox`: the file put away sealed; the one still
/// written said so, with its span, under its stream's name -- and failed
/// under any other, as the file put away is whose state was set to say it
/// is written; a changed one and another key's failed at the seal.
fn verifies_with_its_journalctl(sandbox: &Sandbox, root: &mut atomos_modulekit::rootfs::Rootfs) {
    let written = String::from_utf8(sealed_journal("verification-key")).expect("text");
    let key = sealing::VerificationKey::read(&written).expect("the key it was sealed with");
    let archived = sealed_journal("archived.journal");
    let put_away = "system@22a1aced26384ea3ab8ed3e8e8180dd7-0000000000000001-000000000000.journal";
    assert_eq!(
        judged_in((sandbox, root), &key, (put_away, &archived)),
        sealing::Verdict::Sealed
    );
    let active = sealed_journal("active.journal");
    let sealing::Verdict::Active(span) =
        judged_in((sandbox, root), &key, ("system.journal", &active))
    else {
        panic!("the file still written is not said so");
    };
    assert!(
        span.to_string().starts_with("from Tue 2026-12-15 ") && span.to.is_some(),
        "the time it spans, as its header says it: {span}"
    );
    assert_eq!(
        judged_in((sandbox, root), &key, ("user-1000@1-2-3.journal~", &active)),
        sealing::Verdict::Unverified(sealing::Unverified::NotArchived {
            file: "/run/atomos-verify/user-1000@1-2-3.journal~".to_owned(),
            state: "OFFLINE".to_owned(),
        }),
        "a file set aside is not excused by its state"
    );
    // The file put away, its state byte set to ONLINE: outside the seal,
    // so it still verifies -- and under its own name it fails all the same.
    let mut online = archived.clone();
    online[STATE_AT] = ONLINE;
    assert_eq!(
        judged_in((sandbox, root), &key, (put_away, &online)),
        sealing::Verdict::Unverified(sealing::Unverified::NotArchived {
            file: format!("/run/atomos-verify/{put_away}"),
            state: "ONLINE".to_owned(),
        })
    );
    let failed = |verdict: sealing::Verdict| match verdict {
        sealing::Verdict::Unverified(sealing::Unverified::Failed { said, .. }) => said,
        other => panic!("not failed: {other:?}"),
    };
    let said = failed(judged_in(
        (sandbox, root),
        &key,
        (put_away, &sealed_journal("changed.journal")),
    ));
    assert!(
        said.contains(atomos_testkit::sealed::TAG_FAILED),
        "not the seal that failed it: {said}"
    );
    let another = sealing::VerificationKey::read(&atomos_testkit::sealed::another_key(&written))
        .expect("a key");
    let said = failed(judged_in((sandbox, root), &another, (put_away, &archived)));
    assert!(said.contains(atomos_testkit::sealed::TAG_FAILED), "{said}");
    assert!(
        root.read(&format!("/run/atomos-verify/{put_away}"))
            .is_none(),
        "what was verified is taken away"
    );
}

/// A root refused that cannot be had as `lock` pins it, laid with
/// `registry`'s archive in `sandbox` from `cache`: of a name the archive
/// does not have, laid by a module that fails, and laid holding a package
/// it was not laid of.
fn refuses_what_it_cannot_lay(
    lock: &Lock,
    (registry, cache): (&atomos_modulekit::registry::Registry, &Cache),
    sandbox: &Sandbox,
) {
    use atomos_engine::environment::{self, Error, Stages, Wanted};

    let tools: Vec<String> = TOOLS.iter().map(|name| (*name).to_owned()).collect();
    let unknown = ["systemd".to_owned(), "systemdd".to_owned()];
    let failing = |_: &mut atomos_modulekit::build::Build<'_>, _: &[String]| {
        Err(atomos_modulekit::module::Error::Unsupported {
            module: "apt",
            problem: "laying nothing".to_owned(),
        })
    };
    let more = |build: &mut atomos_modulekit::build::Build<'_>, names: &[String]| {
        let mut more = names.to_vec();
        more.push(GREETING.name.to_owned());
        Installs::outside_a_build(build, &more)
    };
    let cases: [(&[String], &environment::Layer<'_>, &str); 3] = [
        (&unknown, &failing, "the archive"),
        (&tools, &failing, "laying it"),
        (&tools, &more, "what it holds"),
    ];
    for (case, (names, layer, said)) in cases.into_iter().enumerate() {
        let Err(refused) = environment::laid(
            &Wanted {
                lock,
                machine: "gw",
                names,
                purpose: "the tools root",
            },
            (registry, cache),
            (sandbox, layer),
            (
                &Watching::default(),
                Stages {
                    release: 0,
                    indexes: 1,
                    laying: 2,
                },
            ),
        ) else {
            panic!("a root was laid that cannot be: {said}");
        };
        let refusal = atomos_journal::said(&refused);
        assert!(
            refusal.starts_with(&format!("the tools root: {said}")),
            "{refusal}"
        );
        assert!(
            matches!(
                (case, &refused),
                (0, Error::Supply { .. }) | (1, Error::Laid { .. }) | (2, Error::Unheld { .. })
            ),
            "{refusal}"
        );
    }
}

/// A root refused, as `lay` lays one at a lock list: of a package `lock`
/// does not pin for the machine, before anything is laid, and at a lock
/// list that pins nothing.
fn refuses_what_the_machine_does_not_hold(
    lock: &Lock,
    lay: &dyn Fn(
        &Lock,
        &Watching,
    )
        -> Result<atomos_engine::environment::Laid, atomos_engine::environment::Error>,
) {
    use atomos_engine::environment::Error;

    let without: Vec<_> = lock
        .pinned_for("gw")
        .filter(|pinned| pinned.name != TOOLS[1])
        .cloned()
        .collect();
    let mut short = Lock::of(lock.releases().to_vec(), Vec::new());
    short.pin("gw", without);
    let watching = Watching::default();
    let Err(refused) = lay(&short, &watching) else {
        panic!("a root of what the machine does not hold was laid");
    };
    assert!(
        matches!(&refused, Error::Unpinned { package, .. } if package.starts_with("libgcrypt20 ")),
        "{}",
        atomos_journal::said(&refused)
    );
    assert!(
        !watching
            .0
            .into_inner()
            .expect("held by nobody else")
            .contains(&(2, Some(Ended::Ran))),
        "refused before anything was laid"
    );
    let Err(refused) = lay(&Lock::default(), &Watching::default()) else {
        panic!("a root was laid at no state");
    };
    assert!(
        matches!(refused, Error::Unlocked { .. }),
        "{}",
        atomos_journal::said(&refused)
    );
}

/// What laying a tools root used, `used`, registered as the root of a lock
/// list at `lock`'s state, as `atomos journal verify` registers it, and the
/// cache in `work` collected past its grace; then, `served` gone as on a
/// computer that never reaches the archive, the root laid again by
/// `lay_from` from what the cache kept -- the archive's answer at the lock
/// list's state, the index tables, the packages held to their pins -- as
/// `first` was. The cache it was laid from.
fn laid_again_without_the_archive(
    work: &Path,
    (lock, used): (
        &Lock,
        std::collections::BTreeSet<atomos_cache::usage::Reference>,
    ),
    served: Served,
    lay_from: &dyn Fn(
        &Cache,
        &Lock,
        &Watching,
    ) -> Result<
        atomos_engine::environment::Laid,
        atomos_engine::environment::Error,
    >,
    first: &atomos_engine::environment::Laid,
) -> Cache {
    let lock_list = work.join("atomos.lock");
    std::fs::write(&lock_list, lock.state().expect("a state")).expect("a lock list");
    Roots::of(&work.join("cache"))
        .register(
            &Root {
                anchor: Anchor::File(lock_list),
                identity: None,
                project: None,
                references: used,
            },
            Registration::Replacing,
        )
        .expect("its root");
    two_hours_pass(&work.join("cache"));
    let collected = atomos_engine::store::domain(&work.join("cache"))
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(
        collected.unreached.entries > 0,
        "the build's own entries go, which no root reaches"
    );
    let asked = served.fetched("dists/trixie/InRelease");
    assert!(asked > 0, "the archive was asked the first time");
    drop(served);
    let cache = Cache::at(work.join("cache")).expect("a usable cache");
    let again = lay_from(&cache, lock, &Watching::default())
        .unwrap_or_else(|error| panic!("without the archive: {}", atomos_journal::said(&error)));
    assert_eq!(again.packages, first.packages, "as the pins name them");
    assert!(
        again
            .warnings
            .iter()
            .any(|warning| warning.id() == "archive-not-asked"),
        "the archive not asked is said: {:?}",
        again.warnings
    );
    cache
}

fn a_tools_root_verifies(work: &Path) {
    use atomos_engine::environment::{self, Stages, Wanted};

    let served = Served::start();
    let (cache, lock) = empty_cache(work);
    // A machine that holds the tools, built: the lock list pins them for it.
    let names: &'static [&'static str] = &[GREETING.name, TOOLS[0], TOOLS[1]];
    let kept = a_whole_build(
        work,
        &cache,
        Building {
            names: Some(names),
            ..Building::of(served.root(), lock)
        },
    );
    let lock = finished(&kept).lock.clone().expect("a lock list");
    drop(cache);
    // The same archive, read as the build read it: the state it pinned.
    let registry = common::registry(vec![Box::new(Installs {
        root: served.root(),
        components: &["main", "rescue"],
        names: &[],
        reference: false,
        seen: Seen::default(),
    })]);
    let sandbox = Sandbox::with_helper(
        work.join("sandbox"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
    .with_packages(work.join("packages"));
    let tools: Vec<String> = TOOLS.iter().map(|name| (*name).to_owned()).collect();
    let layer = |build: &mut atomos_modulekit::build::Build<'_>, names: &[String]| {
        Installs::outside_a_build(build, names)
    };
    let stages = Stages {
        release: 0,
        indexes: 1,
        laying: 2,
    };
    let lay_from = |cache: &Cache, lock: &Lock, watching: &Watching| {
        environment::laid(
            &Wanted {
                lock,
                machine: "gw",
                names: &tools,
                purpose: "the tools root",
            },
            (&registry, cache),
            (&sandbox, &layer),
            (watching, stages),
        )
    };
    // As `atomos journal verify` opens it: leased for the run.
    let cache = Cache::at(work.join("cache")).expect("a usable cache");
    let watching = Watching::default();
    let mut laid = lay_from(&cache, &lock, &watching)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(laid.took > std::time::Duration::ZERO);
    assert_eq!(
        watching.0.into_inner().expect("held by nobody else"),
        [
            (0, None),
            (0, Some(Ended::Ran)),
            (1, None),
            (1, Some(Ended::Ran)),
            (2, None),
            (2, Some(Ended::Ran))
        ]
    );
    let mut held: Vec<&str> = laid
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    held.sort_unstable();
    let mut wanted_held: Vec<&str> = ROOT.iter().map(|(name, _)| *name).chain(TOOLS).collect();
    wanted_held.sort_unstable();
    assert_eq!(held, wanted_held, "the root's packages, and the tools");
    // Every package handed over from the pool, noted on the cache: what
    // the root registered at the lock list reaches.
    let used = cache.used();
    for package in &laid.packages {
        assert!(
            used.contains(&atomos_cache::usage::Reference::new(
                atomos_engine::store::POOL,
                &format!("{}.deb", package.sha256)
            )),
            "{} is not noted",
            package.name
        );
    }

    verifies_with_its_journalctl(&sandbox, &mut laid.root);

    drop(cache);
    let cache = laid_again_without_the_archive(work, (&lock, used), served, &lay_from, &laid);

    let lay = |lock: &Lock, watching: &Watching| lay_from(&cache, lock, watching);
    refuses_what_the_machine_does_not_hold(&lock, &lay);
    refuses_what_it_cannot_lay(&lock, (&registry, &cache), &sandbox);
}
