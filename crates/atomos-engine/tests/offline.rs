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
use atomos_config::expectations::Claimed;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::build::{self, Built, Delivery};
use atomos_engine::lock::{Current, Kind, Lock, Locking, Mode};
use atomos_engine::manifest::Variable;
use atomos_engine::mirror::race::Setting;
use atomos_engine::progress::{Ended, Progress};
use atomos_engine::sandbox::Sandbox;
use atomos_engine::store::Cache;
use atomos_engine::upstream::Asked;
use atomos_engine::{deliver, material, outputs};
use atomos_journal::message::build::{
    IMAGE_FILES_WRITTEN, IMAGE_PACKED, STEPS_DONE, STEPS_TAKEN_FROM_THE_CACHE,
};
use atomos_modulekit::base::Laid;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::Module;
use atomos_modulekit::rootfs::{Content, Entry};
use atomos_modulekit::sources::Sources;
use atomos_test_harness::Threads;
use atomos_testkit::heard::Heard;
use atomos_testkit::read_only::{ReadOnly, directories};
use atomos_testkit::served::Served;

use common::modules::{AddsAnAccount, Writes};
use common::offline::{
    GREETING, INSTALLING, Installs, LAYING, LIMIT, ROOM, ROOT, SECOND, Seen, fixtures,
};

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// The machine most builds here are of: nothing but what the project's
/// defaults give it, which raises no finding that holds the build.
const MACHINE: &str = "";

/// A machine that acknowledges a finding nothing raises, which the build
/// refuses once it knows every finding the image raises (decision 0154).
const STALE: &str = "acknowledge:\n  - warning: root-over-ssh\n    \
                     because: a test's acknowledgement nothing answers\n";

/// The project [`VAULTED`] is a machine of: the network it dials.
const DIALLED: &str = "networks:\n  - name: wan\n    internet: exposed\n";

/// A machine whose vault opens at boot, for its provider's password, and
/// keeps its device vault on its pool.
const VAULTED: &str = "networks:\n  - network: wan\n    pppoe:\n      \
                       username: atomos\n      password: vault:isp\npools:\n  \
                       - name: data\n    disks: 1\n    \
                       datasets:\n      - name: home\n        path: /srv/home\n\
                       vault:\n  unlock: passphrase\nacknowledge:\n  - warning: data-without-backup\n    \
                       digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e\n    \
                       because: a test's machine, whose pool keeps nothing\n";

/// Every test, by what it shows.
const TESTS: &[common::Named] = &[
    (
        "a build installs from the archive in the sandbox and says what it did",
        installs_and_says,
    ),
    (
        "a second build takes every step from the cache and fetches no package again",
        from_the_cache,
    ),
    (
        "a build in a run takes each of its actions in its turn, the cache's and the image's, \
         and records what its tree held",
        in_a_run,
    ),
    (
        "a fresh build runs every step again and fetches no download the cache holds",
        fresh_from_the_cache,
    ),
    (
        "a machine whose build sandbox cannot be made builds what the cache holds",
        from_the_cache_without_a_sandbox,
    ),
    (
        "a machine whose build sandbox cannot be made is refused at the first step the cache \
         does not hold that installs, before a package is fetched",
        refused_without_a_sandbox,
    ),
    (
        "a package and an index damaged in the cache are each thrown away and fetched again, \
         and the image is the same",
        damaged_in_the_cache,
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
        "a build from one component of the archive, at the version asked for, fetches nothing \
         of the other",
        from_one_component,
    ),
    (
        "a configuration, an atomos or a vault changed alone gives a newer version, in the \
         record and the signed image",
        changed_alone,
    ),
    (
        "a build whose archive cannot be reached builds from what an earlier one heard, and says \
         so",
        archive_unreachable,
    ),
    (
        "a step's need on a file of the line's is met by the recipe's output, laid above \
         Debian's packages and named in the record",
        takes_the_line_s_output,
    ),
    (
        "a step's need on a file of the line's, the build handed no build of the recipe whose \
         output meets it, refuses the build naming the recipe",
        refuses_an_unbuilt_recipe,
    ),
    (
        "an acknowledgement nothing answers holds the build before anything is packed",
        acknowledged_in_vain,
    ),
    (
        "an account nobody declared refuses the build before anything is packed",
        undeclared_account,
    ),
    (
        "a package the archive does not have is refused before anything is installed",
        unknown_package,
    ),
    (
        "a sound server beside PipeWire that a package needs is refused before anything is \
         installed, naming what needs it",
        a_second_sound_server,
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
        "two machines of one run, each built whole, hear the archive once, and each keeps its \
         own packages in its lock list",
        one_archive_a_run,
    ),
    (
        "a step whose programs write past its room fails, naming the step and that they \
         filled it",
        past_its_room,
    ),
    (
        "a step whose room the machine has but has not free as it runs is refused, naming the \
         step, what it wants and what there is",
        more_than_is_free,
    ),
    (
        "a build from an archive on a slow, steady line builds to its end, its steps' clocks \
         standing while they wait for their packages",
        on_a_slow_line,
    ),
    (
        "a build packs its modules' container images beside its steps, records their digests \
         and bills, and the next, in a run, takes them from the cache",
        containers_packed,
    ),
    (
        "a build from a record is refused where it packs a container image the record names \
         otherwise, or not at all",
        containers_held_to_the_record,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // The program started again inside the sandbox, by its sentinel: a
    // child mode, no run of tests, its words the sandbox's own; every
    // other start is the harness's, which reads libtest's words.
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        return common::sandbox_inside(&arguments);
    }

    atomos_test_harness::main(Threads::Main, |_| common::trials(TESTS, false))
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

/// Where a build writes its UKI: a directory.
struct Files(PathBuf);

impl outputs::Outputs for Files {
    fn open(&mut self) -> std::io::Result<Box<dyn std::io::Write + Send>> {
        Ok(Box::new(std::fs::File::create(self.0.join("gw.efi"))?))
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
    /// The image's own inputs and the atomos that builds it, as the build
    /// takes them now.
    current: Current,
    vault: Option<&'static str>,
    reference: bool,
    seen: Seen,
    version: Option<&'static str>,
    /// The directory in the test's, and the record in it, the build writes
    /// its files to: `gw`.
    named: &'static str,
    /// A line a step of the test's adds to the image's `/etc/passwd` after
    /// the packages are in, or none.
    account: Option<&'static str>,
    /// How much each step's programs may write (Q-308).
    room: atomos_modulekit::room::Room,
    /// The limit each step that installs is held to.
    limit: Limit,
    /// The build's own fetcher, of a scheduler the test sets, or none: one
    /// of a scheduler of its own of the standard settings.
    fetcher: Option<atomos_oci::fetch::Fetcher>,
    /// Whether the machine is built as one of a run's
    /// ([`atomos_engine::actions`]), each action in its turn: a run of it
    /// alone.
    in_a_run: bool,
    /// The base layer the container images are packed on, where the build
    /// packs [`Packing`]'s: none, and it packs none.
    service_base: Option<atomos_oci::image::Layer>,
    /// The base line the build is handed ([`atomos_engine::taken::Line`]):
    /// none of its recipes, where the test takes nothing of it.
    line: atomos_engine::taken::Line,
    /// The container images, each a name and a manifest's digest, of the
    /// record this build is built from (Q-328) -- a record of its own plan
    /// that installed nothing -- or none, for a build from no record.
    from_record: Option<Vec<(String, String)>>,
}

impl Building {
    /// A build of [`MACHINE`] from the archive at `root`, both its
    /// components, installing the greeting, keeping the lock list `lock`.
    fn of(root: String, lock: Lock) -> Self {
        Self {
            project: "",
            machine: MACHINE,
            root,
            components: &["main", "extra"],
            names: Some(&[GREETING.name]),
            lock,
            mode: Mode::Kept,
            current: Current::of(&[(Kind::Configuration, [7; 32])], (None, None)),
            vault: None,
            reference: false,
            seen: Seen::default(),
            version: None,
            named: "gw",
            account: None,
            room: ROOM,
            limit: LIMIT,
            fetcher: None,
            in_a_run: false,
            service_base: None,
            line: atomos_engine::taken::Line::default(),
            from_record: None,
        }
    }
}

/// The variable every build here is read with, as its record writes it.
fn site() -> Variable {
    Variable {
        file: "gw.atomos.yaml".to_owned(),
        name: "site".to_owned(),
        from: "a literal".to_owned(),
        value: atomos_json::json!("office"),
        sha256: None,
    }
}

/// What a build said as it went, and what it came to.
struct Outcome {
    built: Result<Built, build::Error>,
    /// The plan's keys, each step's, in its order.
    keys: Vec<String>,
    stages: Vec<String>,
    watched: Vec<(usize, Option<Ended>)>,
}

/// What a build lays of the keyring module: `atomos-keyring`, run for a
/// vault that opens at boot, as that module runs it -- and nothing else.
struct Keyring;

impl Module for Keyring {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("keyring")
    }

    fn programs(&self) -> &'static [atomos_modulekit::module::Runs] {
        &[atomos_modulekit::module::Runs {
            program: &atomos_programs::KEYRING,
            mode: 0o755,
        }]
    }

    fn runs(&self, config: &atomos_config::schema::Config, _: &atomos_programs::Program) -> bool {
        config.vault_opened_at_boot().is_some()
    }
}

/// A module whose one step's work uses what the line ships of a greeting
/// ([`GREETED`]), as a typed need (decision 0264), and changes nothing:
/// what meets it is the composition's to say.
struct Greets;

/// The file of the line's [`Greets`] needs: data, which either base's
/// programs read alike.
const GREETED: &str = "/usr/share/greeting/hello.txt";

impl Module for Greets {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("greets")
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Greets {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        let greeted = atomos_objects::NormalPath::read(GREETED).expect("a path");
        let mut step = atomos_modulekit::step::Step::new(self.id(), "greet", Limit::minutes(1))
            .reads_nothing()
            .using([atomos_composition::Need::path(greeted)]);
        step.writes = Some(atomos_modulekit::effects::Places::nothing());
        Ok(vec![step])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        _: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        Ok(())
    }
}

/// The container image [`Packing`] packs: atomos-pools as its program, run
/// as user and group 65532.
const SERVICE: atomos_modulekit::module::Packs = atomos_modulekit::module::Packs {
    name: "service",
    program: &atomos_programs::POOLS,
    arguments: &["--serve"],
    user: std::num::NonZeroU32::new(65532).expect("not nought"),
    group: 65532,
};

/// A module that packs a container image of atomos's own service
/// ([`SERVICE`]), for every configuration -- built where the build is given
/// a base to pack it on.
struct Packing;

impl Module for Packing {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("packing")
    }

    fn images(&self) -> &'static [atomos_modulekit::module::Packs] {
        &[SERVICE]
    }

    fn packs(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::module::Packs,
    ) -> bool {
        true
    }
}

/// The builder these builds record: a commit of a changed tree, built by
/// a toolchain of its own.
fn builder() -> atomos_engine::manifest::Builder {
    atomos_engine::manifest::Builder {
        commit: Some("0123456789abcdef0123456789abcdef01234567-dirty".to_owned()),
        toolchain: Some(atomos_engine::manifest::Toolchain {
            release: "1.101.0".to_owned(),
            commit: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
        }),
    }
}

/// A run of one machine, with every core it is given and all the memory
/// there is, and nothing expected of its actions.
fn a_run_of_one() -> (
    atomos_engine::actions::Run,
    atomos_engine::actions::Expectations,
) {
    let budget = atomos_engine::actions::Budget {
        cores: 4,
        memory_bytes: u64::MAX,
    };
    let run = atomos_engine::actions::Run::new(1, budget);
    (run, atomos_engine::actions::Expectations::default())
}

/// Every program the configuration's modules run or pack into a container
/// image, as `program`: it needs nothing to start.
fn every_program_as(
    registry: &atomos_modulekit::registry::Registry,
    config: &atomos_config::schema::Config,
    program: &[u8],
) -> deliver::Programs {
    let runs = registry.runs(config).into_iter().map(|run| run.program);
    let packs = registry
        .images(config)
        .into_iter()
        .map(|image| image.program);
    (runs.chain(packs))
        .map(|row| (row.name.to_owned(), program.to_vec()))
        .collect()
}

/// `prepared`, from a record of its own plan of `config` naming the
/// container images `from` where there is one: an earlier build's that
/// installed nothing, by every step's key and the variable it was read with.
fn taken_as(
    prepared: build::Prepared,
    from: Option<Vec<(String, String)>>,
    config: &atomos_config::schema::Config,
) -> build::Prepared {
    let Some(containers) = from else {
        return prepared;
    };
    let configuration = config.name.value.to_string();
    let steps = (prepared.plan().steps.iter())
        .map(|planned| atomos_engine::recorded::Step {
            module: planned.module.word().to_owned(),
            summary: planned.step.summary.clone(),
            key: planned.key.to_string(),
            outcome: atomos_engine::miss::Outcome::Ran(atomos_engine::miss::Miss::FirstBuild),
            recipes: Vec::new(),
        })
        .collect();
    let recorded = atomos_engine::recorded::Recorded {
        atomos: env!("CARGO_PKG_VERSION").to_owned(),
        commit: None,
        toolchain: None,
        configuration: configuration.clone(),
        built: "2026-12-09T01:30:00Z".to_owned(),
        version: "20261209t0000z".to_owned(),
        inputs: Vec::new(),
        archive: None,
        variables: vec![site()],
        steps,
        packages: Vec::new(),
        expected: atomos_engine::actions::Expectations::default(),
        containers,
        epochs: Vec::new(),
    };
    prepared
        .from_record(recorded, &configuration, &[site()])
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)))
}

/// The sandbox of a whole build in `work`, its packages kept there, each
/// step's programs measured as `atomos build` measures them (roadmap
/// M15.107).
fn measured_in(
    work: &Path,
) -> (
    Sandbox,
    std::sync::Arc<atomos_engine::accounting::Accounting>,
) {
    Sandbox::with_helper(
        work.join("sandbox"),
        work.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
    .measured()
}

/// One whole build in `work`, on `cache` and with the sandbox's packages
/// kept there, as `asked` says: where it is built in a run, a run of it
/// alone.
fn a_whole_build(work: &Path, cache: &Cache, asked: Building) -> Outcome {
    let (run, expected) = a_run_of_one();
    let seat = run.seat(0);
    let beside = (asked.in_a_run).then_some(atomos_engine::run::Beside {
        seat: &seat,
        expected: &expected,
    });
    let outcome = built_beside(work, cache, asked, beside);
    if outcome.built.is_ok() {
        seat.ended();
    }
    outcome
}

/// Each of `machines` built whole in `work` at once, each on a cache of
/// its own there, in one run ([`atomos_engine::actions`]): what each came
/// to, in their order.
fn in_one_run<const N: usize>(work: &Path, machines: [Building; N]) -> [Outcome; N] {
    let budget = atomos_engine::actions::Budget {
        cores: 4,
        memory_bytes: u64::MAX,
    };
    let run = atomos_engine::actions::Run::new(N, budget);
    let expected = atomos_engine::actions::Expectations::default();
    let (run, expected) = (&run, &expected);
    std::thread::scope(|threads| {
        let building = machines.into_iter().enumerate().map(|(at, asked)| {
            let seat = run.seat(at);
            threads.spawn(atomos_journal::event::inherited(move || {
                let cache = Cache::at(work.join("cache")).expect("a usable cache");
                let beside = atomos_engine::run::Beside {
                    seat: &seat,
                    expected,
                };
                let outcome = built_beside(work, &cache, asked, Some(beside));
                if outcome.built.is_ok() {
                    seat.ended();
                }
                outcome
            }))
        });
        let building: Vec<_> = building.collect();
        let outcomes: Vec<Outcome> = (building.into_iter())
            .map(|machine| machine.join().expect("built"))
            .collect();
        let Ok(outcomes) = outcomes.try_into() else {
            panic!("a machine that came to nothing");
        };
        outcomes
    })
}

/// [`a_whole_build`], `beside` the other machines of a run where it is one
/// of a run's.
fn built_beside(
    work: &Path,
    cache: &Cache,
    asked: Building,
    beside: Option<atomos_engine::run::Beside<'_>>,
) -> Outcome {
    let config = Claimed::new(common::on(asked.project, asked.machine));
    let mut modules: Vec<Box<dyn Module>> = Vec::new();
    // What the test's own modules come after: the installs, where there are.
    let after: &'static [&'static str] = if asked.names.is_some() {
        &["installs"]
    } else {
        &[]
    };
    if let Some(names) = asked.names {
        modules.push(Box::new(Installs {
            components: asked.components,
            names,
            reference: asked.reference,
            seen: asked.seen,
            room: asked.room,
            limit: asked.limit,
        }));
    }
    if let Some(line) = asked.account {
        modules.push(Box::new(AddsAnAccount { line, after }));
    }
    modules.push(Box::new(Writes { id: "marks", after }));
    modules.push(Box::new(Keyring));
    if asked.service_base.is_some() {
        modules.push(Box::new(Packing));
    }
    if !asked.line.recipes().is_empty() {
        modules.push(Box::new(Greets));
    }
    let registry = common::registry(modules, &["installs"]);
    let sources = Sources::new(work);
    let (sandbox, accounting) = measured_in(work);
    let material = material::Material::produced(
        &material::Material::wanted(&config),
        &material::Given::new(),
        common::signing(),
    )
    .expect("nothing to make");
    let fetcher = asked.fetcher.unwrap_or_else(|| {
        atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority))
    });
    let prepared = common::prepared_fetching(&config, &registry, &sources, material, fetcher)
        .locked(Some(Locking {
            at: None,
            lock: asked.lock,
            image: "gw".to_owned(),
            mode: asked.mode,
            current: Some(asked.current),
        }))
        // The build machine names the test archive its mirror of Debian's.
        .reaching(Setting {
            named: [("debian".to_owned(), asked.root)].into(),
            country: None,
        });
    let prepared = taken_as(prepared, asked.from_record, &config);
    let stages = prepared.stages(&config).names().to_vec();
    let keys = (prepared.plan().steps.iter()).map(|planned| planned.key.to_string());
    let keys = keys.collect();
    let watching = Watching::default();
    let written = work.join(format!("written-{}", asked.named));
    std::fs::create_dir_all(&written).expect("a directory for the files");
    let program = common::init();
    let programs = every_program_as(&registry, &config, &program);
    let built = build::build(
        (&config, &registry, &sources),
        &sandbox,
        cache,
        prepared,
        Delivery {
            init: &program,
            programs: &programs,
            manual: None,
            desktop: None,
            crates: &atomos_engine::sbom::crates::Lists::new(),
            vault: asked.vault,
            variables: &[site()],
            file: "gw.atomos.yaml",
            builder: &builder(),
            version: asked.version,
            progress: &watching,
            signing: common::signing(),
            ends: None,
            accounting: &accounting,
            beside,
            service_base: asked.service_base.as_ref(),
            line: &asked.line,
        },
        &mut Files(written),
    );
    Outcome {
        built,
        keys,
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
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error)))
}

/// The ids of what a build said, but the end of its Debian's support, which
/// depends on the day the test runs.
fn said_ids(built: &Built) -> Vec<&'static str> {
    built
        .warnings
        .iter()
        .map(|said| said.warning.id())
        .filter(|id| !DEPENDS_ON_THE_DAY.contains(id))
        .collect()
}

/// The warnings whether a build says depends on the day it runs: the end
/// of its Debian's support, and the served archive -- a named mirror --
/// being more than a week behind (claimed where it is said).
const DEPENDS_ON_THE_DAY: [&str; 2] = ["debian-support-ending", "mirror-behind"];

/// The served archive is the machine's named mirror: said behind exactly
/// where its newest release file, dated `newest`, is more than a week old
/// (D-20261221-0750), naming it, `root`.
fn said_behind_where_old(built: &Built, newest: u64, root: &str) {
    let age = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
        .saturating_sub(newest);
    let behind: Vec<&str> = built
        .warnings
        .iter()
        .filter(|said| said.warning.id() == "mirror-behind")
        .map(|said| said.warning.text.as_str())
        .collect();
    assert_eq!(behind.len(), usize::from(age > 7 * 86_400), "{behind:?}");
    assert!(behind.iter().all(|text| text.contains(root)), "{behind:?}");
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
            outcome
                .watched
                .iter()
                .any(|(at, ended)| *at == stage && ended.is_some()),
            "{} began and never ended: {:?}",
            outcome.stages[stage],
            outcome.watched
        );
    }
}

/// What a build of [`Building::of`] told the log, `log`, of `built`, each
/// by its message, or a debug line by its text and its fields: what each
/// package step may take besides its limit for
/// what it unpacks -- the root's packages on the first, the greeting's
/// kibibyte on the second, as the test archive's index weighs it -- how the
/// steps went, what was packed and what was written.
fn the_log_said(log: &Heard, built: &Built) {
    let logged = log.heard();
    let line = |message: &atomos_catalogue::Entry, start: &str| {
        log.of(message).iter().any(|line| line.starts_with(start))
    };
    let weighed = |said: &[(&str, &str)]| {
        log.debug(build::STEP_WEIGHED).iter().any(|fields| {
            said.iter().all(|(name, value)| {
                fields
                    .iter()
                    .any(|(field, held)| field == name && held == value)
            })
        })
    };
    let root = ROOT.len().to_string();
    assert!(
        weighed(&[
            (build::POSITION.word(), "1"),
            (build::PACKAGES.word(), root.as_str()),
        ]),
        "{logged:#?}"
    );
    assert!(
        weighed(&[
            (build::POSITION.word(), "2"),
            (build::PACKAGES.word(), "1"),
            (build::UNPACKED_KIB.word(), "1"),
        ]),
        "{logged:#?}"
    );
    assert!(
        line(&STEPS_DONE, "the steps: 3 ran, 0 from the cache, in "),
        "{logged:#?}"
    );
    assert!(
        line(
            &IMAGE_PACKED,
            &format!(
                "packed: {} paths into a root filesystem of {} bytes and an image of {} bytes",
                built.entries, built.root, built.bytes
            )
        ),
        "{logged:#?}"
    );
    assert!(
        line(
            &IMAGE_FILES_WRITTEN,
            &format!("wrote uki of {} bytes", built.bytes)
        ),
        "{logged:#?}"
    );
}

/// What a build of [`Building::of`] left in the image, as its record says:
/// the root's packages and the greeting, installed by dpkg in the sandbox --
/// the greeting's maintainer script ran there, or the step would have failed
/// -- each with the checksum the index names.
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
}

/// Verifies: REQ-BUILD-17, REQ-BUILD-18. Technique: state-transition.
/// Oracle: specification, observation -- the plan's keys, and the kernel's
/// account of each reaped program.
///
/// Every step of the plan is in the record by its key with what it cost:
/// its time on the clock, and what its programs spent of the processor as
/// the sandbox reaped them -- in whatever group the test runs, an SSH
/// session's scope among them. The two steps that run dpkg spent; the one
/// that writes marks runs no program.
fn each_step_ran_and_its_programs_spent(outcome: &Outcome) {
    let built = finished(outcome);
    let recorded: Vec<&str> = built
        .manifest
        .steps
        .iter()
        .map(|step| step.key.as_str())
        .collect();
    assert_eq!(
        recorded, outcome.keys,
        "the record keeps every step of the plan by its key, in its order"
    );
    assert_eq!(
        built
            .report
            .unmeasured
            .as_ref()
            .and_then(|unmeasured| unmeasured.processor.as_ref()),
        None,
        "every step that ran was measured, and the report says no reason it was not"
    );
    let spent: Vec<(&str, Option<u64>)> = built
        .manifest
        .steps
        .iter()
        .map(|step| {
            (
                step.summary.as_str(),
                step.cost.and_then(|cost| cost.processor_microseconds),
            )
        })
        .collect();
    assert!(
        spent[..2]
            .iter()
            .all(|(_, spent)| spent.is_some_and(|spent| spent > 0)),
        "the steps that ran dpkg spent: {spent:?}"
    );
    assert_eq!(spent[2], ("write marks", Some(0)), "no program of its own");
}

// --- the tests ---------------------------------------------------------

/// Verifies: REQ-IMAGE-348. Technique: scenario. Oracle: specification.
///
/// An image laid from Debian's packages whose step needs a file a test
/// recipe declares (D-20261231-2152) takes it from the line's build, and
/// its record names the file's place, its bytes' SHA-256, the recipe, its
/// version and the output that declared it.
fn takes_the_line_s_output(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let greeting = greeting();
    let version = greeting.version.as_str().to_owned();
    let mut destination = atomos_modulekit::rootfs::Rootfs::new();
    destination
        .write(GREETED, b"hello from the line\n", 0o644)
        .expect("a file");
    let line = atomos_engine::taken::Line::of(vec![greeting]).built("greeting-data", destination);
    let built = a_whole_build(
        work,
        &cache,
        Building {
            line,
            ..Building::of(served.root(), lock)
        },
    );
    let built = finished(&built);
    assert_eq!(
        built.manifest.taken,
        [atomos_engine::manifest::Taken {
            recipe: "greeting-data".to_owned(),
            version,
            files: vec![atomos_engine::manifest::TakenFile {
                path: GREETED.to_owned(),
                sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                    b"hello from the line\n"
                )),
                output: GREETED.to_owned(),
            }],
            links: Vec::new(),
        }]
    );
}

/// Verifies: REQ-IMAGE-348. Technique: scenario. Oracle: specification.
///
/// A step's need a test recipe of the line meets, the build handed no
/// build of it: the build is refused, naming the recipe -- an image takes
/// a recipe's output from what the line built, and nothing is compiled for
/// it (decision 0300).
fn refuses_an_unbuilt_recipe(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            line: atomos_engine::taken::Line::of(vec![greeting()]),
            ..Building::of(served.root(), lock)
        },
    );
    let Err(error) = outcome.built else {
        panic!("a build went on with no build of greeting-data");
    };
    let said = atomos_error::said(&error);
    assert!(
        matches!(&error, build::Error::Taken(refused)
            if matches!(**refused, atomos_engine::taken::Refused::Unbuilt { .. }))
            && said.contains("greeting-data"),
        "{said}"
    );
}

/// The test recipe `greeting-data`, of the line's xz's form, whose one
/// runtime output is [`GREETED`], a file of mode 0644.
fn greeting() -> atomos_recipe::Recipe {
    let mut greeting = atomos_base_line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "xz")
        .expect("the line has xz");
    greeting.name = atomos_yaml::read("greeting-data").expect("a name");
    greeting.project = greeting.name.clone();
    greeting.outputs =
        atomos_yaml::read(&format!("runtime:\n- file: {GREETED}\n  mode: \"0644\"\n"))
            .expect("the outputs");
    greeting
}

/// Verifies: REQ-BUILD-742. Technique: scenario. Oracle: differential.
///
/// A machine built as one of a run, alone in it: the steps that run, then
/// again every step from the cache, each through its turn, as the image's
/// three actions after them -- the same steps as a build alone, and its
/// record says what the tree held when it was packed, the same both times.
fn in_a_run(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let first = a_whole_build(
        work,
        &cache,
        Building {
            in_a_run: true,
            ..Building::of(served.root(), lock.clone())
        },
    );
    let first = finished(&first);
    assert_eq!(first.report.ran, [LAYING, INSTALLING, "write marks"]);
    let held = first.manifest.tree_bytes.expect("what the tree held");
    assert!(held > 0);
    let again = a_whole_build(
        work,
        &cache,
        Building {
            in_a_run: true,
            ..Building::of(served.root(), lock)
        },
    );
    let again = finished(&again);
    assert!(again.report.ran.is_empty(), "{:?}", again.report);
    assert_eq!(again.manifest.tree_bytes, Some(held));
}

fn installs_and_says(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let log = atomos_testkit::heard::listen();
    let outcome = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let built = finished(&outcome);

    // Of the one Debian, as the root's base-files says in /etc/debian_version.
    assert_eq!(built.release, "trixie");
    assert_eq!(built.manifest.release, "trixie");

    // Every step ran, and said so in its order.
    assert_eq!(built.report.ran, [LAYING, INSTALLING, "write marks"]);
    assert!(built.report.reused.is_empty(), "{:?}", built.report);
    // The root step noted the base it laid, from Debian's packages: what
    // the image's accounts were held to.
    assert_eq!(built.report.base, Some(Laid::Debian));
    let from_the_cache: Vec<bool> = (built.report.outcomes.iter())
        .map(atomos_engine::miss::Outcome::from_the_cache)
        .collect();
    assert_eq!(from_the_cache, [false, false, false]);
    each_step_ran_and_its_programs_spent(&outcome);
    assert!(
        built.report.unstored.is_empty(),
        "a cache that keeps everything: {:?}",
        built.report.unstored
    );
    // And whoever watched heard every stage begin and end, in order, the
    // sandbox asked for once the archive was read, before a package is
    // fetched.
    assert_eq!(
        outcome.stages[..3],
        [
            "Verify signed Debian archive release",
            "Read package indexes",
            "Check build sandbox",
        ]
    );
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
    assert_eq!(releases[0].path, "debian/dists/trixie/InRelease");
    said_behind_where_old(built, releases[0].date, &served.root());

    // What the image holds: every package with its checksum.
    installed_the_root_and_the_greeting(built);
    // The essential files laid for dpkg are dpkg's now: busybox's shell
    // where base-files' link puts it, and nothing at a path no package
    // names.
    assert!(
        holds(built).iter().all(|(_, _, checksum)| *checksum),
        "every package named by an index"
    );

    // What it says -- nothing, the end of its Debian's support aside, which
    // depends on the day -- in the record too, as said.
    assert_eq!(said_ids(built), Vec::<&str>::new());
    let recorded: Vec<&str> = built.manifest.warnings.iter().map(|one| one.id).collect();
    assert_eq!(
        recorded
            .into_iter()
            .filter(|id| !DEPENDS_ON_THE_DAY.contains(id))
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
        .chain([(GREETING.name, GREETING.version)])
        .collect();
    wanted.sort_unstable();
    assert_eq!(pinned, wanted);
    assert!(
        lock.pinned_for("gw")
            .any(|package| package.path == format!("debian/{}", GREETING.file)),
        "by the path the index names, below the archives' root"
    );

    // The file a machine starts from, written where it was asked to be, and
    // the system for its slot and the boot loader that starts it, recorded
    // beside it (decision 0061).
    let formats: Vec<&str> = built.outputs.iter().map(|output| output.format).collect();
    assert_eq!(formats, ["uki", "root", "root-verity", "loader"]);
    assert_eq!(built.outputs[1].bytes, built.system.image.len() as u64);
    let uki = std::fs::read(work.join("written-gw/gw.efi")).expect("written");
    assert_eq!(&uki[..2], b"MZ");
    assert_eq!(uki.len() as u64, built.bytes);
    assert_eq!(built.outputs[0].bytes, built.bytes);
    each_by_its_sha256(built, &uki);

    // Each file fetched once, every package by the address the index names.
    assert_eq!(served.fetched(GREETING.file), 1);
    assert_eq!(served.fetched("dists/trixie/InRelease"), 1);

    // The variable it was read with, and the atomos that built it.
    recorded_as_read_and_by_whom(built);

    // And what the log was told.
    the_log_said(&log, built);
}

/// The record of `built`: the variable it was read with, exactly, and
/// the atomos that built it -- its commit and its compiler -- as
/// the build was told it (Q-328).
fn recorded_as_read_and_by_whom(built: &Built) {
    assert_eq!(built.manifest.variables, [site()]);
    // And the atomos that built it, as it said itself.
    assert_eq!(
        (
            built.manifest.commit.as_deref(),
            built.manifest.toolchain.as_ref().map(ToString::to_string)
        ),
        (
            Some("0123456789abcdef0123456789abcdef01234567-dirty"),
            Some("rustc 1.101.0 (fedcba9876543210fedcba9876543210fedcba98)".to_owned())
        )
    );
}

/// Each file `built` wrote, `uki` its UKI, recorded by the SHA-256 of its
/// bytes, never an empty one: the record is what holds a written file to
/// the build (Q-085).
fn each_by_its_sha256(built: &Built, uki: &[u8]) {
    let sha256 =
        |bytes: &[u8]| atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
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
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let first = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let first = finished(&first);
    // On the lock list the first left, as a project's next build takes it:
    // a lock list that holds no configuration and no atomos would lock both
    // anew at the second's own moment (roadmap M9.78).
    let left = first.lock.clone().expect("a lock list left");
    let second = a_whole_build(work, &cache, Building::of(served.root(), left));
    let built = finished(&second);

    assert!(built.report.ran.is_empty(), "{:?}", built.report);
    assert_eq!(built.report.reused, [LAYING, INSTALLING, "write marks"]);
    // The root step from the cache notes its base again, as it did when it
    // ran.
    assert_eq!(built.report.base, Some(Laid::Debian));
    assert!(
        built
            .manifest
            .steps
            .iter()
            .all(|step| step.outcome.from_the_cache()),
        "{:?}",
        built.manifest.steps
    );
    // No step from the cache has a cost: it ran no program, and its time
    // is its line's.
    assert!(
        built.manifest.steps.iter().all(|step| step.cost.is_none()),
        "{:?}",
        built.manifest.steps
    );
    // Said as taken from the cache, each step.
    let steps = second
        .stages
        .iter()
        .position(|name| name.contains(INSTALLING))
        .expect("the step's stage");
    // Said as taken from the cache under the key its row in the record
    // carries (REQ-BUILD-17).
    assert!(
        second.watched.iter().any(|(at, ended)| *at == steps
            && matches!(ended, Some(Ended::FromTheCache { key })
                if built.manifest.steps.iter().any(|step| step.key == *key))),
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
}

/// What `then` gives, done on a thread of its own under `no_new_privs`,
/// where the set-user-ID `newuidmap` cannot map the sandbox's ids: as on a
/// machine whose build sandbox cannot be made.
fn without_a_sandbox<T: Send>(then: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(atomos_journal::event::inherited(|| {
                atomos_syscall::thread::set_no_new_privs(true)
                    .expect("no_new_privs on this thread");
                then()
            }))
            .join()
            .expect("a thread")
    })
}

fn from_the_cache_without_a_sandbox(work: &Path) {
    // Requirement: decision 0055, M15.54 -- a machine whose build sandbox
    // cannot be made builds what the cache holds, and says why it can do no
    // more. Technique: state transition, an empty cache, then warm, then a
    // build on it under no_new_privs, whose sandbox cannot map its ids.
    // Oracle: every step from the cache, the same image, nothing fetched
    // again but the release file, and the log says the requirement short.
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let first = a_whole_build(work, &cache, Building::of(served.root(), lock.clone()));
    let first = finished(&first);

    let log = atomos_testkit::heard::listen();
    let again =
        without_a_sandbox(|| a_whole_build(work, &cache, Building::of(served.root(), lock)));
    let built = finished(&again);
    assert!(built.report.ran.is_empty(), "{:?}", built.report);
    assert_eq!(built.report.reused, [LAYING, INSTALLING, "write marks"]);
    assert_eq!(holds(built), holds(first));
    assert_eq!(built.lock, first.lock);
    assert_eq!(served.fetched(RELEASE_FILE), 2);
    assert_eq!(served.fetched(GREETING.file), 1);
    let logged = log.of(&STEPS_TAKEN_FROM_THE_CACHE);
    assert!(
        logged.iter().any(|line| line.starts_with(
            "every step that installs packages is taken from the cache, as the build sandbox \
             cannot be made here: build.subordinate-ids: step `ids` failed"
        )),
        "{logged:?}"
    );
}

fn refused_without_a_sandbox(work: &Path) {
    // Requirement: decision 0055, M15.54 -- a machine whose build sandbox
    // cannot be made is refused at the first step the cache does not hold
    // that installs packages, before a package of it is fetched. Technique:
    // error guessing, an empty cache under no_new_privs. Oracle: the step
    // named and the requirement it is short of, with what to do; of the
    // archive only what says which steps the cache holds was asked -- its
    // release file and its indexes -- and no package.
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let outcome =
        without_a_sandbox(|| a_whole_build(work, &cache, Building::of(served.root(), lock)));
    let Err(error) = &outcome.built else {
        panic!("a build without a sandbox, on an empty cache, refused");
    };
    let said = atomos_error::said(error);
    let build::Error::Sandbox {
        position,
        total,
        refusal,
        ..
    } = error
    else {
        panic!("{said}");
    };
    assert_eq!((*position, *total), (1, 3), "{said}");
    assert!(
        said.starts_with("step 1 of 3 (") && said.contains("cannot be made on this machine"),
        "{said}"
    );
    assert!(
        refusal
            .0
            .starts_with("build.subordinate-ids: step `ids` failed: the sandbox cannot run here"),
        "{said}"
    );
    assert!(refusal.0.contains("install `uidmap`"), "{said}");
    let fetched = served.every_fetched();
    assert_eq!(fetched.get(RELEASE_FILE), Some(&1), "{fetched:?}");
    assert!(
        fetched.keys().all(|path| path.starts_with("dists/")),
        "only the release file and the indexes: {fetched:?}"
    );
    assert_eq!(served.fetched(GREETING.file), 0);
    // Refused in the stage that asks the sandbox, which began and did not
    // end, after the archive's two: no stage after it began.
    let check = outcome
        .stages
        .iter()
        .position(|name| name == "Check build sandbox")
        .expect("the stage");
    assert_eq!(
        outcome.watched.last(),
        Some(&(check, None)),
        "{:?}",
        outcome.watched
    );
    assert!(
        outcome.watched.iter().all(|(stage, _)| *stage <= check),
        "{:?}",
        outcome.watched
    );
}

/// The release file every build asks, whatever its cache holds: what the
/// archive's state is now (Q-079).
const RELEASE_FILE: &str = "dists/trixie/InRelease";

fn fresh_from_the_cache(work: &Path) {
    // Requirement: Q-307 -- `--fresh` runs every step again and nothing
    // more; verified downloads come from the one cache. Technique: state
    // transition, an empty cache, then warm, then a fresh build on it.
    // Oracle: the owner's answer -- every step ran, no download was
    // fetched twice, only the release file asked again -- and §13, the
    // same image from either path.
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let first = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let first = finished(&first);
    // The lock list the first left, as a project's next build takes it: its
    // configuration locked at the first's moment, which a lock list that
    // holds none would lock anew (roadmap M9.78).
    let left = first.lock.clone().expect("a lock list left");
    let downloads = served.every_fetched();
    assert!(
        downloads
            .keys()
            .any(|path| path.contains("/by-hash/SHA256/")),
        "the indexes fetched by their hash: {downloads:?}"
    );

    let fresh = a_whole_build(
        work,
        &cache.clone().fresh(),
        Building::of(served.root(), left),
    );
    let built = finished(&fresh);

    assert_eq!(built.report.ran, [LAYING, INSTALLING, "write marks"]);
    assert!(built.report.reused.is_empty(), "{:?}", built.report);
    assert!(
        built
            .manifest
            .steps
            .iter()
            .all(|step| !step.outcome.from_the_cache()),
        "{:?}",
        built.manifest.steps
    );
    // Every download the first build fetched, fetched once; the release
    // file asked again, as every build asks it.
    let again = served.every_fetched();
    for (path, times) in &again {
        let wanted = if path == RELEASE_FILE { 2 } else { 1 };
        assert_eq!(*times, wanted, "{path}: {again:?}");
    }
    assert_eq!(
        again.keys().collect::<Vec<_>>(),
        downloads.keys().collect::<Vec<_>>(),
        "nothing else asked"
    );
    // The same image, the same record of what it is made of.
    assert_eq!(holds(built), holds(first));
    assert_eq!(built.lock, first.lock);
    assert_eq!(said_ids(built), said_ids(first));
    assert!(
        built.report.unstored.is_empty(),
        "{:?}",
        built.report.unstored
    );
}

fn damaged_in_the_cache(work: &Path) {
    // Requirement: Q-307 -- each download checked against its signed
    // checksum on every read, a broken one thrown away and fetched again.
    // Technique: fault injection -- a byte changed in the kept package the
    // step installs and in each kept index -- then a fresh build, which reads every one of them. Oracle:
    // each damaged file fetched exactly once more and whole again on the
    // disk afterwards, every other download not at all, and the image the
    // one the undamaged cache built (§13).
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let first = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let first = finished(&first);
    let left = first.lock.clone().expect("a lock list left");
    let before = served.every_fetched();

    let flipped = |path: &Path| {
        let mut bytes = std::fs::read(path).expect("kept");
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(path, &bytes).expect("damaged");
    };
    let greeting = std::fs::read(served_file(GREETING.file)).expect("the archive's file");
    let greeting_sha256 = common::sha256(&greeting);
    let pooled = work
        .join("packages/pool")
        .join(format!("{greeting_sha256}.deb"));
    flipped(&pooled);
    let blobs = work.join("cache/blobs");
    let blob = |sha256: &str| blobs.join(&sha256[..2]).join(&sha256[2..]);
    let indexes: Vec<&String> = before
        .keys()
        .filter(|path| path.contains("/by-hash/SHA256/"))
        .collect();
    assert!(!indexes.is_empty(), "{before:?}");
    for index in &indexes {
        let named = index.rsplit('/').next().expect("its hash");
        flipped(&blob(named));
    }

    let again = a_whole_build(
        work,
        &cache.clone().fresh(),
        Building::of(served.root(), left),
    );
    let built = finished(&again);

    let after = served.every_fetched();
    for (path, times) in &after {
        let damaged = path == GREETING.file || indexes.contains(&path);
        let wanted = before[path] + usize::from(damaged || path == RELEASE_FILE);
        assert_eq!(*times, wanted, "{path}: before {before:?}, after {after:?}");
    }
    // Whole again where they are kept.
    assert_eq!(
        common::sha256(&std::fs::read(&pooled).expect("kept again")),
        greeting_sha256
    );
    let digest = |sha256: &str| {
        atomos_oci::digest::Digest::read(&format!("sha256:{sha256}")).expect("a digest")
    };
    for index in &indexes {
        let named = index.rsplit('/').next().expect("its hash");
        assert!(
            cache.blob(&digest(named), None).is_some(),
            "{index} kept again"
        );
    }
    assert_eq!(holds(built), holds(first));
    assert_eq!(built.lock, first.lock);
}

/// The file at `path` under the test archive's root, as it is served.
fn served_file(path: &str) -> PathBuf {
    common::offline::fixtures().join(path)
}

fn held_to_its_lock_list(work: &Path) {
    let served = Served::start(&fixtures());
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
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let kept = a_whole_build(work, &cache, Building::of(served.root(), lock));
    let written = finished(&kept).lock.clone().expect("a lock list");
    // The archive's state, the configuration and atomos as they were, and
    // no package pinned.
    let configured = written.own(Kind::Configuration, "gw").expect("configured");
    let atomos = written.atomos().expect("an atomos");
    let bare = Lock::of(written.releases().to_vec(), Vec::new())
        .with(
            Kind::Configuration,
            "gw",
            &configured.sha256,
            configured.moment,
        )
        .built_by(&atomos.commit, atomos.moment);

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
    let said = atomos_error::said(&error);
    assert!(
        said.contains("not as locked: the programs want debian/pool/main/"),
        "{said}"
    );
    assert!(
        said.contains("which the lock list does not pin for gw"),
        "{said}"
    );
}

fn from_one_component(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            components: &["main"],
            // A version asked for, rather than the moment of the inputs.
            version: Some("20261214t0900z"),
            ..Building::of(served.root(), lock)
        },
    );
    let built = finished(&outcome);
    assert_eq!(
        (
            built.manifest.version.as_str(),
            built.system.version.as_str()
        ),
        ("20261214t0900z", "20261214t0900z")
    );
    assert_eq!(said_ids(built), Vec::<&str>::new());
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
    assert_eq!(served.fetched(SECOND.file), 0);
}

fn archive_unreachable(work: &Path) {
    let (cache, lock) = empty_cache(work);
    let mut served = Served::start(&fixtures());
    let root = served.root();
    let first = a_whole_build(work, &cache, Building::of(root.clone(), lock.clone()));
    let first = finished(&first);
    // Nothing answers there any more, and no other server is given its port.
    served.away();

    let outcome = a_whole_build(work, &cache, Building::of(root, lock));
    let built = finished(&outcome);
    let Asked::Remembered { state, .. } = &built.upstream else {
        panic!("the archive's last answer: {:?}", built.upstream);
    };
    assert_eq!(Some(*state), first.upstream.state());
    assert_eq!(said_ids(built), ["archive-not-asked"]);
    let text = &built.warnings[0].warning.text;
    assert!(
        text.starts_with("the test archive could not be asked")
            && text.contains("security updates published since then are not in this image"),
        "{text}"
    );
    // Every step from the cache, as of that answer, and the same image.
    assert_eq!(built.report.reused, [LAYING, INSTALLING, "write marks"]);
    assert_eq!(holds(built), holds(first));
}

fn acknowledged_in_vain(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            machine: STALE,
            ..Building::of(served.root(), lock)
        },
    );
    let Err(error) = outcome.built else {
        panic!("a build went on with an acknowledgement nothing answers");
    };
    let build::Error::Held(held) = &error else {
        panic!("{}", atomos_error::said(&error));
    };
    let said = error.to_string();
    let ids: Vec<&str> = held
        .diagnostics()
        .iter()
        .map(|said| said.entry.id)
        .collect();
    assert_eq!(ids, ["acknowledged-but-not-raised"], "{said}");
    assert!(
        said.starts_with("gw.atomos.yaml: ") && said.contains("nothing raises it"),
        "{said}"
    );
    // Before the image is packed: its compression never began.
    let packing = outcome
        .stages
        .iter()
        .position(|name| name.starts_with("Compress root filesystem"))
        .unwrap_or_else(|| panic!("a stage that packs: {:?}", outcome.stages));
    assert!(
        outcome.watched.iter().all(|(stage, _)| *stage != packing),
        "{:?}",
        outcome.watched
    );
}

fn undeclared_account(work: &Path) {
    // Roadmap M15.108: the build holds the finished tree's accounts to what
    // its composition derives, in the audit's stage -- an account a step
    // made that nothing declares stops it there.
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            account: Some("mallory:x:1500:1500::/nonexistent:/usr/sbin/nologin\n"),
            ..Building::of(served.root(), lock)
        },
    );
    let Err(error) = outcome.built else {
        panic!("a build went on with an account nobody declared");
    };
    let build::Error::Undeclared(undeclared) = &error else {
        panic!("{}", atomos_error::said(&error));
    };
    let atomos_engine::derived::Undeclared::Differs {
        differences,
        explained,
    } = undeclared
    else {
        panic!("{}", atomos_error::said(&error));
    };
    // The build's record says its base was laid from Debian's packages, so
    // its fixed accounts are base-passwd's (roadmap M15.108, the brief
    // recipeaccounts).
    assert!(
        explained.starts_with("An account or a group is Debian's -- base-passwd's"),
        "{explained}"
    );
    assert_eq!(
        *differences,
        [atomos_engine::derived::Difference::Undeclared {
            kind: "account",
            name: "mallory".to_owned(),
        }],
        "{}",
        atomos_error::said(&error)
    );
    // Before the image is packed: its compression never began.
    let packing = outcome
        .stages
        .iter()
        .position(|name| name.starts_with("Compress root filesystem"))
        .unwrap_or_else(|| panic!("a stage that packs: {:?}", outcome.stages));
    assert!(
        outcome.watched.iter().all(|(stage, _)| *stage != packing),
        "{:?}",
        outcome.watched
    );
}

fn unknown_package(work: &Path) {
    let served = Served::start(&fixtures());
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
        atomos_error::said(&error)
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

/// Verifies: R18.7. Technique: scenario. Oracle: specification.
///
/// The build holds what its steps would install to the one sound stack
/// before the first of them runs (roadmap M22.147): a package of the test
/// archive that needs PulseAudio's daemon -- which `validate` cannot see,
/// reading no index -- refuses the build with the daemon and what needs
/// it named, and no package of the archive is fetched.
fn a_second_sound_server(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let refused = a_whole_build(
        work,
        &cache,
        Building {
            names: Some(&["sound-panel"]),
            ..Building::of(served.root(), lock)
        },
    );
    let Err(error) = refused.built else {
        panic!("a second sound server went into the image");
    };
    let build::Error::SoundServer(refusal) = &error else {
        panic!("{}", atomos_error::said(&error));
    };
    let named: Vec<(&str, &str)> = refusal
        .refused
        .iter()
        .map(|one| (one.server.package, one.asked.as_str()))
        .collect();
    assert_eq!(
        named,
        [(
            "pulseaudio",
            "needed by sound-panel, installed by the installs step"
        )]
    );
    let fetched: Vec<String> = served
        .every_fetched()
        .into_keys()
        .filter(|path| path.starts_with("pool/"))
        .collect();
    assert_eq!(fetched, Vec::<String>::new(), "a package was fetched");
}

fn cache_unkept(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    // A cache that keeps nothing more: every directory of it read-only.
    let read_only = ReadOnly::every_directory_of(&work.join("cache")).expect("read-only");
    let outcome = a_whole_build(work, &cache, Building::of(served.root(), lock));
    // Writable again, for the directory to go.
    drop(read_only);
    let built = finished(&outcome);
    let unstored: Vec<&str> = built
        .report
        .unstored
        .iter()
        .map(|unstored| unstored.summary.as_str())
        .collect();
    assert!(unstored.contains(&"the packed image"), "{unstored:?}");
    // And the downloads it fetched and could not keep, each said (Q-307):
    // an index as it was fetched.
    assert!(
        unstored
            .iter()
            .any(|summary| summary.ends_with("/binary-amd64/Packages.xz")),
        "{unstored:?}"
    );
    assert_eq!(built.report.ran, [LAYING, INSTALLING, "write marks"]);
}

fn archive_never_answered(work: &Path) {
    let (cache, lock) = empty_cache(work);
    // An archive that was there, and is not: nothing answers at its address,
    // which no other server is given, and this cache never heard it.
    let mut served = Served::start(&fixtures());
    served.away();
    let root = served.root();
    let refused = a_whole_build(work, &cache, Building::of(root.clone(), lock));
    let Err(error) = refused.built else {
        panic!("a build installed from an archive nobody heard");
    };
    assert!(
        matches!(error, build::Error::IndexesUnread(_)),
        "{}",
        atomos_error::said(&error)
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
    let served = Served::start(&fixtures());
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
    let uki = std::fs::read(work.join("written-gw").join("gw.efi")).expect("the UKI it wrote");
    let line = atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline)
        .expect("a command line");
    String::from_utf8_lossy(line).into_owned()
}

fn where_the_system_is(work: &Path) {
    // Decisions 0061 and 0063: every machine reads its system from its slot,
    // so its UKI names it by its root hash and is smaller than the system.
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let on_a_disk = work.join("on-a-disk");
    let built = a_whole_build(&on_a_disk, &cache, Building::of(served.root(), lock));
    let built = finished(&built);
    let line = command_line(&on_a_disk);
    assert!(line.contains("roothash="), "{line}");
    // And its version in its signed `.osrel`, the moment of its inputs --
    // the newest moment of those the lock list holds of it, its
    // configuration, atomos and the release files of the archive's state it
    // was built from, each recorded -- never the build's clock (Q-325 and
    // decision 0078, amended 2026-12-27).
    let names: Vec<&str> = built
        .manifest
        .inputs
        .iter()
        .map(|input| input.name.as_str())
        .collect();
    assert_eq!(names[..2], ["configuration", "atomos"], "{names:?}");
    assert_eq!(
        Some(built.system.version.clone()),
        atomos_engine::lock::version(&built.manifest.inputs)
    );
    let uki = std::fs::read(on_a_disk.join("written-gw").join("gw.efi")).expect("the UKI");
    let release = atomos_image::uki::carried(&uki, atomos_image::uki::Section::OsRelease)
        .expect("an os-release");
    let release = String::from_utf8_lossy(release);
    assert_eq!(
        release
            .lines()
            .filter(|line| line.starts_with("IMAGE_VERSION="))
            .collect::<Vec<_>>(),
        [format!("IMAGE_VERSION={}", built.system.version)],
        "{release}"
    );
    assert!(
        built.bytes < built.root,
        "{} beside {}",
        built.bytes,
        built.root
    );
}

fn changed_alone(work: &Path) {
    // Requirement: REQ-UPDATE-183, REQ-UPDATE-193, REQ-UPDATE-194 (roadmap
    // M9.78) -- a configuration changed alone, another atomos alone, or a
    // secret of the vault rotated alone gives a newer version. Technique:
    // state transition -- a whole build, then one on the lock list it left
    // with another configuration, then one with another atomos, then one
    // with the vault sealed anew. Oracle: the record's version and the
    // UKI's signed `IMAGE_VERSION` later each time, and the input that
    // changed named in the record by another identity, every other as it
    // was.
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let first = a_whole_build(
        &work.join("first"),
        &cache,
        Building {
            current: Current::of(
                &[(Kind::Configuration, [7; 32]), (Kind::Vault, [9; 32])],
                (None, None),
            ),
            ..Building::of(served.root(), lock)
        },
    );
    let first = finished(&first);
    let left = first.lock.clone().expect("a lock list left");
    let reconfigured = a_whole_build(
        &work.join("reconfigured"),
        &cache,
        Building {
            current: Current::of(
                &[(Kind::Configuration, [8; 32]), (Kind::Vault, [9; 32])],
                (None, None),
            ),
            ..Building::of(served.root(), left)
        },
    );
    let reconfigured = finished(&reconfigured);
    let left = reconfigured.lock.clone().expect("a lock list left");
    let rebuilt = a_whole_build(
        &work.join("rebuilt"),
        &cache,
        Building {
            current: Current::of(
                &[(Kind::Configuration, [8; 32]), (Kind::Vault, [9; 32])],
                (Some(&"a".repeat(40)), Some("2026-12-24T19:00:00Z")),
            ),
            ..Building::of(served.root(), left)
        },
    );
    let rebuilt = finished(&rebuilt);
    let left = rebuilt.lock.clone().expect("a lock list left");
    let resealed = a_whole_build(
        &work.join("resealed"),
        &cache,
        Building {
            current: Current::of(
                &[(Kind::Configuration, [8; 32]), (Kind::Vault, [10; 32])],
                (Some(&"a".repeat(40)), Some("2026-12-24T19:00:00Z")),
            ),
            ..Building::of(served.root(), left)
        },
    );
    let resealed = finished(&resealed);
    let signed = |named: &str| {
        let uki =
            std::fs::read(work.join(named).join("written-gw").join("gw.efi")).expect("the UKI");
        let release = atomos_image::uki::carried(&uki, atomos_image::uki::Section::OsRelease)
            .expect("an os-release");
        String::from_utf8_lossy(release)
            .lines()
            .find_map(|line| line.strip_prefix("IMAGE_VERSION=").map(str::to_owned))
            .expect("a version")
    };
    let differing = |one: &Built, other: &Built| {
        one.manifest
            .inputs
            .iter()
            .filter(|input| !other.manifest.inputs.contains(input))
            .map(|input| input.name.clone())
            .collect::<Vec<_>>()
    };
    for (earlier, later, named, changed) in [
        (first, reconfigured, "reconfigured", "configuration"),
        (reconfigured, rebuilt, "rebuilt", "atomos"),
        (rebuilt, resealed, "resealed", "vault"),
    ] {
        assert!(
            later.system.version > earlier.system.version,
            "{} after {}",
            later.system.version,
            earlier.system.version
        );
        assert_eq!(signed(named), later.system.version);
        assert_eq!(differing(later, earlier), [changed]);
    }
}

fn a_vault_carried(work: &Path) {
    let served = Served::start(&fixtures());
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
        outcome
            .watched
            .iter()
            .any(|(at, ended)| *at == vaulted
                && matches!(ended, Some(Ended::Done | Ended::Ran { .. }))),
        "{:?}",
        outcome.watched
    );

    // Handed none, a build of a vault that opens at boot is refused, once
    // its steps have run.
    let refused = a_whole_build(work, &cache, quiet(None));
    let Err(error) = refused.built else {
        panic!("a vault that opens at boot was left out");
    };
    assert!(
        matches!(error, build::Error::Vaulting(true)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "the configuration's vault opens at boot, and the build was handed no vault for it"
    );
    // And handed one, a build of a machine without a vault is refused too.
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
        panic!("a vault nobody asked for was put in");
    };
    assert!(
        matches!(error, build::Error::Vaulting(false)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "the configuration has no vault that opens at boot, and the build was handed a vault \
         for it"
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
    let collected = atomos_cache::places::domain(work).collect(policy);
    drop(cache);
    (outcome, collected)
}

/// Every entry of the cache in `work`, marked as last used two hours ago:
/// the time between two builds, past the grace.
fn two_hours_pass(work: &Path) {
    let then = std::time::SystemTime::now() - GRACE - GRACE;
    for place in atomos_cache::places::PLACES {
        let directory = work.join(place.name);
        if !directory.is_dir() {
            continue;
        }
        for folder in directories(&directory).expect("its folders") {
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
    std::fs::read_dir(work.join(atomos_cache::places::POOL))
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
    let served = Served::start(&fixtures());
    let lock = Lock::default();
    // The package the image installs instead.
    let instead: &'static [&'static str] = &[SECOND.name];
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
    let survey = atomos_cache::places::domain(work).survey(&Policy::reached(None));
    let total: u64 = survey
        .places
        .iter()
        .map(|(_, standing)| standing.kept.bytes + standing.recent.bytes + standing.unreached.bytes)
        .sum();
    let capped = atomos_cache::places::domain(work)
        .collect(&Policy::reached(Some(total / 2)))
        .expect("collected");
    assert!(capped.kept.bytes <= total / 2, "{capped:?}");
    assert!(capped.over_cap.entries > 0, "{capped:?}");
}

fn two_at_once(work: &Path) {
    let served = Served::start(&fixtures());
    // Without the grace: what each build holds is held by its lease alone.
    let strict = Policy {
        grace: std::time::Duration::ZERO,
        ..Policy::reached(None)
    };
    let greeting: &'static [&'static str] = &[GREETING.name];
    let second: &'static [&'static str] = &[SECOND.name];
    let of = |named, names| Building {
        named,
        names: Some(names),
        ..Building::of(served.root(), Lock::default())
    };
    std::thread::scope(|scope| {
        let both = [
            scope.spawn(atomos_journal::event::inherited(|| {
                built_and_collected_by(work, of("gw", greeting), &strict)
            })),
            scope.spawn(atomos_journal::event::inherited(|| {
                built_and_collected_by(work, of("ap", second), &strict)
            })),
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
    for (named, names) in [("gw", greeting), ("ap", second)] {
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

/// Verifies: REQ-BUILD-788. Technique: scenario (two machines built at
/// once in one run), with its breaker: the same two each in a run of its
/// own, as every machine heard the archive for itself. Oracle: the count
/// of the archive's release file served. The test archive holds still --
/// its key's private half is not kept, so no second release file of it can
/// be signed -- and so one state in both lock lists is shown where the
/// archive moves between askings, in `supply`'s tests (the lock lists the
/// machines of a run leave, and two of runs apart).
fn one_archive_a_run(work: &Path) {
    let served = Served::start(&fixtures());
    let greeting: &'static [&'static str] = &[GREETING.name];
    let second: &'static [&'static str] = &[SECOND.name];
    let of = |named, names| Building {
        named,
        names: Some(names),
        in_a_run: true,
        ..Building::of(served.root(), Lock::default())
    };
    let [gw, ap] = in_one_run(work, [of("gw", greeting), of("ap", second)]);
    let (gw, ap) = (finished(&gw), finished(&ap));
    assert_eq!(served.fetched("dists/trixie/InRelease"), 1);
    // Each machine's own reading stays its own: what it installs.
    let pinned = |built: &Built, image: &str| {
        let lock = built.lock.as_ref().expect("a lock list kept");
        let names: Vec<String> = (lock.pinned_for(image))
            .map(|pinned| pinned.name.clone())
            .collect();
        names
    };
    assert!(pinned(gw, "gw").contains(&GREETING.name.to_owned()));
    assert!(pinned(ap, "gw").contains(&SECOND.name.to_owned()));
    // The breaker: each machine in a run of its own, at once, hears the
    // archive itself.
    let [gw, ap] = [of("gw", greeting), of("ap", second)];
    std::thread::scope(|threads| {
        for alone in [gw, ap] {
            threads.spawn(atomos_journal::event::inherited(move || {
                let [outcome] = in_one_run(work, [alone]);
                let _ = finished(&outcome);
            }));
        }
    });
    assert_eq!(served.fetched("dists/trixie/InRelease"), 3);
}

/// Verifies: Q-308. Technique: scenario (a whole build, its first step's programs past their room). Oracle: specification (the room).
/// A step whose programs write more than its room is a step that fails
/// with its name: a room of one file, grown by one for each of the root's
/// five kibibytes, which dpkg's records of the root's packages alone
/// outnumber, and the build says which step of which module it was, and
/// that its programs filled every file of it.
fn past_its_room(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            room: atomos_modulekit::room::Room::mebibytes(64, 1),
            ..Building::of(served.root(), lock)
        },
    );
    let Err(error) = outcome.built else {
        panic!("a build whose programs wrote past their room went on");
    };
    let said = atomos_error::said(&error);
    assert!(said.contains(&format!("step 1 of 3, {LAYING:?}")), "{said}");
    assert!(said.contains("installs: laying the root: "), "{said}");
    assert!(
        said.contains(
            "of the 66MiB in 38 files their run may hold: every file of it. A step that needs \
             more declares a larger room (Q-308)"
        ),
        "{said}"
    );
}

/// Verifies: Q-308. Technique: boundary (a room the machine's memory and swap hold, past what is free). Oracle: specification (the coordinator's ruling of 2026-12-25 on the review's finding 1).
/// A room the machine holds -- its memory and swap together, which the
/// build checks before its first step -- but has not free as the step
/// runs is refused before a program runs: a running kernel never has all
/// its memory available. The build names the step, the room it wants and
/// what the machine has free.
fn more_than_is_free(work: &Path) {
    let machine = atomos_engine::sandbox::room::Machine::this();
    let held = (machine.memory + machine.swap) / (1 << 20) - 2;
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            room: atomos_modulekit::room::Room::large(held, 4096, "a test's, the machine's whole"),
            ..Building::of(served.root(), lock)
        },
    );
    let Err(error) = outcome.built else {
        panic!("a step whose room was more than was free ran");
    };
    let said = atomos_error::said(&error);
    assert!(said.contains(&format!("step 1 of 3, {LAYING:?}")), "{said}");
    // The room as the build gave it: grown by a page and a file for each
    // of the root's five kibibytes.
    let wanted = atomos_modulekit::room::Room::large(held + 1, 4101, "unsaid");
    assert!(
        said.contains(&format!(
            "a step's programs may write {wanted} (a test's, the machine's whole), more than \
             this machine has free for them now: "
        )),
        "{said}"
    );
    assert!(said.contains(" of memory available and "), "{said}");
    assert!(said.contains(" of swap free"), "{said}");
}

/// Verifies: M15.139. Technique: state-transition. Oracle: the brief's
/// requirement -- a stand-in archive at a slow, steady rate builds to its
/// end.
///
/// The archive sends every body at 80,000 bytes a second, so its busybox,
/// 904,096 bytes, takes 11 s to come; each step that installs is held to
/// 4 s. The build ends whole: the steps' clocks stand while the build
/// waits for its packages, which its fetcher counts ([`build::build`]
/// hands the watchdog its waits). Its fetcher is content with 8 KiB a
/// second, so that the line's rate, not the floor, is what the test
/// holds.
fn on_a_slow_line(work: &Path) {
    let served = Served::paced(&fixtures(), 80_000);
    let (cache, lock) = empty_cache(work);
    let scheduler = atomos_oci::fetch::Scheduler::new(
        atomos_oci::fetch::Settings {
            slowest: 8 << 10,
            ..atomos_oci::fetch::Settings::default()
        },
        Checked::Not(Unchecked::TestAuthority),
    );
    let outcome = a_whole_build(
        work,
        &cache,
        Building {
            limit: Limit::seconds(4),
            fetcher: Some(scheduler.fetcher()),
            ..Building::of(served.root(), lock)
        },
    );
    let built = finished(&outcome);
    assert_eq!(built.report.ran, [LAYING, INSTALLING, "write marks"]);
    assert!(
        holds(built).iter().any(|(name, _, _)| name == "busybox"),
        "{:?}",
        holds(built)
    );
}

/// Verifies: REQ-CONTAINER-5, REQ-BUILD-468, REQ-CONTAINER-105. Technique:
/// scenario, a build and the build after it, alone and in a run. Oracle:
/// specification -- the images packed beside the steps from the program
/// handed and the base, their digests and their bills in the record and
/// their layout a file the build wrote, and an unchanged input packing
/// nothing the second time.
fn containers_packed(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let base = || {
        atomos_oci::image::Layer::of(&[atomos_oci::layer::Present {
            path: "usr".to_owned(),
            kind: atomos_oci::layer::Kind::Directory,
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: std::collections::BTreeMap::new(),
        }])
        .expect("a base layer")
    };
    let packing = |in_a_run| Building {
        service_base: Some(base()),
        in_a_run,
        ..Building::of(served.root(), lock.clone())
    };
    let first = a_whole_build(work, &cache, packing(false));
    let first = finished(&first);
    let packed = first.containers.as_ref().expect("the images packed");
    assert_eq!(packed.made, atomos_modulekit::facility::Made::Built);
    let recorded = first.manifest.containers.as_ref().expect("recorded");
    assert_eq!(recorded.base, base().digest().to_string());
    let [image] = &recorded.images[..] else {
        panic!("one image");
    };
    assert_eq!(image.name, "service");
    assert_eq!(
        image.manifest,
        packed.archive.images[0].manifest.to_string()
    );
    assert_eq!(
        image.program.files[0].sha256,
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&common::init()))
    );
    // A bill of its own, named in the record by its bytes' SHA-256.
    let bill = atomos_engine::sbom::container(&first.manifest, image);
    assert_eq!(
        image.bill,
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(bill.as_bytes()))
    );
    // Its layout a file the build wrote, by its SHA-256.
    let layout = (first.outputs.iter())
        .find(|output| output.format == build::CONTAINERS)
        .expect("the layout among the files");
    assert_eq!(
        layout.sha256,
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&packed.archive.bytes))
    );
    // The next build, in a run, takes them from the cache: the same images.
    let again = a_whole_build(work, &cache, packing(true));
    let again = finished(&again);
    let kept = again.containers.as_ref().expect("the images");
    assert_eq!(kept.made, atomos_modulekit::facility::Made::Kept);
    assert_eq!(kept.archive, packed.archive);
    // The same images by every digest; their bills, made of each build's
    // own record, differ by when each was made.
    let images = |built: &Built| {
        (built.manifest.containers.iter())
            .flat_map(|containers| &containers.images)
            .map(|image| {
                (
                    image.name.clone(),
                    image.manifest.clone(),
                    image.layers.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(images(again), images(first));
}

/// Verifies: REQ-CONTAINER-104. Technique: fault injection, a build from a
/// record naming another digest of its image, and one naming none. Oracle:
/// specification (Q-328) -- a build from a record is held to the container
/// images the record names: one packed otherwise, or not named at all, is
/// refused, naming the image, before the image is made.
fn containers_held_to_the_record(work: &Path) {
    let served = Served::start(&fixtures());
    let (cache, lock) = empty_cache(work);
    let base = atomos_oci::image::Layer::of(&[atomos_oci::layer::Present {
        path: "usr".to_owned(),
        kind: atomos_oci::layer::Kind::Directory,
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: std::collections::BTreeMap::new(),
    }])
    .expect("a base layer");
    // A build that installs nothing, as the record's did: its record names
    // no archive's state, and the images are held to it after the steps.
    let building = |containers| Building {
        names: None,
        service_base: Some(base.clone()),
        from_record: Some(containers),
        ..Building::of(served.root(), lock.clone())
    };
    let other = format!("sha256:{}", "00".repeat(32));
    let refused = |containers| {
        let outcome = a_whole_build(work, &cache, building(containers));
        match outcome.built {
            Err(build::Error::Recorded(refusal)) => atomos_error::said(&refusal),
            built => panic!("not refused by the record: {:?}", built.err()),
        }
    };
    let said = refused(vec![("service".to_owned(), other.clone())]);
    assert!(
        said.starts_with("not as recorded: the container image service is sha256:")
            && said.ends_with(&format!("and the record names {other}")),
        "{said}"
    );
    let said = refused(Vec::new());
    assert!(
        said.contains("the container image service was packed, and the record names it not there"),
        "{said}"
    );
}
