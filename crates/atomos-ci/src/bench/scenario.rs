// SPDX-License-Identifier: Apache-2.0

//! The bench's scenarios: each a project of `examples/`, a state of the
//! build cache it starts from, and the command measured (research
//! performance-2026-12 §10, roadmap M15.49).
//!
//! The network is taken out of what is compared. Each version first builds
//! each project once from an empty cache -- its **seed**, which fetches
//! everything and is said, never judged, since a mirror's noise is not
//! atomos's -- and every measured run then starts from a copy of a part of
//! that seed, by the places the cache keeps ([docs/build/cache.md] "Where it
//! is"):
//!
//! | Start | What it keeps of the seed | What it is |
//! | --- | --- | --- |
//! | [`Start::Pool`] | `packages`, `blobs` | a cold build, every package and download at hand: the compute critical path |
//! | [`Start::Full`] | everything | a warm build: every step from the cache |
//! | [`Start::ArchiveMoved`] | all but `steps` | the archive moved and nothing installed changed: every package step again, the recipes kept |
//! | [`Start::KernelUpdated`] | all but `steps` and `recipes` | a new kernel: every step again, the recipes compiled again |
//!
//! The seed also writes the project's lock list, which every measured run
//! then builds from and is held to (`--locked`): the archive's state does
//! not move under a comparison, and the two versions' seeds are compared
//! only where their lock lists pin the same. What a build still asks the
//! archive -- its signed release file, whether it moved -- is in every run
//! of both versions alike, and in the `fetch` phase, said apart.
//!
//! [docs/build/cache.md]: ../../../../docs/build/cache.md

use atomos_example_operation::{
    LAPTOP_DESKTOP, OFFICE, OFFICE_SETTINGS, Operation, STUDIO, Settings,
};

/// The places of the build cache a seed holds, every one of which a start
/// keeps or leaves out ([docs/build/cache.md] "Where it is").
pub const PLACES: [&str; 4] = ["steps", "blobs", "recipes", "packages"];

/// What a build does with the project's lock list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    /// Writes it, as a project's first build does: a seed's.
    Written,
    /// Takes it and nothing beyond it (`--locked`): a measured run's.
    Taken,
}

/// What a measured run's build cache starts as, from the version's seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// The packages and downloads alone.
    Pool,
    /// Everything.
    Full,
    /// All but the steps' results.
    ArchiveMoved,
    /// All but the steps' and the recipes' results.
    KernelUpdated,
}

impl Start {
    /// The places of the seed's cache that the start keeps, where it keeps
    /// only some; none where it keeps all but [`Start::dropped`].
    #[must_use]
    pub fn kept(self) -> Option<&'static [&'static str]> {
        match self {
            Self::Pool => Some(&["packages", "blobs"]),
            Self::Full | Self::ArchiveMoved | Self::KernelUpdated => None,
        }
    }

    /// The places of the seed's cache that the start leaves out.
    #[must_use]
    pub fn dropped(self) -> &'static [&'static str] {
        match self {
            Self::Pool | Self::Full => &[],
            Self::ArchiveMoved => &["steps"],
            Self::KernelUpdated => &["steps", "recipes"],
        }
    }
}

/// What a scenario measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measured {
    /// `atomos build`, in the project's directory: of every machine of the
    /// project, or of the one machine's file named, with a settings file for
    /// each machine the bench binds -- a stateless one that names no socket
    /// -- each given to the machine its `hostname` names (roadmap M3.198).
    Build {
        /// The machine's file, where one machine is built.
        machine: Option<&'static str>,
        /// The settings files the bench writes beside it.
        settings: &'static [Settings],
    },
    /// `atomos test`, under Secure Boot on firmware that trusts the
    /// machine's keys, what it leaves out left out.
    Test {
        /// What is tested.
        tested: Tested,
        /// What `--leave-out` names.
        leaving_out: &'static [&'static str],
    },
}

/// What a test scenario tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tested {
    /// The image the project's seed built, booted as it is and alone: a
    /// finished image takes no settings file, its build's having bound it
    /// (docs/settings.md, "The name").
    Image {
        /// The image, beside the project's file.
        image: &'static str,
        /// The machine's keys directory, which the firmware is to trust.
        keys: &'static str,
    },
    /// A machine of the project, by its name: built by the test with the
    /// project's other machines, which it boots beside it, each bound by the
    /// settings file whose `hostname` names it and each trusted by its own
    /// keys (the manual's "Each machine its own settings").
    Machine {
        /// The machine's name in the project.
        name: &'static str,
        /// A settings file for each machine of the project.
        settings: &'static [Settings],
    },
}

impl Measured {
    /// The settings files its command is given, each written beside the
    /// project first: none for an image built already.
    #[must_use]
    pub fn settings(&self) -> &'static [Settings] {
        match self {
            Self::Build { settings, .. }
            | Self::Test {
                tested: Tested::Machine { settings, .. },
                ..
            } => settings,
            Self::Test {
                tested: Tested::Image { .. },
                ..
            } => &[],
        }
    }
}

/// How many runs a version a scenario takes first: the gate's rounds, or
/// the warm rounds of a scenario short enough to afford more -- and more
/// where its wall time's noise asks for them, up to fifty (the bench's
/// second stage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rounds {
    /// The rounds asked for (`--rounds`, six by default).
    Asked,
    /// The warm rounds (`--warm-rounds`, twelve by default).
    Warm,
}

/// One scenario.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Scenario {
    /// Its name: `office-cold`.
    pub name: &'static str,
    /// The project, a directory of `examples/`.
    pub project: &'static str,
    /// What it measures.
    pub measured: Measured,
    /// What its cache starts as.
    pub start: Start,
    /// How many runs a version.
    pub rounds: Rounds,
    /// How the bench operates its project, where the project builds only
    /// with an operator.
    pub operated: Option<&'static Operation>,
}

/// The least relative change of the machine under test's start, judged
/// beside the programs' time in every test scenario (roadmap M0.44): the
/// processor time its image spent coming up until its test daemon started,
/// before any claim was asked, as the daemon says it on the console
/// (docs/boot/testd.md "What coming up took"). A guest's processor time is
/// not proof against the host's load as a program's is: its kernel counts
/// as busy the time its virtual processors were kept waiting, and an A/A
/// run on a loaded build machine found it from 5.7 to 11.8 seconds
/// (measurement 0403). At this least change no split of those runs was
/// found slower; the gate is coarse, and catches a start that grows by half
/// or more, not by a tenth (0403: 216 of 1,848 splits at x1.5, every one
/// at x3).
pub const MACHINE_LEAST: f64 = 0.10;

/// What an awaited quantity waits for: a row of the roadmap that makes it
/// measurable, and why. A test of the row's own turns red once the row
/// lands, so that the entry cannot outlive its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outstanding {
    /// The roadmap's row: `M5.9`.
    pub carrier: &'static str,
    /// Why the quantity cannot be measured before it.
    pub why: &'static str,
}

/// The kiosk's settings file, as the installer would write it
/// (docs/settings.md): its name alone, as the example binds its one network
/// to a socket itself -- QEMU's first network card's slot -- as an image
/// that keeps nothing must, and a network bound in both is refused.
pub const KIOSK_SETTINGS: Settings = Settings {
    file: "kiosk01.settings.yaml",
    text: "hostname: kiosk01\n",
};

/// A build of every machine of a project.
const PROJECT: Measured = Measured::Build {
    machine: None,
    settings: &[],
};

/// The lobby's kiosk, with its settings.
const KIOSK: Measured = Measured::Build {
    machine: Some("kiosk01.atomos.yaml"),
    settings: &[KIOSK_SETTINGS],
};

/// What a test leaves out: its breaking and its disturbances, so that the
/// prober is built and booted, the machine booted beside it and every claim
/// asked once (the manual's "How a machine is tested").
const ASKED_ONCE: &[&str] = &["breaking", "disturbing"];

/// The lobby's kiosk tested: its image, as the lobby's seed built it.
const KIOSK_TESTED: Measured = Measured::Test {
    tested: Tested::Image {
        image: "kiosk01.efi",
        keys: "atomos.project.keys/kiosk01",
    },
    leaving_out: ASKED_ONCE,
};

/// The office's gateway tested as its operator tests it: built by the test
/// and booted with the file server beside it, each bound by its own
/// settings file, the operator's [`OFFICE_SETTINGS`] (roadmap M15.145). Its
/// machine's start and memory are the gateway's, the machine under test's;
/// the programs' processor time is the whole command's, the two machines'
/// builds from the cache among it.
const GATEWAY_TESTED: Measured = Measured::Test {
    tested: Tested::Machine {
        name: "gw01",
        settings: &OFFICE_SETTINGS,
    },
    leaving_out: ASKED_ONCE,
};

/// Every scenario, in the order the bench runs them: the minutes-long
/// first, so that a regression in them is known soonest.
pub const ALL: [Scenario; 12] = [
    Scenario {
        name: "office-cold",
        project: "office",
        measured: PROJECT,
        start: Start::Pool,
        rounds: Rounds::Asked,
        operated: Some(&OFFICE),
    },
    Scenario {
        name: "office-kernel-update",
        project: "office",
        measured: PROJECT,
        start: Start::KernelUpdated,
        rounds: Rounds::Asked,
        operated: Some(&OFFICE),
    },
    Scenario {
        name: "office-archive-move",
        project: "office",
        measured: PROJECT,
        start: Start::ArchiveMoved,
        rounds: Rounds::Asked,
        operated: Some(&OFFICE),
    },
    Scenario {
        name: "office-warm",
        project: "office",
        measured: PROJECT,
        start: Start::Full,
        rounds: Rounds::Warm,
        operated: Some(&OFFICE),
    },
    Scenario {
        name: "office-test",
        project: "office",
        measured: GATEWAY_TESTED,
        start: Start::Full,
        rounds: Rounds::Asked,
        operated: Some(&OFFICE),
    },
    Scenario {
        name: "laptop-cold",
        project: "laptop-desktop",
        measured: PROJECT,
        start: Start::Pool,
        rounds: Rounds::Asked,
        operated: Some(&LAPTOP_DESKTOP),
    },
    Scenario {
        name: "laptop-warm",
        project: "laptop-desktop",
        measured: PROJECT,
        start: Start::Full,
        rounds: Rounds::Warm,
        operated: Some(&LAPTOP_DESKTOP),
    },
    Scenario {
        name: "lobby-cold",
        project: "lobby",
        measured: KIOSK,
        start: Start::Pool,
        rounds: Rounds::Asked,
        operated: None,
    },
    Scenario {
        name: "lobby-warm",
        project: "lobby",
        measured: KIOSK,
        start: Start::Full,
        rounds: Rounds::Warm,
        operated: None,
    },
    Scenario {
        name: "lobby-test",
        project: "lobby",
        measured: KIOSK_TESTED,
        start: Start::Full,
        rounds: Rounds::Asked,
        operated: None,
    },
    Scenario {
        name: "studio-cold",
        project: "studio",
        measured: PROJECT,
        start: Start::Pool,
        rounds: Rounds::Asked,
        operated: Some(&STUDIO),
    },
    Scenario {
        name: "studio-warm",
        project: "studio",
        measured: PROJECT,
        start: Start::Full,
        rounds: Rounds::Warm,
        operated: Some(&STUDIO),
    },
];

/// A quantity of the images decision 0059 names that no scenario can
/// measure before a row of the roadmap lands: said in every result as not
/// measured, with its row, never as passed or left out (Q-322), and its
/// carrier's own test turning red once the row is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Awaited {
    /// The scenario's name it will be measured under.
    pub name: &'static str,
    /// What it will measure, and what of it will be gated.
    pub quantity: &'static str,
    /// The row it waits for, and why.
    pub outstanding: Outstanding,
}

/// The images' quantities decision 0059 names beyond the start, the
/// memory and the size, each waiting for its row (roadmap M0.44).
pub const AWAITED: [Awaited; 4] = [
    Awaited {
        name: "databases",
        quantity: "a fixed workload of atomos's own against a project's PostgreSQL: \
                   transactions, the processor time a transaction gated, its latency said",
        outstanding: Outstanding {
            carrier: "M5.9",
            why: "PostgreSQL runs only by CloudNativePG, and no image runs it yet",
        },
    },
    Awaited {
        name: "web-services",
        quantity: "a fixed corpus of requests to a project's served workload: the processor \
                   time a request gated, requests a second and their latency's percentiles said",
        outstanding: Outstanding {
            carrier: "M5.87",
            why: "no image runs a workload yet, and with the reverse proxy's plans superseded \
                  (M1.4) a web service is a workload's",
        },
    },
    Awaited {
        name: "pool-io",
        quantity: "sequential and random reads and writes on a machine's pool: the processor \
                   time a mebibyte gated, the throughput said",
        outstanding: Outstanding {
            carrier: "M0.682",
            why: "a machine with a pool is tested now -- the office's gateway in office-test, \
                  each of the office's machines bound by its own settings file (M15.145) -- but \
                  nothing on it reads or writes a fixed workload and says what that took: a verb \
                  of the test daemon's own is that row's",
        },
    },
    Awaited {
        name: "network",
        quantity: "throughput and round trips over virtio between two guests: the processor \
                   time a mebibyte gated, the throughput and the round trips said",
        outstanding: Outstanding {
            carrier: "M0.437",
            why: "a test's machines are wired by atomos test's switch in user space, whose own \
                  speed a throughput would measure; two guests wired by the kernel in a network \
                  namespace of the run's own are that row's",
        },
    },
];

/// The scenario named `name`.
#[must_use]
pub fn named(name: &str) -> Option<&'static Scenario> {
    ALL.iter().find(|scenario| scenario.name == name)
}

/// The scenario whose build of `project` is the project's seed: its cold
/// build, the one that starts from the pool.
#[must_use]
pub fn seeding(project: &str) -> Option<&'static Scenario> {
    ALL.iter().find(|scenario| {
        scenario.project == project && scenario.start == Start::Pool && !scenario.tests()
    })
}

impl Scenario {
    /// Whether its runs start from the seed a test was run on: a test's
    /// prober -- and a machine's test's builds of its project's machines,
    /// bound by their files -- are built into the cache, and kept there for
    /// the next.
    #[must_use]
    pub fn tests(&self) -> bool {
        matches!(self.measured, Measured::Test { .. })
    }

    /// Whether its runs say the bytes of the images they build: a cold
    /// build's, which builds every image it names from nothing -- said and
    /// never judged (decision 0279's 12.4, F4: bytes are measured and shown,
    /// the gated quantity being what an image holds, counted) -- and only
    /// there, as every build of a project writes the same images.
    #[must_use]
    pub fn sizes(&self) -> bool {
        matches!(self.measured, Measured::Build { .. }) && self.start == Start::Pool
    }

    /// The seed it starts from: its project's, or its project's after a
    /// test.
    #[must_use]
    pub fn seed(&self) -> String {
        if self.tests() {
            format!("{}-tested", self.project)
        } else {
            self.project.to_owned()
        }
    }

    /// The arguments of `atomos`, its cache at `cache`, a build's lock list
    /// as `lock` says.
    #[must_use]
    pub fn arguments(&self, cache: &std::path::Path, lock: Lock) -> Vec<std::ffi::OsString> {
        let mut arguments: Vec<std::ffi::OsString> = Vec::new();
        let settings =
            self.measured.settings().iter().flat_map(|settings| {
                [std::ffi::OsString::from("--settings"), settings.file.into()]
            });
        match self.measured {
            Measured::Build { machine, .. } => {
                arguments.push("build".into());
                arguments.extend(machine.map(Into::into));
                arguments.extend(settings);
                if lock == Lock::Taken {
                    arguments.push("--locked".into());
                }
            }
            Measured::Test {
                tested,
                leaving_out,
            } => {
                arguments.push("test".into());
                match tested {
                    Tested::Image { image, keys } => {
                        arguments.extend([image.into(), "--keys".into(), keys.into()]);
                    }
                    Tested::Machine { name, .. } => arguments.push(name.into()),
                }
                arguments.extend(settings);
                for left in leaving_out {
                    arguments.extend(["--leave-out".into(), (*left).into()]);
                }
            }
        }
        arguments.extend([
            "--yes".into(),
            "--cache".into(),
            cache.as_os_str().to_owned(),
        ]);
        arguments
    }
}

#[cfg(test)]
mod tests {
    //! The scenarios held to the brief's list and to the cache's places.

    use std::path::Path;

    use super::{
        ALL, AWAITED, KIOSK_SETTINGS, Lock, MACHINE_LEAST, Measured, OFFICE_SETTINGS, PLACES,
        Scenario, Settings, Start, Tested, named, seeding,
    };

    #[test]
    fn every_scenario_the_row_names_is_there_once() {
        // Technique: example against the requirement. Oracle: roadmap
        // M15.49's brief -- office, studio, lobby, a desktop image, an
        // archive move that touches nothing installed, a kernel update,
        // and `atomos test` -- each named once.
        for name in [
            "office-cold",
            "office-warm",
            "office-archive-move",
            "office-kernel-update",
            "office-test",
            "lobby-test",
            "studio-cold",
            "lobby-cold",
            "laptop-cold",
        ] {
            assert_eq!(
                ALL.iter().filter(|scenario| scenario.name == name).count(),
                1,
                "{name}"
            );
            assert!(named(name).is_some());
        }
        assert!(named("nowhere").is_none());
        assert!(
            ALL.iter().all(
                |scenario| scenario.operated == atomos_example_operation::of(scenario.project)
            ),
            "each example is operated as its one data says: the studio, the office and the \
             laptop; the lobby needs no operator"
        );
    }

    /// Verifies: REQ-CI-804. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_awaited_quantity_waits_for_a_row_not_yet_done() {
        // Technique: example against the repository. Oracle: the roadmap's
        // table, whose "Done" column is a row's per cent, read by its one
        // reader (REQ-CI-6096): an entry names a milestone's row there, and
        // turns this red once the row is done, so that it cannot outlive
        // its reason (Q-322: what is not measured is said, never passed).
        let roadmap = atomos_roadmap::done(
            &std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/planning/roadmap.md"),
            )
            .expect("the roadmap"),
        );
        for (name, outstanding) in AWAITED
            .iter()
            .map(|awaited| (awaited.name, awaited.outstanding))
        {
            let done: u8 = roadmap
                .get(outstanding.carrier)
                .unwrap_or_else(|| panic!("{name}: no row {}", outstanding.carrier))
                .as_deref()
                .and_then(atomos_roadmap::share)
                .unwrap_or_else(|| panic!("{name}: {} has no share done", outstanding.carrier));
            assert!(
                done < 100,
                "{} is done: measure {name} and take its outstanding entry out",
                outstanding.carrier
            );
        }
    }

    /// Verifies: REQ-CI-804. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_quantity_of_the_images_is_measured_or_awaited_by_its_row() {
        // Technique: exhaustive over the quantities the requirement names. Oracle: decision
        // 0059's stage 3, "of the images -- start time, memory, size,
        // databases, web services, input and output, network": the start
        // and the memory by every test that runs, as only a test boots its
        // image, at the least change measurement 0403 found its noise
        // allows; the size by a cold build; each of the rest awaited once,
        // by a name no scenario has.
        let machine: Vec<&str> = ALL
            .iter()
            .filter(|scenario| scenario.tests())
            .map(|scenario| scenario.name)
            .collect();
        assert_eq!(machine, ["office-test", "lobby-test"]);
        assert!(
            (MACHINE_LEAST - 0.10).abs() < f64::EPSILON,
            "0403: no split of an A/A run slower at a tenth"
        );
        let sized: Vec<&str> = ALL
            .iter()
            .filter(|scenario| scenario.sizes())
            .map(|scenario| scenario.name)
            .collect();
        assert_eq!(
            sized,
            ["office-cold", "laptop-cold", "lobby-cold", "studio-cold"],
            "every project's images, once each"
        );
        let awaited: Vec<&str> = AWAITED.iter().map(|awaited| awaited.name).collect();
        assert_eq!(awaited, ["databases", "web-services", "pool-io", "network"]);
        assert!(awaited.iter().all(|name| named(name).is_none()));
        assert!(
            AWAITED
                .iter()
                .all(|awaited| awaited.quantity.contains("processor time")
                    && awaited.quantity.contains("gated")),
            "each will gate a processor time, as rule 45 and decision 0279's A/B class admit"
        );
    }

    #[test]
    fn every_start_names_places_the_cache_documents() {
        // Technique: example. Oracle: docs/build/cache.md's places --
        // steps, blobs, recipes, packages -- and the definitions: a cold
        // start keeps what was fetched, an archive move drops the steps, a
        // kernel update the recipes too.
        assert_eq!(Start::Pool.kept(), Some(&["packages", "blobs"][..]));
        assert!(Start::Pool.dropped().is_empty() && Start::Full.dropped().is_empty());
        assert_eq!(Start::Full.kept(), None);
        assert_eq!(Start::ArchiveMoved.dropped(), ["steps"]);
        assert_eq!(Start::KernelUpdated.dropped(), ["steps", "recipes"]);
        let documented = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/build/cache.md"),
        )
        .expect("the cache's page");
        for place in PLACES {
            assert!(documented.contains(&format!("`{place}")), "{place}");
        }
        for start in [
            Start::Pool,
            Start::Full,
            Start::ArchiveMoved,
            Start::KernelUpdated,
        ] {
            assert!(
                start
                    .kept()
                    .unwrap_or_default()
                    .iter()
                    .chain(start.dropped())
                    .all(|place| PLACES.contains(place)),
                "{start:?}"
            );
        }
    }

    /// `scenario`'s arguments, its cache at `/c`, its lock list as `lock`
    /// says, each as a string.
    fn said(scenario: &Scenario, lock: Lock) -> Vec<String> {
        scenario
            .arguments(Path::new("/c"), lock)
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    /// Verifies: REQ-CI-6207. Technique: partition. Oracle: specification.
    #[test]
    fn a_scenario_s_command_is_the_build_or_test_it_measures() {
        // Technique: partition, each kind of command and a build given a
        // file for each of two machines. Oracle: the grammar of `atomos
        // build` and `atomos test` -- `--settings` once for each machine
        // (the manual's "Each machine its own settings"), `--keys` for an
        // image built already, which takes no settings -- and `--locked`
        // ("Taken from the lock list"), which a build alone takes.
        let named_said = |name: &str, lock: Lock| said(named(name).expect("named"), lock).join(" ");
        assert_eq!(
            named_said("office-cold", Lock::Written),
            "build --yes --cache /c"
        );
        assert_eq!(
            said(named("lobby-cold").expect("named"), Lock::Taken),
            [
                "build",
                "kiosk01.atomos.yaml",
                "--settings",
                "kiosk01.settings.yaml",
                "--locked",
                "--yes",
                "--cache",
                "/c"
            ]
        );
        assert_eq!(
            said(named("lobby-test").expect("named"), Lock::Taken),
            [
                "test",
                "kiosk01.efi",
                "--keys",
                "atomos.project.keys/kiosk01",
                "--leave-out",
                "breaking",
                "--leave-out",
                "disturbing",
                "--yes",
                "--cache",
                "/c"
            ]
        );
        // The gateway, built by its test with the file server beside it,
        // each by its own file; no keys named, as each machine's are its
        // own, beside the project.
        for lock in [Lock::Written, Lock::Taken] {
            assert_eq!(
                said(named("office-test").expect("named"), lock),
                [
                    "test",
                    "gw01",
                    "--settings",
                    "gw01.settings.yaml",
                    "--settings",
                    "files.settings.yaml",
                    "--leave-out",
                    "breaking",
                    "--leave-out",
                    "disturbing",
                    "--yes",
                    "--cache",
                    "/c"
                ]
            );
        }
        // The office's warm build, as it would be given each machine's file.
        let both = Scenario {
            measured: Measured::Build {
                machine: None,
                settings: &OFFICE_SETTINGS,
            },
            ..*named("office-warm").expect("named")
        };
        assert_eq!(
            said(&both, Lock::Taken),
            [
                "build",
                "--settings",
                "gw01.settings.yaml",
                "--settings",
                "files.settings.yaml",
                "--locked",
                "--yes",
                "--cache",
                "/c"
            ]
        );
        let test = named("lobby-test").expect("named");
        assert!(test.tests() && test.seed() == "lobby-tested");
        assert_eq!(named("office-test").expect("named").seed(), "office-tested");
        for scenario in &ALL {
            let seed = seeding(scenario.project).expect("every project's cold build");
            assert_eq!((seed.start, seed.tests()), (Start::Pool, false));
        }
        assert!(seeding("nowhere").is_none());
        assert_eq!(named("office-warm").expect("named").seed(), "office");
    }

    /// Verifies: REQ-CI-6207. Technique: partition. Oracle: specification.
    #[test]
    fn a_build_and_a_machine_s_test_are_given_their_files_and_an_image_none() {
        // Technique: partition over what is measured -- a build of every
        // machine, of one, an image's test and a machine's.
        // Oracle: the manual's "Each machine its own settings": a build or
        // a machine's test is given the files of the machines it binds, an
        // image built already none, as its build's bound it.
        let settings = |name: &str| named(name).expect("named").measured.settings();
        assert_eq!(settings("office-cold"), &[] as &[Settings]);
        assert_eq!(settings("lobby-warm"), [KIOSK_SETTINGS]);
        assert_eq!(settings("lobby-test"), &[] as &[Settings]);
        assert_eq!(settings("office-test"), OFFICE_SETTINGS);
        assert!(matches!(
            named("office-test").expect("named").measured,
            Measured::Test {
                tested: Tested::Machine { name: "gw01", .. },
                ..
            }
        ));
    }
}
