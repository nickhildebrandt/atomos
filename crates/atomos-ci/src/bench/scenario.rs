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

use super::operator::{Change, Operation, Probe, Write};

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
    /// project, or of the one machine's file named, with the settings file
    /// named where the machine is stateless and names no socket.
    Build {
        /// The machine's file, where one machine is built.
        machine: Option<&'static str>,
        /// The settings file the bench writes beside it, by its name and
        /// text.
        settings: Option<(&'static str, &'static str)>,
    },
    /// `atomos test` of the image the project's seed built, under Secure
    /// Boot on firmware that trusts the machine's keys, what it leaves out
    /// left out.
    Test {
        /// The image, beside the project's file.
        image: &'static str,
        /// The machine's keys directory, which the firmware is to trust.
        keys: &'static str,
        /// What `--leave-out` names.
        leaving_out: &'static [&'static str],
    },
}

/// How many runs a version a scenario takes: the gate's rounds, or the
/// warm rounds of a scenario short enough to afford more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rounds {
    /// The rounds asked for (`--rounds`, five by default).
    Asked,
    /// The warm rounds (`--warm-rounds`, ten by default).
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
    /// The least relative change its verdict counts: 0.03 for a run of
    /// minutes, 0.10 for one of seconds, whose spread the research found
    /// larger (performance-2026-12 §10).
    pub least: f64,
    /// What it is not measured for until a row of the roadmap lands, where
    /// it is not: said as not measured in every result, never as passed or
    /// left out (Q-322).
    pub outstanding: Option<Outstanding>,
    /// How the bench operates its project, where the project builds only
    /// with an operator.
    pub operated: Option<&'static Operation>,
}

/// What a scenario waits for: a row of the roadmap that makes it possible,
/// and why. A test of the row's own turns red once the row lands, so that
/// the entry cannot outlive its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outstanding {
    /// The roadmap's row: `M3.198`.
    pub carrier: &'static str,
    /// Why the scenario cannot run before it.
    pub why: &'static str,
}

/// The kiosk's settings file: its one network on a socket, as the
/// installer would write it for a machine whose image keeps nothing
/// (docs/settings.md), so that its image can be built.
pub const KIOSK_SETTINGS: &str = "\
hostname: kiosk01
networks:
  - network: office
    socket: 52:54:00:00:10:01
    tagged: false
";

/// A build of every machine of a project.
const PROJECT: Measured = Measured::Build {
    machine: None,
    settings: None,
};

/// The lobby's kiosk, with its settings.
const KIOSK: Measured = Measured::Build {
    machine: Some("kiosk01.atomos.yaml"),
    settings: Some(("kiosk01.settings.yaml", KIOSK_SETTINGS)),
};

/// The lobby's kiosk tested, its breaking and its disturbances left out:
/// the prober built and booted, the image booted beside it and every claim
/// asked once (docs/cli.md `atomos test`).
const KIOSK_TESTED: Measured = Measured::Test {
    image: "kiosk01.efi",
    keys: "atomos.project.keys/kiosk01",
    leaving_out: &["breaking", "disturbing"],
};

/// Why the office's gateway is not tested yet.
const GATEWAY_OUTSTANDING: Outstanding = Outstanding {
    carrier: "M3.198",
    why: "the office's machines name no socket, and `atomos test` of a machine of a project \
          builds every machine of it with the one settings file given, so that its test world \
          cannot wire them",
};

/// The studio, operated by the bench: its administrator's choices and
/// acknowledgements, its router's two vault entries, and a socket for the
/// desks' class, each written only where `atomos` refuses for its want.
///
/// The desks' slot, `pci-0000:00:03.0` -- QEMU's first network card -- is a
/// stand-in for the measurement, not advice: a class is bound by a slot only
/// where every machine of it has the same hardware.
pub const STUDIO_OPERATED: Operation = Operation {
    validated: None,
    writes: &[
        Write {
            asked: &["error[choice-not-written] ./router.atomos.yaml:"],
            probe: Probe::Validated,
            file: "router.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [staff, servers, remote] }\n"),
        },
        Write {
            asked: &["error[choice-not-written] ./files.atomos.yaml:"],
            probe: Probe::Validated,
            file: "files.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [servers] }\n"),
        },
        Write {
            asked: &["error[choice-not-written] ./intranet.atomos.yaml:"],
            probe: Probe::Validated,
            file: "intranet.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [servers] }\n"),
        },
        Write {
            asked: &["warning[single-administrator]"],
            probe: Probe::Validated,
            file: "atomos.project.yaml",
            change: Change::Appended(
                "\nacknowledge:\n  - warning: single-administrator\n    because: the bench is \
                 the one administrator of its own copy\n",
            ),
        },
        Write {
            asked: &["warning[unbuilt-receiver]", "./desk.atomos.yaml:"],
            probe: Probe::Validated,
            file: "desk.atomos.yaml",
            change: Change::Appended(
                "\nacknowledge:\n  - warning: unbuilt-receiver\n    because: the bench pushes \
                 the class no version\n",
            ),
        },
        Write {
            asked: &["./desk.atomos.yaml:", "is bound to no socket"],
            probe: Probe::Built("desk.atomos.yaml"),
            file: "desk.atomos.yaml",
            change: Change::Replaced {
                from: "  - network: staff\n",
                to: "  - network: staff\n    socket: pci-0000:00:03.0\n    tagged: false\n",
            },
        },
    ],
    entries: &["uplink-login", "dyndns-password"],
};

/// The office, operated by the bench: the vault its gateway's image is
/// made from, with the password the gateway dials its provider with.
pub const OFFICE_OPERATED: Operation = Operation {
    validated: None,
    writes: &[
        Write {
            asked: &["error[choice-not-written] ./gw01.atomos.yaml:"],
            probe: Probe::Validated,
            file: "gw01.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [private] }\n"),
        },
        Write {
            asked: &["error[choice-not-written] ./files.atomos.yaml:"],
            probe: Probe::Validated,
            file: "files.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [private] }\n"),
        },
        Write {
            asked: &["warning[single-administrator]"],
            probe: Probe::Validated,
            file: "atomos.project.yaml",
            change: Change::Appended(
                "\nacknowledge:\n  - warning: single-administrator\n    because: the bench is \
                 the one administrator of its own copy\n",
            ),
        },
        Write {
            asked: &["warning[unbuilt-receiver]", "./files.atomos.yaml"],
            probe: Probe::Validated,
            file: "files.atomos.yaml",
            change: Change::Replaced {
                from: "\nacknowledge:\n",
                to: "\nacknowledge:\n  - warning: unbuilt-receiver\n    because: the bench \
                     pushes the machine no version\n",
            },
        },
    ],
    entries: &["pppoe-isp"],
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
        least: 0.03,
        outstanding: None,
        operated: Some(&OFFICE_OPERATED),
    },
    Scenario {
        name: "office-kernel-update",
        project: "office",
        measured: PROJECT,
        start: Start::KernelUpdated,
        rounds: Rounds::Asked,
        least: 0.03,
        outstanding: None,
        operated: Some(&OFFICE_OPERATED),
    },
    Scenario {
        name: "office-archive-move",
        project: "office",
        measured: PROJECT,
        start: Start::ArchiveMoved,
        rounds: Rounds::Asked,
        least: 0.03,
        outstanding: None,
        operated: Some(&OFFICE_OPERATED),
    },
    Scenario {
        name: "office-warm",
        project: "office",
        measured: PROJECT,
        start: Start::Full,
        rounds: Rounds::Warm,
        least: 0.10,
        outstanding: None,
        operated: Some(&OFFICE_OPERATED),
    },
    Scenario {
        name: "office-test",
        project: "office",
        measured: Measured::Test {
            image: "gw01.efi",
            keys: "atomos.project.keys/gw01",
            leaving_out: &["breaking", "disturbing"],
        },
        start: Start::Full,
        rounds: Rounds::Asked,
        least: 0.03,
        outstanding: Some(GATEWAY_OUTSTANDING),
        operated: Some(&OFFICE_OPERATED),
    },
    Scenario {
        name: "laptop-cold",
        project: "laptop-desktop",
        measured: PROJECT,
        start: Start::Pool,
        rounds: Rounds::Asked,
        least: 0.03,
        outstanding: None,
        operated: None,
    },
    Scenario {
        name: "laptop-warm",
        project: "laptop-desktop",
        measured: PROJECT,
        start: Start::Full,
        rounds: Rounds::Warm,
        least: 0.10,
        outstanding: None,
        operated: None,
    },
    Scenario {
        name: "lobby-cold",
        project: "lobby",
        measured: KIOSK,
        start: Start::Pool,
        rounds: Rounds::Asked,
        least: 0.03,
        outstanding: None,
        operated: None,
    },
    Scenario {
        name: "lobby-warm",
        project: "lobby",
        measured: KIOSK,
        start: Start::Full,
        rounds: Rounds::Warm,
        least: 0.10,
        outstanding: None,
        operated: None,
    },
    Scenario {
        name: "lobby-test",
        project: "lobby",
        measured: KIOSK_TESTED,
        start: Start::Full,
        rounds: Rounds::Asked,
        least: 0.03,
        outstanding: None,
        operated: None,
    },
    Scenario {
        name: "studio-cold",
        project: "studio",
        measured: PROJECT,
        start: Start::Pool,
        rounds: Rounds::Asked,
        least: 0.03,
        outstanding: None,
        operated: Some(&STUDIO_OPERATED),
    },
    Scenario {
        name: "studio-warm",
        project: "studio",
        measured: PROJECT,
        start: Start::Full,
        rounds: Rounds::Warm,
        least: 0.10,
        outstanding: None,
        operated: Some(&STUDIO_OPERATED),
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
    /// prober is built into the cache, and kept there for the next.
    #[must_use]
    pub fn tests(&self) -> bool {
        matches!(self.measured, Measured::Test { .. })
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
        match self.measured {
            Measured::Build { machine, settings } => {
                arguments.push("build".into());
                arguments.extend(machine.map(Into::into));
                if let Some((file, _)) = settings {
                    arguments.extend(["--settings".into(), file.into()]);
                }
                if lock == Lock::Taken {
                    arguments.push("--locked".into());
                }
            }
            Measured::Test {
                image,
                keys,
                leaving_out,
            } => {
                arguments.extend(["test".into(), image.into(), "--keys".into(), keys.into()]);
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
        ALL, Change, Lock, Measured, OFFICE_OPERATED, PLACES, Probe, STUDIO_OPERATED, Start, named,
        seeding,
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
            ALL.iter()
                .all(|scenario| scenario.least > 0.0 && scenario.least < 0.5)
        );
        let outstanding: Vec<(&str, &str)> = ALL
            .iter()
            .filter_map(|scenario| Some((scenario.name, scenario.outstanding?.carrier)))
            .collect();
        assert_eq!(
            outstanding,
            [("office-test", "M3.198")],
            "only the gateway's test waits, for each machine's own settings in a project's test"
        );
        assert!(
            ALL.iter().all(|scenario| scenario.operated.is_some()
                == matches!(scenario.project, "studio" | "office")),
            "the studio and the office are operated, the lobby and the laptop need no operator"
        );
    }

    #[test]
    fn each_operator_writes_into_its_example_as_checked_out() {
        // Technique: example against the repository, each operated
        // project. Oracle: the operator's rule for a replacement -- the one
        // place the file says it -- each file written and built being the
        // project's, and each vault entry one a machine of it names.
        for (project, operation, named_by) in [
            ("studio", &STUDIO_OPERATED, "router.atomos.yaml"),
            ("office", &OFFICE_OPERATED, "gw01.atomos.yaml"),
        ] {
            let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples")
                .join(project);
            let read = |name: &str| {
                std::fs::read_to_string(directory.join(name))
                    .unwrap_or_else(|_| panic!("{project}: {name}"))
            };
            for write in operation.writes {
                let text = read(write.file);
                if let Change::Replaced { from, .. } = write.change {
                    assert_eq!(text.matches(from).count(), 1, "{}: {from:?}", write.file);
                }
                // An addition's keys are new to the file: a second key of
                // the same name is no YAML the file's reader takes.
                if let Change::Appended(appended) = write.change {
                    for key in appended
                        .lines()
                        .filter(|line| !line.starts_with([' ', '-', '#']))
                        .filter_map(|line| line.split_once(':').map(|(key, _)| key))
                    {
                        assert!(
                            !text
                                .lines()
                                .any(|line| line.starts_with(&format!("{key}:"))),
                            "{}: {key} is there already",
                            write.file
                        );
                    }
                }
                if let Probe::Built(machine) = write.probe {
                    assert!(read(machine).contains("\nnetworks:\n"), "{machine}");
                }
                assert!(!write.asked.is_empty(), "{}", write.file);
            }
            let naming = read(named_by);
            for entry in operation.entries {
                assert!(
                    naming.contains(&format!("vault:{entry}")),
                    "{project}: {entry}"
                );
            }
        }
    }

    #[test]
    fn every_outstanding_scenario_waits_for_a_row_not_yet_done() {
        // Technique: example against the repository. Oracle: the roadmap's
        // table, whose "Done" column is a row's per cent: an entry names a
        // row there, and turns this red once the row is done, so that it
        // cannot outlive its reason (Q-322: what is not measured is said,
        // never passed).
        let roadmap = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/planning/roadmap.md"),
        )
        .expect("the roadmap");
        let mut waiting = 0;
        for (name, outstanding) in ALL
            .iter()
            .filter_map(|scenario| Some((scenario.name, scenario.outstanding?)))
        {
            let row = roadmap
                .lines()
                .find(|line| line.starts_with(&format!("| {} | ", outstanding.carrier)))
                .unwrap_or_else(|| panic!("{name}: no row {}", outstanding.carrier));
            let cells: Vec<&str> = row.trim_end_matches('|').split(" | ").collect();
            let done: u8 = cells[cells.len() - 2].trim().parse().expect("a per cent");
            assert!(
                done < 100,
                "{} is done: measure {name} and take its outstanding entry out",
                outstanding.carrier
            );
            waiting += 1;
        }
        assert_eq!(waiting, 1);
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

    #[test]
    fn a_scenario_s_command_is_the_build_or_test_it_measures() {
        // Technique: example. Oracle: docs/cli.md's grammar of `atomos
        // build` and `atomos test`, and `--locked` ("Taken from the lock
        // list"), which a build alone takes.
        let said = |name: &str| {
            named(name)
                .expect("named")
                .arguments(Path::new("/c"), Lock::Written)
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(said("office-cold"), "build --yes --cache /c");
        assert_eq!(
            said("lobby-cold"),
            "build kiosk01.atomos.yaml --settings kiosk01.settings.yaml --yes --cache /c"
        );
        assert_eq!(
            said("lobby-test"),
            "test kiosk01.efi --keys atomos.project.keys/kiosk01 --leave-out breaking \
             --leave-out disturbing --yes --cache /c"
        );
        let locked = |name: &str| {
            named(name)
                .expect("named")
                .arguments(Path::new("/c"), Lock::Taken)
                .iter()
                .any(|argument| argument == "--locked")
        };
        assert!(locked("office-warm") && locked("lobby-cold") && !locked("lobby-test"));
        let test = named("lobby-test").expect("named");
        assert!(test.tests() && test.seed() == "lobby-tested");
        for scenario in &ALL {
            let seed = seeding(scenario.project).expect("every project's cold build");
            assert_eq!((seed.start, seed.tests()), (Start::Pool, false));
        }
        assert!(seeding("nowhere").is_none());
        assert_eq!(named("office-warm").expect("named").seed(), "office");
        assert!(matches!(
            named("lobby-warm").expect("named").measured,
            Measured::Build {
                settings: Some(_),
                ..
            }
        ));
    }
}
