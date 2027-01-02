// SPDX-License-Identifier: Apache-2.0

//! The tests of `atomos build`: its route, what it says of it, and the programs
//! an image is built with.

use std::collections::BTreeMap;
use std::time::UNIX_EPOCH;

use atomos_config::machine::Subsystem;
use atomos_engine::build::Built;
use atomos_engine::manifest;
use atomos_engine::material::Material;
use atomos_engine::miss::{Miss, Outcome};
use atomos_engine::recorded::Recorded;
use atomos_engine::run::Report;
use atomos_engine::store::Unstored;
use atomos_engine::upstream::Asked;
use atomos_output::Summary;

use super::{
    Made, archive_said, beside_the_images, files_said, packages_said, placing, ran_because,
    testable, toolchain, version_asked, why_ran,
};
use crate::shipped::Directory;

/// Requirement: a build says once that an image carries the proprietary
/// parts its hardware needs and that building one agrees to their terms,
/// with the manual's page that names them (D-20261229-1147-10). Technique:
/// the one line, as a person reads it. Oracle: the owner's words.
#[test]
fn a_build_says_what_is_proprietary_in_the_image_and_where_it_is_named() {
    let (output, kept) = atomos_output::Output::kept(false);
    super::proprietary_said(&output);
    let said = kept.status();
    assert_eq!(said.lines().count(), 1, "{said}");
    assert!(
        said.contains(
            "an atomos image carries the proprietary parts its hardware needs -- processor \
             microcode, firmware, codecs under patent pools -- and building one agrees to their \
             terms: manual/src/concepts/what-is-not-free.md"
        ),
        "{said}"
    );
}

/// Verifies: REQ-BUILD-707. Technique: equivalence partitioning over a
/// compiler stated. Oracle: Q-328 -- a record names the compiler
/// `atomos-version` states, its release as its release and its commit
/// as its commit.
#[test]
fn a_stated_compiler_is_named_whole_in_a_record() {
    assert_eq!(
        toolchain(atomos_version::Toolchain {
            release: "1.101.0",
            commit: "fedcba9876543210fedcba9876543210fedcba98",
        }),
        manifest::Toolchain {
            release: "1.101.0".to_owned(),
            commit: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
        }
    );
}

/// Requirement: a build starts only on a machine with the room a
/// package step takes, and says each other shortfall of the table's
/// rows by its id (M15.54 B3). Technique: boundary at the least room,
/// on a machine found tight in memory. Oracle: the requirements table
/// (`build.space` refuses below 2 GiB, `build.memory` warns).
#[test]
fn a_build_is_refused_short_of_room_by_the_row_s_id_and_warned_of_the_rest() {
    let output = atomos_output::Output::new(false);
    let found = |free: u64| atomos_engine::host::Found {
        space: Some(("/cache".to_owned(), free)),
        memory: Some(1),
        clock: Some(true),
        ..atomos_engine::host::Found::default()
    };
    let refused =
        super::started(&found(atomos_engine::host::LEAST_SPACE - 1), &output).expect_err("refused");
    let refused = atomos_error::said(refused.as_ref());
    assert!(
        refused.starts_with("build.space: the cache at /cache has "),
        "{refused}"
    );
    super::started(&found(atomos_engine::host::LEAST_SPACE), &output).expect("warned only");
}

/// Requirement: the engine's stages are steps of the build's route,
/// from its step `first` on -- each begun and ended, one from the cache
/// as cached -- and a build that fails fails those still running
/// (decision 0023). Technique: state transition through began, ended
/// and failed. Oracle: the stages the leg holds running.
#[test]
fn the_engine_s_stages_are_steps_of_the_route_from_its_first_on() {
    use atomos_engine::progress::{Ended, Progress as _};

    let route = atomos_output::Output::new(false).route("Build gw");
    let first = route.add("Derive build plan") + 1;
    for stage in ["Verify", "Read package indexes", "Check build sandbox"] {
        route.add(stage);
    }
    route.plan();
    let leg = super::Leg::from(&route, first);
    leg.began(0);
    leg.ended(
        0,
        Ended::Ran {
            key: "a step".to_owned(),
        },
    );
    leg.began(1);
    leg.began(2);
    leg.ended(
        1,
        Ended::FromTheCache {
            key: "a step".to_owned(),
        },
    );
    assert_eq!(*leg.running(), [2]);
    leg.failed();
    assert!(leg.running().is_empty());
    // Failed once: a second failure finds nothing running.
    leg.failed();
    assert!(leg.running().is_empty());
}

/// A build's tables end with the hardware its image needs, as the
/// record's requirements say it, and say it nowhere else (C-DOCS-4;
/// state: a build with key material made and one without).
///
/// Verifies: STD-DOC-17.
#[test]
fn a_build_ends_with_the_hardware_its_image_needs() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-needs-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = directory.path().join("gw.atomos.yaml");
    std::fs::write(&file, "target: vm\n").expect("a configuration");
    atomos_config::recommended::write(&file).expect("its choices written");
    let route = atomos_output::Output::new(false).route("Build gw");
    let reading = crate::reading::Reading::on(&route);
    let place = crate::reading::Place::File(file);
    let (display, mut read) = crate::reading::checked(&place, &route, &reading).expect("it reads");
    let (protection, ()) = crate::claiming::bound(
        &display,
        &mut read,
        &crate::claiming::Binding::beside(&place, None),
        |_| Ok(()),
    )
    .expect("it claims");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &read.config);
    let mut built = built();
    let mut expected = Summary::new(super::NEEDS);
    for row in built.manifest.requirements.rows() {
        expected.row(row);
    }
    for material in [false, true] {
        if material {
            built.material = Material::produced(
                &[atomos_engine::material::Want {
                    name: "ssh-gw".to_owned(),
                    comment: "gw".to_owned(),
                    kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
                }],
                &atomos_engine::material::Given::new(),
                &crate::signer::of_a_run().expect("the run's signer"),
            )
            .expect("a key");
        }
        let done = super::Done {
            display: &display,
            named: &named,
            read: (&read, &protection),
            built: &built,
            kept_in: std::path::Path::new("keys"),
            signed_in: std::path::Path::new("atomos.project.keys"),
            for_the_project: &super::ForTheProject {
                derived: Vec::new(),
                held: Vec::new(),
                generated: Vec::new(),
            },
            written: &[],
            why: None,
            lock: None,
        };
        let tables = super::tables(&done, &route);
        // The summary, the key material where it was made, and what a
        // machine needs last.
        assert_eq!(tables.len(), 2 + usize::from(material));
        assert_eq!(tables.last(), Some(&expected));
        assert!(!format!("{:?}", tables[0]).contains("\"Processors\""));
    }
}

#[test]
fn a_version_asked_for_is_a_minute_written_as_one_or_refused() {
    assert_eq!(version_asked(None).expect("none asked"), None);
    assert_eq!(
        version_asked(Some("20261214t0517z".into())).expect("asked"),
        Some("20261214t0517z".to_owned())
    );
    for wrong in [
        "20261214t0517",
        "2026-12-14",
        "20261214t2517z",
        "00000101t0000z",
        "",
    ] {
        let refused = format!(
            "{:#}",
            version_asked(Some(wrong.into())).expect_err("refused")
        );
        assert!(
            refused.contains(&format!("ATOMOS_BUILD_VERSION={wrong}: a version is")),
            "{refused}"
        );
    }
}

#[test]
fn a_build_s_material_is_kept_or_said_where_it_could_not_be() {
    use atomos_engine::material::{Given, Material, Want};
    let directory = tempfile::tempdir().expect("a directory");
    let kept_in = directory.path().join("keys");
    // The account's pair made and kept by the signer, where the build keeps
    // the machine's keys.
    let keys = atomos_build_signer::Keys::of_a_test_run()
        .expect("keys of the run's own")
        .keeping(Ok(Box::new(crate::material::KeptIn(kept_in.clone()))));
    let signing =
        atomos_engine::signing::Signing::new(keys.on_a_thread().expect("a thread of its own"));
    let material = Material::produced(
        &[Want {
            name: "ssh-nick".to_owned(),
            comment: "nick@gw".to_owned(),
            kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
        }],
        &Given::new(),
        &signing,
    )
    .expect("a key");
    // The machine's own pair, private then public, as the signer kept it,
    // and nothing more.
    let written = super::keep_material(&kept_in, &material).expect("kept");
    assert_eq!(
        written,
        [kept_in.join("ssh-nick"), kept_in.join("ssh-nick.pub")]
    );
    assert!(written.iter().all(|path| path.is_file()), "{written:?}");
    // Said as kept: the pair made now, then each file written on a
    // line of its own under `Written`.
    let said = super::kept(&kept_in, &material, &written).to_string();
    let lines: Vec<&str> = said
        .lines()
        .skip_while(|line| !line.contains(" Written "))
        .skip(1)
        .take(2)
        .map(|line| {
            line.trim_matches(|character: char| character == '\u{2502}' || character == ' ')
        })
        .collect();
    assert_eq!(
        lines,
        [
            kept_in.join("ssh-nick").display().to_string(),
            kept_in.join("ssh-nick.pub").display().to_string()
        ],
        "{said}"
    );
    assert!(said.contains("made now -- this is the only copy"), "{said}");
    // Somewhere no directory can be made: said, naming where.
    let blocked = directory.path().join("a-file");
    std::fs::write(&blocked, "").expect("written");
    let said = format!(
        "{:#}",
        super::keep_material(&blocked, &material).expect_err("refused")
    );
    assert!(
        said.starts_with(&format!("keeping the material in {}", blocked.display())),
        "{said}"
    );
}

/// What a build of the machine `gw` keeps in `kept_in`, from nothing given:
/// the material its configuration `config` wants, made, then kept as the
/// build keeps it.
fn kept_by_a_build(
    config: &atomos_config::schema::Config,
    kept_in: &std::path::Path,
) -> Vec<String> {
    let wants = Material::wanted(config);
    // The accounts' pairs made and kept by the signer, where the build keeps
    // the machine's keys.
    let keys = atomos_build_signer::Keys::of_a_test_run()
        .expect("keys of the run's own")
        .keeping(Ok(Box::new(crate::material::KeptIn(kept_in.to_owned()))));
    let signing =
        atomos_engine::signing::Signing::new(keys.on_a_thread().expect("a thread of its own"));
    let material = Material::produced(&wants, &atomos_engine::material::Given::new(), &signing)
        .expect("a machine that can make a key");
    super::keep_material(kept_in, &material).expect("kept");
    let mut found = Vec::new();
    let mut directories = vec![kept_in.to_owned()];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path.clone());
            }
            let relative = path.strip_prefix(kept_in).expect("within");
            found.push(relative.display().to_string());
        }
    }
    found.sort();
    found
}

proptest::proptest! {
    // Each case reads one project and keeps one build's material in a
    // directory of its own; 64 reach every count of devices and accounts
    // and every mix of keys written and asked to be made.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: D-20261229-2152-19, Q-487 ("shown once ... and never
    /// stored"), Q-489 (a private key lives with a person, in the project's
    /// vault or in a machine's TPM, and nowhere else). Technique: property
    /// over generated projects -- one to three devices on a network of the
    /// VPN's own, each written by its public half or as `generate`, and
    /// zero to two accounts, each with a key the build makes or one
    /// written. Oracle: decision 0013 (a build keeps an account's pair, the
    /// private half and its `.pub`, and nothing else) and the decisions
    /// above: a project that asks the build to make a device's pair is
    /// refused before any build, naming the decision and the command that
    /// makes one; any other keeps exactly its accounts' pairs, and no file
    /// is named for a device.
    #[test]
    fn a_build_keeps_its_accounts_pairs_and_nothing_of_a_device_s(
        devices in proptest::collection::vec(proptest::bool::ANY, 1..=3),
        accounts in proptest::collection::vec(proptest::bool::ANY, 0..=2),
    ) {
        use std::fmt::Write as _;

        let written = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
        let mut blocks = "domain: office.example.com\nnetworks:\n  - name: external\n    \
                          internet: exposed\n  - name: vpn\n    range: 10.99.0.0/24\n    \
                          vpn:\n      peers:\n"
            .to_owned();
        for (index, generated) in devices.iter().enumerate() {
            let key = if *generated { "generate" } else { written };
            let _ = write!(
                blocks,
                "        - name: device-{index}\n          address: 10.99.0.{}\n          \
                 key: {key}\n",
                index + 2
            );
        }
        let mut source = "networks:\n  - network: external\n  - network: vpn\n    role: \
                          provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
                          unlock: passphrase\n"
            .to_owned();
        let mut expected = Vec::new();
        if !accounts.is_empty() {
            source.push_str("users:\n");
            for index in 0..accounts.len() {
                let _ = write!(source, "  - name: user{index}\n    service: false\n");
            }
            source.push_str("ssh:\n  reachable_from: [vpn]\n  users:\n");
            for (index, generated) in accounts.iter().enumerate() {
                let keys = if *generated {
                    expected.push(format!("ssh-user{index}"));
                    expected.push(format!("ssh-user{index}.pub"));
                    "[generate]".to_owned()
                } else {
                    "\n        - \"ssh-ed25519 \
                     AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs \
                     user@somewhere\""
                        .to_owned()
                };
                let _ = write!(source, "    - user: user{index}\n      keys: {keys}\n");
            }
        }
        expected.sort();
        let read = atomos_config::recommended::on(&blocks, &source);
        if devices.iter().any(|generated| *generated) {
            let said = read.map_or_else(|error| atomos_error::said(&error), |_| String::new());
            proptest::prop_assert!(said.contains("D-20261229-2152-19"), "{}", said);
            proptest::prop_assert!(said.contains("atomos vpn add"), "{}", said);
        } else {
            let config = read.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let directory = tempfile::tempdir().expect("a directory");
            let kept_in = directory.path().join("keys");
            proptest::prop_assert_eq!(kept_by_a_build(&config, &kept_in), expected);
        }
    }
}

#[test]
fn a_build_for_a_test_needs_its_daemon_before_it_builds() {
    use crate::program::Wanted;
    let directory = tempfile::Builder::new()
        .prefix("atomos-testable-")
        .tempdir()
        .expect("a directory of the test's own");
    let nowhere = Directory::named(std::path::Path::new(NOWHERE));
    let place = machine();
    let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    // What ships needs none.
    assert!(testable(&provided_of(&place, &bare, nowhere, Wanted::WhatShips)).is_ok());
    // A test's build, its daemon not there.
    let said = format!(
        "{:#}",
        testable(&provided_of(&place, &bare, nowhere, Wanted::ATest(None))).expect_err("no daemon")
    );
    assert!(
        said.starts_with("atomos-testd is not in /nonexistent, "),
        "{said}"
    );
    // Its daemon there -- any ELF program stands for it here.
    let every = every_program_in(directory.path());
    assert!(
        testable(&provided_of(
            &place,
            &bare,
            Directory::named(&every),
            Wanted::ATest(None)
        ))
        .is_ok()
    );
}

/// A directory nothing is in.
const NOWHERE: &str = "/nonexistent";

/// A machine of no project's, `gw.atomos.yaml`: what a build's reading of a
/// configuration is of, where nothing but its configuration matters.
fn machine() -> crate::reading::Place {
    crate::reading::Place::File(std::path::PathBuf::from("gw.atomos.yaml"))
}

/// What a build of `config`, the machine at `place`, reads that this
/// computer provides ([`super::provided`]), as `wanted` asks for it, its
/// programs in `programs`.
fn provided_of<'a>(
    place: &'a crate::reading::Place,
    config: &atomos_config::schema::Config,
    programs: Directory<'a>,
    wanted: crate::program::Wanted,
) -> super::Provided<'a> {
    let registry = atomos_modules::registry().expect("the modules");
    let asked = crate::program::Where {
        programs,
        ..crate::program::Where::default()
    };
    super::Provided::of(place, config, &registry, (&asked, wanted))
}

/// A directory in `at` holding every program a release puts beside
/// `atomos`, each a link to `/bin/true`, which stands for each.
fn every_program_in(at: &std::path::Path) -> std::path::PathBuf {
    atomos_testkit::programs::laid(
        &at.join("programs"),
        atomos_programs::beside()
            .into_iter()
            .map(|program| (program.name, std::path::Path::new("/bin/true"))),
    )
}

/// Verifies: REQ-CONFIG-716. Technique: decision-table. Oracle: specification.
#[test]
fn a_build_for_a_test_of_a_machine_with_a_network_on_no_socket_is_refused_before_it() {
    // The table: a build for a test or of what ships, by a machine with
    // a network left to its installer or with every one bound. Refused
    // only where both hold: its test would not boot it, as no card is
    // known to carry the network.
    use crate::program::Wanted;
    let assembled = |machine: &str| {
        atomos_config::recommended::machine(
            "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: \
             lan\n    internet: none\nmachines:\n  - name: gw\n    instances: one\n",
            "gw",
            machine,
        )
        .expect("it assembles")
    };
    let pool = "pools:\n  - name: data\n    disks: 1\n    datasets:\n      \
                - name: srv\n        path: /srv\n";
    let mut left = assembled(&format!("networks:\n  - network: lan\n{pool}"));
    crate::machine::bound("gw.yaml", &mut left, None).expect("left to its installer");
    let mut bound = assembled(&format!(
        "networks:\n  - network: lan\n    socket: pci-0000:00:10.0\n    tagged: false\n{pool}"
    ));
    crate::machine::bound("gw.yaml", &mut bound, None).expect("bound by its own socket");
    let refused = super::unbound_refused(Wanted::ATest(None), ("gw.yaml", &left))
        .expect_err("its test would not boot it");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with(
            "gw.yaml: the network lan is bound to no socket -- on the machine its installer \
             binds it -- and a test boots a machine only with each network on the card or \
             radio that carries it, so it would not boot this one"
        ),
        "{said}"
    );
    assert!(super::unbound_refused(Wanted::WhatShips, ("gw.yaml", &left)).is_ok());
    assert!(super::unbound_refused(Wanted::ATest(None), ("gw.yaml", &bound)).is_ok());
    assert!(super::unbound_refused(Wanted::WhatShips, ("gw.yaml", &bound)).is_ok());
}

/// The programs [`super::shipped_programs`] reads for `config`, each
/// handed as `/bin/true` in the directory `--programs` names: by name,
/// with the place and the mode its module lays it with.
fn shipped(config: &atomos_config::schema::Config) -> Vec<(String, String, u32)> {
    let program = std::path::PathBuf::from("/bin/true");
    let at = tempfile::tempdir().expect("a directory of the test's own");
    let every = every_program_in(at.path());
    let place = machine();
    let mut read = super::shipped_programs(&provided_of(
        &place,
        config,
        Directory::named(&every),
        crate::program::Wanted::WhatShips,
    ))
    .expect("read");
    let registry = atomos_modules::registry().expect("the modules");
    let bytes = std::fs::read(&program).expect("a program");
    assert!(
        read.values().all(|read| *read == bytes),
        "{:?}",
        read.keys()
    );
    // The time service, atomos Setup's install program, the power service,
    // the health watch and the agent, which every machine's modules run
    // (decision 0207, roadmap M8.29, roadmap M12.104, roadmap M7.16,
    // decision 0302) -- what every image carries but the init, which the
    // engine lays -- read for each; said apart from those a condition
    // brings.
    for every in atomos_programs::every_image() {
        if every != &atomos_programs::INIT {
            assert!(read.remove(every.name).is_some(), "{:?}", read.keys());
        }
    }
    // The service that holds the way to sleep, read for every machine of
    // hardware that may sleep and for no other (decision 0400); said apart
    // too.
    assert_eq!(
        read.remove(atomos_programs::RESIDENT.name).is_some(),
        config.holds_the_way_to_sleep(),
        "{:?}",
        read.keys()
    );
    let runs = registry.runs(config);
    read.into_keys()
        .map(|name| {
            let run = runs
                .iter()
                .find(|run| run.program.name == name)
                .expect("a module runs it");
            (name, run.program.path.to_owned(), run.mode)
        })
        .collect()
}

/// A service of atomos's own, where every one lives, and its mode.
fn service(program: &atomos_programs::Program, mode: u32) -> (String, String, u32) {
    (
        program.name.to_owned(),
        format!("/usr/lib/atomos/{}", program.name),
        mode,
    )
}

#[test]
fn the_network_manager_s_preview_takes_the_atomos_network_manager_and_nothing_else_more() {
    // Requirement: decision 0338 item 2 -- with the preview, the image
    // carries `atomos-network-manager`, read with the other programs its
    // modules run; without it, nothing changes. Technique: metamorphic
    // -- the same machine, once for each subsystem. Oracle: the
    // decision's words.
    let machine = |subsystem| {
        let mut config = atomos_config::recommended::machine(
            "name: desk\nnetworks:\n  - name: home\n    range: 192.168.1.0/24\n    \
             internet: outbound\nmachines:\n  - name: desk\n    instances: one\n",
            "desk",
            "networks:\n  - network: home\n    address: 192.168.1.20\n    gateway: \
             192.168.1.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("the machine assembles");
        config.subsystem = subsystem;
        config
    };
    let managed = shipped(&machine(Subsystem::NetworkManager));
    assert!(
        !managed
            .iter()
            .any(|(name, ..)| name == atomos_programs::NETWORK_MANAGER.name),
        "{managed:?}"
    );
    let mut previewed = shipped(&machine(Subsystem::AtomosNetworkManager));
    let at = previewed
        .iter()
        .position(|(name, ..)| name == atomos_programs::NETWORK_MANAGER.name)
        .unwrap_or_else(|| panic!("{previewed:?}"));
    assert_eq!(
        previewed.remove(at),
        service(&atomos_programs::NETWORK_MANAGER, 0o755)
    );
    assert_eq!(previewed, managed);
}

#[test]
fn a_machine_is_built_with_the_programs_its_modules_run_and_no_other() {
    // Requirement: the build reads the programs of atomos's own the
    // configuration's modules run, each once, where its option names
    // it (roadmap M15.101). Technique: one machine for each module's
    // condition, and one with none. Oracle: the module's condition as
    // its units are written on it.
    let pooled = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "pools:\n  - name: data\n    disks: 1\n    \
             datasets:\n      - name: srv\n        path: /srv\n",
    )
    .expect("parses");
    assert_eq!(shipped(&pooled), [service(&atomos_programs::POOLS, 0o755)]);
    let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    assert_eq!(shipped(&bare), []);
    let mut published =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    published.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    // And lays a version on trial's drop-ins by its generator.
    assert_eq!(
        shipped(&published),
        [
            service(&atomos_programs::TRIAL_GENERATOR, 0o755),
            service(&atomos_programs::UPDATE, 0o755)
        ]
    );
    // A machine that asks upstream fetches the feeds and reloads its
    // resolver by atomos's own; at a written address on a network it does
    // not provide it runs no XDP program (D-20261230-2010-6), so the
    // program is not laid.
    let asking = atomos_config::recommended::machine(
        "name: desk\nnetworks:\n  - name: home\n    range: 192.168.1.0/24\n    internet: \
             outbound\nmachines:\n  - name: desk\n    instances: one\n",
        "desk",
        "networks:\n  - network: home\n    address: 192.168.1.20\n    gateway: \
             192.168.1.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    )
    .expect("the machine assembles");
    assert_eq!(
        shipped(&asking),
        [
            service(&atomos_programs::FEEDS, 0o755),
            service(&atomos_programs::UNBOUND_RELOAD, 0o755)
        ]
    );
    // A gateway whose project takes no feed of names still fetches
    // what its firewall drops by (decision 0092); its vault opens at
    // boot, so the keyring comes too, and atomos-update to lay the anchors
    // at the first start (decision 0094); it serves its network, so it
    // sizes its connection table by its memory (measurement 0097), and
    // DNS over TLS (Q-634); and it runs the resolver, reloaded by
    // atomos's own program.
    let forwarding = atomos_config::recommended::assembled(
        atomos_config::project::FILE,
        "name: club\ndomain: club.example.org\nthreats:\n  - feed: drop\nnetworks:\n  - \
             name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: \
             exposed\nmachines:\n  - name: gw\n    instances: one\n",
        &[(
            "gw",
            "gw.atomos.yaml",
            "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
                 consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndns:\n  upstream: \
                 [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: lan\n      to: \
                 wan\n",
        )],
    )
    .expect("the machine assembles")
    .remove(0);
    let feeds = atomos_config::threats::of(&forwarding)
        .expect("it asks upstream")
        .feeds;
    assert_eq!(feeds, []);
    assert_eq!(
        shipped(&forwarding),
        [
            service(&atomos_programs::CONNECTION_TABLE, 0o700),
            service(&atomos_programs::FEEDS, 0o755),
            service(&atomos_programs::INGRESS, 0o755),
            service(&atomos_programs::KEYRING, 0o755),
            service(&atomos_programs::RESOLVER_TLS, 0o755),
            service(&atomos_programs::UNBOUND_RELOAD, 0o755),
            service(&atomos_programs::UPDATE, 0o755)
        ]
    );
}

#[test]
fn a_machine_that_ships_its_journal_or_keeps_its_domain_is_built_with_their_programs() {
    // Requirement: as above (roadmap M15.101), for the modules a project
    // turns on beside the networks. Technique: one machine for each
    // module's condition. Oracle: the module's condition as its units
    // are written on it; each machine's vault opens at boot, so the
    // keyring comes, and atomos-update to lay the anchors at the first
    // start (decision 0094).
    //
    // A machine of a project that names a receiver, whose vault opens
    // at boot, ships its journal -- by the agent every machine runs,
    // said above.
    let shipping = atomos_config::recommended::on(
        "domain: office.example.com\ntelemetry:\n  to: \
             https://telemetry.office.example.com:4318\n",
        "target: vm\nvault:\n  unlock: passphrase\n",
    )
    .expect("it reads");
    assert_eq!(
        shipped(&shipping),
        [
            service(&atomos_programs::KEYRING, 0o755),
            service(&atomos_programs::UPDATE, 0o755)
        ]
    );
    // One that keeps its domain by DynDNS, over its uplink.
    let keeping = atomos_config::recommended::on(
        "domain: office.example.com\nnetworks:\n  - name: wan\n    internet: exposed\n",
        "networks:\n  - network: wan\nvault:\n  unlock: passphrase\ndyndns:\n  rfc2136: \
             ns1.example.net\n  key_name: office-update.example.net\n  key: vault:tsig\n",
    )
    .expect("it reads");
    assert_eq!(
        shipped(&keeping),
        [
            service(&atomos_programs::DYNDNS, 0o755),
            service(&atomos_programs::INGRESS, 0o755),
            service(&atomos_programs::KEYRING, 0o755),
            service(&atomos_programs::UPDATE, 0o755)
        ]
    );
}

#[test]
fn a_router_that_reflects_is_built_with_atomos_reflect_and_one_that_reflects_nothing_is_not() {
    // Requirement: the reflect module runs atomos-reflect where the
    // machine reflects anything (roadmap M5.68). Technique: equivalence
    // partitioning on whether the configuration reflects. Oracle: the
    // reflection's rule (R1) -- a route between two provided, wired,
    // internet-less networks is a pair; without the route the same
    // router reflects nothing. With the route it forwards, and fetches
    // what its firewall drops by (decision 0092). Either way it serves
    // its networks, and so sizes the connection table it carries their
    // connections in by its memory (measurement 0097), and serves its
    // resolver over TLS on them under its certified names (Q-634). Its
    // vault opens at boot, so atomos-update comes to lay the device vault's
    // anchor at the first start (decision 0094 as amended 2026-12-31).
    let blocks = "name: home\ndomain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                      192.168.10.0/24\n    vlan: 10\n  - name: printers\n    range: \
                      192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw\n    instances: one\n";
    let router = |routes: &str| {
        atomos_config::recommended::machine(
            blocks,
            "gw",
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                     provider\n  - network: printers\n    role: provider\n{routes}"
            ),
        )
        .expect("the machine assembles")
    };
    let reflecting = router("firewall:\n  routes:\n    - from: lan\n      to: printers\n");
    assert_eq!(
        shipped(&reflecting),
        [
            service(&atomos_programs::CONNECTION_TABLE, 0o700),
            service(&atomos_programs::FEEDS, 0o755),
            service(&atomos_programs::INGRESS, 0o755),
            service(&atomos_programs::KEYRING, 0o755),
            service(&atomos_programs::REFLECT, 0o755),
            service(&atomos_programs::RESOLVER_TLS, 0o755),
            service(&atomos_programs::UNBOUND_RELOAD, 0o755),
            service(&atomos_programs::UPDATE, 0o755)
        ]
    );
    assert_eq!(
        shipped(&router("")),
        [
            service(&atomos_programs::CONNECTION_TABLE, 0o700),
            service(&atomos_programs::INGRESS, 0o755),
            service(&atomos_programs::KEYRING, 0o755),
            service(&atomos_programs::RESOLVER_TLS, 0o755),
            service(&atomos_programs::UNBOUND_RELOAD, 0o755),
            service(&atomos_programs::UPDATE, 0o755)
        ]
    );
}

#[test]
fn a_program_a_module_runs_that_is_not_there_is_said_naming_it() {
    let pooled = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "pools:\n  - name: data\n    disks: 1\n    \
             datasets:\n      - name: srv\n        path: /srv\n",
    )
    .expect("parses");
    // The time service's, Setup's, the power service's, the health
    // watch's and the agent's programs there, and the service that holds
    // the way to sleep; the pools' not.
    let at = tempfile::tempdir().expect("a directory of the test's own");
    let missing = atomos_testkit::programs::laid(
        &at.path().join("programs"),
        [
            (
                atomos_programs::TIME.name,
                std::path::Path::new("/bin/true"),
            ),
            (
                atomos_programs::SETUP.name,
                std::path::Path::new("/bin/true"),
            ),
            (
                atomos_programs::POWER.name,
                std::path::Path::new("/bin/true"),
            ),
            (
                atomos_programs::NODE_HEALTH.name,
                std::path::Path::new("/bin/true"),
            ),
            (
                atomos_programs::RESIDENT.name,
                std::path::Path::new("/bin/true"),
            ),
            (
                atomos_programs::NODE.name,
                std::path::Path::new("/bin/true"),
            ),
        ],
    );
    let place = machine();
    let error = super::shipped_programs(&provided_of(
        &place,
        &pooled,
        Directory::named(&missing),
        crate::program::Wanted::WhatShips,
    ))
    .expect_err("missing");
    let said = atomos_error::said(error.as_ref());
    assert!(
        said.starts_with(&format!("atomos-pools is not in {}, ", missing.display())),
        "{said}"
    );
}

#[test]
fn a_desktop_session_is_built_with_the_manual_and_a_machine_without_one_is_not() {
    let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let desktop = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
    )
    .expect("it reads");
    let directory = tempfile::tempdir().expect("a directory");
    for page in atomos_config::schema::desktop::pages() {
        let file = directory.path().join("manual").join(&page);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, "<p>a page</p>").expect("written");
    }
    let place = machine();
    let of =
        |config, programs| provided_of(&place, config, programs, crate::program::Wanted::WhatShips);
    assert!(
        super::manual_tree(&of(&desktop, Directory::named(directory.path())))
            .expect("read")
            .is_some()
    );
    // Not there: said, naming where it was looked for and how to make it.
    let missing = Directory::named(std::path::Path::new(NOWHERE));
    let said = super::manual_tree(&of(&desktop, missing)).expect_err("missing");
    assert_eq!(
        said.to_string(),
        "cannot read the atomos Manual at /nonexistent/manual, where this atomos takes its \
             programs from (--programs, or beside it): a working copy builds it with `cargo \
             xtask build programs`, and target/release/manual belongs into /nonexistent"
    );
    // Beside this program, the test binary, where no release is.
    let said = Directory::default()
        .manual()
        .expect_err("not beside a test");
    assert!(
        atomos_error::said(said.as_ref()).contains("cannot read the atomos Manual at "),
        "{}",
        atomos_error::said(said.as_ref())
    );
    // A machine without a desktop session reads nothing.
    assert!(
        super::manual_tree(&of(&bare, missing))
            .expect("none")
            .is_none()
    );
}

/// The atomos Desktop laid in `at` as a release lays it, `desktop`:
/// every program the Desktop root takes, with its desktop entry, its
/// activation file and its settings schema, and the schemas compiled --
/// each a file standing for it.
fn desktop_laid_in(at: &std::path::Path) {
    use atomos_config::schema::desktop::SCHEMAS;

    let put = |file: &str| {
        let path = at.join("desktop").join(file.trim_start_matches('/'));
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, "a file").expect("written");
    };
    put(&format!("{SCHEMAS}/gschemas.compiled"));
    for program in atomos_programs::desktop() {
        put(program.path);
        for place in [
            program.entry(),
            program.activation(),
            program.schema().map(|schema| format!("{SCHEMAS}/{schema}")),
        ]
        .into_iter()
        .flatten()
        {
            put(&place);
        }
    }
}

#[test]
fn a_desktop_session_is_built_with_the_atomos_desktop_and_a_machine_without_one_is_not() {
    let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let desktop = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
    )
    .expect("it reads");
    let directory = tempfile::tempdir().expect("a directory");
    desktop_laid_in(directory.path());
    let place = machine();
    let of =
        |config, programs| provided_of(&place, config, programs, crate::program::Wanted::WhatShips);
    assert!(
        super::desktop_tree(&of(&desktop, Directory::named(directory.path())))
            .expect("read")
            .is_some()
    );
    // Not there: said, naming where it was looked for and how to make it.
    let missing = Directory::named(std::path::Path::new(NOWHERE));
    let said = super::desktop_tree(&of(&desktop, missing)).expect_err("missing");
    assert_eq!(
        said.to_string(),
        "cannot read the atomos Desktop at /nonexistent/desktop, where this atomos takes its \
             programs from (--programs, or beside it): a working copy builds it with `cargo \
             xtask build programs`, and target/release/desktop belongs into /nonexistent"
    );
    // Beside this program, the test binary, where no release is.
    let said = Directory::default()
        .desktop()
        .expect_err("not beside a test");
    assert!(
        atomos_error::said(said.as_ref()).contains("cannot read the atomos Desktop at "),
        "{}",
        atomos_error::said(said.as_ref())
    );
    // A machine without a desktop session reads nothing.
    assert!(
        super::desktop_tree(&of(&bare, missing))
            .expect("none")
            .is_none()
    );
}

#[test]
fn the_pool_units_and_the_machine_agree_on_where_the_program_and_its_record_are() {
    // The units the build writes run the program where `atomos-init`
    // looks for it, and may write where it keeps the GUIDs (Q-370).
    use atomos_config::schema::storage::{CHECKER, RECORD};
    assert_eq!(CHECKER, format!("/{}", atomos_pools_model::PROGRAM));
    assert_eq!(
        format!(
            "{}/{}/{}",
            atomos_init::esp::RUNNING_AT,
            atomos_syscall_process::kept::ESP,
            atomos_pool_members::record::FILE
        ),
        RECORD
    );
}

#[test]
fn the_steps_that_ran_are_said_with_why_each_run_of_one_reason_a_row() {
    let missed = |summary: &str, why: Miss| (summary.to_owned(), why);
    assert_eq!(why_ran(&[]), None, "every step from the cache");
    let changed = || Miss::BuiltOnChanged {
        step: "Configure networks".to_owned(),
    };
    let mut expected = Summary::new("Why steps ran");
    expected
        .row(["Configure networks", "the step changed"])
        .row([
            "Write files, and 2 more",
            "built on \"Configure networks\", which changed",
        ])
        .row(["Install packages", "the archive moved"])
        .row([
            "Seal, and 1 more",
            "the same step, its result let go from the cache",
        ]);
    assert_eq!(
        why_ran(&[
            missed("Configure networks", Miss::StepChanged),
            missed("Write files", changed()),
            missed("Add users", changed()),
            missed("Start units", changed()),
            missed("Install packages", Miss::ArchiveMoved),
            missed("Seal", Miss::LetGo),
            missed("Sign", Miss::LetGo),
        ]),
        Some(expected)
    );
}

/// A build of `gw` with two steps, the first from the cache and the
/// second run, whose result could not be kept.
fn built() -> Built {
    let step = |summary: &str, key: &str, outcome: Outcome| manifest::Step {
        module: "files",
        summary: summary.to_owned(),
        key: key.to_owned(),
        cost: (!outcome.from_the_cache()).then(atomos_engine::accounting::Cost::default),
        outcome,
        recipes: Vec::new(),
    };
    let outcomes = [Outcome::FromTheCache, Outcome::Ran(Miss::Absent)];
    Built {
        report: Report {
            ran: vec!["Write files".to_owned()],
            reused: vec!["Add users".to_owned()],
            outcomes: outcomes.to_vec(),
            costs: vec![None, Some(atomos_engine::accounting::Cost::default())],
            unstored: vec![Unstored {
                summary: "Write files".to_owned(),
                why: "the disk is full".to_owned(),
            }],
            unmeasured: Some(atomos_engine::accounting::Unmeasured {
                processor: Some("a test of the summary".to_owned()),
                memory: None,
            }),
            ..Report::default()
        },
        upstream: Asked::Nothing,
        warnings: Vec::new(),
        release: "trixie".to_owned(),
        entries: 2,
        root: 2,
        system: atomos_image::disk::OwnedSystem {
            image: vec![0; atomos_image::verity::BLOCK],
            verity: atomos_image::verity::write(&[0; atomos_image::verity::BLOCK], [0; 32])
                .expect("one block"),
            version: "20261211t1200z".to_owned(),
            loader: b"MZ".to_vec(),
        },
        bytes: 1,
        material: Material::default(),
        fetched: atomos_oci::fetch::Totals::default(),
        mirror: Some(
            "http://ftp.de.debian.org/debian, the first of 2 candidates whose answer held, \
                 in 0.20 s"
                .to_owned(),
        ),
        manifest: manifest::Manifest {
            steps: vec![
                step("Add users", "1", outcomes[0].clone()),
                step("Write files", "2", outcomes[1].clone()),
            ],
            ..crate::slot::tests::a_record_of("gw")
        },
        outputs: Vec::new(),
        lock: None,
        containers: None,
    }
}

#[test]
fn a_build_says_why_its_steps_ran_from_the_build_before() {
    let mut first = built();
    first.manifest.explained_by(None);
    let mut expected = Summary::new("Why steps ran");
    expected.row(["Write files", "no build here before"]);
    assert_eq!(ran_because(&first), Some(expected));

    let earlier = Recorded::earlier(
        &manifest::Manifest {
            steps: ["Add users", "Write files"]
                .into_iter()
                .zip(["1", "9"])
                .map(|(summary, key)| manifest::Step {
                    module: "files",
                    summary: summary.to_owned(),
                    key: key.to_owned(),
                    outcome: Outcome::Ran(Miss::FirstBuild),
                    cost: Some(atomos_engine::accounting::Cost::default()),
                    recipes: Vec::new(),
                })
                .collect(),
            ..crate::slot::tests::a_record_of("gw")
        }
        .json(),
    )
    .expect("a record");
    let mut second = built();
    second.manifest.explained_by(Some(&earlier));
    let mut expected = Summary::new("Why steps ran");
    expected.row(["Write files", "the step changed"]);
    assert_eq!(ran_because(&second), Some(expected));
    // Every step from the cache: nothing said.
    let mut cached = built();
    for step in &mut cached.manifest.steps {
        step.outcome = Outcome::FromTheCache;
    }
    assert_eq!(ran_because(&cached), None);
}

/// Verifies: REQ-ENGINE-11. Technique: scenario -- a crate beneath a
/// module changed and nothing of the step: the module's epoch moved, the
/// step's key with it, and the step after it is built on it. Oracle: the
/// golden of the summary (`tests/golden/why/an-epoch-moved.txt`), written
/// by a run with `ATOMOS_BLESS=1`: the epoch named, and the first of its
/// parts that moved, in the words of a recipe's key.
#[test]
fn a_build_says_which_part_of_an_epoch_moved_where_a_step_ran_because_one_did() {
    let runner = manifest::Epoch::of(manifest::STEP_RUNNER, &[7; 32], &[("code", [7; 32])]);
    let files = |digest: u8| {
        manifest::Epoch::of(
            "files",
            &[digest; 32],
            &[("code", [1; 32]), ("crate atomos-init", [digest; 32])],
        )
    };
    let mut now = built();
    now.manifest.epochs = vec![runner.clone(), files(3)];
    let earlier = Recorded::earlier(
        &manifest::Manifest {
            steps: ["Add users", "Write files"]
                .into_iter()
                .zip(["0", "9"])
                .map(|(summary, key)| manifest::Step {
                    module: "files",
                    summary: summary.to_owned(),
                    key: key.to_owned(),
                    outcome: Outcome::Ran(Miss::Absent),
                    cost: Some(atomos_engine::accounting::Cost::default()),
                    recipes: Vec::new(),
                })
                .collect(),
            epochs: vec![runner, files(2)],
            ..crate::slot::tests::a_record_of("gw")
        }
        .json(),
    )
    .expect("a record");
    // Both steps ran: the first's key moved with its module's epoch.
    now.manifest.steps.first_mut().expect("a step").outcome = Outcome::Ran(Miss::Absent);
    now.manifest.explained_by(Some(&earlier));
    let said = ran_because(&now).expect("steps ran");
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/why/an-epoch-moved.txt"),
        said.to_string(),
    );
}

/// Verifies: REQ-BUILD-19. Technique: partition. Oracle: specification
/// (the bound with its basis, and why what was not measured was not).
#[test]
fn the_summary_says_the_steps_bound_with_its_basis_or_why_not() {
    use atomos_engine::accounting::{Cost, Unmeasured};
    use atomos_engine::miss::{Miss, Outcome};

    // Each step by its key, its time the one its line said, kept in
    // the record's `durations` under that key; a step from the cache
    // has no cost.
    let step = |key: &str, cost: Option<Cost>| manifest::Step {
        module: "files",
        summary: "Write files".to_owned(),
        key: key.to_owned(),
        outcome: if cost.is_none() {
            Outcome::FromTheCache
        } else {
            Outcome::Ran(Miss::Absent)
        },
        cost,
        recipes: Vec::new(),
    };
    let took = |key: &str, microseconds: u64| manifest::Timing {
        step: "Write files".to_owned(),
        key: Some(key.to_owned()),
        phase: "step",
        module: Some("files"),
        outcome: "ran",
        microseconds,
        spent: None,
    };
    let measured = [
        step("a", None),
        step(
            "b",
            Some(Cost {
                processor_microseconds: Some(12_000_000),
                memory_peak_bytes: Some(3 << 30),
            }),
        ),
    ];
    // The other way round in `durations`, and a line of the command's
    // own besides: joined by the key, never by place or name.
    let durations = [
        took("b", 2_000_000),
        manifest::Timing {
            key: None,
            phase: "check",
            module: None,
            ..took("", 7_000_000)
        },
        took("a", 500_000),
    ];
    let four = std::num::NonZeroUsize::new(4).expect("four");
    let not_known = "the build's control group is not known".to_owned();
    let unmeasured = Unmeasured {
        processor: Some(not_known.clone()),
        memory: Some(not_known),
    };
    assert_eq!(
        super::bound_said((&measured[..1], &durations), (Some(&unmeasured), four)),
        "at least 0.5 s: the steps one after another took 0.5 s, every one from the cache"
    );
    assert_eq!(
        super::bound_said((&measured, &durations), (Some(&unmeasured), four)),
        "at least 3.0 s: the steps one after another took 2.5 s, their programs 12.0 s of \
             the processor, 3.0 s on 4 processors; a step's programs held 3\u{a0}GiB at most"
    );
    let only_the_clock = [step("c", Some(Cost::default()))];
    let durations = [took("c", 1_000_000)];
    assert_eq!(
        super::bound_said((&only_the_clock, &durations), (Some(&unmeasured), four)),
        "at least 1.0 s: the steps one after another took 1.0 s; their programs' processor \
             time is not known: the build's control group is not known; their memory is not \
             known: the build's control group is not known"
    );
    // A build that may measure, in a group not delegated to it: a step
    // that ran unmeasured is said so, and the memory with its reason.
    let memory_alone = Unmeasured {
        processor: None,
        memory: Some("the build's control group /own is not delegated to it".to_owned()),
    };
    assert_eq!(
        super::bound_said((&only_the_clock, &durations), (Some(&memory_alone), four)),
        "at least 1.0 s: the steps one after another took 1.0 s; their programs' processor \
             time is not known: a step that ran was not measured; their memory is not known: \
             the build's control group /own is not delegated to it"
    );
}

#[test]
fn a_build_s_summary_says_what_it_stood_on_did_and_wrote() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-summary-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = directory.path().join("gw.atomos.yaml");
    std::fs::write(&file, "target: vm\n").expect("a configuration");
    atomos_config::recommended::write(&file).expect("its choices written");
    let route = atomos_output::Output::new(false).route("Build gw");
    let reading = crate::reading::Reading::on(&route);
    let place = crate::reading::Place::File(file);
    let (display, mut read) = crate::reading::checked(&place, &route, &reading).expect("it reads");
    let (protection, ()) = crate::claiming::bound(
        &display,
        &mut read,
        &crate::claiming::Binding::beside(&place, None),
        |_| Ok(()),
    )
    .expect("it claims");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &read.config);
    let said = format!(
        "{:?}",
        super::summary(
            &display,
            &named,
            (&read, &protection),
            &built(),
            std::path::Path::new("atomos.project.keys"),
            &route,
        )
    );
    for row in [
        "Build complete",
        "trixie, the one this atomos builds on",
        "1 run, 1 from the cache",
        "at least 0.0 s: the steps one after another took 0.0 s; their programs' processor \
             time is not known: a test of the summary",
        "signed with the db key in atomos.project.keys",
        "http://ftp.de.debian.org/debian, the first of 2 candidates whose answer held",
        "Files",
    ] {
        assert!(said.contains(row), "{row:?} in {said}");
    }
    // A build that installed nothing reached no mirror, and says none.
    let unreached = format!(
        "{:?}",
        super::summary(
            &display,
            &named,
            (&read, &protection),
            &Built {
                mirror: None,
                ..built()
            },
            std::path::Path::new("atomos.project.keys"),
            &route,
        )
    );
    assert!(!unreached.contains("Mirror"), "{unreached}");
    assert!(unreached.contains("Build complete"), "{unreached}");
    // A single virtual machine's build that derived its settings says
    // each card under Hardware, and the file among its files (roadmap
    // M11.8, REQ-CONFIG-504).
    let derived = atomos_settings::Settings::derived("office", "gw", ["lan", "storage"]);
    read.config.derived_settings = Some(derived.clone());
    read.config.machine = Some(on_cards(
        &derived
            .networks
            .iter()
            .map(|wiring| (wiring.network.as_str(), wiring.socket.as_str()))
            .collect::<Vec<_>>(),
    ));
    let hardware = format!(
        "{:?}",
        super::summary(
            &display,
            &named,
            (&read, &protection),
            &built(),
            std::path::Path::new("keys"),
            &route,
        )
    );
    assert!(hardware.contains("Hardware"), "{hardware}");
    for wiring in &derived.networks {
        assert!(
            hardware.contains(&wiring.socket)
                && hardware.contains(&format!("a card for {}, derived", wiring.network)),
            "{hardware}"
        );
    }
    assert!(
        hardware.contains("out/gw.derived.settings.yaml"),
        "{hardware}"
    );
    assert!(!said.contains("Hardware"), "{said}");
}

/// A machine bound by `sockets`, each network on its socket untagged.
fn on_cards(sockets: &[(&str, &str)]) -> atomos_config::machine::Machine {
    atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        bound: sockets
            .iter()
            .map(|(network, _)| (*network).to_owned())
            .collect(),
        tagged: Vec::new(),
        bonds: Vec::new(),
        sockets: sockets
            .iter()
            .map(|(network, socket)| ((*network).to_owned(), (*socket).to_owned()))
            .collect(),
    }
}

#[test]
fn a_virtual_machine_s_hardware_is_every_card_it_is_bound_to_derived_or_named() {
    // Requirement: the summary tells a virtual machine's hypervisor
    // every card the image is bound to -- a card left out is a network
    // down -- and which the build derived (roadmap M11.8, REQ-CONFIG-504).
    // Technique: partition -- cards derived beside a card its settings
    // name, a card named with a tagged network on it, a machine bound
    // by settings alone, an installed machine, a virtual machine not
    // bound. Oracle: the rows written here.
    let mut config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n").expect("read");
    let lan = atomos_settings::hardware_address("office", "gw", "lan");
    config.derived_settings = Some(atomos_settings::Settings::derived("office", "gw", ["lan"]));
    config.machine = Some(on_cards(&[
        ("wired", "a4:bb:6d:00:1f:02"),
        ("lan", &lan),
        ("voice", "a4:bb:6d:00:1f:02"),
    ]));
    assert_eq!(
        super::hardware_said(&config),
        [
            [
                "a4:bb:6d:00:1f:02".to_owned(),
                "a card for wired and voice, as its settings name it".to_owned()
            ],
            [lan.clone(), "a card for lan, derived".to_owned()],
        ]
    );
    // Bound by settings given, nothing derived: every card as named.
    config.derived_settings = None;
    config.machine = Some(on_cards(&[("lan", &lan)]));
    assert_eq!(
        super::hardware_said(&config),
        [[lan, "a card for lan, as its settings name it".to_owned()]]
    );
    // A virtual machine not bound has no cards to say.
    config.machine = None;
    assert_eq!(super::hardware_said(&config), [] as [[String; 2]; 0]);
    // An installed machine's cards are its own, no hypervisor's.
    let mut installed =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: installation\n")
            .expect("read");
    installed.machine = Some(on_cards(&[("wired", "a4:bb:6d:00:1f:02")]));
    assert_eq!(super::hardware_said(&installed), [] as [[String; 2]; 0]);
}

/// A build whose image carries the machine's own vault hands it on, with
/// its passphrase, to the test that follows, and says so after the
/// summary; one that carries the vault beside its configuration, or none,
/// hands nothing on and says nothing of it (Q-115). Technique: partition
/// -- no vault carried; the one beside; the machine's own. Oracle:
/// `Made::carrying`'s documentation; `MachineVault::said`.
#[test]
fn a_build_hands_on_the_machine_s_own_vault_it_carried_and_says_so() {
    let made = || Made {
        measured: crate::testing::measuring::Measured::default(),
        uki: std::path::PathBuf::new(),
        warnings: Vec::new(),
        vault: None,
        class: None,
        lock: None,
        record: std::path::PathBuf::new(),
        cached: std::collections::BTreeSet::new(),
        sources: Vec::new(),
        files: crate::sarif::Files::default(),
    };
    let beside = || super::Carried {
        vault: "the vault beside the configuration".to_owned(),
        own: None,
    };
    for carried in [None, Some(beside())] {
        let (output, kept) = atomos_output::Output::kept(false);
        let handed = made().carrying(carried, &output);
        assert!(handed.vault.is_none(), "nothing of its own to hand on");
        assert_eq!(kept.status(), "", "nothing said of a vault not its own");
    }
    let own = crate::vault::MachineVault {
        compartment: atomos_vault::compartment::Compartment::machine("gw").expect("a name"),
        written: "the machine's own vault".to_owned(),
        passphrase: atomos_secret::SecretBox::new(Box::from("its passphrase")),
        holds: vec![("dns-key".to_owned(), vec!["dns.key".to_owned()])],
        kept: crate::vault::Kept::Made,
    };
    let said = own.said();
    let (output, kept) = atomos_output::Output::kept(false);
    let handed = made().carrying(
        Some(super::Carried {
            own: Some(own),
            ..beside()
        }),
        &output,
    );
    let Some((written, passphrase)) = handed.vault else {
        panic!("the machine's own vault, handed on");
    };
    assert_eq!(written, "the machine's own vault");
    assert_eq!(passphrase.expose_secret(), "its passphrase");
    let status = kept.status();
    assert!(
        status.starts_with("note: ") && status.contains(&said),
        "{status}"
    );
}

/// The key material is said plainly after a build -- what was made now,
/// the only copy of its private half, and what was kept from an earlier
/// build -- and every file written (`kept`, §6a, §13). Technique: partition
/// of a pair's origin, made or kept, and of the files, some or none.
/// Oracle: the table's words, its rows in the order the material names its
/// pairs.
#[test]
fn the_key_material_is_said_made_now_or_kept_and_each_file_written() {
    use atomos_engine::material::{Given, Material, Want};
    let want = |name: &str| Want {
        name: name.to_owned(),
        comment: format!("{name}@gw"),
        kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
    };
    // The signer of a test run's own keeps the pairs it makes, as the
    // signer beside a build keeps them in the machine's directory: anna's,
    // made by an earlier build, is kept and not made again.
    let keys = atomos_build_signer::Keys::of_a_test_run().expect("a test run's keys");
    let signing = atomos_engine::signing::Signing::new(keys.on_a_thread().expect("a signer"));
    Material::produced(&[want("ssh-anna")], &Given::new(), &signing).expect("an earlier key");
    let material = Material::produced(
        &[want("ssh-anna"), want("ssh-nick")],
        &Given::new(),
        &signing,
    )
    .expect("one kept, one made");
    let written = [
        std::path::PathBuf::from("keys/ssh-nick"),
        std::path::PathBuf::from("keys/ssh-nick.pub"),
    ];
    let mut unwritten = Summary::new("Key material in keys");
    unwritten.row(["ssh-anna", "kept from an earlier build"]);
    unwritten.row([
        "ssh-nick",
        "made now -- this is the only copy of the private half",
    ]);
    let mut expected = unwritten.clone();
    expected.section("Written");
    expected.line("keys/ssh-nick");
    expected.line("keys/ssh-nick.pub");
    assert_eq!(
        super::kept(std::path::Path::new("keys"), &material, &written),
        expected
    );
    // Nothing written: no section for it.
    assert_eq!(
        super::kept(std::path::Path::new("keys"), &material, &[]),
        unwritten
    );
}

/// An image whose vault opens at boot carries the machine's own vault
/// where it has one, and otherwise the vault beside its configuration
/// (Q-115, round 15). Technique: partition -- the machine's own vault; none
/// of its own and none beside. Oracle: `Carried::of`'s documentation;
/// `vault::carried`'s refusal of a vault that is not there.
#[test]
fn an_image_whose_vault_opens_at_boot_carries_the_machine_s_own_or_the_one_beside() {
    use atomos_config::schema::vault::Unlock;
    let directory = tempfile::Builder::new()
        .prefix("atomos-carried-")
        .tempdir()
        .expect("a directory of the test's own");
    let place = crate::reading::Place::File(directory.path().join("gw.atomos.yaml"));
    let own = crate::vault::MachineVault {
        compartment: atomos_vault::compartment::Compartment::machine("gw").expect("a name"),
        written: "the machine's own vault".to_owned(),
        passphrase: atomos_secret::SecretBox::new(Box::from("its passphrase")),
        holds: Vec::new(),
        kept: crate::vault::Kept::Made,
    };
    let carried = super::Carried::of(Unlock::Passphrase, Some(own), &place).expect("its own");
    assert_eq!(carried.vault, "the machine's own vault");
    assert!(carried.own.is_some(), "the machine's own, kept with it");
    let said = super::Carried::of(Unlock::Tpm, None, &place)
        .map(|carried| carried.vault)
        .map_err(|none| atomos_error::said(none.as_ref()));
    assert!(
        said.as_ref().is_err_and(|said| said.starts_with(
            "the configuration's vault opens by its tpm at boot, so the image carries it, and \
             there is no vault to carry at "
        )),
        "{said:?}"
    );
}

#[test]
fn a_build_counts_a_settings_file_s_bond_card_by_card_where_the_ingress_program_judges() {
    // Requirement: a bond only the settings file declares, which
    // validating the configuration cannot see, is counted by its cards
    // once the build binds it, and the build refused where the XDP
    // ingress program's table of interfaces has no room (decision 0086;
    // archreview-r39 R39-10). Technique: boundary (128 and 129 networks
    // tagged on a bond of two cards: 256 and 258 places); oracle:
    // specification -- the table's 256 entries.
    use std::fmt::Write as _;

    let bound = |count: u16| {
        let directory = tempfile::Builder::new()
            .prefix("atomos-room-")
            .tempdir()
            .expect("a directory of the test's own");
        let (mut declared, mut joined) = (String::new(), String::new());
        let mut wired = String::from(
            "hostname: gw\nbonds:\n  - name: trunk\n    sockets: [52:54:00:12:34:56, \
                 52:54:00:12:34:57]\nnetworks:\n",
        );
        for number in 1..=count {
            writeln!(
                declared,
                "  - name: n{number}\n    vlan: {number}\n    internet: none"
            )
            .expect("a string takes what is written");
            // The first, untagged, by DHCP: its client listens there, so
            // the program runs on the bond (D-20261230-2010-6), and every
            // VLAN tagged on that port is entered in its table. The others
            // at a fixed address each: a machine learns its address by DHCP
            // on forty-four networks at most (`LEARNT_AT_MOST`), each
            // lease's rules of their own.
            if number == 1 {
                writeln!(joined, "  - network: n{number}")
            } else {
                writeln!(
                    joined,
                    "  - network: n{number}\n    address: 10.{}.{}.2/24",
                    number / 256,
                    number % 256
                )
            }
            .expect("a string takes what is written");
            writeln!(
                wired,
                "  - network: n{number}\n    socket: trunk\n    tagged: {}",
                number > 1
            )
            .expect("a string takes what is written");
        }
        let project = directory.path().join("atomos.project.yaml");
        let file = directory.path().join("gw.atomos.yaml");
        let settings = directory.path().join("gw.settings.yaml");
        std::fs::write(
            &project,
            atomos_config::recommended::project_of(&format!("networks:\n{declared}")),
        )
        .expect("the project");
        std::fs::write(&file, format!("target: vm\nnetworks:\n{joined}")).expect("the machine");
        std::fs::write(&settings, wired).expect("the settings");
        atomos_config::recommended::write(directory.path()).expect("its choices written");
        let route = atomos_output::Output::new(false).route("Build gw");
        let reading = crate::reading::Reading::on(&route);
        let place = crate::reading::Place::Machine {
            project: crate::reading::resolution(&project).expect("the project reads"),
            name: "gw".to_owned(),
            file,
            whole: false,
        };
        let (display, mut read) =
            crate::reading::checked(&place, &route, &reading).expect("it reads");
        crate::machine::bound(&display, &mut read.config, Some(&settings))
            .map_err(|error| atomos_error::said(error.as_ref()))
    };
    if let Err(why) = bound(128) {
        panic!("256 places fit:\n{why}");
    }
    let why = bound(129).expect_err("258 places");
    assert!(why.contains(" at 258 places "), "{why}");
    assert!(
        why.contains("\"n129\": its places run past the 256 the table holds"),
        "{why}"
    );
}

#[test]
fn what_a_build_made_names_its_files_and_what_it_could_not_keep() {
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "target: vm\ntests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      \
             - from: readings.csv\n        to: /srv/import/readings.csv\n",
    )
    .expect("a configuration");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
    let place = crate::reading::machine_at(
        std::path::Path::new("office/atomos.project.yaml"),
        "gw",
        std::path::Path::new("office/machines/gw.atomos.yaml"),
    );
    let made = Made::of(
        (&config, &place),
        &named,
        (built(), std::collections::BTreeSet::new()),
    );
    assert_eq!(made.uki, std::path::Path::new("out/gw.efi"));
    // Its tests' files' sources, as the configuration it read names them
    // (roadmap M3.151): beside the machine's own file.
    assert_eq!(
        made.sources,
        [atomos_config::inputs::TestSource {
            claim: "tests:imported".to_owned(),
            to: "/srv/import/readings.csv".to_owned(),
            directory: std::path::PathBuf::from("office/machines"),
            from: "readings.csv".to_owned(),
        }]
    );
    assert_eq!(made.class, None);
    assert!(made.vault.is_none());
    let said: Vec<String> = made
        .warnings
        .iter()
        .map(|said| format!("{}: {}", said.warning.entry.id, said.warning.text))
        .collect();
    assert_eq!(
        said,
        ["not-kept: \"Write files\" was built but not kept: the disk is full"]
    );
}

#[test]
fn the_summary_says_how_many_packages_dpkg_installed() {
    let built = built();
    assert_eq!(
        packages_said(&built),
        format!(
            "{} installed by dpkg, the root's among them; each in the record by version and \
                 SHA-256",
            built.manifest.packages.len()
        )
    );
}

#[test]
fn the_summary_names_every_file_a_build_wrote_by_what_it_is_and_its_size() {
    // The UKI and its system, a virtual machine's too: no disk, which
    // the installer writes (decision 0141).
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
        .expect("a configuration");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
    let built = built();
    let what = |rows: &[[String; 3]]| -> Vec<(String, String)> {
        rows.iter()
            .map(|[what, _, file]| (what.clone(), file.clone()))
            .collect()
    };
    let rows = files_said(&named, &built, false);
    let every = [
        ("uki", "out/gw.efi"),
        ("system", "out/gw.root.raw"),
        ("verity", "out/gw.root-verity.raw"),
        ("loader", "out/gw.loader.efi"),
        ("record", "out/gw.manifest.json"),
        ("sbom", "out/gw.cdx.json"),
    ]
    .map(|(what, file)| (what.to_owned(), file.to_owned()));
    assert_eq!(what(&rows), every);
    assert_eq!(rows[0][1], "1 byte");
    assert_eq!(rows[1][1], "4.1\u{a0}kB (4096 bytes)");
    // A single virtual machine's settings, where the build derived them
    // (roadmap M11.8): one row more, last.
    let derived = files_said(&named, &built, true);
    assert_eq!(what(&derived[..6]), every);
    assert_eq!(
        derived[6],
        [
            "settings".to_owned(),
            String::new(),
            "out/gw.derived.settings.yaml".to_owned()
        ]
    );
}

#[test]
fn a_record_is_placed_with_its_root_registered_by_its_bytes_before_it() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-placed-")
        .tempdir()
        .expect("a directory of the test's own");
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    let output = directory.path().join("out/gw.efi");
    std::fs::create_dir_all(directory.path().join("out")).expect("made");
    let named = placing::Named::new(Some(&output), &config);
    let cache = directory.path().join("cache");
    let command = crate::cache::Commanding::taken(Some(&cache), crate::cache::Caps::default())
        .expect("taken");
    let caching = crate::cache::Caching::opened(&command, false, &named.record()).expect("opened");
    let route = atomos_output::Output::new(false).route("Build gw");
    let steps = (
        route.add("Write build record and SBOM"),
        route.add("Move outputs into place"),
    );
    let mut built = built();
    // The settings an earlier build derived beside it, which this one
    // derives none of: taken away with its files in place (roadmap
    // M11.8).
    std::fs::write(named.settings(), "hostname: gw\n").expect("written");
    super::placed_with_record(
        (&route, &BTreeMap::new(), &super::Spending::new()),
        steps,
        (placing::Placing::default(), &caching, (None, None)),
        (&named, &mut built),
    )
    .expect("placed");
    assert!(!named.settings().exists(), "taken away");
    assert_eq!(
        std::fs::read(named.record()).expect("placed"),
        built.manifest.json().as_bytes()
    );
    let roots = atomos_cache::roots::Roots::of(&cache).all();
    assert_eq!(roots.len(), 1, "{roots:?}");
    let root = roots[0].root.as_ref().expect("reads");
    assert_eq!(
        root.anchor,
        atomos_cache::roots::Anchor::File(named.record())
    );
    assert!(root.live(), "its record's bytes, in place");
    // Registered by the bytes laid beside the images, byte for byte: the
    // record is serialised once.
    assert_eq!(
        root.identity.as_ref().expect("a file's root").digest,
        atomos_cryptography::digest::content(&std::fs::read(named.record()).expect("placed"))
    );
}

#[test]
fn the_record_keeps_each_step_that_ended_with_the_time_its_line_said() {
    use atomos_output::Ended;
    use atomos_output::timeline::Timed;
    let route = atomos_output::Output::new(false).route("Build gw");
    let read = route.add_timed("Read configuration", Timed::phase("check"));
    let step = Timed {
        phase: "step",
        module: Some("packages"),
    };
    let installed = route.add_timed("Install packages: vim", step);
    let recording = route.add_timed("Write build record and SBOM", Timed::phase("record"));
    route.plan();
    route.begin(read);
    route.end(read, Ended::Done);
    // The plan's step, ended by the engine with its key, as the build's
    // leg hears it.
    let leg = super::Leg::from(&route, installed);
    atomos_engine::progress::Progress::began(&leg, 0);
    atomos_engine::progress::Progress::ended(
        &leg,
        0,
        atomos_engine::progress::Ended::FromTheCache {
            key: "5f1d".to_owned(),
        },
    );
    // What the engine's stage spent, heard by its place on the route: the
    // engine's first stage is the route's step of the packages.
    let engine = atomos_engine::spent::Spent {
        wall: std::time::Duration::from_millis(5),
        user: std::time::Duration::from_millis(3),
        ..atomos_engine::spent::Spent::default()
    };
    atomos_engine::progress::Progress::spent(&leg, 0, &engine);
    let spent = atomos_engine::manifest::Spent::from(&engine);
    route.begin(recording);

    let durations = super::durations(&route, &leg.keys(), &leg.spending());
    let said = route.timings();
    assert_eq!(
        durations
            .iter()
            .map(|timing| (
                timing.step.as_str(),
                timing.key.as_deref(),
                timing.phase,
                timing.module,
                timing.outcome,
                timing.spent
            ))
            .collect::<Vec<_>>(),
        [
            ("Read configuration", None, "check", None, "ran", None),
            (
                "Install packages: vim",
                Some("5f1d"),
                "step",
                Some("packages"),
                "cached",
                Some(spent)
            ),
        ],
        "the record's own step, still running, is not among them; the plan's under its key"
    );
    for (timing, line) in durations.iter().zip(&said) {
        assert_eq!(
            u128::from(timing.microseconds),
            line.took.as_micros(),
            "{}",
            timing.step
        );
    }
}

/// Verifies: REQ-ENGINE-12. Technique: state transition -- no record
/// before, then the record of the same build before. Oracle: what the build
/// says of why each step ran ([`ran_because`]), which its record keeps line
/// for line.
#[test]
fn a_build_places_its_files_and_reads_the_record_of_the_build_before() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-placed-")
        .tempdir()
        .expect("a directory of the test's own");
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    let output = directory.path().join("gw.efi");
    let named = placing::Named::new(Some(&output), &config);
    let command = crate::cache::Commanding::taken(
        Some(&directory.path().join("cache")),
        crate::cache::Caps::default(),
    )
    .expect("taken");
    let caching = crate::cache::Caching::opened(&command, false, &named.record()).expect("opened");
    // A single virtual machine's, whose settings the build derived and
    // placed beside the rest (roadmap M11.8).
    let derived = atomos_settings::Settings::derived("office", "gw", ["lan"]);
    // A build placed, each a build of its own; what it says of why its
    // steps ran, and what its record keeps of it.
    let placed = |mut built: Built| {
        let route = atomos_output::Output::new(false).route("Build gw");
        let read = route.add("Read configuration and resolve variables");
        let steps = (
            route.add("Write build record and SBOM"),
            route.add("Move outputs into place"),
        );
        route.begin(read);
        route.end(read, atomos_output::Ended::Done);
        super::placed_with_record(
            (&route, &BTreeMap::new(), &super::Spending::new()),
            steps,
            (
                placing::Placing::default(),
                &caching,
                (Some(&derived), None),
            ),
            (&named, &mut built),
        )
        .expect("placed");
        let said = ran_because(&built).expect("a step ran");
        let record: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(named.record()).expect("its record"))
                .expect("JSON");
        let kept: Vec<atomos_json::Value> = (record["steps"].as_array().expect("its steps"))
            .iter()
            .filter(|step| step["from_cache"] == false)
            .map(|step| step["ran_because"].clone())
            .collect();
        (said, kept, built)
    };
    // The first build: no build before it, and its files in place.
    let (said, kept, once) = placed(built());
    let mut first = Summary::new("Why steps ran");
    first.row(["Write files", "no build here before"]);
    assert_eq!(
        (said, kept),
        (first, vec![atomos_json::json!("first_build")])
    );
    let record = once.manifest.json().into_bytes();
    for (path, _) in super::beside_the_images(
        &named,
        (&once.manifest, &record),
        (&once.system, None),
        Some(&derived),
    ) {
        assert!(path.is_file(), "{}", path.display());
    }
    assert_eq!(
        atomos_settings::Settings::read(
            &std::fs::read_to_string(named.settings()).expect("placed")
        )
        .expect("settings"),
        derived,
        "the settings derived, as the settings file's one reader reads them"
    );
    // Its record placed with the steps that ended before it, and not
    // its own.
    let record: atomos_json::Value =
        atomos_json::from_str(&std::fs::read_to_string(named.record()).expect("its record"))
            .expect("JSON");
    assert_eq!(
        record["durations"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|timing| timing["step"].as_str())
            .collect::<Vec<_>>(),
        [Some("Read configuration and resolve variables")]
    );
    // The next: the record it replaces read first, the build before, of
    // the same steps -- its result let go from the cache.
    let (said, kept, _) = placed(built());
    let mut next = Summary::new("Why steps ran");
    next.row([
        "Write files",
        "the same step, its result let go from the cache",
    ]);
    assert_eq!((said, kept), (next, vec![atomos_json::json!("let_go")]));
}

#[test]
fn the_settings_an_earlier_build_derived_go_where_this_one_derives_none_but_given() {
    // Requirement: what stays beside an image is of that image (roadmap
    // M11.8). Technique: decision table -- derived or not, a file given
    // or not, the file given the one there or another. Oracle: the
    // settings taken away, or none.
    let directory = tempfile::Builder::new()
        .prefix("atomos-stale-")
        .tempdir()
        .expect("a directory of the test's own");
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    let named = placing::Named::new(Some(&directory.path().join("gw.efi")), &config);
    let there = named.settings();
    std::fs::write(&there, "hostname: gw\n").expect("written");
    let other = directory.path().join("gw.settings.yaml");
    std::fs::write(&other, "hostname: gw\n").expect("written");
    assert_eq!(super::stale_settings(&named, true, None), None);
    assert_eq!(
        super::stale_settings(&named, false, None),
        Some(there.clone())
    );
    assert_eq!(
        super::stale_settings(&named, false, Some(other.as_path())),
        Some(there.clone())
    );
    assert_eq!(
        super::stale_settings(&named, false, Some(there.as_path())),
        None
    );
    // Given by another path to the same file: the same file.
    let around = directory.path().join(".").join("gw.derived.settings.yaml");
    assert_eq!(
        super::stale_settings(&named, false, Some(around.as_path())),
        None
    );
}

#[test]
fn beside_the_images_go_the_system_for_a_slot_and_the_record() {
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
    let built = built();
    let record = built.manifest.json().into_bytes();
    let beside = beside_the_images(
        &named,
        (&built.manifest, &record),
        (&built.system, None),
        None,
    );
    assert_eq!(beside[0].0, named.system());
    assert_eq!(&*beside[0].1, built.system.image.as_slice());
    assert_eq!(beside[1].0, named.verity());
    assert_eq!(&*beside[1].1, built.system.verity.partition.as_slice());
    assert_eq!(beside[2].0, named.loader());
    assert_eq!(&*beside[2].1, built.system.loader.as_slice());
    assert_eq!(beside[3].0, named.record());
    assert_eq!(&*beside[3].1, built.manifest.json().as_bytes());
    assert_eq!(beside[4].0, named.sbom());
    assert_eq!(beside.len(), 5);
    // And a single virtual machine's settings, where the build derived
    // them: the settings file's one writer's bytes (roadmap M11.8).
    let derived = atomos_settings::Settings::derived("office", "gw", ["lan", "storage"]);
    let beside = beside_the_images(
        &named,
        (&built.manifest, &record),
        (&built.system, None),
        Some(&derived),
    );
    assert_eq!(beside.len(), 6);
    assert_eq!(beside[5].0, named.settings());
    assert_eq!(&*beside[5].1, derived.written().as_bytes());
}

/// Verifies: REQ-CONTAINER-105, REQ-CONTAINER-106. Technique:
/// specification-based, a build that packed one image. Oracle:
/// specification -- the layout the bytes the engine packed, and each
/// image's bill the bytes the engine makes of the record, each under its
/// own name beside the image's in the build's output directory.
#[test]
fn beside_the_images_go_the_container_images_packed_and_each_image_s_bill() {
    use atomos_modulekit::module::Packs;
    use atomos_oci::layer::{Kind, Present};

    const IDENTITY: Packs = Packs {
        name: "identity-server",
        program: &atomos_programs::POOLS,
        arguments: &[],
        user: std::num::NonZeroU32::new(65_532).expect("not nought"),
        group: 65_532,
    };
    let base = atomos_oci::image::Layer::of(&[Present {
        path: "usr".to_owned(),
        kind: Kind::Directory,
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: std::collections::BTreeMap::new(),
    }])
    .expect("a base layer");
    let programs = atomos_engine::deliver::Programs::from([(
        IDENTITY.program.name.to_owned(),
        b"\x7fELF pools".to_vec(),
    )]);
    let packed = atomos_engine::containers::asked(vec![IDENTITY], &programs, Some(&base))
        .expect("asked")
        .expect("an image asked")
        .packed(&atomos_engine::store::Cache::none())
        .expect("packed");
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
    let mut built = built();
    built.manifest.containers = Some(manifest::Containers::of(
        &packed,
        &atomos_engine::sbom::crates::Lists::new(),
    ));
    let manifest = built.manifest.writing();
    let record = manifest.json().into_bytes();
    let beside = beside_the_images(
        &named,
        (&manifest, &record),
        (&built.system, Some(&packed)),
        None,
    );
    assert_eq!(beside.len(), 7);
    assert_eq!(beside[5].0, named.containers());
    assert_eq!(beside[5].0, std::path::Path::new("out/gw.containers.tar"));
    assert_eq!(&*beside[5].1, packed.archive.bytes.as_slice());
    let image = &manifest.containers.as_ref().expect("the images").images[0];
    assert_eq!(
        beside[6].0,
        std::path::Path::new("out/gw.container-identity-server.cdx.json")
    );
    assert_eq!(beside[6].0, named.container_bill("identity-server"));
    assert_eq!(
        &*beside[6].1,
        atomos_engine::sbom::container(&manifest, image).as_bytes()
    );
}

#[test]
fn a_file_s_size_is_said_in_decimal_units_and_in_bytes_for_a_script() {
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
        .expect("a configuration");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
    let built = Built {
        bytes: 286_882_304,
        ..built()
    };
    assert_eq!(
        files_said(&named, &built, false)[0][1],
        "287\u{a0}MB (286882304 bytes)"
    );
}

#[test]
fn the_summary_says_where_the_packages_came_from_and_when_not_now() {
    let source = || "Debian's archive".to_owned();
    assert_eq!(archive_said(&Asked::Nothing), None);
    assert_eq!(
        archive_said(&Asked::Answered {
            source: source(),
            state: [1; 32],
            releases: Vec::new(),
        })
        .as_deref(),
        Some("Debian's archive, asked now")
    );
    assert_eq!(
        archive_said(&Asked::Recorded {
            source: source(),
            state: [1; 32],
            releases: Vec::new(),
        })
        .as_deref(),
        Some("Debian's archive, as recorded, from snapshot.debian.org")
    );
    for unanswered in [
        Asked::Remembered {
            source: source(),
            state: [1; 32],
            releases: Vec::new(),
            since: UNIX_EPOCH,
            why: "offline".to_owned(),
        },
        Asked::Unknown {
            source: source(),
            why: "offline".to_owned(),
        },
    ] {
        assert_eq!(
            archive_said(&unanswered).as_deref(),
            Some("Debian's archive, NOT ANSWERED -- see the warning below")
        );
    }
}

/// A list of one crate, `name`, as a release writes it.
fn list_of(name: &str) -> String {
    format!(
        "# The crates a program is built from\n{name} 1.0.0 {} required\n",
        "ab".repeat(32)
    )
}

/// Each program's list of `lists` written in the programs' directory `at`,
/// where a release lays it ([`atomos_engine::sbom::crates::list`]): a
/// tree of its own, which no move of the repository's crates moves.
fn listed(at: &std::path::Path, lists: &[(&str, &str)]) {
    for (program, text) in lists {
        let path = atomos_engine::sbom::crates::list(at, program);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
}

/// Each program of `lists` with each crate of its list, in order.
fn names(lists: &atomos_engine::sbom::crates::Lists) -> Vec<(String, String)> {
    lists
        .iter()
        .flat_map(|(program, list)| {
            list.iter()
                .map(move |linked| (program.clone(), linked.name.clone()))
        })
        .collect()
}

/// The programs `names` taken, each with what every machine's modules
/// run: every image's programs but the init, which the boot carries --
/// the time service, atomos Setup's install program, the power service,
/// the health watch and the agent.
fn taken(names: &[&str]) -> atomos_engine::deliver::Programs {
    names
        .iter()
        .copied()
        .chain(
            atomos_programs::every_image()
                .into_iter()
                .filter(|program| **program != atomos_programs::INIT)
                .map(|program| program.name),
        )
        .map(|name| (name.to_owned(), Vec::new()))
        .collect()
}

#[test]
fn each_program_taken_is_built_from_the_list_beside_it_and_one_without_from_none() {
    // Requirement: the bill names, beneath each program the image
    // holds -- the init, those its modules run and the atomos Desktop's
    // -- the crates of the list the release wrote beside it, and makes
    // up none where no list is (roadmap M4.102). Technique: one of each
    // way a program is in the directory `--programs` names -- taken with
    // a list, taken without one, not taken, laid with the desktop.
    // Oracle: the lists written here.
    let at = tempfile::tempdir().expect("a directory");
    listed(
        at.path(),
        &[
            ("atomos-init", &list_of("thiserror")),
            ("atomos-time", &list_of("serde")),
            ("atomos-power", &list_of("rustix")),
            ("atomos-pools", &list_of("libc")),
            ("atomos-node", &list_of("prost")),
            ("atomos-compositor", &list_of("smallvec")),
            ("atomos-reflect", &list_of("hex")),
        ],
    );
    let asked = crate::program::Where {
        programs: Directory::named(at.path()),
        ..crate::program::Where::default()
    };
    // The updater, the feeds' fetcher, the loader, the keyring and the
    // dynamic DNS client taken, with no list written for them.
    let booted = super::Booted {
        init: Vec::new(),
        manual: None,
        desktop: None,
        line: atomos_engine::taken::Line::default(),
    };
    let beside = [
        atomos_programs::UPDATE.name,
        atomos_programs::FEEDS.name,
        atomos_programs::INGRESS.name,
        atomos_programs::KEYRING.name,
        atomos_programs::DYNDNS.name,
    ];
    let programs = taken(&[&beside[..], &[atomos_programs::POOLS.name]].concat());
    let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
    assert_eq!(
        names(&lists),
        [
            ("atomos-init".to_owned(), "thiserror".to_owned()),
            ("atomos-node".to_owned(), "prost".to_owned()),
            ("atomos-pools".to_owned(), "libc".to_owned()),
            ("atomos-power".to_owned(), "rustix".to_owned()),
            ("atomos-time".to_owned(), "serde".to_owned())
        ]
    );
    // Taken, its list is read; the pools not taken, theirs is not.
    let programs = taken(&[&beside[..], &[atomos_programs::REFLECT.name]].concat());
    let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
    assert_eq!(
        lists.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "atomos-init",
            "atomos-node",
            "atomos-power",
            "atomos-reflect",
            "atomos-time"
        ]
    );
    // Only what every machine's modules run taken, the time service,
    // the power service and the agent: their lists and the init's.
    let lists = super::built_from(&asked, (&booted, &taken(&[]))).expect("read");
    assert_eq!(
        lists.keys().map(String::as_str).collect::<Vec<_>>(),
        ["atomos-init", "atomos-node", "atomos-power", "atomos-time"]
    );
    // The desktop's programs, by the lists in the same directory: the
    // compositor's read, the other programs' -- with none written --
    // none.
    desktop_laid_in(at.path());
    let with_its_desktop = super::Booted {
        init: Vec::new(),
        manual: None,
        desktop: Some(asked.programs.desktop().expect("the desktop laid")),
        line: atomos_engine::taken::Line::default(),
    };
    let lists = super::built_from(&asked, (&with_its_desktop, &taken(&[]))).expect("read");
    assert_eq!(
        names(&lists),
        [
            ("atomos-compositor".to_owned(), "smallvec".to_owned()),
            ("atomos-init".to_owned(), "thiserror".to_owned()),
            ("atomos-node".to_owned(), "prost".to_owned()),
            ("atomos-power".to_owned(), "rustix".to_owned()),
            ("atomos-time".to_owned(), "serde".to_owned())
        ]
    );
    // The reflector taken, its list is read as every other program's:
    // the record names it with its crates (line K's first run on real
    // machines named it without, 2026-12-23).
    let programs = taken(&[atomos_programs::REFLECT.name]);
    let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
    assert_eq!(
        names(&lists),
        [
            ("atomos-init".to_owned(), "thiserror".to_owned()),
            ("atomos-node".to_owned(), "prost".to_owned()),
            ("atomos-power".to_owned(), "rustix".to_owned()),
            ("atomos-reflect".to_owned(), "hex".to_owned()),
            ("atomos-time".to_owned(), "serde".to_owned())
        ]
    );
}

#[test]
fn every_program_an_image_takes_is_recorded_with_the_list_beside_it() {
    // Requirement: the record names each program of atomos's an image
    // takes with the crates its release listed beside it (roadmap
    // M4.102) -- atomos-reflect once taken and not read (line K's first
    // run on real machines, 2026-12-23). Technique: exhaustive over the
    // package's programs for images, every one taken. Oracle: the
    // package's assets, an independent list -- but the test daemon,
    // which a test's own layer lays, never a build, and the device
    // signer, in no image until a module asks it (docs/releases.md).
    let at = tempfile::tempdir().expect("a directory");
    let programs = crate::shipped::released_for_images();
    assert!(programs.len() >= 9, "{programs:?}");
    for program in &programs {
        listed(at.path(), &[(program.as_str(), &list_of("libc"))]);
    }
    let asked = crate::program::Where {
        programs: Directory::named(at.path()),
        ..crate::program::Where::default()
    };
    let booted = super::Booted {
        init: Vec::new(),
        manual: None,
        desktop: None,
        line: atomos_engine::taken::Line::default(),
    };
    // Every one taken that a build takes: the init always, the test
    // daemon never.
    let taken: atomos_engine::deliver::Programs = programs
        .iter()
        .filter(|program| {
            *program != atomos_programs::INIT.name && *program != atomos_programs::TESTD.name
        })
        .map(|program| (program.clone(), Vec::new()))
        .collect();
    let lists = super::built_from(&asked, (&booted, &taken)).expect("read");
    let expected: Vec<&str> = programs
        .iter()
        .map(String::as_str)
        .filter(|program| *program != atomos_programs::TESTD.name)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(
        lists.keys().map(String::as_str).collect::<Vec<_>>(),
        expected
    );
}

#[test]
fn a_list_beside_a_program_that_is_no_list_is_refused_naming_it() {
    // Requirement: a list the release did not write is said, never
    // read in part or passed over (roadmap M4.102). Technique: one
    // breaker of each kind -- no list's lines, no file to read. Oracle:
    // the refusal's words.
    let at = tempfile::tempdir().expect("a directory");
    listed(at.path(), &[("atomos-init", "anyhow 1.0.0\n")]);
    std::fs::create_dir_all(
        atomos_engine::sbom::crates::list(at.path(), "atomos-pools").join("inside"),
    )
    .expect("made");
    let programs = Directory::named(at.path());
    let said = atomos_error::said(
        programs
            .crates([atomos_programs::INIT.name])
            .expect_err("refused")
            .as_ref(),
    );
    assert!(
        said.contains(&format!(
            "{} is no list",
            atomos_engine::sbom::crates::list(at.path(), "atomos-init").display()
        )) && said.contains("release_crates")
            && said.contains("line 1 is no crate"),
        "{said}"
    );
    let said = atomos_error::said(
        programs
            .crates([atomos_programs::POOLS.name])
            .expect_err("a directory")
            .as_ref(),
    );
    assert!(
        said.starts_with(&format!(
            "cannot read {}/crates/atomos-pools: ",
            at.path().display()
        )),
        "{said}"
    );
}

/// Verifies: REQ-BUILD-785. Technique: scenario (a build that stops right
/// after its key material). Oracle: specification (§6a: the operator is
/// told the moment a private key is written; the enginesigning interdiff
/// review's finding 1). An account's pair the signer makes is written as it
/// is made, at "Generate key material", and a build that fails after that
/// step leaves it, which the next build reads as kept: both of its files are
/// said as the step ends, before anything after it can stop the build --
/// and a pair kept from before is not said again.
#[test]
fn a_pair_the_signer_makes_is_said_as_it_is_made_before_anything_can_stop_the_build() {
    let kept_in = tempfile::tempdir().expect("a directory");
    let signing = crate::signer::of_a_run().expect("a run's signer");
    let wants = [atomos_engine::material::Want {
        name: "ssh-nick".to_owned(),
        comment: "nick@gw".to_owned(),
        kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
    }];
    let (output, kept) = atomos_output::Output::kept(false);
    let route = output.route("Build gw");
    let made = super::key_material((&route, &signing), kept_in.path(), &wants).expect("made");
    assert_eq!(made.fresh(), ["ssh-nick"]);
    let status = kept.status();
    let private = kept_in.path().join("ssh-nick");
    assert!(
        status.contains(&format!(
            "note: made the pair ssh-nick: its private half is {}, its public half {}.pub -- \
             this is the only copy of the private half",
            private.display(),
            private.display()
        )),
        "{status}"
    );

    // Asked again, the signer has it: kept, and said of nothing.
    let (output, kept) = atomos_output::Output::kept(false);
    let route = output.route("Build gw");
    let again = super::key_material((&route, &signing), kept_in.path(), &wants).expect("kept");
    assert!(again.fresh().is_empty(), "{:?}", again.fresh());
    let status = kept.status();
    assert!(!status.contains("made the pair"), "{status}");
}

/// Verifies: REQ-BUILD-785. Technique: fault injection (the second of two
/// requests refused). Oracle: specification (§6a; the enginesigning
/// interdiff review 2's finding 1). The signer writes each pair as it
/// answers it: one it made before a later request of the same step fails is
/// said with both of its files all the same, and the step fails naming the
/// one refused.
#[test]
fn a_pair_made_before_a_refused_request_is_said_though_the_step_fails() {
    let kept_in = tempfile::tempdir().expect("a directory");
    let signing = crate::signer::of_a_run().expect("a run's signer");
    let account = |name: &str| atomos_engine::material::Want {
        name: name.to_owned(),
        comment: "an account of gw".to_owned(),
        kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
    };
    let wants = [account("ssh-alice"), account("ssh-.bob")];
    let (output, kept) = atomos_output::Output::kept(false);
    let route = output.route("Build gw");
    let refused = super::key_material((&route, &signing), kept_in.path(), &wants)
        .map(|_| ())
        .expect_err("ssh-.bob is no account's");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("ssh-.bob"), "{said}");
    let status = kept.status();
    let alice = kept_in.path().join("ssh-alice");
    assert!(
        status.contains(&format!(
            "note: made the pair ssh-alice: its private half is {}, its public half {}.pub -- \
             this is the only copy of the private half",
            alice.display(),
            alice.display()
        )),
        "{status}"
    );
    assert!(!status.contains("made the pair ssh-.bob"), "{status}");
}

/// The table of the commands given the build's grant, a golden of its
/// own: a command added to it is a change a review reads.
const BUILDING: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/golden/building/granted.txt"
);

/// Verifies: REQ-CONFIG-724. Technique: golden file over every command
/// that builds an image, each held to the grant it is given. Oracle: the
/// coordinator's rule of 2026-12-30 (R139-7) -- `build`, `test`,
/// `install` and `publish` run the commands, every other verb none: the
/// table is the blessed one, and each command in it runs every command a
/// variable names. The table is written from [`super::Building::EVERY`],
/// which the enum's one declaration makes of every verb it declares: a
/// command added there fails the golden until it is blessed.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the table of the commands given the build's grant, asked of each (R139-7)"
)]
fn the_commands_given_the_build_s_grant_are_the_blessed_table() {
    let mut table = String::from(
        "# The commands that build an image, given the build's grant to run each\n\
         # command a variable names (R139-7). Every other verb runs none.\n",
    );
    for &verb in super::Building::EVERY {
        assert!(
            matches!(
                super::granted(verb),
                atomos_engine::variables::Commands::Run(_)
            ),
            "{}",
            verb.said()
        );
        table.push_str(verb.said());
        table.push('\n');
    }
    atomos_testkit::golden::held(BUILDING, table);
}

/// Verifies: REQ-CONFIG-724. Technique: one configuration whose variable
/// is a command that prints, read as `validate` reads it and as a build
/// does. Oracle: R139-7 -- a build is made of values: a reading that ran
/// no command is refused at the build's door, naming the variable and
/// `atomos build`; the build's own reading holds what the command printed,
/// never the stand-in.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a build's reading, with the build's grant, beside one without (R139-7)"
)]
fn a_build_is_made_of_what_the_command_printed_and_never_of_its_stand_in() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-valued-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = directory.path().join("gw.atomos.yaml");
    std::fs::write(&file, "target: vm\n").expect("a configuration");
    atomos_config::recommended::write(&file).expect("its choices written");
    let mut text = std::fs::read_to_string(&file).expect("read");
    text.push_str(
        "variables:\n  - name: release\n    command: [/usr/bin/printf, '2.4.1']\n\
         description: \"release ${release}\"\n",
    );
    std::fs::write(&file, text).expect("its variable");
    let place = crate::reading::Place::File(file);
    let route = atomos_output::Output::new(false).route("Build gw");
    let (display, read) =
        crate::reading::checked(&place, &route, &crate::reading::Reading::on(&route))
            .expect("it reads");
    let valued = |display: &str, read: &crate::reading::Read| {
        crate::reading::valued(read.variables.iter().map(|filled| (display, filled)))
    };
    let refused = valued(&display, &read).expect_err("a stand-in is no value");
    let refused = atomos_error::said(refused.as_ref());
    assert!(
        refused.contains("\"release\" is a command's value, not run here")
            && refused.contains("`atomos build` runs /usr/bin/printf 2.4.1"),
        "{refused}"
    );
    let (display, read) = crate::reading::checked_with(
        &place,
        &route,
        &crate::reading::Reading::on(&route),
        super::granted(super::Building::Build),
    )
    .expect("it reads");
    valued(&display, &read).expect("every value had");
    assert_eq!(
        read.config
            .description
            .as_ref()
            .map(|description| description.value.as_str()),
        Some("release 2.4.1")
    );
}
