// SPDX-License-Identifier: Apache-2.0

//! The tests of `atomos build`: the route a build takes and what the
//! operator keeps of it, on a project's machines and the refusals before
//! anything is written -- set apart from the module they test for its
//! length alone.

#![cfg(test)]

use std::time::UNIX_EPOCH;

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
    Made, archive_said, beside_the_images, files_said, kept, packages_said, placing, ran_because,
    shown, sized, testable, toolchain, version_asked, why_ran,
};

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
    leg.ended(0, Ended::Ran);
    leg.began(1);
    leg.began(2);
    leg.ended(1, Ended::FromTheCache);
    assert_eq!(*leg.running(), [2]);
    leg.failed();
    assert!(leg.running().is_empty());
    // Failed once: a second failure finds nothing running.
    leg.failed();
    assert!(leg.running().is_empty());
}

/// The rows of the table titled `title` in a transcript of the page
/// `text`, the first after the line `after` -- each its label and its
/// text, a row's text written over several lines joined -- and the
/// table's lines' width.
fn table(text: &str, after: &str, title: &str) -> (Vec<[String; 2]>, usize) {
    let opening = format!("\u{250c}\u{2500} {title} ");
    let mut lines = text
        .lines()
        .skip_while(|line| !line.contains(after))
        .skip_while(|line| !line.starts_with(&opening));
    let width = lines.next().map_or(0, |line| line.chars().count());
    let mut rows: Vec<[String; 2]> = Vec::new();
    for line in lines.take_while(|line| line.starts_with('\u{2502}')) {
        let inner = line
            .trim_start_matches('\u{2502}')
            .trim_end_matches('\u{2502}')
            .trim_end();
        let inner = inner.strip_prefix(' ').unwrap_or(inner);
        match inner.split_once("  ") {
            Some((label, said)) if !label.trim().is_empty() => {
                rows.push([label.to_owned(), said.trim().to_owned()]);
            }
            _ => {
                if let Some(last) = rows.last_mut() {
                    last[1] = format!("{} {}", last[1], inner.trim());
                }
            }
        }
    }
    (rows, width)
}

/// The build of the office's gateway docs/cli.md shows ends with what
/// its image needs of a machine, as the configuration derives it for
/// the boot image that transcript shows (C-DOCS-4): the page held to the
/// one source, never to a copy of its numbers.
///
/// Verifies: STD-DOC-17, STD-UNI-05.
#[test]
fn the_page_s_build_ends_with_the_requirements_its_configuration_derives() {
    let page = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cli.md"),
    )
    .expect("docs/cli.md");
    let gateway = "examples/office/gw01.atomos.yaml";
    let (built, _) = table(&page, gateway, "Build complete");
    let uki: u64 = built
        .iter()
        .find(|[label, _]| label == "Boot image")
        .and_then(|[_, said]| {
            said.split_once('(')?
                .1
                .strip_suffix(" bytes)")?
                .parse()
                .ok()
        })
        .expect("the transcript's boot image, to the byte");
    let (shown, width) = table(&page, gateway, super::NEEDS);
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/office/atomos.project.yaml");
    let (config, _) = crate::reading::assembled(&project, "gw01").expect("assembled");
    let requirements = atomos_config::requirements::derived(
        &config,
        &atomos_config::requirements::Image {
            uki,
            fixed: atomos_image::disk::BOOT_DISK,
        },
    );
    assert_eq!(shown, requirements.rows());
    assert_eq!(width, 100, "the width every table of the page is shown at");
    assert!(
        built.iter().all(|[label, _]| label != "Memory"),
        "said once, in its own table"
    );
}

/// A machine bound on the sockets it names is claimed, and its
/// protection matrix read, as it is bound: a VLAN its socket carries
/// untagged is judged by no tag, a tagged one still is (Q-052, Q-494).
#[test]
fn a_machine_bound_on_its_sockets_is_claimed_and_its_matrix_read_as_bound() {
    // Technique: state transition, read then bound. Oracle: the
    // gateway fixture's file, which carries `dmz` untagged and `voice`
    // tagged; the ingress program judges a frame by its tag alone
    // (`ingress:judged`). Its `updates` line is left out: the project
    // admits no administrator here, which a push needs.
    let directory = tempfile::Builder::new()
        .prefix("atomos-bound-")
        .tempdir()
        .expect("a directory of the test's own");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/machines/gateway");
    atomos_testkit::mode::copied(
        fixture.join("atomos.project.yaml"),
        directory.path().join("atomos.project.yaml"),
    )
    .expect("the project");
    // The `updates` block is left out whole: its key's line and the lines
    // indented under it, as the canonical form writes a block.
    let mut within_updates = false;
    let machine: String = std::fs::read_to_string(fixture.join("gateway.atomos.yaml"))
        .expect("the machine")
        .lines()
        .filter(|line| {
            within_updates =
                line.starts_with("updates:") || (within_updates && line.starts_with(' '));
            !within_updates
        })
        .flat_map(|line| [line, "\n"])
        .collect();
    std::fs::write(directory.path().join("gateway.atomos.yaml"), machine)
        .expect("the machine written");
    let located = crate::reading::located(Some(directory.path())).expect("the project");
    let places =
        crate::reading::chosen(located.places, &["gateway".to_owned()]).expect("its machine");
    let route = atomos_output::Output::new(false).route("Build gateway");
    let reading = crate::reading::Reading::on(&route);
    let (display, mut read) =
        crate::reading::checked(&places[0], &route, &reading).expect("it reads");
    let judged = |read: &crate::reading::Read, network: &str| {
        let id = format!("ingress:judged/{network}");
        let claimed = crate::reading::derived(&display, &read.config).expect("it claims");
        (
            claimed.claims.iter().any(|claim| claim.id == id),
            claimed.protection.said().contains(&format!("`{id}`")),
        )
    };
    // Unbound, every VLAN is a tag on its socket.
    assert_eq!(judged(&read, "dmz"), (true, true));
    super::bound_where_asked(&route, &display, &mut read, None).expect("it binds");
    assert_eq!(judged(&read, "dmz"), (false, false));
    assert_eq!(judged(&read, "voice"), (true, true));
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
    let (display, read) =
        crate::reading::checked(&crate::reading::Place::File(file.clone()), &route, &reading)
            .expect("it reads");
    let claimed = crate::reading::derived(&display, &read.config).expect("it claims");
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
            )
            .expect("a key");
        }
        // An anchor held where the build made key material, none where
        // it made none.
        let held = if material {
            vec![std::path::PathBuf::from("authorities/example.pem")]
        } else {
            Vec::new()
        };
        let done = super::finished(
            (&file, &display, &named),
            ((&read, &claimed), &built),
            (std::path::Path::new("keys"), &[], &held, &[]),
            (None, None),
        );
        let tables = super::tables(&done, &route);
        // The summary, why its step ran -- no build before it -- the key
        // material where it was made, and what a machine needs last.
        assert_eq!(tables.len(), 3 + usize::from(material));
        assert!(format!("{:?}", tables[1]).contains("\"Why steps ran\""));
        assert_eq!(tables.last(), Some(&expected));
        let summary = format!("{:?}", tables[0]);
        assert!(!summary.contains("\"Processors\""));
        assert_eq!(
            summary.contains(
                "an anchor holding an organisation's authority to the project's domain and \
                     its cross-certificate, made now and kept in authorities/example.pem"
            ),
            material,
            "{summary}"
        );
    }
}

#[test]
fn a_version_asked_for_is_a_minute_written_as_one_or_refused() {
    assert_eq!(version_asked(None).expect("none asked"), None);
    assert_eq!(
        version_asked(Some("20261214T0517Z".into())).expect("asked"),
        Some("20261214T0517Z".to_owned())
    );
    for wrong in [
        "20261214T0517",
        "2026-12-14",
        "20261214T2517Z",
        "00000101T0000Z",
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

/// A build loads the key material it wants from where it
/// keeps it, and makes that directory ready for what it makes, before
/// anything is built -- or stops, naming the directory (§13, `given` and
/// `ready`). Technique: partition of the directory -- under a file, so
/// that nothing in it can be read; one that cannot be made; one that can.
/// Oracle: the refusal says which of the two failed and where; where it
/// can, the pair wanted is made now.
#[test]
fn a_build_s_material_is_loaded_and_made_ready_or_refused_naming_where() {
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_engine::material::Want;
    let directory = tempfile::Builder::new()
        .prefix("atomos-key-material-")
        .tempdir()
        .expect("a directory of the test's own");
    let mut config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n").expect("parses");
    let wants = [Want {
        name: "ssh-nick".to_owned(),
        comment: "nick@gw".to_owned(),
        kind: KeyKind::AccountSsh,
    }];
    let route = atomos_output::Output::new(false).route("Build gw");
    let file = directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let under = file.join("keys");
    let Err(unread) = super::key_material(&route, &under, &wants, &mut config) else {
        panic!("nothing under a file can be read");
    };
    let said = atomos_error::said(unread.as_ref());
    assert!(
        said.starts_with(&format!("reading the material in {}: ", under.display())),
        "{said}"
    );
    let (made, handed) =
        super::key_material(&route, &directory.path().join("keys"), &wants, &mut config)
            .expect("made");
    assert_eq!(made.fresh(), ["ssh-nick"]);
    assert!(handed.is_empty(), "no peer of the build's");

    // Root may write anywhere, its permissions or not: what follows only
    // where this is not root.
    if atomos_syscall::process::geteuid().is_root() {
        return;
    }
    let closed = directory.path().join("closed");
    std::fs::create_dir(&closed).expect("made");
    atomos_testkit::mode::set(&closed, 0o500).expect("closed");
    let unmade = closed.join("keys");
    let refused = super::key_material(&route, &unmade, &wants, &mut config).map(|_| ());
    atomos_testkit::mode::set(&closed, 0o700).expect("open again");
    let unkept = refused.expect_err("its directory cannot be made");
    let said = atomos_error::said(unkept.as_ref());
    assert!(
        said.starts_with(&format!("keeping the material in {}: ", unmade.display())),
        "{said}"
    );
}

#[test]
fn a_build_s_material_is_kept_with_its_peers_files_or_said_where_it_could_not_be() {
    use atomos_engine::material::{Given, Material, Want};
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n").expect("parses");
    let material = Material::produced(
        &[Want {
            name: "ssh-nick".to_owned(),
            comment: "nick@gw".to_owned(),
            kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
        }],
        &Given::new(),
    )
    .expect("a key");
    let directory = tempfile::tempdir().expect("a directory");
    let kept_in = directory.path().join("keys");
    // The machine's own pair, private then public; no peer was handed
    // a file, so nothing more.
    let written = super::keep_material(
        &kept_in,
        (&config, &material),
        &[],
        &std::collections::BTreeMap::new(),
    )
    .expect("kept");
    assert_eq!(
        written,
        [kept_in.join("ssh-nick"), kept_in.join("ssh-nick.pub")]
    );
    // Somewhere no directory can be made: said, naming where.
    let blocked = directory.path().join("a-file");
    std::fs::write(&blocked, "").expect("written");
    let said = format!(
        "{:#}",
        super::keep_material(
            &blocked,
            (&config, &material),
            &[],
            &std::collections::BTreeMap::new()
        )
        .expect_err("refused")
    );
    assert!(
        said.starts_with(&format!("keeping the material in {}", blocked.display())),
        "{said}"
    );
}

#[test]
fn a_build_for_a_test_needs_its_daemon_before_it_builds() {
    use crate::program::Wanted;
    let directory = tempfile::Builder::new()
        .prefix("atomos-testable-")
        .tempdir()
        .expect("a directory of the test's own");
    // What ships needs none.
    assert!(testable(Wanted::WhatShips).is_ok());
    // A test's build, its daemon not there.
    let missing = directory.path().join("atomos-testd");
    let said = format!(
        "{:#}",
        testable(Wanted::ATest(Some(&missing))).expect_err("no daemon")
    );
    assert!(said.starts_with("cannot read atomos-testd at "), "{said}");
    // Its daemon there -- any ELF program stands for it here.
    let daemon = std::env::current_exe().expect("this test's own program");
    assert!(testable(Wanted::ATest(Some(&daemon))).is_ok());
}

/// The programs [`super::shipped_programs`] reads for `config`, each
/// handed as `/bin/true` by `--program`: by name, with the place and
/// the mode its module lays it with -- beside the time service and the
/// USB admission service, which every machine runs, and atomos Setup's
/// install program, which every image carries: those are asserted
/// there.
fn shipped(config: &atomos_config::schema::Config) -> Vec<(String, String, u32)> {
    let program = std::path::PathBuf::from("/bin/true");
    let every = crate::program::every_program_at(&program);
    let asked = crate::program::Where {
        programs: crate::program::Given(&every),
        ..crate::program::Where::default()
    };
    let registry = atomos_modules::registry().expect("the modules");
    let mut read = super::shipped_programs(config, &registry, &asked).expect("read");
    let bytes = std::fs::read(&program).expect("a program");
    assert!(
        read.values().all(|read| *read == bytes),
        "{:?}",
        read.keys()
    );
    // The time service and the USB admission service, which every
    // machine's modules run (decisions 0207 and 0310), read for each;
    // said apart from those a condition brings.
    for every in [&atomos_programs::TIME, &atomos_programs::HOTPLUG] {
        assert!(read.remove(every.name).is_some(), "{:?}", read.keys());
    }
    // atomos Setup's install program, which every image carries
    // (roadmap M8.29): read for each machine as well.
    assert!(
        read.remove(atomos_programs::SETUP.name).is_some(),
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
             mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n",
    )
    .expect("parses");
    assert_eq!(shipped(&pooled), [service(&atomos_programs::POOLS, 0o700)]);
    let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    assert_eq!(shipped(&bare), []);
    let mut published =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    published.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        recovery: None,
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
    // A machine that asks upstream fetches the feeds, and attaches the
    // XDP program to the network it is on.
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
            service(&atomos_programs::INGRESS, 0o755)
        ]
    );
    // A gateway whose project takes no feed of names still fetches
    // what its firewall drops by (decision 0092); its vault opens at
    // boot, so the keyring comes too; and it serves its network, so it
    // sizes its connection table by its memory (measurement 0097).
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
    assert_eq!(
        atomos_config::threats::of(&forwarding)
            .expect("it asks upstream")
            .feeds,
        []
    );
    assert_eq!(
        shipped(&forwarding),
        [
            service(&atomos_programs::CONNECTION_TABLE, 0o700),
            service(&atomos_programs::FEEDS, 0o755),
            service(&atomos_programs::INGRESS, 0o755),
            service(&atomos_programs::KEYRING, 0o755)
        ]
    );
    // A machine of a project that names a receiver, whose vault opens
    // at boot, ships its journal.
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
            service(&atomos_programs::NODE, 0o755)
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
            service(&atomos_programs::KEYRING, 0o755)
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
    // connections in by its memory (measurement 0097).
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
            service(&atomos_programs::REFLECT, 0o755)
        ]
    );
    assert_eq!(
        shipped(&router("")),
        [
            service(&atomos_programs::CONNECTION_TABLE, 0o700),
            service(&atomos_programs::INGRESS, 0o755),
            service(&atomos_programs::KEYRING, 0o755)
        ]
    );
}

#[test]
fn a_program_a_module_runs_that_is_not_there_is_said_naming_it() {
    let pooled = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "pools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n",
    )
    .expect("parses");
    // Every image's admission service and time service found, the
    // pools' program not.
    let missing = [
        crate::command_line::arguments::ProgramAt {
            program: &atomos_programs::HOTPLUG,
            path: std::path::PathBuf::from("/bin/true"),
        },
        crate::command_line::arguments::ProgramAt {
            program: &atomos_programs::POOLS,
            path: std::path::PathBuf::from("/nonexistent/atomos-pools"),
        },
        crate::command_line::arguments::ProgramAt {
            program: &atomos_programs::TIME,
            path: std::path::PathBuf::from("/bin/true"),
        },
        crate::command_line::arguments::ProgramAt {
            program: &atomos_programs::SETUP,
            path: std::path::PathBuf::from("/bin/true"),
        },
    ];
    let asked = crate::program::Where {
        programs: crate::program::Given(&missing),
        ..crate::program::Where::default()
    };
    let registry = atomos_modules::registry().expect("the modules");
    let error = super::shipped_programs(&pooled, &registry, &asked).expect_err("missing");
    assert!(
        atomos_error::said(error.as_ref()).contains("/nonexistent/atomos-pools"),
        "{}",
        atomos_error::said(error.as_ref())
    );
}

#[test]
fn a_program_not_found_names_the_option_that_says_where_it_is() {
    // Requirement: a program of atomos's own that is not beside this
    // program is refused naming it and the one option that says where
    // it is. Technique: every program a release puts beside atomos,
    // looked for beside the test binary, where no release is. Oracle:
    // the refusal's words.
    for program in atomos_programs::beside() {
        let error =
            crate::program::shipped_program(None, program.name).expect_err("not beside a test");
        let said = atomos_error::said(error.as_ref());
        assert!(
            said.contains(&format!("cannot read {} at ", program.name))
                && said.contains(&format!(
                    "--program {}=<path> says where it is",
                    program.name
                )),
            "{said}"
        );
    }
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
        let file = directory.path().join(&page);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, "<p>a page</p>").expect("written");
    }
    let laid = directory.path().to_path_buf();
    assert!(
        super::manual_tree(&desktop, Some(&laid))
            .expect("read")
            .is_some()
    );
    // Not there: said, naming where it was looked for and how to make it.
    let missing = std::path::PathBuf::from("/nonexistent/manual");
    let said = super::manual_tree(&desktop, Some(&missing)).expect_err("missing");
    let said = atomos_error::said(said.as_ref());
    assert!(
        said.contains("cannot read the atomos Manual at /nonexistent/manual")
            && said.contains("--manual says where it is"),
        "{said}"
    );
    // Beside this program, the test binary, where no release is.
    let said = crate::program::shipped_manual(None).expect_err("not beside a test");
    assert!(
        atomos_error::said(said.as_ref()).contains("cannot read the atomos Manual at "),
        "{}",
        atomos_error::said(said.as_ref())
    );
    // A machine without a desktop session reads nothing.
    assert!(
        super::manual_tree(&bare, Some(&missing))
            .expect("none")
            .is_none()
    );
}

#[test]
fn a_desktop_session_is_built_with_the_atomos_desktop_and_a_machine_without_one_is_not() {
    use atomos_config::schema::desktop::SCHEMAS;

    let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let desktop = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
    )
    .expect("it reads");
    let directory = tempfile::tempdir().expect("a directory");
    let put = |file: &str| {
        let path = directory.path().join(file.trim_start_matches('/'));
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
    let laid = directory.path().to_path_buf();
    assert!(
        super::desktop_tree(&desktop, Some(&laid))
            .expect("read")
            .is_some()
    );
    // Not there: said, naming where it was looked for and how to make it.
    let missing = std::path::PathBuf::from("/nonexistent/desktop");
    let said = super::desktop_tree(&desktop, Some(&missing)).expect_err("missing");
    let said = atomos_error::said(said.as_ref());
    assert!(
        said.contains("cannot read the atomos Desktop at /nonexistent/desktop")
            && said.contains("--desktop says where it is"),
        "{said}"
    );
    // Beside this program, the test binary, where no release is.
    let said = crate::program::shipped_desktop(None).expect_err("not beside a test");
    assert!(
        atomos_error::said(said.as_ref()).contains("cannot read the atomos Desktop at "),
        "{}",
        atomos_error::said(said.as_ref())
    );
    // A machine without a desktop session reads nothing.
    assert!(
        super::desktop_tree(&bare, Some(&missing))
            .expect("none")
            .is_none()
    );
}

#[test]
fn the_pool_units_and_the_machine_agree_on_where_the_program_and_its_record_are() {
    // The units the build writes run the program where `atomos-init`
    // looks for it, and may write where it keeps the GUIDs (Q-370).
    use atomos_config::schema::storage::{CHECKER, RECORD};
    assert_eq!(CHECKER, format!("/{}", atomos_pools::PROGRAM));
    assert_eq!(atomos_pools::record::FILE, RECORD);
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
        outcome,
    };
    let outcomes = [Outcome::FromTheCache, Outcome::Ran(Miss::Absent)];
    Built {
        report: Report {
            ran: vec!["Write files".to_owned()],
            reused: vec!["Add users".to_owned()],
            outcomes: outcomes.to_vec(),
            unstored: vec![Unstored {
                summary: "Write files".to_owned(),
                why: "the disk is full".to_owned(),
            }],
            ..Report::default()
        },
        upstream: Asked::Nothing,
        warnings: Vec::new(),
        release: "trixie".to_owned(),
        entries: 2,
        root: 2,
        system: atomos_engine::build::System {
            image: vec![0; atomos_image::verity::BLOCK],
            verity: atomos_image::verity::write(&[0; atomos_image::verity::BLOCK], [0; 32])
                .expect("one block"),
            version: "20261211T1200Z".to_owned(),
            loader: b"MZ".to_vec(),
        },
        bytes: 1,
        material: Material::default(),
        fetched: atomos_oci::fetch::Totals::default(),
        manifest: manifest::Manifest {
            steps: vec![
                step("Add users", "1", outcomes[0].clone()),
                step("Write files", "2", outcomes[1].clone()),
            ],
            ..crate::slot::tests::a_record_of("gw")
        },
        outputs: Vec::new(),
        lock: None,
    }
}

#[test]
fn a_build_says_why_its_steps_ran_from_the_build_before() {
    let first = ran_because(None, &built()).expect("a step ran");
    let mut expected = Summary::new("Why steps ran");
    expected.row(["Write files", "no build here before"]);
    assert_eq!(first, expected);

    let earlier = Recorded::earlier(
        &manifest::Manifest {
            steps: ["Add users", "Write files"]
                .into_iter()
                .zip(["1", "9"])
                .map(|(summary, key)| manifest::Step {
                    module: "files",
                    summary: summary.to_owned(),
                    key: key.to_owned(),
                    outcome: Outcome::Ran(Miss::Absent),
                })
                .collect(),
            ..crate::slot::tests::a_record_of("gw")
        }
        .json(),
    )
    .expect("a record");
    let mut expected = Summary::new("Why steps ran");
    expected.row(["Write files", "the step changed"]);
    assert_eq!(ran_because(Some(&earlier), &built()), Some(expected));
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
    let (display, read) =
        crate::reading::checked(&crate::reading::Place::File(file), &route, &reading)
            .expect("it reads");
    let claimed = crate::reading::derived(&display, &read.config).expect("it claims");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &read.config);
    let said = format!(
        "{:?}",
        super::summary(
            &display,
            &named,
            (&read, &claimed),
            &built(),
            std::path::Path::new("keys"),
            &route,
        )
    );
    for row in [
        "Build complete",
        "trixie, the one this atomos builds on",
        "1 run, 1 from the cache",
        "signed with the db key in keys",
        "Files",
    ] {
        assert!(said.contains(row), "{row:?} in {said}");
    }
    // Where the packages came from, where the build asked: its row --
    // right after the configuration's where no Debian release is known.
    let mut answered = built();
    answered.release = String::new();
    answered.upstream = Asked::Answered {
        source: "deb.debian.org trixie".to_owned(),
        state: [0; 32],
        releases: Vec::new(),
    };
    let said = format!(
        "{:?}",
        super::summary(
            &display,
            &named,
            (&read, &claimed),
            &answered,
            std::path::Path::new("keys"),
            &route,
        )
    );
    assert!(
        said.contains(&format!(
            "[\"Configuration\", {display:?}], [\"Archive\", \"deb.debian.org trixie, \
                 asked now\"]"
        )),
        "{said}"
    );
}

/// Each stage of a build is shown as it ended -- done, or
/// served from the cache (decision 0022's cache, the route's two
/// endings). Technique: partition of the engine's two endings. Oracle:
/// the route's ending of the same name.
#[test]
fn a_stage_is_shown_as_it_ended() {
    use atomos_engine::progress::Ended;
    assert_eq!(shown(Ended::Ran), atomos_output::Ended::Done);
    assert_eq!(shown(Ended::FromTheCache), atomos_output::Ended::Cached);
}

/// The key material is said plainly after a build -- what
/// was made now, the only copy of its private half, and what was kept
/// from an earlier build -- and every file written (`kept`, §6a, §13).
/// Technique: partition of a pair's origin, made or kept, and of the
/// files, some or none. Oracle: the table's words, its rows in the
/// order the material names its pairs.
#[test]
fn the_key_material_is_said_made_now_or_kept_and_each_file_written() {
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_engine::material::{Given, Want};
    let want = |name: &str| Want {
        name: name.to_owned(),
        comment: format!("{name}@gw"),
        kind: KeyKind::AccountSsh,
    };
    let earlier = Material::produced(&[want("ssh-anna")], &Given::new()).expect("an earlier key");
    let mut given = Given::new();
    for (name, pair) in earlier.pairs() {
        given.insert(
            name.to_owned(),
            atomos_secret::SecretString::from(pair.private()),
        );
    }
    let material = Material::produced(&[want("ssh-anna"), want("ssh-nick")], &given)
        .expect("one kept, one made");
    let written = [
        std::path::PathBuf::from("keys/ssh-nick"),
        std::path::PathBuf::from("keys/ssh-nick.pub"),
    ];
    let mut expected = Summary::new("Key material in keys");
    expected.row(["ssh-anna", "kept from an earlier build"]);
    expected.row([
        "ssh-nick",
        "made now -- this is the only copy of the private half",
    ]);
    expected.section("Written");
    expected.row(["keys/ssh-nick"]);
    expected.row(["keys/ssh-nick.pub"]);
    assert_eq!(
        kept(std::path::Path::new("keys"), &material, &written),
        expected
    );
    // Nothing written: no section for it.
    let mut unwritten = Summary::new("Key material in keys");
    unwritten.row(["ssh-anna", "kept from an earlier build"]);
    unwritten.row([
        "ssh-nick",
        "made now -- this is the only copy of the private half",
    ]);
    assert_eq!(
        kept(std::path::Path::new("keys"), &material, &[]),
        unwritten
    );
}

/// An image whose vault opens at boot carries the
/// machine's own vault where it has one, and otherwise the vault beside
/// its configuration (Q-115, round 15). Technique: partition -- the
/// machine's own vault; none of its own and none beside. Oracle:
/// `Carried::of`'s documentation; `vault::carried`'s refusal of a vault
/// that is not there.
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
        passphrase: atomos_secret::SecretBox::new(Box::from("passphrase")),
        holds: Vec::new(),
        kept: crate::vault::Kept::Unchanged,
    };
    let carried = super::Carried::of(Unlock::Passphrase, Some(own), &place).expect("its own");
    assert_eq!(carried.vault, "the machine's own vault");
    assert!(carried.own.is_some(), "the machine's own, kept with it");
    let Err(none) = super::Carried::of(Unlock::Tpm, None, &place) else {
        panic!("no vault beside the configuration to carry");
    };
    let said = atomos_error::said(none.as_ref());
    assert!(
        said.starts_with(
            "the configuration's vault opens by its tpm at boot, so the image carries it, \
                 and there is no vault to carry at "
        ),
        "{said}"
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
    let place = crate::reading::Place::Machine {
        project: std::path::PathBuf::from("office/atomos.project.yaml"),
        name: "gw".to_owned(),
        file: std::path::PathBuf::from("office/machines/gw.atomos.yaml"),
    };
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
    let rows = files_said(&named, &built);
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
    assert_eq!(rows[0][1], sized(built.bytes));
    assert_eq!(rows[1][1], sized(atomos_image::verity::BLOCK as u64));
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
    let earlier = super::placed_with_record(
        &route,
        steps,
        (placing::Placing::default(), &caching),
        (&named, &mut built.manifest, &built.system),
    )
    .expect("placed");
    assert!(earlier.is_none(), "no record before it");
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
    route.begin(installed);
    route.end(installed, Ended::Cached);
    route.begin(recording);

    let durations = super::durations(&route);
    let said = route.timings();
    assert_eq!(
        durations
            .iter()
            .map(|timing| (
                timing.step.as_str(),
                timing.phase,
                timing.module,
                timing.outcome
            ))
            .collect::<Vec<_>>(),
        [
            ("Read configuration", "check", None, "ran"),
            ("Install packages: vim", "step", Some("packages"), "cached"),
        ],
        "the record's own step, still running, is not among them"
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
    let mut built = built();
    let placed = |built: &mut Built| {
        let route = atomos_output::Output::new(false).route("Build gw");
        let read = route.add("Read configuration and resolve variables");
        let steps = (
            route.add("Write build record and SBOM"),
            route.add("Move outputs into place"),
        );
        route.begin(read);
        route.end(read, atomos_output::Ended::Done);
        super::placed_with_record(
            &route,
            steps,
            (placing::Placing::default(), &caching),
            (&named, &mut built.manifest, &built.system),
        )
        .expect("placed")
    };
    // The first build: no build before it, and its files in place.
    assert!(placed(&mut built).is_none());
    for (path, _) in super::beside_the_images(&named, &built.manifest, &built.system) {
        assert!(path.is_file(), "{}", path.display());
    }
    // Its record placed with the steps that ended before it, and not
    // its own.
    let record: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(named.record()).expect("its record"))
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
    // The next: the record it replaces read first, the build before.
    assert!(placed(&mut built).is_some());
}

#[test]
fn beside_the_images_go_the_system_for_a_slot_and_the_record() {
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
    let built = built();
    let beside = beside_the_images(&named, &built.manifest, &built.system);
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
}

#[test]
fn a_size_is_said_for_a_person_and_in_bytes_for_a_script() {
    assert_eq!(sized(286_882_304), "273.6 MiB (286882304 bytes)");
    assert_eq!(sized(0), "0 B (0 bytes)");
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

/// `files` written into `at`, each with its contents.
fn put(at: &std::path::Path, files: &[(&str, &str)]) {
    for (file, contents) in files {
        let path = at.join(file);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, contents).expect("written");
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

#[test]
fn each_program_taken_is_built_from_the_list_beside_it_and_one_without_from_none() {
    // The bill names, beneath each program the image
    // holds, the crates of the list the release wrote beside it -- a
    // program handed in place of the release's with its own -- and
    // makes up none where no list is (roadmap M4.102). Technique: one
    // of each way a program is handed -- named with a list, named under
    // another file name with its list, named without one, not taken,
    // beside this program. Oracle: the lists written here.
    let at = tempfile::tempdir().expect("a directory");
    put(
        at.path(),
        &[
            ("crates/atomos-init", &list_of("thiserror")),
            ("crates/atomos-time", &list_of("serde")),
            ("crates/my-pools", &list_of("libc")),
            ("crates/atomos-node", &list_of("prost")),
            ("crates/atomos-compositor", &list_of("smallvec")),
            ("crates/atomos-reflect", &list_of("hex")),
        ],
    );
    let desktop = at.path().join("desktop");
    let given: Vec<crate::command_line::arguments::ProgramAt> = [
        (&atomos_programs::INIT, "atomos-init"),
        (&atomos_programs::TIME, "atomos-time"),
        (&atomos_programs::POOLS, "my-pools"),
        (&atomos_programs::KEYRING, "atomos-keyring"),
        (&atomos_programs::NODE, "atomos-node"),
        (&atomos_programs::REFLECT, "atomos-reflect"),
    ]
    .map(
        |(program, file)| crate::command_line::arguments::ProgramAt {
            program,
            path: at.path().join(file),
        },
    )
    .into();
    let asked = crate::program::Where {
        programs: crate::program::Given(&given),
        desktop: Some(&desktop),
        ..crate::program::Where::default()
    };
    // The updater, the feeds' fetcher and the loader taken, and looked
    // for beside the test, where no release wrote a list.
    let booted = super::Booted {
        init: Vec::new(),
        manual: None,
        desktop: None,
    };
    // Each with the time service, which every machine's modules run.
    let taken = |names: &[&str]| -> atomos_engine::deliver::Programs {
        names
            .iter()
            .chain([&atomos_programs::TIME.name])
            .map(|name| ((*name).to_owned(), Vec::new()))
            .collect()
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
            ("atomos-pools".to_owned(), "libc".to_owned()),
            ("atomos-time".to_owned(), "serde".to_owned())
        ]
    );
    // Taken, its list is read; the pools not taken, theirs is not.
    let programs = taken(&[&beside[..], &[atomos_programs::NODE.name]].concat());
    let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
    assert_eq!(
        lists.keys().map(String::as_str).collect::<Vec<_>>(),
        ["atomos-init", "atomos-node", "atomos-time"]
    );
    // Only the time service taken, which every machine's modules run:
    // its list and the init's.
    let lists = super::built_from(&asked, (&booted, &taken(&[]))).expect("read");
    assert_eq!(
        lists.keys().map(String::as_str).collect::<Vec<_>>(),
        ["atomos-init", "atomos-time"]
    );
    // The desktop's programs, by the lists beside its directory.
    let lists = crate::program::desktop_crates(
        Some(&desktop),
        ["atomos-compositor", "atomos-calculator"].into_iter(),
    )
    .expect("read");
    assert_eq!(
        names(&lists),
        [("atomos-compositor".to_owned(), "smallvec".to_owned())]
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
            ("atomos-reflect".to_owned(), "hex".to_owned()),
            ("atomos-time".to_owned(), "serde".to_owned())
        ]
    );
}

/// The programs the Debian package lays beside `atomos` for images, by
/// its assets (the one list of them, decision 0069): each file of
/// `target/release` it puts into `/usr/lib/atomos/` as data, mode 0644.
fn released_for_images() -> Vec<String> {
    include_str!("../../Cargo.toml")
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("[\"target/release/")?
                .strip_suffix("\", \"usr/lib/atomos/\", \"644\"],")
                .map(str::to_owned)
        })
        .collect()
}

#[test]
fn every_program_an_image_takes_is_recorded_with_the_list_beside_it() {
    // The record names each program of atomos's an image
    // takes with the crates its release listed beside it (roadmap
    // M4.102) -- atomos-reflect once taken and not read (line K's first
    // run on real machines, 2026-12-23). Technique: exhaustive over the
    // package's programs for images, every one taken. Oracle: the
    // package's assets, an independent list -- but the test daemon,
    // which a test's own layer lays, never a build, and the device
    // signer, in no image until a module asks it (docs/releases.md).
    let at = tempfile::tempdir().expect("a directory");
    let programs = released_for_images();
    assert!(programs.len() >= 9, "{programs:?}");
    for program in &programs {
        put(
            at.path(),
            &[(&format!("crates/{program}"), &list_of("libc"))],
        );
    }
    let given: Vec<crate::command_line::arguments::ProgramAt> = programs
        .iter()
        .map(|name| crate::command_line::arguments::ProgramAt {
            program: atomos_programs::program(name).expect("a program of the table"),
            path: at.path().join(name),
        })
        .collect();
    let asked = crate::program::Where {
        programs: crate::program::Given(&given),
        ..crate::program::Where::default()
    };
    let booted = super::Booted {
        init: Vec::new(),
        manual: None,
        desktop: None,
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
    // A list the release did not write is said, never
    // read in part or passed over (roadmap M4.102). Technique: one
    // breaker of each kind -- no list's lines, no file to read, no
    // file named. Oracle: the refusal's words.
    let at = tempfile::tempdir().expect("a directory");
    put(at.path(), &[("crates/atomos-init", "anyhow 1.0.0\n")]);
    std::fs::create_dir_all(at.path().join("crates/atomos-pools/inside")).expect("made");
    let init = at.path().join("atomos-init");
    let said = atomos_error::said(
        crate::program::shipped_crates(Some(&init), atomos_programs::INIT.name)
            .expect_err("refused")
            .as_ref(),
    );
    assert!(
        said.contains(&format!(
            "{}/crates/atomos-init is no list",
            at.path().display()
        )) && said.contains("release_crates")
            && said.contains("line 1 is no crate"),
        "{said}"
    );
    let pools = at.path().join("atomos-pools");
    let said = atomos_error::said(
        crate::program::shipped_crates(Some(&pools), atomos_programs::POOLS.name)
            .expect_err("a directory")
            .as_ref(),
    );
    assert!(said.starts_with("cannot read "), "{said}");
    let root = std::path::PathBuf::from("/");
    let said = atomos_error::said(
        crate::program::shipped_crates(Some(&root), atomos_programs::POOLS.name)
            .expect_err("no file")
            .as_ref(),
    );
    assert_eq!(said, "/ names no file");
}
