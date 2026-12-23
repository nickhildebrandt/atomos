// SPDX-License-Identifier: Apache-2.0

//! The closed list of makeshifts (`atomos_config::makeshift`) against what
//! atomos writes: every configuration the repository keeps -- the pairwise
//! variants, the examples and the CLI's fixtures, the four reference
//! machines among them -- built as a build would but for the sandbox, which
//! installs no package, and its tree audited as the finished image is
//! (`atomos_engine::makeshift`). What atomos writes is all listed, and every
//! member of atomos's own writing is written by one of them: a member
//! nothing writes any more is taken off the list in the commit that stopped
//! writing it. The router pair's members, refused before their build until
//! the VRRP engine is, are built as the pair's own tests build them. The members a package brings are held to the built images
//! of stage 3, where the packages are.
//!
//! Verifies: the owner's hard rule of 2026-12-23 (CONTRIBUTING §3).
//! Technique: exhaustive over the repository's configurations. Oracle:
//! specification -- the list's places.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use atomos_config::makeshift::Makeshift;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;

/// The four reference machines, by their files under atomos-cli's
/// `data/machines`.
const REFERENCE: [&str; 4] = [
    "gateway/gateway.atomos.yaml",
    "pooled/pooled.atomos.yaml",
    "vaulted/vaulted.atomos.yaml",
    "bounded/bounded.atomos.yaml",
];

/// Whether `member` is of atomos's own writing: every place it covers one
/// only atomos writes -- its own units, programs and configuration, and a
/// file it lays into another program's directory under its own name.
fn atomos_s_own(member: Makeshift) -> bool {
    member.record().places.iter().all(|place| {
        [
            "etc/systemd/system/atomos-",
            "usr/lib/atomos/",
            "etc/atomos/",
        ]
        .iter()
        .any(|own| place.starts_with(own))
            || place
                .rsplit('/')
                .next()
                .is_some_and(|name| name.starts_with("90-atomos-"))
    })
}

/// An OpenSSH public key, for every half of the backup's keys the build
/// reads from beside the project, which no configuration of the repository
/// keeps there.
const A_PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// `config` with every public half of its backup's keys given, as the
/// build reads them from beside the project.
fn keyed(mut config: atomos_config::schema::Config) -> atomos_config::schema::Config {
    if let Some(backup) = config.backup.as_mut() {
        if let Some(hub) = backup.to.as_mut() {
            hub.key = Some(A_PUBLIC_KEY.to_owned());
            hub.host_key = Some(A_PUBLIC_KEY.to_owned());
            backup.signer = Some(A_PUBLIC_KEY.to_owned());
        }
        if let Some(holding) = backup.holding.as_mut() {
            for source in &mut holding.sources {
                source.key = Some(A_PUBLIC_KEY.to_owned());
                source.host_key = Some(A_PUBLIC_KEY.to_owned());
            }
        }
    }
    config
}

/// `config`, from the file `from`, built as a build would but for the
/// sandbox, which installs nothing: what its project's directory holds
/// copied from there. What its plan or its run refused, said.
fn tree_of(from: &str, config: &atomos_config::schema::Config) -> Result<Rootfs, String> {
    let said = |error: &dyn std::error::Error| atomos_error::said(error);
    let registry = atomos_modules::registry().map_err(|error| said(&error))?;
    let sources = Path::new(from)
        .parent()
        .filter(|directory| directory.is_dir())
        .map_or_else(common::nothing_to_read, Sources::new);
    // What the steps read, gathered as a build gathers it before planning.
    let mut auxiliary = atomos_engine::plan::gather(
        config,
        &registry,
        &sources,
        &atomos_modulekit::material::Generated::default(),
    )
    .map_err(|error| said(&error))?;
    auxiliary.pin(atomos_feeds::floor::NAME, common::sandboxes::month_pinned());
    let plan =
        atomos_engine::plan::derive(config, &registry, &auxiliary).map_err(|error| said(&error))?;
    let mut image = common::image();
    atomos_engine::run::run(
        &plan,
        &registry,
        &mut image,
        &sources,
        &common::sandboxes::Nothing,
        &atomos_engine::store::Cache::none(),
    )
    .map_err(|error| said(&error))?;
    Ok(image)
}

#[test]
fn what_atomos_writes_is_all_listed_and_every_member_of_its_own_is_written() {
    let mut held = BTreeSet::new();
    let mut unlisted = Vec::new();
    let mut references = BTreeSet::new();
    let mut refused = Vec::new();
    // A router pair is refused before its build until the VRRP engine is
    // (M5.5); its members are built here as the pair's own tests build them.
    let (a, b) = common::pair();
    let pair = [a, b]
        .into_iter()
        .map(|member| (format!("the router pair's {}", member.host_name()), member));
    for (from, config) in common::projects::every_configuration()
        .into_iter()
        .chain(pair)
    {
        let declared = atomos_engine::makeshift::declared_units(&config.services);
        let image = match tree_of(&from, &keyed(config)) {
            Ok(image) => image,
            Err(why) => {
                refused.push(format!("{from}: {why}"));
                continue;
            }
        };
        if let Some(reference) = REFERENCE.iter().find(|file| from.ends_with(*file)) {
            references.insert(*reference);
        }
        let audited = atomos_engine::makeshift::audited(&image, &declared);
        held.extend(audited.members());
        unlisted.extend(audited.unlisted.into_iter().map(|finding| {
            format!(
                "{from}: /{} ({}): {}",
                finding.path,
                finding.kind.said(),
                finding.lines.join(" | ")
            )
        }));
    }
    assert!(
        unlisted.is_empty(),
        "not on the list:\n{}",
        unlisted.join("\n")
    );
    assert_eq!(
        references.len(),
        REFERENCE.len(),
        "the reference machines built: {references:?}; refused:\n{}",
        refused.join("\n")
    );
    let unwritten: Vec<Makeshift> = Makeshift::ALL
        .iter()
        .copied()
        .filter(|member| atomos_s_own(*member) && !held.contains(member))
        .collect();
    assert!(
        unwritten.is_empty(),
        "members of atomos's own that no configuration writes: {unwritten:?} -- take each off \
         the list; refused builds:\n{}",
        refused.join("\n")
    );
}

/// What the unit builder makes of `service` in an empty tree: what it
/// refused with, said, or nothing where it wrote the unit.
fn refusal_of(service: &atomos_modules::systemd::Service) -> Option<String> {
    atomos_modules::systemd::install(&mut Rootfs::new(), service)
        .err()
        .map(|error| atomos_error::said(&error))
}

#[test]
fn the_unit_builder_writes_no_makeshift_the_list_does_not_admit_in_the_unit() {
    use atomos_modules::systemd::Service;
    use atomos_program_manifest::{Command, Kind, Outside, ProgramManifest, Root, User};
    // Technique: equivalence partitioning over every field a command is
    // said in, a prefix as the first word, an interpreter, and `+`, each in
    // a unit the list admits it in and in one it does not.
    let unlisted = || ProgramManifest::new("atomos-unlisted", "A unit no member covers");
    let shell = ["/bin/sh", "-c", "true"];
    let words = |argv: &[&str]| {
        argv.iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    for (field, service) in [
        ("start", Service::declared(unlisted().running(&shell))),
        (
            "start_before",
            Service::declared(ProgramManifest {
                start_before: vec![words(&shell)],
                ..unlisted().running(&["/usr/bin/true"])
            }),
        ),
        (
            "start_after",
            Service::declared(ProgramManifest {
                start_after: vec![words(&["/usr/bin/busybox", "true"])],
                ..unlisted().running(&["/usr/bin/true"])
            }),
        ),
        (
            "stop_after",
            Service::declared(ProgramManifest {
                stop_after: vec![words(&["/usr/bin/python3.13", "-c", "0"])],
                ..unlisted().running(&["/usr/bin/true"])
            }),
        ),
        (
            "reload",
            Service::declared(ProgramManifest {
                reload: words(&["/usr/bin/bash", "-c", "true"]),
                ..unlisted().running(&["/usr/bin/true"])
            }),
        ),
    ] {
        let said = refusal_of(&service).unwrap_or_else(|| panic!("{field}: written"));
        assert!(
            said.contains("an interpreter, and no member of the closed list"),
            "{field}: {said}"
        );
    }
    // A command whose wrapper's words its grammar does not read is never
    // taken for one that runs no interpreter.
    let said = refusal_of(&Service::declared(unlisted().running(&[
        "/usr/bin/env",
        "--frobnicate",
        "true",
    ])))
    .expect("refused");
    assert!(said.contains("cannot be read"), "{said}");
    // A prefix as the program's first character is no path, whoever runs
    // the unit.
    for first in ["+/usr/bin/true", "!!/usr/bin/true", "|true", "true"] {
        let said = refusal_of(&Service::declared(unlisted().running(&[first])))
            .unwrap_or_else(|| panic!("{first}"));
        assert!(
            said.contains("does not name its program by its path"),
            "{said}"
        );
    }
    // The list admits the sensors' shell in their unit, and nowhere else.
    assert_eq!(
        refusal_of(&Service::declared(
            ProgramManifest::new("atomos-sensors", "The sensors").running(&shell)
        )),
        None
    );
    // `+` in a unit of root's the list does not admit it in.
    let outside = |name: &str| {
        Service::declared(ProgramManifest {
            kind: Kind::Oneshot,
            user: User::Root(Root::Update),
            commands: vec![Command::of(&["/usr/bin/true"]).outside(Outside::AsksTheManager)],
            ..ProgramManifest::new(name, "A unit of root's")
        })
    };
    let said = refusal_of(&outside("atomos-unlisted")).expect("refused");
    assert!(
        said.contains("outside the sandbox (+), and no member"),
        "{said}"
    );
}

#[test]
fn a_person_s_unit_starts_a_program_by_its_path_and_no_interpreter() {
    use atomos_modules::systemd::person::{Unit, install};
    let app = |program: &str| Unit::App {
        identifier: "de.ts13.atomos.Test".to_owned(),
        description: "A test".to_owned(),
        program: program.to_owned(),
        restarted_after: "2s".to_owned(),
    };
    for program in ["/bin/sh", "sh", "/usr/bin/x -c y", "+/usr/bin/x"] {
        let error = install(&mut Rootfs::new(), "ada", &app(program)).expect_err(program);
        let said = atomos_error::said(&error);
        assert!(
            said.contains("no program by its path alone, or an interpreter"),
            "{said}"
        );
    }
    install(&mut Rootfs::new(), "ada", &app("/usr/bin/atomos-clocks")).expect("written");
}
