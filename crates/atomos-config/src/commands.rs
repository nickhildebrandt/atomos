// SPDX-License-Identifier: Apache-2.0

//! The commands an image carries (decision 0409 point 7): an app brings
//! the commands of its functions (D-20261227-1526-25), each a program of
//! the role `command` of atomos's one table of programs, which the app
//! recommends -- decision 0264's `recommends`, followed one level from
//! what the person chooses. What an image carries of them is one closure
//! ([`atomos_programs::commands_of`]): each command with the helpers it
//! starts, which the image lays with it, and the services it asks, which
//! it does not lay -- a service is the machine's or the session's, carried
//! by its own root.
//!
//! A command whose service the image does not run would be a program that
//! can only fail, so the image that would carry one is refused, at the line
//! that asked for the command ([`held`]).

use atomos_programs::{Program, Role};
use atomos_yaml::Spanned;

use crate::error::{Error, Invalid, Location};
use crate::schema::Config;
use crate::schema::desktop::Desktop;

/// Why an image carries a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// An app the image carries recommends it.
    RecommendedBy(&'static Program),
}

impl std::fmt::Display for Why {
    /// As `validate` says it beside the command.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RecommendedBy(app) => write!(
                formatter,
                "recommended by {}",
                crate::schema::desktop::name(app)
            ),
        }
    }
}

/// A command an image carries, with each reason it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The command.
    pub command: &'static Program,
    /// Why, in the order of the apps that recommend it.
    pub why: Vec<Why>,
}

/// The apps whose recommendations `config`'s image follows: those its
/// desktop session takes, which the person chose by the desktop's block.
fn apps(config: &Config) -> Vec<&'static Program> {
    config
        .desktop
        .as_ref()
        .map_or_else(Vec::new, |desktop| desktop.value.chosen())
}

/// The commands `config`'s image carries, in the table's order, each with
/// why.
#[must_use]
pub fn carried(config: &Config) -> Vec<Carried> {
    carried_of(&apps(config))
}

/// The commands an image carries whose chosen apps are `apps`, each with
/// the apps that recommend it.
fn carried_of(apps: &[&'static Program]) -> Vec<Carried> {
    atomos_programs::commands_of([], apps.iter().copied(), &[])
        .into_iter()
        .filter(|program| program.role == Role::Command)
        .map(|command| Carried {
            command,
            why: apps
                .iter()
                .filter(|app| app.recommends.contains(&command))
                .map(|app| Why::RecommendedBy(app))
                .collect(),
        })
        .collect()
}

/// What `config`'s image lays of the commands, in the table's order: each
/// command it carries and every helper it starts -- never a service it
/// asks, which its own root lays.
#[must_use]
pub fn laid(config: &Config) -> Vec<&'static Program> {
    laid_of(&apps(config))
}

/// What an image whose chosen apps are `apps` lays of the commands: each
/// they recommend and every helper it starts, never a service.
fn laid_of(apps: &[&'static Program]) -> Vec<&'static Program> {
    atomos_programs::commands_of([], apps.iter().copied(), &[])
        .into_iter()
        .filter(|program| program.role != Role::Service)
        .collect()
}

/// Whether every service the commands of `config`'s image ask is one the
/// image carries by another root: every image's base
/// ([`atomos_programs::every_image`]), its desktop session's programs
/// ([`crate::schema::desktop::carried`]), or what its modules run, `runs`.
/// `path` is the image file's, as a refusal names it.
///
/// # Errors
///
/// [`Error::Invalid`] at the line that chose the first app whose command
/// asks a service the image does not run -- its `applications`, where it
/// names them, else its desktop's block: a program that could only fail.
pub fn held(config: &Config, path: &str, runs: &[&'static Program]) -> Result<(), Error> {
    let Some(desktop) = &config.desktop else {
        return Ok(());
    };
    let mut running: Vec<&'static Program> = atomos_programs::every_image().to_vec();
    running.extend(
        crate::schema::desktop::carried(config).map_or_else(Vec::new, |carried| carried.programs()),
    );
    running.extend(runs.iter().copied());
    let (field, location) = chosen_at(desktop);
    held_of(&apps(config), &running, (path, field, location))
}

/// The field, and where it was written, that chose the apps of `desktop`:
/// its `applications`, where it names them; else the desktop's block, which
/// takes every app -- `without` chose none of them, only left some out.
fn chosen_at(desktop: &Spanned<Desktop>) -> (&'static str, Location) {
    match &desktop.value.applications {
        Some(list) => ("desktop.applications", crate::schema::at(list)),
        None => ("desktop", crate::schema::at(desktop)),
    }
}

/// [`held`], of the chosen `apps` and the programs the image runs by its
/// other roots, `running`, refused at `field`, written at `location` of the
/// file at `path`.
fn held_of(
    apps: &[&'static Program],
    running: &[&'static Program],
    (path, field, location): (&str, &str, Location),
) -> Result<(), Error> {
    for app in apps {
        for command in app.recommends {
            let asked = atomos_programs::commands_of([*command], [], &[])
                .into_iter()
                .find(|program| program.role == Role::Service && !running.contains(program));
            if let Some(service) = asked {
                let app = crate::schema::desktop::name(app);
                return Err(Invalid {
                    path: path.to_owned(),
                    location,
                    field: field.to_owned(),
                    problem: format!(
                        "{app} brings the command {}, which asks {}, a service this image does \
                         not run: it could only fail",
                        command.word(),
                        service.name
                    ),
                    expected: format!(
                        "an image that runs {}, or one whose desktop does not take {app}",
                        service.name
                    ),
                    found: format!("{app}, and no {}", service.name),
                    remedy: format!(
                        "turn on what runs {} on this machine, or choose the applications \
                         without {app}",
                        service.name
                    ),
                }
                .at());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The commands an image carries, on programs of the tests' own: the
    //! table holds no command yet that an app recommends.

    use atomos_programs::{Area, Command, Datum, Program, Reach, Role};

    use super::{Carried, Why, carried_of, chosen_at, held_of, laid_of};
    use crate::error::Location;

    /// A service of the machine's, which a command of the tests' asks.
    const SERVICE: Program = Program {
        name: "atomos-example",
        package: "atomos-example",
        role: Role::Service,
        path: "/usr/lib/atomos/atomos-example",
        identifier: None,
        data: &[],
        desktop: false,
        set: None,
        needs: &[],
        recommends: &[],
        command: None,
        packages: &[],
        opens: &[],
        reach: Reach::Carried,
        preview: None,
        plane: false,
        profile: "release",
        undumpable: false,
        opens_beneath: false,
        session: None,
        acts: &[],
        changes: &[],
        holds_secrets: false,
    };

    /// A command of the tests', reached as `atomos pack`, asking the
    /// service.
    const PACK: Program = Program {
        name: "atomos-pack",
        role: Role::Command,
        path: "/usr/libexec/atomos/commands/atomos-pack",
        needs: &[&SERVICE],
        command: Some(Command {
            noun: Some(("pack", Area::Files)),
            summary: "Pack files into an archive",
            names: &[],
        }),
        ..SERVICE
    };

    /// A helper of the tests', which a command starts.
    const HELPER: Program = Program {
        name: "atomos-example-helper",
        role: Role::Helper,
        path: "/usr/libexec/atomos/atomos-example-helper",
        ..SERVICE
    };

    /// A command of the tests' asking no service, starting the helper.
    const OPEN: Program = Program {
        name: "atomos-open",
        path: "/usr/libexec/atomos/commands/atomos-open",
        needs: &[&HELPER],
        ..PACK
    };

    /// An app of the tests' recommending both.
    const FILES: Program = Program {
        name: "atomos-files-example",
        role: Role::App,
        path: "/usr/bin/atomos-files-example",
        identifier: Some(atomos_namespace::name!("Example")),
        data: &[Datum::Entry],
        recommends: &[&PACK, &OPEN],
        command: None,
        ..SERVICE
    };

    /// An app of the tests' recommending one of them.
    const NOTES: Program = Program {
        name: "atomos-notes-example",
        recommends: &[&OPEN],
        ..FILES
    };

    /// Requirement: an image carries each command an app it carries
    /// recommends, once, with every app that recommends it, and no other
    /// (decision 0409 point 7). Technique: equivalence classes -- no app,
    /// one, two that share a command. Oracle: the fixtures' edges.
    #[test]
    fn an_image_carries_the_commands_its_apps_recommend_each_with_why() {
        assert_eq!(carried_of(&[]), []);
        assert_eq!(
            carried_of(&[&NOTES, &FILES]),
            [
                Carried {
                    command: &OPEN,
                    why: vec![Why::RecommendedBy(&NOTES), Why::RecommendedBy(&FILES)],
                },
                Carried {
                    command: &PACK,
                    why: vec![Why::RecommendedBy(&FILES)],
                },
            ]
        );
        assert_eq!(
            Why::RecommendedBy(&FILES).to_string(),
            "recommended by files_example"
        );
    }

    /// Requirement: an image lays each command its apps recommend and every
    /// helper it starts, and never a service it asks, which its own root
    /// lays (decision 0409 point 7). Technique: equivalence classes -- no
    /// app, an app whose commands ask a helper and a service. Oracle: the
    /// fixtures' edges.
    #[test]
    fn an_image_lays_its_commands_and_their_helpers_and_never_a_service() {
        assert_eq!(laid_of(&[]), Vec::<&Program>::new());
        assert_eq!(laid_of(&[&NOTES]), [&HELPER, &OPEN]);
        assert_eq!(laid_of(&[&FILES]), [&HELPER, &OPEN, &PACK]);
    }

    /// Requirement: what an image carries of the commands is what the apps
    /// its desktop chooses recommend, each with them; one without a desktop
    /// carries none and is held by nothing; and an image lays each command
    /// it carries and never a service (decision 0409 point 7). Technique:
    /// equivalence classes -- a machine without a desktop, one with every
    /// application. Oracle: the desktop's chosen applications and their
    /// recommendations in the table.
    #[test]
    fn an_image_carries_what_its_desktop_s_applications_recommend() {
        let read = |source: &str| {
            crate::recommended::alone("gw.atomos.yaml", "gw", source).expect("parses")
        };
        let server = read("");
        assert_eq!(super::carried(&server), []);
        assert_eq!(super::laid(&server), Vec::<&Program>::new());
        assert!(super::held(&server, "gw.atomos.yaml", &[]).is_ok());
        let desktop = read(
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
        );
        let chosen = desktop.desktop.as_ref().expect("a desktop").value.chosen();
        assert_ne!(chosen, Vec::<&Program>::new());
        assert_eq!(super::carried(&desktop), carried_of(&chosen));
        assert_eq!(super::laid(&desktop), laid_of(&chosen));
        assert!(super::held(&desktop, "gw.atomos.yaml", &[]).is_ok());
        // A refusal names the line that chose the apps: `applications`
        // where it names them, else the desktop's block -- `without` chose
        // none of them.
        for (choice, chosen_by) in [
            ("", ("desktop", Location { line: 6, column: 3 })),
            (
                "  applications: [files]\n",
                (
                    "desktop.applications",
                    Location {
                        line: 7,
                        column: 17,
                    },
                ),
            ),
            (
                "  without: [calculator]\n",
                ("desktop", Location { line: 6, column: 3 }),
            ),
        ] {
            let chosen = read(&format!(
                "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                 users: [ada]\n{choice}"
            ));
            let desktop = chosen.desktop.as_ref().expect("a desktop");
            assert_eq!(chosen_at(desktop), chosen_by, "{choice}");
            assert!(
                super::held(&chosen, "gw.atomos.yaml", &[]).is_ok(),
                "{choice}"
            );
        }
    }

    /// Requirement: an image that would carry a command whose service it
    /// does not run is refused at the line that chose the app, naming the
    /// app, the command and the service; one that runs the service is not
    /// (decision 0409 point 7: no program that can only fail). Technique:
    /// equivalence classes -- the service run, not run, nothing asked.
    /// Oracle: the fixtures' edges, and the refusal's form held as a golden.
    #[test]
    fn a_command_whose_service_the_image_does_not_run_is_refused_at_its_app_s_line() {
        let at = Location { line: 7, column: 3 };
        let place = ("ws.atomos.yaml", "desktop.applications", at);
        assert!(held_of(&[], &[], place).is_ok());
        assert!(held_of(&[&FILES], &[&SERVICE], place).is_ok());
        assert!(held_of(&[&NOTES], &[], place).is_ok());
        let refused = held_of(&[&NOTES, &FILES], &[], place)
            .expect_err("pack asks a service not run")
            .to_string();
        // The refusal as a person reads it, its place first, held as a
        // golden (C-GOLDEN-1): a change of its words is blessed and shown.
        atomos_testkit::golden::held(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/command-service-not-run/refused.txt"),
            format!("{refused}\n"),
        );
    }
}
