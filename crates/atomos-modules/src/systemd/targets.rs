// SPDX-License-Identifier: Apache-2.0

//! A target a boot starts into: named on the kernel's line
//! (`systemd.unit=`), as atomos Setup's is (decision 0260), and so isolated
//! to -- what it requires runs, and nothing else of the image's. And a
//! target no boot starts into ([`Point`]): a point of the start other units
//! are ordered by or stopped at, which runs nothing itself; and one reached
//! as something happens, which starts what wants it ([`Reached`]). And a
//! point of a start ([`StartPoint`]): a target that units order themselves
//! after, reached once the starts it waits for ended, as systemd's own
//! synchronization points are (`systemd.special(7)`).

use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_unit_file::written::{Part, Unit};

use super::drop_ins::unit_name;
use super::sayable::sayable_value;
use super::{DIRECTORY, ID};
use crate::systemfile::SystemFile;

/// A target a boot starts into, as systemd's own `rescue.target` is one:
/// the units it requires, each ordered before it, and those it stops,
/// ordered before it too, so that it is reached only once they are gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target<'a> {
    /// Its unit's name: `atomos-setup.target`.
    pub name: &'a str,
    /// What it is, for whoever reads `systemctl`.
    pub description: &'a str,
    /// The units it requires, each started before it is reached.
    pub requires: &'a [&'a str],
    /// The units it conflicts with, each stopped before it is reached.
    pub conflicts: &'a [&'a str],
    /// Why, in one line, for the build log and whoever reads the image.
    pub because: &'a str,
}

/// Write a target a boot starts into: requiring and ordered after
/// `requires`, conflicting with and ordered after `conflicts`, and
/// isolatable, as a target the kernel's line names must be -- systemd
/// starts the default unit by isolating it.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is not a target's, a target that
/// requires nothing, a unit that is not a unit's name, a description or
/// reason that is not one line, or a value the text of a unit cannot carry
/// as it is;
/// [`Error::Tree`], naming the unit.
pub fn target(rootfs: &mut Rootfs, target: &Target<'_>) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the target {}: {problem}", target.name),
    };
    if !(unit_name(target.name) && target.name.ends_with(".target")) {
        return Err(refused("not a target's name".to_owned()));
    }
    if target.requires.is_empty() {
        return Err(refused(
            "it requires nothing, so a boot into it would start nothing".to_owned(),
        ));
    }
    if let Some(unit) = target
        .requires
        .iter()
        .chain(target.conflicts)
        .find(|unit| !unit_name(unit))
    {
        return Err(refused(format!("{unit:?} is not a unit's name")));
    }
    if let Some(line) = [target.description, target.because]
        .into_iter()
        .find(|line| !sayable_value(line))
    {
        return Err(refused(format!("{line:?} is not one line")));
    }
    let mut after: Vec<&str> = target.requires.to_vec();
    after.extend(target.conflicts);
    let mut part = Part::new("Unit");
    part.directive("Description", target.description)
        .directive("Requires", target.requires.join(" "));
    if !target.conflicts.is_empty() {
        part.directive("Conflicts", target.conflicts.join(" "));
    }
    part.directive("After", after.join(" "))
        .directive("AllowIsolate", "yes");
    let mut unit = Unit::new();
    unit.push(part);
    let contents = super::text_or_refusal(&unit, &format!("the target {}", target.name))?;
    // A unit like any other this module writes: through the one way that
    // places units and notes them (CONTRIBUTING section 12b).
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}", target.name),
            contents,
            because: target.because.to_owned(),
        },
    )
}

/// A target no boot starts into and no default order places
/// (`DefaultDependencies=no`): neither ordered after `sysinit.target` nor
/// waited for by a target that wants it -- systemd orders a target after
/// what it wants only where that has its default dependencies
/// (systemd.target(5)). It runs nothing: it is reached, or fails, as the
/// units it names say, and what it starts on its failure starts then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point<'a> {
    /// Its unit's name: `atomos-early-handed.target`.
    pub name: &'a str,
    /// What it is, for whoever reads `systemctl` and the journal, which
    /// says it as the target is reached.
    pub description: &'a str,
    /// Units it would like started with it, and does not need (`Wants=`).
    pub wants: &'a [&'a str],
    /// Units that must be running already as it starts (`Requisite=`),
    /// each started by none of its: a start of it where one is not fails
    /// -- and, where it is ordered after one, where that one's start ends
    /// without it running.
    pub requisite: &'a [&'a str],
    /// Units it is reached after.
    pub after: &'a [&'a str],
    /// Units stopped as it starts, and it as they start (`Conflicts=`).
    pub conflicts: &'a [&'a str],
    /// Units started where it fails (`OnFailure=`).
    pub on_failure: &'a [&'a str],
    /// Why, in one line, for the build log and whoever reads the image.
    pub because: &'a str,
    /// What its unit says above its directives, a line each: what a reader
    /// of the unit is to know of it.
    pub comment: &'a [&'a str],
}

/// Write a [`Point`].
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is not a target's, a unit it
/// names that is not a unit's name, a description, reason or line of its
/// comment that is not one line, or a value the text of a unit cannot
/// carry as it is; [`Error::Tree`], naming the unit.
pub fn point(rootfs: &mut Rootfs, point: &Point<'_>) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the target {}: {problem}", point.name),
    };
    if !(unit_name(point.name) && point.name.ends_with(".target")) {
        return Err(refused("not a target's name".to_owned()));
    }
    let named = [
        point.wants,
        point.requisite,
        point.after,
        point.conflicts,
        point.on_failure,
    ];
    if let Some(unit) = named
        .iter()
        .flat_map(|units| units.iter())
        .find(|unit| !unit_name(unit))
    {
        return Err(refused(format!("{unit:?} is not a unit's name")));
    }
    if let Some(line) = [point.description, point.because]
        .into_iter()
        .chain(point.comment.iter().copied())
        .find(|line| !sayable_value(line))
    {
        return Err(refused(format!("{line:?} is not one line")));
    }
    let mut part = Part::new("Unit");
    part.directive("Description", point.description)
        .directive("DefaultDependencies", "no");
    for (directive, units) in [
        ("Wants", point.wants),
        ("Requisite", point.requisite),
        ("Conflicts", point.conflicts),
        ("After", point.after),
        ("OnFailure", point.on_failure),
    ] {
        if !units.is_empty() {
            part.directive(directive, units.join(" "));
        }
    }
    let mut unit = Unit::new();
    for line in point.comment {
        unit.opening(*line);
    }
    unit.push(part);
    let contents = super::text_or_refusal(&unit, &format!("the target {}", point.name))?;
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}", point.name),
            contents,
            because: point.because.to_owned(),
        },
    )
}

/// What [`point`] writes for the target `name`.
#[must_use]
pub fn point_by(name: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{name}"))
}

/// A target of atomos's own that something reaches as it happens -- a path
/// unit as a file comes ([`super::Marked`]), a unit's `OnFailure=` as it
/// fails -- and that starts what wants it (`WantedBy=`, each service's
/// own), and nothing else: no requirement, no ordering of its own beside
/// what systemd's default dependencies of a target add (`Conflicts=` the
/// shutdown, and `After=` what it wants where that keeps its own default
/// dependencies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reached<'a> {
    /// Its unit's name: `atomos-update-check-failed.target`.
    pub name: &'a str,
    /// What it is, for whoever reads `systemctl`.
    pub description: &'a str,
    /// Why, in one line, for the build log and whoever reads the image.
    pub because: &'a str,
}

/// Where [`reached`] writes the target `name`: what a step that writes one
/// says it writes.
#[must_use]
pub fn reached_at(name: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{name}"))
}

/// Write a [`Reached`] target: its description alone.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is not a target's, or a
/// description or reason that is not one line a unit says as it is;
/// [`Error::Tree`], naming the unit.
pub fn reached(rootfs: &mut Rootfs, target: &Reached<'_>) -> Result<(), Error> {
    if !(unit_name(target.name) && target.name.ends_with(".target")) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the target {}: not a target's name", target.name),
        });
    }
    if let Some(line) = [target.description, target.because]
        .into_iter()
        .find(|line| !sayable_value(line) || line.contains('%'))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the target {}: {line:?} is not one line a unit says as it is",
                target.name
            ),
        });
    }
    let mut part = Part::new("Unit");
    part.directive("Description", target.description);
    let mut unit = Unit::new();
    unit.push(part);
    let contents = super::text_or_refusal(&unit, &format!("the target {}", target.name))?;
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}", target.name),
            contents,
            because: target.because.to_owned(),
        },
    )
}

/// A point of a start, as systemd's own synchronization points are
/// (`network-online.target`, `systemd.special(7)`): a target that units
/// order themselves after and want, reached once the starts it is ordered
/// after ended -- started or failed, each within its own unit's bound --,
/// and stopped with the units it is bound to, so that each start of theirs
/// reaches it anew. It pulls in nothing but what it is bound to: what it
/// waits for is started by its own unit, and a start of it finds nothing to
/// wait for where none is under way -- a unit that waits for it while it is
/// reached starts at once. It has no patience of its own: systemd counts a
/// job's `JobTimeoutSec=` from the job's queueing (`job.c`'s
/// `job_start_timer`, systemd 263), and a unit that wants it at the boot --
/// upheld, as the shell's parts are -- queues it with the boot's first
/// transaction, seconds before what it waits for starts; the bound of the
/// wait is that of the starts it waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartPoint<'a> {
    /// Its unit's name: `atomos-desktop-bar.target`.
    pub name: &'a str,
    /// What it is, for whoever reads `systemctl`.
    pub description: &'a str,
    /// The units whose start it waits for (`After=`), at least one.
    pub after: &'a [&'a str],
    /// The units it is reached within and stopped with (`BindsTo=`),
    /// ordered after them too, at least one: so that it is reached again
    /// at each of their starts.
    pub bound_to: &'a [&'a str],
    /// Why, in one line, for the build log and whoever reads the image.
    pub because: &'a str,
}

/// Write the point of a start `point`: ordered after and bound to what it
/// names.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is not a target's, a point that
/// waits for nothing or is bound to nothing, a unit that is not a unit's
/// name, a description or reason that is not one line, or a value the
/// text of a unit cannot carry as it is;
/// [`Error::Tree`], naming the unit.
pub fn start_point(rootfs: &mut Rootfs, point: &StartPoint<'_>) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the point {}: {problem}", point.name),
    };
    if !(unit_name(point.name) && point.name.ends_with(".target")) {
        return Err(refused("not a target's name".to_owned()));
    }
    if point.after.is_empty() || point.bound_to.is_empty() {
        return Err(refused(
            "it waits for nothing or is bound to nothing, so it would mark no point of a start"
                .to_owned(),
        ));
    }
    if let Some(unit) = point
        .after
        .iter()
        .chain(point.bound_to)
        .find(|unit| !unit_name(unit))
    {
        return Err(refused(format!("{unit:?} is not a unit's name")));
    }
    if let Some(line) = [point.description, point.because]
        .into_iter()
        .find(|line| !sayable_value(line))
    {
        return Err(refused(format!("{line:?} is not one line")));
    }
    let mut after: Vec<&str> = point.bound_to.to_vec();
    after.extend(point.after);
    let mut part = Part::new("Unit");
    part.directive("Description", point.description)
        .directive("BindsTo", point.bound_to.join(" "))
        .directive("After", after.join(" "));
    let mut unit = Unit::new();
    unit.push(part);
    let contents = super::text_or_refusal(&unit, &format!("the point {}", point.name))?;
    // A unit like any other this module writes: through the one way that
    // places units and notes them (CONTRIBUTING section 12b).
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}", point.name),
            contents,
            because: point.because.to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::module::Error;
    use atomos_modulekit::rootfs::Rootfs;

    use super::{
        Point, Reached, StartPoint, Target, point, reached, reached_at, start_point, target,
    };

    /// Requirement: a target reached by what happens starts what wants it
    /// and says nothing else (systemd.target(5): its default dependencies
    /// add the rest). Technique: specification-based check
    /// of the written unit, and equivalence classes of the refusals.
    /// Oracle: systemd.target(5), systemd.unit(5).
    #[test]
    fn a_reached_target_says_its_description_alone_and_refuses_what_it_cannot_say() {
        let given = Reached {
            name: "atomos-x-failed.target",
            description: "A check failed",
            because: "a test",
        };
        let mut rootfs = Rootfs::new();
        reached(&mut rootfs, &given).expect("written");
        let place = reached_at(given.name);
        let text = String::from_utf8(
            rootfs
                .read("/etc/systemd/system/atomos-x-failed.target")
                .expect("written")
                .to_vec(),
        )
        .expect("text");
        assert!(format!("{place:?}").contains("etc/systemd/system/atomos-x-failed.target"));
        assert!(text.starts_with("# Written by atomos: a test.\n"), "{text}");
        let directives: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains('='))
            .collect();
        assert_eq!(directives, ["Description=A check failed"]);
        for (refused, said) in [
            (
                Reached {
                    name: "atomos-x.service",
                    ..given
                },
                "not a target's name",
            ),
            (
                Reached {
                    description: "two\nlines",
                    ..given
                },
                "is not one line",
            ),
            (
                Reached {
                    because: "100%",
                    ..given
                },
                "is not one line",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            let error = reached(&mut rootfs, &refused).expect_err("refused");
            let text = atomos_error::said(&error);
            assert!(text.contains(said) && text.contains(refused.name), "{text}");
            assert!(rootfs.entries().is_empty(), "{text}");
        }
    }

    fn rescue_like<'a>() -> Target<'a> {
        Target {
            name: "atomos-x.target",
            description: "A boot of its own",
            requires: &["sysinit.target"],
            conflicts: &["rescue.service", "rescue.target"],
            because: "a test",
        }
    }

    fn written(rootfs: &Rootfs) -> String {
        String::from_utf8(
            rootfs
                .read("/etc/systemd/system/atomos-x.target")
                .expect("written")
                .to_vec(),
        )
        .expect("text")
    }

    #[test]
    fn a_target_requires_conflicts_and_is_isolated_to_after_both() {
        let mut rootfs = Rootfs::new();
        target(&mut rootfs, &rescue_like()).expect("written");
        let text = written(&rootfs);
        let directives: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains('='))
            .collect();
        assert_eq!(
            directives,
            [
                "Description=A boot of its own",
                "Requires=sysinit.target",
                "Conflicts=rescue.service rescue.target",
                "After=sysinit.target rescue.service rescue.target",
                "AllowIsolate=yes",
            ]
        );
        assert!(text.starts_with("# Written by atomos: a test.\n"), "{text}");
        // Placed by the unit builder, as every unit of the image is.
        let entry = rootfs
            .entry("/etc/systemd/system/atomos-x.target")
            .expect("written");
        assert_eq!(
            rootfs
                .placed_units()
                .get("etc/systemd/system/atomos-x.target"),
            Some(entry)
        );
        // One that stops nothing says nothing of it.
        let mut rootfs = Rootfs::new();
        target(
            &mut rootfs,
            &Target {
                conflicts: &[],
                ..rescue_like()
            },
        )
        .expect("written");
        let text = written(&rootfs);
        assert!(!text.contains("Conflicts="), "{text}");
        assert!(text.contains("\nAfter=sysinit.target\n"), "{text}");
    }

    fn bar_like<'a>() -> StartPoint<'a> {
        StartPoint {
            name: "atomos-x.target",
            description: "A point of a start",
            after: &["atomos-first.service"],
            bound_to: &["atomos-session.service"],
            because: "a test",
        }
    }

    /// Verifies: R22.45, M22.838. Technique: partition. Oracle: specification.
    ///
    /// `systemd.unit(5)` (`BindsTo=`, `After=`) and `systemd.special(7)`'s
    /// synchronization points: the directives written, in order -- no
    /// patience of its own.
    #[test]
    fn a_start_point_is_bound_to_and_after_what_it_names() {
        let mut rootfs = Rootfs::new();
        start_point(&mut rootfs, &bar_like()).expect("written");
        let text = written(&rootfs);
        let directives: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains('='))
            .collect();
        assert_eq!(
            directives,
            [
                "Description=A point of a start",
                "BindsTo=atomos-session.service",
                "After=atomos-session.service atomos-first.service",
            ]
        );
        assert!(text.starts_with("# Written by atomos: a test.\n"), "{text}");
        assert!(
            rootfs
                .placed_units()
                .get("etc/systemd/system/atomos-x.target")
                .is_some(),
            "placed by the unit builder"
        );
    }

    /// Verifies: M22.838. Technique: partition. Oracle: specification.
    ///
    /// The classes of the refusals: its own name, a list left empty, a unit
    /// it names, and a line that would be two; each refusal names the point
    /// and what it cannot say, and nothing is written.
    #[test]
    fn what_a_start_point_cannot_say_is_refused_naming_it() {
        for (given, said) in [
            (
                StartPoint {
                    name: "atomos-x.service",
                    ..bar_like()
                },
                "not a target's name",
            ),
            (
                StartPoint {
                    after: &[],
                    ..bar_like()
                },
                "waits for nothing or is bound to nothing",
            ),
            (
                StartPoint {
                    bound_to: &[],
                    ..bar_like()
                },
                "waits for nothing or is bound to nothing",
            ),
            (
                StartPoint {
                    after: &["first service"],
                    ..bar_like()
                },
                "\"first service\" is not a unit's name",
            ),
            (
                StartPoint {
                    bound_to: &["session"],
                    ..bar_like()
                },
                "\"session\" is not a unit's name",
            ),
            (
                StartPoint {
                    description: "two\nlines",
                    ..bar_like()
                },
                "is not one line",
            ),
            (
                StartPoint {
                    because: "",
                    ..bar_like()
                },
                "is not one line",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            let error = start_point(&mut rootfs, &given).expect_err("refused");
            assert!(matches!(error, Error::Unsupported { .. }));
            let text = atomos_error::said(&error);
            assert!(
                text.contains(said) && text.contains(&format!("the point {}", given.name)),
                "{text}"
            );
            assert!(rootfs.read("/etc/systemd/system/atomos-x.target").is_none());
        }
    }

    #[test]
    fn what_a_target_cannot_say_is_refused_naming_it() {
        // Equivalence classes of the refusals: the target's own name, a
        // unit it names, and a line that would be two.
        for (given, said) in [
            (
                Target {
                    name: "atomos-x.service",
                    ..rescue_like()
                },
                "not a target's name",
            ),
            (
                Target {
                    name: "atomos x.target",
                    ..rescue_like()
                },
                "not a target's name",
            ),
            (
                Target {
                    requires: &[],
                    ..rescue_like()
                },
                "requires nothing",
            ),
            (
                Target {
                    requires: &["sysinit target"],
                    ..rescue_like()
                },
                "\"sysinit target\" is not a unit's name",
            ),
            (
                Target {
                    conflicts: &["rescue"],
                    ..rescue_like()
                },
                "\"rescue\" is not a unit's name",
            ),
            (
                Target {
                    description: "two\nlines",
                    ..rescue_like()
                },
                "is not one line",
            ),
            (
                Target {
                    because: "",
                    ..rescue_like()
                },
                "is not one line",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            let error = target(&mut rootfs, &given).expect_err("refused");
            assert!(matches!(error, Error::Unsupported { .. }));
            let text = atomos_error::said(&error);
            assert!(text.contains(said) && text.contains(given.name), "{text}");
            assert!(rootfs.read("/etc/systemd/system/atomos-x.target").is_none());
        }
    }

    fn handed<'a>() -> Point<'a> {
        Point {
            name: "atomos-x.target",
            description: "Something handed",
            wants: &["atomos-held.service"],
            requisite: &["atomos-taker.service"],
            after: &["atomos-taker.service"],
            conflicts: &[],
            on_failure: &["atomos-ended.target"],
            because: "a test",
            comment: &["Why it is there."],
        }
    }

    /// Requirement: a target no boot starts into says no default
    /// dependencies, and each kind of unit it names in its own directive,
    /// none where it names none. Technique: equivalence partitioning over
    /// the directives named and not. Oracle: systemd.unit(5)'s directives.
    #[test]
    fn a_point_of_the_start_names_its_units_without_default_dependencies() {
        let mut rootfs = Rootfs::new();
        point(&mut rootfs, &handed()).expect("written");
        let text = written(&rootfs);
        let directives: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains('='))
            .collect();
        assert_eq!(
            directives,
            [
                "Description=Something handed",
                "DefaultDependencies=no",
                "Wants=atomos-held.service",
                "Requisite=atomos-taker.service",
                "After=atomos-taker.service",
                "OnFailure=atomos-ended.target",
            ]
        );
        assert!(text.contains("# Why it is there.\n"), "{text}");
        assert!(!text.contains("AllowIsolate"), "{text}");
        let mut rootfs = Rootfs::new();
        point(
            &mut rootfs,
            &Point {
                wants: &[],
                requisite: &[],
                after: &[],
                conflicts: &["atomos-held.service"],
                on_failure: &[],
                ..handed()
            },
        )
        .expect("written");
        let text = written(&rootfs);
        let directives: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains('='))
            .collect();
        assert_eq!(
            directives,
            [
                "Description=Something handed",
                "DefaultDependencies=no",
                "Conflicts=atomos-held.service",
            ]
        );
    }

    /// Requirement: what a point cannot say is refused, naming it, and
    /// nothing is written. Technique: equivalence classes of the refusals.
    /// Oracle: the writer's errors.
    #[test]
    fn what_a_point_cannot_say_is_refused_naming_it() {
        for (given, said) in [
            (
                Point {
                    name: "atomos-x.service",
                    ..handed()
                },
                "not a target's name",
            ),
            (
                Point {
                    on_failure: &["ended"],
                    ..handed()
                },
                "\"ended\" is not a unit's name",
            ),
            (
                Point {
                    comment: &["two\nlines"],
                    ..handed()
                },
                "is not one line",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            let error = point(&mut rootfs, &given).expect_err("refused");
            assert!(matches!(error, Error::Unsupported { .. }));
            let text = atomos_error::said(&error);
            assert!(text.contains(said) && text.contains(given.name), "{text}");
            assert!(rootfs.read("/etc/systemd/system/atomos-x.target").is_none());
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_tree_that_refuses_the_target_is_said_naming_it() {
        let mut rootfs = Rootfs::new();
        rootfs
            .undergo(
                &[],
                vec![(
                    "etc/systemd/system".to_owned(),
                    atomos_modulekit::rootfs::Entry::file("a file", 0o644),
                )],
            )
            .expect("laid as a package lays it");
        let error = target(&mut rootfs, &rescue_like()).expect_err("refused");
        let text = atomos_error::said(&error);
        assert!(text.contains("atomos-x.target"), "{text}");
    }
}
