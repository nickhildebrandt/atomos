// SPDX-License-Identifier: Apache-2.0

//! A target a boot starts into: named on the kernel's line
//! (`systemd.unit=`), as atomos Setup's is (decision 0260), and so isolated
//! to -- what it requires runs, and nothing else of the image's.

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

#[cfg(test)]
mod tests {
    use atomos_modulekit::module::Error;
    use atomos_modulekit::rootfs::Rootfs;

    use super::{Target, target};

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

    /// Verifies: REQ-BOOT-99. Technique: partition. Oracle: specification (`Requires=` and
    /// `After=` `sysinit.target`, `Conflicts=` the rescue units, `AllowIsolate=yes`).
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
