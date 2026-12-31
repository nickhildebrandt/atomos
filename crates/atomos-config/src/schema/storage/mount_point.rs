// SPDX-License-Identifier: Apache-2.0

//! Where a dataset is mounted, as a mount unit can say it: a path systemd
//! can write in a unit, and one it can name the unit after. The file's to
//! refuse, before a build, since a path a unit cannot say is one no machine
//! mounts.

use atomos_programs::unit_name::{Mode, escaped};
use atomos_yaml::Spanned;

use crate::error::Error;
use crate::schema::at;

/// A mount point systemd can say in a unit: no control character, no `%`,
/// which it reads as a specifier, no space at an end, and no backslash at the
/// end, which joins a line to the next; and one systemd names a unit after
/// ([`mount_unit`]), in a name short enough for a file.
pub(crate) fn validate_mount_point(
    path: &str,
    value: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let text = &value.value;
    if text.chars().any(char::is_control)
        || text.contains('%')
        || text.trim() != text.as_str()
        || text.ends_with('\\')
    {
        return Err(invalid(
            path,
            value,
            field,
            "a mount point a unit cannot say",
            "a path with no control character, no `%`, no space at either end and no backslash \
             at the end",
            "systemd reads `%` as a specifier and a backslash at the end as a line going on: \
             name the directory without them",
        ));
    }
    let Some(unit) = mount_unit(text) else {
        return Err(invalid(
            path,
            value,
            field,
            "a mount point no unit is named after",
            "a path with no `..` part",
            "systemd names a mount unit after the path it mounts, and names none after a path \
             that climbs out of a directory: name the directory itself",
        ));
    };
    if unit.len() > LONGEST_UNIT {
        return Err(invalid(
            path,
            value,
            field,
            "a mount point too long to name its unit after",
            "a path whose unit's name, as `systemd-escape --path` writes it, fits in 255 \
             characters -- each character but a letter, a digit, `:`, `_` and `.` taking four",
            "a mount unit is named after its path, and a file has no longer name: mount it \
             higher up, or with fewer hyphens and other escaped characters",
        ));
    }
    Ok(())
}

/// The longest name a unit file can have: the longest a file can.
const LONGEST_UNIT: usize = 255;

/// The name systemd insists the unit that mounts at `path` has: what
/// `systemd-escape --path --suffix=mount` makes of it. `None` for a path
/// with a `..` part, which systemd names no unit after.
#[must_use]
pub fn mount_unit(path: &str) -> Option<String> {
    escaped(path, Mode::Path).map(|name| format!("{name}.mount"))
}

fn invalid(
    path: &str,
    value: &Spanned<String>,
    field: &str,
    problem: &str,
    expected: &str,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found: format!("{:?}", value.value),
        remedy: remedy.to_owned(),
    }
    .at()
}

#[cfg(test)]
mod tests {
    use atomos_yaml::Spanned;

    use super::validate_mount_point;
    use crate::error::Error;

    /// The schema refuses a path with a `..` part as no normalised absolute
    /// one before it asks whether a unit can mount there: the check is the
    /// mount point's own all the same.
    #[test]
    fn a_mount_point_that_climbs_out_of_a_directory_is_refused() {
        let value = Spanned::new(
            "/srv/../home".to_owned(),
            atomos_text_location::Location::UNKNOWN,
        );
        let Err(Error::Invalid(invalid)) =
            validate_mount_point("machine.atomos.yaml", &value, "pools[0].datasets[0].path")
        else {
            panic!("refused");
        };
        assert_eq!(invalid.problem, "a mount point no unit is named after");
        assert_eq!(invalid.found, "\"/srv/../home\"");
        assert_eq!(invalid.field, "pools[0].datasets[0].path");
    }
}
