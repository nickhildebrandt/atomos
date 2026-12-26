// SPDX-License-Identifier: Apache-2.0

//! `memory-peak <unit> <bytes> [<subgroup>]` (docs/boot/testd.md, decision
//! 0148): the memory a service has taken at its most since it started --
//! what its control group says as `memory.peak`, every process of it
//! counted, or, where it delegates its group and its own processes run in a
//! subgroup of it (`DelegateSubgroup=`), what that subgroup says, the
//! groups it makes beside it for others not counted (a container host's
//! pods, roadmap M11.22) -- is no more than the bytes the image's hardware
//! requirements say it needs at the least (Q-505). The answer is the peak, measured, held or not: what a
//! requirement written before it was measured is checked against, and
//! what a measurement reads.

use std::path::{Path, PathBuf};

use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "memory-peak";

/// Where systemd keeps every control group: a service's below the slice it
/// runs in -- the system slice, or a layer's (decision 0152), the workload's
/// for a container host.
const GROUPS: &str = "/sys/fs/cgroup";

/// A mebibyte, which the answer says the bytes in as well.
const MEBIBYTE: u64 = 1 << 20;

/// `memory-peak` asked with `fields`: none where they are not a unit, a
/// number of bytes and perhaps a subgroup.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [unit, most]) => Some(peak(Path::new(GROUPS), unit, None, most)),
        (KIND, [unit, most, subgroup]) => Some(peak(Path::new(GROUPS), unit, Some(subgroup), most)),
        _ => None,
    }
}

/// The control group of `unit` below `groups`: a directory of its name in
/// a slice -- slices nest, a dash a step down -- found by walking the
/// slices alone; `groups` joined with it where no slice holds it, which is
/// not there.
fn group_of(groups: &Path, unit: &str) -> PathBuf {
    let mut slices = vec![groups.to_path_buf()];
    while let Some(slice) = slices.pop() {
        let group = slice.join(unit);
        if group.is_dir() {
            return group;
        }
        let Ok(entries) = std::fs::read_dir(&slice) else {
            continue;
        };
        slices.extend(entries.flatten().map(|entry| entry.path()).filter(|path| {
            path.is_dir() && path.extension().is_some_and(|ending| ending == "slice")
        }));
    }
    groups.join(unit)
}

/// The peak of `unit`'s control group below `groups`, or of its
/// `subgroup` where one is given, held to `most` bytes -- refused, nothing
/// read, where the unit is no service's name of one part, the subgroup no
/// name of one part, or `most` no number.
fn peak(groups: &Path, unit: &str, subgroup: Option<&str>, most: &str) -> Answer {
    let named = unit.ends_with(".service")
        && !unit.starts_with('.')
        && !unit.contains(['/', '\0'])
        && unit != ".service";
    if !named {
        return Answer::Failed(format!(
            "`{unit}` is no service's unit, whose control group is one directory of a slice"
        ));
    }
    if let Some(subgroup) = subgroup
        && (subgroup.is_empty() || subgroup.starts_with('.') || subgroup.contains(['/', '\0']))
    {
        return Answer::Failed(format!(
            "`{subgroup}` is no subgroup of a unit's, one directory of its group"
        ));
    }
    let Ok(most) = most.parse::<u64>() else {
        return Answer::Failed(format!("`{most}` is no number of bytes"));
    };
    let group = group_of(groups, unit);
    let (file, unit) = match subgroup {
        Some(subgroup) => (
            group.join(subgroup).join("memory.peak"),
            format!("{unit}'s {subgroup}"),
        ),
        None => (group.join("memory.peak"), unit.to_owned()),
    };
    let read = match std::fs::read_to_string(&file) {
        Ok(read) => read,
        Err(why) => {
            return Answer::Failed(format!(
                "{unit}'s peak was not read from {}: {why} -- it has not started, or the \
                 kernel keeps no peak",
                file.display()
            ));
        }
    };
    let Ok(bytes) = read.trim().parse::<u64>() else {
        return Answer::Failed(format!(
            "{} says {:?}, which is no number of bytes",
            file.display(),
            read.trim()
        ));
    };
    let said = format!(
        "{unit} took {bytes} bytes ({} MiB) at its most, of {most} ({} MiB) it may",
        bytes.div_ceil(MEBIBYTE),
        most / MEBIBYTE
    );
    if bytes <= most {
        Answer::Measured(said)
    } else {
        Answer::Failed(format!(
            "{said}: the image's requirements say less than it takes"
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{KIND, about, peak};
    use crate::answer::Answer;

    /// [`peak`] of a whole unit.
    fn whole(groups: &std::path::Path, unit: &str, most: &str) -> Answer {
        peak(groups, unit, None, most)
    }

    /// A tree of control groups of the test's own, `unit`'s group in the
    /// system slice saying `said`.
    fn slice(unit: &str, said: Option<&str>) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let group = directory.path().join("system.slice").join(unit);
        std::fs::create_dir(directory.path().join("system.slice")).expect("its slice");
        std::fs::create_dir(&group).expect("its group");
        if let Some(said) = said {
            std::fs::write(group.join("memory.peak"), said).expect("written");
        }
        directory
    }

    #[test]
    fn a_peak_within_the_most_is_measured_and_one_above_it_fails() {
        let services = slice("k3s.service", Some("1073741824\n"));
        assert_eq!(
            whole(services.path(), "k3s.service", "2147483648"),
            Answer::Measured(
                "k3s.service took 1073741824 bytes (1024 MiB) at its most, of 2147483648 \
                 (2048 MiB) it may"
                    .to_owned()
            )
        );
        // The most, to the byte, is within it.
        assert!(matches!(
            whole(services.path(), "k3s.service", "1073741824"),
            Answer::Measured(_)
        ));
        let Answer::Failed(why) = whole(services.path(), "k3s.service", "1073741823") else {
            panic!("a byte above the most");
        };
        assert!(
            why.ends_with("(1023 MiB) it may: the image's requirements say less than it takes"),
            "{why}"
        );
    }

    #[test]
    fn a_unit_is_found_in_whichever_slice_it_runs_in() {
        // A container host in the workload's layer, a service in a base
        // layer's slice below the base's (decision 0152), and a file of a
        // slice's that is no slice.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let groups = directory.path();
        for group in [
            "workload.slice/k3s.service",
            "base.slice/base-network.slice/nftables.service",
            "system.slice",
        ] {
            std::fs::create_dir_all(groups.join(group)).expect("made");
        }
        std::fs::write(groups.join("memory.slice"), "").expect("a file");
        std::fs::write(groups.join("workload.slice/k3s.service/memory.peak"), "5\n")
            .expect("written");
        assert_eq!(
            super::group_of(groups, "k3s.service"),
            groups.join("workload.slice/k3s.service")
        );
        assert_eq!(
            super::group_of(groups, "nftables.service"),
            groups.join("base.slice/base-network.slice/nftables.service")
        );
        assert_eq!(
            super::group_of(groups, "absent.service"),
            groups.join("absent.service")
        );
        assert!(matches!(
            whole(groups, "k3s.service", "5"),
            Answer::Measured(_)
        ));
        // A slice that cannot be read is passed over, and the walk goes on
        // -- as the daemon's tests run, not as root, which reads it.
        let shut = groups.join("shut.slice");
        std::fs::create_dir(&shut).expect("made");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).expect("shut");
        assert_eq!(
            super::group_of(groups, "nftables.service"),
            groups.join("base.slice/base-network.slice/nftables.service")
        );
        // Every slice walked, the shut one among them, for a unit in none.
        assert_eq!(
            super::group_of(groups, "absent.service"),
            groups.join("absent.service")
        );
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).expect("opened");
    }

    #[test]
    fn what_is_no_peak_or_no_unit_is_said_and_never_held() {
        let services = slice("k3s.service", Some("a lot\n"));
        let failed = |unit: &str, most: &str| match whole(services.path(), unit, most) {
            Answer::Failed(why) => why,
            other => panic!("{unit} {most}: {other:?}"),
        };
        assert!(failed("k3s.service", "1").ends_with("which is no number of bytes"));
        assert_eq!(
            failed("k3s.service", "much"),
            "`much` is no number of bytes"
        );
        for unit in [
            "k3s",
            "../k3s.service",
            "a/k3s.service",
            ".service",
            ".k3s.service",
        ] {
            assert!(
                failed(unit, "1").starts_with(&format!("`{unit}` is no service's unit")),
                "{unit}"
            );
        }
        assert!(
            failed("other.service", "1").contains("has not started, or the kernel keeps no peak")
        );
        let silent = slice("k3s.service", None);
        assert!(matches!(
            whole(silent.path(), "k3s.service", "1"),
            Answer::Failed(_)
        ));
    }

    /// A unit that delegates its group is asked of its own processes'
    /// subgroup: the pods beside it not counted; a subgroup that is no
    /// name of one part refused before anything is read.
    ///
    /// Technique: equivalence classes, error guessing.
    #[test]
    fn a_subgroup_s_peak_is_its_own() {
        let services = slice("k3s.service", Some("9999\n"));
        let own = services.path().join("system.slice/k3s.service/supervisor");
        std::fs::create_dir(&own).expect("its subgroup");
        std::fs::write(own.join("memory.peak"), "1048576\n").expect("written");
        assert_eq!(
            peak(
                services.path(),
                "k3s.service",
                Some("supervisor"),
                "1048576"
            ),
            Answer::Measured(
                "k3s.service's supervisor took 1048576 bytes (1 MiB) at its most, of 1048576 \
                 (1 MiB) it may"
                    .to_owned()
            )
        );
        for subgroup in ["", ".", "..", "a/b", "a\0"] {
            assert_eq!(
                peak(services.path(), "k3s.service", Some(subgroup), "1"),
                Answer::Failed(format!(
                    "`{subgroup}` is no subgroup of a unit's, one directory of its group"
                )),
                "{subgroup:?}"
            );
        }
        assert!(matches!(
            peak(services.path(), "k3s.service", Some("absent"), "1"),
            Answer::Failed(_)
        ));
    }

    #[test]
    fn only_its_kind_with_two_or_three_fields_is_answered() {
        assert!(about(KIND, &["k3s.service"]).is_none());
        assert!(about(KIND, &["k3s.service", "1", "supervisor", "more"]).is_none());
        assert!(matches!(
            about(KIND, &["atomos-never-started.service", "1", "supervisor"]),
            Some(Answer::Failed(_))
        ));
        assert!(about("hardware-seen", &["k3s.service", "1"]).is_none());
        // A unit this machine has never started: read where systemd keeps
        // it, and not there.
        assert!(matches!(
            about(KIND, &["atomos-never-started.service", "1"]),
            Some(Answer::Failed(_))
        ));
    }
}
