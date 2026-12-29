// SPDX-License-Identifier: Apache-2.0

//! `profile-enforced` (docs/boot/testd.md): the kernel's `AppArmor` policy
//! holds a profile of the name, in enforce mode (roadmap M4.9) -- read from
//! the policy's own list, `/sys/kernel/security/apparmor/profiles`, a line
//! `<name> (<mode>)` for each profile loaded, the name whole: never a line
//! of another profile whose name only begins or ends with it.

use crate::answer::{Answer, value};

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "profile-enforced";

/// The kernel's list of the profiles it holds, and the mode of each
/// (`apparmor(7)`, the security file system's `profiles`).
const POLICY: &str = "/sys/kernel/security/apparmor/profiles";

/// `profile-enforced` asked with `fields`: none where they are not a
/// profile's name.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [profile]) => Some(answered(std::fs::read(POLICY), profile)),
        _ => None,
    }
}

/// The answer the kernel's list as it was read gives: why it was not read,
/// where it was not -- a kernel without `AppArmor` among the reasons.
fn answered(read: Result<Vec<u8>, std::io::Error>, profile: &str) -> Answer {
    match read {
        Ok(listed) => judged(&String::from_utf8_lossy(&listed), profile),
        Err(error) => Answer::Failed(format!(
            "{POLICY} was not read: {}",
            atomos_error::said(&error)
        )),
    }
}

/// Whether `listed`, the kernel's list, holds `profile` in enforce mode:
/// where it holds it in another, said with that mode; where it holds none of
/// the name, said with how many it holds.
fn judged(listed: &str, profile: &str) -> Answer {
    let modes: Vec<&str> = listed
        .lines()
        .filter_map(|line| line.strip_suffix(')')?.rsplit_once(" ("))
        .filter(|(name, _)| *name == profile)
        .map(|(_, mode)| mode)
        .collect();
    match modes.as_slice() {
        ["enforce"] => Answer::Ok(value(format!("{profile} (enforce)"))),
        [] => Answer::Failed(format!(
            "the kernel's policy holds no profile named {profile}, of the {} it holds",
            listed.lines().count()
        )),
        modes => Answer::Failed(format!(
            "the kernel's policy holds {profile} in {} mode, not enforcing",
            modes.join(" and ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{KIND, about, answered, judged};
    use crate::answer::{Answer, value};

    /// A machine's list: the profile, one whose name begins with it, one
    /// whose name ends with it, and one in complain mode.
    const LISTED: &str = "atomos-zfs-arc (enforce)\n\
                          atomos-zfs-arc-x (complain)\n\
                          x-atomos-zfs-arc (complain)\n\
                          unbound (complain)\n";

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle:
    /// specification (`apparmor(7)`).
    #[test]
    fn a_profile_enforced_holds_by_its_name_whole() {
        assert_eq!(
            judged(LISTED, "atomos-zfs-arc"),
            Answer::Ok(value("atomos-zfs-arc (enforce)"))
        );
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_profile_in_complain_mode_fails_naming_its_mode() {
        assert_eq!(
            judged(LISTED, "unbound"),
            Answer::Failed(
                "the kernel's policy holds unbound in complain mode, not enforcing".to_owned()
            )
        );
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle:
    /// specification: a name another profile's begins or ends with is no
    /// profile of the name.
    #[test]
    fn a_profile_not_loaded_fails_however_others_name_it() {
        assert_eq!(
            judged(LISTED, "zfs-arc"),
            Answer::Failed(
                "the kernel's policy holds no profile named zfs-arc, of the 4 it holds".to_owned()
            )
        );
        assert_eq!(
            judged("", "atomos-zfs-arc"),
            Answer::Failed(
                "the kernel's policy holds no profile named atomos-zfs-arc, of the 0 it holds"
                    .to_owned()
            )
        );
        // A line that is no profile's is passed over.
        assert_eq!(
            judged("atomos-zfs-arc\n", "atomos-zfs-arc"),
            Answer::Failed(
                "the kernel's policy holds no profile named atomos-zfs-arc, of the 1 it holds"
                    .to_owned()
            )
        );
    }

    /// Verifies: M4.9. Technique: partition. Oracle: specification: the
    /// kind with one field is this claim's; any other is not.
    #[test]
    fn the_claim_is_asked_with_one_name_alone() {
        assert_eq!(about(KIND, &[]), None);
        assert_eq!(about(KIND, &["a", "b"]), None);
        assert_eq!(about("mount-option", &["a"]), None);
    }

    /// Verifies: M4.9. Technique: partition. Oracle: specification: the
    /// list read is judged, and one not read fails naming it and why.
    #[test]
    fn the_kernel_s_list_is_judged_as_read_or_its_reading_said() {
        assert_eq!(
            answered(Ok(LISTED.as_bytes().to_vec()), "atomos-zfs-arc"),
            Answer::Ok(value("atomos-zfs-arc (enforce)"))
        );
        let Answer::Failed(why) = answered(
            Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
            "atomos-zfs-arc",
        ) else {
            panic!("a list not read held");
        };
        assert!(
            why.starts_with("/sys/kernel/security/apparmor/profiles was not read: "),
            "{why}"
        );
    }
}
