// SPDX-License-Identifier: Apache-2.0

//! No file of an image raises the privilege of whoever runs it
//! ([decision 0325]).
//!
//! A set-user-ID or set-group-ID program, and a program with file
//! capabilities, is a way from an account to more than the account: it runs
//! with its owner's identity, its group's, or the capabilities its
//! attribute names, whoever starts it. On atomos nothing needs one. Every
//! caller of the programs Debian ships so is root -- systemd, the services
//! the modules write, the test daemon -- or is none: elevation is `run0`
//! for the project's administrators (Q-364), and a password is verified by
//! the login daemon alone (decision 0270). So the bits and the attribute are
//! not carried, wherever a component's files are laid into an image:
//!
//! - **what a step's programs leave**, read back off the sandbox's upper
//!   layer (`sandbox::tree`): dpkg unpacks a package's files with the modes
//!   its archive gives them, and a maintainer script runs `chmod u+s` or
//!   `setcap` -- whatever they set, the image is given the file without it;
//! - **the kept tree**, into which a step's upper layer is folded: a file
//!   is moved there with the mode it was read back with, and without
//!   capabilities (`sandbox::kept`);
//! - **layer zero**, the essential packages' files laid as data before dpkg
//!   first runs ([`crate::bootstrap`]);
//! - **a layer of a container image** read into a tree, held as a step's
//!   file is read back ([`crate::images::entry_of`]).
//!
//! Each bit and capability a step's program or an image's layer set is said,
//! path by path. A test's files, which the init lays over a booted root, are
//! laid by the same rule (`atomos-init`).
//!
//! One rule for every component, so a package or a recipe that ships a
//! set-ID file is shipped without the bit, and nothing lists the files by
//! name. A directory keeps its set-group-ID bit: there it hands the
//! directory's group to what is made in it and raises nothing.
//!
//! The rule's other half is the finished image's audit
//! ([`crate::audit::fit_to_ship`]), which refuses a file that carries
//! either, whoever put it there: a security invariant of class S
//! ([decision 0279]), whose list of exceptions is empty.
//!
//! [decision 0325]: ../../../docs/decisions/0325-no-file-of-an-image-raises-a-privilege.md
//! [decision 0279]: ../../../docs/decisions/0279-the-rules-and-checks-of-the-test-strategy.md

/// The bits of a mode that raise a privilege: set-user-ID and set-group-ID.
pub(crate) use atomos_config::schema::SET_ID;

/// The extended attribute that holds a file's capabilities.
pub(crate) const CAPABILITY: &str = "security.capability";

/// The mode a component's file is laid into an image with: `mode` as its
/// component gives it, less [`SET_ID`] -- except on a directory, whose
/// set-group-ID bit raises nothing.
#[must_use]
pub(crate) const fn laid(mode: u32, directory: bool) -> u32 {
    if directory { mode } else { mode & !SET_ID }
}

#[cfg(test)]
mod tests {
    use super::laid;

    /// Verifies: REQ-SEC-3, C-DEBIAN-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_is_laid_without_its_set_id_bits_and_a_directory_keeps_its_group_s() {
        assert_eq!(laid(0o4755, false), 0o755, "set-user-ID");
        assert_eq!(laid(0o2755, false), 0o755, "set-group-ID");
        assert_eq!(laid(0o6755, false), 0o755, "both");
        assert_eq!(laid(0o4754, false), 0o754, "the rest of the mode stays");
        assert_eq!(laid(0o1777, false), 0o1777, "the sticky bit raises nothing");
        assert_eq!(
            laid(0o2775, true),
            0o2775,
            "a directory hands down its group"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SEC-3. Technique: property-based, over every mode
        /// and both kinds. Oracle: specification -- a file keeps no bit of
        /// 6000 and every other bit of its mode; a directory keeps its mode
        /// whole.
        #[test]
        fn any_mode_is_laid_without_what_raises_a_privilege_but_a_directory_s(
            mode in 0u32..=0o7777,
            directory in proptest::bool::ANY,
        ) {
            let laid = laid(mode, directory);
            if directory {
                proptest::prop_assert_eq!(laid, mode);
            } else {
                proptest::prop_assert_eq!(laid & 0o6000, 0);
                proptest::prop_assert_eq!(laid, mode & 0o1777);
            }
        }
    }
}
