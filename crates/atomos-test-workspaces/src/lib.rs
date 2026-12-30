// SPDX-License-Identifier: Apache-2.0

//! Where a QEMU test's workspace lies, said once.
//!
//! A QEMU test makes its machines, images and pools in a directory of its
//! own, its workspace (`atomos_testkit::qemu::workspace`). Its path is
//! made here and nowhere else:
//! `/var/tmp/atomos-qemu-<user ID>/<six digits of the checkout>-<twelve of
//! the test>` ([`path_for`]). The harness makes the workspace there; the
//! CI's command `cargo xtask workspaces <user ID>` says, to a script, the
//! user's directory and the prefix every workspace of the checkout it was
//! built in begins with ([`users`], [`checkout_prefix`]) -- the evidence
//! of a failed run copied home, a sweep of the workspaces left -- so that
//! no script names a workspace by a formula of its own.
//!
//! ```
//! use std::path::Path;
//!
//! use atomos_test_workspaces::{WORKSPACES, checkout_prefix, path_for, users};
//!
//! // A test of `atomos-cli`'s, run by the user 1044 in a gate's checkout.
//! let checkout = "/home/someone/atomos-gate/crates/atomos-testkit";
//! let test = (
//!     checkout,
//!     "crates/atomos-cli/tests/qemu.rs",
//!     "atomos_cli",
//!     "a_desktop_machine_boots",
//! );
//! let workspace = path_for(Path::new(WORKSPACES), 1044, test);
//! // In the user's own directory, named first by the checkout.
//! let own = users(Path::new(WORKSPACES), 1044);
//! assert_eq!(own, Path::new("/var/tmp/atomos-qemu-1044"));
//! assert_eq!(workspace.parent(), Some(own.as_path()));
//! assert_eq!(checkout_prefix(checkout), "5cdfb4-");
//! let name = workspace.file_name().expect("a name").to_string_lossy();
//! assert!(name.starts_with("5cdfb4-"), "{name}");
//! assert_eq!(name.len(), "5cdfb4-".len() + 12);
//! ```
//!
//! **A directory of each user's own.** Two users who test one checkout on
//! one machine -- two slots of a build machine, each a user of its own, on
//! one checkout's directory -- name each test's workspace alike, as both
//! name it for the checkout and the test; with one directory of workspaces
//! for every user, the second to take one found the first's under its
//! name and was refused, "is another user's" (2026-12-25). The user is
//! part of the path, so no workspace's path is the same for two users.
//!
//! **Digits rather than names.** A test's name is up to a hundred
//! characters, and a path that long is wider than the frame a command's
//! summary sets a file's path in (`atomos-cli`'s `tests/common/summary.rs`;
//! roadmap M3.190). Twelve digits of the test's identity -- the source
//! file that asks, which tells two packages' test programs of one name
//! apart, the test program's crate and the test's name within it -- are
//! forty-eight bits: three hundred tests of a checkout are 44,850 pairs,
//! so two of them share a name with a chance of 44,850 / 2^48, about
//! 1.6e-10, and where they did, the harness's lock refuses the second
//! rather than sharing it.
//!
//! A leaf on the workspace's one FNV-1a (`atomos-checksum`), so that
//! both the test harness and the CI's driver link it: neither may link the
//! other.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use atomos_checksum::fnv;

/// Where tests' workspaces are: on a disk, not in a temporary directory
/// that is memory (CONTRIBUTING.md section 10), and where every machine
/// the tests run on has one (FHS 3.0, 5.15). How long its path is matters
/// to no socket: each is named in its machine's directory
/// (`atomos_qemu::directory`).
pub const WORKSPACES: &str = "/var/tmp";

/// The checkout this crate was built in, by its own directory there: what
/// tells two checkouts' workspaces apart. The harness and the CI's driver
/// built in one checkout name it alike.
pub const CHECKOUT: &str = env!("CARGO_MANIFEST_DIR");

/// The directory of the workspaces of the user `user` in `under`:
/// `atomos-qemu-<user>`, the user by their ID as the asking process's user
/// namespace numbers it. The gate runs a test program in a namespace of its
/// own that maps the person to themselves (`unshare --map-current-user`,
/// `atomos_ci::programs`); two users who each ran their tests in one that
/// maps them to another ID, both to root, would name one directory, and
/// the second would be refused it as another's. The directory itself is
/// never taken away by a sweep: it holds the user's other workspaces.
#[must_use]
pub fn users(under: &Path, user: u32) -> PathBuf {
    under.join(format!("atomos-qemu-{user}"))
}

/// What the name of every workspace of the checkout `checkout` begins
/// with, in its user's directory: six hexadecimal digits of the checkout's
/// path and a `-`.
#[must_use]
pub fn checkout_prefix(checkout: &str) -> String {
    format!("{:06x}-", fnv1a([checkout]) & 0xff_ffff)
}

/// A test's workspace's name in its user's directory ([`users`]): the
/// prefix of its checkout ([`checkout_prefix`]) and twelve hexadecimal
/// digits of the test's identity -- the source file that asks, the test
/// program's crate and the test's name within it. Two numbers of fixed
/// width, never empty: a workspace's path is never its user's directory
/// itself, which emptying the workspace would empty.
#[must_use]
pub fn named_for(checkout: &str, caller: &str, program: &str, test: &str) -> String {
    format!(
        "{}{:012x}",
        checkout_prefix(checkout),
        fnv1a([caller, program, test]) & 0xffff_ffff_ffff
    )
}

/// The workspace of a test, `(checkout, caller, program, test)` as
/// [`named_for`] takes them, of the user `user` in `under`: the user's
/// directory ([`users`]) and in it the test's name.
#[must_use]
pub fn path_for(
    under: &Path,
    user: u32,
    (checkout, caller, program, test): (&str, &str, &str, &str),
) -> PathBuf {
    users(under, user).join(named_for(checkout, caller, program, test))
}

/// FNV-1a over `parts`, a NUL after each, which none holds: an identity
/// told apart by its parts, never by where one ends.
fn fnv1a<const N: usize>(parts: [&str; N]) -> u64 {
    parts.iter().fold(fnv::START, |carried, part| {
        fnv::hash(&[0], fnv::hash(part.as_bytes(), carried))
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{CHECKOUT, checkout_prefix, named_for, path_for, users};

    /// Whether `name` is six hexadecimal digits, a `-` and twelve.
    fn shaped(name: &str) -> bool {
        name.split_once('-').is_some_and(|(checkout, test)| {
            [(checkout, 6), (test, 12)].iter().all(|(digits, length)| {
                digits.len() == *length
                    && digits
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        })
    }

    /// Verifies: REQ-CI-6091. Technique: partition. Oracle: specification.
    #[test]
    fn a_test_s_directory_is_named_for_its_checkout_its_file_its_program_and_its_test() {
        const GATE: &str = "/home/someone/atomos-gate/crates/atomos-testkit";
        const BLOCK: &str = "/home/someone/atomos/crates/atomos-testkit";
        const FILE: &str = "crates/atomos-cli/tests/qemu.rs";
        const JOURNAL: &str =
            "a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald";
        let gate = named_for(GATE, FILE, "qemu", JOURNAL);
        assert!(shaped(&gate), "{gate}");
        assert!(!shaped("0a1b2c"), "no identity");
        assert!(!shaped("0a1b2C-0123456789ab"), "upper case");
        assert_eq!(
            gate,
            named_for(GATE, FILE, "qemu", JOURNAL),
            "one checkout, one name, run after run"
        );
        let block = named_for(BLOCK, FILE, "qemu", JOURNAL);
        assert_ne!(gate[..6], block[..6], "two checkouts, two prefixes");
        assert_eq!(gate[6..], block[6..], "and one test, one identity");
        // The case of 2026-12-22: the journal's pool test and the host key's,
        // in a module of the same program, once both "built-sealed".
        let key = named_for(
            GATE,
            "crates/atomos-cli/tests/qemu/sealed.rs",
            "qemu",
            "sealed::a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots",
        );
        assert_eq!(gate[..6], key[..6], "one checkout's");
        assert_ne!(gate, key);
        // Two packages' test programs of one name -- atomos-cli's and the
        // test kit's `tests/qemu.rs` -- each with a test of one name: told
        // apart by the file that asks.
        assert_ne!(
            gate,
            named_for(GATE, "crates/atomos-testkit/tests/qemu.rs", "qemu", JOURNAL)
        );
        // One file in two programs, as a module of each.
        assert_ne!(gate, named_for(GATE, FILE, "acceptance", JOURNAL));
        // Told apart by its parts, never by where one ends.
        assert_ne!(
            named_for(GATE, FILE, "qemu", "x_test"),
            named_for(GATE, FILE, "qemux", "_test")
        );
    }

    /// A test's directory is named by FNV-1a 64 of its parts, a NUL after
    /// each: the low 24 bits of the checkout's, the low 48 of the test's.
    ///
    /// Verifies: REQ-CI-6091
    /// Technique: known answer.
    /// Oracle: FNV-1a 64 as the IETF draft draft-eastlake-fnv specifies it,
    /// computed apart from the workspace over the bytes
    /// `<checkout>\0` and `<file>\0qemu\0<test>\0`.
    #[test]
    fn a_test_s_directory_is_named_by_fnv_1a_of_its_parts() {
        assert_eq!(
            named_for(
                "/home/someone/atomos-gate/crates/atomos-testkit",
                "crates/atomos-cli/tests/qemu.rs",
                "qemu",
                "a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald",
            ),
            "5cdfb4-bc16226e0d82"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6091. Technique: property. Oracle: invariant.
        ///
        /// A name's first six digits are the checkout's alone, and its last
        /// twelve differ wherever the file, the program or the test does --
        /// two tests of a checkout share no directory. Programs as Cargo names
        /// a test program's crate, tests as the harness names them (paths of
        /// identifiers).
        #[test]
        fn a_test_s_directory_s_name_is_its_checkout_s_and_its_test_s_alone(
            checkout in "/[a-z/-]{1,40}",
            callers in proptest::collection::btree_set("[a-z/-]{1,20}\\.rs", 2),
            programs in proptest::collection::btree_set("[a-z_][a-z0-9_]{0,12}", 2),
            tests in proptest::collection::btree_set(
                "[a-z_][a-z0-9_]{0,20}(::[a-z_][a-z0-9_]{0,20}){0,3}",
                2,
            ),
        ) {
            let mut names = std::collections::BTreeSet::new();
            for caller in &callers {
                for program in &programs {
                    for test in &tests {
                        let name = named_for(&checkout, caller, program, test);
                        proptest::prop_assert!(shaped(&name), "{}", name);
                        proptest::prop_assert_eq!(
                            &name[..6],
                            &named_for(&checkout, "", "", "")[..6],
                            "{}",
                            name
                        );
                        names.insert(name);
                    }
                }
            }
            proptest::prop_assert_eq!(names.len(), 8, "{:?}", names);
        }

        /// Verifies: REQ-CI-6120. Technique: property. Oracle: invariant.
        ///
        /// One test of two checkouts, each tested by two users -- any IDs, the
        /// superuser's among them -- is a workspace for each user and each
        /// name, each in its user's own directory and in no other user's: two
        /// users testing one checkout never meet in one (2026-12-25, where the
        /// second was refused the first's). Users' IDs as the kernel numbers
        /// them, up to the last below the one no user has (`(uid_t) -1`,
        /// chown(2)). Two checkouts may share their six digits, once in some
        /// sixteen million: the workspaces are counted by the names.
        /// Escape: ESC-12.
        #[test]
        fn two_users_name_no_workspace_alike_whichever_checkout_they_test(
            checkouts in proptest::collection::btree_set("/[a-z/-]{1,40}", 2),
            ids in proptest::collection::btree_set(
                proptest::prop_oneof![
                    proptest::strategy::Just(0_u32),
                    proptest::strategy::Just(1000),
                    1_u32..u32::MAX
                ],
                2,
            ),
        ) {
            fn identity(checkout: &str) -> (&str, &str, &str, &str) {
                (checkout, "src/qemu/called.rs", "atomos_testkit", "a")
            }
            let under = Path::new("/var/tmp");
            let mut paths = std::collections::BTreeSet::new();
            for checkout in &checkouts {
                for &user in &ids {
                    let path = path_for(under, user, identity(checkout));
                    let own = users(under, user);
                    proptest::prop_assert_eq!(path.parent(), Some(own.as_path()), "{}", path.display());
                    proptest::prop_assert_eq!(
                        own.parent(),
                        Some(under),
                        "{}",
                        own.display()
                    );
                    paths.insert(path);
                }
            }
            let names: std::collections::BTreeSet<_> = checkouts
                .iter()
                .map(|checkout| {
                    let (checkout, caller, program, test) = identity(checkout);
                    named_for(checkout, caller, program, test)
                })
                .collect();
            let parents: std::collections::BTreeSet<_> =
                paths.iter().filter_map(|path| path.parent()).collect();
            proptest::prop_assert_eq!(paths.len(), 2 * names.len(), "{:?}", paths);
            proptest::prop_assert_eq!(parents.len(), 2, "one directory a user: {:?}", parents);
        }
    }

    /// Verifies: REQ-CI-6120. Technique: partition. Oracle: specification.
    #[test]
    fn a_user_s_directory_and_a_checkout_s_prefix_are_what_its_workspaces_begin_with() {
        // What `cargo xtask workspaces` says to a script: every workspace of
        // a user of this checkout lies in the user's directory and begins
        // with the checkout's prefix.
        let under = Path::new("/var/tmp");
        assert_eq!(users(under, 1044), Path::new("/var/tmp/atomos-qemu-1044"));
        assert_eq!(users(under, 0), Path::new("/var/tmp/atomos-qemu-0"));
        assert_eq!(
            checkout_prefix("/home/someone/atomos-gate/crates/atomos-testkit"),
            "5cdfb4-"
        );
        let path = path_for(under, 1044, (CHECKOUT, "src/a.rs", "atomos_a", "a"));
        assert_eq!(path.parent(), Some(users(under, 1044).as_path()));
        assert!(
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&checkout_prefix(CHECKOUT))),
            "{}",
            path.display()
        );
        assert!(
            CHECKOUT.ends_with("/crates/atomos-test-workspaces"),
            "{CHECKOUT}"
        );
    }
}
