// SPDX-License-Identifier: Apache-2.0

//! The policy a test image with `SELinux` first loads (roadmap M4.327,
//! M24.103): what the test's layer lays for each case of the QEMU test
//! `selinux_first` (`tests/qemu/selinux_first.rs`), held to the oracle's
//! compile of its text -- a test of its own target holds that without
//! booting a machine (`tests/selinux_first.rs`), in every stage.
//!
//! **The policy is the base as the oracle compiled it, with three changes
//! of the test's own** (no image's policy has them), its text held by its
//! SHA-256 to the base's print as it is now (`readings.tsv`, the guest's
//! answers, `tests/fixtures/selinux-first/`; docs/build/selinux-oracle.md):
//! - **the domains no block has written yet are permissive**, `kernel_t`
//!   and `init_t` (`typepermissive`, appended as test data to the print and
//!   compiled by `secilc` alone, never read by atomos's reader, which
//!   refuses it), until 05-cilbinary's `TestPolicy` takes the QEMU test
//!   over;
//! - **`(handleunknown deny)` in place of `reject`**: every test image
//!   boots Debian's kernel 6.12 today, which still defines the class
//!   `dccp_socket` that Linux 7.3 removed and the base, held to the line
//!   kernel's classes, does not name -- under `reject` that kernel refuses
//!   the policy. `deny` refuses that one class's permissions instead. It
//!   goes once test images boot the line kernel (roadmap M24.13), where
//!   `reject` is what the QEMU test loads;
//! - **policy version 33**, Debian 6.12's newest (`POLICYDB_VERSION_MAX`),
//!   where the line kernel's is 35.

use std::path::{Path, PathBuf};

use atomos_test_image::fitting::Laid;

/// The policy's name, `SELINUXTYPE`: the directory under `/etc/selinux`
/// libselinux reads it from.
const NAMED: &str = "atomos";

/// The policy version Debian's kernel 6.12 reads at most.
const VERSION: u32 = 33;

/// The message bus's `SELinux` configuration: no name of its own context,
/// every bus name the bus's.
const DBUS_CONTEXTS: &str = "<busconfig>\n  <selinux>\n  </selinux>\n</busconfig>\n";

/// The fixtures of the policy the guest compiled.
fn the_oracle_s_answer(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/selinux-first")
        .join(path)
}

/// The text the oracle's guest compiled for the case `case`: the base's
/// print, `(handleunknown deny)` in place of `reject`, `kernel_t` and
/// `init_t` permissive, and for `without-initial-context`
/// `userspace_initial_context` taken out.
fn the_guest_s_text(case: &str) -> String {
    let base = atomos_selinux_compiler::base::policy()
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let mut text =
        base.whole_text()
            .replacen("(handleunknown reject)\n", "(handleunknown deny)\n", 1);
    if case == "without-initial-context" {
        let line = "(policycap userspace_initial_context)\n";
        assert!(text.contains(line), "the base turns the capability on");
        text = text.replacen(line, "", 1);
    }
    text.push_str("(typepermissive kernel_t)\n(typepermissive init_t)\n");
    text
}

/// The domain PID 1 runs in in the case `case`: `init_t` by the initial
/// identifier `init`, but `kernel_t` where `userspace_initial_context` is
/// off.
fn pid_1_s_domain(case: &str) -> &'static str {
    if case == "without-initial-context" {
        "kernel_t"
    } else {
        "init_t"
    }
}

/// The files the test's layer lays for the case `case`: the
/// configuration, which names the policy and enforces it, the binary
/// policy and the file contexts the guest compiled, held to the text it
/// was handed, and the rest of a policy's store the programs on the image
/// read when `SELinux` enforces -- the message bus its `dbus_contexts`,
/// which it refuses to start without, and a login, sshd's and PAM's, the
/// `SELinux` user of a person (`seusers`, every one `system_u`) and the
/// context it starts in when the policy names none reachable
/// (`failsafe_context`, PID 1's own domain, so that no login enters a
/// domain of its own and floods the kernel's audit with its first
/// records). The store is the test's until
/// 06-selinuxbase3 lays the policy on every image.
pub(crate) fn the_policy_laid(case: &str) -> Vec<Laid> {
    let readings = std::fs::read_to_string(the_oracle_s_answer("readings.tsv"))
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let row: Vec<&str> = readings
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|row| row.first() == Some(&case))
        .unwrap_or_else(|| panic!("no reading of {case}: {readings}"));
    let [_, status, policy, file_contexts, handed] = row[..] else {
        panic!("a reading of five columns: {row:?}");
    };
    let text = the_guest_s_text(case);
    assert_eq!(
        handed,
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(text.as_bytes())),
        "the guest compiled another text than the base's print and the test's changes: ask it \
         again (docs/build/selinux-oracle.md)"
    );
    assert_eq!(status, "0", "secilc refused the {case} policy");
    // Each file the guest wrote, held to the SHA-256 it read of it, so that
    // the policy laid is the compile of this text and of no other case.
    let file = |name: &str, read: &str| {
        let bytes = std::fs::read(the_oracle_s_answer(&format!("{case}/{name}")))
            .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
        assert_eq!(
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
            read,
            "the {case} case's {name} is not the one the guest wrote: ask it again \
             (docs/build/selinux-oracle.md)"
        );
        bytes
    };
    let root = format!("/etc/selinux/{NAMED}");
    [
        (
            "/etc/selinux/config".to_owned(),
            format!("SELINUX=enforcing\nSELINUXTYPE={NAMED}\n").into_bytes(),
        ),
        (
            format!("{root}/policy/policy.{VERSION}"),
            file("policy", policy),
        ),
        (
            format!("{root}/contexts/files/file_contexts"),
            file("file_contexts", file_contexts),
        ),
        (
            format!("{root}/contexts/dbus_contexts"),
            DBUS_CONTEXTS.as_bytes().to_vec(),
        ),
        (
            format!("{root}/seusers"),
            b"root:system_u:s0\n__default__:system_u:s0\n".to_vec(),
        ),
        (
            format!("{root}/contexts/failsafe_context"),
            format!("system_r:{}:s0\n", pid_1_s_domain(case)).into_bytes(),
        ),
    ]
    .into_iter()
    .map(|(path, bytes)| Laid::file(&path, 0o644, bytes).expect("a place"))
    .collect()
}
