// SPDX-License-Identifier: Apache-2.0

//! The test-image paths and names one side writes into an image and the
//! other reads, each written once (archreview-r6 R6-11 item 3, the shared
//! constants of 28-claimsources; archreview-r9 A-5) -- and the one path of
//! every image's the build lays and `atomos-init` mounts on, the ESP's.
//!
//! The build and the test fitting write them -- into the initramfs, onto
//! the kernel's command line -- and `atomos-init`, PID 1, and the test
//! daemon read them. Typed twice, a renamed path makes a test layer that
//! nothing lays over the root, or a breaking run nobody starts. So they are
//! here, in a crate that depends on nothing, which PID 1 may link as every
//! other side does (CONTRIBUTING §5d rule 28). The remaining test-image
//! paths of R6-11 -- the claims', the breakers', the test's radios and
//! devices -- belong here too, with 28-claimsources.
//!
//! Each path is where the kernel unpacks it, from the root: an archive
//! names it without the leading `/`.

#![forbid(unsafe_code)]

/// Where the initramfs carries the image's own command line: the bytes of
/// the UKI's `.cmdline`, which `atomos-init` holds the kernel's line to
/// (decision 0102); a test image's layer lays the test's line over it.
pub const COMMAND_LINE: &str = "/atomos/cmdline";

/// Where an image fitted for a test carries the test's parts: an archive of
/// their own after the image's, the root's paths below it, which
/// `atomos-init` lays over the root before it enters it, so that the root
/// tested is the one that ships (Q-184).
pub const TEST_LAYER: &str = "/atomos/test";

/// Where the root's writable layer is shown on a machine fitted for a test,
/// and on no other (an image that ships shows it nowhere, so that no
/// process reads through it what another wrote past its sandbox): the
/// file system in memory the root's overlay writes what changes into, its
/// `upper` directory what a start wrote beside the image -- moved there by
/// `atomos-init` before it enters the root, root's alone and read-only, as
/// systemd's volatile root keeps its own layer
/// (`systemd-volatile-root.service(8)`). The test daemon reads what a
/// start wrote from there (STD-STRUCT-27).
pub const WRITABLE_LAYER: &str = "/run/systemd/overlay-sysroot";

/// Where a test image says every path its test layer lays over the root,
/// one a line: what the test's own fitting wrote beside the image, which
/// the daemon tells from what the start wrote.
pub const TEST_PARTS: &str = "/usr/lib/atomos/test-parts";

/// Where the running machine's ESP is mounted, by `atomos-init` before
/// systemd starts, at the path the Boot Loader Specification names for it
/// (decision 0061): a directory of the image's, which the identity module
/// lays, so that no start makes it beside `/var` (STD-STRUCT-27).
pub const ESP: &str = "/efi";

/// The kernel parameter that opens the rescue shell (Q-094): read by
/// `atomos-init`, on every test image's line.
pub const RESCUE: &str = "atomos.rescue";

/// The kernel parameter that asks for the breaking run (Q-230): the test
/// daemon breaks what it asked, once it has, and asks again.
pub const BREAK: &str = "atomos.break";

#[cfg(test)]
mod tests {
    use super::{BREAK, COMMAND_LINE, ESP, RESCUE, TEST_LAYER, TEST_PARTS, WRITABLE_LAYER};

    /// Verifies: REQ-TESTIMAGE-2. Technique: exhaustive. Oracle: specification.
    ///
    /// Every path from the root, below the initramfs's own `/atomos`, and
    /// apart from each other; every parameter one word of atomos's own, as
    /// the kernel's line splits it (decision 0102).
    #[test]
    fn every_name_is_one_path_below_atomos_or_one_word_of_atomos_s_own() {
        for path in [COMMAND_LINE, TEST_LAYER] {
            assert!(path.starts_with("/atomos/"), "{path}");
            assert!(!path.contains(char::is_whitespace), "{path}");
        }
        assert!(!TEST_LAYER.starts_with(COMMAND_LINE) && !COMMAND_LINE.starts_with(TEST_LAYER));
        for word in [RESCUE, BREAK] {
            assert!(word.starts_with("atomos."), "{word}");
            assert!(!word.contains(char::is_whitespace), "{word}");
        }
        assert_ne!(RESCUE, BREAK);
    }

    /// Verifies: STD-STRUCT-27. Technique: exhaustive. Oracle:
    /// specification -- the writable layer on `/run`, which the layer does
    /// not hold, so that showing it writes nothing into it, below systemd's
    /// own directory there, as systemd's volatile root keeps its own
    /// (`systemd-volatile-root.service(8)`); and the test's parts below the
    /// image's own `/usr/lib/atomos`, which the test layer lays over the
    /// root.
    #[test]
    fn the_writable_layer_is_under_run_and_the_test_s_parts_are_said_in_the_image() {
        assert!(
            WRITABLE_LAYER.starts_with("/run/systemd/"),
            "{WRITABLE_LAYER}"
        );
        assert!(TEST_PARTS.starts_with("/usr/lib/atomos/"), "{TEST_PARTS}");
        for path in [WRITABLE_LAYER, TEST_PARTS] {
            assert!(!path.contains(char::is_whitespace), "{path}");
        }
    }

    /// Verifies: STD-STRUCT-27. Technique: one representative. Oracle: the
    /// Boot Loader Specification -- the ESP at `/efi`, beside `/var`, so
    /// that the image lays it.
    #[test]
    fn the_esp_is_where_the_boot_loader_specification_names_it() {
        assert_eq!(ESP, "/efi");
    }
}
