// SPDX-License-Identifier: Apache-2.0

//! The test-image paths and names one side writes into an image and the
//! other reads, each written once (archreview-r6 R6-11 item 3, the shared
//! constants of 28-claimsources; archreview-r9 A-5).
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
#![warn(missing_docs)]

/// Where the initramfs carries the image's own command line: the bytes of
/// the UKI's `.cmdline`, which `atomos-init` holds the kernel's line to
/// (decision 0102); a test image's layer lays the test's line over it.
pub const COMMAND_LINE: &str = "/atomos/cmdline";

/// Where an image fitted for a test carries the test's parts: an archive of
/// their own after the image's, the root's paths below it, which
/// `atomos-init` lays over the root before it enters it, so that the root
/// tested is the one that ships (Q-184).
pub const TEST_LAYER: &str = "/atomos/test";

/// The kernel parameter that opens the rescue shell (Q-094): read by
/// `atomos-init`, on every test image's line.
pub const RESCUE: &str = "atomos.rescue";

/// The kernel parameter that asks for the breaking run (Q-230): the test
/// daemon breaks what it asked, once it has, and asks again.
pub const BREAK: &str = "atomos.break";

#[cfg(test)]
mod tests {
    use super::{BREAK, COMMAND_LINE, RESCUE, TEST_LAYER};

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
}
