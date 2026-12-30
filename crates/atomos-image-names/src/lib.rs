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

/// The kernel parameter that asks for the breaking run (Q-230): the test
/// daemon breaks what it asked, once it has, and asks again.
pub const BREAK: &str = "atomos.break";

/// What `atomos-init` says, after its name, once it laid a test's parts over
/// the root under a test image's own line, before how many: the mark the
/// QEMU test of a planted archive reads its breaker by (REQ-BOOT-254).
pub const TEST_LAYER_LAID: &str =
    "a test's parts are laid over the root, under a test image's own line:";

/// The kernel's console on the serial line, which a harness reads with a
/// pipe and nothing else (Q-184: "a console on the serial line"): the
/// first of the parameters every test image's command line ends in
/// ([`TEST_LINE_END`]).
pub const SERIAL_CONSOLE: &str = "console=ttyS0";

/// Every record of the kernel's audit let into its log, unlimited (roadmap
/// M4.97): the last of the parameters every test image's command line ends
/// in ([`TEST_LINE_END`]).
pub const KERNEL_LOG_UNLIMITED: &str = "sysctl.kernel.printk_ratelimit=0";

/// The parameters every test image's command line ends in, in their order:
/// the words of the fittings every test image has, which no image a build
/// writes ends in -- its line ends in the system's verity, the generator
/// of mounts left off, or a virtual machine's two consoles. What tells a
/// test image's line from any other ([`fitted_for_a_test`]).
pub const TEST_LINE_END: [&str; 2] = [SERIAL_CONSOLE, KERNEL_LOG_UNLIMITED];

/// Whether `cmdline` is a test image's: whether its last parameters, as the
/// kernel splits a line at its whitespace, are [`TEST_LINE_END`], a nought
/// or a line's end after them aside. The one test of it, for every side
/// that asks: `atomos-init`, which lays a test's parts over the root only
/// where the image's own line -- signed with the UKI, measured into PCR 11,
/// and the kernel's line held to it word for word (decision 0102) -- is a
/// test image's, which is never signed for a machine's db (decision 0062;
/// Q-184: only a test image carries a test's parts); and `atomos test`,
/// which asks it of an image it is handed, to know whether a daemon in it
/// will answer.
#[must_use]
pub fn fitted_for_a_test(cmdline: &str) -> bool {
    // The kernel's whitespace among ASCII's characters: Rust's and the
    // vertical tab (`isspace`, `lib/cmdline.c`'s `next_arg`).
    let space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r');
    let mut words = cmdline
        .trim_end_matches('\0')
        .split(space)
        .filter(|word| !word.is_empty());
    TEST_LINE_END
        .iter()
        .rev()
        .all(|wanted| words.next_back() == Some(*wanted))
}

#[cfg(test)]
mod tests {
    use super::{
        BREAK, COMMAND_LINE, ESP, KERNEL_LOG_UNLIMITED, SERIAL_CONSOLE, TEST_LAYER, TEST_LINE_END,
        TEST_PARTS, WRITABLE_LAYER, fitted_for_a_test,
    };

    /// Verifies: REQ-BOOT-254. Technique: partition -- a test image's line,
    /// as the test fitting writes it, with and without the breaking run's
    /// word and with a line's end or a nought after it; a product image's
    /// line, as a build writes it for a virtual machine, ending in its two
    /// consoles, and for hardware; atomos Setup's line of a product image,
    /// `systemd.unit=` last; atomos Setup's line of a test image; the test's
    /// words in another order, or not at the line's end, or inside a value;
    /// one of them alone; and no line at all. Oracle: decision 0062 (a test
    /// image is never signed for a machine's db) and Q-184 (only a test
    /// image carries a test's parts): a line is a test image's exactly
    /// where the test fittings' words end it.
    #[test]
    fn a_line_is_a_test_image_s_only_where_the_test_fittings_words_end_it() {
        let product = "atomos.upper_size=50% lockdown=integrity module.sig_enforce=1 \
                       roothash=ab systemd.gpt_auto=0";
        let test = format!("{product} {SERIAL_CONSOLE} {KERNEL_LOG_UNLIMITED}");
        for (line, tested) in [
            (test.clone(), true),
            (
                format!("{product} {BREAK} {SERIAL_CONSOLE} {KERNEL_LOG_UNLIMITED}"),
                true,
            ),
            (format!("{test}\n"), true),
            (format!("{test}\0"), true),
            (
                format!("{product}\t{SERIAL_CONSOLE}\x0b{KERNEL_LOG_UNLIMITED}"),
                true,
            ),
            (product.to_owned(), false),
            (format!("{product} console=tty0 console=ttyS0"), false),
            (format!("{product} systemd.unit=atomos-setup.target"), false),
            (format!("{test} systemd.unit=atomos-setup.target"), false),
            (
                format!("{product} {KERNEL_LOG_UNLIMITED} {SERIAL_CONSOLE}"),
                false,
            ),
            (
                format!("{SERIAL_CONSOLE} {KERNEL_LOG_UNLIMITED} {product}"),
                false,
            ),
            (
                format!("{product} {SERIAL_CONSOLE} x={KERNEL_LOG_UNLIMITED}"),
                false,
            ),
            (format!("{product} {KERNEL_LOG_UNLIMITED}"), false),
            (KERNEL_LOG_UNLIMITED.to_owned(), false),
            (String::new(), false),
        ] {
            assert_eq!(fitted_for_a_test(&line), tested, "{line:?}");
        }
        assert_eq!(TEST_LINE_END, [SERIAL_CONSOLE, KERNEL_LOG_UNLIMITED]);
    }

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
        assert!(BREAK.starts_with("atomos."), "{BREAK}");
        assert!(!BREAK.contains(char::is_whitespace), "{BREAK}");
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
