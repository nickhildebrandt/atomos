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
//!
//! And the one reading of a word the build writes onto the kernel's
//! command line for PID 1 -- the verified root's hash above all
//! ([`ROOT_HASH`], [`parameter`]): PID 1 verifies the root by it, and
//! atomos Setup, the updater, the command line tool and the CI's hardware
//! bench ask which root a line names by the same reading, here because the
//! CI's driver links leaves alone, so that it builds while the product does
//! not.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::format;
use alloc::string::String;

pub mod policy;

/// Where the initramfs carries the image's own command line: the bytes of
/// the UKI's `.cmdline`, which `atomos-init` holds the kernel's line to
/// (decision 0102); a test image's layer lays the test's line over it.
pub const COMMAND_LINE: &str = "/atomos/cmdline";

/// Where the initramfs carries the public half of the image's `ready`
/// phase's PCR policy key, in PEM (decision 0065): an archive of its own
/// after the image's, laid by the build wherever it signs the policy, as
/// systemd's stub lays `.pcrpkey`'s key into one of its own; `atomos-init`
/// hands it on beside the stub's two files.
pub const READY_POLICY_KEY: &str = "/atomos/tpm2-pcr-ready-public-key.pem";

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

/// Where a test image whose fitting declares the session road (the
/// session road, D-20261227-1526-4) says so: a file the test's layer lays
/// over the root below the image's own `/usr/lib/atomos`, which names the
/// one system unit the desktop's compositor tells what the session shows
/// -- the test agent's ([`road`]). The compositor reads it from this path
/// alone, never from `/run` or `/etc`: a shipped image has nothing here.
/// It is no boundary -- the root is a writable overlay over the verified
/// image, so root may lay a file here as the machine runs -- and decides
/// only whether the observation's socket exists; who may observe is the
/// compositor's admission alone.
pub const ROAD: &str = "/usr/lib/atomos/test-road";

/// What [`ROAD`] holds for the unit `unit` in the system manager's slice
/// `slice`: the unit's group below the control groups' root,
/// `<slice>/<unit>`, and a line's end.
#[must_use]
pub fn road(slice: &str, unit: &str) -> String {
    format!("{slice}/{unit}\n")
}

/// The slice and the unit `text`, what [`ROAD`] holds, names: none where it
/// is not one line of a slice and a unit, each one component of a path --
/// neither empty, `.` nor `..`, with no `/`, NUL or white space in it.
#[must_use]
pub fn read_road(text: &str) -> Option<(&str, &str)> {
    let line = text.strip_suffix('\n')?;
    let (slice, unit) = line.split_once('/')?;
    let component = |word: &str| {
        !matches!(word, "" | "." | "..")
            && !word.contains(|character: char| {
                character == '/' || character == '\0' || character.is_whitespace()
            })
    };
    (component(slice) && component(unit)).then_some((slice, unit))
}

/// Where the running machine's ESP is mounted, by `atomos-init` before
/// systemd starts, at the path the Boot Loader Specification names for it
/// (decision 0061): a directory of the image's, which the identity module
/// lays, so that no start makes it beside `/var` (STD-STRUCT-27).
pub const ESP: &str = "/efi";

/// atomos's own directory on the ESP, from the ESP's root: its one
/// spelling, which `atomos_boot_disk::esp::DIRECTORY` is and every unit's place
/// there is made of -- the kernel names the directory as the first lookup
/// spelt it, and systemd compares a unit's places with that name byte for
/// byte.
pub const ESP_DIRECTORY: &str = "EFI/ATOMOS";

/// Where on the ESP the machine's ID is kept, from the ESP's root, in
/// [`ESP_DIRECTORY`] (Q-130): its one spelling, which
/// `atomos_boot_disk::esp::ID_FILE` is and the test daemon's claim of the
/// machine's ID reads it by.
pub const ESP_MACHINE_ID: &str = "EFI/ATOMOS/MACHINE.ID";

/// The kernel parameter that asks for the breaking run (Q-230): the test
/// daemon breaks what it asked, once it has, and asks again.
pub const BREAK: &str = "atomos.break";

/// The kernel parameter that names the serial line a test's harness reads
/// a machine on a console, on the line of every test image made from an
/// image that names no serial console of its own (Q-184: "a console on the
/// serial line"): the second, `ttyS1` -- QEMU's second `-serial`, a PC's
/// second port -- which no image that ships names (archreview-r9 item 3).
/// Named before the console the machine shows, which stays the last and so
/// `/dev/console`; the kernel's log is said on both. The first, `ttyS0`,
/// stays the machine's own -- where its firmware speaks and the keyring's
/// agent asks for the vault's passphrase -- as on the machine that ships;
/// the harness types there what a person at it would. A virtual machine's
/// image names `ttyS0` its console, which the harness reads it on then:
/// Linux binds one serial port, the first named.
pub const HARNESS_CONSOLE: &str = "console=ttyS1";

/// The kernel parameter that starts `SELinux` in `AppArmor`'s place on a test
/// image that asks for it, a development switch of the `SELinux` blocks'
/// guests (D-20261229-2247, roadmap M24.103): the line kernel's order of
/// security modules (its recipe's `LSM`) with `selinux` where `apparmor`
/// stands. Both are exclusive modules, of which the kernel starts the first
/// named, so the one this word names is the one started, and `AppArmor`,
/// left out, is not. The kernel reads the word before any policy exists. An
/// image that ships names no `lsm=`: its kernel starts the order it was
/// built with, `AppArmor` first, until `SELinux` enforces on every image and
/// takes `AppArmor`'s place in the order itself (brief selinuxenforce), which
/// ends this word.
pub const SELINUX_FIRST: &str = "lsm=landlock,lockdown,yama,selinux,ipe,bpf";

/// The device of the line [`HARNESS_CONSOLE`] names, which a test image
/// has journald forward the journal to by name (`TTYPath=`,
/// journald.conf(5)), where `/dev/console` is the machine's screen.
pub const HARNESS_TTY: &str = "/dev/ttyS1";

/// The device of a machine's first serial line, `ttyS0`: its own, and the
/// harness's where the machine's command line names it a console.
pub const FIRST_TTY: &str = "/dev/ttyS0";

/// The device of the serial line a test's harness reads a machine on whose
/// kernel's command line is `line`: the first, [`FIRST_TTY`], where `line`
/// names it a console -- a virtual machine's, Q-075 -- and the second,
/// [`HARNESS_TTY`], elsewhere. Linux binds a serial console to one port,
/// the first named of its kind ("one console per device type",
/// Documentation/admin-guide/serial-console.rst), so a second serial line
/// named after the first would be no console; and a test image of an image
/// that names none names the second ([`HARNESS_CONSOLE`]). What the test
/// daemon says to the harness itself it writes here.
#[must_use]
pub fn harness_tty(line: &str) -> &'static str {
    if line
        .split_ascii_whitespace()
        .any(|word| word == "console=ttyS0" || word.starts_with("console=ttyS0,"))
    {
        FIRST_TTY
    } else {
        HARNESS_TTY
    }
}

/// The kernel parameter that names the hash the system's root is verified
/// against, in `veritytab(5)`'s word, as the build writes it
/// (`atomos_image::verity::Verity::cmdline`) and PID 1 reads it
/// (`atomos_boot_disk::verity::read`).
pub const ROOT_HASH: &str = "roothash";

/// The value of the parameter `name` of the kernel's command line
/// `cmdline`, as PID 1 reads the words the build writes onto it -- each
/// word between ASCII whitespace, its value after the first `=`, none of
/// them quoted -- where it is there. A parameter said twice counts as it
/// was said last: the root hash PID 1 verifies the root against is the last
/// [`ROOT_HASH`], and so is the one every other program asks a line for.
#[must_use]
pub fn parameter<'line>(cmdline: &'line str, name: &str) -> Option<&'line str> {
    cmdline
        .split_ascii_whitespace()
        .filter_map(|word| word.split_once('='))
        .filter(|(word, _)| *word == name)
        .map(|(_, value)| value)
        .next_back()
}

/// What `atomos-init` says, after its name, once it laid a test's parts over
/// the root under a test image's own line, before how many: the mark the
/// QEMU test of a planted archive reads its breaker by (REQ-BOOT-254).
pub const TEST_LAYER_LAID: &str =
    "a test's parts are laid over the root, under a test image's own line:";

/// Every record of the kernel's audit let into its log, unlimited (roadmap
/// M4.97): the first parameter every test image's command line ends in
/// ([`TEST_LINE_END`]).
pub const KERNEL_LOG_UNLIMITED: &str = "sysctl.kernel.printk_ratelimit=0";

/// debugfs, which the line's kernel gives only where its command line asks
/// (`CONFIG_DEBUG_FS_ALLOW_NONE`, roadmap M24.106): a parameter every test
/// image's command line ends in ([`TEST_LINE_END`]), and no image that
/// ships names.
pub const DEBUG_FS: &str = "debugfs=on";

/// The system manager told to have the kernel record every system call its
/// units' filters refuse (`SYSTEMD_LOG_SECCOMP=1` in its environment;
/// roadmap M4.283): a parameter every test image's command line ends in
/// ([`TEST_LINE_END`]).
pub const SECCOMP_LOGGED: &str = "SYSTEMD_LOG_SECCOMP=1";

/// Every person's manager told the same as the system's
/// ([`SECCOMP_LOGGED`]), by the environment the system manager hands them
/// (roadmap M4.283): the last parameter every test image's command line
/// ends in ([`TEST_LINE_END`]).
pub const PERSONS_SECCOMP_LOGGED: &str = "systemd.setenv=SYSTEMD_LOG_SECCOMP=1";

/// The parameters every test image's command line ends in, in their order:
/// the words of the fittings every test image has, which no image a build
/// writes ends in -- its line ends in the system's verity, the generator
/// of mounts left off, or a virtual machine's two consoles. The harness's
/// console is not among them: a test image keeps the consoles its image
/// names, and adds [`HARNESS_CONSOLE`] only where the image names no serial
/// one. What tells a test image's line from any other
/// ([`fitted_for_a_test`]).
pub const TEST_LINE_END: [&str; 4] = [
    KERNEL_LOG_UNLIMITED,
    DEBUG_FS,
    SECCOMP_LOGGED,
    PERSONS_SECCOMP_LOGGED,
];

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
        BREAK, COMMAND_LINE, DEBUG_FS, ESP, FIRST_TTY, HARNESS_CONSOLE, HARNESS_TTY,
        KERNEL_LOG_UNLIMITED, PERSONS_SECCOMP_LOGGED, ROAD, ROOT_HASH, SECCOMP_LOGGED, TEST_LAYER,
        TEST_LINE_END, TEST_PARTS, WRITABLE_LAYER, fitted_for_a_test, harness_tty, parameter,
        read_road, road,
    };

    /// Requirement: one reading of which root a kernel's line names, for
    /// PID 1 and every program that asks it. Technique: partition -- none,
    /// one, two, a word only beginning like it, an empty value, a value with
    /// `=` in it. Oracle: `veritytab(5)`'s words as the build writes them,
    /// and PID 1's verification by the hash said last.
    #[test]
    fn a_parameter_said_twice_is_the_one_said_last() {
        assert_eq!(parameter("quiet console=ttyS0", ROOT_HASH), None);
        assert_eq!(
            parameter("xroothash=ab atomos.roothash=cd roothash", ROOT_HASH),
            None
        );
        assert_eq!(parameter("quiet roothash=ab12 ro", ROOT_HASH), Some("ab12"));
        assert_eq!(parameter("roothash=", ROOT_HASH), Some(""));
        assert_eq!(
            parameter("roothash=00\tquiet\nroothash=ab12 ro", ROOT_HASH),
            Some("ab12")
        );
        assert_eq!(
            parameter("roothash=ab12 quiet roothash=00", ROOT_HASH),
            Some("00")
        );
        assert_eq!(
            parameter("o=superblock=false,format=1", "o"),
            Some("superblock=false,format=1")
        );
    }

    /// Verifies: REQ-BOOT-254. Technique: partition -- a test image's line,
    /// as the test fitting writes it of a hardware image (the harness's
    /// console and the shown one named) and of a virtual machine's (its two
    /// consoles kept), with and without the breaking run's word and with a
    /// line's end or a nought after it; a product image's line, as a build
    /// writes it for a virtual machine, ending in its two consoles, and for
    /// hardware; atomos Setup's line of a product image, `systemd.unit=`
    /// last; atomos Setup's line of a test image; the test's words before
    /// another, or inside a value, one of them alone, or in the other
    /// order; and no line at all. Oracle: decision 0062 (a test image is
    /// never signed for a machine's db) and Q-184 (only a test image carries
    /// a test's parts): a line is a test image's exactly where the test
    /// fittings' words end it.
    #[test]
    fn a_line_is_a_test_image_s_only_where_the_test_fittings_words_end_it() {
        let product = "atomos.upper_size=50% lockdown=integrity module.sig_enforce=1 \
                       roothash=ab systemd.gpt_auto=0";
        let virtual_machine = format!("{product} console=tty0 console=ttyS0");
        let end = TEST_LINE_END.join(" ");
        let test = format!("{product} {HARNESS_CONSOLE} console=tty0 {end}");
        for (line, tested) in [
            (test.clone(), true),
            (format!("{virtual_machine} {end}"), true),
            (
                format!("{product} {BREAK} {HARNESS_CONSOLE} console=tty0 {end}"),
                true,
            ),
            (format!("{test}\n"), true),
            (format!("{test}\0"), true),
            (
                format!(
                    "{product}\t{HARNESS_CONSOLE}\x0b{}",
                    TEST_LINE_END.join("\x0b")
                ),
                true,
            ),
            (product.to_owned(), false),
            (virtual_machine.clone(), false),
            (format!("{product} systemd.unit=atomos-setup.target"), false),
            (format!("{test} systemd.unit=atomos-setup.target"), false),
            (format!("{product} {end} {HARNESS_CONSOLE}"), false),
            (format!("{end} {product}"), false),
            (format!("{product} x={end}"), false),
            (format!("{product} {KERNEL_LOG_UNLIMITED}"), false),
            (format!("{product} {DEBUG_FS}"), false),
            (
                format!("{product} {DEBUG_FS} {KERNEL_LOG_UNLIMITED}"),
                false,
            ),
            (
                format!("{product} {SECCOMP_LOGGED} {PERSONS_SECCOMP_LOGGED}"),
                false,
            ),
            (String::new(), false),
        ] {
            assert_eq!(fitted_for_a_test(&line), tested, "{line:?}");
        }
        assert_eq!(
            TEST_LINE_END,
            [
                KERNEL_LOG_UNLIMITED,
                DEBUG_FS,
                SECCOMP_LOGGED,
                PERSONS_SECCOMP_LOGGED
            ]
        );
    }

    /// Verifies: REQ-TESTIMAGE-12. Technique: exhaustive. Oracle: specification.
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
        // The harness's console one word, a serial line's, and not the
        // machine's own first.
        assert!(
            HARNESS_CONSOLE.starts_with("console=ttyS"),
            "{HARNESS_CONSOLE}"
        );
        assert!(!HARNESS_CONSOLE.contains(char::is_whitespace));
        assert_ne!(HARNESS_CONSOLE, "console=ttyS0");
        // And its device the one it names.
        assert_eq!(
            HARNESS_TTY.strip_prefix("/dev/"),
            HARNESS_CONSOLE.strip_prefix("console=")
        );
    }

    /// Verifies: REQ-TESTIMAGE-14. Technique: partition -- a virtual
    /// machine's line, its first serial console with its speed, a line that
    /// names none, the screen's alone, a test image's of hardware. Oracle:
    /// Linux's one serial console per driver, the first named
    /// (`Documentation/admin-guide/serial-console.rst`).
    #[test]
    fn the_harness_reads_the_first_serial_line_only_where_the_line_names_it_a_console() {
        for (line, tty) in [
            ("roothash=x console=tty0 console=ttyS0", FIRST_TTY),
            ("roothash=x console=ttyS0,115200n8", FIRST_TTY),
            ("roothash=x", HARNESS_TTY),
            ("roothash=x console=tty0", HARNESS_TTY),
            ("roothash=x console=ttyS1 console=tty0", HARNESS_TTY),
            ("roothash=x console=ttyS01", HARNESS_TTY),
        ] {
            assert_eq!(harness_tty(line), tty, "{line}");
        }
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
        assert!(ROAD.starts_with("/usr/lib/atomos/"), "{ROAD}");
        assert_ne!(ROAD, TEST_PARTS);
        for path in [WRITABLE_LAYER, TEST_PARTS, ROAD] {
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

    /// Verifies: the session road's marker (D-20261227-1526-4). Technique:
    /// round trip, and error guessing of every way a line is no unit's
    /// group. Oracle: specification, one line `<slice>/<unit>`.
    #[test]
    fn the_road_names_one_unit_by_its_group_and_nothing_else_reads() {
        let written = road("atomos-test.slice", "atomos-testd.service");
        assert_eq!(written, "atomos-test.slice/atomos-testd.service\n");
        assert_eq!(
            read_road(&written),
            Some(("atomos-test.slice", "atomos-testd.service"))
        );
        for text in [
            "",
            "atomos-test.slice/atomos-testd.service",
            "atomos-test.slice/atomos-testd.service\n\n",
            "atomos-testd.service\n",
            "/atomos-testd.service\n",
            "atomos-test.slice/\n",
            "../atomos-testd.service\n",
            "atomos-test.slice/..\n",
            "a/b/c.service\n",
            "atomos-test.slice/atomos testd.service\n",
            "atomos-test.slice/atomos\0testd.service\n",
        ] {
            assert_eq!(read_road(text), None, "{text:?}");
        }
    }
}
