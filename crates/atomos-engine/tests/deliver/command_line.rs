// SPDX-License-Identifier: Apache-2.0

//! The command line an image or its test image boots with: told apart as
//! a test's, and held to the most an x86-64 kernel takes of one -- the
//! module blocklist's word (`module_blacklist=`) is some 580 bytes of it.

use atomos_engine::deliver;
use atomos_image::uki::{Section, carried};

use super::{CAPABLE, bootable, uki};

/// The most an x86-64 kernel takes of its command line, its terminating
/// nought among them: `COMMAND_LINE_SIZE`, as `arch/x86/include/asm/setup.h`
/// of Debian's `linux-source-6.12` 6.12.122-1 defines it. A line any longer
/// is not taken whole, and the words at its end -- atomos Setup's target,
/// the test's fitting -- are the ones lost.
const COMMAND_LINE_SIZE: usize = 2048;

#[test]
fn every_line_an_image_or_its_test_image_boots_with_fits_the_kernel_s_command_line() {
    // Exhaustive over what lengthens a line (technique: every combination
    // of a finite set of switches): a virtual machine's console, a test's
    // breaking and its short periods, the profile of the UKI's -- the
    // system's, and atomos Setup's, whose line is the system's and the
    // target it starts into after it -- and, for a measured image, the
    // parameter that starts its share's init first -- one word more than
    // the line built here, which an instrumented init alone makes. The
    // blocklist's word, some 580 bytes, is on every one.
    let image = bootable(CAPABLE);
    let mut longest = String::new();
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"the root", virtual_machine).expect("an image");
        let mut lines = vec![shipped.clone()];
        for (breaking, short) in [(false, false), (true, false), (false, true), (true, true)] {
            lines.push(
                deliver::tested(
                    &shipped,
                    &deliver::Daemon::alone(b"a daemon"),
                    deliver::TestParts {
                        breaking,
                        short,
                        ..deliver::TestParts::default()
                    },
                )
                .expect("a test image"),
            );
        }
        for uki in &lines {
            let setup = atomos_image::uki::carried_in(
                uki,
                Section::Cmdline,
                atomos_image::pcr::SETUP_PROFILE,
            )
            .expect("Setup's line");
            for line in [
                carried(uki, Section::Cmdline).expect("a command line"),
                setup,
            ] {
                let line = std::str::from_utf8(line).expect("text");
                assert!(
                    line.split(' ')
                        .any(|word| word == atomos_config::expectations::blocklist::WORD),
                    "{line}"
                );
                if line.len() > longest.len() {
                    longest = line.to_owned();
                }
            }
        }
        // Setup's is the longest: the system's, and a word more.
        assert!(
            longest.ends_with(&format!(
                " systemd.unit={}",
                atomos_config::schema::SETUP_TARGET
            )),
            "{longest}"
        );
    }
    // The root's verity here is of a system of a few bytes: a real one's
    // block counts and offsets are numbers of up to twenty digits each, so
    // the bound leaves room for three of them at their widest.
    let measured = longest.len() + 1 + atomos_init::measurement::VARIABLE.len() + 3 * 20;
    assert!(
        measured < COMMAND_LINE_SIZE,
        "{measured} bytes, measured, and the kernel takes {}: {longest}",
        COMMAND_LINE_SIZE - 1
    );
}

#[test]
fn a_test_image_is_told_apart_by_the_command_line_it_carries() {
    // What `atomos test` asks of an image it is handed, to know whether a
    // daemon in it will answer: nothing but what the UKI carries.
    let image = bootable(CAPABLE);
    let fitted = |uki: &[u8]| {
        deliver::fitted_for_a_test(
            std::str::from_utf8(carried(uki, Section::Cmdline).expect("a command line"))
                .expect("text"),
        )
    };
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"x", virtual_machine).expect("an image");
        assert!(!fitted(&shipped), "a virtual machine: {virtual_machine}");
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
        .expect("a test image");
        assert!(fitted(&tested), "a virtual machine: {virtual_machine}");
    }
}
