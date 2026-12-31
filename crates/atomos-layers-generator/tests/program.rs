// SPDX-License-Identifier: Apache-2.0

//! The generator as systemd runs it: three directories, the first of which
//! it writes into; a machine whose image carries no texts lays nothing,
//! says why at the error level and exits 1, so that a machine without its
//! layers' memory never starts unsaid; a command line its tree refuses lays
//! nothing, is said in GNU's words at the error level where it says what it
//! did, and ends it with the usage status.

use atomos_testkit::run::Run;

/// The generator run with `arguments`.
fn run(arguments: &[&std::ffi::OsStr]) -> std::process::Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-layers-generator"))
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What the run said on its standard error, where the kernel's log does
/// not take it.
fn said(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Whether the test's own process may write the kernel's log -- as root,
/// as on the coverage stage's machine: the run then says its line there
/// and nothing on its standard error, so only then is a silent standard
/// error what is wanted. Opened and closed, nothing written. The run
/// itself writes its one line into the test machine's kernel log then, as
/// `atomos-trial-generator`'s own program tests do: what is asserted of it
/// there is the writer's own test (`atomos_journal::kernel_log`), which
/// reads the line back from a log of the test's own.
fn writes_the_kernel_log() -> bool {
    std::fs::OpenOptions::new()
        .write(true)
        .open(atomos_journal::kernel_log::DEVICE)
        .is_ok()
}

/// That `said` is what the run says where it says it: nothing on its
/// standard error where the kernel's log takes the line, and else a line
/// at the error level that `holds`.
fn said_as_an_error(said: &str, holds: impl Fn(&str) -> bool) {
    if writes_the_kernel_log() {
        assert_eq!(said, "", "said in the kernel's log, not here");
    } else {
        assert!(said.starts_with("<3>atomos-layers-generator: "), "{said}");
        assert!(holds(said), "{said}");
    }
}

/// Verifies: REQ-ARG-15. Technique: partition, boundary -- no directory,
/// one, two, four, and a word it does not know. Oracle: specification
/// (systemd.generator(7): the three directories systemd hands; GNU's two
/// lines of refusal, each said at error where the generator says what it
/// did, and the usage status, before anything is laid).
#[test]
fn a_command_line_of_other_than_three_directories_lays_nothing_and_is_refused() {
    let program = env!("CARGO_BIN_EXE_atomos-layers-generator");
    for (arguments, refusal) in [
        (&[][..], "missing normal-dir operand"),
        (&["a"][..], "missing early-dir operand"),
        (&["a", "b"][..], "missing late-dir operand"),
        (&["a", "b", "c", "d"][..], "extra operand 'd'"),
        (
            &["--atomos-no-such-option"][..],
            "unrecognized option '--atomos-no-such-option'",
        ),
    ] {
        let arguments: Vec<&std::ffi::OsStr> = arguments.iter().map(std::ffi::OsStr::new).collect();
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let refused = format!(
            "<3>atomos-layers-generator: {program}: {refusal}\n<3>atomos-layers-generator: Try \
             '{program} --help' for more information.\n"
        );
        said_as_an_error(&said(&output), |said| said == refused);
    }
}

/// Verifies: REQ-BOOT-219. Requirement: decision 0152 §5 -- a machine whose
/// image carries no text of the slices' drop-ins is told its layers' memory
/// is unbounded, at the error level, and nothing is laid in any directory.
/// Technique: the test's own machine, no atomos image, as the root. Oracle:
/// the rule's "said, and the slices start without them".
///
/// The generator reads the machine's own root, `/`: on a host that carries
/// the image's texts (`/usr/lib/atomos/layers/*.conf`) -- an atomos machine
/// -- it would lay the drop-ins and exit 0. The tests run on build hosts,
/// which carry none.
#[test]
fn a_machine_whose_image_carries_no_texts_lays_nothing_and_says_so_as_an_error() {
    let at = tempfile::tempdir().expect("a directory");
    let [normal, early, late] = ["normal", "early", "late"].map(|name| at.path().join(name));
    for directory in [&normal, &early, &late] {
        std::fs::create_dir(directory).expect("made");
    }
    let output = run(&[normal.as_os_str(), early.as_os_str(), late.as_os_str()]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    for directory in [&normal, &early, &late] {
        assert_eq!(
            std::fs::read_dir(directory).expect("read").count(),
            0,
            "{output:?}"
        );
    }
    said_as_an_error(&said(&output), |said| {
        said.starts_with("<3>atomos-layers-generator: the layers' memory is unbounded, as ")
            && said.contains(atomos_layer_memory::BASE_MEMORY_TEXT)
    });
}
