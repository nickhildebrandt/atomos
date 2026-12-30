// SPDX-License-Identifier: Apache-2.0

//! A release, installed as a person installs it (roadmap M2): a new Debian
//! 13 machine is given the release's files and the release key's public
//! halves and nothing else, and runs the commands its `INSTALL.txt` shows
//! -- each line that starts with `$ `, as written, with the lines that
//! continue it -- in order, in the directory it was given them in. Every
//! command has to succeed, each output `INSTALL.txt` says a command must
//! give has to be there, and the atomos installed so has to say its
//! version and check an example's configuration.
//!
//! The release's files are the directory [`FILES`] names: what a person
//! downloads -- the release's files, among them its Debian package,
//! `atomos_<version>_amd64.deb` (decision 0069), which `INSTALL.txt`
//! installs with apt, and `release-key-ed25519.pem` and
//! `release-key-mldsa87.pem`. What the machine fetches -- Debian's
//! packages `INSTALL.txt` installs -- is what a person's machine fetches.

use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;

use atomos_testkit::cloud::{DEBIAN_13, Machine, Size};
use atomos_testkit::timeout::Timeout;

use super::{both_streams, introduction, pinned_images, repository_root, shell_word};

/// The variable naming the directory of the release's files, which the
/// release's loop sets.
const FILES: &str = "ATOMOS_RELEASE_FILES";

/// What the machine is given: as a person's computer, a little.
const SIZE: Size = Size {
    processors: NonZeroU32::new(4).expect("not zero"),
    memory: NonZeroU64::new(8 * 1024).expect("not zero"),
    disk: 40,
};

/// How `INSTALL.txt` shows a command: indented four, after `$ `.
const PROMPT: &str = "    $ ";

/// The commands `INSTALL.txt` shows, each joined with the lines that
/// continue it (a `\` at its end), in order.
fn commands(install: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut lines = install.lines();
    while let Some(line) = lines.next() {
        let Some(command) = line.strip_prefix(PROMPT) else {
            continue;
        };
        let mut command = command.to_owned();
        while let Some(continued) = command.strip_suffix('\\') {
            let Some(next) = lines.next() else {
                break;
            };
            command = format!("{} {}", continued.trim_end(), next.trim());
        }
        commands.push(command);
    }
    commands
}

/// The fingerprints `INSTALL.txt` says the keys' checks print: the lines
/// of 64 lowercase hexadecimal digits and `  -`, indented four.
fn said_fingerprints(install: &str) -> Vec<&str> {
    install
        .lines()
        .filter_map(|line| line.strip_prefix("    ")?.strip_suffix("  -"))
        .filter(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .collect()
}

/// What the commands' output says that `INSTALL.txt` says they must not:
/// a file `sha256sum -c` found other than listed, or could not read -- a
/// line of its own, never a command's own line, that says `: FAILED`.
fn failed_sums(said: &str) -> Vec<&str> {
    said.lines()
        .filter(|line| !line.starts_with('$') && line.contains(": FAILED"))
        .collect()
}

#[test]
#[ignore = "a rehearsal: the release's loop runs it, with ATOMOS_RELEASE_FILES naming its files"]
fn a_release_installs_on_a_new_debian_13_as_its_install_txt_says() {
    let release = std::env::var_os(FILES).unwrap_or_else(|| {
        panic!("{FILES} names no directory: the release's files, as a person downloads them")
    });
    let release = Path::new(&release);
    let install =
        std::fs::read_to_string(release.join("INSTALL.txt")).expect("the release's INSTALL.txt");
    for file in ["release-key-ed25519.pem", "release-key-mldsa87.pem"] {
        assert!(
            release.join(file).is_file(),
            "{} has no {file}",
            release.display()
        );
    }
    let files: Vec<_> = std::fs::read_dir(release)
        .expect("the release's directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    let packages = files
        .iter()
        .filter_map(|file| file.file_name()?.to_str())
        .filter(|name| name.starts_with("atomos_") && name.ends_with("_amd64.deb"))
        .count();
    assert_eq!(
        packages,
        1,
        "{} holds one Debian package",
        release.display()
    );
    let commands = commands(&install);
    assert!(!commands.is_empty(), "INSTALL.txt shows no command");
    let expected = said_fingerprints(&install);
    assert_eq!(
        expected.len(),
        2,
        "INSTALL.txt shows the two keys' fingerprints"
    );
    println!("  INSTALL.txt shows {} commands", commands.len());

    let workspace = atomos_testkit::qemu::workspace();
    let at = workspace.directory("release");
    let machine = Machine::booted("release", &DEBIAN_13, &pinned_images(), SIZE, &at);
    println!("{}", introduction(&machine));
    let made = machine.reach().run("mkdir download", Timeout::Answer);
    assert!(made.status.success(), "{}", both_streams(&made));
    for file in &files {
        machine.reach().copy(file, "download/");
    }

    // Each command, as written, in that directory; what each printed, kept.
    let mut transcript = String::new();
    for command in &commands {
        transcript.push_str("$ ");
        transcript.push_str(command);
        transcript.push('\n');
        let ran = machine.reach().run(
            &format!("cd download && bash -o pipefail -c {}", shell_word(command)),
            Timeout::Build,
        );
        transcript.push_str(&both_streams(&ran));
        std::fs::write(at.join("install.out"), &transcript).expect("kept");
        assert!(
            ran.status.success(),
            "a command INSTALL.txt shows failed on a new Debian 13: {command}\n{transcript}"
        );
    }
    println!("{transcript}");

    // What INSTALL.txt says the checks print.
    for fingerprint in expected {
        assert!(
            transcript
                .lines()
                .any(|line| line == format!("{fingerprint}  -")),
            "a key's fingerprint is not the one INSTALL.txt shows: {fingerprint}"
        );
    }
    assert_eq!(
        transcript
            .lines()
            .filter(|line| *line == "Signature Verified Successfully")
            .count(),
        2,
        "the two signatures were not both verified"
    );
    assert_eq!(
        failed_sums(&transcript),
        Vec::<&str>::new(),
        "sha256sum -c found a file that is not the one listed"
    );

    // atomos, installed so: its version, and an example's configuration
    // checked.
    machine
        .reach()
        .copy(&repository_root().join("examples/ci"), "example");
    let checked = machine.reach().run(
        "atomos --version && cd example && atomos validate",
        Timeout::Build,
    );
    println!("{}", both_streams(&checked));
    assert!(
        checked.status.success(),
        "atomos, installed as INSTALL.txt says, does not run"
    );
    println!("  installed on a new Debian 13 as INSTALL.txt says, and it runs");
}

/// An `INSTALL.txt` of two commands, one continued, the two keys'
/// fingerprints and a line of prose.
const INSTALL: &str = "Install atomos:\n\n    $ sha256sum -c SHA256SUMS\n    $ sudo apt \\\n      \
                       install ./atomos_1.0.0_amd64.deb\n\nThe keys:\n\n    \
                       0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  -\n    \
                       fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  -\n";

#[test]
fn the_commands_of_install_txt_are_its_prompted_lines_with_their_continuations() {
    assert_eq!(
        commands(INSTALL),
        [
            "sha256sum -c SHA256SUMS",
            "sudo apt install ./atomos_1.0.0_amd64.deb"
        ]
    );
    assert_eq!(
        said_fingerprints(INSTALL),
        [
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
        ]
    );
}

#[test]
fn a_file_the_sums_do_not_list_is_found_and_a_command_s_own_line_is_not() {
    assert_eq!(
        failed_sums(
            "$ sha256sum -c SHA256SUMS: FAILED\natomos_1.0.0_amd64.deb: OK\nUKI.efi: FAILED\n\
             SBOM.json: FAILED open or read\n"
        ),
        ["UKI.efi: FAILED", "SBOM.json: FAILED open or read"]
    );
    assert_eq!(
        failed_sums("atomos_1.0.0_amd64.deb: OK\n"),
        Vec::<&str>::new()
    );
}
