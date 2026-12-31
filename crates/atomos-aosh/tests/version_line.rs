// SPDX-License-Identifier: GPL-2.0-only

//! What the built Shell says when it is asked `--version`: `atomos-version`'s
//! line for `aosh`, `aosh <version> (<commit> <day>)` -- `unknown` in the
//! brackets where the build stated no revision, `-dirty` after an unclean
//! tree's commit -- and the Shell's descent on the line after it (decision
//! 0068; the coordinator's ruling 4 of 2026-12-29). The first line is held
//! to `ci/release-identity.ere`, decision 0068's pattern, read as data and
//! matched by the Shell's own regular expressions.
//!
//! And what it prints of the C library's messages where a person names a
//! German locale: English, whatever `LANG`, `LANGUAGE`, `LC_ALL`, `LC_CTYPE`
//! and `LC_MESSAGES` say, in its environment or set by its script, since the
//! Shell never sets the C library's locale, which stays the C locale
//! (D-20261227-1936-3; CONTRIBUTING §3: no `setlocale(3)` anywhere,
//! D-20261224-0545-3). The test compiles `de_DE.UTF-8` with the host's
//! `localedef` into a directory of its own (`LOCPATH`), and first shows that
//! `cat`, which sets its locale from the environment, says the same refusal
//! in German there, from glibc's German catalogue (`libc-l10n`).

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use atomos_aosh_pcre2::utf32::Regex;
use atomos_syscall_process::temporary::TemporaryDirectory;

/// The form every program's version line is held to.
const RELEASE_IDENTITY: &str = include_str!("../../../ci/release-identity.ere");

/// The locale variables a person names German by, each set alone and then all at once, as
/// `(name, value)`.
const GERMAN: [(&str, &str); 5] = [
    ("LANG", "de_DE.UTF-8"),
    ("LANGUAGE", "de"),
    ("LC_ALL", "de_DE.UTF-8"),
    ("LC_CTYPE", "de_DE.UTF-8"),
    ("LC_MESSAGES", "de_DE.UTF-8"),
];

/// The variables the C library reads a locale by: [`GERMAN`]'s and `LOCPATH`, which no program
/// the test runs takes from the test's own environment.
const LOCALE_VARIABLES: [&str; 6] = [
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LOCPATH",
];

/// Whether `line` has the release's form.
fn has_the_release_form(line: &str) -> bool {
    let pattern: Vec<char> = RELEASE_IDENTITY.trim_end().chars().collect();
    let line: Vec<char> = line.chars().collect();
    Regex::new(pattern.as_slice())
        .expect("the form is a pattern")
        .is_match(line.as_slice())
        .expect("a line is matched")
}

/// The built Shell run to its end with `arguments`, its standard input the null device, the
/// locale variables of its environment replaced by `locale`.
#[expect(
    clippy::disallowed_methods,
    reason = "the Shell links no crate of atomos but its shared parts, and atomos_testkit is \
              none (D-20261230-0011), so not atomos_testkit's starter; the program started is \
              the one built, asked --version or given a script of one redirection that fails, \
              which reaches no bus and ends at once (a row of ci/bounded-programs.tsv)"
)]
fn shell(arguments: &[&str], locale: &[(&str, &OsStr)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aosh"));
    command.args(arguments).stdin(Stdio::null());
    for variable in LOCALE_VARIABLES {
        command.env_remove(variable);
    }
    command.envs(locale.iter().copied());
    command.output().expect("aosh runs")
}

/// The host's `program` run to its end with `arguments`, the locale variables of its environment
/// replaced by `environment`.
#[expect(
    clippy::disallowed_methods,
    reason = "the host's localedef, and cat as a program that sets its locale from the \
              environment, neither a program of the workspace: the Shell's tests cannot link \
              atomos_testkit (D-20261230-0011); each reads its arguments alone and ends at once"
)]
fn host(program: &str, arguments: &[&OsStr], environment: &[(&str, &OsStr)]) -> Output {
    let mut command = Command::new(program);
    command.args(arguments).stdin(Stdio::null());
    for variable in LOCALE_VARIABLES {
        command.env_remove(variable);
    }
    command.envs(environment.iter().copied());
    command.output().expect("the host's program runs")
}

/// Verifies: REQ-SHELL-191.
/// Technique: scenario, over the one program built. Oracle: the
/// specification -- `atomos-version`'s line for `aosh`, the form of
/// `ci/release-identity.ere` for a stated clean revision, and the two lines
/// the requirement names.
#[test]
fn the_built_shell_says_its_version_line_and_its_descent() {
    let output = shell(&["--version"], &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let said = String::from_utf8(output.stdout).expect("aosh says text");
    let lines: Vec<&str> = said.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 2, "{said:?}");
    assert_eq!(lines[1], "the atomos Shell, from fish 4.10.0\n", "{said:?}");
    let first = lines[0].strip_suffix('\n').expect("the first line ends");
    assert_eq!(
        first,
        atomos_version::Identity::of("aosh").to_string(),
        "{said:?}"
    );
    let version = env!("CARGO_PKG_VERSION");
    let unknown = first == format!("aosh {version} (unknown)");
    let clean = first.replacen("-dirty ", " ", 1);
    let stated = has_the_release_form(&clean) && clean.starts_with(&format!("aosh {version} ("));
    assert!(unknown || stated, "{said:?}");
}

/// Verifies: REQ-SHELL-466.
/// Technique: partition (each locale variable naming German alone in the
/// environment, all of them at once, and each set by the script itself), over
/// the one program built. Oracle: specification (POSIX.1-2024, XSH `open`:
/// `EISDIR` for a directory opened for writing; the C locale's `strerror` text
/// for it, "Is a directory"), beside `cat`'s German text of the same error
/// under the same locale, which shows the locale and the catalogue there.
#[test]
fn a_c_library_s_message_is_english_whatever_the_locale_variables_say() {
    let compiled =
        TemporaryDirectory::new_in(Path::new(env!("CARGO_TARGET_TMPDIR")), "aosh-locale-")
            .expect("a directory for the locale");
    let german = compiled.path().join("de_DE.UTF-8");
    let made = host(
        "localedef",
        &[
            OsStr::new("-i"),
            OsStr::new("de_DE"),
            OsStr::new("-f"),
            OsStr::new("UTF-8"),
            german.as_os_str(),
        ],
        &[],
    );
    // localedef ends 1 for warnings of a source it compiled whole.
    assert!(matches!(made.status.code(), Some(0 | 1)), "{made:?}");
    let locpath = ("LOCPATH", compiled.path().as_os_str());
    let directory = env!("CARGO_TARGET_TMPDIR");

    let control = host(
        "cat",
        &[OsStr::new(directory)],
        &[locpath, ("LC_ALL", OsStr::new("de_DE.UTF-8"))],
    );
    let refused = String::from_utf8_lossy(&control.stderr);
    assert!(
        refused.contains("Ist ein Verzeichnis"),
        "a program that sets its locale says German here, or the test proves nothing: {control:?}"
    );

    let in_environment = GERMAN
        .iter()
        .map(|variable| (std::slice::from_ref(variable), String::new()))
        .chain(std::iter::once((GERMAN.as_slice(), String::new())));
    let set_by_script = GERMAN
        .iter()
        .map(|(variable, value)| (&[][..], format!("set -gx {variable} {value}; ")));
    for (locale, before) in in_environment.chain(set_by_script) {
        let mut environment = vec![locpath];
        environment.extend(
            locale
                .iter()
                .map(|&(name, value)| (name, OsStr::new(value))),
        );
        let script = format!("{before}echo > '{directory}'");
        let output = shell(&["--no-config", "-c", &script], &environment);
        assert!(!output.status.success(), "{output:?}");
        let said = String::from_utf8(output.stderr).expect("aosh says text");
        assert!(
            said.lines().any(|line| line == "open: Is a directory"),
            "{locale:?} {before:?}: {said:?}"
        );
    }
}
