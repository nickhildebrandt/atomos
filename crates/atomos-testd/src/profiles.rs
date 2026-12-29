// SPDX-License-Identifier: Apache-2.0

//! The system services' `AppArmor` profiles of a test image, compiled and
//! loaded in complain mode by `AppArmor`'s parser, pinned and laid into the
//! image by the test (roadmap M4.9, the coordinator's ruling of 2026-12-29
//! on the review of block apparmor1): the parser runs inside the guest
//! alone, never on a host, so that the profiles are compiled for the
//! guest's own kernel. In complain mode the kernel refuses nothing a
//! profile does not allow and records it (`apparmor="ALLOWED"`): what a
//! QEMU test reads as the services' trace.
//!
//! Each of the parser's two runs -- every profile compiled, loading
//! nothing (`--skip-kernel-load`), and every profile compiled and loaded
//! (`--replace`) -- is timed and said: what compiling and loading the
//! profiles at boot takes on that machine.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// What each line this says begins with.
pub(crate) const SAID: &str = "APPARMOR";

/// How long each of the parser's runs is given: a few seconds for the
/// profiles of an image, on a guest of one processor (the measurement of
/// the ruling's finding 4).
const PATIENCE: Duration = Duration::from_secs(120);

/// `load-profiles <directory> <parser>`: every profile directly in the
/// directory -- its files, not its directories, which hold what the
/// profiles include -- compiled and then loaded in complain mode by the
/// parser, each run timed; what it did said; 0 where the profiles were
/// loaded.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn load(arguments: &[String]) -> ExitCode {
    let (lines, loaded) = match arguments {
        [directory, parser] => said(Path::new(directory), parser, &mut timed),
        _ => (
            vec!["failed: asked as `load-profiles <directory> <parser>`".to_owned()],
            false,
        ),
    };
    for line in lines {
        println!("{SAID} {line}");
    }
    ExitCode::from(u8::from(!loaded))
}

/// `argv` run within [`PATIENCE`]: how long it took, or why it did not
/// work, by its program and first argument.
fn timed(argv: &[&str]) -> Result<Duration, String> {
    let started = Instant::now();
    let ran = crate::answer::output_within(argv, PATIENCE)?;
    let took = started.elapsed();
    if ran.worked {
        Ok(took)
    } else {
        Err(format!(
            "{} {}: {}: {}",
            argv.first().copied().unwrap_or_default(),
            argv.get(1).copied().unwrap_or_default(),
            ran.status(),
            ran.complained().trim()
        ))
    }
}

/// What [`loaded`] says, a failure as one line, and whether it loaded.
fn said(
    directory: &Path,
    parser: &str,
    run: &mut impl FnMut(&[&str]) -> Result<Duration, String>,
) -> (Vec<String>, bool) {
    match loaded(directory, parser, run) {
        Ok(lines) => (lines, true),
        Err(why) => (vec![format!("failed: {why}")], false),
    }
}

/// The profiles of `directory` compiled by `parser`, then loaded in
/// complain mode, each run by `run`: a line of what each took, the second
/// naming the profiles loaded.
fn loaded(
    directory: &Path,
    parser: &str,
    run: &mut impl FnMut(&[&str]) -> Result<Duration, String>,
) -> Result<Vec<String>, String> {
    let profiles = profiles(directory)?;
    if profiles.is_empty() {
        return Err(format!("{} holds no profile", directory.display()));
    }
    let paths: Vec<&str> = profiles.iter().filter_map(|path| path.to_str()).collect();
    if paths.len() != profiles.len() {
        return Err(format!(
            "a profile of {} is named in no text",
            directory.display()
        ));
    }
    let names: Vec<&str> = paths
        .iter()
        .map(|path| path.rsplit('/').next().unwrap_or(path))
        .collect();
    let compiling: Vec<&str> = [parser, "--skip-kernel-load", "--skip-cache"]
        .into_iter()
        .chain(paths.iter().copied())
        .collect();
    let compiled = run(&compiling)?;
    let loading: Vec<&str> = [parser, "--replace", "--complain", "--skip-cache"]
        .into_iter()
        .chain(paths.iter().copied())
        .collect();
    let complained = run(&loading)?;
    Ok(vec![
        format!(
            "compiled {} profiles in {} ms",
            profiles.len(),
            compiled.as_millis()
        ),
        format!(
            "loaded {} profiles in complain mode in {} ms: {}",
            profiles.len(),
            complained.as_millis(),
            names.join(" ")
        ),
    ])
}

/// The files directly in `directory`, by name.
fn profiles(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let unread = |error: std::io::Error| {
        format!(
            "{} could not be read: {}",
            directory.display(),
            atomos_error::said(&error)
        )
    };
    let mut profiles = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(unread)? {
        let entry = entry.map_err(unread)?;
        if entry.file_type().map_err(unread)?.is_file() {
            profiles.push(entry.path());
        }
    }
    profiles.sort();
    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::said;

    /// A directory of the test's own, with `files` in it and a directory
    /// of what the profiles include.
    fn laid(files: &[&str]) -> tempfile::TempDir {
        let directory = tempfile::Builder::new()
            .prefix("atomos-testd-profiles-")
            .tempdir()
            .expect("a directory of the test's own");
        std::fs::create_dir(directory.path().join("abi")).expect("a directory beneath");
        std::fs::write(directory.path().join("abi/4.0"), "").expect("written");
        for file in files {
            std::fs::write(directory.path().join(file), "").expect("written");
        }
        directory
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: scenario. Oracle:
    /// specification.
    ///
    /// Every file of the directory, by name and not its directories, first
    /// compiled loading nothing, then loaded in complain mode, each run's
    /// time said and the profiles loaded named.
    #[test]
    fn every_profile_is_compiled_then_loaded_in_complain_mode_each_run_timed() {
        let directory = laid(&["b-thing", "a-thing"]);
        let at = |name: &str| directory.path().join(name).display().to_string();
        let mut asked = Vec::new();
        let mut took = [Duration::from_millis(7), Duration::from_millis(1234)].into_iter();
        let (lines, loaded) = said(directory.path(), "/usr/sbin/apparmor_parser", &mut |argv| {
            asked.push(
                argv.iter()
                    .map(|word| (*word).to_owned())
                    .collect::<Vec<_>>(),
            );
            Ok(took.next().expect("two runs"))
        });
        assert!(loaded, "{lines:?}");
        assert_eq!(
            lines,
            [
                "compiled 2 profiles in 7 ms",
                "loaded 2 profiles in complain mode in 1234 ms: a-thing b-thing",
            ]
        );
        assert_eq!(
            asked,
            [
                vec![
                    "/usr/sbin/apparmor_parser".to_owned(),
                    "--skip-kernel-load".to_owned(),
                    "--skip-cache".to_owned(),
                    at("a-thing"),
                    at("b-thing"),
                ],
                vec![
                    "/usr/sbin/apparmor_parser".to_owned(),
                    "--replace".to_owned(),
                    "--complain".to_owned(),
                    "--skip-cache".to_owned(),
                    at("a-thing"),
                    at("b-thing"),
                ],
            ]
        );
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// A parser that refuses the profiles fails the load at the run it
    /// refused, the load not run after a refused compilation; a directory
    /// without a profile, one with a profile whose name is no text, or
    /// none at all, fails before the parser runs.
    #[test]
    fn a_refused_run_or_a_directory_without_profiles_fails_the_load_saying_why() {
        let directory = laid(&["thing"]);
        let mut runs = 0;
        let (lines, loaded) = said(directory.path(), "/parser", &mut |_| {
            runs += 1;
            Err("/parser /etc/apparmor.d/thing: exit status: 1: a syntax error".to_owned())
        });
        assert!(!loaded);
        assert_eq!(runs, 1);
        assert_eq!(
            lines,
            ["failed: /parser /etc/apparmor.d/thing: exit status: 1: a syntax error"]
        );

        let mut runs = 0;
        let (_, loaded) = said(directory.path(), "/parser", &mut |argv| {
            runs += 1;
            if argv.contains(&"--replace") {
                Err("refused".to_owned())
            } else {
                Ok(Duration::ZERO)
            }
        });
        assert!(!loaded);
        assert_eq!(runs, 2);

        let empty = laid(&[]);
        let (lines, loaded) = said(empty.path(), "/parser", &mut |_| {
            panic!("the parser runs on no profile")
        });
        assert!(!loaded);
        assert_eq!(
            lines,
            [format!(
                "failed: {} holds no profile",
                empty.path().display()
            )]
        );

        let unnamed = laid(&[]);
        std::fs::write(
            unnamed
                .path()
                .join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff")),
            "",
        )
        .expect("written");
        let (lines, loaded) = said(unnamed.path(), "/parser", &mut |_| {
            panic!("the parser runs on no profile")
        });
        assert!(!loaded);
        assert_eq!(
            lines,
            [format!(
                "failed: a profile of {} is named in no text",
                unnamed.path().display()
            )]
        );

        let gone = empty.path().join("none");
        let (lines, loaded) = said(&gone, "/parser", &mut |_| {
            panic!("the parser runs on no profile")
        });
        assert!(!loaded);
        assert!(
            lines[0].starts_with(&format!("failed: {} could not be read: ", gone.display())),
            "{lines:?}"
        );
    }
}
