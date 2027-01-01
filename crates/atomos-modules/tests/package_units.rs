// SPDX-License-Identifier: Apache-2.0

//! A plain package brings programs; a service runs only through a module
//! (Q-398), in a real build.
//!
//! `postgresql-17` in a plain `packages` list, which no module runs:
//! Debian's scripts enable PostgreSQL's unit as the package is installed, and
//! a machine started from an image that kept the link would run a daemon no
//! module confines, writing a log of its own beside the journal. The image's
//! preset enables only what a module runs (`atomos_modules::systemd::presets`)
//! and disables every other unit, the package facility applies it after
//! every install, and the build says, as a notice, what it left disabled and
//! which module runs it.
//!
//! The whole configuration is built, on a root of Debian's packages, in the real
//! sandbox, from the real archive: what the preset disables is what Debian's
//! scripts enabled, not what a stand-in said they would.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox. Behind the `network` feature: it talks to a registry
//! and a Debian mirror.

use std::process::ExitCode;

use atomos_test_harness::{Threads, Trial};

mod common;

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// A machine with PostgreSQL's server as a plain package, and nothing else
/// that knows it: no module runs it.
const PLAIN: &str = "target: vm\npackages:\n  - postgresql-17\n";

/// Where the server's programs are, by Debian's layout for its major.
const PROGRAMS: &str = "/usr/lib/postgresql/17/bin";

/// Where systemd's links that enable a unit live, as the image keys them.
const ENABLING: &str = "etc/systemd/system/";

#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // The program started again inside the sandbox, by its sentinel: a
    // child mode, no run of tests, its words the sandbox's own; every
    // other start is the harness's, which reads libtest's words.
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = std::path::PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    atomos_test_harness::main(Threads::Main, |_| {
        vec![Trial::test(
            "the_plain_package_brings_programs_and_no_service",
            || {
                if the_plain_package_brings_programs_and_no_service() == ExitCode::SUCCESS {
                    Ok(())
                } else {
                    Err("a claim above failed".into())
                }
            },
        )]
    })
}

/// Build [`PLAIN`], and ask the image and the build what each says.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_plain_package_brings_programs_and_no_service() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-package-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        temporary.path().join("sandbox"),
        temporary.path().join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let config = atomos_config::recommended::alone("db.atomos.yaml", "db", PLAIN)
        .expect("the configuration reads");
    let registry = atomos_modules::registry().expect("the modules");
    let assembled = atomos_engine::build::assemble(
        (
            &config.clone().into(),
            &registry,
            &atomos_modulekit::sources::Sources::new("."),
        ),
        (
            &sandbox,
            &atomos_engine::signing::Signing::new(
                atomos_build_signer::Keys::of_a_test_run()
                    .expect("keys of the run's own")
                    .on_a_thread()
                    .expect("a thread"),
            ),
        ),
        &atomos_engine::store::Cache::none(),
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
        common::checked(),
    );
    let assembled = match assembled {
        Ok(assembled) => assembled,
        Err(error) => {
            println!(
                "FAILED: the build of postgresql-17 as a plain package: {}",
                atomos_error::said(&error)
            );
            return ExitCode::FAILURE;
        }
    };

    let mut failed = 0;
    println!("ok: postgresql-17 as a plain package builds");
    for (claim, holds) in what_the_build_says(&assembled) {
        if holds {
            println!("ok: {claim}");
        } else {
            println!("FAILED: {claim}");
            failed += 1;
        }
    }
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Every link under `/etc/systemd/system` that enables a unit, as the image
/// keys it, with where it points.
fn enabling(image: &atomos_modulekit::rootfs::Rootfs) -> Vec<(String, String)> {
    image
        .entries()
        .iter()
        .filter_map(|(path, entry)| match &entry.content {
            atomos_modulekit::rootfs::Content::Symlink(target)
                if path.starts_with(ENABLING) && target != "/dev/null" =>
            {
                Some((path.clone(), target.clone()))
            }
            _ => None,
        })
        .collect()
}

/// What the built image carries and what the build said, claim by claim.
fn what_the_build_says(assembled: &atomos_engine::build::Assembled) -> Vec<(String, bool)> {
    let image = &assembled.rootfs;
    let status = String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
        .into_owned();
    // Every unit the server's packages ship, by the lists dpkg keeps.
    let shipped: Vec<String> = ["postgresql-17", "postgresql-common"]
        .iter()
        .flat_map(|package| {
            String::from_utf8_lossy(
                image
                    .read(&format!("/var/lib/dpkg/info/{package}.list"))
                    .unwrap_or_default(),
            )
            .lines()
            .filter_map(|line| line.strip_prefix("/usr/lib/systemd/system/"))
            .filter(|unit| !unit.contains('/'))
            .map(str::to_owned)
            .collect::<Vec<_>>()
        })
        .collect();
    let links = enabling(image);
    let enabled: Vec<&(String, String)> = links
        .iter()
        .filter(|(path, target)| {
            shipped.iter().any(|unit| {
                path.ends_with(&format!("/{unit}")) || target.ends_with(&format!("/{unit}"))
            })
        })
        .collect();
    let notices: Vec<&str> = assembled
        .warnings
        .iter()
        .filter(|warning| warning.id() == "package-unit-disabled")
        .map(|warning| warning.text.as_str())
        .collect();
    // What `journal:no_log_files` asks of the running machine (§12d): no
    // file under /var/log but the login record systemd keeps. A directory a
    // package made stays, empty, and is no log.
    let logs: Vec<&String> = image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            path.starts_with("var/log/")
                && matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
                && path.as_str() != "var/log/wtmp.db"
        })
        .map(|(path, _)| path)
        .collect();
    vec![
        (
            // The scenario is the one meant: the server came with its
            // common part, whose script enables PostgreSQL's unit.
            "postgresql-17 came with postgresql-common, and nothing else named either".to_owned(),
            status.contains("\nPackage: postgresql-17\n")
                && status.contains("\nPackage: postgresql-common\n")
                && shipped.iter().any(|unit| unit == "postgresql.service"),
        ),
        (
            format!("the server's programs are under {PROGRAMS}"),
            ["postgres", "initdb", "pg_ctl"]
                .iter()
                .all(|program| image.exists(&format!("{PROGRAMS}/{program}"))),
        ),
        (
            format!("no unit of the server's packages is enabled: {enabled:?}"),
            enabled.is_empty(),
        ),
        (
            // What may start is declared where systemd reads it: the preset
            // disables the server's unit, and the image starts only what it
            // enables.
            "the image's preset disables postgresql.service".to_owned(),
            atomos_modulekit::preset::Presets::of_image(image).is_ok_and(|presets| {
                presets.verdict("postgresql.service") == atomos_modulekit::preset::Verdict::Disable
            }),
        ),
        (
            format!("no log file under /var/log, as no daemon of the package ran: {logs:?}"),
            logs.is_empty(),
        ),
        (
            format!(
                "one notice says postgresql.service is left disabled, and that no module runs it: {notices:?}"
            ),
            notices
                .iter()
                .filter(|text| text.contains("postgresql.service"))
                .count()
                == 1
                && notices.iter().any(|text| {
                    text.contains("postgresql.service")
                        && text.contains("left disabled")
                        && text.contains("no module runs it yet")
                }),
        ),
    ]
}
