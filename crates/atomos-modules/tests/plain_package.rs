// SPDX-License-Identifier: Apache-2.0

//! A plain package in a real build, built once and asked two things: that
//! it brings programs and no service (Q-398), and that what its scripts
//! made for one machine is taken out (the package facility's catalogue,
//! `atomos_modules::machine_unique`).
//!
//! `postgresql-17` in a plain `packages` list, with no module that knows
//! it, on a virtual machine:
//!
//! - **No service.** Debian's scripts enable PostgreSQL's unit as the
//!   package is installed, and a machine started from an image that kept the
//!   link would run a daemon no module confines, writing a log of its own
//!   beside the journal. The image's preset enables only what a module runs
//!   (`atomos_modules::systemd::presets`) and disables every other unit, the
//!   package facility applies it after every install, and the build says, as
//!   a notice, what it left disabled and which module runs it.
//! - **Nothing made for one machine.** Its dependency ssl-cert makes the
//!   snakeoil key and certificate as it is installed, in the sandbox, and a
//!   build that carried them would carry the same key to every machine --
//!   which the build's audit refuses. The catalogue takes them out after the
//!   install, and nothing makes them again (the cryptography standard of
//!   2026-12-13): the build succeeds, the audit finds nothing, and neither
//!   the pair nor a unit that would make it is in the image.
//!
//! The whole configuration is built once, on a root of Debian's packages,
//! in the real sandbox, from the real archive, by the first test that asks
//! for it: what the preset disables and what the catalogue answers is what
//! Debian's scripts did, not what a stand-in said they would.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox. Behind the `network` feature: it talks to a
//! registry and a Debian mirror.

use std::process::ExitCode;
use std::sync::{Mutex, PoisonError};

use atomos_engine::build::Assembled;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_test_harness::{Failed, Threads, Trial};

mod common;

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// A machine with PostgreSQL's server as a plain package, and nothing else
/// that knows it: no module runs it, nor takes anything out on its behalf.
const PLAIN: &str = "target: vm\npackages:\n  - postgresql-17\n";

/// Where the server's programs are, by Debian's layout for its major.
const PROGRAMS: &str = "/usr/lib/postgresql/17/bin";

/// Where systemd's links that enable a unit live, as the image keys them.
const ENABLING: &str = "etc/systemd/system/";

/// The snakeoil pair, where ssl-cert's script makes it.
const KEY: &str = "/etc/ssl/private/ssl-cert-snakeoil.key";
const CERTIFICATE: &str = "/etc/ssl/certs/ssl-cert-snakeoil.pem";

/// The one build of [`PLAIN`], made by the first test that asks for it:
/// the image and what the build said, or why it failed.
static BUILT: Mutex<Option<Result<Assembled, String>>> = Mutex::new(None);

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
        vec![
            Trial::test(
                "the_plain_package_brings_programs_and_no_service",
                the_plain_package_brings_programs_and_no_service,
            ),
            Trial::test("the_plain_package_builds", the_plain_package_builds),
        ]
    })
}

/// Verifies: Q-398. Technique: a whole build of a plain package from the real archive. Oracle: dpkg's lists of the server's packages, the image's preset as `atomos_modulekit::preset` evaluates it, and the build's own notices.
/// The server's programs are in the image, no unit of its packages is
/// enabled, the preset disables its unit, no log file is left, and one
/// notice says the unit is left disabled and that no module runs it.
fn the_plain_package_brings_programs_and_no_service() -> Result<(), Failed> {
    claimed_of_the_build(|assembled| what_the_build_says(assembled))
}

/// Verifies: Q-128. Technique: a whole build of a plain package from the real archive. Oracle: the build's audit, `fit_to_ship`, and the image's own dpkg database.
/// The build succeeds, the audit finds nothing the image may not carry,
/// and neither the snakeoil pair ssl-cert's script made nor a unit that
/// would make it on the machine is in the image.
fn the_plain_package_builds() -> Result<(), Failed> {
    claimed_of_the_build(|assembled| {
        // Programs of atomos's own alone, at their paths: nothing the other
        // test asks of the image, whichever of the two runs first.
        laid_after_the_steps(&mut assembled.rootfs);
        what_the_image_carries(&assembled.rootfs)
    })
}

/// The claims `judge` makes of the one build ([`BUILT`]), each said as it
/// holds or fails: a failure where one fails, or where the build did.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn claimed_of_the_build(
    judge: impl FnOnce(&mut Assembled) -> Vec<(String, bool)>,
) -> Result<(), Failed> {
    let mut built = BUILT.lock().unwrap_or_else(PoisonError::into_inner);
    let assembled = match built.get_or_insert_with(built_once) {
        Ok(assembled) => assembled,
        Err(why) => {
            println!("FAILED: the build of postgresql-17 as a plain package: {why}");
            return Err("the build failed".into());
        }
    };
    println!("ok: postgresql-17 as a plain package builds");
    let mut failed = 0;
    for (claim, holds) in judge(assembled) {
        if holds {
            println!("ok: {claim}");
        } else {
            println!("FAILED: {claim}");
            failed += 1;
        }
    }
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} claim(s) above failed").into())
    }
}

/// The configuration of [`PLAIN`], a machine of a project of its own.
fn the_plain_machine() -> atomos_config::schema::Config {
    atomos_config::recommended::alone("db.atomos.yaml", "db", PLAIN)
        .unwrap_or_else(|error| panic!("the configuration reads: {}", atomos_error::said(&error)))
}

/// [`PLAIN`] assembled whole in a sandbox of its own, from no store, or
/// why it could not be.
fn built_once() -> Result<Assembled, String> {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-plain-package-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|error| format!("a directory of its own: {}", atomos_error::said(&error)))?;
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        temporary.path().join("sandbox"),
        temporary.path().join("packages"),
        std::env::current_exe().map_err(|error| atomos_error::said(&error))?,
        SENTINEL,
    )
    .map_err(|error| format!("a sandbox of its own: {}", atomos_error::said(&error)))?;
    let config = the_plain_machine();
    let registry = atomos_modules::registry().map_err(|error| atomos_error::said(&error))?;
    let signing = atomos_engine::signing::Signing::new(
        atomos_build_signer::Keys::of_a_test_run()
            .map_err(|error| atomos_error::said(&error))?
            .on_a_thread()
            .map_err(|error| atomos_error::said(&error))?,
    );
    atomos_engine::build::assemble(
        (
            &config.clone().into(),
            &registry,
            &atomos_modulekit::sources::Sources::new("."),
        ),
        (&sandbox, &signing),
        &atomos_engine::store::Cache::none(),
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
        common::checked(),
    )
    .map_err(|error| atomos_error::said(&error))
}

/// What the build lays after the steps, before its audit, laid in `image`:
/// the programs of atomos's own the modules run, whose units start them --
/// every image's time service (decision 0207), atomos Setup's install
/// program (roadmap M8.29), the power service (roadmap M12.104) and the
/// health watch (roadmap M7.16) among them -- and atomos-init, which every
/// root carries for emergency and rescue mode's drop-ins (the engine's
/// `init_written`). The steps alone are assembled here, so a stand-in takes
/// the place of each.
fn laid_after_the_steps(image: &mut Rootfs) {
    let registry = atomos_modules::registry().expect("the modules");
    for runs in registry.runs(&the_plain_machine()) {
        image
            .write(runs.program.path, b"\x7fELF", runs.mode)
            .unwrap_or_else(|error| {
                panic!("{} laid: {}", runs.program.name, atomos_error::said(&error))
            });
    }
    let init = atomos_programs::INIT;
    image
        .write(init.path, b"\x7fELF", 0o700)
        .unwrap_or_else(|error| panic!("{} laid: {}", init.name, atomos_error::said(&error)));
}

/// Every link under `/etc/systemd/system` that enables a unit, as the image
/// keys it, with where it points.
fn enabling(image: &Rootfs) -> Vec<(String, String)> {
    image
        .entries()
        .iter()
        .filter_map(|(path, entry)| match &entry.content {
            Content::Symlink(target) if path.starts_with(ENABLING) && target != "/dev/null" => {
                Some((path.clone(), target.clone()))
            }
            _ => None,
        })
        .collect()
}

/// What the image's dpkg database says, as text.
fn status(image: &Rootfs) -> String {
    String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default()).into_owned()
}

/// What the built image carries and what the build said of its units,
/// claim by claim.
fn what_the_build_says(assembled: &Assembled) -> Vec<(String, bool)> {
    let image = &assembled.rootfs;
    let status = status(image);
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
                && matches!(entry.content, Content::File(_))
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

/// What the built image carries of what ssl-cert's script made, claim by
/// claim, with what the build lays after the steps laid in it.
fn what_the_image_carries(image: &Rootfs) -> Vec<(String, bool)> {
    let status = status(image);
    let audited = atomos_engine::audit::fit_to_ship(image);
    vec![
        (
            // The scenario is the one meant: ssl-cert came with the server,
            // and its script ran in the sandbox.
            "ssl-cert came with the server, and nothing named it".to_owned(),
            status.contains("\nPackage: ssl-cert\n")
                && status.contains("\nPackage: postgresql-17\n"),
        ),
        (
            format!(
                "the audit finds nothing the image may not carry{}",
                audited
                    .as_ref()
                    .err()
                    .map_or_default(|why| format!(": {why}"))
            ),
            audited.is_ok(),
        ),
        (
            "the snakeoil key is not in the image".to_owned(),
            !image.exists(KEY),
        ),
        (
            "nor its certificate, nor a link to it by its hash".to_owned(),
            !image.exists(CERTIFICATE)
                && !image.entries().iter().any(|(path, entry)| {
                    path.starts_with("etc/ssl/certs/")
                        && matches!(
                            &entry.content,
                            Content::Symlink(target) if target.ends_with("ssl-cert-snakeoil.pem")
                        )
                }),
        ),
        (
            // And nothing makes it on the machine: no unit of any name that
            // runs make-ssl-cert or names the pair.
            "nor a unit that would make the pair on the machine".to_owned(),
            !image.entries().iter().any(|(path, entry)| {
                path.starts_with(ENABLING)
                    && match &entry.content {
                        Content::File(bytes) => {
                            let unit = String::from_utf8_lossy(bytes);
                            unit.contains("snakeoil") || unit.contains("make-ssl-cert")
                        }
                        _ => path.contains("snakeoil"),
                    }
            }),
        ),
    ]
}
