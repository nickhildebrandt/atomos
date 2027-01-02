// SPDX-License-Identifier: Apache-2.0

//! What a package's script makes for one machine, taken out of a real build.
//!
//! `postgresql-17` in a plain `packages` list, with no module that knows it:
//! its dependency ssl-cert makes the snakeoil key and certificate as it is
//! installed, in the sandbox, and a build that carried them would carry the
//! same key to every machine -- which the build's audit refuses. The package
//! facility's catalogue (`atomos_modules::machine_unique`) takes them out
//! after the install, and nothing makes them again (the cryptography
//! standard of 2026-12-13): the build succeeds, the audit finds nothing, and
//! neither the pair nor a unit that would make it is in the image.
//!
//! The whole configuration is built, on a root of Debian's packages, in the real
//! sandbox, from the real archive: what the catalogue answers is what Debian's
//! scripts did, not what a stand-in said they would.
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
/// that knows it: no module to take anything out on its behalf.
const PLAIN: &str = "target: vm\npackages:\n  - postgresql-17\n";

/// The snakeoil pair, where ssl-cert's script makes it.
const KEY: &str = "/etc/ssl/private/ssl-cert-snakeoil.key";
const CERTIFICATE: &str = "/etc/ssl/certs/ssl-cert-snakeoil.pem";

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
        vec![Trial::test("the_plain_package_builds", || {
            if the_plain_package_builds() == ExitCode::SUCCESS {
                Ok(())
            } else {
                Err("a claim above failed".into())
            }
        })]
    })
}

/// Build [`PLAIN`], and ask the image what it carries.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_plain_package_builds() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-machine-unique-")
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
    let mut image = match assembled {
        Ok(assembled) => assembled.rootfs,
        Err(error) => {
            println!(
                "FAILED: the build of postgresql-17 as a plain package: {}",
                atomos_error::said(&error)
            );
            return ExitCode::FAILURE;
        }
    };

    // What the build lays after the steps, before its audit: the programs
    // of atomos's own the modules run, whose units start them -- every
    // image's time service (decision 0207), atomos Setup's install program
    // (roadmap M8.29), the power service (roadmap M12.104), the health
    // watch (roadmap M7.16) and the self-test of the disks atomos holds
    // whole (roadmap M7.92) among them -- and atomos-init, which every root
    // carries for emergency and rescue mode's drop-ins (the engine's
    // `init_written`). The steps alone are assembled here, so a stand-in
    // takes the place of each.
    for runs in registry.runs(&config) {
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
    let mut failed = 0;
    println!("ok: postgresql-17 as a plain package builds");
    for (claim, holds) in what_the_image_carries(&image) {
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

/// What the built image carries, claim by claim.
fn what_the_image_carries(image: &atomos_modulekit::rootfs::Rootfs) -> Vec<(String, bool)> {
    let status = String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
        .into_owned();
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
                            atomos_modulekit::rootfs::Content::Symlink(target)
                                if target.ends_with("ssl-cert-snakeoil.pem")
                        )
                }),
        ),
        (
            // And nothing makes it on the machine: no unit of any name that
            // runs make-ssl-cert or names the pair.
            "nor a unit that would make the pair on the machine".to_owned(),
            !image.entries().iter().any(|(path, entry)| {
                path.starts_with("etc/systemd/system/")
                    && match &entry.content {
                        atomos_modulekit::rootfs::Content::File(bytes) => {
                            let unit = String::from_utf8_lossy(bytes);
                            unit.contains("snakeoil") || unit.contains("make-ssl-cert")
                        }
                        _ => path.contains("snakeoil"),
                    }
            }),
        ),
    ]
}
