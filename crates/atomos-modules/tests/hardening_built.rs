// SPDX-License-Identifier: Apache-2.0

//! The hardening module's packages, taken out of a real build.
//!
//! procps -- `sysctl`, `ps`, `top`, `kill` -- left the module (M4.133): a
//! kernel setting is set from its file under `/etc/sysctl.d`, which
//! systemd's own `systemd-sysctl` reads, and claimed by atomos-testd's reading
//! of `/proc/sys`, so nothing of the module's runs it. What is still Debian's
//! to decide is whether anything else in an image pulls it in. Debian's
//! `openssh-server`, `ucf`, `dconf-service` and `cups-daemon` each depend on
//! it, and stay until atomos builds them itself (M24.19); an image with none
//! of them must carry no procps at all.
//!
//! The whole configuration -- a machine with nothing of its own, every
//! choice it leaves out as recommended, the hardening module among them --
//! is built on a root of Debian's packages, in the real sandbox, from the
//! real archive: what the image carries is what Debian's dependencies made
//! of it, not what a stand-in said they would.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox. Behind the `network` feature: it talks to a registry
//! and a Debian mirror.

use std::process::ExitCode;

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// A machine with nothing of its own: no package, no SSH, no desktop, no
/// printer -- the modules every image has, hardening among them, alone.
const BARE: &str = "target: vm\n";

/// The packages of Debian's that depend on procps, and stay until atomos
/// builds them itself (M24.19).
const DEPENDENTS: [&str; 4] = ["openssh-server", "ucf", "dconf-service", "cups-daemon"];

#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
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
    a_bare_image_builds()
}

/// Build [`BARE`], and ask the image what it carries.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn a_bare_image_builds() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hardening-built-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        temporary.path().join("sandbox"),
        temporary.path().join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let config = atomos_config::recommended::alone("bare.atomos.yaml", "bare", BARE)
        .expect("the configuration reads");
    let registry = atomos_modules::registry().expect("the modules");
    let assembled = atomos_engine::build::assemble(
        (
            &config.into(),
            &registry,
            &atomos_modulekit::sources::Sources::new("."),
        ),
        (
            &sandbox,
            &atomos_engine::signing::Signing::new(
                atomos_build_signer::Keys::of_a_test_run()
                    .expect("keys of the run's own")
                    .on_a_thread()
                    .expect("a signer of the run's own"),
            ),
        ),
        &atomos_engine::store::Cache::none(),
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
        // The machine's revocation source, made once for the one build that
        // reaches Debian's network, as a program makes it in its `main`.
        atomos_cryptography::tls::revocation::Checked::By(
            atomos_revocation_reader::machine::Machine::open(atomos_revocation::journaled)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ),
    );
    let image = match assembled {
        Ok(assembled) => assembled.rootfs,
        Err(error) => {
            println!(
                "FAILED: the build of a bare machine: {}",
                atomos_error::said(&error)
            );
            println!("test result: FAILED. 0 passed; 1 failed;");
            return ExitCode::FAILURE;
        }
    };
    let (mut passed, mut failed) = (1, 0);
    println!("ok: a bare machine builds");
    for (claim, holds) in what_the_bare_image_carries(&image) {
        if holds {
            println!("ok: {claim}");
            passed += 1;
        } else {
            println!("FAILED: {claim}");
            failed += 1;
        }
    }
    println!("test result: ok. {passed} passed; {failed} failed;");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The packages dpkg says are in `status`, by name.
fn named_in_status(status: &str) -> Vec<&str> {
    status
        .split("\n\n")
        .filter_map(|stanza| {
            stanza
                .lines()
                .find_map(|line| line.strip_prefix("Package: "))
        })
        .collect()
}

/// What the built image carries, claim by claim.
fn what_the_bare_image_carries(image: &atomos_modulekit::rootfs::Rootfs) -> Vec<(String, bool)> {
    let status = String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
        .into_owned();
    let packages = named_in_status(&status);
    let present: Vec<&str> = DEPENDENTS
        .into_iter()
        .filter(|dependent| packages.contains(dependent))
        .collect();
    vec![
        (
            // The scenario is the one meant: the hardening module ran, and
            // wrote the kernel's settings.
            "the hardening module wrote the kernel's settings".to_owned(),
            image.exists(atomos_config::expectations::KERNEL_SETTINGS_FILE),
        ),
        (
            format!("none of procps's dependents is installed: {present:?}"),
            present.is_empty(),
        ),
        (
            "procps is not installed".to_owned(),
            !packages.contains(&"procps"),
        ),
        (
            "nor its programs, from another package".to_owned(),
            ["/usr/sbin/sysctl", "/usr/bin/ps", "/usr/bin/top"]
                .into_iter()
                .all(|program| !image.exists(program)),
        ),
    ]
}
