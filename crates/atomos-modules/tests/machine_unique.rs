// SPDX-License-Identifier: Apache-2.0

//! What a package's script makes for one machine, taken out of a real build.
//!
//! `postgresql-17` in a plain `packages` list, with no module that knows it:
//! its dependency ssl-cert makes the snakeoil key and certificate as it is
//! installed, in the sandbox, and a build that carried them would carry the
//! same key to every machine -- which the build's audit refuses. The package
//! facility's catalogue (`atomos_modules::machine_unique`) takes them out
//! after the install, and writes the unit that makes the machine's own at
//! its start: the build succeeds, the audit finds nothing, the key is not in
//! the image, and the unit is.
//!
//! The whole configuration is built, on a root of Debian's packages, in the real
//! sandbox, from the real archive: what the catalogue answers is what Debian's
//! scripts did, not what a stand-in said they would.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox. Behind the `network` feature: it talks to a registry
//! and a Debian mirror.

use std::process::ExitCode;

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// A machine with PostgreSQL's server as a plain package, and nothing else
/// that knows it: no `postgres` block, and so no module to take anything
/// out on its behalf.
const PLAIN: &str = "name: db\ntarget: vm\npackages:\n  - postgresql-17\n";

/// The snakeoil pair, where ssl-cert's script makes it.
const KEY: &str = "/etc/ssl/private/ssl-cert-snakeoil.key";
const CERTIFICATE: &str = "/etc/ssl/certs/ssl-cert-snakeoil.pem";

/// The unit that makes the machine's own at its start, and its link.
const UNIT: &str = "/etc/systemd/system/atomos-snakeoil.service";
const ENABLED: &str = "/etc/systemd/system/multi-user.target.wants/atomos-snakeoil.service";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = std::path::PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_journal::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    the_plain_package_builds()
}

/// Build [`PLAIN`], and ask the image what it carries.
fn the_plain_package_builds() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-machine-unique-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        temporary.path().join("sandbox"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let config = atomos_config::read("db.yaml", PLAIN).expect("the configuration reads");
    let registry = atomos_modules::registry().expect("the modules");
    let assembled = atomos_engine::build::assemble(
        (
            &config,
            &registry,
            &atomos_modulekit::sources::Sources::new("."),
        ),
        (
            &sandbox,
            &atomos_engine::secure_boot::Signer::of_a_test_run().expect("a key of the run's own"),
        ),
        &atomos_engine::store::Cache::none(),
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
    );
    let image = match assembled {
        Ok(assembled) => assembled.rootfs,
        Err(error) => {
            println!(
                "FAILED: the build of postgresql-17 as a plain package: {}",
                atomos_journal::said(&error)
            );
            println!("test result: FAILED. 0 passed; 1 failed;");
            return ExitCode::FAILURE;
        }
    };

    let (mut passed, mut failed) = (1, 0);
    println!("ok: postgresql-17 as a plain package builds");
    for (claim, holds) in what_the_image_carries(&image) {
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

/// What the built image carries, claim by claim.
fn what_the_image_carries(image: &atomos_modulekit::rootfs::Rootfs) -> Vec<(String, bool)> {
    let status = String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
        .into_owned();
    let unit = String::from_utf8_lossy(image.read(UNIT).unwrap_or_default()).into_owned();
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
            // Where ssl-cert's users read it, the machine makes its own.
            "the unit that makes the machine's own pair at its start is there, and enabled"
                .to_owned(),
            unit.contains("ConditionPathExists=!/etc/ssl/private/ssl-cert-snakeoil.key\n")
                && unit.contains("ExecStartPre=/bin/sh -c ")
                && image.entry(ENABLED).is_some(),
        ),
        (
            // make-ssl-cert sources debconf, which no finished image
            // carries (Q-402): what the unit runs is in the image, and needs
            // none of it.
            "and what it runs is OpenSSL, in the image, and not make-ssl-cert".to_owned(),
            image.exists("/usr/bin/openssl") && !unit.contains("make-ssl-cert"),
        ),
    ]
}
