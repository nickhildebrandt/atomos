// SPDX-License-Identifier: Apache-2.0

//! The resolver's one unit is atomos's own (Q-091, measurement 0225), in a
//! real build.
//!
//! A router that serves a network runs Unbound under a unit of the `unbound`
//! module's own; dpkg is told to leave Debian's units, the helper they ran
//! as root and the System V script that ran it too out of the package
//! (`path-exclude`), and Debian's control program, whose protocol atomos's
//! own client speaks (decision 0313). What atomos's own unit shadows would pass every other
//! test unseen: a filter that missed a path, or that never reached dpkg,
//! leaves Debian's unit and its helper in the image, and the machine runs
//! atomos's all the same. So the whole configuration is built, on a root of
//! Debian's packages, in the real sandbox, from the real archive, and the
//! finished tree is asked what it carries -- and what the package's scripts
//! left of the units they could not find.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox. Behind the `network` feature: it talks to a Debian
//! mirror.

use std::process::ExitCode;

use atomos_config::expectations::{
    RESOLVER_CONTROL_NOT_UNPACKED, RESOLVER_NOT_UNPACKED, resolver_unit_file,
};
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_test_harness::{Threads, Trial};

mod common;

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// The project's blocks: the one network the router serves, with no way
/// out -- the resolver refuses what it cannot answer (Q-268), and the build
/// needs nothing more of it.
const PROJECT: &str = "\
domain: home.arpa
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
";

/// The router: it serves the network, and so runs the resolver -- a VM's,
/// whose vault the hypervisor's credential opens, where the instance's root
/// the network's services are bound to is read at boot.
const ROUTER: &str = "\
target: vm
vault:
  unlock: hypervisor
networks:
  - network: lan
    role: provider
";

/// Where deb-systemd-helper keeps what it enabled, as the image keys it.
const RECORD: &str = "/var/lib/systemd/deb-systemd-helper-enabled";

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
            "the_router_s_image_carries_one_unit_of_unbound_s_its_own",
            || {
                if the_router_s_image_carries_one_unit_of_unbound_s_its_own() == ExitCode::SUCCESS {
                    Ok(())
                } else {
                    Err("a claim above failed".into())
                }
            },
        )]
    })
}

/// Build [`ROUTER`], and ask the image what it carries.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_router_s_image_carries_one_unit_of_unbound_s_its_own() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-resolver-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        temporary.path().join("sandbox"),
        temporary.path().join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let config = atomos_config::recommended::on(PROJECT, ROUTER).expect("the configuration reads");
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
                "FAILED: the build of a router that serves a network: {}",
                atomos_error::said(&error)
            );
            return ExitCode::FAILURE;
        }
    };

    let mut failed = 0;
    println!("ok: a router that serves a network builds");
    for (claim, holds) in what_the_router_s_image_carries(&assembled) {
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

/// Every file of `image` whose name is `name`, wherever it is, as the image
/// keys it.
fn files_named(image: &Rootfs, name: &str) -> Vec<String> {
    image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            path.rsplit('/').next() == Some(name) && matches!(entry.content, Content::File(_))
        })
        .map(|(path, _)| path.clone())
        .collect()
}

/// What the built image carries and what the build said, claim by claim.
fn what_the_router_s_image_carries(
    assembled: &atomos_engine::build::Assembled,
) -> Vec<(String, bool)> {
    let image = &assembled.rootfs;
    let text =
        |path: &str| String::from_utf8_lossy(image.read(path).unwrap_or_default()).into_owned();
    // What the package ships, by the sums dpkg keeps of its files: the
    // scenario is the one meant only where Debian's package still brings
    // what the filters leave out.
    let summed = text("/var/lib/dpkg/info/unbound.md5sums");
    let left_out = || {
        RESOLVER_NOT_UNPACKED
            .iter()
            .chain(&RESOLVER_CONTROL_NOT_UNPACKED)
            .copied()
    };
    let shipped: Vec<&str> = left_out()
        .filter(|path| !path.starts_with("/etc/"))
        .collect();
    let units = files_named(image, "unbound.service");
    let left: Vec<&str> = left_out().filter(|path| image.exists(path)).collect();
    let unit = text(&resolver_unit_file());
    let commands: Vec<&str> = unit
        .lines()
        .filter(|line| line.starts_with("Exec") && !line.starts_with("ExecPaths="))
        .collect();
    let records: Vec<String> = ["unbound.service", "unbound-resolvconf.service"]
        .iter()
        .map(|name| format!("{RECORD}/{name}.dsh-also"))
        .filter(|record| image.exists(record))
        .collect();
    let started_by_runlevel: Vec<&String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/rc") && path.ends_with("unbound"))
        .collect();
    let enabled = image
        .entries()
        .get("etc/systemd/system/multi-user.target.wants/unbound.service")
        .map(|entry| entry.content.clone());
    let notices: Vec<&str> = assembled
        .warnings
        .iter()
        .filter(|warning| warning.text.contains("unbound"))
        .map(|warning| warning.text.as_str())
        .collect();
    vec![
        (
            format!("Debian's package ships what is left out of it: {shipped:?}"),
            shipped
                .iter()
                .all(|path| summed.contains(&format!(" {}\n", path.trim_start_matches('/')))),
        ),
        (
            "Unbound and atomos's configuration are there".to_owned(),
            image.exists("/usr/sbin/unbound")
                && text("/etc/unbound/unbound.conf").contains("    username: \"\"\n"),
        ),
        (
            format!("one unit of Unbound's, atomos's own: {units:?}"),
            units == [resolver_unit_file().trim_start_matches('/')],
        ),
        (
            format!("nothing filtered out is in the image: {left:?}"),
            left.is_empty(),
        ),
        (
            format!("the unit runs Unbound and reloads it, nothing around its start: {commands:?}"),
            commands
                == [
                    "ExecStart=/usr/sbin/unbound -d -p",
                    "ExecReload=/usr/lib/atomos/atomos-unbound-reload",
                ]
                && unit.contains("\nUser=unbound\n"),
        ),
        (
            format!("enabled by its module: {enabled:?}"),
            enabled == Some(Content::Symlink("../unbound.service".to_owned())),
        ),
        (
            // The package's script asked deb-systemd-helper to enable units
            // it could not find, which records nothing (measurement 0225);
            // and ran update-rc.d only where the System V script is.
            format!(
                "no record of an enabling, no runlevel's link: {records:?} {started_by_runlevel:?}"
            ),
            records.is_empty() && started_by_runlevel.is_empty(),
        ),
        (
            format!("the build says nothing of Unbound: {notices:?}"),
            notices.is_empty(),
        ),
    ]
}
