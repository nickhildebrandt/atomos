// SPDX-License-Identifier: Apache-2.0

//! Every pairwise variant ([`atomos_testkit_machines::variants`]) read as `atomos
//! test` reads it, without booting it: made ready as the acceptance tests
//! hand it over -- its administrator admitted, its vault filled, every
//! choice it leaves out written -- and then validated, which reads it the
//! way `atomos test` does (`reading::checked`: the schema, the choices, the
//! warnings that weaken a machine and their acknowledgements, the inputs and
//! the secrets). A variant refused here is refused before the release tier
//! boots it; this is where stage 2 sees it (2026-12-17: after 56891677 every
//! variant was refused, and only the release tier, booting, said so).
//!
//! Its network is one of its own (`atomos_testkit_network::network_namespace`,
//! CONTRIBUTING §5d rule 33), entered by `main` before any thread is made:
//! the resolvers the variants name, which the validation asks, are
//! stand-ins of the target's own there (`common::RESOLVERS`), and nothing
//! past the loopback is reached.

use std::path::Path;
use std::process::ExitCode;

use atomos_testkit_network::namespaces::Test;

#[expect(
    dead_code,
    reason = "the shared administrator, the variants' preparation and the program alone: this \
              target boots nothing"
)]
mod common;

/// The passphrase of this target's administrator key and of the variants'
/// vaults.
const PASSPHRASE: &str = "a passphrase for the variants' reading";

/// This target's administrator key, made by the first variant that admits
/// one and opened by every one after it.
///
/// Its directory is named for the key with its seed beside it, as the
/// acceptance tests' is: a key made before an administrator's keys came from
/// one sealed seed still lies in the targets of trees built then, and the
/// variants' test met it there, beside a seed no key opened.
const KEY: &str = concat!(
    env!("CARGO_TARGET_TMPDIR"),
    "/variants-administrator-seeded/id_atomos"
);

fn every_variant_is_read_as_atomos_test_reads_it() {
    let rows = atomos_testkit_machines::variants::rows();
    assert!(!rows.is_empty(), "no pairwise variant");
    let at = common::Workspace::new("variants");
    let refused: Vec<String> = rows
        .iter()
        .filter_map(|variant| read(&at.join(&variant.name), variant).err())
        .collect();
    assert!(
        refused.is_empty(),
        "{} of {} variants are refused as `atomos test` reads them:\n\n{}",
        refused.len(),
        rows.len(),
        refused.join("\n\n")
    );
}

/// The command that reads every variant again, as this target does: in
/// seconds, booting nothing.
const READ_AGAIN: &str = "cargo test -p atomos-cli --test variants";

/// `variant` made ready in `directory` and validated: what refused it.
fn read(
    directory: &Path,
    variant: &atomos_testkit_machines::variants::Variant,
) -> Result<(), String> {
    let configuration = common::variants::prepared(directory, variant, Path::new(KEY), PASSPHRASE)
        .map_err(|why| format!("{why}\n-- `{READ_AGAIN}` reads it again"))?;
    let validated = common::atomos()
        .env("ATOMOS_ADMIN_KEY", KEY)
        .args(["validate".as_ref(), configuration.as_os_str()])
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .map_err(|error| {
            format!(
                "{}: atomos validate did not run to its end: {}",
                variant.name,
                atomos_error::said(&error)
            )
        })?;
    if validated.status.success() {
        return Ok(());
    }
    Err(format!(
        "{} ({}) -- `{READ_AGAIN}` reads it again; atomos validate said ({}):\n{}{}",
        variant.name,
        variant.levels,
        validated.status,
        String::from_utf8_lossy(&validated.stdout),
        String::from_utf8_lossy(&validated.stderr)
    ))
}

/// A variant whose machine is on no network its project runs -- a vault
/// for its provider's password, an administrator, and its way out alone -- is
/// updated by stick alone, a finding that holds it: made ready, its
/// machine's file acknowledges it as a test's bench, and it reads. No row of the generator is such a
/// machine today; the next one that is reads the same way.
fn a_variant_on_no_network_its_project_runs_acknowledges_versions_by_stick_alone() {
    let variant = atomos_testkit_machines::variants::Variant {
        levels: "a vault, and its way out to a provider alone".to_owned(),
        name: "stick".to_owned(),
        project: "name: stick\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: \
                  wan\n    internet: exposed\nmachines:\n  - name: stick\n    instances: one\n"
            .to_owned(),
        machine: "target: vm\nvault:\n  unlock: passphrase\nnetworks:\n  - \
                  network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n    pppoe:\n      \
                  username: office@isp.example\n      password: vault:isp\n"
            .to_owned(),
    };
    let at = common::Workspace::new("stick");
    let directory = at.join(&variant.name);
    read(&directory, &variant).unwrap_or_else(|why| panic!("{why}"));
    let machine =
        std::fs::read_to_string(directory.join(variant.file())).expect("the machine's file");
    assert!(
        machine.contains("updates: { reachable_from: [] }")
            && machine.contains("- warning: updates-by-stick-alone"),
        "{machine}"
    );
}

fn main() -> ExitCode {
    atomos_testkit_network::network_namespace::run(&common::RESOLVERS, TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[
    Test {
        name: "every_variant_is_read_as_atomos_test_reads_it",
        body: every_variant_is_read_as_atomos_test_reads_it,
    },
    Test {
        name: "a_variant_on_no_network_its_project_runs_acknowledges_versions_by_stick_alone",
        body: a_variant_on_no_network_its_project_runs_acknowledges_versions_by_stick_alone,
    },
];
