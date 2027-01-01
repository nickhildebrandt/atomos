// SPDX-License-Identifier: Apache-2.0

//! The pairwise variants ([`atomos_testkit::variants`]) made ready as
//! `atomos test` is handed one: written, their administrator admitted
//! where they have a vault, the vault holding what they reference, and
//! every choice their levels leave out written as recommended (decision
//! 0100). One way for the acceptance tests, which boot them, and for the
//! stage-2 test that reads every one as `atomos test` reads it.

use std::path::{Path, PathBuf};

use atomos_testkit::variants::Variant;

/// What a variant's vault holds for each secret it references: base64, as
/// a TSIG key is written, and long enough for a WLAN's passphrase.
pub(crate) const A_SECRET: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// `variant`'s one machine, assembled with its project as a build
/// assembles it, every choice its levels leave out filled as recommended,
/// as the modules' tests read it: before an administrator is admitted, so
/// without what only an admitted one is asked, which [`prepared`] writes.
///
/// # Errors
///
/// What the reader said, naming the variant.
pub(crate) fn assembled(variant: &Variant) -> Result<atomos_config::schema::Config, String> {
    atomos_config::recommended::machine(&variant.project, &variant.name, &variant.machine)
        .map_err(|error| refused(variant, &atomos_error::said(&error)))
}

/// `variant` written into `directory` as `atomos test` is handed it, by
/// the administrator whose key is at `key`, opened with `passphrase`: its
/// machine's file.
///
/// Where it has a vault, the administrator is admitted to its project --
/// whose one administrator is acknowledged with every other held finding
/// ([`choices_written`]) -- and the vault holds every
/// secret it references but what the build makes itself: the project's CA
/// root and each `WireGuard` key. Then every choice it leaves out is written
/// into its files ([`choices_written`]): after the admission, as what an
/// admitted administrator is asked is a choice too.
///
/// # Errors
///
/// What refused the variant, naming it and how to boot it again.
pub(crate) fn prepared(
    directory: &Path,
    variant: &Variant,
    key: &Path,
    passphrase: &str,
) -> Result<PathBuf, String> {
    let configuration = variant.write(directory);
    let config = assembled(variant)?;
    if config.vault.is_some() {
        let named = configuration.as_os_str();
        crate::common::administrator::admitted_at(key, named, passphrase);
        let entries: std::collections::BTreeSet<String> = config
            .references()
            .iter()
            .map(|reference| reference.entry.to_string())
            .collect();
        for entry in entries
            .iter()
            .filter(|entry| {
                **entry != atomos_config::schema::vault::issuing_entry(&config.name.value)
            })
            // An access's server key is made by its provider's first build,
            // and a device's preshared key kept by `atomos vpn add`, below.
            .filter(|entry| !entry.starts_with("wireguard_"))
        {
            crate::common::administrator::atomos_stored_as(
                key,
                (named, entry),
                (passphrase, A_SECRET),
            );
        }
        // Each device's preshared key, as its administrator keeps it: by
        // `atomos vpn add` with the key its side made -- [`A_SECRET`] is 32
        // bytes in base64, as `wg genpsk` prints them.
        for access in &config.wireguard {
            for peer in &access.peers.value {
                crate::common::administrator::atomos_vpn_added_as(
                    key,
                    named,
                    (&peer.name.value, &access.network.value, &peer.key.value),
                    (passphrase, A_SECRET),
                );
            }
        }
    }
    choices_written(variant, &configuration)?;
    Ok(configuration)
}

/// Every choice the variant `variant`, written at `configuration`, leaves
/// out written into its files as recommended. Every held finding then
/// raised that nothing acknowledges -- versions by stick alone on a test's
/// bench, a pool of one disk, data no hub backs up, what is not built yet
/// -- is acknowledged in the file whose line raises it, of its subject: a
/// variant varies the modules, and what it holds is the pairwise golden
/// file's to show (decision 0154). Asked of the findings the configuration
/// raises, never worked out again here.
fn choices_written(variant: &Variant, configuration: &Path) -> Result<(), String> {
    atomos_config::recommended::write(configuration).map_err(|error| {
        refused(
            variant,
            &format!(
                "its choices could not be written: {}",
                atomos_error::said(&error)
            ),
        )
    })?;
    let read = |path: &Path| {
        std::fs::read_to_string(path).map_err(|error| refused(variant, &atomos_error::said(&error)))
    };
    let config = atomos_config::recommended::machine(
        &read(&configuration.with_file_name(atomos_config::project::FILE))?,
        &variant.name,
        &read(configuration)?,
    )
    .map_err(|error| refused(variant, &atomos_error::said(&error)))?;
    let project = configuration.with_file_name(atomos_config::project::FILE);
    let said = atomos_config::warnings::said(
        &config,
        atomos_config::warnings::of_the_configuration(&config.clone().into()),
        None,
    );
    for held in said
        .iter()
        .filter(|said| atomos_config::warnings::stops(said))
    {
        crate::common::administrator::acknowledged(
            if atomos_config::warnings::of_the_project(&config, &held.warning) {
                &project
            } else {
                configuration
            },
            &held.warning,
            "a test's bench, which boots a variant of the modules and keeps nothing",
        );
    }
    Ok(())
}

/// The name of the test that boots `variant` (`tests/variants_booted.rs`),
/// by which a run asks for it alone.
pub(crate) fn booted_by(variant: &Variant) -> String {
    format!(
        "the_pairwise_variant_{}_holds_every_claim_it_makes",
        variant.name
    )
}

/// The command that boots `variant` again alone, by its test's name, in
/// the tier the run is told (`ATOMOS_TIER`).
pub(crate) fn booted_again(variant: &Variant) -> String {
    format!(
        "cargo test -p atomos-cli --features qemu --test variants_booted -- --exact {}",
        booted_by(variant)
    )
}

/// What refused `variant`, named with its levels: the target that asked
/// says how it is asked again.
fn refused(variant: &Variant, said: &str) -> String {
    format!("{} ({}): {said}", variant.name, variant.levels)
}
