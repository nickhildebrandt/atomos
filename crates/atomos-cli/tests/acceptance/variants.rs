// SPDX-License-Identifier: Apache-2.0

//! The pairwise variants: each configuration that can boot, booted and held
//! to every claim it makes.

use std::path::Path;

use super::atomos_test::{atomos_test_told, release_tier};
use super::booted::tail;
use super::vaulted::{PASSPHRASE, atomos_typed};
use super::vm::as_a_project;

/// How many variants the release tier boots at once, each a machine and its
/// prober, beside the acceptance tests the stage runs at once.
pub(crate) const VARIANTS_AT_ONCE: usize = 2;

/// What a variant's vault holds for each secret it references: base64, as
/// a TSIG key is written, and long enough for a WLAN's passphrase.
const A_SECRET: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// Why `atomos test` cannot boot a configuration, where it cannot: a vault
/// a TPM opens is not opened at boot until the installer that seals it is
/// built, so the machine has none of its networks' secrets -- a provider's
/// password, an access point's passphrase, a `WireGuard` network's key -- and
/// the test stands for nothing it could reach without them anyway.
fn unbootable(config: &atomos_config::schema::Config) -> Option<&'static str> {
    let sealed = config
        .vault
        .as_ref()
        .is_some_and(|vault| !vault.value.unlock.value.opens_at_boot());
    let secret = !config.wireguard.is_empty()
        || config
            .networks
            .iter()
            .any(|network| network.pppoe.is_some() || network.wifi.is_some());
    (sealed && secret).then_some(
        "its networks' secrets are in a vault a TPM opens, which the installer seals and is \
         not built",
    )
}

/// The variants this run boots (round 14, A1), of those `atomos test` can:
/// every one in the release tier (Q-189); otherwise the one `ATOMOS_VARIANT`
/// names, to boot again one that failed, or one a day -- the day since the
/// epoch, of the variants there are -- so that a week of merges boots a
/// week's worth and a night boots them all.
pub(crate) fn to_boot(
    variants: Vec<(atomos_testkit::variants::Variant, String)>,
) -> Vec<(atomos_testkit::variants::Variant, String)> {
    use std::io::Write as _;
    let bootable: Vec<_> = variants
        .into_iter()
        .filter(|(variant, name)| {
            let config = atomos_config::read("variant.yaml", &variant.source)
                .unwrap_or_else(|error| panic!("{}: {error}", variant.levels));
            let Some(why) = unbootable(&config) else {
                return true;
            };
            // The line the effect stage reports as a skip -- written past the
            // test harness, which keeps what a test prints to itself unless
            // the test fails, and on a line of its own, as the harness may
            // have begun one with the test's name.
            let _ = writeln!(std::io::stdout(), "\nskipped: {name}: {why}");
            false
        })
        .collect();
    if release_tier() {
        return bootable;
    }
    if let Some(named) = std::env::var_os("ATOMOS_VARIANT") {
        let named = named.to_string_lossy().into_owned();
        let found: Vec<_> = bootable
            .into_iter()
            .filter(|(_, name)| *name == named)
            .collect();
        assert!(
            !found.is_empty(),
            "ATOMOS_VARIANT={named}: no such variant to boot"
        );
        return found;
    }
    let day = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / 86_400);
    let index = usize::try_from(day).unwrap_or(0) % bootable.len();
    bootable.into_iter().skip(index).take(1).collect()
}

/// `variant` written beside a vault holding what it references, and tested:
/// what was wrong, where something was.
pub(crate) fn booted(
    at: &Path,
    variant: &atomos_testkit::variants::Variant,
    name: &str,
) -> Result<(), String> {
    let source = variant.source.clone();
    let directory = at.join(name);
    std::fs::create_dir_all(&directory).expect("a directory for the variant");
    let configuration = as_a_project(&directory, &source);
    let config = atomos_config::read(&configuration.to_string_lossy(), &source)
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    if config.vault.is_some() {
        let named = configuration.as_os_str();
        atomos_typed(
            &["vault".as_ref(), "init".as_ref(), named],
            &[PASSPHRASE, PASSPHRASE],
        );
        let entries: std::collections::BTreeSet<String> = config
            .references()
            .iter()
            .map(|reference| reference.entry.to_string())
            .collect();
        for entry in &entries {
            if entry == atomos_config::schema::vault::CA_ROOT {
                atomos_typed(&["vault".as_ref(), "ca".as_ref(), named], &[PASSPHRASE]);
            } else if let Some(network) = entry.strip_prefix("wireguard_") {
                atomos_typed(
                    &[
                        "vault".as_ref(),
                        "wireguard".as_ref(),
                        named,
                        network.as_ref(),
                    ],
                    &[PASSPHRASE],
                );
            } else {
                atomos_typed(
                    &["vault".as_ref(), "set".as_ref(), named, entry.as_ref()],
                    &[PASSPHRASE, A_SECRET],
                );
            }
        }
    }
    let (said, passed) = atomos_test_told(
        &configuration,
        at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
        ],
        &[PASSPHRASE],
    );
    if passed {
        let _ = std::fs::remove_dir_all(&directory);
        return Ok(());
    }
    // Every claim that failed, which the end of what it said may not hold.
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| line.trim_start().starts_with('\u{2717}'))
        .collect();
    Err(format!(
        "{name} ({}) did not hold every claim -- ATOMOS_VARIANT={name} boots it again:\n{}\n\
         ...\n{}",
        variant.levels,
        failed.join("\n"),
        tail(&said)
    ))
}
