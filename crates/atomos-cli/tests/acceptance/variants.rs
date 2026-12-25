// SPDX-License-Identifier: Apache-2.0

//! The pairwise variants: each configuration that can boot, booted and held
//! to every claim it makes.

use std::path::Path;

use super::atomos_test::{atomos_test_told, release_tier};
use super::booted::tail;
use super::vaulted::{ADMINISTRATOR_KEY, PASSPHRASE};
use crate::common::variants::prepared;

/// How many variants the release tier boots at once, each a machine and its
/// prober, beside the acceptance tests the stage runs at once.
pub(crate) const VARIANTS_AT_ONCE: usize = 2;

/// The variants this run boots (round 14, A1): the one `ATOMOS_VARIANT` names, to boot again one that failed -- in the
/// tier it failed in, broken and disturbed where that is the release tier;
/// otherwise every one in the release tier (Q-189), and one a day in
/// another -- the day since the epoch, of the variants there are -- so that
/// a week of merges boots a week's worth and a night boots them all. Where
/// it boots one, it tells the run that times it which ([`case_told`]): each
/// variant takes a time of its own, and is held to its own alone.
pub(crate) fn to_boot(
    variants: Vec<(atomos_testkit::variants::Variant, String)>,
) -> Vec<(atomos_testkit::variants::Variant, String)> {
    let bootable = variants;
    if let Some(named) = std::env::var_os("ATOMOS_VARIANT") {
        let named = named.to_string_lossy().into_owned();
        let found = bootable
            .into_iter()
            .find(|(_, name)| *name == named)
            .unwrap_or_else(|| panic!("ATOMOS_VARIANT={named}: no such variant to boot"));
        return case_told(found);
    }
    if release_tier() {
        return bootable;
    }
    let day = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / 86_400);
    let index = usize::try_from(day).unwrap_or(0) % bootable.len();
    case_told(
        bootable
            .into_iter()
            .nth(index)
            .expect("a variant at an index below their count"),
    )
}

/// `chosen`, the one variant a run boots, its name told as the case the
/// test ran ([`atomos_testkit::case`]).
fn case_told(
    chosen: (atomos_testkit::variants::Variant, String),
) -> Vec<(atomos_testkit::variants::Variant, String)> {
    atomos_testkit::case::ran(
        &atomos_testkit::case::Case::named(&chosen.1).expect("a variant's name is a word"),
    );
    vec![chosen]
}

/// `variant` written beside a vault holding what it references, and tested:
/// what was wrong, where something was.
pub(crate) fn booted(
    at: &Path,
    variant: &atomos_testkit::variants::Variant,
    name: &str,
) -> Result<(), String> {
    let directory = at.join(name);
    let configuration = prepared(
        &directory,
        variant,
        Path::new(ADMINISTRATOR_KEY),
        PASSPHRASE,
    )?;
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
    let tier = if release_tier() {
        "ATOMOS_TIER=release "
    } else {
        ""
    };
    Err(format!(
        "{name} ({}) did not hold every claim -- {tier}ATOMOS_VARIANT={name} boots it again:\n{}\n\
         ...\n{}",
        variant.levels,
        failed.join("\n"),
        tail(&said)
    ))
}
