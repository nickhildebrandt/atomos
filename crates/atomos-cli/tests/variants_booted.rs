// SPDX-License-Identifier: Apache-2.0

//! The pairwise variants ([`atomos_testkit::variants`]), booted (round 14's
//! A1): each configuration a build takes, written beside a vault that holds
//! what it references, booted as `atomos test` boots a configuration, and
//! held to every claim it makes, asked from inside and from every network.
//!
//! Each variant is a test of its own, named for it
//! ([`common::variants::booted_by`]) and made from the rows as the program
//! runs ([`atomos_testkit::variants::booted`]): a variant added or gone
//! changes the listing by itself, with no list kept by hand. The effect
//! stage runs each as it runs every acceptance test -- as many at once as
//! the machine has room for, each to its own deadline and judged against
//! its own times -- and a red names its variant. The release tier lists
//! every variant, each disturbed and broken besides (Q-189); any other tier
//! the one of the day, a different one each day, so that as many days in a
//! row as there are variants boot each once. A test the run's filter
//! selects, as libtest selects one -- its whole name with `--exact`, a part
//! of it without -- is listed in any tier: a variant is booted again by its
//! name, and the day's, listed before midnight, is still booted by its name
//! after it.
//!
//! Each test runs on a thread named for it, as libtest runs a `#[test]`
//! function: the workspace a QEMU test takes is named for its thread
//! ([`atomos_testkit::qemu::workspace`]), and the effect stage runs a test
//! alone, on the harness's own thread (`--test-threads=1`). A test that
//! fails panics on that thread, so that its workspace, the machine's
//! consoles and journals in it, is kept, and what it said is in the panic's
//! message, which the panic hook writes once.

#[expect(
    dead_code,
    unused_imports,
    reason = "the acceptance tests' helpers whole, of which booting a variant asks a few; and \
              the imports of their modules' own tests, which a target without libtest's harness \
              leaves out"
)]
mod acceptance;
#[expect(
    dead_code,
    reason = "the variants' preparation and the administrator alone: this target asks nothing \
              else of the shared helpers"
)]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_testkit::qemu::workspace;
use atomos_testkit::variants::{Booting, Variant, asked_by, booted};
use libtest_mimic::{Arguments, Failed, Trial};

use acceptance::atomos_test::{atomos_test_told, release_tier};
use acceptance::booted::tail;
use acceptance::vaulted::{ADMINISTRATOR_KEY, PASSPHRASE};
use common::variants::{booted_again, booted_by, prepared};

fn main() -> ExitCode {
    let arguments = Arguments::from_args();
    let booting = if release_tier() {
        Booting::Every
    } else {
        Booting::OfTheDay(days_since_the_epoch())
    };
    let asked = |variant: &Variant| {
        asked_by(
            arguments.filter.as_deref(),
            arguments.exact,
            &booted_by(variant),
        )
    };
    let trials = booted(booting, asked).into_iter().map(trial).collect();
    libtest_mimic::run(&arguments, trials).exit_code()
}

/// The days since the epoch, by the machine's clock.
fn days_since_the_epoch() -> usize {
    let day = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / 86_400);
    usize::try_from(day).unwrap_or(0)
}

/// The test of `variant`: [`holds_every_claim`] on a thread named for it.
fn trial(variant: Variant) -> Trial {
    let name = booted_by(&variant);
    Trial::test(name.clone(), move || {
        std::thread::Builder::new()
            .name(name)
            .spawn(move || holds_every_claim(&variant))
            .map_err(|error| {
                Failed::from(format!(
                    "no thread for the test: {}",
                    atomos_error::said(&error)
                ))
            })?
            .join()
            .map_err(|_| Failed::from("its thread panicked: what it said, and where, is above"))
    })
}

/// Verifies: Q-189. Technique: combinatorial. Oracle: observation.
///
/// `variant` booted beside a vault holding what it references, and every
/// claim it makes held: a panic, which keeps the test's workspace, saying
/// each claim that failed and the end of what `atomos test` said.
fn holds_every_claim(variant: &Variant) {
    let at = workspace();
    let configuration = prepared(
        &at.join(&variant.name),
        variant,
        Path::new(ADMINISTRATOR_KEY),
        PASSPHRASE,
    )
    .unwrap_or_else(|why| panic!("{why}\n-- `{}` boots it again", booted_again(variant)));
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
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
        return;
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
    panic!(
        "{} ({}) did not hold every claim -- `{tier}{}` boots it again:\n{}\n...\n{}",
        variant.name,
        variant.levels,
        booted_again(variant),
        failed.join("\n"),
        tail(&said)
    );
}
