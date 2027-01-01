// SPDX-License-Identifier: Apache-2.0

//! A package name the archive does not have, refused before anything is
//! installed (Q-090).
//!
//! Against the real archive: its signed release files, its package indexes,
//! and the names in them. Every typo is named at once, each with the package
//! that was probably meant, and no step has run -- the sandbox here would say
//! so if one had.
//!
//! Behind the `network` feature: it talks to a Debian mirror.

#![cfg(feature = "network")]

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::build::{self, Error};
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::sources::Sources;

/// A sandbox that is ready, and that no step may reach.
struct Unreached;

impl Sandbox for Unreached {
    fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        Err(Refusal("a step ran, and none should have".to_owned()))
    }
}

#[test]
fn every_name_the_archive_does_not_have_is_refused_before_anything_runs() {
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "packages:\n  - vim\n  - vimm\n  - tcpdmup\n",
    )
    .expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");

    let refused = build::assemble(
        (
            &config.clone().into(),
            &registry,
            &Sources::new("/nonexistent"),
        ),
        (
            &Unreached,
            &atomos_engine::signing::Signing::new(
                atomos_build_signer::Keys::of_a_test_run()
                    .expect("keys of the run's own")
                    .on_a_thread()
                    .expect("a thread"),
            ),
        ),
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
        Checked::Not(Unchecked::TestAuthority),
    );
    let Err(Error::Unknown(unknown)) = refused else {
        panic!("refused for its names, not {:?}", refused.map(|_| ()));
    };
    let said: Vec<(&str, &[String])> = unknown
        .iter()
        .map(|unknown| (unknown.name.as_str(), unknown.nearest.as_slice()))
        .collect();
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[0].0, "tcpdmup");
    assert_eq!(said[0].1, ["tcpdump"]);
    assert_eq!(said[1].0, "vimm");
    assert!(said[1].1.contains(&"vim".to_owned()), "{said:?}");
}
