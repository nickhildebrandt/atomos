// SPDX-License-Identifier: Apache-2.0

//! The media stack's packages asked of Debian's own index (decision 0220,
//! measurement 0157): each name a package, and the whole closure measured
//! and free of RTKit and polkit. Its size is never gated (the owner, 2026-12-22):
//! the oracle says it, as the build's summary says an image's packages and
//! size.
//!
//! Behind the `network` feature: it fetches the index from Debian's archive.

#![cfg(feature = "network")]

mod common;

use atomos_modules::media::packages;

use common::index::{ARCHIVE, Index};

/// What the desktop session installs without the media stack, beside
/// Debian's required packages: the browser, the desktop's own libraries and
/// the alarm service -- but for what the stack installs, which the alarm
/// service asks for too and which is the stack's to count, so that the
/// measure is all it brings.
fn the_desktop_without_the_stack() -> Vec<&'static str> {
    let stack = packages(true);
    let mut names = vec!["?priority(required)"];
    names.extend_from_slice(&atomos_modules::browser::PACKAGES);
    names.extend(
        atomos_modules::desktop::PACKAGES
            .iter()
            .chain(&atomos_modules::desktop::ALARMS_PACKAGES)
            .copied()
            .filter(|name| !stack.contains(name)),
    );
    names
}

#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn every_package_of_the_media_stack_is_one_debian_has() {
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let missing: Vec<&str> = packages(true)
        .into_iter()
        .filter(|name| index.field(name, "Version").is_none())
        .collect();
    assert!(missing.is_empty(), "not packages: {missing:?}");
}

#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn the_media_stack_s_closure_is_measured_and_holds_neither_rtkit_nor_polkit() {
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let without = index.installed(&the_desktop_without_the_stack());
    let mut asked = the_desktop_without_the_stack();
    asked.extend(packages(true));
    let with = index.installed(&asked);
    let added: Vec<&str> = with.difference(&without).map(String::as_str).collect();
    let sizes = index.fields(&added, "Installed-Size");
    let kib: u64 = added
        .iter()
        .map(|name| {
            sizes
                .get(*name)
                .and_then(|size| size.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("{name} has a size"))
        })
        .sum();
    eprintln!(
        "MEASURED 0157 desktop {} packages; the media stack adds {} packages, {kib} KiB",
        without.len(),
        added.len()
    );
    // Realtime is `atomos-realtime`'s grant alone (decision 0253), with no
    // RTKit and no polkit: nothing the stack pulls in brings either.
    for name in ["rtkit", "polkitd"] {
        assert!(!added.contains(&name), "{name} among {added:?}");
    }
}
