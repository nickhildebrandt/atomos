// SPDX-License-Identifier: Apache-2.0

//! The oracle of atomos's CIL compiler, `secilc`, held to the release the
//! line's `SELinux` recipes pin: its guest's script and its page.

use super::{HERE, recipe};

/// Verifies: 0300. Technique: partition. Oracle: specification.
///
/// The oracle of atomos's CIL compiler is `secilc` of the very release the
/// line's `SELinux` recipes pin, its archives held to their digests and to
/// the key those recipes carry, checked before anything is built, and the
/// guest that runs it has one definition (D-20261229-2247: `secilc` only as
/// the oracle in a test guest, decision 0005's pattern; brief
/// selinuxrecipes, item 3). Its inputs: the guest's script, each value it
/// pins read against the recipes, and its page, which names it and holds
/// no second. What decides: the libsepol and libselinux recipes' own
/// source, pin and key.
#[test]
fn the_oracle_guest_builds_the_release_the_line_pins() {
    // The guest by one spelling: from the crate, as the test reads it, and
    // beneath the repository's root, as the page names it.
    const GUEST: &str = "../../crates/atomos-testkit-oracles/data/selinux-oracle/guest.sh";
    let named: std::path::PathBuf = std::path::Path::new(GUEST)
        .components()
        .skip_while(|part| part == &std::path::Component::ParentDir)
        .collect();
    let named = named.to_str().expect("a guest named in UTF-8");
    let page = std::fs::read_to_string(
        std::path::Path::new(HERE).join("../../docs/build/selinux-oracle.md"),
    )
    .expect("the oracle's page");
    assert!(page.contains(named), "the page names the guest");
    assert!(
        !page.contains("```"),
        "one definition of the guest, not the page's"
    );
    let script = std::fs::read_to_string(std::path::Path::new(HERE).join(GUEST))
        .expect("the guest's script");
    let value = |name: &str| {
        script
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("the script sets {name}"))
            .to_owned()
    };
    let release = value("release");
    let address = value("base").replace("$release", &release);
    let libsepol = recipe("libsepol");
    let libselinux = recipe("libselinux");
    for pinned in [&libsepol, &libselinux] {
        assert_eq!(pinned.version.as_str(), release, "{}", pinned.name);
        let key = pinned
            .source
            .authentication
            .key()
            .expect("a signed release");
        assert_eq!(
            value("key"),
            format!("crates/atomos-base-line/data/keys/{}", key.file.as_str())
        );
    }
    assert_eq!(
        libsepol.source.url.to_string(),
        format!("{address}/libsepol-{release}.tar.gz")
    );
    let atomos_recipe::source::Pin::File { sha256, .. } = &libsepol.source.pin else {
        panic!("libsepol is pinned by its archive");
    };
    assert_eq!(value("libsepol_sha256"), sha256.to_string());
    // secilc from the same place of the same release, and both archives
    // checked before anything of them is built.
    assert!(
        script.contains("for part in libsepol secilc; do"),
        "{script}"
    );
    let checked = script
        .find("sha256sum --check")
        .expect("the digests checked");
    let signed = script
        .find("gpgv --keyring")
        .expect("the signatures checked");
    let built = script.find("make -C").expect("the build");
    assert!(checked < built && signed < built);
}
