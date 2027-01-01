// SPDX-License-Identifier: Apache-2.0

//! The packages a file declares, claimed on the image's list, and the
//! package tooling no image carries (Q-402).

use atomos_config::expectations::{Breaker, Check, PACKAGE_LIST};
use atomos_test_world::answer::Outcome;
use indoc::indoc;

use super::common::claims::claims;

#[test]
fn every_declared_package_is_claimed_on_the_image_s_list() {
    let source = indoc! {"
        packages:
          - vim
          - tcpdump
    "};
    let expectations = claims(source);
    for package in ["vim", "tcpdump"] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == format!("packages:installed/{package}"))
            .unwrap_or_else(|| panic!("no claim for {package}"));
        // The paragraph by its whole name: `vim` is not found in the
        // paragraph of `vim-common`.
        assert_eq!(
            claim.check,
            Check::FileContains {
                path: PACKAGE_LIST.to_owned(),
                needle: format!("Package: {package}\n"),
            }
        );
        // Broken by taking it off the list, and the list put back.
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &claim.breaker
        else {
            panic!("broken by commands: {:?}", claim.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert_eq!(
            breaks,
            &format!(
                "cp -p {PACKAGE_LIST} /run/atomos-broken-packages && sed -i \
                 '/^Package: {package}$/,/^$/d' {PACKAGE_LIST}"
            )
        );
        assert_eq!(
            mends,
            &format!("mv /run/atomos-broken-packages {PACKAGE_LIST}")
        );
    }
    // No claim is left that asks a dpkg no image carries.
    for asked in ["dpkg-query", "/var/lib/dpkg"] {
        assert!(
            !expectations
                .iter()
                .any(|expectation| format!("{:?}", expectation.check).contains(asked)),
            "a claim asks {asked}"
        );
    }
}

#[test]
fn a_dot_in_a_package_s_name_is_taken_as_itself_by_its_breaker() {
    let expectations = claims("packages:\n  - libapt-pkg7.0\n");
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "packages:installed/libapt-pkg7.0")
        .expect("the claim");
    let Breaker::Commands {
        breaks, outcome, ..
    } = &claim.breaker
    else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("'/^Package: libapt-pkg7\\.0$/,/^$/d'"),
        "{breaks}"
    );
}

/// Verifies: C-DEBIAN-5, C-LOCK-4.
#[test]
fn every_image_claims_it_carries_no_package_tooling_its_list_does_not_name() {
    // Derived from no declaration: a file with no packages makes it too, and
    // it is the only package claim such a file makes.
    let expectations = claims("");
    let package_claims: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .filter(|id| id.starts_with("packages:"))
        .collect();
    assert_eq!(package_claims, ["packages:tooling_absent"]);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "packages:tooling_absent")
        .expect("the claim");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no: {:?}", claim.check);
    };
    let script = argv.last().expect("a script");
    assert!(
        script.starts_with(&format!("test -e {PACKAGE_LIST} && ")),
        "{script}"
    );
    for (program, package) in [
        ("/usr/bin/dpkg", "dpkg"),
        ("/usr/bin/apt-get", "apt"),
        ("/usr/bin/debconf", "debconf"),
        ("/usr/bin/perl", "perl-base"),
    ] {
        assert!(
            script.contains(&format!(
                "{{ test ! -e {program} || grep -qx 'Package: {package}' {PACKAGE_LIST}; }}"
            )),
            "{program}: {script}"
        );
    }
    // Broken where the image has dpkg and where it has none: dpkg off the
    // list, and a dpkg where there is none, taken away again.
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(breaks.contains("'/^Package: dpkg$/,/^$/d'"), "{breaks}");
    assert!(
        breaks.ends_with("{ test -e /usr/bin/dpkg || ln -s /bin/true /usr/bin/dpkg; }"),
        "{breaks}"
    );
    assert!(
        mends.ends_with("{ test ! -L /usr/bin/dpkg || rm /usr/bin/dpkg; }"),
        "{mends}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned sh, grep and sed, and the mechanism stage runs it"]
fn the_tooling_claim_holds_on_a_list_that_names_what_is_there_and_fails_broken() {
    // Asked of a tree of the test's own: the claim's paths moved under it,
    // the claim, its breaker and its mender run by the image's sh and
    // tools, Debian's pinned (decision 0077).
    let claim = claims("")
        .into_iter()
        .find(|expectation| expectation.id == "packages:tooling_absent")
        .expect("the claim");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no");
    };
    let directory = tempfile::Builder::new()
        .prefix("atomos-tooling-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = directory.path().to_string_lossy().into_owned();
    let rooted = |text: &str| {
        text.replace(" /usr/", &format!(" {root}/usr/"))
            .replace(" /run/", &format!(" {root}/run/"))
    };
    let asked = || {
        atomos_testkit::run::pinned(&argv[0])
            .arg(&argv[1])
            .arg(rooted(&argv[2]))
            .status()
            .expect("sh runs")
            .success()
    };
    let run = |script: &str| {
        assert!(
            atomos_testkit::run::pinned("sh")
                .args(["-c", &rooted(script)])
                .status()
                .expect("sh runs")
                .success(),
            "{script}"
        );
    };
    for directory in ["usr/bin", "usr/sbin", "usr/lib/atomos", "run"] {
        std::fs::create_dir_all(under(&root, directory)).expect("a directory");
    }
    std::fs::write(
        under(&root, "usr/lib/atomos/packages"),
        "Package: coreutils\nVersion: 9.7-3\n",
    )
    .expect("written");
    assert!(asked(), "no tooling, and a list");
    std::fs::write(under(&root, "usr/bin/perl"), "").expect("written");
    assert!(!asked(), "Perl the list does not name");
    std::fs::write(
        under(&root, "usr/lib/atomos/packages"),
        "Package: coreutils\nVersion: 9.7-3\n\nPackage: perl-base\nVersion: 5.40.1-6\n",
    )
    .expect("written");
    assert!(asked(), "Perl the list names");
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("broken by commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    run(breaks);
    assert!(!asked(), "broken");
    run(mends);
    assert!(asked(), "mended");
}

/// `path` under `root`.
fn under(root: &str, path: &str) -> String {
    format!("{root}/{path}")
}
