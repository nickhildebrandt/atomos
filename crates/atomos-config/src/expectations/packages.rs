// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `packages` block, and the one every image
//! makes about its package tooling.
//!
//! A declared package makes one claim: that the image carries it, as its
//! list says (Q-402). That nothing was left half-installed is no claim of a
//! running machine any more: the build refuses an image whose dpkg has work
//! left before it takes dpkg out ([the tooling](../../../../docs/build/packages.md#6-the-package-tooling-taken-out)),
//! and afterwards there is nobody to ask.

use atomos_test_world::claim::Argv;
use atomos_yaml::Spanned;

use super::{Breaker, Check, Expectation, Level, Origin, Outcome, PACKAGE_LIST, off_the_list};

/// The programs of the package tooling, each by its path and the package
/// that ships it: none of them is on a machine whose list does not name its
/// package.
const TOOLING: &[(&str, &str)] = &[
    ("/usr/bin/dpkg", "dpkg"),
    ("/usr/bin/apt-get", "apt"),
    ("/usr/bin/sqv", "sqv"),
    ("/usr/bin/gpgv", "gpgv"),
    ("/usr/bin/debconf", "debconf"),
    ("/usr/bin/ucf", "ucf"),
    ("/usr/sbin/adduser", "adduser"),
    ("/usr/bin/perl", "perl-base"),
];

/// One claim per declared package, and the claim that the image carries no
/// package tooling its list does not name.
pub(super) fn derive(packages: &[Spanned<String>]) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = packages
        .iter()
        .map(|package| {
            let name = &package.value;
            Expectation {
                breaker: off_the_list(name),
                id: format!("packages:installed/{name}"),
                level: Level::Two,
                origin: Origin::placed("packages", package),
                check: super::installed(name),
            }
        })
        .collect();
    out.push(tooling_absent());
    out
}

/// No package tooling on the machine but what its list names (Q-402): the
/// build takes apt, dpkg, debconf, ucf, adduser and -- where nothing it keeps
/// needs full Perl -- Perl out of every image, and keeps a part only where a
/// package the image carries needs it, which its list then says. Derived
/// from no declaration: true of every image.
///
/// The negative half is dpkg where the list does not name it: the list
/// without dpkg's paragraph, and a dpkg where there is none.
fn tooling_absent() -> Expectation {
    let check = std::iter::once(format!("test -e {PACKAGE_LIST}"))
        .chain(TOOLING.iter().map(|(program, package)| {
            format!("{{ test ! -e {program} || grep -qx 'Package: {package}' {PACKAGE_LIST}; }}")
        }))
        .collect::<Vec<_>>()
        .join(" && ");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "cp -p {PACKAGE_LIST} /run/atomos-broken-packages && sed -i \
                 '/^Package: dpkg$/,/^$/d' {PACKAGE_LIST} && {{ test -e /usr/bin/dpkg || ln -s \
                 /bin/true /usr/bin/dpkg; }}"
            ),
            mends: format!(
                "mv /run/atomos-broken-packages {PACKAGE_LIST} && {{ test ! -L /usr/bin/dpkg || \
                 rm /usr/bin/dpkg; }}"
            ),
            outcome: Outcome::Otherwise,
        },
        id: "packages:tooling_absent".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("(always)"),
        check: Check::CommandSucceeds {
            argv: Argv::new("sh".to_owned(), vec!["-c".to_owned(), check]),
        },
    }
}
