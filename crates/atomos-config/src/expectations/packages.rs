// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `packages` block.
//!
//! A declared package makes two claims: that dpkg believes it is installed, and
//! that it is installed *from* the archive rather than left half-configured.
//! The second is the one that catches a build where `apt-get` reported success
//! and something downstream unpacked without configuring.

use serde_saphyr::Spanned;

use super::{Check, Expectation, Level, Origin};

/// One claim per declared package, plus the claim that nothing was left
/// half-installed.
pub(super) fn derive(packages: &[Spanned<String>]) -> Vec<Expectation> {
    let mut out = Vec::with_capacity(packages.len() * 2 + 1);

    for package in packages {
        let name = &package.value;
        let origin = Origin::declared("packages", package.defined.line());

        out.push(Expectation {
            id: format!("packages:installed/{name}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: vec![
                    "dpkg-query".to_owned(),
                    "-W".to_owned(),
                    "-f=${Status}".to_owned(),
                    name.clone(),
                ],
                needle: "install ok installed".to_owned(),
            },
        });

        out.push(Expectation {
            id: format!("packages:listed/{name}"),
            level: Level::One,
            origin,
            check: Check::FileContains {
                path: "/var/lib/dpkg/status".to_owned(),
                needle: format!("Package: {name}"),
            },
        });
    }

    // Declaring any package at all makes one claim about the whole system: dpkg
    // finished its work. A package left unpacked-but-not-configured reports
    // success from apt and breaks at first boot, which is exactly the failure
    // nobody sees until the machine is in a rack.
    if let Some(first) = packages.first() {
        out.push(Expectation {
            id: "packages:none_half_installed".to_owned(),
            level: Level::Two,
            origin: Origin::declared("packages", first.defined.line()),
            // Every package in a state dpkg finished: installed, removed with
            // its configuration kept, or not there. Not only `unpacked` --
            // `half-configured`, `half-installed` and the two trigger states
            // are packages dpkg stopped in the middle of as well.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "statuses=$(dpkg-query -W -f='${db:Status-Status}\\n') && ! printf '%s\\n' \
                     \"$statuses\" | grep -qvxE 'installed|config-files|not-installed'"
                        .to_owned(),
                ],
            },
        });
    }

    out
}
