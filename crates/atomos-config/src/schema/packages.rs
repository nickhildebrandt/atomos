// SPDX-License-Identifier: Apache-2.0

//! Debian packages to install.
//!
//! A plain list of names. Recommends are never pulled in, and there is no
//! field to turn that on: §12 makes every package attack surface and, under the
//! RAM overlay model, memory that is spent immediately. What a system needs is
//! written down.

use serde_saphyr::Spanned;

use super::at;
use crate::error::Error;

/// Check every declared package name.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, packages: &[Spanned<String>]) -> Result<(), Error> {
    for package in packages {
        package_name(path, package, "packages")?;
    }
    super::once(path, packages, "packages", "package")
}

/// Whether `value` is a binary package's name as Debian policy (5.6.1) has
/// one: at least two characters, lowercase letters, digits, and `+ - .`,
/// starting with an alphanumeric. The one rule for every name atomos takes or
/// hands to the package facility.
#[must_use]
pub fn is_package_name(value: &str) -> bool {
    let first_ok = value
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok = value
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'));
    value.len() >= 2 && first_ok && rest_ok
}

/// A package's name as Debian policy has one ([`is_package_name`]) -- at
/// `field`, which is `packages` or a service's `package`.
pub(super) fn package_name(
    path: &str,
    package: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let value = &package.value;
    if is_package_name(value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(package),
        field: field.to_owned(),
        problem: "not a Debian package name".to_owned(),
        expected: "at least two characters of a-z, 0-9, plus, hyphen and dot, starting with a \
                   letter or digit"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "give the binary package name as `apt-cache policy` prints it; a version \
                 constraint or a path is not a package name"
            .to_owned(),
    }
    .at())
}
