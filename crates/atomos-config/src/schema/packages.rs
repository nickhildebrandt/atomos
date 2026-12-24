// SPDX-License-Identifier: Apache-2.0

//! Debian packages to install.
//!
//! A plain list of names. Recommends are never pulled in, and there is no
//! field to turn that on: every package is attack surface (§12), and room in
//! each of the two slots its system is written to (decision 0061). What a
//! system needs is written down.

use atomos_yaml::Spanned;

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

/// A package's name as Debian policy has one (5.6.1, held by
/// [`atomos_debian::name::allowed`], decision 0273) -- at `field`, which is
/// `packages` or a service's `package`.
pub(super) fn package_name(
    path: &str,
    package: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let value = &package.value;
    if atomos_debian::name::allowed(value) {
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
