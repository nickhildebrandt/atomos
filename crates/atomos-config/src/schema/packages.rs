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
use crate::expectations::{POLKIT_PACKAGE, UDISKS_BESIDE_POLKIT, UDISKS_PACKAGE};

/// Check every declared package name.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, packages: &[Spanned<String>]) -> Result<(), Error> {
    for package in packages {
        package_name(path, package, "packages")?;
        no_set_id_mapper(path, package, "packages")?;
    }
    super::once(path, packages, "packages", "package")?;
    udisks_alone(path, packages)
}

/// Debian's package of shadow's `newuidmap` and `newgidmap`, set-user-ID
/// root both.
pub(super) const SET_ID_MAPPER: &str = "uidmap";

/// Debian's `uidmap` (shadow's `newuidmap` and `newgidmap`, each set-user-ID
/// root), declared at `field`: refused at its line (decision 0325 as
/// amended 2026-12-30, point 7): no file of an image raises a privilege,
/// and every image with a person carries atomos's own `newuidmap` and
/// `newgidmap`, which ask the map service.
pub(super) fn no_set_id_mapper(
    path: &str,
    package: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    if package.value != SET_ID_MAPPER {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(package),
        field: field.to_owned(),
        problem: "uidmap's newuidmap and newgidmap are set-user-ID root, and no file of an atomos \
                  image raises a privilege (decision 0325 as amended 2026-12-30)"
            .to_owned(),
        expected: "no uidmap".to_owned(),
        found: format!("{:?}", package.value),
        remedy: "leave it out: every image with a person carries atomos's own newuidmap and \
                 newgidmap, which ask the map service for the maps of the person's user \
                 namespaces (decision 0325 as amended 2026-12-30, point 7)"
            .to_owned(),
    }
    .at())
}

/// udisks without polkit's daemon beside it (decision 0203): refused at the
/// entry of the two that is written last, which makes the pair.
fn udisks_alone(path: &str, packages: &[Spanned<String>]) -> Result<(), Error> {
    let named = |name: &str| packages.iter().find(|package| package.value == name);
    let (Some(udisks), Some(polkit)) = (named(UDISKS_PACKAGE), named(POLKIT_PACKAGE)) else {
        return Ok(());
    };
    let last = if polkit.defined.line() > udisks.defined.line() {
        polkit
    } else {
        udisks
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(last),
        field: "packages".to_owned(),
        problem: format!("{UDISKS_PACKAGE} beside {POLKIT_PACKAGE}: {UDISKS_BESIDE_POLKIT}"),
        expected: format!("{UDISKS_PACKAGE} or {POLKIT_PACKAGE}, not both"),
        found: format!("{:?}", last.value),
        remedy: format!(
            "leave out {POLKIT_PACKAGE}, so that udisks answers its root alone, or \
             {UDISKS_PACKAGE}"
        ),
    }
    .at())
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
