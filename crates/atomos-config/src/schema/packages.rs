// SPDX-License-Identifier: Apache-2.0

//! Debian packages to install.
//!
//! A plain list of names. Recommends are never pulled in, and there is no
//! field to turn that on: every package is attack surface (§12), and room in
//! each of the two slots its system is written to (decision 0061). What a
//! system needs is written down.
//!
//! A package that ships or brings a sound server other than PipeWire is
//! refused at its line, here and at a service's `package` alike: an image
//! carries one sound stack ([`crate::media::OTHER_SERVERS`]). What a package
//! only needs is the build's to refuse, which reads Debian's index.

use atomos_yaml::Spanned;

use super::at;
use crate::error::Error;
use crate::expectations::{
    MAN_DB_PACKAGE, NO_MANUAL_TO_READ, POLKIT_PACKAGE, UDISKS_BESIDE_POLKIT, UDISKS_PACKAGE,
};

/// Check every declared package name.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, packages: &[Spanned<String>]) -> Result<(), Error> {
    for package in packages {
        package_name(path, package, "packages")?;
    }
    super::once(path, packages, "packages", "package")?;
    no_manual_reader(path, packages)?;
    udisks_alone(path, packages)
}

/// `man-db` named (D-20261227-2253-5): refused here, with its reason,
/// rather than by the build once its packages are installed, when the
/// trigger it sets on the manual pages' directory refuses the image.
fn no_manual_reader(path: &str, packages: &[Spanned<String>]) -> Result<(), Error> {
    let Some(named) = packages
        .iter()
        .find(|package| package.value == MAN_DB_PACKAGE)
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(named),
        field: "packages".to_owned(),
        problem: format!("{MAN_DB_PACKAGE}, the reader of manual pages: {NO_MANUAL_TO_READ}"),
        expected: format!("a package that is not {MAN_DB_PACKAGE}"),
        found: format!("{:?}", named.value),
        remedy: format!("leave out {MAN_DB_PACKAGE}: a program's own --help says how it is used"),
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
/// [`atomos_debian::name::allowed`], decision 0273), of no sound server
/// but PipeWire ([`no_other_sound_server`]) -- at `field`, which is
/// `packages` or a service's `package`.
pub(super) fn package_name(
    path: &str,
    package: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let value = &package.value;
    if atomos_debian::name::allowed(value) {
        return no_other_sound_server(path, package, field);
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

/// Refused where the package ships or brings a sound server other than
/// PipeWire ([`crate::media::other_server`]): said with what it is and
/// what serves its programs instead.
fn no_other_sound_server(path: &str, package: &Spanned<String>, field: &str) -> Result<(), Error> {
    let Some(server) = crate::media::other_server(&package.value) else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(package),
        field: field.to_owned(),
        problem: format!("a second sound server: {}", server.is),
        expected: crate::media::ONE_SOUND_STACK.to_owned(),
        found: format!("{:?}", server.package),
        remedy: format!("take it out: {}", server.instead),
    }
    .at())
}
