// SPDX-License-Identifier: Apache-2.0

//! The upstream sources atomos builds packages of its own from (Q-084), as
//! Debian packages the same upstream: what a scan holds such a package to.
//!
//! A package atomos built is no Debian package -- `pkg:deb/atomos/...` --
//! and no feed names it. Its code is an upstream release, though, and the
//! bill names the release it was built from (the component's external
//! reference `source-distribution`, the record's `built_from`). Debian
//! packages the same upstream as a source package of its own -- OpenZFS as
//! `zfs-linux` -- and the tracker and OSV's records of Debian file every
//! vulnerability of that upstream against it. So the package is matched as
//! that source package at the upstream release it was built from, in
//! upstream's order of versions ([`order`]).
//!
//! A release is known by its address alone, the one its module pins by its
//! digest: [`KNOWN`] names each upstream's. A package built from any other
//! is not guessed at; it is not assessed, and holds the scan to exit 3 as
//! any package not assessed does. A module that builds a new package adds
//! its upstream here, which a test of the command's holds it to.

use std::cmp::Ordering;

use atomos_debian::version::compare;

/// An upstream whose releases atomos builds a package from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upstream {
    /// Its name.
    pub project: &'static str,
    /// The address of a release of it, `{version}` standing for the
    /// release's version wherever the address names it.
    pub release: &'static str,
    /// The source package Debian packages it as.
    pub debian: &'static str,
}

/// Every upstream atomos builds a package from: OpenZFS, `atomos-openzfs`
/// (`atomos_modules::zfs`).
pub const KNOWN: [Upstream; 1] = [Upstream {
    project: "OpenZFS",
    release: "https://github.com/openzfs/zfs/releases/download/zfs-{version}/zfs-{version}.tar.gz",
    debian: "zfs-linux",
}];

/// A recipe of atomos's base line whose runtime part an image takes above
/// its base (roadmap M24.21), named in its bill as
/// `pkg:generic/atomos/<recipe>@<version>`: matched, as a package atomos
/// built is, as the source package Debian packages its upstream as, at the
/// recipe's version, in upstream's order of versions ([`order`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lined {
    /// The recipe, by its name in the line.
    pub recipe: &'static str,
    /// The upstream project it builds.
    pub project: &'static str,
    /// The source package Debian packages that project as.
    pub debian: &'static str,
}

/// Every recipe of the line a scan holds to Debian's feeds, as an image
/// takes it above its base: glibc, the line's C library -- the entry form
/// of D-20261231-2152's check 4 (both C libraries in the watch for
/// vulnerabilities) for the cluster member's k3s stack once that stack is
/// taken beside Debian's, proven here on a bill; no image takes it today,
/// and the watch on an image is 06-k3sfromrecipes'. A recipe an image may
/// take adds its row here; one that has none is not assessed, and holds
/// the scan to exit 3.
pub const LINE: [Lined; 1] = [Lined {
    recipe: "glibc",
    project: "the GNU C Library",
    debian: "glibc",
}];

/// The recipe of the line named `recipe`, where [`LINE`] has it.
#[must_use]
pub fn lined(recipe: &str) -> Option<Lined> {
    LINE.iter().copied().find(|lined| lined.recipe == recipe)
}

/// What stands for the version in [`Upstream::release`].
const VERSION: &str = "{version}";

/// The upstream release at `address`, and its version, where it is the
/// address of a release of one of [`KNOWN`]: every place the address names
/// the version names the same, and the version is one -- a digit first,
/// then letters, digits and `.+~-` alone, as Debian's order of versions
/// reads an upstream version.
#[must_use]
pub fn release(address: &str) -> Option<(Upstream, String)> {
    KNOWN.iter().find_map(|upstream| {
        let version = version(upstream.release, address)?;
        Some((*upstream, version))
    })
}

/// The version `address` names where `template` has [`VERSION`], where it
/// is `template` with one version, the same in every place.
fn version(template: &str, address: &str) -> Option<String> {
    let (first, rest) = template.split_once(VERSION)?;
    let after = address.strip_prefix(first)?;
    // The version ends where the text after it in the template begins.
    let next = rest.split(VERSION).next().unwrap_or_default();
    let end = if next.is_empty() {
        after.len()
    } else {
        after.find(next)?
    };
    let version = &after[..end];
    let well_formed = version.starts_with(|first: char| first.is_ascii_digit())
        && version
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".+~-".contains(character));
    (well_formed && template.replace(VERSION, version) == address).then(|| version.to_owned())
}

/// Where an upstream release `upstream` stands against a Debian version of
/// its source package, `debian`: as Debian's first upload of the release
/// would -- `<upstream>-1`, no patch of Debian's -- in Debian's order, the
/// epoch put aside. An epoch says Debian once reordered its own versions,
/// and orders none of upstream's. A fix Debian made by a patch of its own,
/// in a later revision of the same release, is one the release lacks; a
/// version Debian repacked (`+dfsg`) counts as after the release, which
/// errs towards a finding.
#[must_use]
pub fn order(upstream: &str, debian: &str) -> Ordering {
    let unepoched = debian.split_once(':').map_or(debian, |(_, rest)| rest);
    compare(&format!("{upstream}-1"), unepoched)
}

/// The upstream release of a Debian version: its epoch and its revision put
/// aside.
#[must_use]
pub fn of_debian(debian: &str) -> &str {
    let unepoched = debian.split_once(':').map_or(debian, |(_, rest)| rest);
    unepoched
        .rsplit_once('-')
        .map_or(unepoched, |(upstream, _)| upstream)
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{KNOWN, of_debian, order, release, version};

    const OPENZFS: &str =
        "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz";

    #[test]
    fn a_release_of_a_known_upstream_is_known_by_its_address_and_named_by_its_version() {
        let (upstream, version) = release(OPENZFS).expect("OpenZFS's");
        assert_eq!((upstream, version.as_str()), (KNOWN[0], "2.4.5"));
        assert_eq!(upstream.debian, "zfs-linux");
        let candidate = release(
            "https://github.com/openzfs/zfs/releases/download/zfs-2.5.0-rc1/zfs-2.5.0-rc1.tar.gz",
        );
        assert_eq!(
            candidate.map(|(_, version)| version).as_deref(),
            Some("2.5.0-rc1")
        );
    }

    #[test]
    fn an_address_of_no_known_release_is_none() {
        for address in [
            "",
            "https://example.org/zfs-2.4.5.tar.gz",
            // Two versions, a version that is none, and more after it.
            "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.6.tar.gz",
            "https://github.com/openzfs/zfs/releases/download/zfs-x/zfs-x.tar.gz",
            "https://github.com/openzfs/zfs/releases/download/zfs-/zfs-.tar.gz",
            "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz.asc",
            "https://github.com/openzfs/zfs/releases/download/zfs-2 4/zfs-2 4.tar.gz",
            "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5",
        ] {
            assert_eq!(release(address), None, "{address}");
        }
    }

    #[test]
    fn a_template_s_version_is_read_wherever_it_stands() {
        assert_eq!(version("a-{version}", "a-1.0").as_deref(), Some("1.0"));
        assert_eq!(version("{version}/b", "1.0/b").as_deref(), Some("1.0"));
        assert_eq!(version("no version", "no version"), None);
        assert_eq!(version("a-{version}/b", "a-1.0"), None);
    }

    #[test]
    fn an_upstream_release_stands_where_debian_s_first_upload_of_it_would() {
        for (debian, expected) in [
            // Fixed in a later release, or an earlier one.
            ("2.4.6-1", Ordering::Less),
            ("2.3.2-2", Ordering::Greater),
            // Debian's first upload of it: the same code.
            ("2.4.5-1", Ordering::Equal),
            // Debian's patch of the same release, and its update of it for
            // a stable release: the release lacks either.
            ("2.4.5-2", Ordering::Less),
            ("2.4.5-1+deb13u1", Ordering::Less),
            // A non-maintainer's upload of the release before Debian's own.
            ("2.4.5-0.1", Ordering::Greater),
            // The epoch put aside, and a candidate before its release.
            ("1:2.4.6-1", Ordering::Less),
            ("2.4.5~rc1-1", Ordering::Greater),
            // Repacked: after the release, towards a finding.
            ("2.4.5+dfsg-1", Ordering::Less),
        ] {
            assert_eq!(order("2.4.5", debian), expected, "{debian}");
        }
    }

    #[test]
    fn a_debian_version_s_upstream_release_is_without_its_epoch_and_revision() {
        assert_eq!(of_debian("2.4.6-1"), "2.4.6");
        assert_eq!(of_debian("1:2.4.6-1+deb13u1"), "2.4.6");
        assert_eq!(of_debian("2.4.6-0.1"), "2.4.6");
        assert_eq!(of_debian("2.4.6"), "2.4.6");
    }
}
