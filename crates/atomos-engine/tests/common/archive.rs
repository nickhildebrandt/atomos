// SPDX-License-Identifier: Apache-2.0

//! Debian's archive as the verifier's fixtures hold it, for the tests that
//! ask it: a module that installs from it, what it answers now,
//! snapshot.debian.org's imports of it, and the record of a build of it --
//! with nothing that reaches the network.

use atomos_engine::manifest::{Archive, Package};
use atomos_engine::mirror::Mirrors;
use atomos_engine::recorded::Recorded;
use atomos_engine::store::Cache;
use atomos_engine::upstream::{self, Asked};
use atomos_modulekit::module::Module;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::upstream::{Release, Upstream};

/// Where the fixtures' release files are, below the root of Debian's
/// archives.
pub(crate) const TRIXIE: &str = "debian/dists/trixie/InRelease";
pub(crate) const SECURITY: &str = "debian-security/dists/trixie-security/InRelease";

/// And where Debian's network serves them, which a build machine that
/// names no mirror asks.
pub(crate) const TRIXIE_AT: &str = "http://deb.debian.org/debian/dists/trixie/InRelease";
pub(crate) const SECURITY_AT: &str =
    "http://deb.debian.org/debian-security/dists/trixie-security/InRelease";

/// A module that installs from Debian's archive, as the apt module does: its
/// own release and the security suite, one index of each.
pub(crate) struct Debian;

/// A registry of the one module that asks Debian.
pub(crate) fn with_debian() -> Registry {
    super::registry(vec![Box::new(Debian)], &["debian"])
}

impl Module for Debian {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("debian")
    }
    fn upstream(&self) -> Option<Upstream> {
        let release = |path: &str| Release {
            path: path.to_owned(),
            indexes: vec![
                "main/binary-amd64/Packages".to_owned(),
                // Named by no release file: said to be absent, and in the state as such.
                "main/binary-hurd-amd64/Packages".to_owned(),
            ],
        };
        Some(Upstream {
            source: "Debian's archive".to_owned(),
            asking: Ok(atomos_modulekit::upstream::Archive {
                keyring: super::debian_keyring(),
                releases: vec![release(TRIXIE), release(SECURITY)],
            }),
        })
    }
}

/// What the archive as it is now said: trixie's release file served as
/// `trixie`, and the security suite's.
pub(crate) fn answered(trixie: &'static str) -> Asked {
    let fetch = move |url: &str| -> Result<Vec<u8>, upstream::Unfetched> {
        match url {
            TRIXIE_AT => Ok(super::fixture("openpgp", trixie)),
            SECURITY_AT => Ok(super::fixture("openpgp", "trixie-security.InRelease")),
            other => Err(not_found(other)),
        }
    };
    upstream::ask(
        (&with_debian(), &Cache::none()),
        true,
        (&Mirrors::network(), &[]),
        &fetch,
        super::then(),
    )
    .asked
}

/// Where snapshot.debian.org keeps an archive's import.
pub(crate) fn import(archive: &str, stamp: &str) -> String {
    format!("https://snapshot.debian.org/archive/{archive}/{stamp}")
}

/// snapshot.debian.org, as far as these tests ask it: its lists of imports,
/// trixie's release file as `trixie` names the fixture in each import of
/// `debian`, the security suite's in its one, an index and a package -- and
/// a failed test for any address of the archive as it is now.
pub(crate) fn snapshot(
    trixie: &'static str,
) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> {
    move |url: &str| {
        assert!(
            !url.contains("deb.debian.org"),
            "the archive as it is now: {url}"
        );
        if url.starts_with("https://snapshot.debian.org/mr/timestamp/?archive=debian-security&") {
            return Ok(br#"{"result":{"debian-security":["20261007T090000Z"]}}"#.to_vec());
        }
        if url.starts_with("https://snapshot.debian.org/mr/timestamp/?archive=debian&") {
            return Ok(
                br#"{"result":{"debian":["20260912T093000Z","20261007T090000Z"]}}"#.to_vec(),
            );
        }
        let debian = |stamp| import("debian", stamp);
        if url == format!("{}/dists/trixie/InRelease", debian("20260912T093000Z"))
            || url == format!("{}/dists/trixie/InRelease", debian("20261007T090000Z"))
        {
            return Ok(super::fixture("openpgp", trixie));
        }
        if url
            == format!(
                "{}/dists/trixie-security/InRelease",
                import("debian-security", "20261007T090000Z")
            )
        {
            return Ok(super::fixture("openpgp", "trixie-security.InRelease"));
        }
        if url == format!("{}/pool/main/v/vim/vim.deb", debian("20260912T093000Z")) {
            return Ok(b"vim".to_vec());
        }
        Err(not_found(url))
    }
}

/// The archive as it is now, its own suite's release file as the fixture
/// `trixie` -- and snapshot.debian.org as the fixture `then` was: what a
/// build of a lock list or a record is given to fetch with.
pub(crate) fn mirror_and_snapshot(
    trixie: &'static str,
    then: &'static str,
) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> {
    let snapshot = snapshot(then);
    move |url: &str| match url {
        TRIXIE_AT => Ok(super::fixture("openpgp", trixie)),
        SECURITY_AT => Ok(super::fixture("openpgp", "trixie-security.InRelease")),
        "http://deb.debian.org/debian/pool/main/v/vim/vim-on-the-mirror.deb" => {
            Ok(b"vim, from the mirror".to_vec())
        }
        other if other.contains("deb.debian.org") => Err(not_found(other)),
        other => snapshot(other),
    }
}

/// The record of a build that heard `asked`, installing `packages`.
pub(crate) fn record_of(asked: &Asked, packages: Vec<Package>) -> Recorded {
    Recorded {
        atomos: env!("CARGO_PKG_VERSION").to_owned(),
        commit: None,
        toolchain: None,
        configuration: "gw".to_owned(),
        built: "2026-12-09T00:00:00Z".to_owned(),
        version: "20261209t0000z".to_owned(),
        inputs: Vec::new(),
        archive: Archive::of(asked),
        variables: Vec::new(),
        steps: Vec::new(),
        packages,
        expected: atomos_engine::actions::Expectations::default(),
        containers: Vec::new(),
        epochs: Vec::new(),
    }
}

/// What a server says that has no file at `url`.
pub(crate) fn not_found(url: &str) -> upstream::Unfetched {
    atomos_oci::fetch::Error::Refused {
        url: url.to_owned(),
        status: 404,
    }
    .into()
}
