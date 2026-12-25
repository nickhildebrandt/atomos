// SPDX-License-Identifier: Apache-2.0

//! What the download page offers: the release key's two public halves with
//! their fingerprints, and the release the site is built with, where one is
//! given. The fingerprints are computed from the keys and held to the ones
//! `docs/releases.md` publishes; a release is held to its own `SHA256SUMS`,
//! every file it lists there and hashed as it is, before a byte of it is
//! put on the site. Its signatures are not checked here -- that is what a
//! reader does with the page's commands, and what the release step did
//! before it published (docs/releases.md).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_release_record::sums::Sums;

use super::{Error, failed};

/// The release key's halves: the name `docs/releases.md` gives each, and
/// its public half's file in `docs/`.
pub(super) const HALVES: [(&str, &str); 2] = [
    ("Ed25519", "release-key-ed25519.pem"),
    ("ML-DSA-87", "release-key-mldsa87.pem"),
];

/// The page that publishes the fingerprints, from the workspace.
pub(super) const RELEASES: &str = "docs/releases.md";

/// A half of the release key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Half {
    /// Its algorithm's name.
    pub(crate) name: &'static str,
    /// Its file's name.
    pub(crate) file: &'static str,
    /// The SHA-256 of its DER form, in hexadecimal.
    pub(crate) fingerprint: String,
    /// The public half, as the file holds it.
    pub(crate) pem: Vec<u8>,
}

impl Half {
    /// The file its signature of the file `signed` is in, as the release
    /// step writes it: `SHA256SUMS.ed25519.sig` for `release-key-ed25519.pem`.
    pub(crate) fn signature_of(&self, signed: &str) -> String {
        let named = self
            .file
            .strip_prefix("release-key-")
            .and_then(|rest| rest.strip_suffix(".pem"))
            .unwrap_or(self.file);
        format!("{signed}.{named}.sig")
    }
}

/// The two halves in `workspace`, each fingerprinted and held to the
/// fingerprint `docs/releases.md` publishes.
pub(crate) fn halves(workspace: &Path) -> Result<Vec<Half>, Error> {
    let published = super::read(&workspace.join(RELEASES))?;
    let mut halves = Vec::new();
    for (name, file) in HALVES {
        let path = workspace.join("docs").join(file);
        let pem = std::fs::read(&path).map_err(failed("reading", &path))?;
        let fingerprint = fingerprint(&pem).ok_or_else(|| Error::Malformed {
            path: path.clone(),
            why: "it is not one PEM public key".to_owned(),
        })?;
        let row = format!("| {name} | `{fingerprint}` |");
        if !published.lines().any(|line| line == row) {
            return Err(Error::Malformed {
                path: workspace.join(RELEASES),
                why: format!(
                    "it does not publish the fingerprint of {file}, {fingerprint}, as the row \
                     {row:?}"
                ),
            });
        }
        halves.push(Half {
            name,
            file,
            fingerprint,
            pem,
        });
    }
    Ok(halves)
}

/// The SHA-256 of the DER form of the one public key `pem` holds, in
/// hexadecimal, as `openssl pkey -pubin -outform DER | sha256sum` says it.
fn fingerprint(pem: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(pem).ok()?;
    let body = text
        .trim()
        .strip_prefix("-----BEGIN PUBLIC KEY-----")?
        .strip_suffix("-----END PUBLIC KEY-----")?;
    let der =
        atomos_cryptography::base64::decode(&body.split_whitespace().collect::<String>()).ok()?;
    (!der.is_empty()).then(|| hex::encode(atomos_cryptography::digest::sha256(&der)))
}

/// A release, read and held to its sums.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Release {
    /// Its version, `0.1.0-nightly.20261213`.
    pub(super) version: String,
    /// Its Debian package's file name.
    pub(super) package: String,
    /// Every file of it, in the order of [`KINDS`].
    pub(super) files: Vec<File>,
}

/// A file of a release.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct File {
    /// What it is, a name of [`KINDS`].
    pub(super) kind: &'static str,
    /// Its name.
    pub(super) name: String,
    /// Its size in bytes.
    pub(super) size: u64,
    /// Its SHA-256 as the sums list it, where they do.
    pub(super) digest: Option<String>,
    /// Where it is.
    pub(super) path: PathBuf,
}

/// The files of every release, as `docs/releases.md` lists them: what each
/// is, and its name with the version or the builder's host left open. The
/// first [`LISTED`] are the artefacts `SHA256SUMS` lists; the rest are its
/// signer's, the statements found by their names, `provenance.<host>.json`.
pub(super) const KINDS: [(&str, &str); 10] = [
    ("package", "atomos_<debian-version>_amd64.deb"),
    ("materials", "atomos-<version>.cdx.json"),
    ("install", "INSTALL.txt"),
    ("sums", "SHA256SUMS"),
    ("ed25519", "SHA256SUMS.ed25519.sig"),
    ("mldsa87", "SHA256SUMS.mldsa87.sig"),
    ("checks", "CHECKS.txt"),
    ("checks-ed25519", "CHECKS.txt.ed25519.sig"),
    ("checks-mldsa87", "CHECKS.txt.mldsa87.sig"),
    ("provenance", "provenance.<host>.json"),
];

/// How many of [`KINDS`] the sums list: a release's artefacts.
const LISTED: usize = 3;

/// Whether `version` is a release's: a semantic version (semver.org 2.0.0)
/// without build metadata -- three numbers, and a pre-release of letters,
/// digits and dots after a hyphen -- and so a name that is one directory's
/// beneath the releases, never `..` or a path.
pub(crate) fn versioned(version: &str) -> bool {
    let (core, pre) = version
        .split_once('-')
        .map_or((version, None), |(core, pre)| (core, Some(pre)));
    let numbers: Vec<&str> = core.split('.').collect();
    let identifier = |part: &str, digits: bool| {
        !part.is_empty()
            && part.chars().all(|character| {
                character.is_ascii_digit() || !digits && character.is_ascii_alphanumeric()
            })
    };
    numbers.len() == 3
        && numbers.iter().all(|number| identifier(number, true))
        && pre.is_none_or(|pre| pre.split('.').all(|part| identifier(part, false)))
}

/// The Debian package's name for a release of `version`: its first hyphen a
/// tilde, so that a pre-release sorts before its release, and a revision
/// of digits, as `docs/releases.md` says.
fn packaged(name: &str, version: &str) -> bool {
    let upstream = version.replacen('-', "~", 1);
    name.strip_prefix(&format!("atomos_{upstream}-"))
        .and_then(|rest| rest.strip_suffix("_amd64.deb"))
        .is_some_and(|revision| {
            !revision.is_empty() && revision.chars().all(|digit| digit.is_ascii_digit())
        })
}

/// The release in `directory`, in the one layout `docs/releases.md` names
/// and the signer leaves: its `SHA256SUMS` in its one form
/// (`atomos-release-record`'s, the signer's reader), listing exactly the
/// release's three artefacts of one version -- the bill of materials', which
/// the package's is of too -- each there with that SHA-256; and beside them
/// the signatures of the list and of `CHECKS.txt`, `CHECKS.txt`, and the
/// builders' statements.
pub(super) fn release(directory: &Path) -> Result<Release, Error> {
    let refused = |why: String| Error::Malformed {
        path: directory.to_owned(),
        why,
    };
    let sums =
        Sums::read(super::read(&directory.join(KINDS[LISTED].1))?.as_bytes()).map_err(|why| {
            refused(format!(
                "SHA256SUMS is not a list of sums as sha256sum writes one, sorted by name: {}",
                atomos_error::said(&why)
            ))
        })?;
    let listed: BTreeMap<&str, &str> = sums
        .entries()
        .iter()
        .map(|entry| (entry.name.as_str(), entry.digest.as_str()))
        .collect();
    let version = listed
        .keys()
        .find_map(|name| name.strip_prefix("atomos-")?.strip_suffix(".cdx.json"))
        .ok_or_else(|| refused("SHA256SUMS lists no atomos-<version>.cdx.json".to_owned()))?
        .to_owned();
    if !versioned(&version) {
        return Err(refused(format!(
            "the bill of materials names the version {version:?}, which is no release's: three \
             numbers, and a pre-release of letters, digits and dots after a hyphen"
        )));
    }
    let package = (*listed
        .keys()
        .find(|name| packaged(name, &version))
        .ok_or_else(|| {
            refused(format!(
                "SHA256SUMS lists no package of the version {version}, atomos_{}-<revision>_amd64.deb",
                version.replacen('-', "~", 1)
            ))
        })?)
    .to_owned();
    let wanted: Vec<String> = KINDS[..LISTED]
        .iter()
        .map(|(kind, pattern)| {
            if *kind == "package" {
                package.clone()
            } else {
                pattern.replace("<version>", &version)
            }
        })
        .collect();
    if listed.len() != wanted.len()
        || wanted
            .iter()
            .any(|name| !listed.contains_key(name.as_str()))
    {
        return Err(refused(format!(
            "SHA256SUMS is to list the three artefacts of a release of {version}, {}; it lists {}",
            wanted.join(", "),
            listed.keys().copied().collect::<Vec<_>>().join(", ")
        )));
    }
    let statements = statements(directory);
    if statements.is_empty() {
        return Err(refused(
            "it publishes no builder's statement, provenance.<host>.json".to_owned(),
        ));
    }
    let mut files = Vec::new();
    for (kind, name) in laid_out(&wanted, &statements) {
        let path = directory.join(&name);
        let digest = listed.get(name.as_str()).map(|digest| (*digest).to_owned());
        let size = if let Some(digest) = &digest {
            let bytes = std::fs::read(&path).map_err(failed("reading", &path))?;
            let found = hex::encode(atomos_cryptography::digest::sha256(&bytes));
            if found != *digest {
                return Err(refused(format!(
                    "{name} is not the file SHA256SUMS lists: its SHA-256 is {found}, not {digest}"
                )));
            }
            u64::try_from(bytes.len()).unwrap_or(u64::MAX)
        } else {
            std::fs::metadata(&path)
                .map_err(failed("reading", &path))?
                .len()
        };
        files.push(File {
            kind,
            name,
            size,
            digest,
            path,
        });
    }
    Ok(Release {
        version,
        package,
        files,
    })
}

/// The builders' statements `directory` publishes, `provenance.<host>.json`,
/// by their names in byte order: a directory that cannot be listed
/// publishes none, which a release is refused for as one without them is.
pub(crate) fn statements(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.strip_prefix("provenance.")
                .and_then(|host| host.strip_suffix(".json"))
                .is_some_and(|host| !host.is_empty())
        })
        .collect();
    names.sort();
    names
}

/// Every file of a release in the order of [`KINDS`], each with its kind:
/// the artefacts `wanted`, the signer's files by their names, and the
/// statements `statements` where the provenance is.
fn laid_out(wanted: &[String], statements: &[String]) -> Vec<(&'static str, String)> {
    let mut named = Vec::new();
    for (at, (kind, pattern)) in KINDS.iter().enumerate() {
        if at < LISTED {
            named.push((*kind, wanted[at].clone()));
        } else if *kind == "provenance" {
            named.extend(statements.iter().map(|name| (*kind, name.clone())));
        } else {
            named.push((*kind, (*pattern).to_owned()));
        }
    }
    named
}

/// `size` bytes as a page says it: in kilobytes and megabytes of a
/// thousand, one decimal where it is under ten.
pub(super) fn sized(size: u64) -> String {
    let units = [(1_000_000_000, "GB"), (1_000_000, "MB"), (1_000, "kB")];
    for (unit, name) in units {
        if size >= unit {
            // A file's size is far below 2^53, where an f64 is exact.
            #[expect(clippy::cast_precision_loss, reason = "a size shown to one decimal")]
            let value = size as f64 / unit as f64;
            return if value < 10.0 {
                format!("{value:.1} {name}")
            } else {
                format!("{value:.0} {name}")
            };
        }
    }
    format!("{size} bytes")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{HALVES, RELEASES, fingerprint, halves, packaged, release, sized};
    use crate::site::Error;

    /// The release key's public halves and the page that publishes their
    /// fingerprints, each where a workspace has it and where the
    /// repository's is.
    pub(crate) const PUBLISHED: [(&str, &str); 3] = [
        (
            RELEASES,
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/releases.md"),
        ),
        (
            "docs/release-key-ed25519.pem",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../docs/release-key-ed25519.pem"
            ),
        ),
        (
            "docs/release-key-mldsa87.pem",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../docs/release-key-mldsa87.pem"
            ),
        ),
    ];

    /// The repository's own keys and page, in a workspace of the test's own
    /// where `page` is the page.
    fn workspace(page: Option<&str>) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(directory.path().join("docs")).expect("made");
        for (file, repository) in PUBLISHED {
            let published = std::fs::read_to_string(repository).expect("the repository's");
            let written = match page {
                Some(page) if file == RELEASES => page.to_owned(),
                _ => published,
            };
            std::fs::write(directory.path().join(file), written).expect("written");
        }
        directory
    }

    #[test]
    fn the_keys_are_fingerprinted_as_the_releases_page_publishes_them() {
        let directory = workspace(None);
        let halves = halves(directory.path()).expect("both halves");
        assert_eq!(halves.len(), 2);
        assert_eq!(
            halves[0].fingerprint,
            "f4b9dbf34b0d34a37f02dc48d7118736b2aae8d56871426fa0b86bcbe4533554"
        );
        assert_eq!(halves[1].name, "ML-DSA-87");
        assert!(halves[1].pem.starts_with(b"-----BEGIN PUBLIC KEY-----"));
    }

    #[test]
    fn a_fingerprint_the_page_does_not_publish_or_a_key_that_is_none_is_refused() {
        let directory = workspace(Some("# Releases\n"));
        let Err(Error::Malformed { why, .. }) = halves(directory.path()) else {
            panic!("refused");
        };
        assert!(why.starts_with("it does not publish the fingerprint of release-key-ed25519.pem"));
        std::fs::write(directory.path().join("docs").join(HALVES[0].1), "a key").expect("written");
        let Err(Error::Malformed { why, .. }) = halves(directory.path()) else {
            panic!("refused");
        };
        assert_eq!(why, "it is not one PEM public key");
        std::fs::remove_file(directory.path().join("docs").join(HALVES[0].1)).expect("removed");
        assert!(matches!(
            halves(directory.path()),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
        for pem in [
            &b"\xff"[..],
            b"-----BEGIN PUBLIC KEY-----\n!!\n-----END PUBLIC KEY-----",
            b"-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----",
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n",
        ] {
            assert_eq!(fingerprint(pem), None);
        }
    }

    /// A release of the artefacts `files`, each listed in its sums in the
    /// order of their names, and beside them what the signer leaves, each
    /// of bytes of its own: `CHECKS.txt`, both builders' statements and
    /// every signature -- the site reads them, and checks none.
    pub(crate) fn released(files: &[(&str, &str)]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let mut sorted = files.to_vec();
        sorted.sort_unstable();
        let mut sums = String::new();
        for (name, contents) in sorted {
            std::fs::write(directory.path().join(name), contents).expect("written");
            sums.push_str(&hex::encode(atomos_cryptography::digest::sha256(
                contents.as_bytes(),
            )));
            sums.push_str("  ");
            sums.push_str(name);
            sums.push('\n');
        }
        std::fs::write(directory.path().join("SHA256SUMS"), sums).expect("written");
        for (name, contents) in [
            ("CHECKS.txt", "what the signature attests"),
            ("provenance.atomos-build4.json", "{\"_type\": \"x\"}"),
            ("provenance.router.json", "{\"_type\": \"y\"}"),
            ("SHA256SUMS.ed25519.sig", "signed"),
            ("SHA256SUMS.mldsa87.sig", "signed"),
            ("CHECKS.txt.ed25519.sig", "signed"),
            ("CHECKS.txt.mldsa87.sig", "signed"),
        ] {
            std::fs::write(directory.path().join(name), contents).expect("written");
        }
        directory
    }

    /// The three artefacts a release's sums list, each with what it holds
    /// here.
    pub(crate) const RELEASE: [(&str, &str); 3] = [
        ("atomos_0.1.0~nightly.1-1_amd64.deb", "a package"),
        ("atomos-0.1.0-nightly.1.cdx.json", "{}"),
        ("INSTALL.txt", "$ sudo apt install"),
    ];

    /// The message a release's sums that are not its three artefacts get.
    const NOT_THREE: &str = "SHA256SUMS is to list the three artefacts of a release of \
                             0.1.0-nightly.1, atomos_0.1.0~nightly.1-1_amd64.deb, \
                             atomos-0.1.0-nightly.1.cdx.json, INSTALL.txt; it lists ";

    #[test]
    fn a_release_is_read_with_every_file_held_to_its_sum() {
        let directory = released(&RELEASE);
        let read = release(directory.path()).expect("read");
        assert_eq!(read.version, "0.1.0-nightly.1");
        assert_eq!(read.package, "atomos_0.1.0~nightly.1-1_amd64.deb");
        let named: Vec<(&str, &str)> = read
            .files
            .iter()
            .map(|file| (file.kind, file.name.as_str()))
            .collect();
        assert_eq!(
            named,
            [
                ("package", "atomos_0.1.0~nightly.1-1_amd64.deb"),
                ("materials", "atomos-0.1.0-nightly.1.cdx.json"),
                ("install", "INSTALL.txt"),
                ("sums", "SHA256SUMS"),
                ("ed25519", "SHA256SUMS.ed25519.sig"),
                ("mldsa87", "SHA256SUMS.mldsa87.sig"),
                ("checks", "CHECKS.txt"),
                ("checks-ed25519", "CHECKS.txt.ed25519.sig"),
                ("checks-mldsa87", "CHECKS.txt.mldsa87.sig"),
                ("provenance", "provenance.atomos-build4.json"),
                ("provenance", "provenance.router.json"),
            ]
        );
        assert_eq!(read.files[0].size, 9);
        assert!(read.files[0].digest.is_some());
        assert_eq!(read.files[3].digest, None);
        // A release of the version itself, with no pre-release.
        let directory = released(&[
            ("atomos_1.0.0-1_amd64.deb", "a package"),
            ("atomos-1.0.0.cdx.json", "{}"),
            ("INSTALL.txt", "$ sudo apt install"),
        ]);
        assert_eq!(release(directory.path()).expect("read").version, "1.0.0");
    }

    #[test]
    fn a_release_that_is_not_its_sums_is_refused_naming_why() {
        let directory = released(&RELEASE);
        std::fs::write(directory.path().join("INSTALL.txt"), "changed").expect("written");
        let Err(Error::Malformed { why, .. }) = release(directory.path()) else {
            panic!("refused");
        };
        assert!(
            why.starts_with("INSTALL.txt is not the file SHA256SUMS lists"),
            "{why}"
        );
        std::fs::remove_file(directory.path().join("INSTALL.txt")).expect("removed");
        assert!(matches!(release(directory.path()), Err(Error::File { .. })));

        // A list out of the one form the signer writes and reads: no sum,
        // a path, digits no SHA-256 has, a name twice, the binary mode's
        // marker, upper-case digits.
        let form = "SHA256SUMS is not a list of sums as sha256sum writes one, sorted by name: ";
        let not_a_line = "line 1 is not a SHA-256 in lower-case hexadecimal, two spaces and an \
                          artefact's file name";
        for (sums, refusal) in [
            ("nothing\n".to_owned(), not_a_line.to_owned()),
            ("ab  ../x\n".to_owned(), not_a_line.to_owned()),
            (format!("{}  x\n", "g".repeat(64)), not_a_line.to_owned()),
            (format!("{} *x\n", "a".repeat(64)), not_a_line.to_owned()),
            (format!("{}  x\n", "A".repeat(64)), not_a_line.to_owned()),
            (
                format!("{}  x\n{}  x\n", "a".repeat(64), "b".repeat(64)),
                "line 2 names x, which is not after the line before it in byte order".to_owned(),
            ),
        ] {
            std::fs::write(directory.path().join("SHA256SUMS"), sums).expect("written");
            let Err(Error::Malformed { why, .. }) = release(directory.path()) else {
                panic!("refused");
            };
            assert_eq!(why, format!("{form}{refusal}"));
        }
        // A signature, the verdict or every statement not there.
        for gone in [
            "SHA256SUMS.mldsa87.sig",
            "CHECKS.txt",
            "CHECKS.txt.ed25519.sig",
        ] {
            let directory = released(&RELEASE);
            std::fs::remove_file(directory.path().join(gone)).expect("removed");
            assert!(
                matches!(release(directory.path()), Err(Error::File { .. })),
                "{gone}"
            );
        }
        let directory = released(&RELEASE);
        for statement in ["provenance.atomos-build4.json", "provenance.router.json"] {
            std::fs::remove_file(directory.path().join(statement)).expect("removed");
        }
        let Err(Error::Malformed { why, .. }) = release(directory.path()) else {
            panic!("refused");
        };
        assert_eq!(
            why,
            "it publishes no builder's statement, provenance.<host>.json"
        );
    }

    #[test]
    fn a_release_of_another_version_or_of_other_files_is_refused() {
        let (package, materials, install) = (RELEASE[0], RELEASE[1], RELEASE[2]);
        let page = ("index.html", "a start page of its own");
        for (files, refusal) in [
            (
                vec![package, install],
                "SHA256SUMS lists no atomos-<version>.cdx.json".to_owned(),
            ),
            (
                vec![materials, install],
                "SHA256SUMS lists no package of the version 0.1.0-nightly.1, \
                 atomos_0.1.0~nightly.1-<revision>_amd64.deb"
                    .to_owned(),
            ),
            (
                vec![("atomos_0.1.0~nightly.2-1_amd64.deb", "a"), materials],
                "SHA256SUMS lists no package of the version 0.1.0-nightly.1, \
                 atomos_0.1.0~nightly.1-<revision>_amd64.deb"
                    .to_owned(),
            ),
            (
                vec![package, materials],
                format!(
                    "{NOT_THREE}atomos-0.1.0-nightly.1.cdx.json, atomos_0.1.0~nightly.1-1_amd64.deb"
                ),
            ),
            (
                vec![package, materials, install, page],
                format!(
                    "{NOT_THREE}INSTALL.txt, atomos-0.1.0-nightly.1.cdx.json, \
                     atomos_0.1.0~nightly.1-1_amd64.deb, index.html"
                ),
            ),
        ] {
            let directory = released(&files);
            let Err(Error::Malformed { why, .. }) = release(directory.path()) else {
                panic!("{refusal}: refused");
            };
            assert_eq!(why, refusal);
        }
        // A version that is not a release's, which would name a directory
        // above the releases' or beside them.
        for version in [
            "..",
            "1.0",
            "1.0.0-",
            "1.0.0-a..b",
            "1.0.x",
            "1.0.0-a_b",
            "1.0.0+1",
        ] {
            let directory = released(&[(&format!("atomos-{version}.cdx.json"), "{}")]);
            let Err(Error::Malformed { why, .. }) = release(directory.path()) else {
                panic!("{version}: refused");
            };
            assert!(
                why.starts_with(&format!(
                    "the bill of materials names the version {version:?}"
                )),
                "{why}"
            );
        }
        for (name, version) in [
            ("atomos_1.0.0-1_amd64.deb", "1.0.0"),
            ("atomos_1.0.0~rc.1-12_amd64.deb", "1.0.0-rc.1"),
        ] {
            assert!(packaged(name, version), "{name}");
        }
        for (name, version) in [
            ("atomos_1.0.0-_amd64.deb", "1.0.0"),
            ("atomos_1.0.0-1a_amd64.deb", "1.0.0"),
            ("atomos_1.0.0-rc.1-1_amd64.deb", "1.0.0-rc.1"),
            ("atomos_1.0.0-1_arm64.deb", "1.0.0"),
        ] {
            assert!(!packaged(name, version), "{name}");
        }
    }

    #[test]
    fn a_size_is_said_in_units_of_a_thousand() {
        for (size, said) in [
            (999, "999 bytes"),
            (1_000, "1.0 kB"),
            (12_345, "12 kB"),
            (9_960_000, "10.0 MB"),
            (52_400_000, "52 MB"),
            (3_000_000_000, "3.0 GB"),
        ] {
            assert_eq!(sized(size), said);
        }
    }
}
