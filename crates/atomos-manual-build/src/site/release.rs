// SPDX-License-Identifier: Apache-2.0

//! What the download page offers: the release key's two public halves with
//! their fingerprints, and the release the site is built with, where one is
//! given. The fingerprints are computed from the keys and held to the ones
//! `docs/releases.md` publishes; a release, in the one layout the signer's
//! answer leaves, is held to its own `SHA256SUMS` -- read in its one form
//! by `atomos-release-record`, the signer's reader -- every artefact it
//! lists there and hashed as it is, before a byte of it is put on the
//! site. Its signatures are not checked here -- that is what a reader does
//! with `cargo xtask release verify`, and what the release step did before
//! it published (docs/releases.md).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_release_record::checks::CHECKS;
use atomos_release_record::exchange::signature;
use atomos_release_record::sums::{SUMS, Sums};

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
pub(super) struct Half {
    /// Its algorithm's name.
    pub(super) name: &'static str,
    /// Its file's name.
    pub(super) file: &'static str,
    /// The SHA-256 of its DER form, in hexadecimal.
    pub(super) fingerprint: String,
    /// The public half, as the file holds it.
    pub(super) pem: Vec<u8>,
}

/// The two halves in `workspace`, each fingerprinted and held to the
/// fingerprint `docs/releases.md` publishes.
pub(super) fn halves(workspace: &Path) -> Result<Vec<Half>, Error> {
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
/// is, and its name with the version or the build's host left open. The
/// first [`LISTED`] are the artefacts `SHA256SUMS` lists; the rest are the
/// signer's answer's: the list and `CHECKS.txt`, each beside its signature,
/// and the one build's statement, found by its name,
/// `provenance.<host>.json` (D-20261224-0010).
pub(super) const KINDS: [(&str, &str); 8] = [
    ("package", "atomos_<debian-version>_amd64.deb"),
    ("materials", "atomos-<version>.cdx.json"),
    ("install", "INSTALL.txt"),
    ("sums", "SHA256SUMS"),
    ("sums-signature", "SHA256SUMS.sig"),
    ("checks", "CHECKS.txt"),
    ("checks-signature", "CHECKS.txt.sig"),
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
/// and the signer's answer leaves: its `SHA256SUMS` in its one form,
/// listing exactly the release's three artefacts of one version -- the
/// bill of materials', which the package's is of too -- each there with
/// that SHA-256; and beside them the signature of the list, `CHECKS.txt`
/// and its signature, and the one build's statement.
pub(super) fn release(directory: &Path) -> Result<Release, Error> {
    let refused = |why: String| Error::Malformed {
        path: directory.to_owned(),
        why,
    };
    let sums = Sums::read(super::read(&directory.join(SUMS))?.as_bytes()).map_err(|why| {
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
    let wanted = [
        package.clone(),
        format!("atomos-{version}.cdx.json"),
        KINDS[LISTED - 1].1.to_owned(),
    ];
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
    let statements = statements(directory).map_err(failed("reading", directory))?;
    let [statement] = &statements[..] else {
        return Err(refused(format!(
            "it publishes {} statements, provenance.<host>.json: a release publishes one, its one \
             build's",
            statements.len()
        )));
    };
    let mut files = Vec::new();
    for (kind, name) in laid_out(&wanted, statement) {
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

/// The builds' statements `directory` publishes, `provenance.<host>.json`,
/// by their names in byte order. An entry the directory's listing cannot
/// read names none: a release is refused for a statement missing, never
/// taken for one.
///
/// # Errors
///
/// Where the directory cannot be listed.
pub(crate) fn statements(directory: &Path) -> Result<Vec<String>, std::io::Error> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(directory)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name
            .strip_prefix("provenance.")
            .and_then(|host| host.strip_suffix(".json"))
            .is_some_and(|host| !host.is_empty())
        {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Every file of a release in the order of [`KINDS`], each with its kind:
/// the artefacts `wanted`, the signer's answer's files by their names, and
/// the build's statement, `statement`.
fn laid_out(wanted: &[String; LISTED], statement: &str) -> Vec<(&'static str, String)> {
    let names = [
        SUMS.to_owned(),
        signature(SUMS),
        CHECKS.to_owned(),
        signature(CHECKS),
        statement.to_owned(),
    ];
    KINDS
        .iter()
        .map(|(kind, _)| *kind)
        .zip(wanted.iter().chain(&names).cloned())
        .collect()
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
    use std::os::unix::fs::PermissionsExt as _;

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
    /// order of their names, and beside them what the signer's answer
    /// leaves, each of bytes of its own: the list's signature, `CHECKS.txt`
    /// and its signature, and the build's statement -- the site reads them,
    /// and checks none.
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
        for (name, contents) in SIGNED {
            std::fs::write(directory.path().join(name), contents).expect("written");
        }
        directory
    }

    /// What the signer's answer leaves beside a release's artefacts, each
    /// with what it holds here.
    const SIGNED: [(&str, &str); 4] = [
        ("SHA256SUMS.sig", "signed"),
        ("CHECKS.txt", "what the signature attests"),
        ("CHECKS.txt.sig", "signed"),
        ("provenance.atomos-build4.json", "{\"_type\": \"x\"}"),
    ];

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

    /// Verifies: REQ-SIGN-135. Technique: partition. Oracle: the one
    /// layout docs/releases.md names, "What a release holds" -- the three
    /// artefacts, the list and `CHECKS.txt` each beside its `.sig`, and the
    /// one build's statement (D-20261224-0010) -- and the sizes written by
    /// hand.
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
                ("sums-signature", "SHA256SUMS.sig"),
                ("checks", "CHECKS.txt"),
                ("checks-signature", "CHECKS.txt.sig"),
                ("provenance", "provenance.atomos-build4.json"),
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

    /// Verifies: REQ-SIGN-135. Technique: partition. Oracle: the list's one
    /// form (`atomos-release-record`'s reader, GNU sha256sum's text mode)
    /// and the coordinator's ruling of 2026-12-25 -- the one layout, a
    /// release missing a file of it refused -- each refusal written by
    /// hand.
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
        // a path, digits no SHA-256 has, the binary mode's marker,
        // upper-case digits, a name twice.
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
        // A signature or the verdict not there.
        for gone in ["SHA256SUMS.sig", "CHECKS.txt", "CHECKS.txt.sig"] {
            let directory = released(&RELEASE);
            std::fs::remove_file(directory.path().join(gone)).expect("removed");
            assert!(
                matches!(release(directory.path()), Err(Error::File { .. })),
                "{gone}"
            );
        }
        // No statement, or a second one: a release is built once.
        let directory = released(&RELEASE);
        std::fs::write(directory.path().join("provenance.router.json"), "{}").expect("written");
        let refusal = |count: usize| {
            format!(
                "it publishes {count} statements, provenance.<host>.json: a release publishes \
                 one, its one build's"
            )
        };
        let Err(Error::Malformed { why, .. }) = release(directory.path()) else {
            panic!("refused");
        };
        assert_eq!(why, refusal(2));
        for statement in ["provenance.atomos-build4.json", "provenance.router.json"] {
            std::fs::remove_file(directory.path().join(statement)).expect("removed");
        }
        // A name of the form with no host is none.
        std::fs::write(directory.path().join("provenance..json"), "{}").expect("written");
        let Err(Error::Malformed { why, .. }) = release(directory.path()) else {
            panic!("refused");
        };
        assert_eq!(why, refusal(0));
        // A directory whose files open by name and which cannot be listed.
        let directory = released(&RELEASE);
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o100))
            .expect("closed");
        let listed = release(directory.path());
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert!(
            matches!(listed, Err(Error::File { doing: "reading", ref path, .. }) if path == directory.path()),
            "{listed:?}"
        );
    }

    /// Verifies: REQ-SIGN-135. Technique: partition. Oracle: semver.org
    /// 2.0.0's grammar of a version, Debian's policy on versions (5.6.12),
    /// and the refusals written by hand.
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
