// SPDX-License-Identifier: Apache-2.0

//! `release verify <directory>`: a published release checked as a person
//! who downloaded it checks it, in a checkout of its commit, with the
//! release key's public half the checkout holds -- the user's check, beside
//! the lane's of the signer's answer (`cargo xtask release request`,
//! decision 0115 as amended on 2026-12-24 and 2026-12-26). A release is
//! the one layout `docs/releases.md` names and the signer's answer leaves:
//!
//! - **Every sum holds**: `SHA256SUMS` is a list in its one form
//!   (`atomos-release-record`'s, the signer's reader), it lists exactly the
//!   release's three artefacts -- its package, its bill and its guide, of
//!   one release's version -- and each is in the directory with that
//!   SHA-256.
//! - **The statement attests them**: the release publishes its one build's
//!   statement, `provenance.<host>.json` (D-20261224-0010: a release is
//!   built once), an in-toto statement of SLSA provenance of the release
//!   VM's build, naming the stage-3 run that tested it, of the commit the
//!   bill names and about exactly the listed artefacts with their sums
//!   (`atomos_release_record::provenance::released`, the signer's check).
//! - **The key signed both**: `SHA256SUMS`, `CHECKS.txt` and the statement
//!   are the files the signer writes of that build, byte for byte, and the
//!   signature of `SHA256SUMS` and of `CHECKS.txt` each verifies with the
//!   release key's public half, `docs/release-key.pem` -- Q-410's
//!   composite, both halves -- by the signer's own verifier
//!   (`atomos_release_signer::verify::signed`): one check of a release's
//!   signature, never a second. A `CHECKS.txt` unsigned, signed by another
//!   key or forged, and a statement missing or swapped for another, are
//!   each refused.
//! - **The bill and the guide are atomos's own of that package**: written
//!   again from the package, by the writer `release describe` wrote them
//!   with, at the commit and time the bill names, they are the published
//!   files byte for byte. A bill that is so names exactly the programs the
//!   package holds, each by the SHA-256 of its bytes there, and is the
//!   writer's, whose documents its tests hold to CycloneDX 1.7's own schema
//!   (decision 0119). Written again by the checkout's table, writer and
//!   key: a release is verified in a checkout of its own commit.

use std::path::{Path, PathBuf};

use atomos_cryptography::signature::PublicKey;
use atomos_release_record::provenance::{self, Statement};
use atomos_release_record::sums::{SUMS, Sums};

use super::describe::{self, Asked};
use super::{Error, guide, sha256};

/// The release key's public half, from the checkout's root: the
/// composite's `SubjectPublicKeyInfo`, a PEM block, as the signer's
/// `public` says it.
pub(crate) const PUBLIC_KEY: &str = "docs/release-key.pem";

/// What a release verified as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    /// Its version.
    pub(crate) version: String,
    /// The commit its bill and its statement name.
    pub(crate) commit: String,
    /// The release key's fingerprint, SHA-512 over its public half.
    pub(crate) key: String,
}

/// `directory`, a published release, verified against the release key and
/// the writers of the checkout `workspace`.
///
/// # Errors
///
/// The first file that does not hold, and why.
pub(crate) fn verify(workspace: &Path, directory: &Path) -> Result<Verified, Error> {
    let refused = |path: &Path, why: String| Error::Malformed {
        path: path.to_owned(),
        why,
    };
    let sums_path = directory.join(SUMS);
    let listed = Sums::read(&super::read(&sums_path)?).map_err(|why| {
        refused(
            &sums_path,
            format!(
                "it is not a list of sums as sha256sum writes one, sorted by name: {}",
                atomos_error::said(&why)
            ),
        )
    })?;
    for entry in listed.entries() {
        let path = directory.join(&entry.name);
        let held = sha256(&super::read(&path)?);
        if held != entry.digest.as_str() {
            return Err(refused(
                &path,
                format!(
                    "its SHA-256 is {held}, not the {} {SUMS} lists",
                    entry.digest
                ),
            ));
        }
    }
    let version = version(&listed).map_err(|why| refused(&sums_path, why))?;

    // The bill's commit and time, which the statement and the bill and the
    // guide written again are held to.
    let bill_path = directory.join(super::bill(&version));
    let bill = super::read(&bill_path)?;
    let (commit, built) = named(&bill).ok_or_else(|| {
        refused(
            &bill_path,
            format!(
                "it names no time (metadata.timestamp) or no commit (the package's {})",
                atomos_engine::sbom::COMMIT
            ),
        )
    })?;
    let release = provenance::released(listed, statement(directory)?, &commit)?;
    let key_path = workspace.join(PUBLIC_KEY);
    let key = PublicKey::read_pem(&super::read(&key_path)?).map_err(|source| Error::Key {
        path: key_path,
        source,
    })?;
    atomos_release_signer::verify::signed(directory, &release, &key)?;

    let package = directory.join(super::package_file(&version));
    let asked = Asked {
        package: package.clone(),
        version: version.clone(),
        commit: commit.clone(),
        built: built.clone(),
    };
    let written = describe::bill(&asked, &super::read(&package)?)?;
    same(&bill_path, &bill, written.as_bytes())?;
    let guide_path = directory.join(super::GUIDE);
    let written = guide::written(&guide::Release {
        version: &version,
        commit: &commit,
        built: &built,
    });
    same(&guide_path, &super::read(&guide_path)?, written.as_bytes())?;
    Ok(Verified {
        version,
        commit,
        key: key.fingerprint().to_string(),
    })
}

/// The version of the release `listed` lists: the one bill's, where it
/// lists exactly a release's three artefacts of that version.
fn version(listed: &Sums) -> Result<String, String> {
    let names: Vec<&str> = listed
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    let versions: Vec<&str> = names
        .iter()
        .filter_map(|name| name.strip_prefix("atomos-")?.strip_suffix(".cdx.json"))
        .collect();
    let [version] = versions[..] else {
        return Err(format!(
            "it lists {} bills of materials, atomos-<version>.cdx.json, not one",
            versions.len()
        ));
    };
    if !crate::site::release::versioned(version) {
        return Err(format!(
            "it lists the bill of {version:?}, which is no release's version: three numbers, and \
             a pre-release of letters, digits and dots after a hyphen"
        ));
    }
    let mut artefacts = vec![
        super::package_file(version),
        super::bill(version),
        super::GUIDE.to_owned(),
    ];
    artefacts.sort();
    if names != artefacts {
        return Err(format!(
            "it is to list a release's three artefacts, {}; it lists {}",
            artefacts.join(", "),
            names.join(", ")
        ));
    }
    Ok(version.to_owned())
}

/// The one statement `directory` publishes, `provenance.<host>.json`,
/// read as the signer reads it.
///
/// # Errors
///
/// The directory not listed, no statement or more than one, or one that is
/// no statement.
fn statement(directory: &Path) -> Result<Statement, Error> {
    let named = crate::site::release::statements(directory).map_err(|source| Error::File {
        path: directory.to_owned(),
        doing: "read",
        source,
    })?;
    let [name] = &named[..] else {
        return Err(Error::Malformed {
            path: directory.to_owned(),
            why: format!(
                "it publishes {} statements, provenance.<host>.json: a release publishes one, \
                 its one build's (D-20261224-0010)",
                named.len()
            ),
        });
    };
    let path: PathBuf = directory.join(name);
    let bytes = super::read(&path)?;
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| Statement::read(text).ok())
        .ok_or_else(|| Error::Malformed {
            path,
            why: "it is no in-toto statement of SLSA provenance v1 as a build writes one"
                .to_owned(),
        })
}

/// The commit and the time the bill `bill` names: its package's
/// `atomos:commit` and its metadata's timestamp.
fn named(bill: &[u8]) -> Option<(String, String)> {
    let document: serde_json::Value = serde_json::from_slice(bill).ok()?;
    let metadata = document.get("metadata")?;
    let commit = metadata
        .get("component")?
        .get("properties")?
        .as_array()?
        .iter()
        .find(|property| {
            property.get("name").and_then(serde_json::Value::as_str)
                == Some(atomos_engine::sbom::COMMIT)
        })?
        .get("value")?
        .as_str()?;
    let built = metadata.get("timestamp")?.as_str()?;
    Some((commit.to_owned(), built.to_owned()))
}

/// `published`, the file at `path`, held to `written`, what atomos writes
/// for it: the same bytes, or where they first differ.
fn same(path: &Path, published: &[u8], written: &[u8]) -> Result<(), Error> {
    if published == written {
        return Ok(());
    }
    let shown = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let (was, is) = (shown(published), shown(written));
    let line = was
        .split('\n')
        .zip(is.split('\n'))
        .position(|(was, is)| was != is);
    let why = if let Some(at) = line {
        format!(
            "line {} is {:?}, where atomos writes {:?}",
            at + 1,
            was.split('\n').nth(at).unwrap_or_default(),
            is.split('\n').nth(at).unwrap_or_default()
        )
    } else {
        // Every line the shorter has is the longer's: it is the longer's
        // beginning, and they are apart where it ends.
        let at = published.len().min(written.len());
        format!(
            "it is {} bytes, where atomos writes {}, the first apart at byte {at}",
            published.len(),
            written.len()
        )
    };
    Err(Error::Malformed {
        path: path.to_owned(),
        why: format!(
            "it is not what atomos writes for this release in this checkout: {why} (a release \
             is verified in a checkout of its own commit)"
        ),
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_cryptography::signature::SigningKey;
    use atomos_release_record::provenance::Unattested;
    use atomos_release_signer::verify::Rejected;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{PUBLIC_KEY, named, same, verify};
    use crate::release::tests::{
        COMMIT, RUN, VERSION, key as throwaway, keyed, published, signed, signed_at,
    };
    use crate::release::{Error, bill, package_file};

    /// What `verify` says of the release in `directory`, for the release
    /// key of `checkout`.
    fn said(checkout: &Path, directory: &Path) -> String {
        match verify(checkout, directory) {
            Ok(verified) => format!("{verified:?}"),
            Err(error) => atomos_error::said(&error),
        }
    }

    /// A release as its build and the signer leave it, in a directory of
    /// its own, signed with `key`.
    fn released(key: &SigningKey) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        published(directory.path(), key);
        directory
    }

    /// Verifies: REQ-SIGN-211. Technique: scenario. Oracle: the release's
    /// own version and commit, and the key's fingerprint as the signer's
    /// `verify` says it -- SHA-512 over its public half (decision 0353).
    #[test]
    fn a_release_as_its_build_and_signer_leave_it_verifies() {
        let (checkout, key) = keyed();
        let directory = released(&key);
        let verified = verify(checkout.path(), directory.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(verified.version, VERSION);
        assert_eq!(verified.commit, COMMIT);
        assert_eq!(verified.key, key.public().fingerprint().to_string());
    }

    /// Verifies: REQ-SIGN-211. Technique: fault-injection. Oracle: the
    /// coordinator's ruling of 2026-12-25 -- a verify that exits 0 on an
    /// unsigned or forged `CHECKS.txt` is never allowed -- and Q-410's
    /// namespaces: a breaker each, on a release that verified before it.
    #[test]
    fn a_list_or_a_verdict_the_key_did_not_sign_is_refused_by_the_signature() {
        let (checkout, key) = keyed();
        let checkout = checkout.path();
        let unverified = |directory: &Path, name: &str| {
            let error = verify(checkout, directory).expect_err("refused");
            assert!(
                matches!(&error, Error::Rejected(Rejected::Unverified(file)) if file == name),
                "{}",
                atomos_error::said(&error)
            );
        };
        // The list's signature forged.
        let directory = released(&key);
        std::fs::write(directory.path().join("SHA256SUMS.sig"), [0_u8; 64]).expect("written");
        unverified(directory.path(), "SHA256SUMS");

        // CHECKS.txt unsigned: its signature not there.
        let directory = released(&key);
        std::fs::remove_file(directory.path().join("CHECKS.txt.sig")).expect("removed");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains("CHECKS.txt.sig could not be read"),
            "{refused}"
        );

        // CHECKS.txt forged under the signature of the true one.
        let directory = released(&key);
        let path = directory.path().join("CHECKS.txt");
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.replace("stage-3 run", "stage-3 runs")).expect("written");
        let error = verify(checkout, directory.path()).expect_err("forged");
        assert!(
            matches!(&error, Error::Rejected(Rejected::Another(file)) if file == "CHECKS.txt"),
            "{}",
            atomos_error::said(&error)
        );

        // CHECKS.txt signed by a key that is not the release key.
        let directory = released(&key);
        signed(directory.path(), &throwaway(0x17));
        unverified(directory.path(), "SHA256SUMS");
        let directory = released(&key);
        let text = std::fs::read(directory.path().join("CHECKS.txt")).expect("read");
        let other = throwaway(0x17)
            .sign(
                atomos_cryptography::signature::Namespace::ReleaseChecks,
                &text,
            )
            .expect("signed");
        std::fs::write(directory.path().join("CHECKS.txt.sig"), other.as_bytes()).expect("written");
        unverified(directory.path(), "CHECKS.txt");

        // The two signatures swapped: each is the key's, under the other's
        // namespace.
        let directory = released(&key);
        let (sums, checks) = (
            directory.path().join("SHA256SUMS.sig"),
            directory.path().join("CHECKS.txt.sig"),
        );
        let (first, second) = (
            std::fs::read(&sums).expect("read"),
            std::fs::read(&checks).expect("read"),
        );
        std::fs::write(&sums, &second).expect("written");
        std::fs::write(&checks, &first).expect("written");
        unverified(directory.path(), "SHA256SUMS");
    }

    /// Verifies: REQ-SIGN-211. Technique: fault-injection. Oracle: the
    /// coordinator's ruling of 2026-12-25 -- a statement swapped or missing
    /// is refused -- and D-20261224-0010: a release publishes its one
    /// build's statement. A breaker each, on a release that verified
    /// before it; the refusal written by hand.
    #[test]
    fn a_statement_missing_swapped_or_changed_is_refused() {
        let (checkout, key) = keyed();
        let checkout = checkout.path();
        let statement = "provenance.atomos-build4.json";

        // Missing.
        let directory = released(&key);
        std::fs::remove_file(directory.path().join(statement)).expect("removed");
        let refused = said(checkout, directory.path());
        assert!(
            refused.ends_with(
                "it publishes 0 statements, provenance.<host>.json: a release publishes one, its \
                 one build's (D-20261224-0010)"
            ),
            "{refused}"
        );
        // Two: a second build's beside it.
        let directory = released(&key);
        std::fs::copy(
            directory.path().join(statement),
            directory.path().join("provenance.router.json"),
        )
        .expect("copied");
        assert!(
            said(checkout, directory.path()).contains("it publishes 2 statements"),
            "{}",
            said(checkout, directory.path())
        );

        // Swapped for the statement of another run of the same build, which
        // CHECKS.txt does not name.
        let other = tempfile::tempdir().expect("a directory");
        published(other.path(), &key);
        signed_at(other.path(), &key, COMMIT, "stage3-20261214T1000Z");
        let directory = released(&key);
        std::fs::copy(
            other.path().join(statement),
            directory.path().join(statement),
        )
        .expect("copied");
        let error = verify(checkout, directory.path()).expect_err("swapped");
        assert!(
            matches!(&error, Error::Rejected(Rejected::Another(file)) if file == "CHECKS.txt"),
            "{}",
            atomos_error::said(&error)
        );
        // The same statement published as written otherwise -- its JSON on
        // one line -- is not the file the signer wrote.
        let directory = released(&key);
        let path = directory.path().join(statement);
        let text = std::fs::read_to_string(&path).expect("read");
        let value: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        std::fs::write(&path, value.to_string()).expect("written");
        let error = verify(checkout, directory.path()).expect_err("rewritten");
        assert!(
            matches!(&error, Error::Rejected(Rejected::Another(file)) if file == statement),
            "{}",
            atomos_error::said(&error)
        );
        // No statement at all, in its place.
        std::fs::write(&path, "{}").expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains(statement)
                && refused.ends_with(
                    "it is no in-toto statement of SLSA provenance v1 as a build writes one"
                ),
            "{refused}"
        );

        // Of another commit than the bill names, signed anew.
        let directory = released(&key);
        signed_at(directory.path(), &key, &"f".repeat(40), RUN);
        let error = verify(checkout, directory.path()).expect_err("another commit");
        assert!(
            matches!(&error, Error::Unattested(Unattested::Commit { said, .. }) if *said == "f".repeat(40)),
            "{}",
            atomos_error::said(&error)
        );

        // A directory whose files open by name and which cannot be listed.
        let directory = released(&key);
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o100))
            .expect("closed");
        let listed = verify(checkout, directory.path());
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert!(
            matches!(&listed, Err(Error::File { path, doing: "read", .. }) if path == directory.path()),
            "{listed:?}"
        );
    }

    /// Verifies: REQ-SIGN-211. Technique: fault-injection. Oracle: the
    /// release key's public half as docs/releases.md keeps it,
    /// `docs/release-key.pem`, and the refusal's kind and file.
    #[test]
    fn a_release_key_missing_not_one_or_another_is_refused_by_its_file() {
        let (checkout, key) = keyed();
        let directory = released(&key);
        let pem = checkout.path().join(PUBLIC_KEY);
        std::fs::write(
            &pem,
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        )
        .expect("written");
        let error = verify(checkout.path(), directory.path()).expect_err("no key");
        assert!(
            matches!(&error, Error::Key { path, .. } if *path == pem),
            "{}",
            atomos_error::said(&error)
        );
        std::fs::write(
            &pem,
            throwaway(0x17).public().to_pem().expect("its PEM form"),
        )
        .expect("written");
        let error = verify(checkout.path(), directory.path()).expect_err("another key");
        assert!(
            matches!(&error, Error::Rejected(Rejected::Unverified(file)) if file == "SHA256SUMS"),
            "{}",
            atomos_error::said(&error)
        );
        std::fs::remove_file(&pem).expect("removed");
        let error = verify(checkout.path(), directory.path()).expect_err("none");
        assert!(
            matches!(&error, Error::File { path, doing: "read", .. } if *path == pem),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-SIGN-211, REQ-RELEASE-113. Technique: fault-injection.
    /// Oracle: the bill and the guide `describe` writes for the package, and
    /// the refusals written by hand: a breaker for each check of the
    /// package, the bill and the guide, each on a release that verified
    /// before it, listed and signed anew where the list would refuse it
    /// first.
    #[test]
    fn a_package_its_bill_or_its_guide_changed_is_refused_by_the_file() {
        let (checkout, key) = keyed();
        let checkout = checkout.path();
        let package = package_file(VERSION);
        let bill = bill(VERSION);
        // A file that is not the one the list names.
        let directory = released(&key);
        let mut deb = std::fs::read(directory.path().join(&package)).expect("read");
        let last = deb.len() - 1;
        deb[last] ^= 1;
        std::fs::write(directory.path().join(&package), &deb).expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains(&package) && refused.contains("SHA256SUMS lists"),
            "{refused}"
        );
        // The same package listed and signed anew: the bill no longer
        // describes it.
        signed(directory.path(), &key);
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains(&bill) && refused.contains("it is not what atomos writes"),
            "{refused}"
        );

        // A guide changed, listed and signed anew.
        let directory = released(&key);
        let guide = directory.path().join("INSTALL.txt");
        let text = std::fs::read_to_string(&guide).expect("read");
        std::fs::write(
            &guide,
            text.replace("sha256sum -c", "sha256sum --ignore-missing -c"),
        )
        .expect("written");
        signed(directory.path(), &key);
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains("INSTALL.txt") && refused.contains("--ignore-missing"),
            "{refused}"
        );

        // A bill that names another commit, as its statement does, or none.
        let directory = released(&key);
        let path = directory.path().join(&bill);
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.replace(COMMIT, &"f".repeat(40))).expect("written");
        signed_at(directory.path(), &key, &"f".repeat(40), RUN);
        let refused = said(checkout, directory.path());
        assert!(refused.contains("was not built from ffff"), "{refused}");
        std::fs::write(&path, text.replace("atomos:commit", "atomos:other")).expect("written");
        signed(directory.path(), &key);
        let refused = said(checkout, directory.path());
        assert!(
            refused.ends_with(
                "it names no time (metadata.timestamp) or no commit (the package's atomos:commit)"
            ),
            "{refused}"
        );
    }

    /// Verifies: REQ-SIGN-211. Technique: partition. Oracle: the one layout
    /// of docs/releases.md -- the list names exactly the release's three
    /// artefacts -- and the list's one form; a breaker each, on a release
    /// that verified before it, the refusal written by hand.
    #[test]
    fn a_list_that_lists_otherwise_is_refused_by_what_it_lists() {
        let (checkout, key) = keyed();
        let checkout = checkout.path();
        let bill = bill(VERSION);
        let directory = released(&key);
        std::fs::remove_file(directory.path().join("INSTALL.txt")).expect("removed");
        let error = verify(checkout, directory.path()).expect_err("gone");
        assert!(
            matches!(&error, Error::File { path, .. } if path.ends_with("INSTALL.txt")),
            "{}",
            atomos_error::said(&error)
        );
        signed(directory.path(), &key);
        let refused = said(checkout, directory.path());
        assert!(
            refused.ends_with(&format!(
                "it is to list a release's three artefacts, INSTALL.txt, {bill}, {}; it lists \
                 {bill}, {}",
                package_file(VERSION),
                package_file(VERSION)
            )),
            "{refused}"
        );

        let directory = released(&key);
        std::fs::write(directory.path().join("atomos-0.1.0.cdx.json"), "{}").expect("written");
        signed(directory.path(), &key);
        assert!(
            said(checkout, directory.path())
                .ends_with("it lists 2 bills of materials, atomos-<version>.cdx.json, not one")
        );
        let directory = released(&key);
        moved(
            Name::path(&directory.path().join(&bill)),
            Name::path(&directory.path().join("atomos-0.1.cdx.json")),
            Existing::Refused,
        )
        .expect("renamed");
        signed(directory.path(), &key);
        assert!(
            said(checkout, directory.path())
                .contains("it lists the bill of \"0.1\", which is no release's version"),
        );
        let directory = released(&key);
        std::fs::write(directory.path().join("README"), "more").expect("written");
        signed(directory.path(), &key);
        assert!(
            said(checkout, directory.path()).contains("; it lists INSTALL.txt, README, "),
            "{}",
            said(checkout, directory.path())
        );

        // A list out of its one form: upper-case digits, which sha256sum
        // never writes and the signer's reader refuses.
        let directory = released(&key);
        let path = directory.path().join("SHA256SUMS");
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.to_ascii_uppercase()).expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains("it is not a list of sums as sha256sum writes one, sorted by name"),
            "{refused}"
        );
    }

    /// Verifies: REQ-SIGN-211. Technique: partition. Oracle: the line and
    /// the byte counted by hand -- the first line apart, or where the
    /// shorter ends where the lines are alike.
    #[test]
    fn a_file_apart_from_what_atomos_writes_is_said_where() {
        let path = Path::new("INSTALL.txt");
        assert!(same(path, b"a\nb\n", b"a\nb\n").is_ok());
        let said = |published: &[u8], written: &[u8]| {
            atomos_error::said(&same(path, published, written).expect_err("apart"))
        };
        assert!(
            said(b"a\nb\n", b"a\nc\n").contains("line 2 is \"b\", where atomos writes \"c\""),
            "{}",
            said(b"a\nb\n", b"a\nc\n")
        );
        assert!(
            said(b"a", b"a\nb")
                .contains("it is 1 bytes, where atomos writes 3, the first apart at byte 1"),
            "{}",
            said(b"a", b"a\nb")
        );
    }

    /// Verifies: REQ-SIGN-211. Technique: partition. Oracle: CycloneDX
    /// 1.7's `metadata.component.properties` and `metadata.timestamp`, and
    /// the commit's property name, written by hand: a bill of the two, and
    /// each step of the path to either broken in turn.
    #[test]
    fn a_bill_names_its_commit_and_its_time_only_where_cyclonedx_has_them() {
        let bill = |component: &str, timestamp: &str| {
            format!(r#"{{"metadata": {{"component": {component}, "timestamp": {timestamp}}}}}"#)
        };
        let commit = r#"{"properties": [{"name": "atomos:path", "value": "/"},
            {"name": "atomos:commit", "value": "c0ffee"}]}"#;
        let time = r#""2026-12-13T10:00:00Z""#;
        assert_eq!(
            named(bill(commit, time).as_bytes()),
            Some(("c0ffee".to_owned(), "2026-12-13T10:00:00Z".to_owned()))
        );
        for broken in [
            "not JSON".to_owned(),
            "{}".to_owned(),
            r#"{"metadata": {"timestamp": "2026-12-13T10:00:00Z"}}"#.to_owned(),
            bill("{}", time),
            bill(r#"{"properties": {"atomos:commit": "c0ffee"}}"#, time),
            bill(
                r#"{"properties": [{"name": "atomos:path", "value": "/"}]}"#,
                time,
            ),
            bill(r#"{"properties": [{"name": "atomos:commit"}]}"#, time),
            bill(
                r#"{"properties": [{"name": "atomos:commit", "value": 1}]}"#,
                time,
            ),
            bill(commit, "1797156000"),
        ] {
            assert_eq!(named(broken.as_bytes()), None, "{broken}");
        }
        assert_eq!(
            named(
                br#"{"metadata": {"component": {"properties": [{"name": "atomos:commit",
                "value": "c0ffee"}]}}}"#
            ),
            None
        );
    }
}
