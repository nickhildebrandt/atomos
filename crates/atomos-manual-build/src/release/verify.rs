// SPDX-License-Identifier: Apache-2.0

//! `release verify <directory>`: a published release checked as a person
//! who downloaded it checks it, with the release key the checkout publishes
//! -- the user's check, beside the signer's own (`cargo xtask release
//! request`, the operator's, decision 0115). A release is the one layout
//! `docs/releases.md` names and the signer leaves (`atomos-ci`'s
//! `release::sign`):
//!
//! - **Every sum holds**: `SHA256SUMS` is a list in its one form
//!   (`atomos-release-record`'s, the signer's reader), it lists exactly the
//!   release's three artefacts -- its package, its bill and its guide, of
//!   one release's version -- and each is in the directory with that
//!   SHA-256.
//! - **The key is the project's, and signed both**: both public halves in
//!   the checkout's `docs/` are the ones `docs/releases.md` publishes, and
//!   each signed `SHA256SUMS` and `CHECKS.txt`. The Ed25519 half's
//!   signatures are verified, and a key in its file that
//!   `atomos-cryptography` cannot verify by is refused; of the ML-DSA-87
//!   half -- by its name, and no other -- the signatures' files must be
//!   there, and are **not verified here**: `atomos-cryptography` verifies
//!   ML-DSA-87 only within RFC 10073's composite, which the release key is
//!   to be made again as (Q-410, roadmap M2.12). Until then that half is
//!   checked with OpenSSL, as the guide shows a person and the signer's
//!   lane checks each answer. A release no half's signature verified is
//!   never one.
//! - **The gate's verdict is the signed one**: the release publishes its
//!   two builders' statements, each as the name its builder gives it,
//!   `provenance.<host>.json`, one the release VM's that names the stage-3
//!   run that tested it, one the rebuild's; `CHECKS.txt`, written again
//!   from them and the list by its one writer, is the signed file byte for
//!   byte -- so each statement is the one it names by its SHA-256 -- and
//!   the statements name the commit the bill does.
//! - **The bill and the guide are atomos's own of that package**: written
//!   again from the package, by the writer `release describe` wrote them
//!   with, at the commit and time the bill names, they are the published
//!   files byte for byte. A bill that is so names exactly the programs the
//!   package holds, each by the SHA-256 of its bytes there, and is the
//!   writer's, whose documents its tests hold to CycloneDX 1.7's own schema
//!   (decision 0119). Written again by the checkout's table, writer and
//!   key: a release is verified in a checkout of its own commit.

use std::path::Path;

use atomos_cryptography::key::PublicKey;
use atomos_release_record::checks::{self, CHECKS, SUMS, statement_name};
use atomos_release_record::statement::Statement;
use atomos_release_record::sums::Sums;

use super::describe::{self, Asked};
use super::{Error, guide, sha256};
use crate::site::release::Half;

/// The half of the release key whose signatures are not verified here, by
/// its name in `docs/releases.md` (Q-410, roadmap M2.12).
const UNCHECKED: &str = "ML-DSA-87";

/// What a release verified as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    /// Its version.
    pub(crate) version: String,
    /// The commit its bill and its statements name.
    pub(crate) commit: String,
    /// The halves whose signatures of `SHA256SUMS` and `CHECKS.txt`
    /// verified.
    pub(crate) held: Vec<&'static str>,
    /// The halves whose signatures are there and were not verified.
    pub(crate) unchecked: Vec<&'static str>,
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
    let sums = super::read(&sums_path)?;
    let listed = Sums::read(&sums).map_err(|why| {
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
    let halves = crate::site::release::halves(workspace)?;
    let checks = super::read(&directory.join(CHECKS))?;
    let (held, unchecked) = signatures(workspace, directory, SUMS, &sums, &halves)?;
    signatures(workspace, directory, CHECKS, &checks, &halves)?;

    // The bill's commit and time, which the statements and the bill and
    // the guide written again are held to.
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
    attested(directory, &listed, &checks, &commit)?;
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
        halves: &halves,
    });
    same(&guide_path, &super::read(&guide_path)?, written.as_bytes())?;
    Ok(Verified {
        version,
        commit,
        held,
        unchecked,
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

/// The signatures of the file `signed`, of bytes `bytes`, by each half of
/// `halves`, the release key `workspace` publishes, in `directory`: each
/// there, each half's but [`UNCHECKED`]'s verified. The halves whose
/// signature verified and those not verified, in the halves' order.
///
/// # Errors
///
/// A signature that is not there or does not verify, a key `atomos-cryptography`
/// cannot verify by, or no half's signature verified.
fn signatures(
    workspace: &Path,
    directory: &Path,
    signed: &str,
    bytes: &[u8],
    halves: &[Half],
) -> Result<(Vec<&'static str>, Vec<&'static str>), Error> {
    let (mut held, mut unchecked) = (Vec::new(), Vec::new());
    for half in halves {
        let path = directory.join(half.signature_of(signed));
        let signature = super::read(&path)?;
        if half.name == UNCHECKED {
            unchecked.push(half.name);
            continue;
        }
        let key = workspace.join("docs").join(half.file);
        let public = PublicKey::read_pem(&half.pem)
            .ok()
            .filter(|public| public.kind().is_some())
            .ok_or_else(|| Error::Malformed {
                path: key,
                why: format!(
                    "it is no public key atomos-cryptography verifies the release key's {} half's \
                     signatures by",
                    half.name
                ),
            })?;
        if !public.verify(bytes, &signature) {
            return Err(Error::Malformed {
                path,
                why: format!(
                    "it is no signature of {signed} by the release key's {} half",
                    half.name
                ),
            });
        }
        held.push(half.name);
    }
    if held.is_empty() {
        return Err(Error::Malformed {
            path: directory.join(signed),
            why: "no half of the release key's signatures of it was verified".to_owned(),
        });
    }
    Ok((held, unchecked))
}

/// The two statements `directory` publishes held to the signed `CHECKS.txt`
/// of bytes `checks` and the list `listed`: each the file its builder
/// names, one the release VM's and one the rebuild's, both of the commit
/// `commit`, and `CHECKS.txt` what its one writer writes of them.
fn attested(directory: &Path, listed: &Sums, checks: &[u8], commit: &str) -> Result<(), Error> {
    let refused = |path: &Path, why: String| Error::Malformed {
        path: path.to_owned(),
        why,
    };
    let names = crate::site::release::statements(directory);
    let mut statements = Vec::new();
    for name in &names {
        let path = directory.join(name);
        let bytes = super::read(&path)?;
        let statement = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| Statement::read(text).ok())
            .ok_or_else(|| {
                refused(
                    &path,
                    "it is no in-toto statement of SLSA provenance v1 as a builder writes one"
                        .to_owned(),
                )
            })?;
        if statement_name(&statement) != *name {
            return Err(refused(
                &path,
                format!(
                    "it is the statement of {}, which is published as {}",
                    statement.builder(),
                    statement_name(&statement)
                ),
            ));
        }
        if statement.commit() != commit {
            return Err(refused(
                &path,
                format!(
                    "it says {:?} was built, where the bill names the commit {commit}",
                    statement.commit()
                ),
            ));
        }
        statements.push((statement, sha256(&bytes)));
    }
    let tested: Vec<&(Statement, String)> = statements
        .iter()
        .filter(|(statement, _)| statement.tested_by().is_some())
        .collect();
    let rebuilt: Vec<&(Statement, String)> = statements
        .iter()
        .filter(|(statement, _)| statement.tested_by().is_none())
        .collect();
    let ([(tested, tested_sum)], [(rebuilt, rebuilt_sum)]) = (&tested[..], &rebuilt[..]) else {
        return Err(refused(
            directory,
            format!(
                "it publishes {} statements, provenance.<host>.json, {} of them a release VM's \
                 that names the stage-3 run that tested it: a release publishes two, one the \
                 release VM's and one the rebuild's",
                statements.len(),
                tested.len()
            ),
        ));
    };
    let written = checks::written(
        listed,
        (tested, tested_sum.as_str()),
        (rebuilt, rebuilt_sum.as_str()),
    );
    same(&directory.join(CHECKS), checks, written.as_bytes())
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
        let at = published
            .iter()
            .zip(written)
            .position(|(was, is)| was != is)
            .unwrap_or_else(|| published.len().min(written.len()));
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
    use std::path::Path;

    use atomos_cryptography::key::PrivateKey;

    use super::{UNCHECKED, named, same, signatures, verify};
    use crate::release::tests::{self as fixture, COMMIT, VERSION, published, signed, signed_at};
    use crate::release::{Error, bill, package_file};

    /// What `verify` says of the release in `directory`, for the release
    /// key of `checkout`.
    fn said(checkout: &Path, directory: &Path) -> String {
        match verify(checkout, directory) {
            Ok(verified) => format!("{verified:?}"),
            Err(error) => atomos_error::said(&error),
        }
    }

    /// Requirement: a release its build and its signer made verifies with
    /// the release key the checkout publishes -- every sum, the Ed25519
    /// half's signatures of `SHA256SUMS` and `CHECKS.txt`, the ML-DSA-87
    /// half's there and named as not verified, `CHECKS.txt` as its writer
    /// writes it of both statements, and its bill and guide atomos's own
    /// of its package (roadmap M0.345, the brief's addendum (2)).
    /// Technique: one release, laid out as `ci/release-package.sh`,
    /// `release build` and the signer leave it (`atomos-ci`'s
    /// `release::sign`, docs/releases.md). Oracle: the release's own
    /// version and commit, and RFC 8032's Ed25519 as OpenSSL verifies it.
    #[test]
    fn a_release_as_its_build_and_signer_leave_it_verifies() {
        let (checkout, key) = fixture::keyed();
        let directory = tempfile::tempdir().expect("a directory");
        published(directory.path(), checkout.path(), &key);
        let verified = verify(checkout.path(), directory.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(verified.version, VERSION);
        assert_eq!(verified.commit, COMMIT);
        assert_eq!(verified.held, ["Ed25519"]);
        assert_eq!(verified.unchecked, ["ML-DSA-87"]);
        assert_eq!(UNCHECKED, "ML-DSA-87");
    }

    /// A release as its build and its signer leave it, in a directory of
    /// its own, for the release key of `checkout`.
    fn released(checkout: &Path, key: &PrivateKey) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        published(directory.path(), checkout, key);
        directory
    }

    /// Requirement: whatever of a release is not what its build and its
    /// signer made is refused, naming the file and what does not hold.
    /// Technique: a breaker for each check of the package, the bill and the guide, each on a release that
    /// verified before it. Oracle: the refusal, written by hand.
    #[test]
    fn a_package_its_bill_or_its_guide_changed_is_refused_by_the_file() {
        let (checkout, key) = fixture::keyed();
        let checkout = checkout.path();
        let fresh = || released(checkout, &key);
        let package = package_file(VERSION);
        let bill = bill(VERSION);
        // A file that is not the one the list names.
        let directory = fresh();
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
        let directory = fresh();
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

        // A bill that names another commit, or none.
        let directory = fresh();
        let path = directory.path().join(&bill);
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.replace(COMMIT, &"f".repeat(40))).expect("written");
        signed_at(directory.path(), &key, &"f".repeat(40));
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

    /// Requirement: a release is one only where the release key signed
    /// both its list and the gate's verdict, `CHECKS.txt` (D-20261224-0010):
    /// a signature missing or not the key's is refused, by its file.
    /// Technique: a breaker for each, on a release that verified before
    /// it: the list's signature forged; `CHECKS.txt` unsigned; `CHECKS.txt`
    /// forged under its old signature; `CHECKS.txt` signed by another key.
    /// Oracle: the refusal, written by hand.
    #[test]
    fn a_list_or_a_verdict_the_key_did_not_sign_is_refused_by_the_signature() {
        let (checkout, key) = fixture::keyed();
        let checkout = checkout.path();
        let fresh = || released(checkout, &key);
        let directory = fresh();
        std::fs::write(directory.path().join("SHA256SUMS.ed25519.sig"), [0u8; 64])
            .expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.ends_with("it is no signature of SHA256SUMS by the release key's Ed25519 half"),
            "{refused}"
        );
        let directory = fresh();
        std::fs::remove_file(directory.path().join("SHA256SUMS.mldsa87.sig")).expect("removed");
        let error = verify(checkout, directory.path()).expect_err("unsigned");
        assert!(
            matches!(&error, Error::File { path, doing: "read", .. }
                if path.ends_with("SHA256SUMS.mldsa87.sig")),
            "{}",
            atomos_error::said(&error)
        );

        // The verdict unsigned, by either half.
        for half in ["ed25519", "mldsa87"] {
            let directory = fresh();
            let signature = format!("CHECKS.txt.{half}.sig");
            std::fs::remove_file(directory.path().join(&signature)).expect("removed");
            let error = verify(checkout, directory.path()).expect_err("unsigned");
            assert!(
                matches!(&error, Error::File { path, doing: "read", .. }
                    if path.ends_with(&signature)),
                "{}",
                atomos_error::said(&error)
            );
        }

        // The verdict forged under the signature of the true one.
        let directory = fresh();
        let path = directory.path().join("CHECKS.txt");
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.replace("stage-3 run", "stage-3 runs")).expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.ends_with("it is no signature of CHECKS.txt by the release key's Ed25519 half"),
            "{refused}"
        );

        // The verdict signed by a key that is not the release key's.
        let directory = fresh();
        let other = PrivateKey::generate(atomos_cryptography::key::Kind::Ed25519).expect("a key");
        let text = std::fs::read(directory.path().join("CHECKS.txt")).expect("read");
        std::fs::write(
            directory.path().join("CHECKS.txt.ed25519.sig"),
            other.sign(&text).expect("signed"),
        )
        .expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.ends_with("it is no signature of CHECKS.txt by the release key's Ed25519 half"),
            "{refused}"
        );
    }

    /// Requirement: the statements a release publishes are the ones its
    /// signed `CHECKS.txt` names, each the file its builder names, one the
    /// release VM's and one the rebuild's, both of the bill's commit
    /// (docs/releases.md, "Checking a release", step 3). Technique: a
    /// breaker for each, on a release that verified before it: a statement
    /// missing; the two swapped between their names; one changed; one that
    /// is no statement; both naming another commit, signed anew. Oracle:
    /// the refusal, written by hand.
    #[test]
    fn statements_missing_swapped_or_changed_are_refused_by_the_file() {
        let (checkout, key) = fixture::keyed();
        let checkout = checkout.path();
        let fresh = || released(checkout, &key);
        let (tested, rebuilt) = ("provenance.atomos-build4.json", "provenance.router.json");

        let directory = fresh();
        std::fs::remove_file(directory.path().join(rebuilt)).expect("removed");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains("it publishes 1 statements, provenance.<host>.json, 1 of them"),
            "{refused}"
        );

        let directory = fresh();
        let (one, two) = (
            directory.path().join(tested),
            directory.path().join(rebuilt),
        );
        let (first, second) = (
            std::fs::read(&one).expect("read"),
            std::fs::read(&two).expect("read"),
        );
        std::fs::write(&one, &second).expect("written");
        std::fs::write(&two, &first).expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains(tested)
                && refused.ends_with(
                    "it is the statement of urn:atomos:builder:router, which is published as \
                     provenance.router.json"
                ),
            "{refused}"
        );

        let directory = fresh();
        let path = directory.path().join(rebuilt);
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.replace("\"changed\"", "\"reference\"")).expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains("CHECKS.txt") && refused.contains("it is not what atomos writes"),
            "{refused}"
        );
        std::fs::write(&path, "{}").expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains(rebuilt)
                && refused.ends_with(
                    "it is no in-toto statement of SLSA provenance v1 as a builder writes one"
                ),
            "{refused}"
        );

        let directory = fresh();
        signed_at(directory.path(), &key, &"f".repeat(40));
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains(tested)
                && refused.ends_with(&format!(
                    "it says \"{}\" was built, where the bill names the commit {COMMIT}",
                    "f".repeat(40)
                )),
            "{refused}"
        );
    }

    /// Requirement: `SHA256SUMS` is a list in its one form that lists
    /// exactly a release's three artefacts, each there with its sum.
    /// Technique: a breaker for each, on a release that verified before
    /// it: an artefact gone; the guide not listed; two bills; a bill of no
    /// release's version; a file more; a list out of its form. Oracle: the
    /// refusal, written by hand.
    #[test]
    fn a_list_that_lists_otherwise_is_refused_by_what_it_lists() {
        let (checkout, key) = fixture::keyed();
        let checkout = checkout.path();
        let fresh = || released(checkout, &key);
        let bill = bill(VERSION);
        let directory = fresh();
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

        let directory = fresh();
        std::fs::write(directory.path().join("atomos-0.1.0.cdx.json"), "{}").expect("written");
        signed(directory.path(), &key);
        assert!(
            said(checkout, directory.path())
                .ends_with("it lists 2 bills of materials, atomos-<version>.cdx.json, not one")
        );
        let directory = fresh();
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&directory.path().join(&bill)),
            atomos_syscall_process::replacement::Name::path(
                &directory.path().join("atomos-0.1.cdx.json"),
            ),
            atomos_syscall_process::replacement::Existing::Refused,
        )
        .expect("renamed");
        signed(directory.path(), &key);
        assert!(
            said(checkout, directory.path())
                .contains("it lists the bill of \"0.1\", which is no release's version"),
        );
        let directory = fresh();
        std::fs::write(directory.path().join("README"), "more").expect("written");
        signed(directory.path(), &key);
        assert!(
            said(checkout, directory.path()).contains("; it lists INSTALL.txt, README, "),
            "{}",
            said(checkout, directory.path())
        );

        // A list out of its one form: upper-case digits, which sha256sum
        // never writes and the signer's reader refuses.
        let directory = fresh();
        let path = directory.path().join("SHA256SUMS");
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.to_ascii_uppercase()).expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains("it is not a list of sums as sha256sum writes one, sorted by name"),
            "{refused}"
        );
    }

    /// Requirement: the release key is the project's, each half a key the
    /// release's signatures are verified by, and a release no half's
    /// signature verified is refused -- whatever the halves' kinds become
    /// (Q-410). Technique: a breaker for each, on a release that verified
    /// before it: a published half that is no key; an Ed25519 half's file
    /// holding a key `atomos-cryptography` cannot verify by alone (the
    /// ML-DSA-87 one), its fingerprint published; the halves without the
    /// Ed25519 one. Oracle: the refusal, written by hand.
    #[test]
    fn a_key_no_signature_is_verified_by_is_refused_by_its_file() {
        let (checkout, key) = fixture::keyed();
        let checkout = checkout.path();
        let directory = released(checkout, &key);
        let docs = checkout.join("docs");
        let page = std::fs::read_to_string(docs.join("releases.md")).expect("read");
        let ed25519 = page
            .lines()
            .find_map(|line| line.strip_prefix("| Ed25519 | `")?.strip_suffix("` |"))
            .expect("the Ed25519 row")
            .to_owned();

        // A key no reader reads: three bytes of nought, in PEM.
        let none = hex::encode(atomos_cryptography::digest::sha256(&[0, 0, 0]));
        std::fs::write(docs.join("releases.md"), page.replace(&ed25519, &none)).expect("written");
        std::fs::write(
            docs.join("release-key-ed25519.pem"),
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        )
        .expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.contains("release-key-ed25519.pem")
                && refused.ends_with(
                    "it is no public key atomos-cryptography verifies the release key's Ed25519 \
                     half's signatures by"
                ),
            "{refused}"
        );

        // A key of a kind atomos-cryptography verifies no signature by on
        // its own, in the Ed25519 half's place.
        let ml_dsa = std::fs::read(docs.join("release-key-mldsa87.pem")).expect("read");
        let fingerprint = page
            .lines()
            .find_map(|line| line.strip_prefix("| ML-DSA-87 | `")?.strip_suffix("` |"))
            .expect("the ML-DSA-87 row")
            .to_owned();
        std::fs::write(docs.join("release-key-ed25519.pem"), &ml_dsa).expect("written");
        std::fs::write(
            docs.join("releases.md"),
            page.replace(&ed25519, &fingerprint),
        )
        .expect("written");
        let refused = said(checkout, directory.path());
        assert!(
            refused.ends_with(
                "it is no public key atomos-cryptography verifies the release key's Ed25519 \
                 half's signatures by"
            ),
            "{refused}"
        );

        // No half whose signature is verified.
        let (checkout, key) = fixture::keyed();
        let directory = released(checkout.path(), &key);
        let halves: Vec<_> = crate::site::release::halves(checkout.path())
            .expect("the key")
            .into_iter()
            .filter(|half| half.name == UNCHECKED)
            .collect();
        let error = signatures(
            checkout.path(),
            directory.path(),
            "SHA256SUMS",
            b"",
            &halves,
        )
        .expect_err("none verified");
        assert!(
            atomos_error::said(&error)
                .ends_with("no half of the release key's signatures of it was verified"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Requirement: a file atomos would write otherwise is refused naming
    /// where it differs -- its first line apart, or its first byte where
    /// the lines are alike. Technique: one pair of each, and one alike.
    /// Oracle: the line and the byte counted by hand.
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

    /// Requirement: a release is described again at the commit and the
    /// time its bill names, and a bill that names either otherwise than
    /// the writer does names neither. Technique: a bill of the two, and
    /// each step of the path to either broken in turn. Oracle: CycloneDX
    /// 1.7's `metadata.component.properties` and `metadata.timestamp`, and
    /// the commit's property name, written by hand.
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
