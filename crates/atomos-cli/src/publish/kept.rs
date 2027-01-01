// SPDX-License-Identifier: Apache-2.0

//! The publications the project keeps of its own (decision 0098), read as a
//! machine reads what it is handed (REQ-SIGN-219): each held to the
//! project's owners by every key its file names for them
//! ([`crate::admin::signers`]), whatever the day, and only then read by the
//! one reader of a manifest's lines (`atomos_update::manifest::read`), so
//! that no line nobody the project vouches for signed is parsed -- by
//! `atomos publish`, `atomos approve` or `atomos brake show`. A publication
//! whose signatures do not hold is refused as [`unvouched`], by the check
//! that refused, so that each command can say it its own way.

use std::path::{Path, PathBuf};

use atomos_error::{Context as _, Error};
use atomos_update::manifest::Manifest;
use atomos_update::verifier::Verifier as _;
use atomos_vault::administrator::Administrator;

/// A publication the project keeps: its manifest's bytes, what they say,
/// and the owner whose signature held over them.
#[derive(Debug)]
pub(crate) struct Publication {
    /// The manifest's bytes, as kept.
    pub(crate) bytes: Vec<u8>,
    /// What they say.
    pub(crate) manifest: Manifest,
    /// The owner who signed them, by name.
    pub(crate) signer: String,
}

/// The manifest `file` of the machine directory `directory`, read as
/// [`opened`] reads it: none where it is not there.
///
/// # Errors
///
/// One that cannot be read, and what [`opened`] refuses.
pub(crate) fn manifest_in(
    directory: &Path,
    file: &str,
    signers: &[Administrator],
) -> Result<Option<Publication>, Error> {
    let at = directory.join(file);
    match std::fs::read(&at) {
        Ok(bytes) => opened(&at, bytes, signers).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", at.display())),
    }
}

/// What a publication kept is refused with where its signatures read and do
/// not hold -- signed by no owner, or not over what it holds -- said with
/// the check that refused beneath it: [`unvouched`] tells it apart from
/// every other refusal.
#[derive(Debug)]
struct Unvouched(PathBuf);

impl std::fmt::Display for Unvouched {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} is signed by no owner of the project by any key its file names for them, or not \
             over what it holds: nothing of it is read",
            self.0.display()
        )
    }
}

/// Whether `error` refused a publication kept because its signatures do not
/// hold ([`Unvouched`]), rather than because it could not be read or does
/// not read.
pub(crate) fn unvouched(error: &Error) -> bool {
    error.downcast_ref::<Unvouched>().is_some()
}

/// The publication whose manifest's bytes, read from `at`, are `bytes`:
/// held to `signers` -- the project's owners by every key its file names
/// for them ([`crate::admin::signers`]) -- whatever the day, and only then
/// read, as a machine reads what it is handed (REQ-SIGN-219).
///
/// # Errors
///
/// Signatures that do not read; signatures signed by none of `signers` or
/// not over the lines ([`unvouched`]) -- said by the check that refused,
/// never by a line nobody signed -- and lines that do not read as a
/// manifest.
pub(crate) fn opened(
    at: &Path,
    bytes: Vec<u8>,
    signers: &[Administrator],
) -> Result<Publication, Error> {
    let unread = || format!("{} does not read", at.display());
    let apart = atomos_update::manifest::separated(&bytes).with_context(unread)?;
    let verifier = atomos_update::verifier::Ed25519 {
        administrators: signers,
    };
    let vouched = verifier
        .authenticated(&apart)
        .map_err(|refusal| Error::new(refusal).context(Unvouched(at.to_owned())))?;
    let read = atomos_update::manifest::read(&vouched).with_context(unread)?;
    Ok(Publication {
        manifest: read.manifest().clone(),
        signer: read.signer().name.clone(),
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::manifest_in;
    use crate::brake::tests::{administrator, manifest};
    use crate::publish::store::MANIFEST;

    /// Verifies: REQ-SIGN-219. Technique: partition, fault-injection. Oracle: specification.
    /// A publication the project keeps is held to its owners, whatever the day,
    /// before a line of it is read: one an owner signed reads, with its signer;
    /// one signed by another, or changed after it was signed, is refused by the
    /// check that refused, and so are lines signed that do not read.
    #[test]
    fn a_kept_publication_is_held_to_the_owners_before_a_line_of_it_is_read() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-kept-")
            .tempdir()
            .expect("a directory");
        let gw = temporary.path().join("gw");
        std::fs::create_dir_all(&gw).expect("a directory");
        let key = PrivateKey::generate().expect("a key");
        // Their key past its days: what it signed is still its signature.
        let ada = Administrator {
            key: key.public().expect("public"),
            created: "2025-12-01".parse().expect("a day"),
            expires: "2026-12-01".parse().expect("a day"),
            ..administrator("ada")
        };
        let published = manifest("20261202t0000z", std::slice::from_ref(&ada));
        let written = published.signed(&key).expect("signed");
        std::fs::write(gw.join(MANIFEST), &written).expect("written");
        let kept = manifest_in(&gw, MANIFEST, std::slice::from_ref(&ada))
            .expect("read")
            .expect("kept");
        assert_eq!(kept.manifest, published);
        assert_eq!(kept.signer, "ada");
        assert_eq!(kept.bytes, written.as_bytes());
        // Signed by no owner: refused as the verifier says it, the
        // publication's place first.
        let unvouched = format!(
            "{} is signed by no owner of the project by any key its file names for them, or not \
             over what it holds: nothing of it is read",
            gw.join(MANIFEST).display()
        );
        let refused = manifest_in(&gw, MANIFEST, &[administrator("anna")]).expect_err("anna's");
        assert!(super::unvouched(&refused));
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "{unvouched}: the manifest is not signed by an administrator of the project, and \
                 nothing is written: it is signed with the key {}, which no administrator of the \
                 project holds",
                key.public().expect("public").fingerprint()
            )
        );
        // A line changed after it was signed: refused as tampered, by the
        // signature's check alone.
        let changed = written.replacen("20261202t0000z", "20261203t0000z", 1);
        std::fs::write(gw.join(MANIFEST), &changed).expect("written");
        let refused = manifest_in(&gw, MANIFEST, std::slice::from_ref(&ada)).expect_err("changed");
        assert!(super::unvouched(&refused));
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with(&format!(
                "{unvouched}: the manifest's signature does not hold, and nothing is written: "
            )),
            "{said}"
        );
        // Lines an owner signed that do not read: read only then, and
        // refused there.
        let statement = "atomos-statement\nnamespace atomos-update/manifest\nproject Office\n";
        let signature = atomos_vault::administrator::Signature::made(
            &key,
            atomos_update::manifest::NAMESPACE,
            statement.as_bytes(),
        )
        .expect("signed");
        let unread = format!(
            "{statement}{}",
            atomos_vault::administrator::Schemed::Ed25519(signature)
        );
        std::fs::write(gw.join(MANIFEST), unread).expect("written");
        let refused = manifest_in(&gw, MANIFEST, std::slice::from_ref(&ada)).expect_err("unread");
        assert!(!super::unvouched(&refused));
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "{} does not read: line 3 of the manifest is not the project's name, `project \
                 <name>`",
                gw.join(MANIFEST).display()
            )
        );
    }
}
