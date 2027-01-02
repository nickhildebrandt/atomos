// SPDX-License-Identifier: Apache-2.0

//! The one verification of a release of the base line ([decision 0024]'s
//! amendment of 2026-12-23, roadmap M24.2): a file fetched for a recipe's
//! [`Source`], held to its pin -- SHA-256 and size, or for a branch's
//! commit the content it holds ([`crate::content`]: the git tree and
//! atomos's canonical SHA-256, read before anything else of it) -- and to
//! its project's word in the one way the recipe names, on the engine's own
//! OpenPGP reader ([`crate::openpgp`]). Whoever fetched it asks here: the
//! build facility, the watch of new releases (M24.9), the security
//! supplier's intake, the bump of a pin (M24.12).
//!
//! - A **detached signature** is checked over the file, or over every
//!   stream of it decompressed where the project signs the uncompressed tar
//!   -- decompressed once, as it is read, each byte fed to the check and
//!   none held (roadmap M4.158, measurement 0375).
//! - A **clear-signed list of checksums** must name the file's SHA-256
//!   beside its name ([`listed`], which needs no release).
//! - A **signed tag**'s object must be the one pinned, name the pinned
//!   commit and the recipe's tag, and carry a signature that holds over its
//!   payload.
//!
//! - A **forge's archive of a tag** whose source names the tag's commit
//!   or its date is held to each it names: the commit its pax global header
//!   carries (`comment`, what `git get-tar-commit-id` reads) and every
//!   member's time, which `git archive` gives the commit's -- so that a
//!   bump of the pin that leaves either behind is refused, whatever the
//!   project's word. What the archive says is trusted only once the
//!   project's word holds over it: where that word is a signature over the
//!   archive decompressed, the one pass that feeds the check reads the
//!   archive's members too, and what they say is judged after the verdict,
//!   never before; where it is any other, the archive is read after the
//!   verdict.
//!
//! A key is trusted at its pin alone, the SHA-256 of its key packet, and
//! only from a file that holds that key and no other ([`Keyring::pinned`]);
//! a signing subkey it bound validly signs as well -- OpenSSL, expat and
//! pcre2 sign with one.
//!
//! **A key's end.** A release atomos has pinned -- its recipe holds its
//! hash -- is verified ([`verify`]) with its key's life judged at the moment
//! its signature says it was made ([`Keyring::when_signed`]), so that it
//! stays checkable when its project's key has ended since; a revocation
//! still ends the key at once (the corelibs ruling of 2026-12-24, item 10:
//! "an expired key's older release stays checkable by its pin"). A release
//! being pinned -- found by the watch (M24.9), taken by the bump of a pin
//! (M24.12) -- is admitted ([`admit`]) with its key's life judged at the
//! moment of the check: the moment a signature says it was made is the
//! signer's to write, so a key ended since, its secret no longer guarded,
//! could date a new release before its end. A subkey, or a key trusted
//! unpinned, that has ended admits nothing: what ends with it is its
//! project's next release. A pinned primary is the exception: it signs on
//! its pin alone (Q-283), whatever its own self-signatures say, its expiry
//! among them, so its end is named, not enforced -- past it, a release it
//! signs is still admitted. Whether admission should hold a pinned primary
//! to its end is a question of its own (the coordinator's ruling of
//! 2026-12-25 on corelibs2's review, item 1). [`Verified::ending`] says
//! when the key that signed a release stops signing -- a pinned primary
//! when its own self-signature says it ends -- where that is within
//! [`NOTICE`], for the watch to name, so that the project's renewed
//! certificate is carried before its next release is refused, or its pin
//! replaced. A renewed certificate is carried
//! whole, with the self-signatures that held when the releases already
//! pinned were signed, as `gpg --export` gives it: a minimal one would
//! leave those releases without a binding that held when they were made.
//!
//! The moment a recipe or a finished release ([`atomos_recipe::finished`])
//! says its release was `released` -- every program of a recipe's build's
//! `SOURCE_DATE_EPOCH` (Q-277 as amended by decision 0300) --
//! is held to its project's signature here too, in every signed kind
//! alike: it is the moment the detached signature, the list of checksums or
//! the signed tag says it was made, to the second, so that a recipe dated
//! otherwise than its release, older above all, is refused. Where the
//! evidence carries several signatures that hold, the recipe names which
//! one's moment is its release's. An unsigned source has no signed moment:
//! its recipe cites, as `announced`, where its project announces the
//! release, and that moment is cited, not verified.
//!
//! [decision 0024]: ../../../docs/decisions/0024-a-verifier-of-our-own.md

use std::io::{self, Read, Write};
use std::time::{Duration, SystemTime};

use atomos_archive::tar::Kind;
use atomos_archive_decoder::{Bounds, Decoder, Encoding, PRESET_MEMORY};
use atomos_archive_read::tar::Reader;
use atomos_recipe::source::{Authentication, Pin, Signed, Source, Tag};
use atomos_recipe::value::{GitObject, Moment, Sha256};

use crate::content;
use crate::openpgp::{DetachedVerifier, Keyring, verify as verify_cleartext, verify_detached};

/// The largest release decompressed for a signature over its uncompressed
/// bytes: kernel.org's linux tarball is about 1.5 GiB uncompressed.
const LARGEST_DECOMPRESSED: u64 = 4 << 30;

/// Where a tag object's signature begins.
const SIGNATURE: &[u8] = b"-----BEGIN PGP SIGNATURE-----";

/// The largest list of checksums or tag object read: a few lines.
const LARGEST_EVIDENCE: usize = 64 << 10;

/// What a source is verified with besides its file: the evidence its kind
/// asks for -- the signature, the list of checksums or the tag object --
/// and the key's file, as carried.
#[derive(Debug, Clone, Copy, Default)]
pub struct Evidence<'a> {
    /// The signature, the list or the tag object; none for an unsigned
    /// source.
    pub evidence: Option<&'a [u8]>,
    /// The key's file, as its project publishes it -- an OpenPGP
    /// certificate, public; none for an unsigned source.
    pub certificate: Option<&'a [u8]>,
}

/// How long before the key that signed a release stops signing the watch
/// names it ([`Verified::ending`]): sixty days (the corelibs ruling of
/// 2026-12-24, item 10) -- two months for a project's renewed certificate
/// to be carried.
pub const NOTICE: Duration = Duration::from_hours(60 * 24);

/// A release held to its pin and to its project's word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// How: the authentication's kind.
    pub kind: &'static str,
    /// The fingerprints of the keys whose signatures held, upper-case hex;
    /// none for an unsigned source.
    pub signers: Vec<String>,
    /// When each signer's key stops signing, in seconds since 1970, in the
    /// order of `signers`: none for a key that does not end
    /// ([`crate::openpgp::Held::ends`]).
    pub ends: Vec<Option<u64>>,
}

impl Verified {
    /// When the keys that signed the release stop signing, where that is
    /// within [`NOTICE`] of `now` or already past: the last of their ends,
    /// as a release signed by any of them is taken. None where one of them
    /// does not end, where the last ends later, and for an unsigned source,
    /// which has no key to end.
    #[must_use]
    pub fn ending(&self, now: SystemTime) -> Option<SystemTime> {
        let last = self
            .ends
            .iter()
            .copied()
            .collect::<Option<Vec<u64>>>()?
            .into_iter()
            .max()?;
        let ends = SystemTime::UNIX_EPOCH + Duration::from_secs(last);
        (ends <= now + NOTICE).then_some(ends)
    }
}

/// Why a release is not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unverified {
    /// The file is not the one pinned.
    #[error(
        "{url} is {size} bytes with the SHA-256 {found}, and the recipe pins {pinned_size} bytes with {pinned}"
    )]
    NotPinned {
        /// The release's address.
        url: String,
        /// Its size found.
        size: usize,
        /// Its SHA-256 found.
        found: String,
        /// The size pinned.
        pinned_size: u64,
        /// The SHA-256 pinned.
        pinned: String,
    },
    /// What the file holds is not the content pinned: a branch's commit.
    #[error(
        "{url} holds the tree {tree} with the content SHA-256 {sha256}, and the recipe pins the \
         tree {pinned_tree} with {pinned}"
    )]
    ContentNotPinned {
        /// The release's address.
        url: String,
        /// The git tree found.
        tree: String,
        /// The content's SHA-256 found.
        sha256: String,
        /// The git tree pinned.
        pinned_tree: String,
        /// The content's SHA-256 pinned.
        pinned: String,
    },
    /// The evidence its kind asks for, or the key, is missing.
    #[error("{url}: the {kind} its project publishes is missing")]
    Missing {
        /// The release's address.
        url: String,
        /// What is missing.
        kind: &'static str,
    },
    /// The key carried is not the one pinned, alone.
    #[error("{key} is not the key whose SHA-256 is {pin}, which atomos pins: {why}")]
    Key {
        /// The key, as its carrier names it: `the key openssl.asc`.
        key: String,
        /// The pin.
        pin: String,
        /// What its file holds instead, every cause said.
        why: String,
    },
    /// The project's signature does not hold.
    #[error("{url}: {why}")]
    Signature {
        /// The release's address.
        url: String,
        /// Why, as the verifier says it.
        why: String,
    },
    /// The evidence holds and does not say what the recipe or finished
    /// release says.
    #[error("{url}: {why}")]
    Disagrees {
        /// The release's address.
        url: String,
        /// What it says instead.
        why: String,
    },
}

/// `file`, fetched for `source`, a release atomos has pinned, held to its pin
/// and to its project's word with `evidence`, as of `now`: the one verification
/// of a pinned release, whoever fetched it. The build facility asks it of every
/// release it fetches -- a finished release's and OpenZFS's
/// ([`crate::facility::source`]), a recipe's ([`crate::facility::releases`]) --
/// after [`listed`], for a release of the checksums kind, before it is fetched.
/// For a tag, `tag` is the recipe's tag, which the tag object must name;
/// `released` is the moment the recipe or finished release says the release was
/// signed at, which the project's signature must say -- none for a release
/// beside a recipe's own, whose moment no recipe says and whose
/// `SOURCE_DATE_EPOCH` is its recipe's. The key that made it is judged at that
/// moment, its revocations at `now`.
///
/// # Errors
///
/// [`Unverified`], saying which part does not hold.
pub fn verify(
    source: &Source,
    tagged: (&str, Option<&Moment>),
    file: &[u8],
    evidence: Evidence<'_>,
    now: SystemTime,
) -> Result<Verified, Unverified> {
    verified(source, tagged, file, evidence, (now, Judged::Pinned))
}

/// `file`, fetched for `source`, a release being pinned, verified as
/// [`verify`] verifies a pinned one, but for the key that made it, whose
/// life is judged at `now` itself -- a pinned primary's excepted, which
/// signs on its pin alone (Q-283), its end named in [`Verified::ends`] and
/// not enforced: what the watch (M24.9), the security supplier's intake and
/// the bump of a pin (M24.12) are to take a new release by. Nothing asks it
/// outside the tests yet.
///
/// # Errors
///
/// [`Unverified`], saying which part does not hold.
pub fn admit(
    source: &Source,
    tagged: (&str, &Moment),
    file: &[u8],
    evidence: Evidence<'_>,
    now: SystemTime,
) -> Result<Verified, Unverified> {
    let (tag, released) = tagged;
    verified(
        source,
        (tag, Some(released)),
        file,
        evidence,
        (now, Judged::Admitted),
    )
}

/// When the key that signed a release is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judged {
    /// A release atomos has pinned: at the moment it was signed
    /// ([`Keyring::when_signed`]).
    Pinned,
    /// A release being pinned: at the moment of the check.
    Admitted,
}

/// [`verify`] and [`admit`], the key judged as `judged` says.
fn verified(
    source: &Source,
    (tag, released): (&str, Option<&Moment>),
    file: &[u8],
    evidence: Evidence<'_>,
    (now, judged): (SystemTime, Judged),
) -> Result<Verified, Unverified> {
    let url = source.url.to_string();
    let found = Sha256::of(file);
    match &source.pin {
        Pin::File { sha256, size } => {
            if found != *sha256 || u64::try_from(file.len()).ok() != Some(*size) {
                return Err(Unverified::NotPinned {
                    url,
                    size: file.len(),
                    found: found.to_string(),
                    pinned_size: *size,
                    pinned: sha256.to_string(),
                });
            }
        }
        Pin::Content(pinned) => {
            let held = content::content(file).map_err(|error| Unverified::Disagrees {
                url: url.clone(),
                why: format!("its content does not read: {}", atomos_error::said(&error)),
            })?;
            if held.tree != *pinned.tree.bytes() || held.sha256 != *pinned.sha256.bytes() {
                return Err(Unverified::ContentNotPinned {
                    url,
                    tree: atomos_hexadecimal::encode(held.tree),
                    sha256: atomos_hexadecimal::encode(held.sha256),
                    pinned_tree: pinned.tree.to_string(),
                    pinned: pinned.sha256.to_string(),
                });
            }
        }
    }
    let kind = source.authentication.kind();
    let Some(key) = source.authentication.key() else {
        // Unsigned: the pin is the whole of its word, and what the archive
        // says is held to the source at once.
        archived(source, file, &url)?;
        return Ok(Verified {
            kind,
            signers: Vec::new(),
            ends: Vec::new(),
        });
    };
    let missing = |what| Unverified::Missing {
        url: url.clone(),
        kind: what,
    };
    let carried = evidence.certificate.ok_or_else(|| missing("key"))?;
    let said = evidence.evidence.ok_or_else(|| missing(kind))?;
    let named = format!("the key {}", key.file);
    let pin = key.sha256.to_string();
    if let Authentication::Checksums { url: list, .. } = &source.authentication {
        let name = source.url.file();
        let list = list.to_string();
        let listing = listing(
            &list,
            (&named, carried, &pin),
            said,
            (&found.to_string(), name),
            (now, judged),
        )?;
        if let Some(released) = released {
            dated(&list, released, &listing.moments)?;
        }
        archived(source, file, &url)?;
        return Ok(Verified {
            kind,
            signers: listing.signers,
            ends: listing.ends,
        });
    }
    let keyring = keyring(&named, &pin, carried, judged)?;
    let refused = |error: crate::openpgp::Error| Unverified::Signature {
        url: url.clone(),
        why: atomos_error::said(&error),
    };
    // What is left has a key and a release: a tag, or a detached signature
    // over the file or over it decompressed -- `Unsigned` has no key, and
    // `Checksums` was answered above without the release.
    let held = if let Authentication::Tag(pinned) = &source.authentication {
        let held =
            tagged(pinned, tag, bounded(said, &url)?, &keyring, now).map_err(|why| match why {
                TagRefusal::Signature(error) => refused(error),
                TagRefusal::Says(why) => Unverified::Disagrees {
                    url: url.clone(),
                    why,
                },
            })?;
        archived(source, file, &url)?;
        held
    } else {
        detached(source, (file, &url), said, &keyring, now)?
    };
    if let Some(released) = released {
        dated(&url, released, &held.moments)?;
    }
    Ok(Verified {
        kind,
        signers: held.signers,
        ends: held.ends,
    })
}

/// `file`, fetched from `url` for `source`, held to the detached signature
/// `said` by a key of `keyring` as of `now`, over the file or over it
/// decompressed as the source says, and then to the commit and the date the
/// source names. Signed decompressed, it is one pass: the file decompressed
/// as it is read, every byte fed to the check as it comes and none held,
/// the archive's members read from the same bytes where the source names a
/// commit or a date; what the archive says is judged only once the
/// signature holds.
fn detached(
    source: &Source,
    (file, url): (&[u8], &str),
    said: &[u8],
    keyring: &Keyring,
    now: SystemTime,
) -> Result<crate::openpgp::Held, Unverified> {
    let refused = |error: crate::openpgp::Error| Unverified::Signature {
        url: url.to_owned(),
        why: atomos_error::said(&error),
    };
    let Authentication::Signature {
        over: Signed::Decompressed,
        ..
    } = &source.authentication
    else {
        let held = verify_detached(keyring, file, said, now).map_err(refused)?;
        archived(source, file, url)?;
        return Ok(held);
    };
    let mut verifier = DetachedVerifier::new(keyring, said, now).map_err(refused)?;
    let archive = decompressed_through(file, url, LARGEST_DECOMPRESSED, &mut verifier, |stream| {
        naming(source).map(|source| members(stream, source))
    })?;
    let held = verifier.finish().map_err(refused)?;
    if let Some(archive) = archive {
        agrees(source, archive, url)?;
    }
    Ok(held)
}

/// `list`, a clear-signed list of checksums fetched from `list_url`, held
/// to the key `key` carries and pins -- `(what it is named, its file, its
/// pin)` -- as of `now`: signed by that key, and naming `sha256` for the
/// file `name`. The checksums kind's check that needs no release: the build
/// facility asks it before it fetches a pinned one, so that a list that
/// does not hold costs no download; [`verify`] asks it after, and holds a
/// recipe's `released` to the list's signature there. The key is judged as
/// [`verify`] judges it.
/// Returns the fingerprints of the keys whose signatures held.
///
/// # Errors
///
/// [`Unverified`]: a key that is not the one pinned, a signature that does
/// not hold, or a list that does not name the release.
pub fn listed(
    list_url: &str,
    key: (&str, &[u8], &str),
    list: &[u8],
    named: (&str, &str),
    now: SystemTime,
) -> Result<Vec<String>, Unverified> {
    listing(list_url, key, list, named, (now, Judged::Pinned)).map(|verified| verified.signers)
}

/// Whether `description`, a second holder's clear-signed description of
/// its copy of a source -- a Debian source package's `.dsc`, fetched from
/// `url` -- is signed by `key`, carried and pinned as `(name, file, pin)`,
/// as of `now`, and names `sha256` for the archive `name` in its
/// `Checksums-Sha256` field, as `dpkg-source` writes it: the digest, the
/// size and the name, each line indented by a space. The key is judged as
/// [`verify`] judges a pinned release's.
/// Returns the fingerprints of the keys whose signatures held.
///
/// # Errors
///
/// [`Unverified`]: a key that is not the one pinned, a signature that does
/// not hold, or a description that does not name the archive so.
pub fn described(
    url: &str,
    key: (&str, &[u8], &str),
    description: &[u8],
    (sha256, name): (&str, &str),
    now: SystemTime,
) -> Result<Vec<String>, Unverified> {
    let (key, carried, pin) = key;
    let keyring = keyring(key, pin, carried, Judged::Pinned)?;
    let verified =
        verify_cleartext(&keyring, bounded(description, url)?, now).map_err(|error| {
            Unverified::Signature {
                url: format!("{url}, the holder's signed description"),
                why: atomos_error::said(&error),
            }
        })?;
    if !checksummed(&verified.text, sha256, name) {
        return Err(Unverified::Disagrees {
            url: url.to_owned(),
            why: format!(
                "signed by {}, its Checksums-Sha256 do not name {sha256} for {name}",
                verified.signers.join(", ")
            ),
        });
    }
    Ok(verified.signers)
}

/// Whether a source package's description names `sha256` for `name` in
/// its `Checksums-Sha256` field: a line of the field's own, after it and
/// before the next field, of the digest, the size in decimal and the name
/// (Debian Policy 5.6.24).
fn checksummed(description: &str, sha256: &str, name: &str) -> bool {
    description
        .lines()
        .skip_while(|line| *line != "Checksums-Sha256:")
        .skip(1)
        .take_while(|line| line.starts_with(' '))
        .any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            matches!(
                fields[..],
                [digest, size, file]
                    if digest == sha256
                        && file == name
                        && !size.is_empty()
                        && size.bytes().all(|byte| byte.is_ascii_digit())
            )
        })
}

/// [`listed`]'s check, giving the list as it verified: its signers and the
/// moments their signatures were made.
fn listing(
    list_url: &str,
    (key, carried, pin): (&str, &[u8], &str),
    list: &[u8],
    (sha256, name): (&str, &str),
    (now, judged): (SystemTime, Judged),
) -> Result<crate::openpgp::Verified, Unverified> {
    let keyring = keyring(key, pin, carried, judged)?;
    let verified = verify_cleartext(&keyring, bounded(list, list_url)?, now).map_err(|error| {
        Unverified::Signature {
            url: format!("{list_url}, the signed list of checksums"),
            why: atomos_error::said(&error),
        }
    })?;
    if !names(&verified.text, sha256, name) {
        return Err(Unverified::Disagrees {
            url: list_url.to_owned(),
            why: format!(
                "signed by {}, it does not name {sha256} for {name}",
                verified.signers.join(", ")
            ),
        });
    }
    Ok(verified)
}

/// Whether one of the signatures that held, made at `moments`, was made
/// when the recipe or finished release says its release was `released`, to
/// the second: the one rule of every signed kind.
fn dated(url: &str, released: &Moment, moments: &[u64]) -> Result<(), Unverified> {
    if moments.contains(&released.seconds()) {
        return Ok(());
    }
    let said: Vec<String> = moments.iter().map(u64::to_string).collect();
    Err(Unverified::Disagrees {
        url: url.to_owned(),
        why: format!(
            "its recipe or finished release says its project signed it at {released} ({} seconds \
             since 1970), and its signatures say {}",
            released.seconds(),
            said.join(", ")
        ),
    })
}

/// `said`, if it is no larger than evidence is.
fn bounded<'a>(said: &'a [u8], url: &str) -> Result<&'a [u8], Unverified> {
    if said.len() > LARGEST_EVIDENCE {
        return Err(Unverified::Disagrees {
            url: url.to_owned(),
            why: format!("its evidence is past the {LARGEST_EVIDENCE} bytes a list or a tag is"),
        });
    }
    Ok(said)
}

/// The key named `key`, read from `file` -- which holds that key alone --
/// and pinned by `pin` ([`Keyring::pinned`]), its life judged as `judged`
/// says: for a pinned release when each signature was made
/// ([`Keyring::when_signed`]).
fn keyring(key: &str, pin: &str, file: &[u8], judged: Judged) -> Result<Keyring, Unverified> {
    let keyring = Keyring::pinned(file, &[pin]).map_err(|error| Unverified::Key {
        key: key.to_owned(),
        pin: pin.to_owned(),
        why: atomos_error::said(&error),
    })?;
    Ok(match judged {
        Judged::Pinned => keyring.when_signed(),
        Judged::Admitted => keyring,
    })
}

/// Whether a list of checksums names `sha256` for `name`, as
/// `sha256sum` writes a line: the digest, a space, and the name, binary
/// marked by a `*` or not.
fn names(list: &str, sha256: &str, name: &str) -> bool {
    list.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some(sha256)
            && fields.next().map(|file| file.trim_start_matches('*')) == Some(name)
            && fields.next().is_none()
    })
}

/// What a forge's archive of a tag says of itself, read in the pass that
/// decompresses it and judged only after its project's word holds over it
/// ([`agrees`]): the commit its first pax global header names, or why it
/// disagrees with the source already -- it is no tar, or a member is not
/// of the source's date.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Archive {
    /// It reads to its end, every member of the source's date where it
    /// names one; the commit its first global header names, where it names
    /// one.
    Read(Option<String>),
    /// Why it disagrees with the source, as read.
    Disagrees(String),
}

/// The source whose archive is read in the pass: `source` where it names
/// a commit or a date, none where it names neither and nothing of the
/// archive is read.
fn naming(source: &Source) -> Option<&Source> {
    (source.revision.is_some() || source.date.is_some()).then_some(source)
}

/// `file`, fetched from `url` for `source`, held to the commit and the
/// date the source names, where it names them: a forge's archive of a tag,
/// made by `git archive`, names the commit in its pax global header
/// (`comment`) and gives every member the commit's time. Nothing is read
/// where the source names neither. Asked only once the project's word holds
/// over the file, or of an unsigned source, whose pin is its word.
fn archived(source: &Source, file: &[u8], url: &str) -> Result<(), Unverified> {
    let Some(source) = naming(source) else {
        return Ok(());
    };
    let archive =
        decompressed_through(file, url, LARGEST_DECOMPRESSED, &mut io::sink(), |stream| {
            members(stream, source)
        })?;
    agrees(source, archive, url)
}

/// Whether what the archive says, `archive`, is what `source` names: the
/// same commit, where it names one.
fn agrees(source: &Source, archive: Archive, url: &str) -> Result<(), Unverified> {
    let disagrees = |why: String| Unverified::Disagrees {
        url: url.to_owned(),
        why,
    };
    let commit = match archive {
        Archive::Read(commit) => commit,
        Archive::Disagrees(why) => return Err(disagrees(why)),
    };
    match (&source.revision, commit) {
        (Some(pinned), Some(named)) if named != pinned.to_string() => Err(disagrees(format!(
            "its archive names the commit {named}, and the recipe {pinned}"
        ))),
        (Some(pinned), None) => Err(disagrees(format!(
            "its archive names no commit, and the recipe {pinned}"
        ))),
        _ => Ok(()),
    }
}

/// `file`, fetched from `url`, decompressed by its format's magic -- xz or
/// gzip -- to at most `largest` bytes, in one pass: every byte handed to
/// `seen` as it comes, and none held; and `read` given the stream first,
/// to read what it reads of it -- the archive's members, whose word it
/// returns unjudged ([`members`]) -- the rest passed on after it.
///
/// # Errors
///
/// [`Unverified`] where the stream is refused: it is neither xz nor gzip,
/// does not decompress, decompresses past the bound, or `seen` refuses a
/// byte -- the signature's check, said as a signature not checked.
fn decompressed_through<T>(
    file: &[u8],
    url: &str,
    largest: u64,
    seen: &mut dyn Write,
    read: impl FnOnce(&mut Passing<'_, '_>) -> T,
) -> Result<T, Unverified> {
    let disagrees = |why: String| Unverified::Disagrees {
        url: url.to_owned(),
        why,
    };
    // Every stream of the file, as tar's own decompression reads it, by the
    // one bounded decoder (roadmap M4.80): a decoder that stopped after the
    // first would check a signature over that one and build what follows
    // it unsigned, and a byte past `largest` is refused there, never read
    // on.
    let bounds = Bounds {
        expanded_bytes: largest,
        memory_bytes: PRESET_MEMORY,
    };
    let Some(encoding @ (Encoding::Xz | Encoding::Gzip)) = Encoding::of(file) else {
        return Err(disagrees(
            "it is read decompressed, and is neither xz nor gzip".to_owned(),
        ));
    };
    let mut stream = Passing {
        decoder: Decoder::new(encoding, file, bounds),
        seen,
        refused: None,
    };
    let read = read(&mut stream);
    // What the archive's reader left -- its end's blocks of zeros, and any
    // stream after them -- passes too, so that `seen` is handed every byte:
    // all of it where nothing read before, a mebibyte a read, as a stream
    // is read to be hashed (measurement 0370).
    let rest = atomos_cryptography::digest::in_pieces(&mut stream, |_| Ok::<(), io::Error>(()));
    // The stream's own failure first: a reader above it says only that it
    // failed.
    match (stream.refused, rest) {
        (Some(refused), _) | (None, Err(refused)) => Err(refusal(&refused, url, largest)),
        (None, Ok(_)) => Ok(read),
    }
}

/// The stream decompressed, each byte read handed to `seen` as it passes;
/// the stream's own failure -- the decoder's, or `seen`'s -- kept, so that
/// a reader above it that says only that it failed is not taken for the
/// archive's.
struct Passing<'a, 'w> {
    decoder: Decoder<'a>,
    seen: &'w mut dyn Write,
    refused: Option<io::Error>,
}

impl Read for Passing<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let passed = self
            .decoder
            .read(buffer)
            .and_then(|read| self.seen.write_all(&buffer[..read]).map(|()| read));
        passed.map_err(|error| {
            let said = io::Error::new(error.kind(), atomos_error::said(&error));
            self.refused.get_or_insert(error);
            said
        })
    }
}

/// What the stream's refusal `error` is said as: a refusal of the
/// signature's check, carried through the pass, as a signature not checked
/// -- the file is intact; the decoder's as a file that does not decompress,
/// or decompresses past `largest`.
fn refusal(error: &io::Error, url: &str, largest: u64) -> Unverified {
    if let Some(refused) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<crate::openpgp::Error>())
    {
        return Unverified::Signature {
            url: url.to_owned(),
            why: atomos_error::said(refused),
        };
    }
    let why = if let Some(atomos_archive_decoder::Error::Expanded { .. }) =
        atomos_archive_decoder::Error::of(error)
    {
        format!("it decompresses past the {largest} bytes a release is")
    } else {
        format!("it does not decompress: {}", atomos_error::said(error))
    };
    Unverified::Disagrees {
        url: url.to_owned(),
        why,
    }
}

/// What the archive `stream` decompresses to says of itself, held to the
/// date `source` names as each member is read: the members read to the
/// archive's end, or to the first that disagrees.
fn members(stream: &mut Passing<'_, '_>, source: &Source) -> Archive {
    let mut members = Reader::new(stream);
    let mut commit = None;
    let mut first = true;
    loop {
        let member = match members.next_member() {
            Ok(Some(member)) => member,
            Ok(None) => return Archive::Read(commit),
            Err(error) => {
                return Archive::Disagrees(format!(
                    "it is no tar archive: {}",
                    atomos_error::said(&error)
                ));
            }
        };
        if member.kind == Kind::GlobalHeader {
            if first {
                commit = member
                    .records
                    .iter()
                    .find(|(key, _)| key == "comment")
                    .map(|(_, value)| String::from_utf8_lossy(value).into_owned());
            }
        } else if let Some(date) = &source.date
            && u64::try_from(member.mtime).ok() != Some(date.seconds())
        {
            return Archive::Disagrees(format!(
                "its member {} is of {} seconds since the epoch, and the recipe's date, {date}, \
                 of {}",
                String::from_utf8_lossy(&member.name),
                member.mtime,
                date.seconds()
            ));
        }
        first = false;
    }
}

/// Why a tag object is not taken.
enum TagRefusal {
    Signature(crate::openpgp::Error),
    Says(String),
}

/// Who signed the tag object `object`, and when: held to its pin, signed by
/// the pinned key, naming `name` and the pinned commit, and the object git
/// names by the recipe's `object` -- the name its release's Software
/// Heritage identifier, `swh:1:rel:<object>`, is made of.
fn tagged(
    pinned: &Tag,
    name: &str,
    object: &[u8],
    keyring: &Keyring,
    now: SystemTime,
) -> Result<crate::openpgp::Held, TagRefusal> {
    if Sha256::of(object) != pinned.sha256 {
        return Err(TagRefusal::Says(format!(
            "the tag object {} is not the one pinned by {}",
            pinned.file, pinned.sha256
        )));
    }
    let at = object
        .windows(SIGNATURE.len())
        .position(|window| window == SIGNATURE)
        .ok_or_else(|| TagRefusal::Says("the tag carries no signature".to_owned()))?;
    let (payload, signature) = object.split_at(at);
    let text = std::str::from_utf8(payload)
        .map_err(|_| TagRefusal::Says("the tag object is not UTF-8".to_owned()))?;
    let header = |field: &str| {
        text.lines()
            .take_while(|line| !line.is_empty())
            .find_map(|line| line.strip_prefix(field)?.strip_prefix(' '))
    };
    let commit = pinned.commit.to_string();
    if header("object") != Some(commit.as_str()) || header("type") != Some("commit") {
        return Err(TagRefusal::Says(format!(
            "the tag does not name the commit {commit}"
        )));
    }
    if header("tag") != Some(name) {
        return Err(TagRefusal::Says(format!("the tag is not {name}")));
    }
    let held = verify_detached(keyring, payload, signature, now).map_err(TagRefusal::Signature)?;
    let found = GitObject::of_tag(object);
    if found != pinned.object {
        return Err(TagRefusal::Says(format!(
            "the tag object {} is git's object {found}, and the recipe names {}",
            pinned.file, pinned.object
        )));
    }
    Ok(held)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::SystemTime;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;

    use super::{Archive, LARGEST_EVIDENCE, Unverified, decompressed_through, listed, members};
    use crate::openpgp::Keyring;

    /// The fixtures' signed list of checksums, the key that signed it and
    /// another (`tests/fixtures/release/make-fixtures.sh`).
    const LIST: &[u8] = include_bytes!("../tests/fixtures/release/sha256sums.asc");
    const SIGNER: &[u8] = include_bytes!("../tests/fixtures/release/signer.asc");
    const OTHER: &[u8] = include_bytes!("../tests/fixtures/release/other.asc");

    /// What the list names for the fixtures' release.
    const NAMED: (&str, &str) = (
        "d2aa5021e67aa49aa92aad5c7915275b376f2ac64c11d5c7e97581dd00e6ff8c",
        "release-1.0.tar.gz",
    );

    /// The pin of the key `key` carries.
    fn pin(key: &[u8]) -> String {
        let mut keyring = Keyring::default();
        keyring.read(key).expect("a key");
        keyring.pins().remove(0)
    }

    /// Verifies: REQ-SIGN-33. Requirement: the build facility takes a list
    /// of checksums only where the key atomos carries and pins signed it as
    /// it is, and it names the release (recipeeffective-fix3's owed test,
    /// beside the function). Technique: fault injection, each part of the
    /// list or the key changed alone. Oracle: the signature over the list's
    /// text, the pin, and the list's own line for the file.
    #[test]
    fn a_list_holds_only_as_its_pinned_key_signed_it_and_naming_the_release() {
        let url = "https://example.org/s.asc";
        let now = SystemTime::now();
        let signer = pin(SIGNER);
        let held = listed(url, ("signer.asc", SIGNER, &signer), LIST, NAMED, now).expect("held");
        assert_eq!(held.len(), 1, "one signer: {held:?}");
        // One digit of the signed text changed: its signature no longer
        // holds.
        let text = String::from_utf8(LIST.to_vec()).expect("text");
        assert!(text.contains("d2aa5021"));
        let changed = text.replacen("d2aa5021", "d2aa5022", 1);
        let refused = listed(
            url,
            ("signer.asc", SIGNER, &signer),
            changed.as_bytes(),
            NAMED,
            now,
        );
        assert!(
            matches!(&refused, Err(Unverified::Signature { url, .. }) if url.ends_with("the signed list of checksums")),
            "{refused:?}"
        );
        // Signed as it is, it names another digest, or another file.
        for named in [
            ("0".repeat(64).as_str(), NAMED.1),
            (NAMED.0, "release-1.1.tar.gz"),
        ] {
            let refused = listed(url, ("signer.asc", SIGNER, &signer), LIST, named, now);
            assert!(
                matches!(&refused, Err(Unverified::Disagrees { why, .. }) if why.contains("does not name")),
                "{refused:?}"
            );
        }
        // Another key pinned as itself did not sign it; a key that is not
        // the one pinned is refused before any signature is read.
        let other = pin(OTHER);
        assert!(matches!(
            listed(url, ("other.asc", OTHER, &other), LIST, NAMED, now),
            Err(Unverified::Signature { .. })
        ));
        assert!(matches!(
            listed(url, ("other.asc", OTHER, &signer), LIST, NAMED, now),
            Err(Unverified::Key { .. })
        ));
        // A list past what evidence is, read no further.
        let large = vec![b'x'; LARGEST_EVIDENCE + 1];
        assert!(matches!(
            listed(url, ("signer.asc", SIGNER, &signer), &large, NAMED, now),
            Err(Unverified::Disagrees { .. })
        ));
    }

    /// `file` decompressed into a buffer of the test's own, to at most
    /// `largest` bytes, no archive read.
    fn decompressed(file: &[u8], largest: u64) -> Result<Vec<u8>, Unverified> {
        let mut out = Vec::new();
        decompressed_through(file, "u", largest, &mut out, |_| ()).map(|()| out)
    }

    /// Requirement: a release signed decompressed is refused where it does
    /// not decompress, or decompresses past what a release is -- read no
    /// further than that, so that a small file cannot fill the memory.
    /// Technique: boundary value analysis at the bound, and error guessing
    /// (a broken stream behind a good magic). Oracle: the bound itself.
    #[test]
    fn a_release_that_does_not_decompress_or_past_its_bound_disagrees() {
        let mut encoder = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new()).expect("an encoder");
        encoder.write_all(&[0; 100]).expect("written");
        let gzip = encoder.finish().expect("compressed");
        assert_eq!(decompressed(&gzip, 100).expect("at the bound"), [0; 100]);
        assert!(matches!(
            decompressed(&gzip, 99),
            Err(Unverified::Disagrees { why, .. })
                if why == "it decompresses past the 99 bytes a release is"
        ));
        assert!(matches!(
            decompressed(b"\xfd7zXZ\x00 and nothing of xz", 99),
            Err(Unverified::Disagrees { why, .. }) if why.starts_with("it does not decompress: ")
        ));
    }

    /// A check that refuses every byte it is given, as the verifier does
    /// where OpenSSL will not digest them.
    #[derive(Debug)]
    struct Refusing;

    impl std::io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other(crate::openpgp::Error::Uncomputed(
                "refused".to_owned(),
            )))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Requirement: a check that refuses the bytes decompressed is said as
    /// a signature not checked, never as a file that does not decompress
    /// nor as an archive that is no tar -- the file is intact -- whether or
    /// not its archive is read in the same pass. Technique: fault injection
    /// at the check's writer, with and without the archive read. Oracle:
    /// the refusal's own words, as `verify` says a refusal at the check's
    /// end.
    #[test]
    fn a_check_refusing_the_bytes_decompressed_is_a_signature_not_checked() {
        let mut encoder = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new()).expect("an encoder");
        encoder.write_all(&[0; 1024]).expect("written");
        let gzip = encoder.finish().expect("compressed");
        let source: atomos_recipe::source::Source = atomos_yaml::read(
            "url: https://example.org/a.tar.gz\nsha256: \
             0000000000000000000000000000000000000000000000000000000000000000\nsize: 1\n\
             date: 2026-12-10T20:42:59Z\nunsigned:\n  reason: none\n  announced: \
             https://example.org/news\n",
        )
        .expect("a source");
        let refused = Err(Unverified::Signature {
            url: "u".to_owned(),
            why: "the digest a signature is over was not computed: refused".to_owned(),
        });
        assert_eq!(
            decompressed_through(&gzip, "u", 1024, &mut Refusing, |_| ()),
            refused
        );
        assert_eq!(
            decompressed_through(&gzip, "u", 1024, &mut Refusing, |stream| {
                members(stream, &source)
            }),
            refused.map(|()| Archive::Read(None))
        );
    }
}
