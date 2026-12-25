// SPDX-License-Identifier: Apache-2.0

//! The one verification of a release of the base line ([decision 0024]'s
//! amendment of 2026-12-23, roadmap M24.2): a file fetched for a recipe's
//! [`Source`], held to its pin -- SHA-256 and size -- and to its project's
//! word in the one way the recipe names, on the engine's own OpenPGP reader
//! ([`crate::openpgp`]). Whoever fetched it asks here: the build facility,
//! the watch of new releases (M24.9), the security supplier's intake, the
//! bump of a pin (M24.12).
//!
//! - A **detached signature** is checked over the file, or over every
//!   stream of it decompressed where the project signs the uncompressed tar.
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
//!   project's word.
//!
//! A key is trusted at its pin alone, the SHA-256 of its key packet, and
//! only from a file that holds that key and no other ([`Keyring::pinned`]);
//! a signing subkey it bound validly signs as well -- OpenSSL, expat and
//! pcre2 sign with one.
//!
//! [decision 0024]: ../../../docs/decisions/0024-a-verifier-of-our-own.md

use std::io::Read as _;
use std::time::SystemTime;

use atomos_archive::tar::{Kind, Reader};
use atomos_recipe::source::{Authentication, Signed, Source, Tag};
use atomos_recipe::value::Sha256;

use crate::openpgp::{Keyring, verify as verify_cleartext, verify_detached};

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

/// A release held to its pin and to its project's word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// How: the authentication's kind.
    pub kind: &'static str,
    /// The fingerprints of the keys whose signatures held, upper-case hex;
    /// none for an unsigned source.
    pub signers: Vec<String>,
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
    /// The evidence holds and does not say what the recipe says.
    #[error("{url}: {why}")]
    Disagrees {
        /// The release's address.
        url: String,
        /// What it says instead.
        why: String,
    },
}

/// `file`, fetched for `source`, held to its pin and to its project's word
/// with `evidence`, as of `now`: the one verification of a release, whoever
/// fetched it -- the build facility, the watch (M24.9), the bump of a pin
/// (M24.12). For a tag, `tag` is the recipe's tag, which the tag object
/// must name.
///
/// # Errors
///
/// [`Unverified`], saying which part does not hold.
pub fn verify(
    source: &Source,
    tag: &str,
    file: &[u8],
    evidence: Evidence<'_>,
    now: SystemTime,
) -> Result<Verified, Unverified> {
    let url = source.url.to_string();
    let found = Sha256::of(file);
    if found != source.sha256 || u64::try_from(file.len()).ok() != Some(source.size) {
        return Err(Unverified::NotPinned {
            url,
            size: file.len(),
            found: found.to_string(),
            pinned_size: source.size,
            pinned: source.sha256.to_string(),
        });
    }
    archived(source, file, &url)?;
    let kind = source.authentication.kind();
    let Some(key) = source.authentication.key() else {
        return Ok(Verified {
            kind,
            signers: Vec::new(),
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
        let name = source.url.file().unwrap_or_default();
        let signers = listed(
            &list.to_string(),
            (&named, carried, &pin),
            said,
            (&source.sha256.to_string(), name),
            now,
        )?;
        return Ok(Verified { kind, signers });
    }
    let keyring = keyring(&named, &pin, carried)?;
    let refused = |error: crate::openpgp::Error| Unverified::Signature {
        url: url.clone(),
        why: atomos_error::said(&error),
    };
    // What is left has a key and a release: a tag, or a detached signature
    // over the file or over it decompressed -- `Unsigned` has no key, and
    // `Checksums` was answered above without the release.
    let signers = if let Authentication::Tag(pinned) = &source.authentication {
        tagged(pinned, tag, bounded(said, &url)?, &keyring, now).map_err(|why| match why {
            TagRefusal::Signature(error) => refused(error),
            TagRefusal::Says(why) => Unverified::Disagrees {
                url: url.clone(),
                why,
            },
        })?
    } else if let Authentication::Signature {
        over: Signed::Decompressed,
        ..
    } = &source.authentication
    {
        let decompressed = decompressed(file, &url, LARGEST_DECOMPRESSED)?;
        verify_detached(&keyring, &decompressed, said, now).map_err(refused)?
    } else {
        verify_detached(&keyring, file, said, now).map_err(refused)?
    };
    Ok(Verified { kind, signers })
}

/// `list`, a clear-signed list of checksums fetched from `list_url`, held
/// to the key `key` carries and pins -- `(what it is named, its file, its
/// pin)` -- as of `now`: signed by that key, and naming `sha256` for the
/// file `name`. The whole of the checksums kind's check, which needs no
/// release: the build facility asks it before it fetches one, so that a
/// list that does not hold costs no download ([`verify`] asks it after).
/// Returns the fingerprints of the keys whose signatures held.
///
/// # Errors
///
/// [`Unverified`]: a key that is not the one pinned, a signature that does
/// not hold, or a list that does not name the release.
pub fn listed(
    list_url: &str,
    (key, carried, pin): (&str, &[u8], &str),
    list: &[u8],
    (sha256, name): (&str, &str),
    now: SystemTime,
) -> Result<Vec<String>, Unverified> {
    let keyring = keyring(key, pin, carried)?;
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
    Ok(verified.signers)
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
/// and pinned by `pin` ([`Keyring::pinned`]).
fn keyring(key: &str, pin: &str, file: &[u8]) -> Result<Keyring, Unverified> {
    Keyring::pinned(file, &[pin]).map_err(|error| Unverified::Key {
        key: key.to_owned(),
        pin: pin.to_owned(),
        why: atomos_error::said(&error),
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

/// `file`, fetched from `url`, decompressed by its format's magic -- xz or
/// gzip -- to at most `largest` bytes.
fn decompressed(file: &[u8], url: &str, largest: u64) -> Result<Vec<u8>, Unverified> {
    let disagrees = |why: String| Unverified::Disagrees {
        url: url.to_owned(),
        why,
    };
    let mut out = Vec::new();
    // Every stream of the file, as tar's own decompression reads it: a
    // decoder that stopped after the first would check a signature over
    // that one and build what follows it unsigned.
    let read = if file.starts_with(b"\xfd7zXZ\x00") {
        liblzma::read::XzDecoder::new_multi_decoder(file)
            .take(largest + 1)
            .read_to_end(&mut out)
    } else if file.starts_with(b"\x1f\x8b") {
        flate2::read::MultiGzDecoder::new(file)
            .take(largest + 1)
            .read_to_end(&mut out)
    } else {
        return Err(disagrees(
            "it is read decompressed, and is neither xz nor gzip".to_owned(),
        ));
    };
    read.map_err(|error| {
        disagrees(format!(
            "it does not decompress: {}",
            atomos_error::said(&error)
        ))
    })?;
    if out.len() as u64 > largest {
        return Err(disagrees(format!(
            "it decompresses past the {largest} bytes a release is"
        )));
    }
    Ok(out)
}

/// `file`, fetched from `url` for `source`, held to the commit and the
/// date the source names, where it names them: a forge's archive of a tag,
/// made by `git archive`, names the commit in its pax global header
/// (`comment`) and gives every member the commit's time. Nothing is read
/// where the source names neither.
fn archived(source: &Source, file: &[u8], url: &str) -> Result<(), Unverified> {
    if source.commit.is_none() && source.date.is_none() {
        return Ok(());
    }
    let disagrees = |why: String| Unverified::Disagrees {
        url: url.to_owned(),
        why,
    };
    let tar = decompressed(file, url, LARGEST_DECOMPRESSED)?;
    let mut members = Reader::new(tar.as_slice());
    let mut commit = None;
    let mut first = true;
    loop {
        let member = members.next_member().map_err(|error| {
            disagrees(format!(
                "it is no tar archive: {}",
                atomos_error::said(&error)
            ))
        })?;
        let Some(member) = member else {
            break;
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
            && member.mtime != date.seconds()
        {
            return Err(disagrees(format!(
                "its member {} is of {} seconds since the epoch, and the recipe's date, {date}, \
                 of {}",
                String::from_utf8_lossy(&member.name),
                member.mtime,
                date.seconds()
            )));
        }
        first = false;
    }
    match (&source.commit, commit) {
        (Some(pinned), Some(named)) if named != pinned.to_string() => Err(disagrees(format!(
            "its archive names the commit {named}, and the recipe {pinned}"
        ))),
        (Some(pinned), None) => Err(disagrees(format!(
            "its archive names no commit, and the recipe {pinned}"
        ))),
        _ => Ok(()),
    }
}

/// Why a tag object is not taken.
enum TagRefusal {
    Signature(crate::openpgp::Error),
    Says(String),
}

/// The signers of the tag object `object`, held to its pin, signed by the
/// pinned key, naming `name` and the pinned commit.
fn tagged(
    pinned: &Tag,
    name: &str,
    object: &[u8],
    keyring: &Keyring,
    now: SystemTime,
) -> Result<Vec<String>, TagRefusal> {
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
    verify_detached(keyring, payload, signature, now).map_err(TagRefusal::Signature)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{Unverified, decompressed};

    /// Requirement: a release signed decompressed is refused where it does
    /// not decompress, or decompresses past what a release is -- read no
    /// further than that, so that a small file cannot fill the memory.
    /// Technique: boundary value analysis at the bound, and error guessing
    /// (a broken stream behind a good magic). Oracle: the bound itself.
    #[test]
    fn a_release_that_does_not_decompress_or_past_its_bound_disagrees() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&[0; 100]).expect("written");
        let gzip = encoder.finish().expect("compressed");
        assert_eq!(
            decompressed(&gzip, "u", 100).expect("at the bound"),
            [0; 100]
        );
        let past = |result: Result<Vec<u8>, Unverified>| match result {
            Err(Unverified::Disagrees { why, .. }) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            past(decompressed(&gzip, "u", 99)),
            "it decompresses past the 99 bytes a release is"
        );
        assert!(
            past(decompressed(b"\xfd7zXZ\x00 and nothing of xz", "u", 99))
                .starts_with("it does not decompress: "),
        );
    }
}
