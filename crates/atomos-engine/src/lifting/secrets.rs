// SPDX-License-Identifier: Apache-2.0

//! What an action left that every machine of the image would share and none
//! may: hard errors by kind, never acknowledged (decision 0326 points 9 and
//! 14, the study's D-13 and §4.2) -- a private key, a keystore, an SSH host
//! key, the bytes of a secret the action was granted, raw, in base64 or in
//! hexadecimal, and a path naming the kernel of the machine the build ran
//! on.

use core::fmt;
use std::collections::BTreeSet;

use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// Why an entry is refused as a secret, or as the build machine's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leak {
    /// A private key in a text form keys are kept in.
    PrivateKey,
    /// A keystore, by its form.
    Keystore(&'static str),
    /// One of OpenSSH's host keys, by its place.
    HostKey,
    /// The bytes of a secret the action was granted, by its name, and how
    /// they were written.
    Granted {
        /// The secret's name.
        name: String,
        /// How its bytes stand in the file.
        written: Written,
    },
    /// A path naming the build machine's kernel release.
    BuildHost(String),
}

/// How a granted secret's bytes stand in a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// As they are.
    Raw,
    /// In base64, standard or URL-safe (RFC 4648 sections 4 and 5).
    Base64,
    /// In hexadecimal, in lower or upper case.
    Hexadecimal,
}

/// What it is, as the refusal says it.
impl fmt::Display for Leak {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivateKey => formatter.write_str("a private key"),
            Self::Keystore(form) => write!(formatter, "a keystore ({form})"),
            Self::HostKey => formatter.write_str("an SSH host key"),
            Self::Granted { name, written } => write!(
                formatter,
                "the bytes of the secret {name}{}",
                match written {
                    Written::Raw => "",
                    Written::Base64 => ", in base64",
                    Written::Hexadecimal => ", in hexadecimal",
                }
            ),
            Self::BuildHost(release) => {
                write!(
                    formatter,
                    "the release of the build machine's kernel, {release}"
                )
            }
        }
    }
}

/// A secret an action was granted: its name and its bytes, which nothing
/// here prints.
pub struct Granted<'a> {
    /// The vault's name for it.
    pub name: &'a str,
    /// Its bytes.
    pub bytes: &'a [u8],
}

impl fmt::Debug for Granted<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Granted")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The releases of the build machine's kernel a path may not name: those
/// given, less any the image's own kernels are -- where the image carries
/// the very kernel the build machine runs, a path naming it is the image's
/// own and says nothing of the machine.
#[must_use]
pub fn foreign_releases(build_host: &BTreeSet<String>, below: &Rootfs) -> BTreeSet<String> {
    let own: BTreeSet<&str> = below
        .entries()
        .keys()
        .filter_map(|key| key.strip_prefix("usr/lib/modules/"))
        .filter_map(|rest| rest.split('/').next())
        .collect();
    build_host
        .iter()
        .filter(|release| !release.is_empty() && !own.contains(release.as_str()))
        .cloned()
        .collect()
}

/// What makes `entry` at `key` a leak, if anything does: a granted
/// secret's bytes first, wherever the layer holds them -- the path, a
/// link's target, an extended attribute, a file's bytes --, so that a log
/// the image drops or a path naming the build machine still fails as the
/// secret it holds (decision 0326 point 9); then its place; then its bytes.
#[must_use]
pub fn leak(
    key: &str,
    entry: &Entry,
    granted: &[Granted<'_>],
    releases: &BTreeSet<String>,
) -> Option<Leak> {
    let held = match &entry.content {
        Content::Symlink(target) => Some(target.as_bytes()),
        Content::File(bytes) => Some(bytes.as_slice()),
        Content::Directory | Content::HardLink(_) => None,
    };
    if let Some(leak) = std::iter::once(key.as_bytes())
        .chain(held)
        .chain(entry.xattrs.values().map(Vec::as_slice))
        .find_map(|bytes| granted_in(bytes, granted))
    {
        return Some(leak);
    }
    if let Some(release) = releases.iter().find(|release| names(key, release)) {
        return Some(Leak::BuildHost(release.clone()));
    }
    if host_key(key) {
        return Some(Leak::HostKey);
    }
    let Content::File(bytes) = &entry.content else {
        return None;
    };
    if crate::audit::holds_a_private_key(bytes) {
        return Some(Leak::PrivateKey);
    }
    keystore(bytes).map(Leak::Keystore)
}

/// The first granted secret whose bytes `bytes` hold, however written.
fn granted_in(bytes: &[u8], granted: &[Granted<'_>]) -> Option<Leak> {
    granted.iter().find_map(|secret| {
        written(bytes, secret.bytes).map(|written| Leak::Granted {
            name: secret.name.to_owned(),
            written,
        })
    })
}

/// Whether a path names `release`: a component that is the release, or
/// ends in it after a `-` -- `usr/lib/modules/<release>`,
/// `usr/src/linux-headers-<release>` (the study's §4.2, VirtualBox).
fn names(key: &str, release: &str) -> bool {
    key.split('/').any(|component| {
        component == release
            || component
                .strip_suffix(release)
                .is_some_and(|before| before.ends_with('-'))
    })
}

/// Whether a path is one of OpenSSH's host keys, the private halves
/// `sshd` makes on a machine's first start (sshd(8), FILES).
fn host_key(key: &str) -> bool {
    key.strip_prefix("etc/ssh/ssh_host_")
        .is_some_and(|rest| rest.ends_with("_key") && !rest.contains('/'))
}

/// The keystore a file is, by its form: Java's own two, PKCS #12, and a
/// Lucene codec's file naming itself a keystore (Elasticsearch's).
fn keystore(bytes: &[u8]) -> Option<&'static str> {
    const JKS: [u8; 4] = [0xfe, 0xed, 0xfe, 0xed];
    const JCEKS: [u8; 4] = [0xce, 0xce, 0xce, 0xce];
    const LUCENE: [u8; 4] = [0x3f, 0xd7, 0x6c, 0x17];
    match bytes.get(..4) {
        Some(magic) if magic == JKS => Some("Java's JKS"),
        Some(magic) if magic == JCEKS => Some("Java's JCEKS"),
        Some(magic) if magic == LUCENE && lucene_keystore(&bytes[4..]) => {
            Some("a Lucene codec's keystore")
        }
        _ => pkcs12(bytes).then_some("PKCS #12"),
    }
}

/// Whether a Lucene codec's header names a keystore: its name, a length
/// byte and that many bytes, after the magic number (Lucene's
/// `CodecUtil.writeHeader`).
fn lucene_keystore(after_magic: &[u8]) -> bool {
    let Some((&length, rest)) = after_magic.split_first() else {
        return false;
    };
    rest.get(..usize::from(length))
        .is_some_and(|name| name.windows(8).any(|window| window == b"keystore"))
}

/// Whether bytes begin as PKCS #12's `PFX` does (RFC 7292 section 4): a
/// sequence holding the version 3 and the content's information, of the
/// type `data` or `signedData` (RFC 5652 section 3).
fn pkcs12(bytes: &[u8]) -> bool {
    const VERSION: [u8; 3] = [0x02, 0x01, 0x03];
    const TYPE: [u8; 10] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07];
    let Some(contents) = sequence(bytes) else {
        return false;
    };
    let Some(rest) = contents.strip_prefix(&VERSION[..]) else {
        return false;
    };
    let Some(information) = sequence(rest) else {
        return false;
    };
    information
        .strip_prefix(&TYPE[..])
        .and_then(<[u8]>::first)
        .is_some_and(|last| matches!(last, 0x01 | 0x02))
}

/// The contents of the DER sequence `bytes` begins with, as far as the
/// bytes go: its tag, then its length in the short form or the long one of
/// at most four bytes (X.690 section 8.1.3).
fn sequence(bytes: &[u8]) -> Option<&[u8]> {
    let (&tag, rest) = bytes.split_first()?;
    if tag != 0x30 {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (length, rest) = rest.split_at_checked(count)?;
        (
            length
                .iter()
                .fold(0_usize, |length, byte| (length << 8) | usize::from(*byte)),
            rest,
        )
    };
    Some(&rest[..length.min(rest.len())])
}

/// How a secret's bytes are written in `bytes`, if they are: as they are,
/// in hexadecimal, or in base64 at any of the three places a run of bytes
/// can start in base64's groups of three -- the groups the secret's bytes
/// fill alone, whatever stands before and after them. Hexadecimal and
/// base64 are searched for with the file's white space taken out too, as
/// `base64` and `xxd -p` wrap their lines (RFC 2045 section 6.8).
fn written(bytes: &[u8], secret: &[u8]) -> Option<Written> {
    if secret.is_empty() {
        return None;
    }
    if contains(bytes, secret) {
        return Some(Written::Raw);
    }
    let unwrapped: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    encoded(bytes, secret).or_else(|| encoded(&unwrapped, secret))
}

/// How a secret's bytes are written in `bytes` encoded, if they are: in
/// hexadecimal or in base64.
fn encoded(bytes: &[u8], secret: &[u8]) -> Option<Written> {
    let lower = atomos_hexadecimal::encode(secret);
    if contains(bytes, lower.as_bytes()) || contains(bytes, lower.to_uppercase().as_bytes()) {
        return Some(Written::Hexadecimal);
    }
    (0..3)
        .filter_map(|skip| {
            let aligned = secret.get(skip..)?;
            let whole = aligned.get(..aligned.len() / 3 * 3)?;
            (!whole.is_empty()).then(|| atomos_cryptography::base64::encode(whole))
        })
        .any(|standard| {
            contains(bytes, standard.as_bytes())
                || contains(
                    bytes,
                    standard.replace('+', "-").replace('/', "_").as_bytes(),
                )
        })
        .then_some(Written::Base64)
}

/// Whether `needle` stands in `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}
