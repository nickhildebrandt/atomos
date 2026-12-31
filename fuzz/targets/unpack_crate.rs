// SPDX-License-Identifier: Apache-2.0

//! A crate's `.crate`, its gzip and its tar, as atomos-ecosystem unpacks it
//! into Cargo's directory source (§7: every parser boundary; decision 0326
//! point 21): bytes a registry served, held to their checksum, but written
//! by whoever published the crate, and unpacked by the builder outside any
//! namespace. The first byte says whether the input is the `.crate` itself
//! (bit 0) or a tar, framed here as Cargo packs one.
//!
//! What is unpacked lies below the crate's folder and nowhere else: every
//! path below it, in order, each beneath a folder laid before it, no part
//! of a path `..`, `.` or empty, no link pointing out of the folder --
//! followed as the kernel follows it, through every link the crate laid --,
//! no set-ID or sticky bit, and the one checksum file beside them, naming the
//! checksum the bytes were held to. Bytes held to another checksum unpack
//! nothing.
//!
//! Its seeds are a real crate of crates.io's and a tar of every kind of
//! member a crate holds.
//!
//! Verifies: REQ-ECOSYSTEM-11. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: the checksum of every tar header, and the CRC32 and the
//! length that end the gzip member -- recomputed by `framed`, which sums
//! each header's checksum anew and compresses the tar with every CRC32 and
//! length gzip carries -- and the SHA-256 the lock pins the `.crate` by,
//! taken anew over the bytes handed on, so that the members are reached
//! past all three.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_ecosystem::cargo::{Content, Unpacked, unpacked};

/// The crate every input is unpacked as: the name and version of the seed
/// taken from crates.io.
const NAME: &str = "cfg-if";
const VERSION: &str = "1.0.0";

/// The size of a tar's block.
const BLOCK: usize = 512;

/// `tar` as Cargo packs a crate: every header's checksum summed anew, as
/// far as the headers' sizes lead, and the whole compressed by gzip.
fn framed(tar: &[u8]) -> Vec<u8> {
    let mut tar = tar.to_vec();
    tar.resize(tar.len().div_ceil(BLOCK) * BLOCK, 0);
    let mut at = 0;
    while at + BLOCK <= tar.len() {
        let header = &mut tar[at..at + BLOCK];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let size = octal(&header[124..136]);
        let blocks = usize::try_from(size.div_ceil(BLOCK as u64)).unwrap_or(usize::MAX);
        at = at
            .saturating_add(BLOCK)
            .saturating_add(blocks.saturating_mul(BLOCK));
    }
    let mut gzip = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
    gzip.write_all(&tar).expect("compressed");
    gzip.finish().expect("compressed")
}

/// A header's number field read as octal digits, spaces and NULs around
/// them passed over, and nought where it is no such number.
fn octal(field: &[u8]) -> u64 {
    field
        .iter()
        .filter(|byte| !matches!(byte, b' ' | 0))
        .try_fold(0_u64, |value, byte| match byte {
            b'0'..=b'7' => value.checked_mul(8)?.checked_add(u64::from(byte - b'0')),
            _ => None,
        })
        .unwrap_or(0)
}

/// How many links the kernel follows in one lookup before it answers
/// `ELOOP` (Linux's `MAXSYMLINKS`): a target that loops this long reaches
/// nothing, in the folder or out of it.
const FOLLOWED: usize = 40;

/// Whether `target`, a link's, followed from the folder `at` -- its parts
/// below the crate's folder -- stays within it, as the kernel resolves it:
/// every link the crate laid that it walks through followed in turn, from
/// that link's own folder. `at` ends where the target resolves.
fn stays(
    at: &mut Vec<String>,
    target: &str,
    links: &BTreeMap<String, String>,
    followed: &mut usize,
) -> bool {
    if target.starts_with('/') {
        return false;
    }
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if at.pop().is_none() {
                    return false;
                }
            }
            name => {
                at.push(name.to_owned());
                if let Some(link) = links.get(&at.join("/")) {
                    if *followed == FOLLOWED {
                        return true;
                    }
                    *followed += 1;
                    at.pop();
                    if !stays(at, link, links, followed) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// One run.
fn exercise(data: &[u8]) {
    let [choice, input @ ..] = data else {
        return;
    };
    let bytes = if choice & 1 == 1 {
        input.to_vec()
    } else {
        framed(input)
    };
    let checksum = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes));
    let other = if checksum == "0".repeat(64) { "1" } else { "0" }.repeat(64);
    assert!(
        matches!(
            unpacked(NAME, VERSION, &other, &bytes),
            Err(Unpacked::Mismatched { .. })
        ),
        "bytes held to another checksum unpack nothing"
    );
    let Ok(members) = unpacked(NAME, VERSION, &checksum, &bytes) else {
        return;
    };
    let folder = format!("{NAME}-{VERSION}");
    let mut folders = BTreeSet::new();
    let mut links = BTreeMap::new();
    let mut previous: Option<&str> = None;
    for member in &members {
        let path = member.path.as_str();
        assert!(
            previous.is_none_or(|before| before < path),
            "{path} in order, once"
        );
        previous = Some(path);
        assert_eq!(
            member.mode & !0o777,
            0,
            "{path} has no set-ID or sticky bit"
        );
        if path == folder {
            assert_eq!(member.content, Content::Directory, "the folder is a folder");
            folders.insert(path);
            continue;
        }
        let below = path
            .strip_prefix(&format!("{folder}/"))
            .unwrap_or_else(|| panic!("{path} below the crate's folder"));
        let parts: Vec<&str> = below.split('/').collect();
        assert!(
            parts.iter().all(|part| !["", ".", ".."].contains(part)),
            "{path} has no empty, `.` or `..` part"
        );
        let (parent, _) = path.rsplit_once('/').expect("below the folder");
        assert!(
            folders.contains(parent),
            "{path} beneath a folder laid before it"
        );
        match &member.content {
            Content::Directory => {
                folders.insert(path);
            }
            Content::Symlink(target) => {
                links.insert(below.to_owned(), target.clone());
            }
            Content::File(_) => {}
        }
    }
    for (path, target) in &links {
        let mut at: Vec<String> = path.split('/').map(str::to_owned).collect();
        at.pop();
        assert!(
            stays(&mut at, target, &links, &mut 0),
            "{path} points at {target}, within the crate, followed through every link it laid"
        );
    }
    let checksum_files: Vec<_> = members
        .iter()
        .filter(|member| member.path == format!("{folder}/.cargo-checksum.json"))
        .collect();
    assert_eq!(
        checksum_files.len(),
        1,
        "one checksum file beside the crate"
    );
    assert_eq!(
        checksum_files[0].content,
        Content::File(atomos_cargo::vendored::checksum_file(&checksum)),
        "the checksum file names the checksum the bytes were held to"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
