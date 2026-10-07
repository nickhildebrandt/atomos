// SPDX-License-Identifier: Apache-2.0

//! The rescue shell every initramfs carries (Q-094).
//!
//! `atomos.rescue` on the kernel command line opens a shell when a boot fails
//! before the root is up -- a driver that did not load, a root filesystem that
//! would not mount -- which is when the image's own shell is out of reach. So
//! the initramfs carries one: Debian's `busybox-static`, a single program with
//! nothing to load. Fetched at build time like any package, by the checksum
//! the archive's signed index names, so that a security update reaches it --
//! never checked into the repository, where it would age. Into the initramfs
//! only: the root filesystem stays what its configuration says.
//!
//! Reachable only by the command line, which Secure Boot makes part of what is
//! signed: whoever can add `atomos.rescue` could already replace the image.

use std::io::Read as _;

use sha2::{Digest as _, Sha256};

use crate::index::Catalogue;
use crate::manifest::Package;
use crate::store::Cache;
use crate::upstream::Fetch;

/// The package it comes from.
pub const PACKAGE: &str = "busybox-static";

/// The machines it is for.
const ARCHITECTURE: &str = "amd64";

/// Where the program is in the package.
const PROGRAM: &str = "usr/bin/busybox";

/// The largest the program may be: two megabytes today.
const LARGEST: u64 = 64 << 20;

/// The shell, and the package it came out of, which the record names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shell {
    /// The program.
    pub program: Vec<u8>,
    /// Which package, which version, and its checksum.
    pub package: Package,
}

/// The newest `busybox-static` the indexes name: from the store, or fetched,
/// held to its checksum, taken out of its package and kept.
///
/// # Errors
///
/// Why there is none: the indexes name no such package, it could not be
/// fetched, it is not what its checksum says, or there is no static program in
/// it.
pub fn shell(catalogue: &Catalogue, cache: &Cache, fetch: Fetch<'_>) -> Result<Shell, String> {
    let (version, entry) = catalogue
        .newest(PACKAGE, ARCHITECTURE)
        .ok_or_else(|| format!("the archive's indexes name no {PACKAGE} for {ARCHITECTURE}"))?;
    let package = Package {
        name: PACKAGE.to_owned(),
        version: version.to_owned(),
        architecture: ARCHITECTURE.to_owned(),
        sha256: Some(entry.sha256.clone()),
        url: Some(entry.url.clone()),
    };
    if let Some(program) = cache.rescue_shell(&entry.sha256) {
        return Ok(Shell { program, package });
    }
    let deb = fetch(&entry.url)?;
    if hex(&Sha256::digest(&deb)) != entry.sha256 {
        return Err(format!(
            "{} is not the package the archive's index names",
            entry.url
        ));
    }
    let program = program(&deb).map_err(|why| format!("{}: {why}", entry.url))?;
    // A store that cannot keep it costs the next build a download.
    if let Err(why) = cache.keep_rescue_shell(&entry.sha256, &program) {
        tracing::warn!("the rescue shell was not kept: {why}");
    }
    Ok(Shell { program, package })
}

/// The program, out of a Debian package: an `ar` archive whose
/// `data.tar.xz` holds it.
fn program(deb: &[u8]) -> Result<Vec<u8>, String> {
    let data = member(deb, "data.tar.xz")?;
    let mut archive = tar::Archive::new(lzma_rust2::XzReader::new(data, false));
    for entry in archive
        .entries()
        .map_err(|error| format!("its contents do not read: {error}"))?
    {
        let mut entry = entry.map_err(|error| format!("its contents do not read: {error}"))?;
        let path = entry
            .path()
            .map_err(|error| format!("a path that does not read: {error}"))?
            .into_owned();
        if path.strip_prefix(".").unwrap_or(&path) != std::path::Path::new(PROGRAM)
            || !entry.header().entry_type().is_file()
        {
            continue;
        }
        let mut program = Vec::new();
        (&mut entry)
            .take(LARGEST + 1)
            .read_to_end(&mut program)
            .map_err(|error| format!("{PROGRAM} does not read: {error}"))?;
        if program.len() as u64 > LARGEST {
            return Err(format!("{PROGRAM} is larger than a busybox is"));
        }
        if !is_static(&program) {
            return Err(format!(
                "{PROGRAM} is not a static x86-64 program, and nothing in an initramfs could \
                 load anything else"
            ));
        }
        return Ok(program);
    }
    Err(format!("there is no {PROGRAM} in it"))
}

/// One member of an `ar` archive, by name.
fn member<'a>(archive: &'a [u8], name: &str) -> Result<&'a [u8], String> {
    let mut rest = archive
        .strip_prefix(b"!<arch>\n")
        .ok_or_else(|| "not a Debian package".to_owned())?;
    while rest.len() >= 60 {
        let (header, after) = rest.split_at(60);
        let field = |range: std::ops::Range<usize>| {
            std::str::from_utf8(&header[range]).map(|text| text.trim_end().trim_end_matches('/'))
        };
        let size: usize = field(48..58)
            .ok()
            .and_then(|size| size.parse().ok())
            .ok_or_else(|| "a member whose size does not read".to_owned())?;
        let contents = after
            .get(..size)
            .ok_or_else(|| "a member past the end of the package".to_owned())?;
        if field(0..16) == Ok(name) {
            return Ok(contents);
        }
        // Members start on even offsets.
        rest = after.get(size + (size & 1)..).unwrap_or_default();
    }
    Err(format!("there is no {name} in it"))
}

/// Whether a program is a 64-bit x86 ELF that asks for no loader.
fn is_static(program: &[u8]) -> bool {
    let number = |at: usize, width: usize| -> Option<u64> {
        let bytes = program.get(at..at + width)?;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0, |value, byte| (value << 8) | u64::from(*byte)),
        )
    };
    // ELF, 64-bit, little-endian, x86-64.
    if program.get(..6) != Some(b"\x7fELF\x02\x01") || number(18, 2) != Some(62) {
        return false;
    }
    let (Some(table), Some(size), Some(count)) = (number(32, 8), number(54, 2), number(56, 2))
    else {
        return false;
    };
    // The whole table inside the file, each entry large enough to be one.
    if size < 56
        || table
            .checked_add(count * size)
            .is_none_or(|end| end > program.len() as u64)
    {
        return false;
    }
    // No program header asks for an interpreter (PT_INTERP, 3).
    (0..count).all(|header| {
        usize::try_from(table + header * size)
            .ok()
            .and_then(|at| number(at, 4))
            .is_some_and(|kind| kind != 3)
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::{is_static, member};

    /// The smallest ELF header with program headers in it: one, of this kind.
    fn elf(kind: u32, machine: u16) -> Vec<u8> {
        let mut program = vec![0u8; 64 + 56];
        program[..6].copy_from_slice(b"\x7fELF\x02\x01");
        program[18..20].copy_from_slice(&machine.to_le_bytes());
        program[32..40].copy_from_slice(&64u64.to_le_bytes());
        program[54..56].copy_from_slice(&56u16.to_le_bytes());
        program[56..58].copy_from_slice(&1u16.to_le_bytes());
        program[64..68].copy_from_slice(&kind.to_le_bytes());
        program
    }

    #[test]
    fn only_a_static_x86_64_program_is_one() {
        assert!(
            is_static(&elf(1, 62)),
            "a loadable segment and nothing else"
        );
        assert!(!is_static(&elf(3, 62)), "a program that asks for a loader");
        assert!(!is_static(&elf(1, 183)), "another machine's");
        assert!(!is_static(b"#!/bin/sh\n"), "a script");
        let mut cut = elf(1, 62);
        cut.truncate(70);
        assert!(!is_static(&cut), "a table past the end");
    }

    #[test]
    fn a_member_is_found_by_its_name_and_nothing_past_the_end_is_read() {
        let header = |name: &str, size: usize| {
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
                0, 0, 0, "100644"
            )
        };
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend_from_slice(header("debian-binary", 4).as_bytes());
        archive.extend_from_slice(b"2.0\n");
        archive.extend_from_slice(header("data.tar.xz", 3).as_bytes());
        archive.extend_from_slice(b"abc\n");
        assert_eq!(member(&archive, "data.tar.xz"), Ok(&b"abc"[..]));
        assert!(member(&archive, "control.tar.xz").is_err());
        assert!(member(b"not an archive", "data.tar.xz").is_err());
        let mut short = b"!<arch>\n".to_vec();
        short.extend_from_slice(header("data.tar.xz", 30).as_bytes());
        short.extend_from_slice(b"abc");
        assert!(member(&short, "data.tar.xz").is_err());
    }
}
