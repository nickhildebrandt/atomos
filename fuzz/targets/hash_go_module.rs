// SPDX-License-Identifier: Apache-2.0

//! A Go module's zip as atomos-ecosystem hashes it to hold it to its `h1:`
//! (§7: every parser boundary; decision 0326 point 21): bytes a proxy
//! served, which nothing has checked before they are read. The first byte
//! says whether the rest is the zip itself (bit 0) or files, each a name
//! and its contents between NULs, zipped here as a proxy zips a module.
//! Whatever is hashed is held to its own hash, and nothing else is.
//!
//! Its seeds are two real modules' zips as Go's proxy serves them, and two
//! files zipped here.
//!
//! Verifies: REQ-ECOSYSTEM-13. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: the CRC32 and the size of every entry's data, recomputed by
//! `zipped`, which writes the input's files into a zip anew with each
//! entry's CRC32 and size, so that the hash is reached past them.

use std::io::Cursor;

use atomos_ecosystem::Integrity;
use atomos_ecosystem::go::hash_of_zip;

/// `input`, names and contents between NULs, as a module's zip: each file
/// below the module's folder, deflated, with its CRC32 and size.
fn zipped(input: &[u8]) -> Vec<u8> {
    let Ok(mut writer) = atomos_archive::zip::Writer::new(Cursor::new(Vec::new())) else {
        return Vec::new();
    };
    let mut parts = input.split(|byte| *byte == 0);
    while let (Some(name), Some(contents)) = (parts.next(), parts.next()) {
        let name = format!("m@v1/{}", String::from_utf8_lossy(name));
        let header = atomos_archive::zip::Header::file(&name);
        if writer
            .put(&header, &mut &contents[..], contents.len() as u64)
            .is_err()
        {
            return Vec::new();
        }
    }
    writer.finish().map(Cursor::into_inner).unwrap_or_default()
}

/// One run.
fn exercise(data: &[u8]) {
    let [choice, input @ ..] = data else {
        return;
    };
    let zip = if choice & 1 == 1 {
        input.to_vec()
    } else {
        zipped(input)
    };
    if let Ok(hash) = hash_of_zip(&zip) {
        assert!(Integrity::GoZip(hash).holds(&zip));
        let mut other = hash;
        other[0] ^= 1;
        assert!(!Integrity::GoZip(other).holds(&zip));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
