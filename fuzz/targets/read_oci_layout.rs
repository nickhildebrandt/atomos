// SPDX-License-Identifier: Apache-2.0

//! An OCI image layout as `atomos_oci::image::read` reads the archive the
//! build packs atomos's own service images into (roadmap M15.27): its
//! `oci-layout`, its index, every manifest and configuration it names and
//! every layer's tar, each blob held to its digest and its size -- read or
//! refused, never a panic. What reads is written again where the writer
//! takes it: the same images, under the same names, each with the same
//! entries and configuration, and the same bytes each time it is written.
//!
//! The input's first byte chooses: even, the rest read as the archive it
//! is, which fuzzes the checks themselves; odd, the rest read as members,
//! each blob named anew by its SHA-256 and the archive written anew around
//! them, which reaches the documents and layers behind the digests the
//! fuzzer's bytes would fail. A member is a byte whose lowest bit says a
//! named document (set) or a blob (clear), a document's name after a byte
//! of its length, then its contents after two bytes of theirs, little
//! endian; in a member's contents `@` and a digit stand for the digest of
//! that blob, counted from 0, and `#` and a digit for its size.
//!
//! What reads is read again as the build reads a layout it kept
//! (`Archive::read`), each layer by its tar's headers alone -- as the
//! build reads the base it packs on -- and names the same images.
//!
//! A layer's own tar keeps the header checksums the fuzzer's bytes give
//! it: what a layer holds is the layer reader's, fuzzed by `read_layer`
//! and `read_tar`; here a layer is a blob among the layout's.
//!
//! Checksums: each blob's SHA-256, the descriptors naming it, and the
//! header checksums of the layout's own tar, recomputed by `sealed`.

use atomos_archive::tar::{Format, Header, Writer};
use atomos_cryptography::digest::{Standard, standard};
use atomos_oci::digest::Digest;
use atomos_oci::image::{Archive, Image, Layer, Layout, Read, read};
use atomos_oci::layer::{Entry, Present};

/// Where an archive's blobs are named, by the hex of their SHA-256.
const BLOBS: &str = "blobs/sha256/";

/// `members` as the archive they say, each blob's digest and size taken
/// anew where a member's contents stand for them and each blob named by
/// its own, the tar's headers and their checksums written by atomos's own
/// writer; none where a member's name does not write.
fn sealed(members: &[u8]) -> Option<Vec<u8>> {
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    let mut blobs: Vec<(String, usize)> = Vec::new();
    let mut rest = members;
    while let Some((&tag, after)) = rest.split_first() {
        let (name, after) = if tag & 1 == 1 {
            let (&length, after) = after.split_first()?;
            let (name, after) = after.split_at_checked(usize::from(length))?;
            (Some(name), after)
        } else {
            (None, after)
        };
        let (length, after) = after.split_first_chunk::<2>()?;
        let (contents, after) = after.split_at_checked(usize::from(u16::from_le_bytes(*length)))?;
        let contents = substituted(contents, &blobs);
        let name = match name {
            Some(name) => name.to_vec(),
            None => {
                let digest = Digest::from(standard(Standard::OciDescriptor, &contents));
                let name = format!("{BLOBS}{}", digest.encoded()).into_bytes();
                blobs.push((digest.to_string(), contents.len()));
                name
            }
        };
        let header = Header::file(&name, contents.len() as u64);
        writer.put(&header, &mut contents.as_slice()).ok()?;
        rest = after;
    }
    writer.finish().ok()
}

/// `contents` with each `@` and digit the digest of that blob of `blobs`,
/// and each `#` and digit its size; any other byte as it is.
fn substituted(contents: &[u8], blobs: &[(String, usize)]) -> Vec<u8> {
    let mut written = Vec::with_capacity(contents.len());
    let mut at = 0;
    while let Some(&byte) = contents.get(at) {
        let blob = (contents.get(at + 1))
            .filter(|digit| digit.is_ascii_digit())
            .and_then(|digit| blobs.get(usize::from(digit - b'0')));
        match (byte, blob) {
            (b'@', Some((digest, _))) => written.extend_from_slice(digest.as_bytes()),
            (b'#', Some((_, size))) => written.extend_from_slice(size.to_string().as_bytes()),
            _ => {
                written.push(byte);
                at += 1;
                continue;
            }
        }
        at += 2;
    }
    written
}

/// What `images` hold, written again by the writer where it takes every
/// layer: read as the same images, and written as the same bytes twice.
fn written_again(images: &[Read]) {
    let mut layers = Vec::new();
    for image in images {
        for (_, entries) in &image.layers {
            let present: Option<Vec<Present>> = (entries.iter())
                .map(|entry| match entry {
                    Entry::Present(present) => Some(present.clone()),
                    Entry::Removed { .. } | Entry::Emptied { .. } => None,
                })
                .collect();
            let Some(Ok(layer)) = present.map(|present| Layer::of(&present)) else {
                return;
            };
            layers.push(layer);
        }
    }
    let mut laid = layers.iter();
    let layout = Layout::new(
        (images.iter())
            .map(|image| {
                let layers = laid.by_ref().take(image.layers.len()).collect();
                let configuration = image.configuration.clone();
                (
                    image.name.clone(),
                    Image {
                        layers,
                        configuration,
                    },
                )
            })
            .collect(),
    );
    let Ok(archive) = layout.archive() else {
        return;
    };
    let again = layout
        .archive()
        .expect("a layout written once is written twice");
    assert_eq!(again.bytes, archive.bytes, "a layout written twice differs");
    let read_again = read(&archive.bytes).expect("a layout written reads");
    assert_eq!(
        read_again.len(),
        images.len(),
        "images written again differ"
    );
    for (before, after) in images.iter().zip(&read_again) {
        assert_eq!(
            after.name, before.name,
            "an image's name written again differs"
        );
        assert_eq!(
            after.configuration, before.configuration,
            "an image's configuration written again differs"
        );
        let entries = |image: &Read| -> Vec<Vec<Entry>> {
            (image.layers.iter())
                .map(|(_, entries)| entries.clone())
                .collect()
        };
        assert_eq!(
            entries(after),
            entries(before),
            "an image's layers written again differ"
        );
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let [choice, rest @ ..] = data else {
        return;
    };
    let archive = if choice & 1 == 0 {
        rest.to_vec()
    } else {
        let Some(archive) = sealed(rest) else {
            return;
        };
        archive
    };
    // As a build reads a layout it kept: each layer by its headers alone,
    // the same images wherever the whole reading reads them.
    let kept = Archive::read(archive.clone());
    if let Ok(images) = read(&archive) {
        let kept = kept.expect("a layout read whole reads by its headers");
        let named = |image: &Read| (image.name.clone(), image.manifest.clone());
        let again: Vec<_> = (kept.images.iter())
            .map(|image| (image.name.clone(), image.manifest.clone()))
            .collect();
        assert_eq!(again, images.iter().map(named).collect::<Vec<_>>());
        written_again(&images);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
