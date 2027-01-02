// SPDX-License-Identifier: Apache-2.0

//! What PID 1 reads to find the ESP it booted from and the machine's ID on
//! it (§7: every parser boundary; Q-130): the firmware's variable, a disk's
//! GPT and the file on the ESP -- the module tables of the image's kernel
//! are `read_module_tree`'s -- and what `atomos-pools` reads with the same
//! table reader as the check of a pool's members (Q-370): a table's
//! entries, a partition's name, the labels at the start of a member, whose
//! pool their configuration says they are of, the signatures of other
//! formats, the arguments its units give it, the GUIDs it keeps on the ESP,
//! the list of members there, every ESP of a table, whose machine record
//! PID 1 reads (`esp::record::esps`), the record of the partitions the
//! installer laid out, by which a disk is held whole, the record of a
//! pool's datasets its root carries, and the fact of a dataset whose mount
//! is held, as the pool's unit that says what it lost reads it (roadmap
//! M19.68).
//! Whatever a firmware, a disk or a person put there, each reading ends in an
//! answer or in nothing -- never in a panic, which in PID 1 is a machine that
//! stops before it can say why.
//!
//! A ZFS label is read only where its embedded SHA-256 checksums hold, so
//! an input that begins with `Z` is also laid, past that byte, into four
//! labels as `zpool create` writes them -- noughts where ZFS writes none,
//! the input as the configuration, an uberblock of a transaction group the
//! input's last byte names -- and each block sealed with its checksum as
//! OpenZFS's `zio_checksum_label_verifier` takes it: what reaches the
//! reading of the four together behind the checksums, which no mutation
//! of a fuzzer without comparison feedback forges (archreview-r28 R28-8).
//! The sealing is this harness's own, never the product's.
//!
//! Checksums: the SHA-256 embedded in each block of a ZFS label, which ZFS's
//! `zio_checksum_label_verifier` takes over the block, recomputed by
//! `sealed_labels`.

use atomos_init::esp;
use atomos_pool_members::{laid, member_of, members, tables};
use atomos_pools_model as pools;

/// Where a label's configuration lies, `vl_vdev_phys`.
const CONFIGURATION: std::ops::Range<usize> = (16 << 10)..(128 << 10);

/// Where its ring of uberblocks lies, `vl_uberblock`.
const RING: std::ops::Range<usize> = (128 << 10)..(256 << 10);

/// How long an embedded checksum is, `zio_eck_t`: its magic and four words.
const EMBEDDED: usize = 40;

/// The block `range` of `label`, the label at `at` on its device, sealed
/// with ZFS's embedded checksum in its last 40 bytes: the magic, then the
/// SHA-256 of the block with those four words holding its place on the
/// device -- each word the digest's next eight bytes read big-endian,
/// stored little-endian.
fn sealed(label: &mut [u8], range: std::ops::Range<usize>, at: u64) {
    let block = &mut label[range.clone()];
    let end = block.len() - EMBEDDED;
    block[end..end + 8].copy_from_slice(&0x0210_da7a_b10c_7a11_u64.to_le_bytes());
    let place = at + range.start as u64;
    for (index, word) in [place, 0, 0, 0].into_iter().enumerate() {
        let from = end + 8 + index * 8;
        block[from..from + 8].copy_from_slice(&word.to_le_bytes());
    }
    let digest = atomos_cryptography::digest::content(block);
    for (index, word) in digest.as_chunks::<8>().0.iter().enumerate() {
        let from = end + 8 + index * 8;
        block[from..from + 8].copy_from_slice(&u64::from_be_bytes(*word).to_le_bytes());
    }
}

/// The label at `at` that `zpool create` would write of `data`: its
/// configuration the input's bytes, as many as it holds, its ring one
/// uberblock of the transaction group `txg`, both sealed.
fn label(data: &[u8], at: u64, txg: u64) -> Vec<u8> {
    let mut label = vec![0u8; usize::try_from(pools::LABEL).unwrap_or(0)];
    let room = CONFIGURATION.len() - EMBEDDED;
    let configuration = &data[..data.len().min(room)];
    label[CONFIGURATION.start..CONFIGURATION.start + configuration.len()]
        .copy_from_slice(configuration);
    label[RING.start..RING.start + 8].copy_from_slice(&0x00ba_b10c_u64.to_le_bytes());
    label[RING.start + 16..RING.start + 24].copy_from_slice(&txg.to_le_bytes());
    sealed(&mut label, CONFIGURATION, at);
    sealed(&mut label, RING, at);
    label
}

/// The input's first byte that lays the rest into labels: sealing four
/// labels hashes a megabyte, which every other reading here is spared.
const LABELLED: u8 = b'Z';

/// The four places of a member, each holding the label of `data`, sealed
/// for its place: a creation cut short where the transaction group the
/// input's last byte names is nought, a pool's labels where it is not.
fn sealed_labels(data: &[u8]) {
    let txg = u64::from(data.last().copied().unwrap_or(0) & 3);
    let labels: Vec<(u64, Vec<u8>)> = (0..4)
        .map(|index| {
            let at = index * pools::LABEL;
            (at, label(data, at, txg))
        })
        .collect();
    let labels: Vec<(u64, &[u8])> = labels
        .iter()
        .map(|(at, label)| (*at, label.as_slice()))
        .collect();
    let _ = pools::content(&labels);
}

/// One run: every reader, on the same bytes.
fn exercise(data: &[u8]) {
    if let Some((&LABELLED, rest)) = data.split_first() {
        sealed_labels(rest);
    }
    if let Ok(Some(variable)) = atomos_uefi_variables::Value::read(data) {
        let _ = esp::partition_guid(&variable);
    }
    for block in [512, 4096] {
        if let Some(entries) = atomos_init_interface::partition::entries(data, block) {
            let _ = entries.length();
        }
    }
    let wanted: [u8; 16] = data
        .get(..16)
        .and_then(|head| head.try_into().ok())
        .unwrap_or([0; 16]);
    for size in [0, 16, 128, 256] {
        let _ = esp::partition_number(data, size, wanted);
        let _ = esp::record::esps(data, size);
    }
    for size in [0, 128, 256] {
        for number in [0, 1, 2, 128] {
            let _ = tables::entry(data, size, number);
        }
    }
    // The labels of a member: the bytes as each of the four, and split in
    // four, as ZFS writes one at each place.
    let _ = pools::content(&[(0, data)]);
    let quarter = data.len() / 4;
    let labels: Vec<(u64, &[u8])> = data
        .chunks(quarter.max(1))
        .enumerate()
        .map(|(index, label)| ((index as u64) * pools::LABEL, label))
        .collect();
    let _ = pools::content(&labels);
    // Whose pool a label's configuration says it is of.
    let _ = pools::configuration::identity(data);
    // The bytes as a member, of their own length and of the length their
    // first eight bytes say -- past their end, which is said, not a panic.
    let length = data.len() as u64;
    let _ = pools::signatures::on(&mut std::io::Cursor::new(data), length);
    let size = data
        .get(..8)
        .and_then(|head| head.try_into().ok())
        .map_or(0, u64::from_le_bytes);
    let _ = pools::label_places(size);
    let _ = pools::signatures::on(&mut std::io::Cursor::new(data), size);
    let _ = esp::machine_id(data);
    let _ = esp::fresh_machine_id(wanted);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = esp::guid(text);
        let _ = esp::holds_storage(text);
        let _ = member_of(text);
        let arguments: Vec<String> = text.split(' ').map(str::to_owned).collect();
        if let Ok(pool) = pools::Pool::of(&arguments) {
            let _ = pools::layout(
                &arguments,
                atomos_hardware::redundancy::Layout::of(pool.disks, pool.survives),
            );
        }
        let _ = pools::Asked::of(&arguments);
        // The GUIDs of the pools the machine created, as kept on the ESP.
        let _ = atomos_pool_members::record::read(text);
        // The partitions it may create them on, as listed there.
        let _ = members::read(text);
        // The partitions the installer laid out, as recorded there, by
        // which a disk is held whole (roadmap M7.92).
        let _ = laid::read(text);
        // The record of a pool's datasets, as its root carries it: read,
        // and written as it was read.
        if let Ok(record) = pools::datasets::Record::read("data", text) {
            assert_eq!(record.written(), text, "a record read is written as it was");
        }
        // The fact of a dataset held, its file's name the first line: read,
        // and named and written as it was read.
        if let Some((file, fact)) = text.split_once('\n')
            && let Ok((dataset, held)) = pools::datasets::held::Held::read("data", file, fact)
        {
            assert_eq!(pools::datasets::held::file_name(&dataset), file);
            assert_eq!(held.written(), fact, "a fact read is written as it was");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
