// SPDX-License-Identifier: Apache-2.0

//! The partition a UKI was started from, read from the device path of the
//! device it was loaded from (UEFI 2.11 section 10.3), as systemd's stub
//! reads it: the first hard drive media node of a GPT partition, its
//! signature the partition's unique GUID. The binding reads the path out
//! of the firmware's memory node by node, by the nodes' headers alone
//! (`atomos-uefi`, UE-10); what the nodes hold is read here, from bytes,
//! and fuzzed as a structure the firmware hands over.

/// A node's header: its type, its sub-type and its length, the header's
/// four bytes included (section 10.3.1).
const HEADER: usize = 4;

/// The type of a media node (section 10.3.5).
const MEDIA: u8 = 0x04;

/// The sub-type of a hard drive media node (section 10.3.5.1).
const HARD_DRIVE: u8 = 0x01;

/// A hard drive media node's length: the header, `PartitionNumber`,
/// `PartitionStart`, `PartitionSize`, `PartitionSignature`,
/// `PartitionFormat` and `SignatureType`.
const HARD_DRIVE_LENGTH: usize = 42;

/// Where `PartitionSignature` begins in a hard drive media node.
const SIGNATURE: usize = 24;

/// `PartitionFormat` 0x02: a GPT partition.
const GPT: u8 = 0x02;

/// `SignatureType` 0x02: the signature is the partition's GUID.
const GUID_SIGNATURE: u8 = 0x02;

/// The type of the node that ends a path (section 10.3.1).
const END: u8 = 0x7F;

/// The sub-type of the node that ends the whole path.
const END_ENTIRE: u8 = 0xFF;

/// The unique GUID of the GPT partition `path` names, its bytes as the
/// node stores them: the signature of the first hard drive media node whose
/// format is GPT and whose signature is a GUID, before the node that ends
/// the whole path. `None` where there is none before the end, where a node
/// is shorter than its header or runs past `path`, and where a hard drive
/// node is shorter than its fields.
#[must_use]
pub fn read(path: &[u8]) -> Option<[u8; 16]> {
    let mut rest = path;
    loop {
        let [kind, sub, low, high]: [u8; HEADER] = rest.get(..HEADER)?.try_into().ok()?;
        let length = usize::from(u16::from_le_bytes([low, high]));
        if length < HEADER || (kind, sub) == (END, END_ENTIRE) {
            return None;
        }
        let node = rest.get(..length)?;
        if (kind, sub) == (MEDIA, HARD_DRIVE) {
            let fields: &[u8; HARD_DRIVE_LENGTH] =
                node.get(..HARD_DRIVE_LENGTH)?.try_into().ok()?;
            if fields[40] == GPT && fields[41] == GUID_SIGNATURE {
                return fields.get(SIGNATURE..SIGNATURE + 16)?.try_into().ok();
            }
        }
        rest = rest.get(length..)?;
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::read;

    /// A node of `kind` and `sub`, `data` after its header.
    fn node(kind: u8, sub: u8, data: &[u8]) -> Vec<u8> {
        let length = u16::try_from(data.len() + 4).expect("short");
        [&[kind, sub][..], &length.to_le_bytes(), data].concat()
    }

    /// A hard drive media node of partition 1, `format`, `signature` and
    /// `kind` of signature.
    fn hard_drive(format: u8, kind: u8, signature: [u8; 16]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&2048u64.to_le_bytes());
        data.extend_from_slice(&1_048_576u64.to_le_bytes());
        data.extend_from_slice(&signature);
        data.extend_from_slice(&[format, kind]);
        node(4, 1, &data)
    }

    /// The node that ends the whole path.
    fn end() -> Vec<u8> {
        node(0x7F, 0xFF, &[])
    }

    /// Verifies: REQ-BOOT-274. Technique: partition -- a disk's path to its
    /// GPT partition, one to an MBR partition, one whose signature is no
    /// GUID, none, a hard drive node after the end, one cut short. Oracle:
    /// UEFI 2.11 section 10.3.5.1 -- `PartitionSignature` at 24, the
    /// format at 40 (2: GPT), the signature's type at 41 (2: a GUID).
    #[test]
    fn the_partition_is_the_first_gpt_hard_drive_node_s_signature() {
        // PciRoot, Pci, Sata, then the partition, as OVMF lays a disk out.
        let disk = [
            node(2, 1, &[0xD0, 0x41, 0x03, 0x0A, 0, 0, 0, 0]),
            node(1, 1, &[2, 0x1F]),
            node(3, 0x12, &[0, 0, 0xFF, 0xFF, 0, 0]),
        ]
        .concat();
        let gpt = [&disk[..], &hard_drive(2, 2, [0xAB; 16]), &end()].concat();
        assert_eq!(read(&gpt), Some([0xAB; 16]));
        let two = [
            &disk[..],
            &hard_drive(2, 2, [0xAB; 16]),
            &hard_drive(2, 2, [0xCD; 16]),
            &end(),
        ]
        .concat();
        assert_eq!(read(&two), Some([0xAB; 16]));
        let mbr = [&disk[..], &hard_drive(1, 1, [0xAB; 16]), &end()].concat();
        assert_eq!(read(&mbr), None);
        let no_guid = [&disk[..], &hard_drive(2, 1, [0xAB; 16]), &end()].concat();
        assert_eq!(read(&no_guid), None);
        assert_eq!(read(&[&disk[..], &end()].concat()), None);
        let after = [&disk[..], &end(), &hard_drive(2, 2, [0xAB; 16])].concat();
        assert_eq!(read(&after), None);
        let short = [&disk[..], &node(4, 1, &[0; 30]), &end()].concat();
        assert_eq!(read(&short), None);
        // A node shorter than its header, one past the bytes, no end.
        assert_eq!(read(&[4, 1, 2, 0, 0, 0]), None);
        assert_eq!(read(&[4, 1, 42, 0]), None);
        assert_eq!(read(&[4, 1]), None);
        assert_eq!(read(&disk), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-274. Technique: property -- a GPT partition's
        /// node after any nodes of other types, and any bytes at all.
        /// Oracle: section 10.3.1 -- nodes are walked by their lengths, so
        /// the partition is found whatever comes before it; and the reader
        /// reads within what it is handed, never panicking.
        #[test]
        fn a_partition_after_any_other_nodes_is_found(
            others in proptest::collection::vec(
                (1u8..=3, any::<u8>(), proptest::collection::vec(any::<u8>(), 0..24)),
                0..6,
            ),
            signature in any::<[u8; 16]>(),
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let path: Vec<u8> = others
                .iter()
                .map(|(kind, sub, data)| node(*kind, *sub, data))
                .chain([hard_drive(2, 2, signature), end()])
                .flatten()
                .collect();
            prop_assert_eq!(read(&path), Some(signature));
            let _ = read(&bytes);
        }
    }
}
