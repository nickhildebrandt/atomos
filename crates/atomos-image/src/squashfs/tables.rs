// SPDX-License-Identifier: Apache-2.0

//! The lookup tables: owners, fragments and extended attributes.
//!
//! All three share a shape. The payload goes into a metadata stream, and the
//! superblock points not at that stream but at an **array of 64-bit offsets**,
//! one per metadata block of it. A reader finds entry *n* by dividing to get
//! the block, following the offset, decompressing, and indexing inside.
//!
//! That indirection is why entries per block matters, and why it is a constant
//! per table rather than a number anybody chooses: it is fixed by the entry
//! size and the 8 KiB metadata block.

use std::collections::BTreeMap;

use super::metadata::{self, BLOCK_SIZE, Reference};
use super::{Compressor, Uncompressed, inode::NO_XATTR};

atomos_error::error! {
    /// Why a table cannot describe what it is given.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Undescribable {
        /// More owners than a 16-bit index reaches.
        #[error(
            "more than 65535 distinct owners in one image; the format stores a 16-bit index in every \
             inode and a 16-bit count in the superblock, and cannot describe that"
        )]
        Owners,
        /// A count wider than its field.
        #[error("{what}: {count}, more than the format can hold")]
        Unheld {
            /// What it counts.
            what: &'static str,
            /// How many.
            count: usize,
        },
        /// An extended attribute of a prefix the format has no number for.
        #[error(
            "an extended attribute named {:?}: squashfs stores the prefix as a number and knows only \
             user., trusted. and security.",
            String::from_utf8_lossy(name)
        )]
        Unprefixed {
            /// Its whole name.
            name: Vec<u8>,
        },
    }
}

/// Owners and groups, deduplicated.
///
/// Inodes store a 16-bit *index* into this table rather than a uid, which is
/// the format's way of keeping a 32-bit number out of every inode. The
/// superblock records how many there are in sixteen bits as well, so a tree
/// with more than 65535 distinct owners cannot be described — and no Debian
/// root filesystem comes close.
#[derive(Debug, Default)]
pub(super) struct Ids {
    /// The ids in the order they were first seen, which is the order the
    /// table stores them in.
    values: Vec<u32>,
    /// The same ids, for looking one up. A root filesystem has millions of
    /// inodes and up to 65535 distinct owners; scanning the list for each
    /// inode would be the writer's slowest loop by a wide margin, for a
    /// question a map answers outright.
    seen: BTreeMap<u32, u16>,
}

impl Ids {
    /// The index for an id, adding it if this is the first time it is seen.
    ///
    /// # Errors
    ///
    /// [`Undescribable::Owners`], if the table would grow past what a 16-bit index
    /// reaches.
    pub(super) fn index_of(&mut self, id: u32) -> Result<u16, Undescribable> {
        if let Some(&found) = self.seen.get(&id) {
            return Ok(found);
        }
        // At most `u16::MAX` of them: the count is recorded in sixteen bits
        // too, and an index the count does not reach is one the kernel refuses.
        let index = u16::try_from(self.values.len())
            .ok()
            .filter(|index| *index < u16::MAX)
            .ok_or(Undescribable::Owners)?;
        self.values.push(id);
        self.seen.insert(id, index);
        Ok(index)
    }

    /// How many distinct ids the table holds. The superblock records it, and
    /// [`Self::index_of`] keeps it below what sixteen bits hold.
    #[must_use]
    pub(super) fn count(&self) -> u16 {
        u16::try_from(self.values.len()).unwrap_or(u16::MAX)
    }

    /// The metadata stream and the block offsets pointing into it.
    ///
    /// # Errors
    ///
    /// [`Uncompressed`].
    pub(super) fn encode(&self, compressor: &dyn Compressor) -> Result<Encoded, Uncompressed> {
        let mut bytes = Vec::with_capacity(self.values.len() * 4);
        for value in &self.values {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        stream_and_index(&bytes, compressor)
    }
}

/// One fragment block: where it is and how large it is on disk.
#[derive(Debug, Clone, Copy)]
pub(super) struct Fragment {
    /// Byte offset in the image.
    pub start: u64,
    /// Size on disk, with [`UNCOMPRESSED`] already set where it applies.
    pub size: u32,
}

/// The bit in a block's on-disk size that says it was stored uncompressed.
///
/// Shared by fragments and by file data blocks: both record their size in a
/// 32-bit field whose bit 24 carries this.
pub(super) const UNCOMPRESSED: u32 = 0x0100_0000;

/// Encode the fragment table.
///
/// # Errors
///
/// [`Uncompressed`].
pub(super) fn encode_fragments(
    fragments: &[Fragment],
    compressor: &dyn Compressor,
) -> Result<Encoded, Uncompressed> {
    let mut bytes = Vec::with_capacity(fragments.len() * 16);
    for fragment in fragments {
        bytes.extend_from_slice(&fragment.start.to_le_bytes());
        bytes.extend_from_slice(&fragment.size.to_le_bytes());
        // Four bytes the format reserves and nothing reads.
        bytes.extend_from_slice(&0u32.to_le_bytes());
    }
    stream_and_index(&bytes, compressor)
}

/// One extended attribute.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Attribute {
    /// The full name, prefix included: `user.foo`, `security.capability`.
    pub name: Vec<u8>,
    /// The value, which is bytes and not text.
    pub value: Vec<u8>,
}

/// Extended attributes, deduplicated by the whole set an inode carries.
///
/// Deduplication is by set rather than by attribute because that is what the
/// format's index addresses: an inode points at "these n pairs", not at each
/// pair. In a Debian root filesystem the same set — one capability, say —
/// recurs across many binaries, so this is most of the saving.
#[derive(Debug, Default)]
pub(super) struct Xattrs {
    /// The key/value stream, flat. It is chopped into metadata blocks only in
    /// [`encode`](Self::encode), because a set's address is a block and an
    /// offset and neither is known until the chopping happens.
    pairs: Vec<u8>,
    /// One entry per distinct set: where it starts in `pairs`, how many pairs,
    /// how many bytes.
    sets: Vec<Set>,
    /// The sets already seen, so an identical one reuses its index. A map,
    /// because a tree of distinct sets -- a layer can give every file one --
    /// would otherwise be a pass over every earlier set for each.
    seen: BTreeMap<Vec<Attribute>, u32>,
}

/// One inode's worth of attributes, as the id table will record it.
#[derive(Debug, Clone, Copy)]
struct Set {
    /// Offset into the flat pair stream.
    at: usize,
    /// How many pairs.
    count: u32,
    /// How many bytes they occupy.
    size: u32,
}

impl Xattrs {
    /// The index for a set of attributes, adding it if new.
    ///
    /// An empty set is [`NO_XATTR`] rather than an index: the format has an
    /// "absent" value, and spending a table entry on an empty set would cost
    /// sixteen bytes per inode for nothing.
    ///
    /// Attributes are sorted and deduplicated, so two inodes carrying the same
    /// attributes in a different order share one entry — which is most of the
    /// saving in a Debian root filesystem, where the same single capability
    /// recurs across many binaries.
    ///
    /// # Errors
    ///
    /// [`Undescribable::Unheld`] if a name or value is larger than its field, and
    /// [`Undescribable::Unprefixed`] if it carries a prefix the format has no number
    /// for.
    pub(super) fn index_of(&mut self, attributes: &[Attribute]) -> Result<u32, Undescribable> {
        if attributes.is_empty() {
            return Ok(NO_XATTR);
        }
        let mut sorted = attributes.to_vec();
        sorted.sort();
        sorted.dedup();

        if let Some(&index) = self.seen.get(&sorted) {
            return Ok(index);
        }

        let at = self.pairs.len();
        for attribute in &sorted {
            let (prefix, prefix_len) = prefix_of(&attribute.name)?;
            let name = &attribute.name[prefix_len..];
            let name_len: u16 = held(name.len(), "the bytes of an attribute's name")?;
            let value_len: u32 = held(attribute.value.len(), "the bytes of an attribute's value")?;

            self.pairs.extend_from_slice(&prefix.to_le_bytes());
            self.pairs.extend_from_slice(&name_len.to_le_bytes());
            self.pairs.extend_from_slice(name);
            self.pairs.extend_from_slice(&value_len.to_le_bytes());
            self.pairs.extend_from_slice(&attribute.value);
        }

        let index: u32 = held(self.sets.len(), "the attribute sets in one image")?;
        self.sets.push(Set {
            at,
            count: u32::try_from(sorted.len()).unwrap_or(u32::MAX),
            size: u32::try_from(self.pairs.len() - at).unwrap_or(u32::MAX),
        });
        self.seen.insert(sorted, index);
        Ok(index)
    }

    /// How many distinct sets there are. The table's own header records it.
    #[must_use]
    pub(super) fn count(&self) -> u32 {
        u32::try_from(self.sets.len()).unwrap_or(u32::MAX)
    }

    /// Whether anything at all carries attributes.
    #[must_use]
    pub(super) fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// The two streams this table needs: the key/value pairs, and the id
    /// entries that point into them.
    ///
    /// # Errors
    ///
    /// [`Uncompressed`].
    pub(super) fn encode(
        &self,
        compressor: &dyn Compressor,
    ) -> Result<(Vec<u8>, Encoded), Uncompressed> {
        let pairs = stream_and_index(&self.pairs, compressor)?;

        let mut ids = Vec::with_capacity(self.sets.len() * 16);
        for set in &self.sets {
            // Which metadata block the set landed in, and how far into it.
            // Dividing works because the chopping is at a fixed uncompressed
            // size, which is the one thing the compressed stream preserves.
            let reference = Reference {
                block: pairs.block_starts[set.at / BLOCK_SIZE],
                offset: u16::try_from(set.at % BLOCK_SIZE).unwrap_or(u16::MAX),
            };
            ids.extend_from_slice(&reference.packed().to_le_bytes());
            ids.extend_from_slice(&set.count.to_le_bytes());
            ids.extend_from_slice(&set.size.to_le_bytes());
        }
        Ok((pairs.stream, stream_and_index(&ids, compressor)?))
    }
}

/// A count as the field the format keeps it in, or what it counts, said with
/// it, where the field is too narrow to hold it.
fn held<T: TryFrom<usize>>(count: usize, what: &'static str) -> Result<T, Undescribable> {
    T::try_from(count).map_err(|_| Undescribable::Unheld { what, count })
}

/// A metadata stream with the offsets of its blocks.
#[derive(Debug)]
pub(super) struct Encoded {
    /// The metadata blocks, as they go into the image.
    pub stream: Vec<u8>,
    /// Where each block begins, relative to the start of the stream. The
    /// caller adds the stream's own position in the image.
    pub block_starts: Vec<u32>,
}

/// Chop a flat byte run into metadata blocks and record where each one begins.
fn stream_and_index(bytes: &[u8], compressor: &dyn Compressor) -> Result<Encoded, Uncompressed> {
    let mut writer = metadata::Writer::new();
    let mut block_starts = Vec::new();
    for chunk in bytes.chunks(BLOCK_SIZE) {
        let at = writer.push(chunk, compressor)?;
        block_starts.push(at.block);
    }
    Ok(Encoded {
        stream: writer.finish(compressor)?,
        block_starts,
    })
}

/// The prefix number the format uses, and how many bytes of the name it took.
///
/// Attributes are stored without their prefix, as a number and the rest. A
/// prefix outside the three the format knows cannot be stored at all — there
/// is no number for it, and dropping the attribute silently would be worse
/// than refusing the tree.
fn prefix_of(name: &[u8]) -> Result<(u16, usize), Undescribable> {
    for (index, prefix) in [&b"user."[..], b"trusted.", b"security."]
        .iter()
        .enumerate()
    {
        if name.starts_with(prefix) {
            return Ok((u16::try_from(index).unwrap_or(0), prefix.len()));
        }
    }
    Err(Undescribable::Unprefixed {
        name: name.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    //! The refusals, which need more inputs than a whole image's worth of
    //! tree would carry.

    use super::{Attribute, Ids, Xattrs};

    #[test]
    fn a_set_of_attributes_seen_again_gets_the_index_it_had() {
        // One entry in the table per distinct set, whichever order its
        // attributes came in: a capability on two binaries is written once.
        let attribute = |name: &str, value: &[u8]| Attribute {
            name: name.as_bytes().to_vec(),
            value: value.to_vec(),
        };
        let capability = attribute("security.capability", b"\x01");
        let label = attribute("user.label", b"a");
        let mut xattrs = Xattrs::default();
        let both = xattrs
            .index_of(&[capability.clone(), label.clone()])
            .expect("a set");
        let alone = xattrs
            .index_of(std::slice::from_ref(&label))
            .expect("another");
        assert_ne!(both, alone);
        assert_eq!(
            xattrs
                .index_of(&[label, capability])
                .expect("the first again"),
            both
        );
        assert_eq!(xattrs.count(), 2);
    }

    #[test]
    fn an_attribute_name_longer_than_its_field_is_refused_and_said() {
        // The name's length is kept in sixteen bits: one past that would be
        // written as another length, and the rest of the table read wrong.
        let mut xattrs = Xattrs::default();
        let name = format!("user.{}", "n".repeat(65_536)).into_bytes();
        let error = xattrs
            .index_of(&[Attribute {
                name,
                value: Vec::new(),
            }])
            .expect_err("too long")
            .to_string();
        assert_eq!(
            error,
            "the bytes of an attribute's name: 65536, more than the format can hold"
        );
        assert!(xattrs.is_empty());
    }

    #[test]
    fn an_id_seen_again_gets_the_index_it_had() {
        let mut ids = Ids::default();
        assert_eq!(ids.index_of(0).unwrap(), 0);
        assert_eq!(ids.index_of(1000).unwrap(), 1);
        assert_eq!(
            ids.index_of(0).unwrap(),
            0,
            "the table would have two roots"
        );
        assert_eq!(ids.count(), 2);
    }

    #[test]
    fn more_owners_than_a_sixteen_bit_index_reaches_is_refused() {
        // Not a limit anybody chose: every inode stores the index in sixteen
        // bits and the superblock the count, so the 65536th distinct owner
        // would be an index the count does not reach -- one the kernel
        // refuses for every inode it owns. The refusal has to say that,
        // because "use fewer users" is not advice anyone can act on without
        // knowing why.
        let mut ids = Ids::default();
        for id in 0..65_535u32 {
            ids.index_of(id).expect("inside the range");
        }
        assert_eq!(ids.count(), 65_535);
        let error = ids.index_of(65_535).expect_err("one too many");
        assert!(
            error.to_string().contains("16-bit index"),
            "{}",
            atomos_error::said(&error)
        );
    }
}
