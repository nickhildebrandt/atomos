// SPDX-License-Identifier: Apache-2.0

//! Inodes: one record per distinct thing in the filesystem.
//!
//! Every inode begins with the same sixteen bytes — type, permissions, the
//! *indices* of its owner and group in the id table, a timestamp and an inode
//! number — and then continues differently for each type.
//!
//! ## Basic and extended
//!
//! Most types come in two forms. The basic one is smaller and its fields are
//! narrower; the extended one exists for what the basic one cannot express: a
//! directory listing over 64 KiB, a file over 4 GiB or one that starts past
//! the 4 GiB mark, and anything at all that carries extended attributes.
//!
//! We emit the basic form whenever it fits, because `mksquashfs` does and the
//! differential test compares structure. The choice is made here, from the
//! values, rather than by the caller: a caller who picked wrong would produce
//! an image that is valid, larger, and structurally unlike the reference for
//! no reason.
//!
//! ## What is not here
//!
//! Block and character devices, sockets and FIFOs. The rootless build sandbox
//! cannot create them in the first place, so an image containing one would be
//! describing something the build could not have seen
//! ([decision 0005]).
//!
//! [decision 0005]: ../../../../docs/decisions/0005-own-squashfs-writer.md

use super::Undescribable;
use super::metadata::Reference;
use super::tables::held;

/// No extended attributes. The format's "absent" value, not an index.
pub(super) const NO_XATTR: u32 = 0xFFFF_FFFF;

/// No fragment: this file's tail is a block of its own.
pub(super) const NO_FRAGMENT: u32 = 0xFFFF_FFFF;

/// What a directory entry says a name refers to.
///
/// The listing stores the *basic* type number even when the inode itself is
/// extended, so this is deliberately a smaller set than the inode types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryType {
    /// A directory.
    Directory,
    /// A regular file.
    File,
    /// A symbolic link.
    Symlink,
}

impl EntryType {
    /// The number the directory entry carries.
    #[must_use]
    pub(super) fn number(self) -> u16 {
        match self {
            Self::Directory => kind::BASIC_DIRECTORY,
            Self::File => kind::BASIC_FILE,
            Self::Symlink => kind::BASIC_SYMLINK,
        }
    }
}

/// The common sixteen bytes.
#[derive(Debug, Clone, Copy)]
pub(super) struct Header {
    /// Permission bits only. The type is implied by the record that follows.
    pub mode: u16,
    /// Index into the id table, not a uid.
    pub uid: u16,
    /// Index into the id table, not a gid.
    pub gid: u16,
    /// Seconds since the epoch. Fixed by the caller, never read from a clock.
    pub mtime: u32,
    /// One-based, assigned in the order inodes are written.
    pub number: u32,
}

/// What an inode describes.
#[derive(Debug)]
pub(super) enum Kind {
    /// A directory, with its listing already written to the directory table.
    Directory(Directory),
    /// A regular file, with its data already written.
    File(File),
    /// A symbolic link.
    Symlink(Symlink),
}

/// A directory listing's size as its inode stores it: the listing's bytes
/// plus three, for a trailing entry that is not really there, so an empty
/// directory has size three. Made only by [`ListingSize::of`], which proves
/// it fits the extended inode's 32 bits; whether it also fits the basic
/// inode's sixteen decides the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ListingSize(u32);

impl ListingSize {
    /// The size of a listing of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Undescribable::Unheld`] where the bytes and the format's three are
    /// more than 32 bits hold.
    pub(super) fn of(bytes: usize) -> Result<Self, Undescribable> {
        held(
            bytes + 3,
            "the bytes of a directory listing, with the three the format adds",
        )
        .map(Self)
    }
}

/// A directory's placement in the directory table.
#[derive(Debug)]
pub(super) struct Directory {
    /// Where its listing begins.
    pub listing: Reference,
    /// How many bytes the listing occupies, as the inode stores it.
    pub size: ListingSize,
    /// How many names refer to this directory: its own entry, its `.`, and one
    /// `..` for each subdirectory.
    pub links: u32,
    /// The inode number of the directory above. The root's parent is itself.
    pub parent: u32,
    /// Index into the extended-attribute table, or [`NO_XATTR`].
    pub xattr: u32,
}

/// A regular file's placement in the data area.
#[derive(Debug)]
pub(super) struct File {
    /// Byte offset of its first whole block.
    pub blocks_start: u64,
    /// The on-disk size of each whole block, in order, with the format's
    /// uncompressed flag already set where it applies.
    pub block_sizes: Vec<u32>,
    /// Which fragment holds the tail, or [`NO_FRAGMENT`].
    pub fragment: u32,
    /// Where the tail sits inside that fragment.
    pub fragment_offset: u32,
    /// The file's size in bytes.
    pub size: u64,
    /// How many names refer to it.
    pub links: u32,
    /// Index into the extended-attribute table, or [`NO_XATTR`].
    pub xattr: u32,
}

/// A symbolic link.
#[derive(Debug)]
pub(super) struct Symlink {
    /// The target, stored verbatim and never resolved.
    pub target: Vec<u8>,
    /// How many names refer to it.
    pub links: u32,
    /// Index into the extended-attribute table, or [`NO_XATTR`].
    pub xattr: u32,
}

/// The type numbers the format uses. The basic and extended forms of one thing
/// are different numbers, not a flag.
pub(super) mod kind {
    /// A directory of the basic form: up to 64 KiB of entries, no index.
    pub(super) const BASIC_DIRECTORY: u16 = 1;
    /// A file of the basic form: under 4 GiB, no sparse blocks, no attributes.
    pub(super) const BASIC_FILE: u16 = 2;
    /// A symbolic link of the basic form, without extended attributes.
    pub(super) const BASIC_SYMLINK: u16 = 3;
    /// A directory of the extended form: larger, indexed, or with attributes.
    pub(super) const EXTENDED_DIRECTORY: u16 = 8;
    /// A file of the extended form: large, sparse, linked twice, or with
    /// attributes.
    pub(super) const EXTENDED_FILE: u16 = 9;
    /// A symbolic link of the extended form, which carries extended attributes.
    pub(super) const EXTENDED_SYMLINK: u16 = 10;
}

/// Encode one inode.
///
/// Returns the bytes as they go into the inode metadata stream.
///
/// # Errors
///
/// [`Undescribable::Unheld`] for a link's target longer than its field.
pub(super) fn encode(header: Header, kind: &Kind) -> Result<Vec<u8>, Undescribable> {
    let mut out = Vec::with_capacity(64);
    match kind {
        Kind::Directory(directory) => encode_directory(&mut out, header, directory),
        Kind::File(file) => encode_file(&mut out, header, file),
        Kind::Symlink(symlink) => encode_symlink(&mut out, header, symlink)?,
    }
    Ok(out)
}

/// The sixteen bytes every inode starts with.
fn push_header(out: &mut Vec<u8>, header: Header, type_number: u16) {
    out.extend_from_slice(&type_number.to_le_bytes());
    out.extend_from_slice(&header.mode.to_le_bytes());
    out.extend_from_slice(&header.uid.to_le_bytes());
    out.extend_from_slice(&header.gid.to_le_bytes());
    out.extend_from_slice(&header.mtime.to_le_bytes());
    out.extend_from_slice(&header.number.to_le_bytes());
}

/// The size a basic directory inode's 16-bit field stores, where the basic
/// form can describe the directory at all.
///
/// The format stores the size *plus three* ([`ListingSize`]), so the usable
/// ceiling is three below what the field holds.
fn basic_directory_size(directory: &Directory) -> Option<u16> {
    // Only the size is narrow. The block a listing starts in is a full 32
    // bits even in the basic form, so a large image does not force every
    // directory into the extended one.
    let ListingSize(size) = directory.size;
    u16::try_from(size)
        .ok()
        .filter(|_| directory.xattr == NO_XATTR)
}

/// A directory's inode, in the basic form where it fits.
fn encode_directory(out: &mut Vec<u8>, header: Header, directory: &Directory) {
    if let Some(size) = basic_directory_size(directory) {
        push_header(out, header, kind::BASIC_DIRECTORY);
        out.extend_from_slice(&directory.listing.block.to_le_bytes());
        out.extend_from_slice(&directory.links.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&directory.listing.offset.to_le_bytes());
        out.extend_from_slice(&directory.parent.to_le_bytes());
        return;
    }

    let ListingSize(size) = directory.size;
    push_header(out, header, kind::EXTENDED_DIRECTORY);
    out.extend_from_slice(&directory.links.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&directory.listing.block.to_le_bytes());
    out.extend_from_slice(&directory.parent.to_le_bytes());
    // No index: the lookup table that lets a reader jump into a large listing
    // is an optimisation for readers, and one we do not write. A reader
    // without it walks the listing, which is what it does anyway for a
    // directory of the sizes we produce.
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&directory.listing.offset.to_le_bytes());
    out.extend_from_slice(&directory.xattr.to_le_bytes());
}

/// Where a file's blocks start and how large it is, in the basic form's
/// 32-bit fields, where the basic form can describe the file at all: no
/// attributes, one name, and both numbers within 32 bits. A file the basic
/// form cannot hold is written in the extended form, never narrowed into
/// the basic one.
fn basic_file_fields(file: &File) -> Option<(u32, u32)> {
    if file.xattr != NO_XATTR || file.links != 1 {
        return None;
    }
    Some((
        u32::try_from(file.blocks_start).ok()?,
        u32::try_from(file.size).ok()?,
    ))
}

/// A file's inode, in the basic form where it fits.
fn encode_file(out: &mut Vec<u8>, header: Header, file: &File) {
    if let Some((blocks_start, size)) = basic_file_fields(file) {
        push_header(out, header, kind::BASIC_FILE);
        out.extend_from_slice(&blocks_start.to_le_bytes());
        out.extend_from_slice(&file.fragment.to_le_bytes());
        out.extend_from_slice(&file.fragment_offset.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
    } else {
        push_header(out, header, kind::EXTENDED_FILE);
        out.extend_from_slice(&file.blocks_start.to_le_bytes());
        out.extend_from_slice(&file.size.to_le_bytes());
        // Sparse: how many bytes were holes. We never write a sparse file, so
        // it is zero rather than absent.
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&file.links.to_le_bytes());
        out.extend_from_slice(&file.fragment.to_le_bytes());
        out.extend_from_slice(&file.fragment_offset.to_le_bytes());
        out.extend_from_slice(&file.xattr.to_le_bytes());
    }
    for size in &file.block_sizes {
        out.extend_from_slice(&size.to_le_bytes());
    }
}

/// How long a link's target is, as its inode's 32-bit field stores it.
fn target_size(bytes: usize) -> Result<u32, Undescribable> {
    held(bytes, "the bytes of a link's target")
}

/// A symbolic link's inode, extended where it carries attributes.
fn encode_symlink(
    out: &mut Vec<u8>,
    header: Header,
    symlink: &Symlink,
) -> Result<(), Undescribable> {
    let size = target_size(symlink.target.len())?;
    let extended = symlink.xattr != NO_XATTR;
    push_header(
        out,
        header,
        if extended {
            kind::EXTENDED_SYMLINK
        } else {
            kind::BASIC_SYMLINK
        },
    );
    out.extend_from_slice(&symlink.links.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&symlink.target);
    if extended {
        // The one place the format puts a field *after* a variable-length
        // body. Writing it before the target produces a symlink whose name is
        // four bytes of index.
        out.extend_from_slice(&symlink.xattr.to_le_bytes());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Checked against the format description: which type number, which field
    //! at which offset, and which form is chosen for which values.

    use super::{
        Directory, File, Header, Kind, ListingSize, NO_FRAGMENT, NO_XATTR, Symlink, encode, kind,
        target_size,
    };
    use crate::squashfs::Undescribable;
    use crate::squashfs::metadata::Reference;

    /// A directory of a listing of `bytes`, without attributes.
    fn directory_of(bytes: usize) -> Directory {
        Directory {
            listing: Reference {
                block: 0,
                offset: 0,
            },
            size: ListingSize::of(bytes).unwrap(),
            links: 2,
            parent: 1,
            xattr: NO_XATTR,
        }
    }

    fn header() -> Header {
        Header {
            mode: 0o755,
            uid: 0,
            gid: 1,
            mtime: 0,
            number: 7,
        }
    }

    fn type_of(bytes: &[u8]) -> u16 {
        u16::from_le_bytes([bytes[0], bytes[1]])
    }

    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([bytes[at], bytes[at + 1]])
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn every_inode_starts_with_the_same_sixteen_bytes() {
        let encoded = encode(
            header(),
            &Kind::Symlink(Symlink {
                target: b"x".to_vec(),
                links: 1,
                xattr: NO_XATTR,
            }),
        )
        .unwrap();
        assert_eq!(u16_at(&encoded, 2), 0o755, "permissions");
        assert_eq!(u16_at(&encoded, 4), 0, "the uid index, not a uid");
        assert_eq!(u16_at(&encoded, 6), 1, "the gid index");
        assert_eq!(u32_at(&encoded, 8), 0, "the time given, not a clock");
        assert_eq!(u32_at(&encoded, 12), 7, "the inode number");
    }

    #[test]
    fn a_small_directory_uses_the_basic_form() {
        let encoded = encode(
            header(),
            &Kind::Directory(Directory {
                listing: Reference {
                    block: 0x1234,
                    offset: 0x56,
                },
                size: ListingSize::of(100).unwrap(),
                links: 2,
                parent: 1,
                xattr: NO_XATTR,
            }),
        )
        .unwrap();
        assert_eq!(type_of(&encoded), kind::BASIC_DIRECTORY);
        assert_eq!(u32_at(&encoded, 16), 0x1234, "where the listing starts");
        assert_eq!(u32_at(&encoded, 20), 2, "the link count");
        assert_eq!(
            u16_at(&encoded, 24),
            103,
            "the size the format stores is three more than the listing"
        );
        assert_eq!(u16_at(&encoded, 26), 0x56, "the offset into the block");
        assert_eq!(u32_at(&encoded, 28), 1, "the parent");
        assert_eq!(encoded.len(), 32);
    }

    /// Requirement: a listing whose size and the format's three fit sixteen
    /// bits takes the basic form, storing it whole, and a larger one the
    /// extended form's 32 bits, never narrowed. Technique: boundary. Oracle:
    /// specification (`squashfs_dir_inode.file_size` is 16 bits,
    /// `squashfs_ldir_inode.file_size` 32).
    #[test]
    fn a_listing_too_large_for_the_narrow_field_uses_the_extended_form() {
        // 65532 plus the format's three is exactly what the field holds; one
        // more is not, and choosing wrong writes a size that wraps to nearly
        // nothing -- a directory the reader then stops walking after a few
        // entries.
        let basic = encode(header(), &Kind::Directory(directory_of(65_532))).unwrap();
        assert_eq!(type_of(&basic), kind::BASIC_DIRECTORY);
        assert_eq!(u16_at(&basic, 24), u16::MAX, "the size, whole");

        let extended = encode(header(), &Kind::Directory(directory_of(65_533))).unwrap();
        assert_eq!(type_of(&extended), kind::EXTENDED_DIRECTORY);
        assert_eq!(u32_at(&extended, 20), 65_536, "the size, whole");
    }

    /// Requirement: a listing's size and the format's three are held to the
    /// extended inode's 32 bits, or the image is refused. Technique:
    /// boundary. Oracle: specification (`squashfs_ldir_inode.file_size`).
    #[test]
    fn a_listings_size_is_held_to_thirty_two_bits_with_the_formats_three() {
        let widest = u32::MAX as usize;
        assert_eq!(ListingSize::of(widest - 3), Ok(ListingSize(u32::MAX)));
        assert_eq!(
            ListingSize::of(widest - 2),
            Err(Undescribable::Unheld {
                what: "the bytes of a directory listing, with the three the format adds",
                count: widest + 1,
            })
        );
    }

    #[test]
    fn a_directory_with_attributes_must_use_the_extended_form() {
        // The basic form has nowhere to put the index, so attributes on a
        // small directory would otherwise be silently dropped.
        let encoded = encode(
            header(),
            &Kind::Directory(Directory {
                listing: Reference {
                    block: 0,
                    offset: 0,
                },
                size: ListingSize::of(10).unwrap(),
                links: 2,
                parent: 1,
                xattr: 3,
            }),
        )
        .unwrap();
        assert_eq!(type_of(&encoded), kind::EXTENDED_DIRECTORY);
        assert_eq!(u32_at(&encoded, 36), 3, "the attribute index");
    }

    #[test]
    fn a_file_carries_one_size_per_whole_block_after_its_fields() {
        let encoded = encode(
            header(),
            &Kind::File(File {
                blocks_start: 96,
                block_sizes: vec![1000, 2000, 3000],
                fragment: NO_FRAGMENT,
                fragment_offset: 0,
                size: 400_000,
                links: 1,
                xattr: NO_XATTR,
            }),
        )
        .unwrap();
        assert_eq!(type_of(&encoded), kind::BASIC_FILE);
        assert_eq!(u32_at(&encoded, 16), 96);
        assert_eq!(u32_at(&encoded, 20), NO_FRAGMENT);
        assert_eq!(u32_at(&encoded, 28), 400_000);
        assert_eq!(
            (
                u32_at(&encoded, 32),
                u32_at(&encoded, 36),
                u32_at(&encoded, 40)
            ),
            (1000, 2000, 3000)
        );
        assert_eq!(encoded.len(), 44);
    }

    /// Requirement: a file whose start and size each fit 32 bits, with one
    /// name and no attributes, takes the basic form, storing both whole; one
    /// past either takes the extended form's 64 bits, never narrowed.
    /// Technique: boundary. Oracle: specification (`squashfs_reg_inode`'s
    /// `start_block` and `file_size` are 32 bits, `squashfs_lreg_inode`'s
    /// 64).
    #[test]
    fn a_file_at_the_edge_of_the_narrow_fields_is_stored_whole_in_either_form() {
        let widest = u64::from(u32::MAX);
        let basic = encode(
            header(),
            &Kind::File(File {
                blocks_start: widest,
                size: widest,
                ..plain_file()
            }),
        )
        .unwrap();
        assert_eq!(type_of(&basic), kind::BASIC_FILE);
        assert_eq!(u32_at(&basic, 16), u32::MAX, "the start, whole");
        assert_eq!(u32_at(&basic, 28), u32::MAX, "the size, whole");

        for (blocks_start, size) in [(widest + 1, widest), (widest, widest + 1)] {
            let extended = encode(
                header(),
                &Kind::File(File {
                    blocks_start,
                    size,
                    ..plain_file()
                }),
            )
            .unwrap();
            assert_eq!(type_of(&extended), kind::EXTENDED_FILE);
            assert_eq!(u64_at(&extended, 16), blocks_start, "the start, whole");
            assert_eq!(u64_at(&extended, 24), size, "the size, whole");
        }
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    /// Requirement: a link's target length is held to its inode's 32 bits,
    /// or the image is refused. Technique: boundary. Oracle: specification
    /// (`squashfs_symlink_inode.symlink_size` is 32 bits).
    #[test]
    fn a_targets_length_is_held_to_thirty_two_bits() {
        let widest = u32::MAX as usize;
        assert_eq!(target_size(widest), Ok(u32::MAX));
        assert_eq!(
            target_size(widest + 1),
            Err(Undescribable::Unheld {
                what: "the bytes of a link's target",
                count: widest + 1,
            })
        );
    }

    #[test]
    fn a_file_that_the_narrow_fields_cannot_describe_uses_the_extended_form() {
        for file in [
            File {
                size: u64::from(u32::MAX) + 1,
                ..plain_file()
            },
            File {
                blocks_start: u64::from(u32::MAX) + 1,
                ..plain_file()
            },
            File {
                links: 2,
                ..plain_file()
            },
            File {
                xattr: 0,
                ..plain_file()
            },
        ] {
            let reason = format!(
                "size {} start {} links {} xattr {}",
                file.size, file.blocks_start, file.links, file.xattr
            );
            let encoded = encode(header(), &Kind::File(file)).unwrap();
            assert_eq!(type_of(&encoded), kind::EXTENDED_FILE, "for {reason}");
        }
    }

    fn plain_file() -> File {
        File {
            blocks_start: 96,
            block_sizes: Vec::new(),
            fragment: 0,
            fragment_offset: 0,
            size: 10,
            links: 1,
            xattr: NO_XATTR,
        }
    }

    #[test]
    fn a_hard_linked_file_is_extended_because_the_basic_form_has_no_link_count() {
        // The basic file inode has no field for it: a hard link written as a
        // basic inode is a file the filesystem thinks has one name.
        let encoded = encode(
            header(),
            &Kind::File(File {
                links: 3,
                ..plain_file()
            }),
        )
        .unwrap();
        assert_eq!(type_of(&encoded), kind::EXTENDED_FILE);
        // After the three 64-bit fields, not where the basic form would have
        // put it: start, size and sparse come first.
        assert_eq!(u32_at(&encoded, 40), 3, "the link count");
    }

    #[test]
    fn a_symlink_stores_its_target_as_bytes_with_a_length() {
        let encoded = encode(
            header(),
            &Kind::Symlink(Symlink {
                target: b"../sbin/init".to_vec(),
                links: 1,
                xattr: NO_XATTR,
            }),
        )
        .unwrap();
        assert_eq!(type_of(&encoded), kind::BASIC_SYMLINK);
        assert_eq!(u32_at(&encoded, 16), 1, "the link count");
        assert_eq!(u32_at(&encoded, 20), 12, "the target length");
        assert_eq!(&encoded[24..], b"../sbin/init");
    }

    #[test]
    fn a_symlink_with_attributes_puts_the_index_after_the_target() {
        // The one field the format places after a variable-length body.
        // Writing it first produces a link whose name begins with four bytes
        // of index.
        let encoded = encode(
            header(),
            &Kind::Symlink(Symlink {
                target: b"/etc".to_vec(),
                links: 1,
                xattr: 5,
            }),
        )
        .unwrap();
        assert_eq!(type_of(&encoded), kind::EXTENDED_SYMLINK);
        assert_eq!(&encoded[24..28], b"/etc");
        assert_eq!(u32_at(&encoded, 28), 5);
    }
}
