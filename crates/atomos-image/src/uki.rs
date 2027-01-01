// SPDX-License-Identifier: Apache-2.0

//! The Unified Kernel Image: kernel, initramfs, command line and metadata in
//! one PE32+ binary that UEFI loads directly.
//!
//! The file is systemd's `linuxx64.efi.stub` with our payloads appended as PE
//! sections. The stub is the program the firmware actually starts; it finds
//! the sections by name, sets up the command line and hands control to the
//! kernel. Nothing here interprets the payloads — this module's whole job is
//! to put bytes into a PE binary in a way the firmware will accept.
//!
//! **Why we write the PE ourselves.** §3 forbids invoking an external command
//! on any build path, so `ukify` and `objcopy` are out. That is less of a loss
//! than it sounds: appending a section is a short, closed operation on a format
//! that has not changed in thirty years, and the alternative is a build that
//! fails differently depending on which binutils the operator has.
//!
//! **What is deliberately not here.** No section is emitted that the operator
//! did not ask for, and no section name can be spelled freely: [`Section`] is
//! an enumeration of what a UKI may contain, so a typo cannot produce an image
//! that builds, signs, boots, and silently ignores its command line (§11b).
//!
//! The output is a pure function of its inputs — the same stub and the same
//! payloads give the same bytes, every time (§13).
//!
//! **What bounds what is read.** An image may be anyone's -- the installer's
//! and `atomos test`'s are named on a command line -- so no size it states is
//! allocated. What [`carried`] reads is a slice of the image, on the section
//! table [`pe::read`] holds to the file: at most 65,535 entries, each whole
//! in the file, as is every section's data. The writer takes a stub of at
//! most 16 MiB (`STUB_LIMIT`), whose sections end loaded by 2 GiB
//! (`SECTION_END_LIMIT`), whose headers it holds, and whose file alignment
//! is the PE format's, at most 64 KiB (`FILE_ALIGNMENTS`): the padding it
//! writes before a section it adds is less than that, and the image it
//! makes is the stub, the payloads it is given and that padding, at most
//! [`MAX_IMAGE_SIZE`].

use std::collections::BTreeSet;

use crate::pe::{self, SECTION_HEADER_SIZE};

/// The largest `.efi` there can be.
///
/// Not an empirical figure and not a policy: a PE image says where each
/// section is in the file, and how large it is, in 32-bit numbers, so a file
/// past them cannot be described by its own headers. FAT32's largest file is
/// the same number, which was the reason once (decision 0002); since the
/// system left the UKI for a slot of its own (decision 0061), a UKI is a
/// kernel, a small initramfs and a command line, and no file a build makes
/// comes near it.
pub const MAX_IMAGE_SIZE: u64 = 4 * 1024 * 1024 * 1024 - 1;

/// A section a Unified Kernel Image may carry.
///
/// Closed on purpose. The UEFI stub looks its payloads up by name, so a
/// misspelled name does not fail: it produces an image that builds, signs and
/// boots with the section silently absent. Naming them in the type means the
/// compiler rejects what firmware would merely ignore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    /// `.linux` — the kernel image.
    Linux,
    /// `.initrd` — the initramfs archive.
    Initrd,
    /// `.cmdline` — the kernel command line, as text.
    Cmdline,
    /// `.osrel` — `os-release` contents, so the boot menu can name the entry.
    OsRelease,
    /// `.uname` — the kernel version string, as `uname -r` would print it.
    Uname,
    /// `.claims` — what the configuration claims of the system, as the test
    /// daemon reads it: what `atomos test` asks of an image it did not build.
    /// The stub reads no section it does not know.
    Claims,
    /// `.nets` — the networks the configuration declares, and their sockets.
    Networks,
    /// `.world` — what the configuration expects of the world beyond its
    /// public network.
    World,
    /// `.breaks` — how each claim is shown able to fail where its kind does
    /// not say (Q-230), for a test that breaks what it asked.
    Breakers,
    /// `.pcrpkey` — the public half of the key the image's PCR policy is
    /// signed with, in PEM: what a secret is sealed to on the machine, so
    /// that every image signed with the key opens it ([`crate::pcr`]).
    PcrPublicKey,
    /// `.pcrsig` — the signed PCR policy: PCR 11 as the stub measures this
    /// image, at each moment of the boot a secret may be opened, signed
    /// ([`crate::pcr`]). The one section the stub does not measure.
    PcrSignature,
    /// `.profile` -- what a profile of a multi-profile image says of itself,
    /// `ID=` and `TITLE=` as `os-release` says them (the UAPI Group's UKI
    /// specification, systemd 257): never given as a payload of its own, but
    /// as the first section of a [`Profile`], which it begins.
    Profile,
}

impl Section {
    /// Every section a UKI may carry.
    pub const ALL: [Self; 12] = [
        Self::Linux,
        Self::Initrd,
        Self::Cmdline,
        Self::OsRelease,
        Self::Uname,
        Self::Claims,
        Self::Networks,
        Self::World,
        Self::Breakers,
        Self::PcrPublicKey,
        Self::PcrSignature,
        Self::Profile,
    ];

    /// The name as it appears in the PE section table.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Linux => ".linux",
            Self::Initrd => ".initrd",
            Self::Cmdline => ".cmdline",
            Self::OsRelease => ".osrel",
            Self::Uname => ".uname",
            Self::Claims => ".claims",
            Self::Networks => ".nets",
            Self::World => ".world",
            Self::Breakers => ".breaks",
            Self::PcrPublicKey => ".pcrpkey",
            Self::PcrSignature => ".pcrsig",
            Self::Profile => ".profile",
        }
    }
}

/// One section and the bytes it carries.
#[derive(Debug)]
pub struct Payload<'a> {
    /// Which section this is.
    pub section: Section,
    /// Its contents, written verbatim.
    pub data: &'a [u8],
}

/// One profile of a multi-profile UKI (the UAPI Group's UKI specification,
/// systemd 257): a `.profile` section and the sections after it, up to the
/// next `.profile`, which the stub takes in place of the base's -- the
/// sections before the first `.profile` -- when the profile is the one
/// started. Profiles are numbered from nought in the order they are written;
/// systemd-boot lists each as an entry of its own, `<file>@<ID>` -- the
/// `ID=` its `.profile` says, or its number where it says none -- but for
/// the first, and the stub measures the profile's `.profile` and its own
/// sections into PCR 11 with the base's others, so every profile has a PCR 11
/// of its own ([`crate::pcr::measured`]).
#[derive(Debug)]
pub struct Profile<'a> {
    /// What its `.profile` says: `ID=` and `TITLE=` lines, and nothing
    /// else ([`Error::ProfileSays`]).
    pub metadata: &'a [u8],
    /// The sections it carries in place of the base's.
    pub sections: &'a [Payload<'a>],
}

atomos_error::error! {
    /// What can go wrong assembling an image.
    #[derive(Debug)]
    pub enum Error {
        /// The stub is not a PE32+ binary we can extend.
        #[error("uki: the stub is not usable: {0}")]
        Stub(String),

        /// The stub's headers have no room for another section entry.
        ///
        /// Not a size problem and not fixable by making the payloads smaller: the
        /// section table lives in the space before the first section's data, and
        /// that space is fixed when the stub is linked.
        #[error(
            "uki: the stub has room for {capacity} sections and already uses {used}, \
             so {wanted} more do not fit. This is a property of the stub, not of the \
             payloads -- a stub built with more header room is the only fix"
        )]
        NoHeaderRoom {
            /// How many section entries the stub's headers can hold.
            capacity: u16,
            /// How many it already uses.
            used: u16,
            /// How many we were asked to add.
            wanted: usize,
        },

        /// The same section was given twice.
        #[error("uki: section {0} was given twice; the firmware would read only one of them")]
        Duplicate(&'static str),

        /// The result would be past what a PE image's headers can describe.
        #[error(
            "uki: the image would be {size} bytes and the limit is {MAX_IMAGE_SIZE}. \
             A PE image says where its sections are in the file in 32-bit numbers, so a \
             larger one cannot describe itself: the payloads have to be smaller"
        )]
        TooLarge {
            /// The size the finished image would have had.
            size: u64,
        },

        /// Loaded, the result would span more memory than a PE image can say.
        ///
        /// Reached before [`Error::TooLarge`] by an image just under its limit:
        /// each section starts on a page of its own in memory and only on a sector
        /// in the file, so the image in memory runs ahead of the file.
        #[error(
            "uki: loaded, the image would span {size} bytes of memory, and a PE image's size \
             is a 32-bit number. Each section starts on a page of its own in memory, so the \
             image in memory is larger than the file: the payloads have to be smaller"
        )]
        TooLargeLoaded {
            /// The memory the loaded image would have spanned.
            size: u64,
        },

        /// What was to be read is not a UKI, or not a whole one.
        #[error("uki: this is not an image that can be read: {0}")]
        Unreadable(String),

        /// The image carries no section by that name.
        #[error("uki: the image carries no {0} section")]
        Missing(&'static str),

        /// `.profile` given as a section of its own, in the base or within a
        /// profile: it would begin a profile nobody described.
        #[error(
            "uki: .profile was given as a section of its own; it begins a profile, so a profile is \
             given whole, its .profile and the sections it carries in place of the base's"
        )]
        Misplaced,

        /// A profile's `.profile` says more than its `ID=` and `TITLE=`: the keys
        /// systemd's stub acts on beyond them change what a start trusts -- from
        /// release 263 a `TOFU=` token has it trust unsigned add-ons on first use
        /// (src/boot/tofu.c@v263) -- and no profile of atomos's asks for any.
        #[error(
            "uki: profile {profile}'s .profile says {key}, and a profile says its ID= and TITLE= \
             alone -- systemd's stub acts on more, a TOFU= token from release 263 trusting unsigned \
             add-ons on first use"
        )]
        ProfileSays {
            /// The profile, counted from nought in the order given.
            profile: usize,
            /// The key of the line that says more, as far as its `=`, or the
            /// whole line where it has none.
            key: String,
        },

        /// A profile asked of an image that does not carry it.
        #[error(
            "uki: the image carries no profile {asked}, counted from nought; it carries {carried} in all"
        )]
        NoProfile {
            /// The profile asked for, counted from nought.
            asked: u32,
            /// How many it carries: one, the base alone, where it has no
            /// `.profile`.
            carried: u32,
        },
    }
}

/// What an image carries in `section`, read out of the finished file, as
/// the profile that starts by default -- profile nought, the system's --
/// sees it ([`carried_in`]).
///
/// What `atomos test` asks of an image it is handed: the claims and the
/// networks are in sections of their own, so nothing has to boot to know what
/// is to be asked.
///
/// # Errors
///
/// [`Error::Unreadable`] for a file that is not a PE image or is cut short,
/// [`Error::Missing`] for one without the section.
pub fn carried(image: &[u8], section: Section) -> Result<&[u8], Error> {
    carried_in(image, section, 0)
}

/// What an image carries in `section` as its profile `profile` sees it:
/// the profile's own section where it carries one, the base's where not --
/// as systemd's stub takes them.
///
/// # Errors
///
/// As [`carried`], and [`Error::NoProfile`] for a profile the image does
/// not carry.
pub fn carried_in(image: &[u8], section: Section, profile: u32) -> Result<&[u8], Error> {
    located(image, section.word(), profile)?
        .map(|located| located.stored)
        .ok_or(Error::Missing(section.word()))
}

/// How many profiles an image carries: as many as its `.profile` sections,
/// and one -- the base, profile nought -- where it has none.
///
/// # Errors
///
/// [`Error::Unreadable`] for a file that is not a PE image or is cut short.
pub fn profiles(image: &[u8]) -> Result<u32, Error> {
    let described = pe::read(image)
        .map_err(unreadable)?
        .sections
        .iter()
        .filter(|section| named(section.name, Section::Profile.word()))
        .count();
    Ok(u32::try_from(described).unwrap_or(u32::MAX).max(1))
}

/// The machine a PE image is for, as its COFF header says it: x86-64's,
/// the one machine atomos builds for (`IMAGE_FILE_MACHINE_AMD64`).
const MACHINE: u16 = 0x8664;

/// The size of the DOS header systemd-boot reads whole first
/// (`DosFileHeader`): where it points is past it.
const DOS_HEADER: usize = 64;

/// The part of the PE headers systemd-boot reads whole where the DOS header
/// points (`PeFileHeader`): the PE signature, the COFF header and the 72
/// bytes every PE32 and PE32+ optional header begins with.
const PE_HEADER: usize = 4 + 20 + 72;

/// Whether systemd-boot 257 takes `image` for a PE image of this machine,
/// whose sections it then reads (`pe_section_table_from_file`): the DOS
/// header whole, `MZ`, pointing past itself; there, the PE signature, x86-64
/// as the machine, a section at least, a PE32 or PE32+ optional header; and
/// the section table whole. A file it refuses is no entry of its menu. Its
/// bound on the table, 16 MiB (`SECTION_TABLE_BYTES_MAX`), no table reaches:
/// at most 65,535 sections of 40 bytes each.
#[must_use]
pub fn native(image: &[u8]) -> bool {
    let u16_at = |offset: usize| {
        image
            .get(offset..)
            .and_then(<[u8]>::first_chunk)
            .map(|bytes| u16::from_le_bytes(*bytes))
    };
    let pe = image
        .get(0x3C..)
        .and_then(<[u8]>::first_chunk)
        .map(|bytes| u32::from_le_bytes(*bytes))
        .and_then(|pe| usize::try_from(pe).ok())
        .filter(|pe| image.get(..2) == Some(b"MZ".as_slice()) && *pe >= DOS_HEADER);
    let Some(pe) = pe.filter(|pe| {
        pe.checked_add(PE_HEADER)
            .is_some_and(|end| end <= image.len())
    }) else {
        return false;
    };
    // Within the headers read whole above.
    let field = |offset: usize| u16_at(pe + offset).unwrap_or_default();
    let (machine, count, optional, magic) = (field(4), field(6), field(20), field(24));
    let table = usize::from(count) * SECTION_HEADER_SIZE;
    image.get(pe..pe + 4) == Some(b"PE\0\0".as_slice())
        && machine == MACHINE
        && count > 0
        && matches!(magic, 0x10B | 0x20B)
        && pe + 24 + usize::from(optional) + table <= image.len()
}

/// How much of a file is read first for [`menu_part`]: where a UKI's headers
/// and section table are, a page.
const FIRST_READ: u64 = 4096;

/// How far the start of a PE image is to be read for its headers and its
/// section table to be whole, as far as `head`, what is read of it, says;
/// none where it says no PE image.
fn headers_wanted(head: &[u8]) -> Option<usize> {
    let pe = head
        .get(0x3C..)
        .and_then(<[u8]>::first_chunk)
        .map(|bytes| u32::from_le_bytes(*bytes))
        .and_then(|pe| usize::try_from(pe).ok())?;
    let fixed = pe.checked_add(24)?;
    let Some(coff) = head.get(pe..fixed) else {
        return Some(fixed);
    };
    let count = usize::from(u16::from_le_bytes([coff[6], coff[7]]));
    let optional = usize::from(u16::from_le_bytes([coff[20], coff[21]]));
    fixed
        .checked_add(optional)?
        .checked_add(count * SECTION_HEADER_SIZE)
}

/// What the one model of systemd-boot's menu reads of a UKI
/// ([`crate::boot_entries::of_uki`]), from a file of `length` bytes that
/// `read` reads a part of at a time -- so that a UKI is never held whole to
/// make its entries (roadmap M9.84): its headers and its section table
/// whole, and the bytes of each `.osrel` and `.profile`, laid after them
/// with the table pointing at where they are laid and its size in the file
/// what is laid, without the file's padding; every other section the file
/// holds whole held as holding nothing -- its size in the file and where
/// it is made nought, as nothing of the menu reads it, so that the part's
/// every section lies inside it as [`pe::read`] holds them to -- and a
/// section the file holds less of than its table says pointing past the
/// end, so that the part reads as cut short as the file does. A file whose
/// headers say no PE image is as much of its start as the first read takes.
///
/// # Errors
///
/// What `read` fails with.
pub fn menu_part<E>(
    length: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<Vec<u8>, E> {
    let mut part = vec![0; usize::try_from(length.min(FIRST_READ)).unwrap_or_default()];
    read(0, &mut part)?;
    // The COFF header first where the DOS header points past the first
    // read, then the section table it says.
    for _ in 0..2 {
        let had = part.len();
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let wanted = headers_wanted(&part).map_or(had, |wanted| wanted.min(length));
        if wanted > had {
            part.resize(wanted, 0);
            read(had as u64, &mut part[had..])?;
        }
    }
    let Ok((table_at, sections)) = located_table(&part) else {
        return Ok(part);
    };
    for (index, (name, size, raw, pointer)) in sections.into_iter().enumerate() {
        let entry = table_at + index * SECTION_HEADER_SIZE;
        let pointing = entry + 20;
        if !(named(name, Section::OsRelease.word()) || named(name, Section::Profile.word())) {
            let whole = u64::from(pointer)
                .checked_add(u64::from(raw))
                .is_some_and(|end| end <= length);
            if whole {
                put32(&mut part, entry + 16, 0);
                put32(&mut part, pointing, 0);
            } else {
                put32(&mut part, pointing, u32::MAX);
            }
            continue;
        }
        let held = u64::from(size.min(raw));
        let at = part.len();
        let laid = u32::try_from(at).ok().filter(|_| {
            u64::from(pointer)
                .checked_add(held)
                .is_some_and(|end| end <= length)
        });
        let Some(laid) = laid else {
            // Past the end of the file: past the end of the part too.
            put32(&mut part, pointing, u32::MAX);
            continue;
        };
        let stored = u32::try_from(held).unwrap_or_default();
        let held = usize::try_from(held).unwrap_or_default();
        part.resize(at + held, 0);
        read(u64::from(pointer), &mut part[at..])?;
        // What the part stores of it, without the file's padding: the
        // part ends with it.
        put32(&mut part, entry + 16, stored);
        put32(&mut part, pointing, laid);
    }
    Ok(part)
}

/// A section found in an image by its name: the bytes the file holds of it,
/// and how large it is loaded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Located<'a> {
    /// What the file holds of it: as much of its loaded size as the file
    /// stores, without the padding the file aligns it with.
    pub(crate) stored: &'a [u8],
    /// Its size loaded, `VirtualSize`: past what the file stores, the
    /// loader fills it with noughts.
    pub(crate) loaded: u32,
}

/// Whether the eight bytes of a section table's `name` say `word`.
fn named(name: [u8; 8], word: &str) -> bool {
    let end = name.iter().position(|byte| *byte == 0).unwrap_or(8);
    name.get(..end) == Some(word.as_bytes())
}

/// What a reading of the PE headers refused, as this module says it.
fn unreadable(error: pe::Error) -> Error {
    Error::Unreadable(atomos_error::said(&error))
}

/// One entry of a section table: the eight bytes of its name, its size
/// loaded, `VirtualSize`, its size in the file, `SizeOfRawData`, and where in
/// the file it is, `PointerToRawData`.
type Entry = ([u8; 8], u32, u32, u32);

/// Every entry of `image`'s section table, in its order, and where the
/// table is: read from its headers alone, so that [`menu_part`] finds the
/// sections it lays from a part of the file that holds none of their bytes
/// -- what [`pe::read`] holds to the input first.
///
/// # Errors
///
/// [`Error::Unreadable`] for a file that is not a PE image or is cut short.
fn located_table(image: &[u8]) -> Result<(usize, Vec<Entry>), Error> {
    let bad = |why: &str| Error::Unreadable(why.to_owned());
    let at = |offset: usize, len: usize| image.get(offset..offset.checked_add(len)?);
    let u16_at = |offset: usize| at(offset, 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at =
        |offset: usize| at(offset, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if at(0, 2) != Some(b"MZ".as_slice()) {
        return Err(bad("no MZ signature"));
    }
    let pe = u32_at(0x3C)
        .and_then(|pe| usize::try_from(pe).ok())
        .ok_or_else(|| bad("too short"))?;
    if at(pe, 4) != Some(b"PE\0\0".as_slice()) {
        return Err(bad("no PE signature where the MZ header points"));
    }
    let count = u16_at(pe + 6).ok_or_else(|| bad("no COFF header"))?;
    let optional = u16_at(pe + 20).ok_or_else(|| bad("no COFF header"))?;
    let table = pe + 24 + usize::from(optional);
    let entries = (0..usize::from(count))
        .map(|index| {
            let entry = table + index * SECTION_HEADER_SIZE;
            match (
                at(entry, 8).and_then(|name| <[u8; 8]>::try_from(name).ok()),
                u32_at(entry + 8),
                u32_at(entry + 16),
                u32_at(entry + 20),
            ) {
                (Some(name), Some(size), Some(raw), Some(pointer)) => {
                    Ok((name, size, raw, pointer))
                }
                _ => Err(bad("a section header is cut short")),
            }
        })
        .collect::<Result<_, _>>()?;
    Ok((table, entries))
}

/// What the file holds of `section`: as much of its loaded size as the
/// file stores -- what was put there is the section's own size, and the
/// file pads it to its alignment.
fn stored<'a>(section: &pe::Section<'a>) -> Located<'a> {
    let length = section.data.len().min(section.virtual_size as usize);
    Located {
        // Within: no longer than the data the reader held to the file.
        stored: &section.data[..length],
        loaded: section.virtual_size,
    }
}

/// The section of `image` named `word` as its profile `profile` sees it --
/// any section of the table, the stub's own among them -- where there is
/// one. As systemd 257's stub finds them (`pe_locate_profile_sections`):
/// the base is every section before the first `.profile`, profile `n` the
/// `n`th `.profile`, counted from nought, and the sections after it up to
/// the next; the profile's own section where it carries one, else the
/// base's, the first of a name in either. An image without a `.profile` is
/// its base alone, profile nought.
///
/// # Errors
///
/// [`Error::Unreadable`] for a file that is not a PE image or is cut short,
/// and [`Error::NoProfile`] for a profile it does not carry.
pub(crate) fn located<'a>(
    image: &'a [u8],
    word: &str,
    profile: u32,
) -> Result<Option<Located<'a>>, Error> {
    let sections = pe::read(image).map_err(unreadable)?.sections;
    let starts: Vec<usize> = sections
        .iter()
        .enumerate()
        .filter(|(_, section)| named(section.name, Section::Profile.word()))
        .map(|(index, _)| index)
        .collect();
    let base = starts.first().copied().unwrap_or(sections.len());
    let own = match usize::try_from(profile).ok().and_then(|at| starts.get(at)) {
        Some(&start) => {
            let end = starts
                .iter()
                .copied()
                .find(|&next| next > start)
                .unwrap_or(sections.len());
            &sections[start..end]
        }
        None if profile == 0 && starts.is_empty() => &[],
        None => {
            return Err(Error::NoProfile {
                asked: profile,
                carried: u32::try_from(starts.len()).unwrap_or(u32::MAX).max(1),
            });
        }
    };
    Ok(own
        .iter()
        .chain(&sections[..base])
        .find(|section| named(section.name, word))
        .map(stored))
}

/// Append `payloads` to `stub`, and the start of one more section — `last` —
/// whose contents are whatever the caller appends to the image next.
/// [`Open::close`] then takes that as the section, lays `profiles` out after
/// it -- each its `.profile` and its sections, in order -- and finishes the
/// headers. Without `profiles` the image is its base alone, one profile.
///
/// For the section written last: the initramfs, written once, where it
/// stays, rather than written and then copied in. It belongs to the base,
/// so the profiles follow it: the stub takes every section before the first
/// `.profile` as the base.
///
/// # Errors
///
/// [`Error`], which says which thing went wrong and, where it is a property of
/// the stub rather than of the input, says that too.
pub fn open<'a>(
    stub: &[u8],
    payloads: &[Payload<'_>],
    last: Section,
    profiles: &'a [Profile<'a>],
) -> Result<(Vec<u8>, Open<'a>), Error> {
    open_within(stub, (payloads, last, profiles), MAX_IMAGE_SIZE)
}

/// The stub a UKI was made from: the image without the sections this module
/// added, and without a signature -- what [`open`] takes to make it again.
///
/// The sections added are known by their names, which are [`Section`]'s and
/// none of the stub's, and are the table's last: what is before the first of
/// them in the file is the stub's, and the headers are given back what adding
/// them changed -- the count, the image's size, the initialised data -- with
/// the certificate table a signature hangs from taken away. Equal to the stub
/// it was made from but for the zeroes that aligned its end, which [`open`]
/// lays out the same: made again from the same payloads, the image is the same
/// bytes.
///
/// # Errors
///
/// [`Error::Unreadable`] for a file that is not a PE image a stub of
/// systemd's and sections of this module's make.
pub fn stub_of(image: &[u8]) -> Result<Vec<u8>, Error> {
    let bad = |why: &str| Error::Unreadable(why.to_owned());
    let headers = pe::read(image).map_err(unreadable)?;
    if headers.optional_header.kind != pe::Kind::Pe32Plus {
        return Err(bad("it is not a 64-bit PE image"));
    }
    let ours = |section: &pe::Section<'_>| {
        Section::ALL
            .iter()
            .any(|known| named(section.name, known.word()))
    };
    let first = (0..headers.file_header.number_of_sections)
        .zip(&headers.sections)
        .find_map(|(index, section)| ours(section).then_some(index))
        .ok_or_else(|| bad("it has no section a UKI carries"))?;
    let added = &headers.sections[usize::from(first)..];
    if !added.iter().all(ours) {
        return Err(bad("a section of the stub's after the UKI's own"));
    }
    let opening = &added[0];
    let start_in_file = opening.pointer_to_raw_data as usize;
    let table_end = headers.section_table_end();
    if start_in_file < table_end {
        return Err(bad(
            "its first section of a UKI's begins inside its headers",
        ));
    }
    // Past what a u32 says, the initialised data's size saturates to nought
    // either way.
    let added_raw = added
        .iter()
        .map(|section| u64::from(section.size_of_raw_data))
        .sum::<u64>();
    let added_raw = u32::try_from(added_raw).unwrap_or(u32::MAX);

    // Within: every section's data is in the file, as the reader held it,
    // and the headers end before the first's.
    let mut stub = image[..start_in_file].to_vec();
    stub[opening.at..table_end].fill(0);
    let count = headers.file_header.at + pe::NUMBER_OF_SECTIONS;
    stub[count..count + 2].copy_from_slice(&first.to_le_bytes());
    let optional = headers.optional_header.at;
    put32(
        &mut stub,
        optional + pe::SIZE_OF_IMAGE,
        opening.virtual_address,
    );
    let initialised = headers
        .optional_header
        .size_of_initialised_data
        .saturating_sub(added_raw);
    put32(
        &mut stub,
        optional + pe::SIZE_OF_INITIALISED_DATA,
        initialised,
    );
    // The certificate table: a signature is over the whole image, and the
    // image made again is signed again, if at all.
    if let Some(table) = headers
        .optional_header
        .directories
        .get(pe::CERTIFICATE_TABLE)
    {
        stub[table.at..table.at + 8].fill(0);
    }
    put32(&mut stub, optional + pe::CHECKSUM, 0);
    Ok(stub)
}

/// Before anything is laid out, not after it is built: an image that cannot
/// exist should be refused without first being assembled in memory. The sum
/// is an underestimate -- alignment padding comes on top -- so a payload set
/// that passes here can still be refused when it is closed, and one refused
/// here could never have fitted.
fn declared_within(
    stub: &[u8],
    payloads: &[Payload<'_>],
    profiles: &[Profile<'_>],
    limit: u64,
) -> Result<(), Error> {
    let carried = profiles
        .iter()
        .flat_map(|profile| profile.sections)
        .chain(payloads);
    let declared: u64 = stub.len() as u64
        + carried.map(|p| p.data.len() as u64).sum::<u64>()
        + profiles
            .iter()
            .map(|profile| profile.metadata.len() as u64)
            .sum::<u64>();
    if declared > limit {
        return Err(Error::TooLarge { size: declared });
    }
    Ok(())
}

/// Each section given once in the base and once in each profile -- the
/// stub reads the first of a name, and the firmware would carry the other
/// unread -- and `.profile` nowhere but where a profile begins.
fn given_once(
    payloads: &[Payload<'_>],
    last: Section,
    profiles: &[Profile<'_>],
) -> Result<(), Error> {
    let base = payloads.iter().map(|payload| payload.section).chain([last]);
    for sections in
        std::iter::once(base.collect::<Vec<_>>()).chain(profiles.iter().map(|profile| {
            profile
                .sections
                .iter()
                .map(|payload| payload.section)
                .collect()
        }))
    {
        let mut seen = BTreeSet::new();
        for section in sections {
            if section == Section::Profile {
                return Err(Error::Misplaced);
            }
            if !seen.insert(section) {
                return Err(Error::Duplicate(section.word()));
            }
        }
    }
    Ok(())
}

/// Each profile's `.profile` its `ID=` and `TITLE=` lines alone
/// ([`Error::ProfileSays`]), beside lines that say nothing -- empty, or a
/// comment, as the environment file's form the stub reads it in has them:
/// what a profile may say is named, so that no key the stub acts on beyond
/// them -- `TOFU=` among them -- is ever written.
fn said_alone(profiles: &[Profile<'_>]) -> Result<(), Error> {
    for (profile, given) in profiles.iter().enumerate() {
        for line in given.metadata.split(|byte| *byte == b'\n') {
            if line.is_empty()
                || line.starts_with(b"#")
                || line.starts_with(b"ID=")
                || line.starts_with(b"TITLE=")
            {
                continue;
            }
            let key = line
                .iter()
                .position(|byte| *byte == b'=')
                .map_or(line, |at| &line[..=at]);
            return Err(Error::ProfileSays {
                profile,
                key: String::from_utf8_lossy(key).into_owned(),
            });
        }
    }
    Ok(())
}

/// [`open`], with the size limit as an argument.
fn open_within<'a>(
    stub: &[u8],
    (payloads, last, profiles): (&[Payload<'_>], Section, &'a [Profile<'a>]),
    limit: u64,
) -> Result<(Vec<u8>, Open<'a>), Error> {
    given_once(payloads, last, profiles)?;
    said_alone(profiles)?;
    declared_within(stub, payloads, profiles, limit)?;

    let pe = Pe::parse(stub)?;
    // What lies past the stub's last section would be cut off where the first
    // new section goes: a certificate table, which a stub signed for its own
    // use carries there, and which the UKI's own signature replaces. Zero
    // padding is nothing to lose.
    let tail = stub.get(pe.end_of_data() as usize..).unwrap_or_default();
    if tail.iter().any(|&byte| byte != 0) {
        return Err(Error::Stub(format!(
            "{} bytes past its last section, which adding sections would cut off -- a \
             signature, by where it is. A UKI is made from the unsigned stub and signed as a \
             whole",
            tail.len()
        )));
    }
    // Checked before anything is written, and the count comes back narrowed:
    // everything below can then add sections without another fallible
    // conversion in the middle of building the file.
    let in_profiles: usize = profiles
        .iter()
        .map(|profile| 1 + profile.sections.len())
        .sum();
    let added = pe.room_for(payloads.len() + 1 + in_profiles)?;

    // Where the new sections go: after everything the stub already occupies,
    // in memory and in the file. Both are read from the section table rather
    // than assumed, because a stub is at liberty to leave gaps. In range: a
    // stub's sections end by 2 GiB, and a u32 alignment past that adds at most
    // itself.
    let start = |end: u32, alignment: u32| {
        u32::try_from(align_up(u64::from(end), alignment)).unwrap_or(u32::MAX)
    };
    let mut next = Place {
        address: start(pe.end_of_image(), pe.section_alignment),
        offset: start(pe.end_of_data(), pe.file_alignment),
    };

    let mut image = stub.to_vec();
    let mut headers = Vec::with_capacity(payloads.len() + 1 + in_profiles);

    for payload in payloads {
        next = appended(
            &pe,
            (&mut image, &mut headers),
            next,
            (payload.section.word(), payload.data),
            limit,
        )?;
    }
    image.resize(next.offset as usize, 0);

    Ok((
        image,
        Open {
            pe,
            headers,
            added,
            last: last.word(),
            next,
            limit,
            profiles,
        },
    ))
}

/// `data` laid out as the section `name` at `next`, in `image` and its
/// `headers`: the file padded out to the section's start before its bytes
/// are written, so the gap an alignment leaves is zeroes rather than
/// whatever happened to be in the buffer -- reproducibility depends on
/// padding being defined (§13). Where the section after it starts.
fn appended(
    pe: &Pe,
    (image, headers): (&mut Vec<u8>, &mut Vec<SectionHeader>),
    next: Place,
    (name, data): (&'static str, &[u8]),
    limit: u64,
) -> Result<Place, Error> {
    let (header, after) = lay_out(pe, next, name, data.len() as u64, limit)?;
    image.resize(next.offset as usize, 0);
    image.extend_from_slice(data);
    image.resize(after.offset as usize, 0);
    headers.push(header);
    Ok(after)
}

/// Where a section starts, in memory and in the file.
#[derive(Debug, Clone, Copy)]
struct Place {
    address: u32,
    offset: u32,
}

/// A section of `size` bytes at `at`, and where the one after it would start.
///
/// Worked out in 64 bits and narrowed only once it is known to fit: the file
/// is held to `limit`, and the image loaded to what a PE's 32-bit sizes can
/// say -- which it passes first, the memory side running a page per section
/// ahead of the file's sector.
fn lay_out(
    pe: &Pe,
    at: Place,
    name: &'static str,
    size: u64,
    limit: u64,
) -> Result<(SectionHeader, Place), Error> {
    let on_disk = align_up(size, pe.file_alignment);
    let end = u64::from(at.offset) + on_disk;
    if end > limit {
        return Err(Error::TooLarge { size: end });
    }
    let loaded = align_up(u64::from(at.address) + size, pe.section_alignment);
    let Ok(address) = u32::try_from(loaded) else {
        return Err(Error::TooLargeLoaded { size: loaded });
    };
    // In range: neither is past `end`, which is within a limit that a u32
    // holds.
    let narrow = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    Ok((
        SectionHeader {
            name,
            virtual_size: narrow(size),
            virtual_address: at.address,
            size_of_raw_data: narrow(on_disk),
            pointer_to_raw_data: at.offset,
        },
        Place {
            address,
            offset: narrow(end),
        },
    ))
}

/// An image whose last section is still being written — see [`open`].
#[derive(Debug)]
#[must_use = "an image that is not closed has headers that do not describe it"]
pub struct Open<'a> {
    pe: Pe,
    headers: Vec<SectionHeader>,
    added: u16,
    last: &'static str,
    /// Where the last section starts.
    next: Place,
    limit: u64,
    /// What follows the last section: the image's profiles.
    profiles: &'a [Profile<'a>],
}

impl Open<'_> {
    /// Take everything appended to `image` since [`open`] as the last
    /// section, lay the profiles out after it, and bring the headers and the
    /// checksum into agreement with them.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] for an image past the limit once it is aligned, and
    /// [`Error::TooLargeLoaded`] for one that, loaded, would span more memory
    /// than a PE can say.
    pub fn close(mut self, mut image: Vec<u8>) -> Result<Vec<u8>, Error> {
        let data = (image.len() - self.next.offset as usize) as u64;
        let (header, mut end) = lay_out(&self.pe, self.next, self.last, data, self.limit)?;
        image.resize(end.offset as usize, 0);
        self.headers.push(header);
        for profile in self.profiles {
            let sections = std::iter::once((Section::Profile.word(), profile.metadata)).chain(
                profile
                    .sections
                    .iter()
                    .map(|payload| (payload.section.word(), payload.data)),
            );
            for section in sections {
                end = appended(
                    &self.pe,
                    (&mut image, &mut self.headers),
                    end,
                    section,
                    self.limit,
                )?;
            }
        }
        // The aligned end of the last section in memory is the image's size.
        self.pe
            .write_headers(&mut image, &self.headers, self.added, end.address);
        write_checksum(&mut image, &self.pe);
        Ok(image)
    }
}

/// `IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ`: data the loader maps
/// read-only. Every section a UKI carries is a payload, never code — the stub
/// is the only thing that executes.
const CHARACTERISTICS: u32 = 0x0000_0040 | 0x4000_0000;

/// The largest stub read: well past any real one, and small enough that
/// nothing added to an offset in it runs past a u32.
const STUB_LIMIT: usize = 16 << 20;

/// Where a stub's sections may end in memory.
const SECTION_END_LIMIT: u64 = 1 << 31;

/// The file alignments the PE format allows: "a power of 2 between 512 and
/// 64 K, inclusive" (the specification's "Optional Header Windows-Specific
/// Fields (Image Only)", `FileAlignment`). Each section a UKI adds begins
/// on it, the file padded with zeros up to there, so its largest is what
/// bounds the padding a stub's header can ask for: past the stub's end, 64
/// KiB less a byte, where a field of 2 GiB would have had two gibibytes of
/// zeros written before the first section.
const FILE_ALIGNMENTS: std::ops::RangeInclusive<u32> = 512..=64 << 10;

/// What we are about to write into the section table.
#[derive(Debug)]
struct SectionHeader {
    name: &'static str,
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
}

/// What a UKI is laid out by, of its stub's headers as [`pe::read`] reads
/// them: the stub is a file on the build machine, and a malformed one must
/// produce a message, not a panic.
#[derive(Debug)]
struct Pe {
    file_header: usize,
    optional_header: usize,
    section_table: usize,
    number_of_sections: u16,
    section_alignment: u32,
    file_alignment: u32,
    size_of_headers: u32,
    size_of_initialised_data: u32,
    first_section_data: u32,
    sections: Vec<(u32, u32, u32, u32)>,
}

impl Pe {
    fn parse(raw: &[u8]) -> Result<Self, Error> {
        // Small, so that every offset read out of it is small: Debian's stub is
        // ninety kilobytes, and with the file under this, a header offset plus
        // anything the format adds to it cannot run past what a u32 holds.
        if raw.len() > STUB_LIMIT {
            return Err(Error::Stub(format!(
                "{} bytes, which is not a stub: Debian's is under a hundred kilobytes",
                raw.len()
            )));
        }
        let headers = pe::read(raw).map_err(|error| Error::Stub(atomos_error::said(&error)))?;
        let optional = &headers.optional_header;
        if optional.kind != pe::Kind::Pe32Plus {
            return Err(Error::Stub(
                "not PE32+; a UKI is 64-bit and the stub must be too".to_owned(),
            ));
        }
        if optional.section_alignment == 0 {
            return Err(Error::Stub("a SectionAlignment of zero".to_owned()));
        }
        let file_alignment = optional.file_alignment;
        if !(file_alignment.is_power_of_two() && FILE_ALIGNMENTS.contains(&file_alignment)) {
            return Err(Error::Stub(format!(
                "a FileAlignment of {file_alignment} bytes, where the PE format's is a power of \
                 two from {} bytes to {} KiB",
                FILE_ALIGNMENTS.start(),
                FILE_ALIGNMENTS.end() >> 10
            )));
        }
        // The headers are the file's first bytes, which the sections a UKI
        // adds begin after: a stub that says they are longer than it is has
        // been cut short, and taking it at its word would pad it out to
        // where it says they end.
        if optional.size_of_headers as usize > raw.len() {
            return Err(Error::Stub(format!(
                "its SizeOfHeaders says its headers are {} bytes long, and it has {} bytes in all: \
                 it was cut short",
                optional.size_of_headers,
                raw.len()
            )));
        }

        let mut sections = Vec::with_capacity(headers.sections.len());
        for (index, section) in headers.sections.iter().enumerate() {
            // Where each section ends in memory is added up and aligned
            // below; a stub whose sections end past this is not one, and
            // refusing it here is what keeps that arithmetic from wrapping.
            // In the file each ends within the stub, as the reader held it.
            let end = u64::from(section.virtual_address) + u64::from(section.virtual_size);
            if end > SECTION_END_LIMIT {
                return Err(Error::Stub(format!(
                    "section {index} ends past {} MiB, which no stub's does",
                    SECTION_END_LIMIT >> 20
                )));
            }
            sections.push((
                section.virtual_size,
                section.virtual_address,
                section.size_of_raw_data,
                section.pointer_to_raw_data,
            ));
        }

        // Where the section table has to stop. In a well-formed stub this is
        // SizeOfHeaders, and every section's data sits at or after it; the fold
        // is written as a minimum anyway, so a stub that disagrees with its own
        // header is bounded by the truth rather than by the claim.
        let first_section_data = sections
            .iter()
            .filter(|&&(.., size_of_raw_data, _)| size_of_raw_data > 0)
            .map(|&(.., pointer_to_raw_data)| pointer_to_raw_data)
            .fold(optional.size_of_headers, u32::min);

        Ok(Self {
            file_header: headers.file_header.at,
            optional_header: optional.at,
            section_table: headers.section_table(),
            number_of_sections: headers.file_header.number_of_sections,
            section_alignment: optional.section_alignment,
            file_alignment: optional.file_alignment,
            size_of_headers: optional.size_of_headers,
            size_of_initialised_data: optional.size_of_initialised_data,
            first_section_data,
            sections,
        })
    }

    /// The section table grows into the space before the first section's data.
    /// How much of that space there is was fixed when the stub was linked.
    fn room_for(&self, wanted: usize) -> Result<u16, Error> {
        let available = (self.first_section_data as usize).saturating_sub(self.section_table);
        let capacity = u16::try_from(available / SECTION_HEADER_SIZE).unwrap_or(u16::MAX);
        let refuse = || Error::NoHeaderRoom {
            capacity,
            used: self.number_of_sections,
            wanted,
        };
        if usize::from(capacity) < usize::from(self.number_of_sections) + wanted {
            return Err(refuse());
        }
        u16::try_from(wanted).map_err(|_| refuse())
    }

    /// The first virtual address past everything the stub already maps: its
    /// headers, which the loader maps first, and every section.
    fn end_of_image(&self) -> u32 {
        self.sections
            .iter()
            .map(|&(virtual_size, virtual_address, ..)| virtual_address + virtual_size)
            .fold(self.size_of_headers, u32::max)
    }

    /// The first file offset past everything the stub already stores: its
    /// headers -- the section table the added sections' entries are written
    /// into among them -- and every section's data. A section that holds
    /// nothing in the file may point anywhere in the file, inside the headers too; the
    /// sections added begin after the headers all the same, never over the
    /// table they are entered in.
    ///
    /// Past the file it points nowhere: [`pe::read`] refuses every section
    /// whose pointer and size run past the stub, one that holds nothing
    /// among them, so the end found here is within the stub, and the
    /// padding before the first section added is no more than the file
    /// alignment asks.
    fn end_of_data(&self) -> u32 {
        self.sections
            .iter()
            .map(|&(.., size_of_raw_data, pointer_to_raw_data)| {
                pointer_to_raw_data + size_of_raw_data
            })
            .fold(self.size_of_headers, u32::max)
    }

    /// Write the new entries into the section table and bring the two header
    /// fields that describe the whole image back into agreement with it.
    fn write_headers(
        &self,
        image: &mut [u8],
        headers: &[SectionHeader],
        added: u16,
        size_of_image: u32,
    ) {
        let mut entry =
            self.section_table + usize::from(self.number_of_sections) * SECTION_HEADER_SIZE;
        for header in headers {
            let mut name = [0u8; 8];
            name[..header.name.len()].copy_from_slice(header.name.as_bytes());
            image[entry..entry + 8].copy_from_slice(&name);
            put32(image, entry + 8, header.virtual_size);
            put32(image, entry + 12, header.virtual_address);
            put32(image, entry + 16, header.size_of_raw_data);
            put32(image, entry + 20, header.pointer_to_raw_data);
            // PointerToRelocations, PointerToLinenumbers, NumberOfRelocations,
            // NumberOfLinenumbers: zero for a section that is only data.
            image[entry + 24..entry + 36].fill(0);
            put32(image, entry + 36, CHARACTERISTICS);
            entry += SECTION_HEADER_SIZE;
        }

        let count = self.number_of_sections + added;
        let at = self.file_header + pe::NUMBER_OF_SECTIONS;
        image[at..at + 2].copy_from_slice(&count.to_le_bytes());
        put32(
            image,
            self.optional_header + pe::SIZE_OF_IMAGE,
            size_of_image,
        );

        // SizeOfInitializedData describes the same bytes the new sections
        // hold; leaving it behind would make the header contradict the table.
        let added: u32 = headers.iter().map(|h| h.size_of_raw_data).sum();
        put32(
            image,
            self.optional_header + pe::SIZE_OF_INITIALISED_DATA,
            self.size_of_initialised_data.saturating_add(added),
        );
    }
}

/// The PE checksum: a ones-complement sum over the whole file with the
/// checksum field itself read as zero, plus the file's length.
///
/// Firmware rarely verifies it, but a signing tool does recompute it, and a
/// stale checksum is the kind of thing that works everywhere until it meets
/// the one implementation that checks.
fn write_checksum(image: &mut [u8], pe: &Pe) {
    rechecksum(image, pe.optional_header + pe::CHECKSUM);
}

/// The checksum at `field` made the image's again: after the UKI is laid
/// out, and after a signature is appended to it.
pub(crate) fn rechecksum(image: &mut [u8], field: usize) {
    // Zeroed rather than skipped in the loop: the algorithm is defined as
    // "with the checksum read as zero", and zeroing it says that once instead
    // of once per word.
    put32(image, field, 0);
    let checksum = pe_checksum(image);
    put32(image, field, checksum);
}

/// The ones-complement sum the PE format defines, over a buffer whose checksum
/// field already reads as zero.
///
/// The format folds the carry back after every word. Summed wide and folded
/// once at the end it is the same sum — a carry brought back round is the same
/// whenever it is brought back — and the words no longer wait on each other,
/// so they are added many at a time: this runs over the whole image, a few
/// hundred megabytes.
fn pe_checksum(bytes: &[u8]) -> u32 {
    let (words, tail) = bytes.as_chunks::<2>();
    let words: u64 = words
        .iter()
        .map(|pair| u64::from(u16::from_le_bytes(*pair)))
        .sum();
    // A PE is file-aligned and therefore even, but the sum is defined over
    // bytes rather than over sections, and a function that silently drops the
    // last one of an odd buffer is a function that is wrong somewhere else.
    let mut sum = words + tail.first().map_or(0, |last| u64::from(*last));
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    // In range because the size gate refused anything past a limit that never
    // exceeds what a u32 holds, and the fold above leaves sixteen bits.
    u32::try_from(sum)
        .unwrap_or(0)
        .wrapping_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX))
}

/// In 64 bits, where a value under 2^32 and an alignment under that cannot
/// wrap.
fn align_up(value: u64, alignment: u32) -> u64 {
    value.div_ceil(u64::from(alignment)) * u64::from(alignment)
}

fn put32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    //! The two things a test from outside the crate cannot reach: the checksum
    //! as a function, and the size gate with a limit small enough to cross.
    //!
    //! Everything else about this module is tested as a black box, in
    //! `tests/uki.rs`, because that is how it is used.

    use super::{Error, Payload, Pe, Place, Section, lay_out, located, open_within, pe_checksum};

    /// What a build makes of these, with `limit` in place of the real one.
    fn built(stub: &[u8], payloads: &[Payload<'_>], limit: u64) -> Result<Vec<u8>, Error> {
        let (image, open) = open_within(stub, (payloads, Section::Initrd, &[]), limit)?;
        open.close(image)
    }

    /// The smallest thing `Pe::parse` accepts, so the gate can be reached
    /// without first constructing a plausible image.
    fn minimal_stub() -> Vec<u8> {
        let mut bytes = vec![0u8; 512];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&128u32.to_le_bytes());
        bytes[128..132].copy_from_slice(b"PE\0\0");
        bytes[148..150].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        bytes[152..154].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        bytes[184..188].copy_from_slice(&4096u32.to_le_bytes()); // SectionAlignment
        bytes[188..192].copy_from_slice(&512u32.to_le_bytes()); // FileAlignment
        bytes[212..216].copy_from_slice(&512u32.to_le_bytes()); // SizeOfHeaders
        bytes
    }

    #[test]
    fn an_image_past_4_gib_loaded_is_refused_rather_than_wrapped() {
        // Under its file limit and past what a PE's sizes say in memory: the
        // memory side runs a page per section ahead of the file's sector, so
        // an image just under 4 GiB on disk is over it loaded. Laid out by
        // the numbers, without four gigabytes to show it.
        let pe = Pe::parse(&minimal_stub()).expect("a stub");
        let at = Place {
            address: 0xFFFF_0000,
            offset: 0x1000,
        };
        let error = lay_out(&pe, at, ".linux", 0x1_0000, super::MAX_IMAGE_SIZE)
            .expect_err("it ends at 4 GiB in memory");
        let Error::TooLargeLoaded { size } = error else {
            panic!(
                "expected TooLargeLoaded, got {}",
                atomos_error::said(&error)
            );
        };
        assert_eq!(size, 1 << 32);
        assert!(
            error.to_string().contains("32-bit"),
            "{}",
            atomos_error::said(&error)
        );

        // A page less fits, and the next section would start at the last
        // page there is.
        let (header, after) =
            lay_out(&pe, at, ".linux", 0xF000, super::MAX_IMAGE_SIZE).expect("it fits");
        assert_eq!(header.virtual_address, 0xFFFF_0000);
        assert_eq!(header.size_of_raw_data, 0xF000);
        assert_eq!((after.address, after.offset), (0xFFFF_F000, 0x1_0000));
    }

    #[test]
    fn a_payload_set_that_cannot_fit_is_refused_before_anything_is_built() {
        let stub = minimal_stub();
        let error = built(
            &stub,
            &[Payload {
                section: Section::Linux,
                data: &[0; 600],
            }],
            1000,
        )
        .expect_err("512 + 600 is past the limit");
        let Error::TooLarge { size } = error else {
            panic!(
                "expected TooLarge, got {} -- this arm must stay reachable in principle",
                atomos_error::said(&error)
            );
        };
        assert_eq!(size, 1112, "the reported size is the one that was refused");
    }

    #[test]
    fn a_set_that_only_fails_once_it_is_aligned_is_refused_too() {
        // 512 + 600 is 1112, under the limit. Padded out to the file
        // alignment the payload occupies 1024, so the image is 1536 and is
        // not. The first gate cannot see the padding, which is why there is a
        // second one after the layout is known.
        let stub = minimal_stub();
        let error = built(
            &stub,
            &[Payload {
                section: Section::Linux,
                data: &[0; 600],
            }],
            1200,
        )
        .expect_err("512 + 1024 is past the limit");
        assert!(
            matches!(error, Error::TooLarge { size: 1536 }),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_payload_set_that_reaches_the_limit_exactly_is_built() {
        // The limit is the most an image may be, and an image may be the most.
        let stub = minimal_stub();
        built(
            &stub,
            &[Payload {
                section: Section::Linux,
                data: &[0; 512],
            }],
            1024,
        )
        .unwrap_or_else(|error| panic!("512 and 512 are 1024: {}", atomos_error::said(&error)));
    }

    /// The minimal stub with one section of its own: `raw` bytes from 512 on,
    /// mapped at 4096 for `loaded` bytes.
    fn stub_with_a_section(raw: u32, loaded: u32) -> Vec<u8> {
        let mut bytes = minimal_stub();
        bytes[134..136].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
        let entry = 392; // the optional header's end: 152 + 240
        bytes[entry..entry + 8].copy_from_slice(b".text\0\0\0");
        bytes[entry + 8..entry + 12].copy_from_slice(&loaded.to_le_bytes());
        bytes[entry + 12..entry + 16].copy_from_slice(&4096u32.to_le_bytes());
        bytes[entry + 16..entry + 20].copy_from_slice(&raw.to_le_bytes());
        let pointer: u32 = if raw == 0 { 0 } else { 512 };
        bytes[entry + 20..entry + 24].copy_from_slice(&pointer.to_le_bytes());
        bytes.resize(512 + raw as usize, 0x5A);
        bytes
    }

    #[test]
    fn a_stub_at_each_bound_is_read_and_past_it_refused() {
        // Sixteen mebibytes of file, two gibibytes of memory: at them, a stub;
        // a byte past them, none.
        let limit = u32::try_from(super::STUB_LIMIT).expect("small");
        Pe::parse(&stub_with_a_section(limit - 512, 4096)).expect("16 MiB to the byte");
        let mut over = stub_with_a_section(limit - 512, 4096);
        over.push(0);
        assert!(Pe::parse(&over).is_err(), "a byte past 16 MiB");
        let mapped = u32::try_from(super::SECTION_END_LIMIT).expect("small") - 4096;
        Pe::parse(&stub_with_a_section(512, mapped)).expect("ends at 2 GiB in memory");
        let Err(Error::Stub(why)) = Pe::parse(&stub_with_a_section(512, mapped + 1)) else {
            panic!("a byte past 2 GiB in memory");
        };
        assert!(why.contains("ends past 2048 MiB"), "{why}");
    }

    #[test]
    fn where_a_stub_s_data_starts_is_its_first_section_s_where_its_header_says_more() {
        // A stub whose header claims more room for its headers than its first
        // section leaves is held to the section: the table ends where data is.
        let mut stub = stub_with_a_section(512, 4096);
        stub[212..216].copy_from_slice(&1024u32.to_le_bytes()); // SizeOfHeaders
        let pe = Pe::parse(&stub).expect("a stub");
        assert_eq!(pe.first_section_data, 512);
        assert!(pe.room_for(2).is_ok() && pe.room_for(3).is_err());
    }

    #[test]
    fn a_section_that_holds_nothing_in_the_file_is_not_where_the_file_s_data_starts() {
        // A section of uninitialised data has no bytes in the file, and its
        // pointer to them is zero: neither the end of the headers nor the end
        // of the stub's data is there.
        let pe = Pe::parse(&stub_with_a_section(0, 8192)).expect("a stub");
        assert_eq!(pe.first_section_data, 512);
        assert_eq!(pe.end_of_data(), 512);
        // 120 bytes between the table and the data: three entries, one taken.
        pe.room_for(2).expect("two more fit");
        assert!(matches!(
            pe.room_for(3),
            Err(Error::NoHeaderRoom {
                capacity: 3,
                used: 1,
                wanted: 3
            })
        ));
    }

    #[test]
    fn the_checksum_covers_the_last_byte_of_an_odd_buffer() {
        // A PE is always even, so this is the case the format never produces
        // and the function must still get right: dropping the tail byte would
        // be invisible until the day something hands it an odd buffer.
        assert_ne!(
            pe_checksum(&[0x01, 0x00, 0x7F]),
            pe_checksum(&[0x01, 0x00, 0x00]),
            "the third byte made no difference"
        );
        assert_eq!(pe_checksum(&[0x01, 0x00, 0x7F]), 0x01 + 0x7F + 3);
    }

    #[test]
    fn the_checksum_folds_its_carry_rather_than_wrapping() {
        // Two words that sum past 16 bits. The carry belongs back at the
        // bottom; a plain 32-bit addition would give 0x1FFFE and be accepted
        // by every test that only ever adds small numbers.
        assert_eq!(pe_checksum(&[0xFF, 0xFF, 0xFF, 0xFF]), 0xFFFF + 4);
    }

    #[test]
    fn a_name_longer_than_a_pe_s_eight_bytes_names_no_section() {
        // A section's name is eight bytes in the table: one longer is no
        // section's, rather than a slice past the end of the name.
        let image = built(
            &minimal_stub(),
            &[Payload {
                section: Section::Cmdline,
                data: b"quiet",
            }],
            u64::from(u32::MAX),
        )
        .expect("an image");
        assert!(located(&image, ".cmdline", 0).expect("read").is_some());
        assert!(
            located(&image, ".cmdline-and-more", 0)
                .expect("read")
                .is_none()
        );
    }
}
