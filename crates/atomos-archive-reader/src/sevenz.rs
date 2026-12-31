// SPDX-License-Identifier: GPL-3.0-or-later

//! 7z archives: listed from their headers and read by atomos's own 7z
//! reader (`atomos_archive_read::sevenz`, roadmap M12.29), which decodes
//! each folder once, in the archive's order, as far as the last entry asked
//! of it -- the entries chosen, and a symbolic link's target while the
//! archive is listed. A name is the archive's, UTF-16 made UTF-8; a time
//! the entry's last write, a Windows `FILETIME` made seconds since the
//! epoch. An encrypted archive is said as encrypted: its entries listed
//! with their encryption, or, where its names are hidden too, the listing
//! refused as encrypted; reading them is M12.29's second part.

use std::collections::BTreeMap;
use std::io::BufReader;

use atomos_archive_manager_model::protocol::{
    Answer, Failure, MAXIMUM_NAME, Member, MemberKind, Named,
};
use atomos_archive_manager_model::time::Modified;
use atomos_archive_read::limits::Limits;
use atomos_archive_read::sevenz::{self as format, Error, Kind};

use crate::channel::Channel;
use crate::decoding::DECODER_MEMORY;
use crate::serve::{Read, Source, Step};

/// The reader's error, as a step: the engine gone, too many entries, an
/// archive or an entry encrypted, or a damaged archive.
fn failed(error: Error) -> Step {
    match error {
        Error::Read(source) => Step::of_io(source),
        Error::Entries { limit } => Step::Failed(Failure::TooManyEntries {
            limit: u64::try_from(limit).unwrap_or(u64::MAX),
        }),
        Error::Encrypted | Error::EncryptedHeader => Step::Failed(Failure::Encrypted),
        other => Step::Failed(Failure::damaged(&atomos_error::said(&other))),
    }
}

impl From<Error> for Step {
    fn from(error: Error) -> Self {
        failed(error)
    }
}

/// The bounds the reader is held to: those of every archive it reads
/// (`tar::bounds`), and a folder's coders held together to the decoders'
/// budget, [`DECODER_MEMORY`].
fn bounds(entries: u64) -> Limits {
    Limits {
        memory: DECODER_MEMORY,
        ..crate::tar::bounds(entries)
    }
}

/// The 7z archive of `source` listed on `channel`, at most `entries` of its
/// entries: the count of its places.
pub(crate) fn list(
    source: Source<'_, '_>,
    entries: u64,
    channel: &Channel<'_>,
) -> Result<u64, Step> {
    let mut source = BufReader::new(source);
    let archive = format::read(&mut source, &bounds(entries)).map_err(failed)?;
    let links = links(&mut source, &archive)?;
    for (position, entry) in (0_u64..).zip(archive.entries()) {
        let (kind, link) = said_as(entry.kind, links.get(&position));
        let folder = entry.kind == Kind::Directory;
        channel.answer(&Answer::Member(Member {
            position,
            kind,
            name: Named::of(entry.name.as_bytes()),
            link,
            size: (!folder).then_some(entry.size),
            packed: entry.packed.filter(|_| !folder),
            modified: entry.modified_unix().map(Modified::Unix),
            mode: entry.unix_mode(),
            encrypted: entry.encrypted,
        }))?;
    }
    Ok(u64::try_from(archive.entries().len()).unwrap_or(u64::MAX))
}

/// What an entry of `kind` is said as, with its link's target where one
/// was decoded (`target`): an anti-item -- an entry an update deletes --
/// and a link without its target as special files, which are never
/// extracted.
fn said_as(kind: Kind, target: Option<&Vec<u8>>) -> (MemberKind, Named) {
    match (kind, target) {
        (Kind::Directory, _) => (MemberKind::Folder, Named::default()),
        (Kind::File, _) => (MemberKind::File, Named::default()),
        (Kind::SymbolicLink, Some(target)) => (MemberKind::SymbolicLink, Named::of(target)),
        (Kind::Anti | Kind::SymbolicLink, _) => (MemberKind::Special, Named::default()),
    }
}

/// The targets of the archive's symbolic links, by their places: each
/// link's data, decoded in one pass over its folders. A link that is
/// encrypted, empty or longer than a message carries has none, and is said
/// as a special file; so is every link from the first whose folder does
/// not decode, whose refusal its extraction says -- the listing is the
/// archive's headers', which stand without their data.
fn links(
    source: &mut BufReader<Source<'_, '_>>,
    archive: &format::Archive,
) -> Result<BTreeMap<u64, Vec<u8>>, Step> {
    let bound = u64::try_from(MAXIMUM_NAME).unwrap_or(u64::MAX);
    let wanted: Vec<usize> = archive
        .entries()
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            entry.kind == Kind::SymbolicLink
                && !entry.encrypted
                && entry.size != 0
                && entry.size <= bound
        })
        .map(|(number, _)| number)
        .collect();
    let mut targets = BTreeMap::new();
    let decoded = archive.extract(source, &wanted, |number, data| {
        let mut target = Vec::new();
        data.read_to_end(&mut target).map_err(Step::of_io)?;
        targets.insert(u64::try_from(number).unwrap_or(u64::MAX), target);
        Ok::<(), Step>(())
    });
    held(decoded).map(|()| targets)
}

/// What a decoding of links leaves the listing: the engine gone, and
/// nothing else -- a folder that does not decode is its extraction's to
/// refuse.
fn held(decoded: Result<(), Step>) -> Result<(), Step> {
    match decoded {
        Err(Step::Failed(_)) => Ok(()),
        other => other,
    }
}

/// The entries `read` chose of the 7z archive of `source`, its headers read
/// again at every read, so that an archive written over in place since it
/// was listed is found so, held to the `entries` its listing was, and each
/// folder decoded once.
pub(crate) fn read(source: Source<'_, '_>, entries: u64, read: &mut Read<'_>) -> Result<(), Step> {
    let mut source = BufReader::new(source);
    let archive = format::read(&mut source, &bounds(entries)).map_err(failed)?;
    let mut wanted = Vec::with_capacity(read.chosen.len());
    for &position in read.chosen {
        let number = usize::try_from(position)
            .ok()
            .filter(|number| *number < archive.entries().len())
            .ok_or(Step::Failed(Failure::Changed))?;
        wanted.push(number);
    }
    archive.extract(&mut source, &wanted, |number, data| {
        read.entry(u64::try_from(number).unwrap_or(u64::MAX), data)
    })
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write as _};

    use atomos_archive_manager_model::protocol::{Failure, MemberKind, Named, Request};
    use atomos_archive_read::sevenz::{Error, Kind, SIGNATURE};
    use atomos_syscall::net::{AddressFamily, SendFlags, SocketType, sendmsg, socketpair};

    use super::{failed, held, said_as};
    use crate::serve::Step;

    /// Verifies: M12.29 (an anti-item and a link without its target are
    /// never extracted). Technique: partition (each kind, a link with and
    /// without its target). Oracle: specification.
    #[test]
    fn an_anti_item_and_a_link_without_its_target_are_special_files() {
        let target = b"text.txt".to_vec();
        assert_eq!(
            said_as(Kind::SymbolicLink, Some(&target)),
            (MemberKind::SymbolicLink, Named::of(b"text.txt"))
        );
        for kind in [Kind::Anti, Kind::SymbolicLink] {
            assert_eq!(said_as(kind, None), (MemberKind::Special, Named::default()));
        }
        assert_eq!(said_as(Kind::Anti, Some(&target)).0, MemberKind::Special);
        assert_eq!(said_as(Kind::Directory, None).0, MemberKind::Folder);
        assert_eq!(said_as(Kind::File, None).0, MemberKind::File);
    }

    /// Verifies: M12.29 (encrypted 7z said as encrypted). Technique:
    /// partition (each kind of failure). Oracle: specification.
    #[test]
    fn a_failure_of_the_7z_reader_is_said_as_the_protocol_says_it() {
        assert!(matches!(
            failed(Error::Read(io::Error::from(io::ErrorKind::BrokenPipe))),
            Step::Gone(_)
        ));
        assert!(matches!(
            failed(Error::Entries { limit: 3 }),
            Step::Failed(Failure::TooManyEntries { limit: 3 })
        ));
        for encrypted in [Error::Encrypted, Error::EncryptedHeader] {
            assert!(matches!(
                failed(encrypted),
                Step::Failed(Failure::Encrypted)
            ));
        }
        assert!(matches!(
            Step::from(Error::Cycle),
            Step::Failed(Failure::Damaged { detail }) if detail.contains("circle")
        ));
    }

    /// Verifies: M12.29 (an archive is listed by its headers; the engine's
    /// going ends the reader). Technique: boundary (a listing longer than
    /// one message, asked by an engine that is gone before it is sent).
    /// Oracle: specification (the reader ends as its channel's peer closed
    /// it).
    #[test]
    fn a_listing_longer_than_a_message_ends_where_the_engine_has_gone() {
        // 6000 empty files of names of five characters: their members are
        // more than a message holds, the header less than a progress.
        let files: u32 = 6000;
        let mut header = vec![0x01, 0x05];
        header.extend(number(files));
        let flags = files.div_ceil(8);
        header.push(0x0e);
        header.extend(number(flags));
        header.extend((0..flags).map(|_| 0xff_u8));
        let mut names = vec![0x00];
        for file in 0..files {
            for unit in format!("f{file:04}").encode_utf16().chain([0]) {
                names.extend(unit.to_le_bytes());
            }
        }
        header.push(0x11);
        header.extend(number(u32::try_from(names.len()).expect("a size")));
        header.extend(names);
        header.extend([0x00, 0x00]);
        let mut next = 0_u64.to_le_bytes().to_vec();
        next.extend(u64::try_from(header.len()).expect("a size").to_le_bytes());
        next.extend(atomos_checksum::IEEE.checksum(&header).to_le_bytes());
        let mut archive = SIGNATURE.to_vec();
        archive.extend([0x00, 0x04]);
        archive.extend(atomos_checksum::IEEE.checksum(&next).to_le_bytes());
        archive.extend(next);
        archive.extend(header);
        let mut file = tempfile::tempfile().expect("a file");
        file.write_all(&archive).expect("written");
        let length = u64::try_from(archive.len()).expect("a length");

        let (ours, theirs) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a channel");
        let list = Request::List {
            entries: u64::from(files),
            named: None,
        };
        sendmsg(&ours, &list.bytes(), &[], SendFlags::NOSIGNAL).expect("sent");
        drop(ours);
        let channel =
            atomos_confinement::channel::Channel::of(theirs, atomos_confinement::channel::FRAMED)
                .expect("a channel");
        let ended = crate::serve(&file, length, &channel);
        assert_eq!(
            ended.kind(),
            io::ErrorKind::BrokenPipe,
            "{}",
            atomos_error::said(&ended)
        );
    }

    /// `value`, from 2^7 to below 2^21, as 7z writes a number: in two or
    /// three bytes, the first saying how many follow.
    fn number(value: u32) -> Vec<u8> {
        let [low, middle, high, _] = value.to_le_bytes();
        if value < 0x4000 {
            vec![0x80 | middle, low]
        } else {
            vec![0xc0 | high, low, middle]
        }
    }

    /// Verifies: M12.29 (an archive is listed by its headers). Technique:
    /// partition (decoded, refused, the engine gone). Oracle:
    /// specification.
    #[test]
    fn links_that_do_not_decode_leave_the_listing_and_the_engine_s_going_ends_it() {
        assert!(held(Ok(())).is_ok());
        assert!(held(Err(Step::Failed(Failure::Encrypted))).is_ok());
        assert!(matches!(
            held(Err(Step::Gone(io::Error::from(io::ErrorKind::BrokenPipe)))),
            Err(Step::Gone(_))
        ));
    }
}
