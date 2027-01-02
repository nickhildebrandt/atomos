// SPDX-License-Identifier: GPL-3.0-or-later

//! An archive, as the Archive Manager's reader reads one
//! (`atomos-archive-reader`; decision 0114 as amended 2026-12-20;
//! CONTRIBUTING.md 7: every parser boundary): the file identified by its
//! bytes, its tar, ZIP or single compressed stream listed, every entry
//! listed read decoded, then checked, and a ZIP archive's entries as they
//! are stored -- the reader's own work, run here on this process's main
//! thread, the one fixed stack (C-FUZZ-1), over a channel of its own to a
//! client on a thread beside it, unconfined, so that the fuzzer sees every
//! branch it takes.
//!
//! What is checked, and nothing more: the reader answers or refuses,
//! never panics, and ends each request; every message it writes reads as
//! answers ([`Answer::read_message`]), the last of a request's last in its
//! message; and each is one the engine takes then, by the engine's own
//! rules (`atomos_archive_manager_model::reading`) -- progress anywhere,
//! the format first, places rising, no hard link in a ZIP archive; in a
//! read, the chosen entries each in turn, a decoded entry's data no more
//! and no less than its listed size, a checked entry's none, a stored
//! entry's record of its member's kind, encryption and sizes, its bytes
//! within the file -- so that the engine, which refuses anything else, is
//! never handed what it must refuse by a reader that was not taken over. A
//! seed is a
//! tar as GNU tar writes it, bare and under each compression the reader
//! reads, a gzip of one file, a ZIP as Python's `zipfile` writes it --
//! folders, files and a link in each -- and a tar and a ZIP cut short.
//!
//! Checksums: the checksum of every tar header; each ZIP entry's CRC32; the
//! CRC32 and the length that end a gzip member; bzip2's block and stream
//! CRCs; xz's CRC32s and integrity check.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;

use atomos_archive::zip::Kind as ZipKind;
use atomos_archive_manager_model::format::{Container, Format};
use atomos_archive_manager_model::protocol::{Answer, MAXIMUM_MESSAGE, MemberKind, Mode, Request};
use atomos_confinement::channel::{Channel, FRAMED};
use atomos_syscall::fs::{MemfdFlags, memfd_create};
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, recv, sendmsg, socketpair,
};

/// The places of entries read at most: a small input's.
const CHOSEN: usize = 4096;

/// `data` as a file of its own, in memory -- a file the reader is handed
/// as it is handed an archive's, which no crash leaves behind -- read from
/// its start.
fn archive_of(data: &[u8]) -> Option<File> {
    let mut file = File::from(memfd_create("serve_archive", MemfdFlags::empty()).ok()?);
    file.write_all(data).ok()?;
    file.seek(SeekFrom::Start(0)).ok()?;
    Some(file)
}

/// The messages that answer `request` on `channel`, up to the one whose
/// last answer ends it.
fn answered(channel: &OwnedFd, request: &Request) -> Vec<Vec<u8>> {
    if sendmsg(channel, &request.bytes(), &[], SendFlags::NOSIGNAL).is_err() {
        return Vec::new();
    }
    let mut buffer = vec![0; MAXIMUM_MESSAGE];
    let mut messages = Vec::new();
    loop {
        let came = recv(channel, &mut buffer, RecvFlags::TRUNC).expect("an answer");
        assert!(
            came.full_length > 0,
            "the reader ended a request without answering it"
        );
        assert_eq!(
            came.length, came.full_length,
            "an answer longer than a message"
        );
        let message = buffer[..came.length].to_vec();
        let answers = Answer::read_message(&message).expect("answers that read");
        let ending = answers.iter().position(|answer| {
            matches!(
                answer,
                Answer::Listed { .. } | Answer::Done | Answer::Failed(_)
            )
        });
        if let Some(index) = ending {
            assert_eq!(
                index + 1,
                answers.len(),
                "nothing after the answer that ends a request"
            );
        }
        messages.push(message);
        if ending.is_some() {
            return messages;
        }
    }
}

/// The answers `messages` hold, in their order, their data borrowed from
/// them.
fn answers(messages: &[Vec<u8>]) -> Vec<Answer<'_>> {
    messages
        .iter()
        .flat_map(|message| Answer::read_message(message).expect("answers that read"))
        .collect()
}

/// A member of the listing, as the engine judges what a read answers of
/// it by: its place, its kind, its size -- none for a folder or a single
/// compressed file, which the engine lists without one -- its size in the
/// archive, and whether it is encrypted.
struct Listed {
    position: u64,
    kind: MemberKind,
    size: Option<u64>,
    packed: Option<u64>,
    encrypted: bool,
}

/// The format and the members of a listing the engine takes, or none for
/// one the reader refused, checked as the engine checks it: progress, then
/// the format; members at rising places, no hard link in a ZIP archive;
/// a count of at least the places listed.
fn listing(answers: &[Answer<'_>]) -> Option<(Format, Vec<Listed>)> {
    let mut answers = answers.iter();
    // A reader identifying a stream that decodes little from much says its
    // progress before it knows the format.
    let format = loop {
        match answers.next() {
            Some(Answer::Progress { .. }) => {}
            Some(Answer::Format(format)) => break *format,
            Some(Answer::Failed(_)) => return None,
            other => panic!("a listing begun with {other:?}"),
        }
    };
    let mut members: Vec<Listed> = Vec::new();
    for answer in answers {
        match answer {
            Answer::Member(member) => {
                assert!(
                    members
                        .last()
                        .is_none_or(|last| member.position > last.position),
                    "places rising"
                );
                assert!(
                    format.container != Container::Zip || member.kind != MemberKind::HardLink,
                    "a hard link in a ZIP archive"
                );
                let sized =
                    member.kind != MemberKind::Folder && format.container != Container::Single;
                members.push(Listed {
                    position: member.position,
                    kind: member.kind,
                    size: member.size.filter(|_| sized),
                    packed: member.packed,
                    encrypted: member.encrypted,
                });
            }
            Answer::Listed { count } => {
                let places = members
                    .last()
                    .map_or(0, |last| last.position.saturating_add(1));
                assert!(*count >= places, "a count below the places listed");
                return Some((format, members));
            }
            Answer::Progress { .. } => {}
            Answer::Failed(_) => return None,
            other => panic!("{other:?} in a listing"),
        }
    }
    None
}

/// Checks the answers to a read of `chosen` in `mode` as the engine
/// checks them: in the order chosen, each entry begun, its data -- in a
/// decoded read alone -- no more than its size and, at its end, all of it,
/// and ended; or, in a read as stored, each entry's record, of its kind,
/// its encryption, and -- but a folder's -- its sizes, its bytes within
/// the file's `length`; progress anywhere, and the read's end after the
/// last. A refusal may end it anywhere.
fn check_read(answers: &[Answer<'_>], mode: Mode, chosen: &[&Listed], length: u64) {
    let mut answers = answers
        .iter()
        .filter(|answer| !matches!(answer, Answer::Progress { .. }));
    for member in chosen {
        if mode == Mode::Stored {
            match answers.next() {
                Some(Answer::Stored(record)) => {
                    assert_eq!(record.position, member.position, "a record out of turn");
                    let stored = &record.stored;
                    assert!(
                        stored
                            .at
                            .checked_add(stored.compressed)
                            .is_some_and(|end| end <= length),
                        "a record of bytes beyond the file"
                    );
                    let kind = matches!(
                        (member.kind, stored.kind),
                        (MemberKind::Folder, ZipKind::Directory)
                            | (MemberKind::File, ZipKind::File)
                            | (
                                MemberKind::SymbolicLink | MemberKind::Special,
                                ZipKind::Symlink
                            )
                    );
                    assert!(kind, "a record of another kind than its member");
                    assert_eq!(
                        stored.encryption.is_some(),
                        member.encrypted,
                        "a record's encryption"
                    );
                    if member.kind != MemberKind::Folder {
                        assert_eq!(member.size, Some(stored.size), "a record's size");
                        assert_eq!(
                            member.packed,
                            Some(stored.compressed),
                            "a record's stored size"
                        );
                    }
                }
                Some(Answer::Failed(_)) => return,
                other => panic!("{other:?} for the record of {}", member.position),
            }
            continue;
        }
        match answers.next() {
            Some(Answer::Begin { position }) => {
                assert_eq!(*position, member.position, "an entry begun out of turn");
            }
            Some(Answer::Failed(_)) => return,
            other => panic!("{other:?} for the beginning of {}", member.position),
        }
        let mut given = 0u64;
        loop {
            match answers.next() {
                Some(Answer::Data(bytes)) if mode == Mode::Decoded => {
                    given = given.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                    assert!(
                        member.size.is_none_or(|size| given <= size),
                        "more data than its size"
                    );
                }
                Some(Answer::End { position }) => {
                    assert_eq!(*position, member.position, "an end of another entry");
                    if mode == Mode::Decoded {
                        assert!(
                            member.size.is_none_or(|size| given == size),
                            "less data than its size"
                        );
                    }
                    break;
                }
                Some(Answer::Failed(_)) => return,
                other => panic!("{other:?} within {} read {mode:?}", member.position),
            }
        }
    }
    match answers.next() {
        Some(Answer::Done | Answer::Failed(_)) => {}
        other => panic!("{other:?} for the end of a read"),
    }
}

fn exercise(data: &[u8]) {
    let Some(file) = archive_of(data) else {
        return;
    };
    let length = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let (ours, theirs) =
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a channel");
    // The reader serves on the main thread, the one fixed stack (C-FUZZ-1);
    // its client, the harness's own, asks from a thread beside it.
    let asking = std::thread::spawn(move || ask(&ours, length));
    let theirs = Channel::of(theirs, FRAMED).expect("a channel");
    let _ = atomos_archive_reader::serve(&file, length, &theirs);
    drop(theirs);
    asking.join().expect("the client ended without a panic");
}

/// What a person's Archive Manager asks of an archive `length` bytes long:
/// its list, then the first entries read in every mode, each answer held
/// to what was asked.
fn ask(ours: &OwnedFd, length: u64) {
    let listed = answered(
        ours,
        &Request::List {
            entries: 4096,
            named: None,
        },
    );
    if let Some((format, members)) = listing(&answers(&listed)) {
        let chosen: Vec<&Listed> = members.iter().take(CHOSEN).collect();
        let positions: Vec<u64> = chosen.iter().map(|member| member.position).collect();
        let mut modes = vec![Mode::Decoded, Mode::Checked];
        if format.container == Container::Zip {
            modes.push(Mode::Stored);
        }
        if !positions.is_empty() {
            for mode in modes {
                let _ = sendmsg(
                    ours,
                    &Request::Choose {
                        positions: positions.clone(),
                    }
                    .bytes(),
                    &[],
                    SendFlags::NOSIGNAL,
                );
                let read = answered(ours, &Request::Read { mode, format });
                check_read(&answers(&read), mode, &chosen, length);
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
